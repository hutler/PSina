use crate::{
    config::{Server, local_file},
    database,
};
use axum::{Router, extract::State, http::StatusCode, response::Html, routing::get};
use axum_server::tls_rustls::RustlsConfig;
use rustls::{
    RootCertStore, ServerConfig,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
};
use std::{net::TcpListener, path::Path, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};

fn trust(path: &Path) -> Result<Arc<RootCertStore>, &'static str> {
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(&local_file(path, false)?) {
        roots
            .add(ca.map_err(|_| "ca_invalid")?)
            .map_err(|_| "ca_invalid")?;
    }
    Ok(Arc::new(roots))
}

fn tls(cfg: &Server, client_ca: Option<&Path>) -> Result<RustlsConfig, &'static str> {
    build_tls(
        &cfg.server_name,
        &cfg.certificate_file,
        &cfg.private_key_file,
        &cfg.ca_file,
        client_ca,
    )
}

pub fn check_tls(name: &str, cert: &Path, key: &Path, ca: &Path) -> Result<(), &'static str> {
    build_tls(name, cert, key, ca, None).map(|_| ())
}

fn build_tls(
    name: &str,
    cert: &Path,
    key: &Path,
    ca: &Path,
    client_ca: Option<&Path>,
) -> Result<RustlsConfig, &'static str> {
    let chain = local_file(cert, false)?;
    let certs = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "certificate_invalid")?;
    let (leaf, intermediates) = certs.split_first().ok_or("certificate_missing")?;
    let name = ServerName::try_from(name).map_err(|_| "name_invalid")?;
    let key = PrivateKeyDer::from_pem_slice(&local_file(key, true)?)
        .map_err(|_| "private_key_invalid")?;
    // Same explicitly selected backend as the M00 probes. Reassess the
    // service provider before deployment as part of the platform review.
    #[expect(deprecated, reason = "ring backend for the M01 platform matrix")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    WebPkiServerVerifier::builder_with_provider(trust(ca)?, provider.clone())
        .build()
        .map_err(|_| "ca_invalid")?
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
        .map_err(|_| "certificate_untrusted")?;
    let builder = ServerConfig::builder_with_provider(provider.clone());
    let builder = if let Some(path) = client_ca {
        let verifier = WebPkiClientVerifier::builder_with_provider(trust(path)?, provider)
            .build()
            .map_err(|_| "adapter_ca_invalid")?;
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "tls_unavailable")?
            .with_client_cert_verifier(verifier)
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|_| "tls_unavailable")?
            .with_no_client_auth()
    };
    let mut config = builder
        .with_single_cert(certs, key)
        .map_err(|_| "certificate_key_mismatch")?;
    if client_ca.is_some() {
        config.send_tls13_tickets = 0;
        config.max_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.max_early_data_size = 0;
    }
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

struct Health {
    db: tokio_postgres::Config,
    keys: Option<std::path::PathBuf>,
    probes: Semaphore,
}
async fn ready(State(state): State<Arc<Health>>) -> (StatusCode, axum::Json<serde_json::Value>) {
    let ok = if let Ok(_permit) = state.probes.try_acquire() {
        matches!(
            timeout(Duration::from_secs(3), async {
                if !matches!(database::ready(&state.db).await, Ok(true)) {
                    return false;
                }
                match &state.keys {
                    Some(dir) => crate::oidc::ready(&state.db, dir).await,
                    None => true,
                }
            })
            .await,
            Ok(true)
        )
    } else {
        false
    };
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, axum::Json(serde_json::json!({"ready":ok})))
}

async fn shutdown(supervised: bool) {
    #[cfg(windows)]
    if crate::windows_service::active() {
        crate::windows_service::shutdown().await;
        return;
    }
    #[cfg(unix)]
    let terminate = async {
        let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler unavailable");
        signal.recv().await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    let control = async {
        if supervised {
            // A pending blocking stdin read must not hold up SIGTERM shutdown.
            let (done, receiver) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                use std::io::BufRead;
                let _ = std::io::stdin().lock().skip_until(b'\n');
                let _ = done.send(());
            });
            let _ = receiver.await;
        } else {
            std::future::pending::<()>().await
        }
    };
    tokio::select! {
        _=terminate=>{},
        _=tokio::signal::ctrl_c()=>{},
        _=control=>{},
    }
}

pub async fn serve(cfg: Server, supervised: bool) -> Result<(), &'static str> {
    let public_tls = tls(&cfg, None)?;
    let db = cfg.database.connect_as("psina_app")?;
    let adapters = match (cfg.adapter_listen, cfg.adapter_ca_file.as_deref()) {
        (None, None) => None,
        (Some(addr), Some(ca)) => Some(crate::adapter_tls::Listener::bind(
            addr,
            tls(&cfg, Some(ca))?,
            cfg.time_reference_file.clone(),
            db.clone(),
        )?),
        _ => return Err("adapter_config_incomplete"),
    };
    let app = Router::new()
        .route("/", get(|| async { Html(psina::LAB_PAGE) }))
        .route(
            "/livez",
            get(|| async { axum::Json(serde_json::json!({"live":true})) }),
        )
        .route("/readyz", get(ready))
        .with_state(Arc::new(Health {
            db: db.clone(),
            keys: cfg.oidc_key_dir.clone(),
            probes: Semaphore::new(4),
        }));
    let listener = TcpListener::bind(cfg.listen).map_err(|_| "bind_failed")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "listener_failed")?;
    let addr = listener.local_addr().map_err(|_| "listener_failed")?;
    let app = if let Some(path) = cfg.factor_key_file {
        let key = local_file(&path, true)?
            .try_into()
            .map_err(|_| "factor_key_invalid")?;
        let host = if addr.port() == 443 {
            cfg.server_name
        } else {
            format!("{}:{}", cfg.server_name, addr.port())
        };
        let app = if let Some(dir) = cfg.oidc_key_dir {
            let ca = local_file(&cfg.ca_file, false)?;
            app.merge(crate::oidc::routes(
                db.clone(),
                dir,
                format!("https://{host}"),
                &ca,
            )?)
        } else {
            app
        };
        if cfg
            .external_dir
            .as_ref()
            .is_some_and(|d| !d.is_absolute() || !d.is_dir())
        {
            return Err("external_dir_invalid");
        }
        app.merge(crate::auth::routes(db, key, host, cfg.external_dir))
    } else {
        if cfg.oidc_key_dir.is_some() || cfg.external_dir.is_some() {
            return Err("oidc_requires_accounts");
        }
        app
    };
    let app = crate::clock::guard(app, cfg.time_reference_file);
    let handle = axum_server::Handle::new();
    let adapter_handle = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(listener, public_tls)
        .map_err(|_| "listener_failed")?
        .handle(handle.clone())
        .http1_only();
    let mut startup = serde_json::json!({"listening":addr});
    if let Some(listener) = &adapters {
        startup["adapter_listening"] = serde_json::json!(listener.addr);
    }
    let stop_adapters = adapter_handle.clone();
    tokio::spawn(async move {
        shutdown(supervised).await;
        stop_adapters.graceful_shutdown(Some(Duration::from_secs(5)));
        handle.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    #[cfg(windows)]
    crate::windows_service::running()?;
    println!("{startup}");
    let public = server.serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>());
    let private = async move {
        if let Some(listener) = adapters {
            listener.serve(adapter_handle).await?;
        }
        Ok(())
    };
    tokio::try_join!(public, private)
        .map(|_| ())
        .map_err(|_| "serve_failed")
}
