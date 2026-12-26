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
};
use std::{net::TcpListener, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};

fn tls(cfg: &Server) -> Result<RustlsConfig, &'static str> {
    let chain = local_file(&cfg.certificate_file, false)?;
    let certs = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "certificate_invalid")?;
    let (leaf, intermediates) = certs.split_first().ok_or("certificate_missing")?;
    let name = ServerName::try_from(cfg.server_name.as_str()).map_err(|_| "name_invalid")?;
    let key = PrivateKeyDer::from_pem_slice(&local_file(&cfg.private_key_file, true)?)
        .map_err(|_| "private_key_invalid")?;
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(&local_file(&cfg.ca_file, false)?) {
        roots
            .add(ca.map_err(|_| "ca_invalid")?)
            .map_err(|_| "ca_invalid")?;
    }
    // Same explicitly selected backend as the M00 probes. Reassess the
    // service provider before deployment as part of the platform review.
    #[expect(deprecated, reason = "ring backend for the M01 platform matrix")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| "ca_invalid")?
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
        .map_err(|_| "certificate_untrusted")?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "tls_unavailable")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| "certificate_key_mismatch")?;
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
    let tls = tls(&cfg)?;
    let db = cfg.database.connect_as("psina_app")?;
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
    let handle = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(listener, tls)
        .map_err(|_| "listener_failed")?
        .handle(handle.clone())
        .http1_only();
    tokio::spawn(async move {
        shutdown(supervised).await;
        handle.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    println!("{}", serde_json::json!({"listening":addr}));
    server
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .map_err(|_| "serve_failed")
}
