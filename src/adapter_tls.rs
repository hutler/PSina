//! Dedicated adapter socket. Browser routes are never mounted on this listener.
use crate::adapter;
use axum::{
    Extension, Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use axum_server::{
    Handle,
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io,
    net::{SocketAddr, TcpListener},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tokio_postgres::Config;

struct Channel {
    fingerprint: String,
    _slot: OwnedSemaphorePermit,
}

#[derive(Clone)]
struct Authenticate {
    tls: RustlsAcceptor,
    slots: Arc<Semaphore>,
}

// Attach the authenticated leaf to this connection's service only. Neither
// forwarding headers nor fields in a request can select the certificate.
impl Accept<TcpStream, Router> for Authenticate {
    type Stream = <RustlsAcceptor as Accept<TcpStream, Router>>::Stream;
    type Service = Router;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Router)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: Router) -> Self::Future {
        let permit = self.slots.clone().try_acquire_owned();
        let handshake = self.tls.accept(stream, service);
        Box::pin(async move {
            let slot = permit.map_err(|_| io::ErrorKind::WouldBlock)?;
            let (stream, service) = handshake.await?;
            let (_, session) = stream.get_ref();
            if !matches!(
                session.handshake_kind(),
                Some(
                    rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest
                )
            ) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let leaf = session
                .peer_certificates()
                .and_then(|chain| chain.first())
                .ok_or(io::ErrorKind::PermissionDenied)?;
            let channel = Channel {
                fingerprint: format!("{:x}", Sha256::digest(leaf.as_ref())),
                _slot: slot,
            };
            Ok((stream, service.layer(Extension(Arc::new(channel)))))
        })
    }
}

pub struct Listener {
    pub addr: SocketAddr,
    socket: TcpListener,
    clock: Option<std::path::PathBuf>,
    config: RustlsConfig,
    db: Config,
}

impl Listener {
    pub fn bind(
        addr: SocketAddr,
        config: RustlsConfig,
        clock: Option<std::path::PathBuf>,
        db: Config,
    ) -> Result<Self, &'static str> {
        let socket = TcpListener::bind(addr).map_err(|_| "adapter_bind_failed")?;
        socket
            .set_nonblocking(true)
            .map_err(|_| "adapter_listener_failed")?;
        let addr = socket.local_addr().map_err(|_| "adapter_listener_failed")?;
        Ok(Self {
            addr,
            socket,
            config,
            clock,
            db,
        })
    }

    pub async fn serve(self, handle: Handle<SocketAddr>) -> io::Result<()> {
        let auth = Authenticate {
            tls: RustlsAcceptor::new(self.config).handshake_timeout(Duration::from_secs(5)),
            slots: Arc::new(Semaphore::new(32)),
        };
        let mut server = axum_server::from_tcp(self.socket)?
            .acceptor(auth)
            .handle(handle)
            .http1_only();
        // One request per authenticated connection, including on certificate rotation.
        server
            .http_builder()
            .http1()
            .keep_alive(false)
            .max_headers(40)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(5));
        let routes = Router::new()
            .route("/adapter/{installation}", any(handle_request))
            .route(
                "/adapter/{installation}/smelter.m10.v1",
                any(handle_request),
            )
            .fallback(|| async { denied() })
            .with_state(Arc::new(adapter::AdapterDb::new(self.db)));
        let routes = crate::clock::guard(routes, self.clock);
        server.serve(routes.into_make_service()).await
    }
}

fn denied() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error":"denied"})),
    )
        .into_response()
}

async fn handle_request(
    State(db): State<Arc<adapter::AdapterDb>>,
    Extension(channel): Extension<Arc<Channel>>,
    request: Request,
) -> Response {
    let work = async {
        let (parts, body) = request.into_parts();
        let path = parts.uri.path().strip_prefix("/adapter/").ok_or(())?;
        let extension = path.strip_suffix("/smelter.m10.v1");
        let id = extension.unwrap_or(path);
        let mut types = parts.headers.get_all(header::CONTENT_TYPE).iter();
        let content_type = types.next().ok_or(())?.to_str().map_err(|_| ())?;
        if parts.method != Method::POST
            || parts.uri.query().is_some()
            || !(1..=96).contains(&id.len())
            || !id.as_bytes()[0].is_ascii_alphanumeric()
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            || types.next().is_some()
            || parts.headers.contains_key(header::CONTENT_ENCODING)
            || !content_type
                .split(';')
                .next()
                .ok_or(())?
                .trim()
                .eq_ignore_ascii_case("application/json")
        {
            return Err(());
        }
        let bytes = to_bytes(body, 256 * 1024).await.map_err(|_| ())?;
        let value: Value = crate::proof::parse(&bytes)?;
        if !value.is_object() {
            return Err(());
        }
        if extension.is_some() {
            return adapter::smelter_m10(&db, id, &channel.fingerprint, value).await;
        }
        adapter::dispatch(&db, id, &channel.fingerprint, value).await
    };
    match timeout(Duration::from_secs(10), work).await {
        Ok(Ok(reply)) => ([(header::CACHE_CONTROL, "no-store")], Json(reply)).into_response(),
        _ => denied(),
    }
}
