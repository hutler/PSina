//! Same-origin HTTPS interface. No command takes an actor from the request body.
use crate::{database, password};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use data_encoding::BASE64URL_NOPAD;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use tokio_postgres::{Client, Config, Transaction};

mod access;
mod api;
mod external;
mod factor;
pub(crate) mod recovery;
mod sessions;

#[derive(Debug)]
struct Denied;
impl From<tokio_postgres::Error> for Denied {
    fn from(_: tokio_postgres::Error) -> Self {
        Self
    }
}
impl From<()> for Denied {
    fn from(_: ()) -> Self {
        Self
    }
}
type Result<T> = std::result::Result<T, Denied>;
fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Denied) }
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| Denied)?;
    Ok(bytes)
}
fn token() -> Result<String> {
    Ok(BASE64URL_NOPAD.encode(&random::<32>()?))
}
fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}

pub async fn bootstrap(
    db: Config,
    studio: &str,
    login: &str,
) -> std::result::Result<(), &'static str> {
    let secret = token().map_err(|_| "entropy_unavailable")?;
    let client = database::open(&db)
        .await
        .map_err(|_| "console_unavailable")?;
    let issued: bool = client
        .query_one(
            "SELECT psina.bootstrap($1,$2,$3)",
            &[&studio, &login, &digest(&secret)],
        )
        .await
        .map_err(|_| "bootstrap_failed")?
        .get(0);
    if !issued {
        return Err("bootstrap_denied");
    }
    println!("{}", json!({"token":secret}));
    Ok(())
}
struct Service {
    external_dir: Option<std::path::PathBuf>,
    db: Config,
    key: [u8; 32],
    origin: String,
    slots: Semaphore,
}
struct Request {
    fields: Value,
    peer: String,
    headers: HeaderMap,
}
impl Request {
    fn field(&self, name: &str) -> Result<&str> {
        self.fields
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .ok_or(Denied)
    }
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
    fn cookie(&self) -> Option<&str> {
        self.header("cookie")
            .split(';')
            .find_map(|s| s.trim().strip_prefix("__Host-psina="))
    }
}
struct Reply(Value, Option<String>);
impl From<Value> for Reply {
    fn from(v: Value) -> Self {
        Self(v, None)
    }
}
pub fn routes(
    db: Config,
    key: [u8; 32],
    host: String,
    external_dir: Option<std::path::PathBuf>,
) -> Router {
    use axum::routing::get;
    Router::new()
        .route("/api/v1/openapi.json",get(||async {([("content-type","application/json"),("x-content-type-options","nosniff")],include_str!("../schemas/v1/openapi.json"))}))
        .route("/api/{*route}",axum::routing::any(api::handle))
        .route("/account",get(||async {([
            ("content-security-policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"),
            ("cache-control","no-store"),("x-content-type-options","nosniff")
        ],axum::response::Html(include_str!("../web/account.html")))}))
        .route("/account.js",get(||async {([("content-type","text/javascript; charset=utf-8"),("cache-control","no-store")],include_str!("../web/account.js"))}))
        .route("/account.css",get(||async {([("content-type","text/css; charset=utf-8"),("cache-control","no-store")],include_str!("../web/account.css"))}))
        .route("/portal.js",get(||async {([("content-type","text/javascript; charset=utf-8"),("cache-control","no-store")],include_str!("../web/portal.js"))}))
        .route("/portal.css",get(||async {([("content-type","text/css; charset=utf-8"),("cache-control","no-store")],include_str!("../web/portal.css"))}))
        .route("/external/callback/{provider}",get(external::callback))
        .route("/auth/{action}", post(handle))
        .layer(DefaultBodyLimit::max(65536))
        .with_state(Arc::new(Service {
            db,
            key, external_dir,
            origin: format!("https://{host}"),
            slots: Semaphore::new(12),
        }))
}
async fn handle(
    State(service): State<Arc<Service>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(action): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let work = async {
        let _slot = service.slots.try_acquire().map_err(|_| Denied)?;
        require(action == "access" || bytes.len() <= 8192)?;
        let req = Request {
            headers,
            peer: peer.ip().to_string(),
            fields: if action == "machine" {
                crate::proof::parse(&bytes).map_err(|_| Denied)?
            } else {
                serde_json::from_slice(&bytes).map_err(|_| Denied)?
            },
        };
        require(
            req.header("origin") == service.origin
                && req.header("x-psina") == "1"
                && req.header("content-type").split(';').next() == Some("application/json"),
        )?;
        service.execute(&action, &req).await
    };
    let mut response = match tokio::time::timeout(Duration::from_secs(30), work).await {
        Ok(Ok(Reply(body, cookie))) => {
            let mut r = Json(body).into_response();
            if let Some(value) = cookie {
                let line = if action == "external-start" {
                    format!(
                        "__Host-psina-flow={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300"
                    )
                } else {
                    let max = if value.is_empty() { 0 } else { 28800 };
                    format!(
                        "__Host-psina={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max}"
                    )
                };
                r.headers_mut()
                    .insert("set-cookie", line.parse().expect("generated cookie"));
            }
            r
        }
        _ => (StatusCode::FORBIDDEN, Json(json!({"error":"denied"}))).into_response(),
    };
    response
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    response
}

async fn event(tx: &Transaction<'_>, actor: &str, action: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO psina.auth_events(actor_id,action) VALUES ($1,$2)",
        &[&actor, &action],
    )
    .await?;
    Ok(())
}
async fn reserve(client: &Client, login: &str, r: &Request) -> Result<()> {
    require(
        client
            .query_one("SELECT psina.try_login($1,$2)", &[&login, &r.peer])
            .await?
            .get(0),
    )
}
async fn success(tx: &Transaction<'_>, login: &str, r: &Request) -> Result<()> {
    tx.query_one("SELECT psina.login_ok($1,$2)", &[&login, &r.peer])
        .await?;
    Ok(())
}
impl Service {
    async fn execute(&self, action: &str, r: &Request) -> Result<Reply> {
        if action == "setup" {
            return self.setup(r);
        }
        let mut db = database::open(&self.db).await?;
        match action {
            "activate" | "recover" | "emergency-enroll" => self.activate(&mut db, r, action).await,
            "external-list" | "external-start" | "external-review" | "external-finish" => {
                self.external(&mut db, r, action).await
            }
            "login" => self.login(&mut db, r).await,
            "emergency" => self.emergency(&mut db, r).await,
            _ => self.authenticated(&mut db, r, action).await,
        }
    }

    async fn activate(&self, db: &mut Client, r: &Request, action: &str) -> Result<Reply> {
        let studio = r.field("studio")?;
        let login = r.field("login")?;
        let proof = digest(r.field("token")?);
        let (seed, step) = self.confirm_seed(r)?;
        // Check a random capability before admitting expensive password work.
        // Redemption still rechecks scope, expiry and single use under lock.
        require(
            db.query_one("SELECT psina.live_ticket($1,$2)", &[&action, &proof])
                .await?
                .get(0),
        )?;
        let phc = password::hash(r.field("password")?.into()).await?;
        let tx = db.transaction().await?;
        if action == "emergency-enroll" {
            self.enroll_emergency(&tx, &proof, &phc, seed, step).await?;
            tx.commit().await?;
            return Ok(json!({"enrolled":true}).into());
        }
        let sql = if action == "activate" {
            "SELECT psina.activate($1,$2,$3,$4)"
        } else {
            "SELECT psina.recover($1,$2,$3,$4)"
        };
        let id = tx
            .query_one(sql, &[&studio, &login, &proof, &phc])
            .await?
            .get::<_, Option<String>>(0);
        let Some(id) = id else {
            tx.commit().await?;
            return Err(Denied);
        };
        if action == "recover" {
            tx.batch_execute("SELECT pg_advisory_xact_lock_shared(1347635534,4)")
                .await?;
            require(
                tx.query_one("SELECT psina.method_allowed($1,'local',true)", &[&id])
                    .await?
                    .get(0),
            )?;
        }
        let codes = self.replace_factor(&tx, &id, seed, step).await?;
        tx.commit().await?;
        Ok(json!({"codes":codes}).into())
    }
    async fn login(&self, db: &mut Client, r: &Request) -> Result<Reply> {
        let login = r.field("login")?;
        require(login != "!node")?;
        reserve(db, login, r).await?;
        let row = db
            .query_opt(
                "SELECT principal_id,password_hash FROM psina.local_accounts WHERE login=$1",
                &[&login],
            )
            .await?;
        let phc = row.as_ref().map(|x| x.get::<_, String>(1));
        let upgrade = password::verify(r.field("password")?.into(), phc.clone()).await?;
        let id: String = row.ok_or(Denied)?.get(0);
        let tx = db.transaction().await?;
        let locked=tx.query_one("SELECT password_hash,psina.live_epoch(principal_id) FROM psina.local_accounts WHERE principal_id=$1 FOR UPDATE",&[&id]).await?;
        require(Some(locked.get::<_, String>(0)) == phc)?;
        let epoch = locked.get::<_, Option<i64>>(1).ok_or(Denied)?;
        self.consume(&tx, &id, r.field("code")?, true).await?;
        if let Some(hash) = upgrade {
            tx.execute(
                "UPDATE psina.local_accounts SET password_hash=$2 WHERE principal_id=$1",
                &[&id, &hash],
            )
            .await?;
        }
        success(&tx, login, r).await?;
        let reply = sessions::issue(&tx, r, &id, epoch, None).await?;
        event(&tx, &id, "login").await?;
        tx.commit().await?;
        Ok(reply)
    }
}
