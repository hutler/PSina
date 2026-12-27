//! Closed registration, one configured issuer and the Authorization Code profile.
use crate::database;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio_postgres::{Client, Config};
use url::{Url, form_urlencoded};

mod flow;
mod keys;
mod logout;

struct Issuer {
    db: Config,
    dir: PathBuf,
    origin: String,
    http: reqwest::Client,
}
#[derive(Debug)]
struct Error(&'static str);

impl From<tokio_postgres::Error> for Error {
    fn from(_: tokio_postgres::Error) -> Self {
        Self("server_error")
    }
}
impl From<()> for Error {
    fn from(_: ()) -> Self {
        Self("server_error")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self.0 {
            "server_error" => StatusCode::SERVICE_UNAVAILABLE,
            "access_denied" => StatusCode::FORBIDDEN,
            "invalid_client" | "invalid_token" => StatusCode::UNAUTHORIZED,
            _ => StatusCode::BAD_REQUEST,
        };
        let mut r = (status, Json(json!({"error":self.0}))).into_response();
        if self.0 == "invalid_client" {
            r.headers_mut()
                .insert("www-authenticate", "Basic realm=\"PSina\"".parse().unwrap());
        }
        if self.0 == "invalid_token" {
            r.headers_mut().insert(
                "www-authenticate",
                "Bearer error=\"invalid_token\"".parse().unwrap(),
            );
        }
        r
    }
}
type Outcome<T> = Result<T, Error>;
fn now() -> Outcome<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error("server_error"))?
        .as_secs() as i64)
}
fn opaque() -> Outcome<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error("server_error"))?;
    Ok(BASE64URL_NOPAD.encode(&bytes))
}
fn hash(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}

fn https_uri(input: &str) -> Option<Url> {
    let uri = Url::parse(input).ok()?;
    (uri.scheme() == "https"
        && uri.host_str().is_some()
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.query().is_none()
        && uri.fragment().is_none()
        && !input.contains('*')
        && uri.as_str() == input
        && input.len() <= 1024)
        .then_some(uri)
}
pub async fn console(db: &Config, mode: &str, args: &[&str]) -> Result<Value, &'static str> {
    if mode == "oidc-key" {
        return match args {
            [dir, action, rest @ ..] if rest.len() <= 1 => {
                keys::manage(db, Path::new(dir), action, rest.first().copied()).await
            }
            _ => Err("invalid_key_command"),
        };
    }
    let mut client = database::open(db)
        .await
        .map_err(|_| "database_unavailable")?;
    if mode == "oidc-status" && args.is_empty() {
        return logout::status(&client)
            .await
            .map_err(|_| "status_unavailable");
    }
    if mode != "oidc-client" {
        return Err("invalid_command");
    }
    let (kind, redirect, back, secret) = match args {
        ["native" | "cli", "http://127.0.0.1/callback"] => ("native", args[1], None, None),
        ["web" | "workspace", redirect, logout] => {
            let callback = https_uri(redirect).ok_or("invalid_callback")?;
            let back = https_uri(logout).ok_or("invalid_logout_uri")?;
            if callback.origin() != back.origin() || callback == back {
                return Err("invalid_logout_uri");
            }
            if args[0] == "workspace"
                && (callback.path() != "/callback" || back.path() != "/backchannel")
            {
                return Err("invalid_workspace_uri");
            }
            (
                "web",
                *redirect,
                Some(*logout),
                Some(opaque().map_err(|_| "entropy_unavailable")?),
            )
        }
        ["disable", id] => {
            let n = client
                .execute(
                    "UPDATE psina.oidc_clients SET enabled=false WHERE client_id=$1 AND enabled",
                    &[id],
                )
                .await
                .map_err(|_| "disable_failed")?;
            if n != 1 {
                return Err("unknown_client");
            }
            return Ok(json!({"disabled":true}));
        }
        _ => return Err("invalid_client_registration"),
    };
    let id = opaque().map_err(|_| "entropy_unavailable")?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| "registration_failed")?;
    tx.execute(
        "INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash,logout_uri)
        VALUES($1,$2,$3,$4,$5)",
        &[&id, &kind, &redirect, &secret.as_deref().map(hash), &back],
    )
    .await
    .map_err(|_| "registration_failed")?;
    if args[0] == "workspace" {
        tx.execute(
            "INSERT INTO psina.workspace_clients(client_id) VALUES($1)",
            &[&id],
        )
        .await
        .map_err(|_| "registration_failed")?;
    } else if args[0] == "cli" {
        tx.execute(
            "INSERT INTO psina.api_clients(client_id) VALUES($1)",
            &[&id],
        )
        .await
        .map_err(|_| "registration_failed")?;
    }
    tx.execute(
        "INSERT INTO psina.auth_events(action,reason) VALUES ('oidc_register',$1)",
        &[&args[0]],
    )
    .await
    .map_err(|_| "registration_failed")?;
    tx.commit()
        .await
        .map_err(|_| "registration_commit_unknown")?;
    let mut info = json!({"client_id":id});
    if let Some(value) = secret {
        info["client_secret"] = json!(value)
    }
    Ok(info)
}

async fn discovery(State(op): State<Arc<Issuer>>) -> Json<Value> {
    let origin = &op.origin;
    Json(json!({
        "issuer":origin,"authorization_endpoint":format!("{origin}/oidc/authorize"),
        "token_endpoint":format!("{origin}/oidc/token"),"jwks_uri":format!("{origin}/oidc/jwks"),
        "userinfo_endpoint":format!("{origin}/oidc/userinfo"),"revocation_endpoint":format!("{origin}/oidc/revoke"),
        "response_types_supported":["code"],"response_modes_supported":["query"],
        "grant_types_supported":["authorization_code"],"subject_types_supported":["public"],
        "token_endpoint_auth_methods_supported":["client_secret_basic","none"],
        "id_token_signing_alg_values_supported":["EdDSA"],"code_challenge_methods_supported":["S256"],
        "scopes_supported":["openid"],"acr_values_supported":["urn:psina:mfa"],
        "authorization_response_iss_parameter_supported":true,
        "backchannel_logout_supported":true,"backchannel_logout_session_supported":true,
        "request_parameter_supported":false,"request_uri_parameter_supported":false
    }))
}
async fn jwks(State(op): State<Arc<Issuer>>) -> Outcome<Json<Value>> {
    let db = database::open(&op.db).await?;
    Ok(Json(keys::jwks(&db).await?))
}
pub async fn ready(db: &Config, dir: &Path) -> bool {
    match database::open(db).await {
        Ok(client) => keys::available(&client, dir).await,
        Err(_) => false,
    }
}
pub fn routes(db: Config, dir: PathBuf, origin: String, ca: &[u8]) -> Result<Router, &'static str> {
    if !dir.is_absolute()
        || Url::parse(&origin)
            .map(|u| u.origin().ascii_serialization())
            .ok()
            .as_ref()
            != Some(&origin)
    {
        return Err("invalid_oidc_configuration");
    }
    let mut http = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3));
    for cert in reqwest::Certificate::from_pem_bundle(ca).map_err(|_| "invalid_ca")? {
        http = http.add_root_certificate(cert);
    }
    let op = Arc::new(Issuer {
        db,
        dir,
        origin,
        http: http.build().map_err(|_| "logout_client_unavailable")?,
    });
    tokio::spawn(logout::deliver(op.clone()));
    Ok(Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oidc/jwks", get(jwks))
        .route("/oidc/authorize", get(flow::authorize))
        .route("/oidc/continue", get(flow::resume))
        .route(
            "/oidc/resume.js",
            get(|| async {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    "location.replace('/oidc/continue'+location.search);",
                )
            }),
        )
        .route("/oidc/token", post(flow::token))
        .route("/oidc/userinfo", get(flow::userinfo))
        .route("/oidc/revoke", post(flow::revoke))
        .layer(DefaultBodyLimit::max(8192))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                let h = response.headers_mut();
                h.insert("cache-control", "no-store".parse().unwrap());
                h.insert("pragma", "no-cache".parse().unwrap());
                h.insert("referrer-policy", "no-referrer".parse().unwrap());
                h.insert("x-content-type-options", "nosniff".parse().unwrap());
                response
            },
        ))
        .with_state(op))
}
