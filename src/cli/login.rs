//! Native authorization code flow. The browser only sees the S256 challenge.
//! The URL handed to the browser is never written to stdout or stderr.
use super::{
    INVALID, NETWORK, PROFILE, Profile, REJECTED, Result, envelope, now, opaque, profile, random,
    receive,
};
use axum::{
    Router,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, sync::oneshot, time::timeout};
use url::form_urlencoded;
use zeroize::Zeroizing;

mod verify;

struct Listener {
    host: String,
    issuer: String,
    state: String,
    send: Mutex<Option<oneshot::Sender<String>>>,
}

impl Listener {
    fn accept(&self, headers: &HeaderMap, query: &str) -> bool {
        if headers.get("host").and_then(|h| h.to_str().ok()) != Some(&self.host)
            || headers.get_all("host").iter().count() != 1
            || query.len() > 4096
        {
            return false;
        }
        let mut code = None;
        let mut state = false;
        let mut issuer = false;
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            match name.as_ref() {
                "code" if code.is_none() && opaque(&value) => code = Some(value.into_owned()),
                "state" if !state && value == self.state => state = true,
                "iss" if !issuer && value == self.issuer => issuer = true,
                _ => return false,
            }
        }
        let Some(code) = code else { return false };
        state
            && issuer
            && self
                .send
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .is_some_and(|sender| sender.send(code).is_ok())
    }
}

async fn callback(
    State(listener): State<Arc<Listener>>,
    method: axum::http::Method,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> impl IntoResponse {
    let ok =
        method == axum::http::Method::GET && query.is_some_and(|q| listener.accept(&headers, &q));
    let (status, text) = if ok {
        (
            StatusCode::OK,
            "Ответ получен. Вернитесь в терминал для проверки результата.",
        )
    } else {
        (
            StatusCode::BAD_REQUEST,
            "Этот запрос не относится к текущему входу.",
        )
    };
    (
        status,
        [
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
            ("content-security-policy", "default-src 'none'"),
        ],
        text,
    )
}

fn browser(url: &str) -> Result<()> {
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("rundll32.exe");
        c.arg("url.dll,FileProtocolHandler");
        c
    };
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| NETWORK)?;
    Ok(())
}

struct BrowserFile<'a>(&'a Path);
impl Drop for BrowserFile<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

async fn authorize(
    profile: &Profile,
    file: Option<&Path>,
    nonce: &str,
    verifier: &str,
    fresh: bool,
) -> Result<(String, String)> {
    let socket = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| NETWORK)?;
    let host = socket.local_addr().map_err(|_| NETWORK)?.to_string();
    let redirect = format!("http://{host}/callback");
    let state = random()?;
    let challenge = BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()));
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", profile.client_id.as_str()),
            ("redirect_uri", &redirect),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", &state),
            ("nonce", nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
        ])
        .finish();
    let mut url = format!("{}/oidc/authorize?{query}", profile.issuer);
    if fresh {
        url.push_str("&prompt=login");
    }
    let (sender, receiver) = oneshot::channel();
    let router = Router::new()
        .route("/callback", get(callback))
        .with_state(Arc::new(Listener {
            host,
            issuer: profile.issuer.clone(),
            state,
            send: Mutex::new(Some(sender)),
        }));
    let _browser_file = if let Some(path) = file {
        if !path.is_absolute() {
            return Err(INVALID);
        }
        profile::write_new(path, url.as_bytes())?;
        Some(BrowserFile(path))
    } else {
        browser(&url)?;
        None
    };
    eprintln!("psina: open_browser");
    let (shutdown, stop) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(socket, router)
            .with_graceful_shutdown(async {
                let _ = stop.await;
            })
            .await
    });
    let outcome = timeout(Duration::from_secs(300), receiver).await;
    let _ = shutdown.send(());
    let _ = timeout(Duration::from_secs(2), task).await;
    let code = outcome.map_err(|_| REJECTED)?.map_err(|_| NETWORK)?;
    Ok((code, redirect))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tokens {
    access_token: String,
    token_type: String,
    id_token: String,
    scope: String,
    expires_in: u64,
}

pub(super) async fn start(profile: &Profile, file: Option<&Path>, fresh: bool) -> Result<Value> {
    if file.is_some_and(|path| path == profile.session_path()) {
        return Err(PROFILE);
    }
    verify::discover(profile).await?;
    let nonce = random()?;
    let verifier = Zeroizing::new(random()?);
    let (code, redirect) = authorize(profile, file, &nonce, &verifier, fresh).await?;
    let form = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", &redirect),
            ("client_id", &profile.client_id),
            ("code_verifier", verifier.as_str()),
        ])
        .finish();
    let request = profile
        .post("/oidc/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form);
    let (_, tokens): (_, Tokens) = receive(request, false).await?;
    if tokens.token_type != "Bearer"
        || !opaque(&tokens.access_token)
        || tokens.scope != "openid"
        || !(1..=300).contains(&tokens.expires_in)
    {
        return Err(REJECTED);
    }
    let (sub, expires) = verify::identity(profile, &tokens.id_token, &nonce).await?;
    let (_, info): (_, Value) = receive(
        profile
            .get("/oidc/userinfo")
            .bearer_auth(&tokens.access_token),
        false,
    )
    .await?;
    if info["sub"] != sub {
        return Err(REJECTED);
    }
    // A public native client may complete OIDC without being registered for
    // the human API. Verify the intended resource before storing the bearer.
    let account = super::api(profile.get("/api/v1/whoami"), &tokens.access_token).await?;
    if account["state"] != "ok" {
        return Ok(account);
    }
    if account["data"]["id"] != sub || now()? >= expires {
        return Err(REJECTED);
    }
    profile.save(tokens.access_token, expires.min(now()? + tokens.expires_in))?;
    Ok(envelope("ok", "authenticated", json!({"id":sub})))
}
