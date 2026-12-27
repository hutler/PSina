//! User commands. Operational server commands remain in main.rs.
use data_encoding::BASE64URL_NOPAD;
use rand_core::{OsRng, RngCore};
use reqwest::{RequestBuilder, header::CONTENT_TYPE};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    io::{IsTerminal, Read},
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

mod login;
mod profile;
use profile::Profile;

type Result<T> = std::result::Result<T, Failure>;
#[derive(Clone, Copy, Debug)]
struct Failure(&'static str, &'static str);
const INVALID: Failure = Failure("invalid", "invalid_arguments");
const PROFILE: Failure = Failure("invalid", "invalid_profile");
const NO_LOGIN: Failure = Failure("unauthenticated", "login_required");
const REJECTED: Failure = Failure("denied", "login_denied");
const NETWORK: Failure = Failure("unavailable", "connection_failed");
const RESPONSE: Failure = Failure("unavailable", "invalid_response");

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| NETWORK)
}

fn random() -> Result<String> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| NETWORK)?;
    Ok(BASE64URL_NOPAD.encode(&bytes))
}

fn id() -> String {
    let mut bytes = [0; 16];
    if OsRng.try_fill_bytes(&mut bytes).is_err() {
        return "00000000-0000-0000-0000-000000000000".into();
    }
    bytes[6] = 0x40 | (bytes[6] & 15);
    bytes[8] = 0x80 | (bytes[8] & 63);
    let s = data_encoding::HEXLOWER.encode(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    )
}

fn opaque(value: &str) -> bool {
    value.len() == 43
        && BASE64URL_NOPAD
            .decode(value.as_bytes())
            .is_ok_and(|b| b.len() == 32)
}

fn envelope(state: &str, reason: &str, data: Value) -> Value {
    json!({"schema_version":1,"request_id":id(),"state":state,"reason":reason,"data":data})
}

fn exit(state: &str) -> Option<u8> {
    Some(match state {
        "ok" => 0,
        "invalid" => 2,
        "unauthenticated" => 3,
        "denied" => 4,
        "conflict" => 5,
        "unavailable" => 6,
        "pending" => 7,
        "limited" => 8,
        _ => return None,
    })
}

pub async fn run(args: &[OsString]) -> Option<ExitCode> {
    let command = args.first()?.to_str()?;
    if !matches!(
        command,
        "login"
            | "whoami"
            | "doctor"
            | "extension"
            | "plan"
            | "apply"
            | "approve"
            | "deny"
            | "status"
            | "revoke"
            | "list"
    ) {
        return None;
    }
    let output = match execute(command, &args[1..]).await {
        Ok(value) => value,
        Err(Failure(state, reason)) => envelope(state, reason, json!({})),
    };
    println!("{output}");
    Some(ExitCode::from(
        output["state"].as_str().and_then(exit).unwrap_or(6),
    ))
}

async fn execute(command: &str, args: &[OsString]) -> Result<Value> {
    let [flag, file, params @ ..] = args else {
        return Err(PROFILE);
    };
    if flag != "--profile" {
        return Err(PROFILE);
    }
    let profile = Profile::open(Path::new(file))?;
    let tail: Vec<_> = params
        .iter()
        .map(|arg| arg.to_str().ok_or(INVALID))
        .collect::<Result<_>>()?;
    let path = match (command, tail.as_slice()) {
        ("doctor", []) => {
            eprintln!("psina: checking_server");
            let (_, ready): (_, Value) = receive(profile.get("/readyz"), false).await?;
            if ready["ready"] != true {
                return Err(NETWORK);
            }
            return Ok(envelope("ok", "ready", json!({"ready":true})));
        }
        ("login", options) => {
            let fresh = options.starts_with(&["--fresh"]);
            let browser = match &options[usize::from(fresh)..] {
                [] => None,
                ["--browser-file", path] if Path::new(path).is_absolute() => Some(Path::new(path)),
                _ => return Err(INVALID),
            };
            return login::start(&profile, browser, fresh).await;
        }
        ("whoami", []) => "whoami".to_owned(),
        ("extension", [resource @ ("types" | "installations")]) => format!("extensions/{resource}"),
        ("extension", [action @ ("plan" | "apply" | "status"), inst]) if identifier(inst) => {
            format!("extensions/installations/{inst}/{action}")
        }
        ("list", [resource, paging @ ..])
            if matches!(
                *resource,
                "people"
                    | "projects"
                    | "profiles"
                    | "teams"
                    | "requests"
                    | "installations"
                    | "links"
                    | "rights"
                    | "sessions"
                    | "grants"
                    | "audit"
                    | "executors"
            ) =>
        {
            match paging {
                [] => (*resource).to_owned(),
                [limit, offset] => {
                    let limit: u32 = limit.parse().map_err(|_| INVALID)?;
                    let offset: u32 = offset.parse().map_err(|_| INVALID)?;
                    if limit == 0 {
                        return Err(INVALID);
                    }
                    format!("{resource}?limit={limit}&offset={offset}")
                }
                _ => return Err(INVALID),
            }
        }
        ("plan", []) => "requests/preview".to_owned(),
        ("apply", []) => "requests/apply".to_owned(),
        ("deny", []) => "requests/deny".to_owned(),
        ("approve", []) => "requests/approve".to_owned(),
        ("revoke", []) => "requests/revoke".to_owned(),
        ("revoke", ["grant"]) => "grants/revoke".to_owned(),
        ("status", [kind, key]) if identifier(key) => {
            let resource = match *kind {
                "request" => "requests",
                "result" => "status",
                "grant" => "grants",
                _ => return Err(INVALID),
            };
            format!("{resource}/{key}")
        }
        _ => return Err(INVALID),
    };
    let token = profile.read_token()?;
    let route = format!("/api/v1/{path}");
    let request = match command {
        "whoami" | "status" | "list" => profile.get(&route),
        "extension" if path.ends_with("/status") => profile
            .post(&route)
            .header(CONTENT_TYPE, "application/json")
            .body("{}"),
        _ => profile
            .post(&route)
            .header(CONTENT_TYPE, "application/json")
            .body(input()?),
    };
    eprintln!("psina: {command}");
    api(request, token.as_str()).await
}

async fn api(request: RequestBuilder, token: &str) -> Result<Value> {
    let (status, result): (_, Value) = receive(request.bearer_auth(token), true).await?;
    if result["schema_version"] != 1
        || !result["request_id"].as_str().is_some_and(identifier)
        || !result["reason"].is_string()
        || !result["data"].is_object()
        || !result["state"]
            .as_str()
            .is_some_and(|s| compatible(status, s))
        || sensitive(&result)
    {
        return Err(RESPONSE);
    }
    Ok(result)
}

fn compatible(status: u16, state: &str) -> bool {
    matches!(
        (status, state),
        (200 | 201, "ok")
            | (202, "pending")
            | (400 | 422, "invalid")
            | (401, "unauthenticated")
            | (403 | 404, "denied")
            | (409, "conflict")
            | (429, "limited")
            | (500..=599, "unavailable")
    )
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn sensitive(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().any(sensitive),
        Value::Object(map) => map.iter().any(|(key, value)| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "password"
                    | "password_hash"
                    | "token"
                    | "access_token"
                    | "id_token"
                    | "refresh_token"
                    | "authorization"
                    | "cookie"
                    | "secret"
                    | "private_key"
                    | "client_secret"
                    | "csrf"
                    | "seed"
                    | "codes"
            ) || sensitive(value)
        }),
        _ => false,
    }
}

fn input() -> Result<Vec<u8>> {
    const LIMIT: u64 = 256 * 1024;
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(INVALID);
    }
    let mut bytes = vec![];
    stdin
        .lock()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.len() as u64 > LIMIT {
        return Err(INVALID);
    }
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    if !body.is_object() || sensitive(&body) {
        return Err(INVALID);
    }
    Ok(bytes)
}

// Limit untrusted JSON and never expose remote error bodies or request URLs.
async fn receive<T: DeserializeOwned>(request: RequestBuilder, api: bool) -> Result<(u16, T)> {
    let mut response = request
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|_| NETWORK)?;
    let status = response.status().as_u16();
    if !api && status != 200 {
        return Err(if (400..=499).contains(&status) {
            REJECTED
        } else {
            NETWORK
        });
    }
    if response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(RESPONSE);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| NETWORK)? {
        if chunk.len() > 4 * 1024 * 1024 - bytes.len() {
            return Err(RESPONSE);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((
        status,
        serde_json::from_slice(&bytes).map_err(|_| RESPONSE)?,
    ))
}
