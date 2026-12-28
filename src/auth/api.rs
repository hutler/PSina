//! Human v1 surface. Trusted channel + current session determine the actor.
//! Only known catalogued paths and explicitly typed bodies reach PostgreSQL.
use super::*;
use axum::http::{Method, Uri};
use serde::Deserialize;
use std::{collections::BTreeMap, sync::LazyLock};

const SPEC: &str = include_str!("../../schemas/v1/operations.json");
#[derive(Deserialize)]
struct Catalog {
    http: Vec<Operation>,
}
#[derive(Deserialize)]
struct Operation {
    path: String,
    method: String,
    #[serde(default)]
    list: bool,
    #[serde(default)]
    fields: BTreeMap<String, String>,
}
static ROUTES: LazyLock<Vec<Operation>> = LazyLock::new(|| {
    serde_json::from_str::<Catalog>(SPEC)
        .expect("HTTP catalog")
        .http
});
type Api<T> = std::result::Result<T, &'static str>;

fn valid_id(id: &str) -> bool {
    (1..=96).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}
fn request_id() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    raw[6] = (raw[6] & 0xf) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    let s = data_encoding::HEXLOWER.encode(&raw);
    format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    )
}
fn valid(t: &str, v: &Value) -> bool {
    let s = v.as_str().unwrap_or_default();
    let number = v.as_u64().unwrap_or(u64::MAX);
    match t {
        "id" => valid_id(s),
        "uuid" => uuid(s),
        "revision" => number <= 9007199254740991,
        "version" => (1..=9007199254740991).contains(&number),
        "time" => {
            s.len() <= 27
                && s.ends_with('Z')
                && s.contains('T')
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b"T-:.Z".contains(&b))
        }
        "text" => !s.trim().is_empty() && s.len() <= 512 && !s.chars().any(char::is_control),
        "hash" => {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }
        "yes" => v == true,
        "stage" => matches!(s, "lead" | "owner"),
        "audience" => matches!(s, "team" | "leads"),
        "extension_state" => matches!(s, "verified" | "active" | "paused" | "disabled"),
        "permissions" => v
            .as_array()
            .is_some_and(|a| a.len() <= 64 && a.iter().all(|op| valid("text", op))),
        "targets" => v.as_array().is_some_and(|a| {
            a.len() <= 64
                && a.iter().all(|item| {
                    item.as_object()
                        .is_some_and(|m| m.len() == 4 && m.contains_key("local_role"))
                        && ["object_type", "operation", "object_id"]
                            .iter()
                            .all(|k| valid("text", &item[*k]))
                        && (item["local_role"].is_null() || valid("text", &item["local_role"]))
                })
        }),
        "array" => v
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.len() <= 64 && a.iter().all(Value::is_object)),
        "layout" => v
            .as_array()
            .is_some_and(|a| a.len() <= 512 && a.iter().all(|v| valid("id", v))),
        "ids" => v
            .as_array()
            .is_some_and(|a| a.len() <= 32 && a.iter().all(|v| valid("id", v))),
        _ => false,
    }
}
struct Call {
    op: String,
    body: Value,
    page: Option<(usize, usize)>,
}
fn parse(uri: &Uri, method: &Method, bytes: &[u8]) -> Api<Call> {
    let bad = "invalid_request";
    let path = uri
        .path()
        .strip_prefix("/api/v1/")
        .ok_or("version_unsupported")?;
    let prefix = if path.starts_with("workspace/extensions/") {
        "workspace/"
    } else {
        ""
    };
    let path = &path[prefix.len()..];
    let (path, id) = match path.split_once('/') {
        Some(("extensions", rest)) if rest.starts_with("installations/") => {
            let (id, action) = rest["installations/".len()..].split_once('/').ok_or(bad)?;
            if !valid_id(id) || *method != Method::POST {
                return Err(bad);
            }
            (
                format!("{prefix}extensions/installations/{{id}}/{action}"),
                Some(id),
            )
        }
        Some((resource, id))
            if matches!(resource, "grants" | "requests" | "status")
                && *method == Method::GET
                && uuid(id) =>
        {
            (format!("{resource}/{{id}}"), Some(id))
        }
        _ => (format!("{prefix}{path}"), None),
    };
    let route = ROUTES
        .iter()
        .find(|r| r.path == path && r.method.eq_ignore_ascii_case(method.as_str()))
        .ok_or(bad)?;
    let mut body = json!({});
    let mut page = None;
    let mut op = path;
    if *method == Method::GET && matches!(op.as_str(), "workspace" | "workspace/management") {
        if !bytes.is_empty() {
            return Err(bad);
        }
        if let Some(q) = uri.query() {
            let project = q
                .strip_prefix("project=")
                .filter(|p| valid_id(p))
                .ok_or(bad)?;
            body["project"] = json!(project);
        } else if op == "workspace/management" {
            return Err(bad);
        }
    } else if *method == Method::GET {
        if !bytes.is_empty()
            || (!route.list && uri.query().is_some())
            || (id.is_none() && op.contains('{'))
        {
            return Err(bad);
        }
        if let Some(id) = id {
            op = op.replace("{id}", "get");
            body["id"] = json!(id);
        }
        if route.list {
            let mut query = BTreeMap::new();
            for (k, v) in url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()) {
                if !matches!(&*k, "project" | "subject" | "search" | "limit" | "offset")
                    || v.trim().is_empty()
                    || v.len() > 128
                    || v.chars().any(char::is_control)
                    || query.insert(k, v).is_some()
                {
                    return Err(bad);
                }
            }
            let mut page_number = |name: &str, default: usize, max: usize| -> Api<usize> {
                let Some(v) = query.remove(name) else {
                    return Ok(default);
                };
                if !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad);
                }
                v.parse::<usize>().ok().filter(|n| *n <= max).ok_or(bad)
            };
            let limit = page_number("limit", 50, 100)?;
            if limit == 0 {
                return Err(bad);
            }
            page = Some((page_number("offset", 0, 2147483647)?, limit));
            for (k, v) in query {
                if k != "search" && !valid_id(&v) {
                    return Err(bad);
                }
                body[&*k] = json!(v);
            }
        }
    } else {
        if uri.query().is_some() {
            return Err(bad);
        }
        body = crate::proof::parse(bytes).map_err(|_| bad)?;
        if let Some(version) = body.get("schema_version") {
            if version.as_u64() != Some(1) {
                return Err("version_unsupported");
            }
            body.as_object_mut().ok_or(bad)?.remove("schema_version");
        }
        if body.as_object().ok_or(bad)?.len() != route.fields.len()
            || !route.fields.iter().all(|(k, t)| valid(t, &body[k]))
        {
            return Err(bad);
        }
        if let Some(id) = id {
            body["installation"] = json!(id);
        }
    }
    Ok(Call { op, body, page })
}

fn error(code: &str, id: &str) -> (StatusCode, Value) {
    let (status, state) = match code {
        "unauthenticated" => (401, "unauthenticated"),
        "stale_version" | "idempotency_mismatch" => (409, "conflict"),
        "invalid_request" | "version_unsupported" => (400, "invalid"),
        "limited" => (429, "limited"),
        "unavailable" => (503, "unavailable"),
        _ => (403, "denied"),
    };
    (
        StatusCode::from_u16(status).unwrap(),
        json!({"schema_version":1,"request_id":id,"state":state,"reason":code,"data":{}}),
    )
}
fn credentials(
    service: &Service,
    headers: HeaderMap,
    method: &Method,
) -> Api<(Vec<u8>, Option<Vec<u8>>)> {
    for name in [
        "origin",
        "cookie",
        "x-csrf",
        "x-psina",
        "authorization",
        "content-type",
    ] {
        if headers.get_all(name).iter().count() > 1 {
            return Err("denied");
        }
    }
    let req = Request {
        headers,
        peer: String::new(),
        fields: Value::Null,
    };
    if matches!(*method, Method::POST | Method::PUT)
        && req.header("content-type").split(';').next() != Some("application/json")
    {
        return Err("invalid_request");
    }
    if req.headers.contains_key("authorization") {
        if req.headers.contains_key("cookie") || req.headers.contains_key("origin") {
            return Err("denied");
        }
        let token = req
            .header("authorization")
            .strip_prefix("Bearer ")
            .filter(|s| s.len() == 43)
            .ok_or("unauthenticated")?;
        return Ok((digest(token), None));
    }
    let cookie = req.cookie().ok_or("unauthenticated")?;
    if req.header("x-psina") != "1"
        || req.header("x-csrf").is_empty()
        || ((*method != Method::GET || req.headers.contains_key("origin"))
            && req.header("origin") != service.origin)
    {
        return Err("denied");
    }
    Ok((digest(cookie), Some(digest(req.header("x-csrf")))))
}
async fn run(
    service: &Service,
    uri: &Uri,
    method: &Method,
    headers: HeaderMap,
    bytes: &[u8],
    id: &str,
) -> Api<(StatusCode, Value)> {
    let _slot = service.slots.try_acquire().map_err(|_| "limited")?;
    let call = parse(uri, method, bytes)?;
    let (credential, csrf) = credentials(service, headers, method)?;
    let db = database::open(&service.db)
        .await
        .map_err(|_| "unavailable")?;
    let row = if call.op == "workspace" || call.op.starts_with("workspace/") {
        if csrf.is_some() {
            return Err("denied");
        }
        let (sql, op) = if call.op.starts_with("workspace/extensions/") {
            (
                "SELECT psina.workspace_extension($1,$2,$3::text::jsonb,$4)::text",
                &call.op["workspace/".len()..],
            )
        } else {
            (
                "SELECT psina.workspace_call($1,$2,$3::text::jsonb,$4)::text",
                call.op.as_str(),
            )
        };
        db.query_one(sql, &[&credential, &op, &call.body.to_string(), &id])
            .await
    } else {
        db.query_one(
            if call.op.starts_with("extensions/") {
                "SELECT psina.extension_call($1,$2,$3,$4::text::jsonb,$5)::text"
            } else {
                "SELECT psina.api_call($1,$2,$3,$4::text::jsonb,$5)::text"
            },
            &[&credential, &csrf, &call.op, &call.body.to_string(), &id],
        )
        .await
    }
    .map_err(|_| "unavailable")?;
    let reply: Value = serde_json::from_str(row.get(0)).map_err(|_| "unavailable")?;
    if let Some(reason) = reply["error"].as_str() {
        return Ok(error(reason, id));
    }
    let mut data = reply["data"].clone();
    if let Some((offset, limit)) = call.page {
        let items = data.as_array().ok_or("unavailable")?;
        let next = offset + limit;
        data = json!({"items":items.get(offset..).unwrap_or_default().iter().take(limit).collect::<Vec<_>>(),
            "next_offset":(next<items.len()).then_some(next)});
    }
    let op = reply["operation"].as_str().ok_or("unavailable")?;
    let pending = |v: &Value| {
        matches!(
            v["status"].as_str(),
            Some("draft" | "review" | "applying" | "revoking" | "unknown")
        )
    };
    let waiting = data["pending"] == true
        || op.starts_with("requests/")
            && op != "requests/preview"
            && (pending(&data)
                || data["requests"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(pending)));
    let (state, status) = if waiting {
        ("pending", StatusCode::ACCEPTED)
    } else {
        ("ok", StatusCode::OK)
    };
    Ok((
        status,
        json!({"schema_version":1,"request_id":reply["request_id"],"state":state,
        "reason":if waiting {"awaiting_decision"} else {"ok"},"data":data}),
    ))
}
pub(super) async fn handle(
    State(service): State<Arc<Service>>,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Response {
    let id = request_id();
    let work = async {
        let bytes = axum::body::to_bytes(request.into_body(), 65536)
            .await
            .map_err(|_| "invalid_request")?;
        run(&service, &uri, &method, headers, &bytes, &id).await
    };
    let (code, body) = tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .unwrap_or(Err("unavailable"))
        .unwrap_or_else(|e| error(e, &id));
    (
        code,
        [
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ],
        Json(body),
    )
        .into_response()
}
