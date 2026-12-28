use super::*;
use axum::response::{Html, Redirect};

const BAD: Error = Error("invalid_request");
const GRANT: Error = Error("invalid_grant");
const CLIENT: Error = Error("invalid_client");
type Params = HashMap<String, String>;
fn parse(raw: &[u8], allowed: &[&str]) -> Outcome<Params> {
    if raw.len() > 6144 || !raw.is_ascii() {
        return Err(BAD);
    }
    let mut params = Params::new();
    for (name, value) in form_urlencoded::parse(raw) {
        if !allowed.contains(&name.as_ref())
            || value.is_empty()
            || !value.is_ascii()
            || value.bytes().any(|b| b.is_ascii_control())
            || params
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(BAD);
        }
    }
    Ok(params)
}
fn param<'a>(p: &'a Params, name: &str) -> Outcome<&'a str> {
    p.get(name).map(String::as_str).ok_or(BAD)
}
fn form(headers: &HeaderMap, bytes: &[u8], allowed: &[&str]) -> Outcome<Params> {
    let mime = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if mime.split(';').next() != Some("application/x-www-form-urlencoded") {
        return Err(BAD);
    }
    parse(bytes, allowed)
}
fn unreserved(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
fn callback(uri: &str, registered: &str, native: bool) -> bool {
    if !native {
        return uri == registered;
    }
    let Some(port) = uri
        .strip_prefix("http://127.0.0.1:")
        .and_then(|s| s.strip_suffix("/callback"))
    else {
        return false;
    };
    registered == "http://127.0.0.1/callback"
        && port
            .parse::<u16>()
            .is_ok_and(|n| n > 0 && n.to_string() == port)
}

pub(super) async fn authorize(
    State(op): State<Arc<Issuer>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Outcome<Response> {
    begin(op, headers, query, false).await
}
pub(super) async fn resume(
    State(op): State<Arc<Issuer>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Outcome<Response> {
    begin(op, headers, query, true).await
}
async fn begin(
    op: Arc<Issuer>,
    headers: HeaderMap,
    raw: Option<String>,
    resumed: bool,
) -> Outcome<Response> {
    let raw = raw.ok_or(BAD)?;
    let p = parse(
        raw.as_bytes(),
        &[
            "response_type",
            "scope",
            "client_id",
            "redirect_uri",
            "code_challenge",
            "code_challenge_method",
            "state",
            "nonce",
            "max_age",
            "prompt",
        ],
    )?;
    let id = param(&p, "client_id")?;
    let uri = param(&p, "redirect_uri")?;
    let challenge = param(&p, "code_challenge")?;
    let state = param(&p, "state")?;
    let nonce = param(&p, "nonce")?;
    let prompt = p.get("prompt").map(String::as_str).unwrap_or("");
    let age = p
        .get("max_age")
        .map(|v| v.parse::<u32>())
        .transpose()
        .map_err(|_| BAD)?
        .unwrap_or(28800)
        .min(28800);
    if param(&p, "response_type")? != "code"
        || param(&p, "scope")? != "openid"
        || !matches!(prompt, "" | "none" | "login")
        || param(&p, "code_challenge_method")? != "S256"
        || !matches!(BASE64URL_NOPAD.decode(challenge.as_bytes()),Ok(b) if b.len()==32)
        || [state, nonce]
            .iter()
            .any(|v| !(16..=256).contains(&v.len()) || !unreserved(v))
    {
        return Err(BAD);
    }
    let mut db = database::open(&op.db).await?;
    let client = db
        .query_opt(
            "SELECT redirect_uri,kind FROM psina.oidc_clients WHERE client_id=$1 AND enabled",
            &[&id],
        )
        .await?
        .ok_or(BAD)?;
    if !callback(uri, client.get(0), client.get::<_, &str>(1) == "native") {
        return Err(BAD);
    }
    let cookie = headers
        .get("cookie")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| {
            h.split(';')
                .find_map(|s| s.trim().strip_prefix("__Host-psina="))
        });
    // A cross-site navigation does not carry the Strict account cookie. Resume
    // inside the issuer origin before concluding that a new login is necessary.
    if !resumed && cookie.is_none() {
        return Ok(([("content-security-policy","default-src 'none'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'")],
            Html("<!doctype html><meta charset=utf-8><title>PSina</title><script src=/oidc/resume.js></script>")).into_response());
    }
    let tx = db.transaction().await?;
    let row = tx
        .query_opt(
            "UPDATE psina.sessions SET seen=clock_timestamp()
        WHERE verifier=$1 AND epoch=psina.live_epoch(principal_id) AND psina.session_allowed(id)
        AND ((external_source IS NULL AND login_factor<>'unknown') OR external_mfa)
        AND seen>clock_timestamp()-interval '30 minutes'
        AND coalesce(external_auth,created)>clock_timestamp()-make_interval(secs=>$2::double precision)
        RETURNING id::text",
            &[&hash(cookie.unwrap_or("")), &f64::from(age)],
        )
        .await?;
    let mut redirect = Url::parse(uri).map_err(|_| BAD)?;
    if let Some(session) = row.filter(|_| prompt != "login") {
        let sid: &str = session.get(0);
        let code = opaque()?;
        tx.execute(
            "DELETE FROM psina.oidc_codes WHERE expires_at<=clock_timestamp()",
            &[],
        )
        .await?;
        tx.execute("INSERT INTO psina.oidc_codes(verifier,client_id,session_id,redirect_uri,nonce,challenge)
          VALUES ($1,$2,$3::text::uuid,$4,$5,$6)",&[&hash(&code),&id,&sid,&uri,&nonce,&challenge]).await
            .map_err(|err| if err.code().is_some_and(|s|s.code()=="42501") {
                Error("access_denied")
            } else { Error::from(err) })?;
        tx.commit().await?;
        redirect.query_pairs_mut().append_pair("code", &code);
    } else if prompt == "none" {
        redirect
            .query_pairs_mut()
            .append_pair("error", "login_required");
    } else {
        // After explicit login, permit only a session created in this short
        // window. The account page always requires credentials for this flow.
        let mut next = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &p {
            if k != "prompt" && k != "max_age" {
                next.append_pair(k, v);
            }
        }
        next.append_pair("max_age", &age.clamp(1, 60).to_string());
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("oidc", &next.finish())
            .finish();
        return Ok(Redirect::to(&format!("/account?{query}")).into_response());
    }
    redirect
        .query_pairs_mut()
        .append_pair("state", state)
        .append_pair("iss", &op.origin);
    Ok(Redirect::to(redirect.as_str()).into_response())
}

async fn authenticate(db: &Client, headers: &HeaderMap, p: &Params) -> Outcome<String> {
    let (id, secret) = if let Some(h) = headers.get("authorization") {
        if p.contains_key("client_id") || headers.get_all("authorization").iter().count() != 1 {
            return Err(CLIENT);
        }
        let raw = h
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("Basic "))
            .ok_or(CLIENT)?;
        let decoded = String::from_utf8(BASE64.decode(raw.as_bytes()).map_err(|_| CLIENT)?)
            .map_err(|_| CLIENT)?;
        let (id, secret) = decoded.split_once(':').ok_or(CLIENT)?;
        (id.to_owned(), Some(hash(secret)))
    } else {
        (param(p, "client_id")?.to_owned(), None)
    };
    let row = db
        .query_opt(
            "SELECT secret_hash FROM psina.oidc_clients WHERE client_id=$1 AND enabled",
            &[&id],
        )
        .await?
        .ok_or(CLIENT)?;
    match (row.get::<_, Option<Vec<u8>>>(0), secret) {
        (Some(a), Some(b)) if bool::from(a.ct_eq(&b)) => Ok(id),
        (None, None) => Ok(id),
        _ => Err(CLIENT),
    }
}
pub(super) async fn token(
    State(op): State<Arc<Issuer>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Outcome<Json<Value>> {
    let p = form(
        &headers,
        &bytes,
        &[
            "client_id",
            "grant_type",
            "code",
            "redirect_uri",
            "code_verifier",
        ],
    )?;
    if param(&p, "grant_type")? != "authorization_code" {
        return Err(Error("unsupported_grant_type"));
    }
    let verifier = param(&p, "code_verifier")?;
    if !(43..=128).contains(&verifier.len()) || !unreserved(verifier) {
        return Err(GRANT);
    }
    let challenge = BASE64URL_NOPAD.encode(&hash(verifier));
    let mut db = database::open(&op.db).await?;
    let id = authenticate(&db, &headers, &p).await?;
    let tx = db.transaction().await?;
    // Take the lifecycle lock before consuming the code. A concurrent pause
    // takes the exclusive side before it locks the installation and codes.
    tx.query_opt(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended(client_id,17041))
         FROM psina.extension_trust WHERE client_id=$1",
        &[&id],
    )
    .await?;
    let code = tx
        .query_opt(
            "DELETE FROM psina.oidc_codes WHERE verifier=$1 AND client_id=$2 AND redirect_uri=$3
        AND challenge=$4 AND expires_at>clock_timestamp() RETURNING nonce,session_id::text",
            &[
                &hash(param(&p, "code")?),
                &id,
                &param(&p, "redirect_uri")?,
                &challenge,
            ],
        )
        .await?
        .ok_or(GRANT)?;
    let nonce: &str = code.get(0);
    let session: &str = code.get(1);
    let row=tx.query_opt("SELECT principal_id,floor(extract(epoch FROM coalesce(external_auth,created)))::bigint,login_factor,gen_random_uuid()::text,external_mfa,
        psina.extension_expiry($2,principal_id,id)
        FROM psina.sessions WHERE id=$1::text::uuid AND epoch=psina.live_epoch(principal_id)
        AND created>clock_timestamp()-interval '8 hours' AND seen>clock_timestamp()-interval '30 minutes'
        AND psina.session_allowed(id) AND ((external_source IS NULL AND login_factor<>'unknown') OR external_mfa) FOR SHARE",&[&session,&id]).await?.ok_or(GRANT)?;
    let sub: &str = row.get(0);
    let sid: &str = row.get(3);
    let time = now()?;
    let authenticated: i64 = row.get(1);
    let expiry = (time + 300)
        .min(authenticated + 28800)
        .min(row.get::<_, Option<i64>>(5).unwrap_or(i64::MAX));
    if expiry <= time {
        return Err(GRANT);
    }
    let amr = if row.get::<_, bool>(4) {
        ["federated", "mfa"]
    } else {
        ["pwd", row.get::<_, &str>(2)]
    };
    let claims = json!({"iss":op.origin,"sub":sub,"aud":id,"azp":id,"sid":sid,"nonce":nonce,
        "iat":time,"nbf":time,"exp":expiry,"auth_time":authenticated,
        "acr":"urn:psina:mfa","amr":amr});
    let (kid, jwt) = keys::sign(&tx, &op.dir, claims, "JWT").await?;
    let access = opaque()?;
    tx.execute(
        "INSERT INTO psina.oidc_grants(sid,client_id,session_id,principal_id,kid,access_hash,expires_at)
         VALUES($1::text::uuid,$2,$3::text::uuid,$4,$5,$6,to_timestamp($7::bigint))",
        &[&sid, &id, &session, &sub, &kid, &hash(&access),&expiry],
    )
    .await?;
    tx.execute(
        "INSERT INTO psina.auth_events(actor_id,action) VALUES($1,'oidc_login')",
        &[&sub],
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"access_token":access,"token_type":"Bearer","expires_in":expiry-time,"scope":"openid","id_token":jwt}),
    ))
}
pub(super) async fn userinfo(
    State(op): State<Arc<Issuer>>,
    headers: HeaderMap,
) -> Outcome<Json<Value>> {
    let bad = Error("invalid_token");
    let value = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(bad)?;
    if value.len() != 43
        || value.contains('.')
        || headers.get_all("authorization").iter().count() != 1
    {
        return Err(Error("invalid_token"));
    }
    let db = database::open(&op.db).await?;
    let row=db.query_opt("SELECT g.principal_id FROM psina.oidc_grants g JOIN psina.sessions s ON g.session_id=s.id
        JOIN psina.oidc_clients c USING(client_id) WHERE g.access_hash=$1 AND g.revoked_at IS NULL
        AND psina.extension_token_allowed($1)
        AND g.expires_at>clock_timestamp() AND c.enabled AND psina.session_allowed(s.id) AND s.epoch=psina.live_epoch(g.principal_id)
        AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes'",
        &[&hash(value)]).await?.ok_or(Error("invalid_token"))?;
    Ok(Json(json!({"sub":row.get::<_,&str>(0)})))
}
pub(super) async fn revoke(
    State(op): State<Arc<Issuer>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Outcome<StatusCode> {
    let p = form(&headers, &bytes, &["token", "client_id", "token_type_hint"])?;
    let db = database::open(&op.db).await?;
    let id = authenticate(&db, &headers, &p).await?;
    db.execute(
        "UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
        WHERE client_id=$1 AND access_hash=$2 AND revoked_at IS NULL",
        &[&id, &hash(param(&p, "token")?)],
    )
    .await?;
    Ok(StatusCode::OK)
}
