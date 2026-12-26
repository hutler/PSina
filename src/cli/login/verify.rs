use super::{Profile, REJECTED, Result, now, receive};
use data_encoding::BASE64URL_NOPAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub(super) async fn discover(profile: &Profile) -> Result<()> {
    let (_, doc): (_, Value) =
        receive(profile.get("/.well-known/openid-configuration"), false).await?;
    if doc["issuer"] != profile.issuer
        || doc["authorization_response_iss_parameter_supported"] != true
    {
        return Err(REJECTED);
    }
    for (field, path) in [
        ("authorization_endpoint", "authorize"),
        ("token_endpoint", "token"),
        ("jwks_uri", "jwks"),
        ("userinfo_endpoint", "userinfo"),
        ("revocation_endpoint", "revoke"),
    ] {
        if doc[field] != format!("{}/oidc/{path}", profile.issuer) {
            return Err(REJECTED);
        }
    }
    for (field, value) in [
        ("response_types_supported", "code"),
        ("response_modes_supported", "query"),
        ("scopes_supported", "openid"),
        ("subject_types_supported", "public"),
        ("grant_types_supported", "authorization_code"),
        ("code_challenge_methods_supported", "S256"),
        ("token_endpoint_auth_methods_supported", "none"),
        ("acr_values_supported", "urn:psina:mfa"),
        ("id_token_signing_alg_values_supported", "EdDSA"),
    ] {
        if !doc[field]
            .as_array()
            .is_some_and(|values| values.iter().any(|v| v == value))
        {
            return Err(REJECTED);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKey {
    kid: String,
    alg: String,
    kty: String,
    crv: String,
    #[serde(rename = "use")]
    purpose: String,
    x: String,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<PublicKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    sub: String,
    sid: String,
    iss: String,
    aud: String,
    azp: String,
    nonce: String,
    iat: u64,
    nbf: u64,
    exp: u64,
    auth_time: u64,
    amr: [String; 2],
    acr: String,
}

pub(super) async fn identity(profile: &Profile, jwt: &str, nonce: &str) -> Result<(String, u64)> {
    if jwt.len() > 16384 {
        return Err(REJECTED);
    }
    let encoded = jwt.split_once('.').ok_or(REJECTED)?.0;
    let bytes = BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|_| REJECTED)?;
    let header: Header = serde_json::from_slice(&bytes).map_err(|_| REJECTED)?;
    if header.typ != "JWT" || header.alg != "EdDSA" {
        return Err(REJECTED);
    }

    let (_, set): (_, KeySet) = receive(profile.get("/oidc/jwks"), false).await?;
    if !(1..=16).contains(&set.keys.len()) {
        return Err(REJECTED);
    }
    let mut ids = HashSet::new();
    let mut selected = None;
    for key in set.keys {
        let public = BASE64URL_NOPAD
            .decode(key.x.as_bytes())
            .map_err(|_| REJECTED)?;
        if public.len() != 32
            || key.alg != "EdDSA"
            || key.kty != "OKP"
            || key.crv != "Ed25519"
            || key.purpose != "sig"
            || key.kid != format!("{:x}", Sha256::digest(&public))
            || !ids.insert(key.kid.clone())
        {
            return Err(REJECTED);
        }
        if header.kid == key.kid {
            selected = Some(DecodingKey::from_ed_der(&public));
        }
    }
    let mut checks = Validation::new(Algorithm::EdDSA);
    checks.set_audience(&[&profile.client_id]);
    checks.set_issuer(&[&profile.issuer]);
    checks.leeway = 0;
    checks.validate_nbf = true;
    let p = decode::<Identity>(jwt, &selected.ok_or(REJECTED)?, &checks)
        .map_err(|_| REJECTED)?
        .claims;
    let time = now()?;
    if p.iss != profile.issuer
        || p.aud != profile.client_id
        || p.azp != profile.client_id
        || p.nonce != nonce
        || p.sub.is_empty()
        || p.sid.is_empty()
        || p.iat > time
        || p.nbf > time
        || p.exp <= time
        || p.exp - p.iat > 300
        || p.auth_time > p.iat
        || time - p.auth_time >= 28800
        || p.acr != "urn:psina:mfa"
        || !matches!(
            (p.amr[0].as_str(), p.amr[1].as_str()),
            ("pwd", "otp" | "recovery") | ("federated", "mfa")
        )
    {
        return Err(REJECTED);
    }
    Ok((p.sub, p.exp))
}
