//! Confidential OIDC client. Metadata and JOSE headers never choose network destinations.
use crate::config;
use data_encoding::BASE64URL_NOPAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::{Certificate, Client, RequestBuilder};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::{Url, form_urlencoded};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Provider {
    pub id: String,
    pub issuer: String,
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub algorithm: String,
    pub ca_file: PathBuf,
    pub secret_file: PathBuf,
}

pub struct Verified {
    pub subject: String,
    pub auth_time: i64,
    pub mfa: bool,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    response_types_supported: Vec<String>,
    subject_types_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    authorization_response_iss_parameter_supported: bool,
    grant_types_supported: Option<Vec<String>>,
    scopes_supported: Option<Vec<String>>,
    response_modes_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<Value>,
}

impl Keys {
    fn validate(&self) -> Result<(), ()> {
        let mut ids = std::collections::HashSet::new();
        if self.keys.is_empty() || self.keys.len() > 128 {
            return Err(());
        }
        for key in &self.keys {
            if !key.is_object() || key.get("d").is_some() || key.get("k").is_some() {
                return Err(());
            }
            if let Some(kid) = key.get("kid") {
                let id = kid.as_str().ok_or(())?;
                if !visible(id, 256) || !ids.insert(id) {
                    return Err(());
                }
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Tokens {
    token_type: String,
    access_token: String,
    id_token: String,
    error: Option<String>,
}

// Missing optional claims are fine, explicit null is not a valid claim value.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Value,
    iat: i64,
    exp: i64,
    auth_time: i64,
    nonce: String,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    at_hash: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
}

fn https(s: &str) -> Result<Url, ()> {
    let url = Url::parse(s).map_err(|_| ())?;
    if s.len() > 2048
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || s.contains('*')
        || (s != url.as_str() && s != url.origin().ascii_serialization())
    {
        return Err(());
    }
    Ok(url)
}

fn unreserved(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
}

fn visible(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|c| c.is_ascii_graphic())
}

fn contains(values: &[String], target: &str) -> bool {
    values.iter().any(|v| v == target)
}

async fn json<T: DeserializeOwned>(request: RequestBuilder, jwks: bool) -> Result<T, ()> {
    const LIMIT: usize = 256 * 1024;
    let mut response = request.send().await.map_err(|_| ())?;
    let mime = response
        .headers()
        .get("content-type")
        .ok_or(())?
        .to_str()
        .map_err(|_| ())?
        .split(';')
        .next()
        .ok_or(())?
        .trim();
    if response.status() != 200
        || response.content_length().is_some_and(|n| n > LIMIT as u64)
        || !(mime.eq_ignore_ascii_case("application/json")
            || (jwks && mime.eq_ignore_ascii_case("application/jwk-set+json")))
    {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if chunk.len() > LIMIT - bytes.len() {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| ())
}

impl Provider {
    pub fn validate(&self) -> Result<(), ()> {
        if self.id.is_empty()
            || self.id.len() > 64
            || self.id == "local"
            || self.issuer.len() > 1024
            || !self
                .id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
            || !visible(&self.client_id, 256)
            || !self.secret_file.is_absolute()
            || !self.ca_file.is_absolute()
            || self.ca_file == self.secret_file
            || !matches!(self.algorithm.as_str(), "RS256" | "EdDSA")
        {
            return Err(());
        }
        https(&self.issuer)?;
        let auth = https(&self.authorization_endpoint)?;
        let token = https(&self.token_endpoint)?;
        let keys = https(&self.jwks_uri)?;
        if auth == token || keys == auth || keys == token {
            return Err(());
        }
        Ok(())
    }

    fn metadata(&self, d: Discovery) -> Result<(), ()> {
        if d.issuer != self.issuer
            || d.authorization_endpoint != self.authorization_endpoint
            || d.token_endpoint != self.token_endpoint
            || d.jwks_uri != self.jwks_uri
            || !contains(&d.response_types_supported, "code")
            || !d
                .subject_types_supported
                .iter()
                .any(|s| matches!(s.as_str(), "public" | "pairwise"))
            || !contains(&d.code_challenge_methods_supported, "S256")
            || !contains(
                &d.token_endpoint_auth_methods_supported,
                "client_secret_basic",
            )
            || !contains(&d.id_token_signing_alg_values_supported, &self.algorithm)
            || !d.authorization_response_iss_parameter_supported
            || d.grant_types_supported
                .is_some_and(|g| !contains(&g, "authorization_code"))
            || d.response_modes_supported
                .is_some_and(|m| !contains(&m, "query"))
            || d.scopes_supported.is_some_and(|s| !contains(&s, "openid"))
        {
            return Err(());
        }
        Ok(())
    }

    async fn discover(&self) -> Result<Client, ()> {
        self.validate()?;
        let pem = config::local_file(&self.ca_file, false).map_err(|_| ())?;
        let roots = Certificate::from_pem_bundle(&pem).map_err(|_| ())?;
        if roots.is_empty() {
            return Err(());
        }
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(4));
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
        let client = builder.build().map_err(|_| ())?;
        let uri = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.strip_suffix('/').unwrap_or(&self.issuer)
        );
        self.metadata(json(client.get(uri), false).await?)?;
        Ok(client)
    }

    fn secret(&self) -> Result<Zeroizing<String>, ()> {
        let bytes = Zeroizing::new(config::local_file(&self.secret_file, true).map_err(|_| ())?);
        let raw = std::str::from_utf8(&bytes).map_err(|_| ())?;
        let value = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        if !visible(value, 4096) {
            return Err(());
        }
        // RFC 6749 §2.3.1 applies form encoding to each component before Basic.
        Ok(Zeroizing::new(
            form_urlencoded::byte_serialize(value.as_bytes()).collect(),
        ))
    }

    pub async fn check(&self) -> Result<(), ()> {
        let client = self.discover().await?;
        self.secret()?;
        let set: Keys = json(client.get(&self.jwks_uri), true).await?;
        set.validate()?;
        if !set.keys.iter().any(|k| self.public_key(k).is_ok()) {
            return Err(());
        }
        Ok(())
    }

    pub fn authorize(
        &self,
        callback: &str,
        state: &str,
        nonce: &str,
        verifier: &str,
    ) -> Result<String, ()> {
        self.validate()?;
        https(callback)?;
        if !unreserved(state, 16, 256)
            || !unreserved(nonce, 16, 256)
            || !unreserved(verifier, 43, 128)
        {
            return Err(());
        }
        let mut url = https(&self.authorization_endpoint)?;
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("scope", "openid"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", callback),
            ("state", state),
            ("nonce", nonce),
            ("prompt", "login"),
            ("max_age", "300"),
            ("code_challenge_method", "S256"),
            (
                "code_challenge",
                &BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes())),
            ),
        ]);
        Ok(url.into())
    }

    pub async fn exchange(
        &self,
        callback: &str,
        code: &str,
        nonce: &str,
        verifier: &str,
    ) -> Result<Verified, ()> {
        https(callback)?;
        if !visible(code, 4096) || !unreserved(nonce, 16, 256) || !unreserved(verifier, 43, 128) {
            return Err(());
        }
        let client = self.discover().await?;
        let id: String = form_urlencoded::byte_serialize(self.client_id.as_bytes()).collect();
        let request = client
            .post(&self.token_endpoint)
            .basic_auth(id, Some(self.secret()?.as_str()))
            .form(&[
                ("grant_type", "authorization_code"),
                ("redirect_uri", callback),
                ("code", code),
                ("code_verifier", verifier),
            ]);
        let tokens: Tokens = json(request, false).await?;
        let keys = json(client.get(&self.jwks_uri), true).await?;
        self.verify(tokens, keys, nonce)
    }

    fn public_key(&self, jwk: &Value) -> Result<DecodingKey, ()> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str).ok_or(());
        let bytes = |name: &str| {
            BASE64URL_NOPAD
                .decode(field(name)?.as_bytes())
                .map_err(|_| ())
        };
        if !visible(field("kid")?, 256)
            || jwk.get("use").is_some_and(|v| v != "sig")
            || jwk.get("alg").is_some_and(|v| v != self.algorithm.as_str())
            || jwk
                .get("key_ops")
                .is_some_and(|v| !matches!(v.as_array(),Some(a) if a.len()==1 && a[0]=="verify"))
        {
            return Err(());
        }
        match (self.algorithm.as_str(), field("kty")?) {
            ("RS256", "RSA") => {
                let n = bytes("n")?;
                let e = bytes("e")?;
                if !(256..=512).contains(&n.len())
                    || (n.len() == 256 && n[0] < 128)
                    || n[0] == 0
                    || n[n.len() - 1] & 1 == 0
                    || e != [1, 0, 1]
                {
                    return Err(());
                }
                Ok(DecodingKey::from_rsa_raw_components(&n, &e))
            }
            ("EdDSA", "OKP") if field("crv")? == "Ed25519" => {
                let x = bytes("x")?;
                if x.len() != 32 {
                    return Err(());
                }
                Ok(DecodingKey::from_ed_der(&x))
            }
            _ => Err(()),
        }
    }

    fn verify(&self, tokens: Tokens, set: Keys, nonce: &str) -> Result<Verified, ()> {
        if tokens.error.is_some()
            || !tokens.token_type.eq_ignore_ascii_case("Bearer")
            || !visible(&tokens.access_token, 65536)
            || !visible(&tokens.id_token, 65536)
        {
            return Err(());
        }
        let algorithm = match self.algorithm.as_str() {
            "RS256" => Algorithm::RS256,
            "EdDSA" => Algorithm::EdDSA,
            _ => return Err(()),
        };
        let header = decode_header(&tokens.id_token).map_err(|_| ())?;
        if header.alg != algorithm
            || header.typ.is_some_and(|t| t != "JWT")
            || header.crit.is_some()
            || header.jwk.is_some()
            || header.jku.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
            || header.enc.is_some()
            || header.zip.is_some()
            || header.cty.is_some()
            || !header.extras.is_empty()
        {
            return Err(());
        }
        let kid = header.kid.ok_or(())?;
        set.validate()?;
        let jwk = set
            .keys
            .iter()
            .find(|jwk| jwk.get("kid").and_then(Value::as_str) == Some(&kid))
            .ok_or(())?;
        let key = self.public_key(jwk)?;
        let mut validation = Validation::new(algorithm);
        validation.set_audience(&[&self.client_id]);
        validation.set_issuer(&[&self.issuer]);
        validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = 0;
        let c = decode::<Claims>(&tokens.id_token, &key, &validation)
            .map_err(|_| ())?
            .claims;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ())?
            .as_secs() as i64;
        // This profile has exactly one trusted audience. azp never expands it.
        let aud = c.aud.as_str() == Some(&self.client_id)
            || matches!(c.aud.as_array(),Some(a) if a.len()==1 && a[0]==self.client_id);
        if c.iss != self.issuer
            || !aud
            || c.azp.is_some_and(|id| id != self.client_id)
            || !visible(&c.sub, 255)
            || c.nonce != nonce
            || c.exp <= now
            || c.iat > now
            || c.iat < now - 300
            || c.exp > c.iat + 300
            || c.nbf.is_some_and(|t| t > now || t < 0)
            || c.auth_time > c.iat
            || c.auth_time < now - 300
        {
            return Err(());
        }
        if let Some(hash) = c.at_hash {
            let access = tokens.access_token.as_bytes();
            let expected = match algorithm {
                Algorithm::RS256 => BASE64URL_NOPAD.encode(&Sha256::digest(access)[..16]),
                Algorithm::EdDSA => BASE64URL_NOPAD.encode(&Sha512::digest(access)[..32]),
                _ => return Err(()),
            };
            if hash != expected {
                return Err(());
            }
        }
        let mfa = contains(&c.amr, "mfa") || (contains(&c.amr, "pwd") && contains(&c.amr, "otp"));
        Ok(Verified {
            subject: c.sub,
            auth_time: c.auth_time,
            mfa,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use serde_json::json;

    fn provider() -> Provider {
        let root = std::env::temp_dir();
        Provider {
            id: "one".into(),
            issuer: "https://idp.example/realm".into(),
            client_id: "psina".into(),
            authorization_endpoint: "https://idp.example/auth".into(),
            token_endpoint: "https://idp.example/token".into(),
            jwks_uri: "https://idp.example/keys".into(),
            algorithm: "EdDSA".into(),
            ca_file: root.join("ca.pem"),
            secret_file: root.join("secret"),
        }
    }

    #[test]
    fn exact_metadata_and_explicit_https_urls() {
        let p = provider();
        let data = json!({
            "issuer":p.issuer, "authorization_endpoint":p.authorization_endpoint,
            "token_endpoint":p.token_endpoint, "jwks_uri":p.jwks_uri,
            "response_types_supported":["code"], "subject_types_supported":["public"],
            "code_challenge_methods_supported":["S256"], "token_endpoint_auth_methods_supported":["client_secret_basic"],
            "id_token_signing_alg_values_supported":["EdDSA"], "authorization_response_iss_parameter_supported":true
        });
        let check = |v: Value| p.metadata(serde_json::from_value(v).unwrap());
        check(data.clone()).unwrap();
        for (field, other) in [
            ("issuer", json!("https://idp.example/Realm")),
            ("token_endpoint", json!("https://idp.example/other")),
            ("jwks_uri", json!("https://other.example/keys")),
            ("authorization_endpoint", json!("https://idp.example/auth/")),
            ("code_challenge_methods_supported", json!(["plain"])),
            ("id_token_signing_alg_values_supported", json!(["RS256"])),
            ("token_endpoint_auth_methods_supported", json!(["none"])),
            (
                "authorization_response_iss_parameter_supported",
                json!(false),
            ),
        ] {
            let mut altered = data.clone();
            altered[field] = other;
            assert!(check(altered).is_err(), "{field}");
        }
        for url in [
            "http://idp.example",
            "https://user@idp.example",
            "https://idp.example/auth#foo",
            "https://idp.example/?continue=elsewhere",
            "https://idp.example/a/../b",
            "https://*.example",
        ] {
            assert!(https(url).is_err());
        }
    }

    #[test]
    fn authorization_uses_s256_without_exposing_verifier() {
        let p = provider();
        let callback = "https://psina.example/callback/one";
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let uri = p
            .authorize(callback, "test-state-00001", "test-nonce-00001", verifier)
            .unwrap();
        assert!(!uri.contains(verifier));
        assert!(!uri.contains("secret"));
        let u = Url::parse(&uri).unwrap();
        let q = u.query_pairs().collect::<std::collections::HashMap<_, _>>();
        assert_eq!(q["redirect_uri"], callback);
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(
            q["code_challenge"],
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(q["max_age"], "300");
        assert!(
            p.authorize(callback, "test-state-00001", "test-nonce-00001", "short")
                .is_err()
        );
    }

    #[test]
    fn signed_id_requires_exact_identity_fresh_authentication_and_trusted_key() {
        let p = provider();
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        let encoding = EncodingKey::from_ed_der(der.as_ref());
        let key = json!({"kid":"one", "kty":"OKP","crv":"Ed25519","alg":"EdDSA",
            "x":BASE64URL_NOPAD.encode(pair.public_key().as_ref())});
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("one".into());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let data = json!({"iss":p.issuer,"sub":"Case.Sensitive","aud":[p.client_id],"azp":p.client_id,
            "nonce":"fresh","iat":now,"auth_time":now,"exp":now+300, "amr":["pwd","otp"],
            "at_hash":BASE64URL_NOPAD.encode(&Sha512::digest(b"access")[..32])});
        let verify = |h: &Header, body: &Value, keys: Vec<Value>| {
            p.verify(
                Tokens {
                    access_token: "access".into(),
                    token_type: "Bearer".into(),
                    error: None,
                    id_token: encode(h, body, &encoding).unwrap(),
                },
                Keys { keys },
                "fresh",
            )
        };
        let check = |v: &Value| verify(&header, v, vec![key.clone()]);
        let user = check(&data).unwrap();
        assert_eq!(user.subject, "Case.Sensitive");
        assert_eq!(user.auth_time, now as i64);
        assert!(user.mfa);
        let mut other = data.clone();
        other["amr"] = json!(["pwd"]);
        assert!(!check(&other).unwrap().mfa);
        other["amr"] = json!(["mfa"]);
        assert!(check(&other).unwrap().mfa);
        for (field, bad) in [
            ("iss", json!("https://idp.example/Realm")),
            ("sub", json!("")),
            ("aud", json!(["psina", "else"])),
            ("azp", json!("wrong")),
            ("nonce", json!("previous")),
            ("iat", json!(now + 60)),
            ("exp", json!(now)),
            ("exp", json!(now + 301)),
            ("nbf", json!(now + 60)),
            ("auth_time", json!(now - 301)),
            ("auth_time", Value::Null),
            ("at_hash", json!("wrong")),
            ("at_hash", Value::Null),
        ] {
            let mut altered = data.clone();
            altered[field] = bad;
            assert!(check(&altered).is_err(), "{field}");
        }
        assert!(verify(&header, &data, vec![key.clone(), key.clone()]).is_err());
        let wrong = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let mut replacement = key.clone();
        replacement["x"] = json!(
            BASE64URL_NOPAD.encode(
                Ed25519KeyPair::from_pkcs8(wrong.as_ref())
                    .unwrap()
                    .public_key()
                    .as_ref()
            )
        );
        assert!(verify(&header, &data, vec![replacement]).is_err());
        header.typ = Some("logout+jwt".into());
        assert!(verify(&header, &data, vec![key]).is_err());
    }
}
