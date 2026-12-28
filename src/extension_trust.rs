//! Console-only registration. Manifest fields must never select an HTTP destination.
use crate::{config::local_file, database};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use rand_core::{OsRng, RngCore};
use ring::hmac;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_postgres::Config;
use url::{Host, Url};
use zeroize::Zeroizing;

const BAD: &str = "invalid_extension_trust";
const PROBE: &str = "extension_probe_failed";
const REGISTER: &str = "extension_registration_failed";
const PATH: &str = "/.well-known/psina/probe";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    installation: String,
    studio: String,
    product: String,
    revision: i64,
    origin: String,
    redirect_uri: String,
    logout_uri: String,
    adapter_fingerprint: Value,
    ip: String,
    ca_file: PathBuf,
    tls_fingerprint: String,
    probe_secret_file: PathBuf,
}

// Keep normal WebPKI verification (including name, time and signatures).
// Pin the leaf during the handshake, before HTTP headers or body leave PSina.
#[derive(Debug)]
struct Pinned {
    verifier: Arc<WebPkiServerVerifier>,
    digest: String,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let valid = self
            .verifier
            .verify_server_cert(leaf, chain, name, ocsp, now)?;
        if HEXLOWER.encode(&Sha256::digest(leaf.as_ref())) != self.digest {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(valid)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.verifier.verify_tls12_signature(message, cert, sig)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.verifier.verify_tls13_signature(message, cert, sig)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

fn fingerprint(s: &str) -> bool {
    s.len() == 64 && HEXLOWER.decode(s.as_bytes()).is_ok()
}

fn validate_path(origin: &str, endpoint: &str) -> Result<()> {
    let path = endpoint
        .strip_prefix(origin)
        .and_then(|v| v.strip_prefix('/'))
        .ok_or(BAD)?;
    if endpoint.len() > 1024
        || path.split('/').any(|p| {
            p.is_empty()
                || matches!(p, "." | "..")
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
        })
    {
        return Err(BAD);
    }
    Ok(())
}

fn destination(origin: &str, ip: &str) -> Result<(Url, SocketAddr)> {
    let url = Url::parse(origin).map_err(|_| BAD)?;
    let address = ip.parse::<Ipv4Addr>().map_err(|_| BAD)?;
    let port = url.port_or_known_default().ok_or(BAD)?;
    // Operator-selected studio networks and explicit loopback lab origins
    // are supported. Reject link-local, infrastructure and reserved ranges.
    if origin.len() > 512
        || url.scheme() != "https"
        || url.origin().ascii_serialization() != origin
        || port == 0
        || address.is_link_local()
        || matches!(
            address.octets(),
            [0, ..] | [224..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [168, 63, 129, 16]
        )
    {
        return Err(BAD);
    }
    match url.host().ok_or(BAD)? {
        Host::Ipv4(a) if address == a => (),
        Host::Domain(s)
            if s.len() <= 253
                && s.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && (s != "localhost" || address.is_loopback()) => {}
        _ => return Err(BAD),
    }
    Ok((url, SocketAddr::new(address.into(), port)))
}

pub(crate) fn pinned_client(
    origin: &str,
    endpoint: &str,
    ip: &str,
    pin: &str,
    pem: &[u8],
) -> Result<reqwest::Client> {
    let (url, addr) = destination(origin, ip)?;
    validate_path(origin, endpoint)?;
    if !fingerprint(pin) || pem.len() > 65536 {
        return Err(BAD);
    }
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(pem) {
        roots.add(ca.map_err(|_| BAD)?).map_err(|_| BAD)?;
    }
    #[expect(deprecated, reason = "same ring provider as the PSina TLS listener")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| BAD)?;
    let tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| BAD)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            verifier,
            digest: pin.to_owned(),
        }))
        .with_no_client_auth();
    reqwest::Client::builder()
        .https_only(true)
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .use_preconfigured_tls(tls)
        .resolve(url.host_str().ok_or(BAD)?, addr)
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|_| BAD)
}

fn random() -> Result<[u8; 32]> {
    let mut data = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut data)
        .map_err(|_| "entropy_unavailable")?;
    Ok(data)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    nonce: String,
    mac: String,
}

impl Target {
    fn validate(&self) -> Result<()> {
        let id = |s: &str| {
            s.len() <= 96
                && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        };
        if !id(&self.studio)
            || !id(&self.installation)
            || self.product.len() > 96
            || !self.product.contains('.')
            || !self.product.split('.').all(|p| {
                p.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
            || !(1..=9_007_199_254_740_991).contains(&self.revision)
            || !self.adapter_fingerprint.is_null()
                && !self.adapter_fingerprint.as_str().is_some_and(fingerprint)
            || self.adapter_fingerprint == self.tls_fingerprint
            || self.redirect_uri == self.logout_uri
            || self.probe_secret_file == self.ca_file
        {
            return Err(BAD);
        }
        for uri in [&self.redirect_uri, &self.logout_uri] {
            validate_path(&self.origin, uri)?;
            if uri == &format!("{}{PATH}", self.origin) {
                return Err(BAD);
            }
        }
        Ok(())
    }
    fn message(&self, side: &str, nonce: &str) -> String {
        json!([
            "psina-probe-v1",
            side,
            self.installation,
            self.studio,
            self.product,
            self.revision,
            self.origin,
            self.redirect_uri,
            self.logout_uri,
            self.adapter_fingerprint,
            nonce
        ])
        .to_string()
    }
    async fn challenge(
        &self,
        http: &reqwest::Client,
        key: &hmac::Key,
        valid: bool,
    ) -> Result<String> {
        let nonce = HEXLOWER.encode(&random()?);
        let mut bytes = hmac::sign(key, self.message("request", &nonce).as_bytes())
            .as_ref()
            .to_vec();
        if !valid {
            bytes[0] ^= 1;
        }
        let question =
            json!({"installation":self.installation,"nonce":nonce,"mac":HEXLOWER.encode(&bytes)});
        let mut response = http
            .post(format!("{}{PATH}", self.origin))
            .header("content-type", "application/json")
            .body(question.to_string())
            .send()
            .await
            .map_err(|_| PROBE)?;
        if !valid {
            return if response.status() == 403 {
                Ok(nonce)
            } else {
                Err(PROBE)
            };
        }
        if response.status() != 200
            || response.content_length().is_some_and(|s| s > 1024)
            || !response
                .headers()
                .get("content-type")
                .and_then(|s| s.to_str().ok())
                .and_then(|s| s.split(';').next())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err(PROBE);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| PROBE)? {
            if chunk.len() > 1024 - body.len() {
                return Err(PROBE);
            }
            body.extend_from_slice(&chunk);
        }
        let r: Reply = serde_json::from_slice(&body).map_err(|_| PROBE)?;
        if r.nonce != nonce || !fingerprint(&r.mac) {
            return Err(PROBE);
        }
        hmac::verify(
            key,
            self.message("response", &nonce).as_bytes(),
            &HEXLOWER.decode(r.mac.as_bytes()).map_err(|_| PROBE)?,
        )
        .map_err(|_| PROBE)?;
        Ok(nonce)
    }
}

// The first query uses an implicit transaction. Recheck and lock the same
// publisher, revision and studio after the HTTP exchange, before committing.
const CHECK: &str = "SELECT r.digest,p.public_key FROM psina.service_revisions r
    JOIN psina.extension_publishers p ON p.publisher_id=r.publisher_id
    JOIN psina.studios s ON s.id=$3
    WHERE r.product=$1 AND r.revision=$2 AND p.enabled AND s.status='active'
      AND ((r.manifest->'capabilities') ?| ARRAY['permissions','activity'])=$4
      AND NOT EXISTS (SELECT FROM psina.extension_trust WHERE installation_id=$5)
      AND NOT EXISTS (SELECT FROM psina.installations WHERE id=$5)
      AND NOT EXISTS (SELECT FROM psina.adapter_registry WHERE fingerprint=$6)
      AND NOT EXISTS (SELECT FROM psina.extension_trust WHERE fingerprint=$6)
    FOR SHARE OF r,p,s";

// Do not persist unrelated material (especially private keys) alongside the
// public CA. The certificate parser below also checks the decoded objects.
fn public_pem(pem: &[u8]) -> Result<()> {
    let mut inside = false;
    for line in std::str::from_utf8(pem).map_err(|_| BAD)?.lines() {
        match line {
            "-----BEGIN CERTIFICATE-----" if !inside => inside = true,
            "-----END CERTIFICATE-----" if inside => inside = false,
            "" => continue,
            _ if inside
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) =>
            {
                continue;
            }
            _ => return Err(BAD),
        }
    }
    if inside {
        return Err(BAD);
    }
    Ok(())
}

pub async fn prepare(db: Config, path: &Path) -> Result<Value> {
    let c: Target = serde_json::from_slice(&local_file(path, false)?).map_err(|_| BAD)?;
    c.validate()?;
    let pem = local_file(&c.ca_file, false)?;
    public_pem(&pem)?;
    let http = pinned_client(&c.origin, &c.logout_uri, &c.ip, &c.tls_fingerprint, &pem)?;
    let secret = Zeroizing::new(local_file(&c.probe_secret_file, true)?);
    if secret.len() != 32 {
        return Err(BAD);
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let fp = c.adapter_fingerprint.as_str();
    let managed = fp.is_some();
    let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[
        &c.product,
        &c.revision,
        &c.studio,
        &managed,
        &c.installation,
        &fp,
    ];
    let mut client = database::open(&db).await.map_err(|_| REGISTER)?;
    let revision = |row: tokio_postgres::Row| (row.get::<_, String>(0), row.get::<_, String>(1));
    let checked = client
        .query_opt(CHECK, params)
        .await
        .map_err(|_| REGISTER)?
        .map(revision)
        .ok_or(BAD)?;
    let denied = c.challenge(&http, &key, false).await?;
    let accepted = c.challenge(&http, &key, true).await?;
    let id = BASE64URL_NOPAD.encode(&random()?);
    let password = Zeroizing::new(BASE64URL_NOPAD.encode(&random()?));
    let hash = Sha256::digest(password.as_bytes()).to_vec();
    let evidence = HEXLOWER.encode(&Sha256::digest(
        json!([
            c.message("response", &accepted),
            denied,
            checked,
            c.ip,
            c.tls_fingerprint,
            HEXLOWER.encode(&Sha256::digest(&pem)),
            id
        ])
        .to_string(),
    ));
    let tx = client.transaction().await.map_err(|_| REGISTER)?;
    if tx
        .query_opt(CHECK, params)
        .await
        .map_err(|_| REGISTER)?
        .map(revision)
        .as_ref()
        != Some(&checked)
    {
        return Err(BAD);
    }
    tx.execute(
        "INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash,logout_uri,enabled)
        VALUES($1,'web',$2,$3,$4,false)",
        &[&id, &c.redirect_uri, &hash, &c.logout_uri],
    )
    .await
    .map_err(|_| REGISTER)?;
    tx.execute(
        "INSERT INTO psina.extension_trust(installation_id,studio_id,product,revision,origin,
        client_id,fingerprint,evidence,ip,tls_fingerprint,ca_pem)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        &[
            &c.installation,
            &c.studio,
            &c.product,
            &c.revision,
            &c.origin,
            &id,
            &fp,
            &evidence,
            &c.ip,
            &c.tls_fingerprint,
            &pem,
        ],
    )
    .await
    .map_err(|_| REGISTER)?;
    tx.execute("INSERT INTO psina.auth_events(action,reason) VALUES ('extension_prepare','verified_endpoint')",&[])
        .await.map_err(|_|REGISTER)?;
    tx.commit()
        .await
        .map_err(|_| "registration_commit_unknown")?;
    Ok(json!({"client_id":id,"client_secret":password.as_str()}))
}
