use super::{NO_LOGIN, PROFILE, Result, now, opaque, random};
use crate::config;
use reqwest::{Certificate, Client, RequestBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    issuer: String,
    client_id: String,
    ca_file: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    binding: String,
    expires_at: u64,
    token: String,
}

pub(super) struct Profile {
    pub issuer: String,
    pub client_id: String,
    http: Client,
    binding: String,
    session: PathBuf,
}

pub(super) fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(path).map_err(|_| PROFILE)?;
    if file.write_all(data).and_then(|_| file.sync_all()).is_err() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(PROFILE);
    }
    Ok(())
}

impl Profile {
    pub fn open(path: &Path) -> Result<Self> {
        let bytes = config::local_file(path, false).map_err(|_| PROFILE)?;
        let Settings {
            issuer,
            client_id,
            ca_file,
        } = serde_json::from_slice(&bytes).map_err(|_| PROFILE)?;
        let uri = Url::parse(&issuer).map_err(|_| PROFILE)?;
        if uri.scheme() != "https"
            || uri.origin().ascii_serialization() != issuer
            || !opaque(&client_id)
        {
            return Err(PROFILE);
        }
        let pem = config::local_file(&ca_file, false).map_err(|_| PROFILE)?;
        let roots = Certificate::from_pem_bundle(&pem).map_err(|_| PROFILE)?;
        if roots.is_empty() {
            return Err(PROFILE);
        }
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15));
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
        let mut session = path.as_os_str().to_os_string();
        session.push(".session");
        let mut hash = Sha256::new();
        hash.update(Sha256::digest(path.as_os_str().as_encoded_bytes()));
        hash.update(Sha256::digest(bytes));
        hash.update(Sha256::digest(pem));
        Ok(Self {
            issuer,
            client_id,
            http: builder.build().map_err(|_| PROFILE)?,
            binding: format!("{:x}", hash.finalize()),
            session: session.into(),
        })
    }

    pub fn get(&self, path: &str) -> RequestBuilder {
        self.http.get(format!("{}{path}", self.issuer))
    }

    pub fn post(&self, path: &str) -> RequestBuilder {
        self.http.post(format!("{}{path}", self.issuer))
    }

    pub fn session_path(&self) -> &Path {
        &self.session
    }

    pub fn read_token(&self) -> Result<Zeroizing<String>> {
        let bytes = Zeroizing::new(config::local_file(&self.session, true).map_err(|_| NO_LOGIN)?);
        let Session {
            binding,
            expires_at,
            token,
        } = serde_json::from_slice(&bytes).map_err(|_| NO_LOGIN)?;
        let token = Zeroizing::new(token);
        if binding != self.binding || now()? >= expires_at || !opaque(&token) {
            return Err(NO_LOGIN);
        }
        Ok(token)
    }

    pub fn save(&self, token: String, expires_at: u64) -> Result<()> {
        let tmp = self
            .session
            .with_extension(format!("session.{}", random()?));
        let session = Session {
            token,
            expires_at,
            binding: self.binding.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&session).map_err(|_| PROFILE)?);
        write_new(&tmp, &bytes)?;
        if fs::rename(&tmp, &self.session).is_err() {
            let _ = fs::remove_file(tmp);
            return Err(PROFILE);
        }
        Ok(())
    }
}
