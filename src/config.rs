use serde::{Deserialize, de::DeserializeOwned};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub port: u16,
    pub name: String,
    pub password_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub time_reference_file: Option<PathBuf>,
    pub adapter_listen: Option<SocketAddr>,
    pub adapter_ca_file: Option<PathBuf>,
    pub external_dir: Option<PathBuf>,
    pub oidc_key_dir: Option<PathBuf>,
    pub factor_key_file: Option<PathBuf>,
    pub listen: SocketAddr,
    pub server_name: String,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub ca_file: PathBuf,
    pub database: Database,
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T, &'static str> {
    let bytes = fs::read(path).map_err(|_| "config_unreadable")?;
    serde_json::from_slice(&bytes).map_err(|_| "config_invalid")
}

pub fn local_file(path: &Path, secret: bool) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute() {
        return Err("absolute_path_required");
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| "reference_unreadable")?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 1024 * 1024 {
        return Err("reference_invalid");
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("secret_permissions");
        }
    }
    #[cfg(not(unix))]
    let _ = secret;
    fs::read(path).map_err(|_| "reference_unreadable")
}

impl Database {
    pub fn connect_as(&self, role: &str) -> Result<tokio_postgres::Config, &'static str> {
        if self.port == 0
            || self.name.is_empty()
            || self.name.len() > 63
            || !self
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err("database_config_invalid");
        }
        let mut secret = local_file(&self.password_file, true)?;
        if secret.last() == Some(&b'\n') {
            secret.pop();
            if secret.last() == Some(&b'\r') {
                secret.pop();
            }
        }
        if secret.is_empty() || secret.len() > 4096 || secret.iter().any(|b| b.is_ascii_control()) {
            return Err("password_file_invalid");
        }
        let mut db = tokio_postgres::Config::new();
        db.host("127.0.0.1")
            .port(self.port)
            .dbname(&self.name)
            .user(role)
            .password(secret)
            .application_name("psina")
            .ssl_mode(tokio_postgres::config::SslMode::Disable)
            .connect_timeout(Duration::from_secs(2));
        Ok(db)
    }
}
