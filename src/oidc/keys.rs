//! Ed25519 credentials stay in a private directory. Only public metadata and
//! lifecycle events are committed to PostgreSQL.
use crate::{config, database};
use data_encoding::BASE64URL_NOPAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
use tokio_postgres::{Client, Config, Transaction};
use zeroize::Zeroizing;

const DB_ERROR: &str = "oidc_key_operation_failed";
const FILE_ERROR: &str = "oidc_key_file_invalid";

fn directory(dir: &Path, create: bool) -> Result<(), &'static str> {
    if !dir.is_absolute() {
        return Err("absolute_key_directory_required");
    }
    if create && !dir.try_exists().map_err(|_| FILE_ERROR)? {
        let builder = DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|_| FILE_ERROR)?;
    }
    let meta = fs::symlink_metadata(dir).map_err(|_| FILE_ERROR)?;
    if !meta.is_dir() {
        return Err(FILE_ERROR);
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
        return Err("oidc_key_directory_permissions");
    }
    #[cfg(windows)]
    if std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0 {
        return Err(FILE_ERROR); // Reparse point.
    }
    Ok(())
}

fn path(dir: &Path, kid: &str) -> Result<PathBuf, &'static str> {
    if kid.len() != 64 || !kid.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(FILE_ERROR);
    }
    Ok(dir.join(format!("{kid}.pk8")))
}

fn id(public: &[u8]) -> String {
    format!("{:x}", Sha256::digest(public))
}

fn generate(dir: &Path) -> Result<(String, Vec<u8>), &'static str> {
    let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| FILE_ERROR)?;
    let pair = Ed25519KeyPair::from_pkcs8(bytes.as_ref()).map_err(|_| FILE_ERROR)?;
    let public = pair.public_key().as_ref().to_vec();
    let kid = id(&public);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path(dir, &kid)?).map_err(|_| FILE_ERROR)?;
    file.write_all(bytes.as_ref()).map_err(|_| FILE_ERROR)?;
    file.sync_all().map_err(|_| FILE_ERROR)?;
    #[cfg(unix)]
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| FILE_ERROR)?;
    Ok((kid, public))
}

fn load(dir: &Path, kid: &str) -> Result<EncodingKey, &'static str> {
    directory(dir, false)?;
    let bytes = Zeroizing::new(config::local_file(&path(dir, kid)?, true).map_err(|_| FILE_ERROR)?);
    let pair = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| FILE_ERROR)?;
    if id(pair.public_key().as_ref()) != kid {
        return Err(FILE_ERROR);
    }
    Ok(EncodingKey::from_ed_der(&bytes))
}

pub(super) async fn available(db: &Client, dir: &Path) -> bool {
    let Ok(row) = db
        .query_one("SELECT kid FROM psina.oidc_keys WHERE state='active'", &[])
        .await
    else {
        return false;
    };
    load(dir, row.get(0)).is_ok()
}

pub(super) async fn jwks(db: &Client) -> Result<Value, ()> {
    let rows = db
        .query(
            "SELECT kid, public_key FROM psina.oidc_keys
         WHERE state IN ('active','staged')
            OR (state='retiring' AND verify_until > clock_timestamp())
         ORDER BY published_at, kid",
            &[],
        )
        .await
        .map_err(|_| ())?;
    let keys = rows
        .iter()
        .map(|row| {
            let kid: &str = row.get(0);
            let public: &[u8] = row.get(1);
            json!({"kid":kid,"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig",
            "x":BASE64URL_NOPAD.encode(public)})
        })
        .collect::<Vec<_>>();
    Ok(json!({"keys": keys}))
}

fn signed(key: &EncodingKey, kid: &str, claims: &Value, typ: &str) -> Result<String, ()> {
    if !matches!(typ, "JWT" | "logout+jwt") || !claims.is_object() {
        return Err(());
    }
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_owned());
    header.typ = Some(typ.to_owned());
    encode(&header, claims, key).map_err(|_| ())
}

pub(super) async fn sign(
    tx: &Transaction<'_>,
    dir: &Path,
    claims: Value,
    typ: &str,
) -> Result<(String, String), ()> {
    // Acquired before key lookup and held through grant insertion and commit.
    // A concurrent rotation may already be waiting for this transaction's
    // session row. In that case refuse issuance rather than wait in a cycle.
    let locked: bool = tx
        .query_one(
            "SELECT pg_try_advisory_xact_lock_shared(1347635534,13)
           AND current_setting('transaction_isolation') = 'read committed'",
            &[],
        )
        .await
        .map_err(|_| ())?
        .get(0);
    if !locked {
        return Err(());
    }
    let kid: String = tx
        .query_one("SELECT kid FROM psina.oidc_keys WHERE state='active'", &[])
        .await
        .map_err(|_| ())?
        .get(0);
    let key = load(dir, &kid).map_err(|_| ())?;
    let jwt = signed(&key, &kid, &claims, typ)?;
    Ok((kid, jwt))
}

async fn provision(tx: &Transaction<'_>, dir: &Path, state: &str) -> Result<String, &'static str> {
    if let Some(row) = tx
        .query_opt("SELECT kid FROM psina.oidc_keys WHERE state=$1", &[&state])
        .await
        .map_err(|_| DB_ERROR)?
    {
        let kid: String = row.get(0);
        load(dir, &kid)?;
        return Ok(kid);
    }
    let initialized: bool = tx
        .query_one("SELECT EXISTS(SELECT FROM psina.oidc_keys)", &[])
        .await
        .map_err(|_| DB_ERROR)?
        .get(0);
    if initialized != (state == "staged") {
        return Err("oidc_key_state_invalid");
    }
    directory(dir, state == "active")?;
    let (kid, public) = generate(dir)?;
    // Ensure the selected JOSE backend can actually use this PKCS#8 profile.
    signed(&load(dir, &kid)?, &kid, &json!({"test":true}), "JWT").map_err(|_| FILE_ERROR)?;
    tx.execute(
        "INSERT INTO psina.oidc_keys(kid,public_key,state,activated_at)
         VALUES($1,$2,$3,CASE WHEN $3='active' THEN clock_timestamp() END)",
        &[&kid, &public, &state],
    )
    .await
    .map_err(|_| DB_ERROR)?;
    Ok(kid)
}

async fn promote(
    tx: &Transaction<'_>,
    dir: &Path,
    kid: &str,
    emergency: bool,
) -> Result<(), &'static str> {
    load(dir, kid)?;
    if !emergency {
        tx.execute(
            "UPDATE psina.oidc_keys SET state='retiring',verify_until=clock_timestamp()+interval '330 seconds'
             WHERE state='active'", &[],
        ).await.map_err(|_| DB_ERROR)?;
    }
    let changed = tx
        .execute(
            "UPDATE psina.oidc_keys SET state='active',activated_at=clock_timestamp()
         WHERE state='staged' AND kid=$1
           AND ($2 OR published_at <= clock_timestamp()-interval '5 seconds')",
            &[&kid, &emergency],
        )
        .await
        .map_err(|_| DB_ERROR)?;
    if changed != 1 {
        return Err("oidc_key_not_ready");
    }
    Ok(())
}

async fn revoke(tx: &Transaction<'_>, dir: &Path, kid: &str) -> Result<(), &'static str> {
    let changed = tx.execute(
        "UPDATE psina.oidc_keys SET state='revoked',revoked_at=clock_timestamp(),verify_until=NULL
         WHERE kid=$1 AND state<>'revoked'", &[&kid],
    ).await.map_err(|_| DB_ERROR)?;
    if changed != 1 {
        return Err("oidc_key_not_live");
    }
    let replacement = tx
        .query_opt(
            "SELECT kid, state FROM psina.oidc_keys WHERE state IN ('active','staged')
         ORDER BY state LIMIT 1",
            &[],
        )
        .await
        .map_err(|_| DB_ERROR)?
        .ok_or("oidc_stage_replacement_first")?;
    let next: &str = replacement.get(0);
    if replacement.get::<_, &str>(1) == "staged" {
        promote(tx, dir, next, true).await?;
    } else {
        load(dir, next)?;
    }
    // Revocation and queueing are atomic. Deleting the affected local sessions
    // also closes sibling grants via the normal session termination trigger.
    tx.execute(
        "WITH affected AS (
            UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
             WHERE kid=$1 AND revoked_at IS NULL RETURNING session_id
         )
         DELETE FROM psina.sessions WHERE id IN (SELECT session_id FROM affected)",
        &[&kid],
    )
    .await
    .map_err(|_| DB_ERROR)?;
    Ok(())
}

pub(crate) async fn manage(
    db: &Config,
    dir: &Path,
    action: &str,
    kid: Option<&str>,
) -> Result<Value, &'static str> {
    let mut client = database::open(db).await.map_err(|_| DB_ERROR)?;
    let tx = client.transaction().await.map_err(|_| DB_ERROR)?;
    tx.batch_execute("SET LOCAL lock_timeout='10s'; SELECT pg_advisory_xact_lock(1347635534,13)")
        .await
        .map_err(|_| DB_ERROR)?;
    let kid = match (action, kid) {
        ("init", None) => provision(&tx, dir, "active").await?,
        ("stage", None) => provision(&tx, dir, "staged").await?,
        ("activate", Some(kid)) => {
            promote(&tx, dir, kid, false).await?;
            kid.to_owned()
        }
        ("revoke", Some(kid)) => {
            revoke(&tx, dir, kid).await?;
            kid.to_owned()
        }
        _ => return Err("invalid_oidc_key_command"),
    };
    tx.execute(
        "INSERT INTO psina.auth_events(action,reason) VALUES($1,$2)",
        &[&format!("oidc_key_{action}"), &kid],
    )
    .await
    .map_err(|_| DB_ERROR)?;
    tx.commit().await.map_err(|_| "oidc_key_commit_unknown")?;
    Ok(json!({"kid":kid}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{DecodingKey, Validation, decode};

    #[test]
    fn ed25519_pkcs8_signs_both_oidc_token_types() {
        let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap();
        let kid = id(pair.public_key().as_ref());
        let key = EncodingKey::from_ed_der(bytes.as_ref());
        let public = DecodingKey::from_ed_der(pair.public_key().as_ref());
        let claims = json!({"sub":"fixture", "exp":4_000_000_000_u64});
        for typ in ["JWT", "logout+jwt"] {
            let token = signed(&key, &kid, &claims, typ).unwrap();
            let result =
                decode::<Value>(&token, &public, &Validation::new(Algorithm::EdDSA)).unwrap();
            assert_eq!(result.header.kid.as_ref(), Some(&kid));
            assert_eq!(result.header.typ.as_deref(), Some(typ));
            assert_eq!(result.claims, claims);
        }
        assert!(signed(&key, &kid, &claims, "access_token").is_err());
    }

    #[test]
    fn key_directory_requires_absolute_path_and_fixed_id() {
        assert!(directory(Path::new("relative"), false).is_err());
        assert!(path(Path::new("keys"), "../other").is_err());
    }
}
