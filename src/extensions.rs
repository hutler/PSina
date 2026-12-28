//! Offline manifest validation. The publisher signs the original UTF-8 bytes.
use serde_json::Value;
use std::sync::LazyLock;

static SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../schemas/extensions/manifest.schema.json"))
        .expect("extension schema")
});

pub fn manifest(bytes: &[u8]) -> Result<Value, &'static str> {
    let bad = "invalid_extension_manifest";
    if bytes.len() > 65536 {
        return Err(bad);
    }
    let v = crate::proof::parse(bytes).map_err(|_| bad)?;
    let fields = v.as_object().ok_or(bad)?;
    let name = v["service_type"].as_str().ok_or(bad)?;
    let capabilities = v["capabilities"].as_object().ok_or(bad)?;
    if fields.len() != 4
        || v["schema_major"].as_u64() != Some(1)
        || !matches!(v["revision"].as_u64(), Some(1..=9_007_199_254_740_991))
        || name.len() > 96
        || !name.contains('.')
        || !name.split('.').all(|part| {
            part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        || capabilities.get("login").and_then(Value::as_str) != Some("oidc")
        || (capabilities.contains_key("widgets") && !capabilities.contains_key("activity"))
    {
        return Err(bad);
    }
    for (field, values) in capabilities {
        if field == "login" {
            continue;
        }
        let allowed = SCHEMA["properties"]["capabilities"]["properties"][field]["items"]["enum"]
            .as_array()
            .ok_or(bad)?;
        let items = values.as_array().ok_or(bad)?;
        if items.is_empty()
            || items.len() > allowed.len()
            || items
                .iter()
                .enumerate()
                .any(|(i, item)| !allowed.contains(item) || items[..i].contains(item))
        {
            return Err(bad);
        }
    }
    Ok(v)
}

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{ffi::OsString, path::Path};
use tokio_postgres::{Config, Transaction};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    publisher_id: String,
    public_key: String,
    manifest: String,
    signature: String,
}

const BAD: &str = "invalid_extension_command";
const DENIED: &str = "extension_trust_denied";

async fn stage(tx: &Transaction<'_>, file: &Path) -> Result<Value, &'static str> {
    let input = crate::config::local_file(file, false)?;
    let signed: Signed = serde_json::from_slice(&input).map_err(|_| BAD)?;
    let pin = tx
        .query_opt(
            "SELECT public_key FROM psina.extension_publishers
        WHERE publisher_id=$1 AND enabled FOR SHARE",
            &[&signed.publisher_id],
        )
        .await
        .map_err(|_| DENIED)?
        .ok_or(DENIED)?;
    let key: &str = pin.get(0);
    if key != signed.public_key {
        return Err(DENIED);
    }
    let public = HEXLOWER.decode(key.as_bytes()).map_err(|_| DENIED)?;
    let bytes = BASE64URL_NOPAD
        .decode(signed.manifest.as_bytes())
        .map_err(|_| BAD)?;
    let signature = BASE64URL_NOPAD
        .decode(signed.signature.as_bytes())
        .map_err(|_| BAD)?;
    let v = manifest(&bytes)?;
    UnparsedPublicKey::new(&ED25519, public)
        .verify(&bytes, &signature)
        .map_err(|_| DENIED)?;
    let digest = HEXLOWER.encode(&Sha256::digest(&bytes));
    let product = v["service_type"].as_str().ok_or(BAD)?;
    let revision = v["revision"].as_i64().ok_or(BAD)?;
    let inserted = tx
        .execute(
            "INSERT INTO psina.extension_staged
        (digest,publisher_id,product,revision,signed_bytes,signature)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (digest) DO NOTHING",
            &[
                &digest,
                &signed.publisher_id,
                &product,
                &revision,
                &bytes,
                &signature,
            ],
        )
        .await
        .map_err(|_| DENIED)?;
    if inserted==0 && tx.query_opt(
        "SELECT 1 FROM psina.extension_staged WHERE digest=$1 AND publisher_id=$2 AND signature=$3",
        &[&digest,&signed.publisher_id,&signature]).await.map_err(|_| DENIED)?.is_none() {
        return Err(DENIED)
    }
    Ok(json!({"digest":digest}))
}

pub async fn console(
    db: Config,
    mode: &std::ffi::OsStr,
    params: &[OsString],
) -> Result<Value, &'static str> {
    let mut conn = crate::database::open(&db)
        .await
        .map_err(|_| "database_unavailable")?;
    let tx = conn.transaction().await.map_err(|_| DENIED)?;
    let (result, action, subject) = match (mode.to_str(), params) {
        (Some("extension-publisher"), [name, key]) => {
            let name = name.to_str().ok_or(BAD)?;
            let key = key.to_str().ok_or(BAD)?;
            // No update-on-conflict. A signature cannot install or change a trusted key.
            tx.execute(
                "INSERT INTO psina.extension_publishers(publisher_id,public_key) VALUES($1,$2)",
                &[&name, &key],
            )
            .await
            .map_err(|_| DENIED)?;
            (json!({"publisher_id":name}), "extension.publisher", None)
        }
        (Some("extension-distrust"), [name]) => {
            let name = name.to_str().ok_or(BAD)?;
            let changed = tx.execute(
                "UPDATE psina.extension_publishers SET enabled=false WHERE publisher_id=$1 AND enabled",
                &[&name],
            ).await.map_err(|_| DENIED)?;
            if changed != 1 {
                return Err(DENIED);
            }
            (
                json!({"publisher_id":name,"enabled":false}),
                "extension.distrust",
                None,
            )
        }
        (Some("extension-stage"), [path]) => {
            (stage(&tx, Path::new(path)).await?, "extension.stage", None)
        }
        (Some("extension-admin"), [id, enable]) => {
            let id = id.to_str().ok_or(BAD)?;
            let enabled = match enable.to_str() {
                Some("enable") => true,
                Some("disable") => false,
                _ => return Err(BAD),
            };
            let n = tx
                .execute(
                    "INSERT INTO psina.extension_admins(principal_id,epoch,enabled)
                SELECT id,epoch,$2 FROM psina.principals WHERE id=$1 AND kind='human'
                AND (NOT $2 OR status='active') ON CONFLICT(principal_id)
                DO UPDATE SET enabled=excluded.enabled,epoch=excluded.epoch",
                    &[&id, &enabled],
                )
                .await
                .map_err(|_| DENIED)?;
            if n != 1 {
                return Err(DENIED);
            }
            (
                json!({"enabled":enabled}),
                if enabled {
                    "extension.delegate"
                } else {
                    "extension.undelegate"
                },
                Some(id),
            )
        }
        _ => return Err(BAD),
    };
    tx.execute(
        "INSERT INTO psina.auth_events(action,target_id) VALUES($1,$2)",
        &[&action, &subject],
    )
    .await
    .map_err(|_| DENIED)?;
    tx.commit().await.map_err(|_| "extension_commit_unknown")?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn examples_and_closed_vocabulary() {
        let validator = jsonschema::validator_for(&SCHEMA).unwrap();
        for bytes in [
            include_bytes!("../schemas/extensions/login.json").as_slice(),
            include_bytes!("../schemas/extensions/files.json").as_slice(),
            include_bytes!("../schemas/extensions/wiki.json").as_slice(),
        ] {
            let v = manifest(bytes).unwrap();
            assert!(validator.is_valid(&v));
            for (field, value) in [
                ("schema_major", json!(2)),
                ("service_type", json!("lode")),
                ("service_type", json!("x.invalid\n")),
                ("service_type", json!("a..b")),
                ("revision", json!(0)),
                ("revision", json!(9_007_199_254_740_992_u64)),
                ("secret", json!("example")),
                ("url", json!("https://example.invalid")),
                ("script", json!("alert()")),
                (
                    "capabilities",
                    json!({"login":"oidc","permissions":["article.read","article.read"]}),
                ),
                (
                    "capabilities",
                    json!({"login":"oidc","permissions":["admin"]}),
                ),
                ("capabilities", json!({"login":"oidc","activity":[]})),
                (
                    "capabilities",
                    json!({"login":"oidc","widgets":["recent-items"]}),
                ),
                ("capabilities", json!({"login":"oidc","extra":["anything"]})),
            ] {
                let mut broken = v.clone();
                broken[field] = value;
                assert!(!validator.is_valid(&broken), "{field}");
                assert!(manifest(broken.to_string().as_bytes()).is_err(), "{field}");
            }
            let duplicate = v.to_string().replacen('{', r#"{"revis\u0069on":1,"#, 1);
            assert!(manifest(duplicate.as_bytes()).is_err());
            let mut large = bytes.to_vec();
            large.resize(65536, b' ');
            assert!(manifest(&large).is_ok());
            large.push(b' ');
            assert!(manifest(&large).is_err());
        }
    }
}
