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
