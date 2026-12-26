//! Verify the executor's signed bytes. Registration, freshness, revocation and
//! the right to perform an operation are separate checks in the database.
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

const DOMAIN: &[u8] = b"PSina/machine/v1\0";
const LIMIT: usize = 16 * 1024;
const MAX_INTEGER: u64 = (1 << 53) - 1;

// serde_json::Value normally keeps the last duplicate. Check decoded names
// while visiting the original input, including names with Unicode escapes.
#[derive(Clone, Copy)]
struct Checked {
    signed: bool,
    depth: usize,
}

impl Checked {
    fn child<E: Error>(self) -> Result<Self, E> {
        if self.signed && self.depth >= 16 {
            return Err(E::custom("nesting limit"));
        }
        Ok(Self {
            depth: self.depth + 1,
            ..self
        })
    }

    fn read(bytes: &[u8], signed: bool) -> Result<Value, ()> {
        let mut reader = serde_json::Deserializer::from_slice(bytes);
        let value = Self { signed, depth: 0 }
            .deserialize(&mut reader)
            .map_err(|_| ())?;
        reader.end().map_err(|_| ())?;
        Ok(value)
    }
}

impl<'de> DeserializeSeed<'de> for Checked {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Checked {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        let child = self.child()?;
        let mut result = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if result.contains_key(&key) || (self.signed && key.contains('\0')) {
                return Err(A::Error::custom("invalid key"));
            }
            result.insert(key, input.next_value_seed(child)?);
        }
        Ok(Value::Object(result))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        let child = self.child()?;
        let mut result = Vec::new();
        while let Some(value) = input.next_element_seed(child)? {
            result.push(value);
        }
        Ok(Value::Array(result))
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        if self.signed && v.contains('\0') {
            return Err(E::custom("invalid text"));
        }
        Ok(Value::from(v))
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        if self.signed && v.unsigned_abs() > MAX_INTEGER {
            return Err(E::custom("invalid integer"));
        }
        Ok(Value::from(v))
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        if self.signed && v > MAX_INTEGER {
            return Err(E::custom("invalid integer"));
        }
        Ok(Value::from(v))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        if self.signed {
            return Err(E::custom("integer required"));
        }
        Ok(Value::from(v))
    }
}

pub fn parse(bytes: &[u8]) -> Result<Value, ()> {
    if bytes.len() > 256 * 1024 {
        return Err(());
    }
    Checked::read(bytes, false)
}

fn identifier(id: &str) -> bool {
    (1..=96).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

pub fn verify(installation: &str, body: Value) -> Result<Value, ()> {
    let proof = body.get("proof").ok_or(())?;
    if body.as_object().ok_or(())?.len() != 3
        || body["action"] != "machine"
        || body["schema_version"].as_u64() != Some(1)
        || proof.as_object().ok_or(())?.len() != 2
    {
        return Err(());
    }
    let encoded = proof["payload"].as_str().ok_or(())?;
    let signature = proof["signature"].as_str().ok_or(())?;
    if encoded.len() > BASE64URL_NOPAD.encode_len(LIMIT) || signature.len() != 86 {
        return Err(());
    }
    let bytes = BASE64URL_NOPAD.decode(encoded.as_bytes()).map_err(|_| ())?;
    let signature = BASE64URL_NOPAD
        .decode(signature.as_bytes())
        .map_err(|_| ())?;
    let data = Checked::read(&bytes, true)?;
    if !identifier(installation)
        || data["installation"] != installation
        || !identifier(data["executor_id"].as_str().ok_or(())?)
        || data["action"].as_str().ok_or(())?.is_empty()
        || data["version"].as_u64().ok_or(())? == 0
    {
        return Err(());
    }
    let key = data["public_key"].as_str().ok_or(())?;
    if key.len() != 64 {
        return Err(());
    }
    let public = HEXLOWER.decode(key.as_bytes()).map_err(|_| ())?;
    let message = [DOMAIN, bytes.as_slice()].concat();
    UnparsedPublicKey::new(&ED25519, public)
        .verify(&message, &signature)
        .map_err(|_| ())?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use serde_json::json;

    fn envelope(payload: &str, signature: &str) -> Value {
        json!({"action":"machine","schema_version":1,
            "proof":{"payload":payload,"signature":signature}})
    }

    #[test]
    fn node_signer_interoperates_and_preserves_every_field() {
        // Public vector from examples/adapter/proof.mjs with a disposable key.
        let body = envelope(
            "eyJpbnN0YWxsYXRpb24iOiJsb2RlLWEiLCJhY3Rpb24iOiJyZXNlcnZlIiwiZXhlY3V0b3JfaWQiOiJhZ2VudDEiLCJ2ZXJzaW9uIjo3LCJwYXJhbXMiOnsieCI6ItCf0LDQv9C60LAifSwicHVibGljX2tleSI6IjM3MTk4MDdiZWM5ODgyZWI4N2YzNzA5OGNmYTdjNGUyNzZiMzhhMjZlODM4NzNiMDNmMTU3MmQ2Y2Y0NzQ1ZjYifQ",
            "youxE_TGHi7DHDIdoZqkM7ez9ubUY-EWgGrGLH6T0iuLifwil9NnnGvdQ3K6A5uqekXjS_rxviLalbd57DJ6Cw",
        );
        let data = verify("lode-a", body.clone()).unwrap();
        assert_eq!(
            data,
            json!({"installation":"lode-a","action":"reserve","executor_id":"agent1",
            "version":7,"params":{"x":"Папка"},"public_key":"3719807bec9882eb87f37098cfa7c4e276b38a26e83873b03f1572d6cf4745f6"})
        );
        assert!(verify("lode-b", body.clone()).is_err());
        for path in ["schema_version", "unexpected", "action"] {
            let mut other = body.clone();
            other[path] = json!(2);
            assert!(verify("lode-a", other).is_err());
        }
        let mut other = body.clone();
        other["proof"]["algorithm"] = json!("Ed25519");
        assert!(verify("lode-a", other).is_err());
        let mut other = body.clone();
        other["proof"]["payload"] =
            json!(BASE64URL_NOPAD.encode(serde_json::to_string_pretty(&data).unwrap().as_bytes()));
        assert!(verify("lode-a", other).is_err());
    }

    #[test]
    fn signed_json_checks_original_bytes_even_for_well_signed_invalid_inputs() {
        let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap();
        let public = HEXLOWER.encode(key.public_key().as_ref());
        let signed = |raw: &str, domain: &[u8]| {
            let sig = key.sign(&[domain, raw.as_bytes()].concat());
            envelope(
                &BASE64URL_NOPAD.encode(raw.as_bytes()),
                &BASE64URL_NOPAD.encode(sig.as_ref()),
            )
        };
        let payload = |params: &str| {
            format!(
                r#"{{ "public_key":"{public}", "installation":"s", "action":"use","executor_id":"a","version":1,"params":{params} }}"#
            )
        };
        let raw = payload("[true,false,null,-9007199254740991,9007199254740991]");
        assert_eq!(
            verify("s", signed(&raw, DOMAIN)).unwrap()["params"][3],
            json!(-9007199254740991_i64)
        );
        assert!(verify("s", signed(&raw, b"")).is_err());
        for params in [
            r#"{"a":1,"\u0061":2}"#,
            "-9007199254740992",
            "9007199254740992",
            "1.0",
            "1e0",
            "-0",
            r#""\u0000""#,
        ] {
            assert!(
                verify("s", signed(&payload(params), DOMAIN)).is_err(),
                "{params}"
            );
        }
        for invalid in [
            raw.replace(&public, &public.to_uppercase()),
            raw.replace(&public, &"00".repeat(32)),
            raw.replace("\"version\":1", "\"version\":0"),
            raw.replace("\"version\":1", "\"version\":1,\"version\":1"),
            raw.clone() + "{}",
            raw.clone() + &" ".repeat(LIMIT),
        ] {
            assert!(verify("s", signed(&invalid, DOMAIN)).is_err());
        }
        let nested = |n| payload(&("[".repeat(n) + "0" + &"]".repeat(n)));
        assert!(verify("s", signed(&nested(15), DOMAIN)).is_ok());
        assert!(verify("s", signed(&nested(16), DOMAIN)).is_err());
    }

    #[test]
    fn outer_envelope_rejects_duplicate_names_before_conversion_to_value() {
        for invalid in [
            br#"{"action":1,"action":2}"#.as_slice(),
            br#"{"proof":{"signature":1,"\u0073ignature":2}}"#,
            br#"{"x":[{"y":0,"y":0}]}"#,
            b"{}null",
        ] {
            assert!(parse(invalid).is_err());
        }
        assert!(parse(&vec![b' '; 256 * 1024 + 1]).is_err());
        let legacy = br#"{"schema_version":1,"action":"hello"}"#;
        assert_eq!(
            parse(legacy).unwrap(),
            serde_json::from_slice::<Value>(legacy).unwrap()
        );
    }
}
