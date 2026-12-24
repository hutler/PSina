mod common;
use common::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[test]
fn all_examples_validate_and_denials_carry_no_target() {
    for (name, msg) in EXAMPLES.as_object().unwrap() {
        if let Err(e) = VALIDATOR.validate(msg) {
            panic!("{name}: {e}");
        }
    }
    for (name, status) in [
        ("success", "ok"),
        ("denied", "denied"),
        ("conflict", "conflict"),
        ("unsupported", "unsupported"),
        ("unknown", "unknown"),
    ] {
        assert_eq!(outcome(&EXAMPLES["request"], &EXAMPLES[name]), Ok(status));
    }
    let mut leaked = EXAMPLES["denied"].clone();
    leaked["target"] = EXAMPLES["request"]["target"].clone();
    assert!(!VALIDATOR.is_valid(&leaked));
}

#[test]
fn catalogue_has_exactly_the_schema_operations_and_enforces_replay_fields() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/v1/message.schema.json")).unwrap();
    let expected = schema["$defs"]["request"]["properties"]["operation"]["enum"]
        .as_array()
        .unwrap();
    let mut seen = BTreeSet::new();
    for row in CATALOG["operations"].as_array().unwrap() {
        let op = row["operation"].as_str().unwrap();
        assert!(seen.insert(op));
        assert!(expected.contains(&row["operation"]));
        assert!(!row["permission"].as_str().unwrap().is_empty());
        for key in ["actors", "channels"] {
            assert!(!row[key].as_array().unwrap().is_empty());
        }
        let mut req = read_request();
        req["operation"] = json!(op);
        match op {
            "grant.revoke" | "grant.execute" | "grant.status" => req["grant_id"] = json!("grant-1"),
            "events.ack" => req["event_id"] = json!("event-1"),
            "grant.issue" | "access.apply" => req["expires_at"] = json!("2027-01-01T00:00:00Z"),
            _ => {}
        }
        if row["effect"] == "write" {
            assert_eq!(row["replay"], "receipt");
            assert!(validate_request(&req).is_err());
            req["expected_version"] = json!(1);
            assert!(validate_request(&req).is_err());
            req["idempotency_key"] = json!("attempt-1");
        } else {
            assert_eq!(row["effect"], "read");
            assert_eq!(row["replay"], "safe");
        }
        assert_eq!(validate_request(&req), Ok(()), "{op}");
    }
    assert_eq!(expected.len(), seen.len());
}

#[test]
fn reject_mismatched_installations_and_false_confirmations() {
    let req = &EXAMPLES["request"];
    let success = &EXAMPLES["success"];
    assert_eq!(
        EXAMPLES["neighbor"]["target"]["object_id"],
        req["target"]["object_id"]
    );
    for (key, value) in [
        ("installation_id", "lode-b"),
        ("project_id", "north"),
        ("object_id", "other"),
    ] {
        let mut reply = success.clone();
        reply["target"][key] = json!(value);
        assert_eq!(outcome(req, &reply), Err("wrong_context"));
    }
    for (key, v) in [
        ("generation", json!(2)),
        ("request_id", json!("different")),
        ("version", json!(4)),
        ("schema_version", json!(2)),
    ] {
        let mut reply = success.clone();
        reply[key] = v;
        assert!(outcome(req, &reply).is_err());
    }
    let mut reply = success.clone();
    reply.as_object_mut().unwrap().remove("receipt_id");
    assert_eq!(outcome(req, &reply), Err("missing_confirmation"));
}

#[test]
fn reject_out_of_scope_or_malformed_requests() {
    for (path, v) in [
        ("/scope/permission", json!("channel.package")),
        ("/scope/resource_id", json!("other")),
        ("/actor_id", json!("")),
        ("/expires_at", json!("2027-02-31T00:00:00Z")),
        ("/target/object_type", json!("revision")),
        ("/generation", json!(0)),
        ("/operation", json!("everything")),
        ("/schema_version", json!(9)),
    ] {
        let mut req = EXAMPLES["request"].clone();
        *req.pointer_mut(path).unwrap() = v;
        assert!(validate_request(&req).is_err(), "{path}");
    }
    for key in ["event", "link"] {
        let mut exposed = EXAMPLES[key].clone();
        exposed["url"] = json!("https://example.test/secret");
        assert!(!VALIDATOR.is_valid(&exposed));
    }
}
