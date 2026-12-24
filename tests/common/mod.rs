use serde_json::{Value, json};
use std::sync::LazyLock;

pub static EXAMPLES: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../schemas/v1/examples.json")).unwrap());

pub static CATALOG: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../schemas/v1/operations.json")).unwrap()
});

pub static VALIDATOR: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    let schema: Value =
        serde_json::from_str(include_str!("../../schemas/v1/message.schema.json")).unwrap();
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
});

pub fn operation(request: &Value) -> Option<&'static Value> {
    CATALOG["operations"]
        .as_array()?
        .iter()
        .find(|row| row["operation"] == request["operation"])
}

pub fn validate_request(request: &Value) -> Result<(), &'static str> {
    if request["schema_version"] != 1 {
        return Err("version_unsupported");
    }
    if request["kind"] != "request" || !VALIDATOR.is_valid(request) {
        return Err("invalid_request");
    }
    let expected = match request["scope"]["permission"].as_str() {
        Some("path.read" | "path.write") => "path",
        Some("revision.read" | "shelf.propose") => "revision",
        Some("task.propose") => "task",
        Some("team.tasks") => "team",
        Some("channel.package") => "channel",
        Some("summary.read") => "summary",
        _ => return Err("scope_unsupported"),
    };
    if request["target"]["object_type"] != expected
        || request["target"]["object_id"] != request["scope"]["resource_id"]
    {
        return Err("scope_unsupported");
    }
    operation(request).ok_or("unsupported_operation")?;
    Ok(())
}

// The caller must supply the actual issuer/connection context. Matching IDs
// here checks the message pair only and does not authenticate either endpoint.
pub fn outcome<'a>(request: &Value, response: &'a Value) -> Result<&'a str, &'static str> {
    validate_request(request)?;
    if response["schema_version"] != 1 {
        return Err("version_unsupported");
    }
    if response["kind"] != "response"
        || !VALIDATOR.is_valid(response)
        || request["request_id"] != response["request_id"]
    {
        return Err("invalid_response");
    }
    if response["result"] == "ok" {
        if response["target"] != request["target"]
            || response["generation"] != request["generation"]
        {
            return Err("wrong_context");
        }
        let write = operation(request).unwrap()["effect"] == "write";
        if write
            && (response.get("receipt_id").is_none()
                || response["version"].as_u64() <= request["expected_version"].as_u64())
        {
            return Err("missing_confirmation");
        }
    }
    response["result"].as_str().ok_or("invalid_response")
}

pub fn read_request() -> Value {
    let mut request = EXAMPLES["request"].clone();
    for field in ["idempotency_key", "expected_version", "expires_at"] {
        request.as_object_mut().unwrap().remove(field);
    }
    request["operation"] = json!("access.preview");
    request["scope"]["permission"] = json!("path.read");
    request
}
