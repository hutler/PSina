//! The browser never supplies a service identity and the adapter never
//! supplies an authenticated PSina actor. Keep bearer credentials out of SQL.
use crate::database;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Mutex;
use tokio_postgres::{Client, Config};

// One pool per adapter listener. Only single-statement decision RPCs may
// reuse these sessions. No login, receipt or operator SQL ever runs on them.
pub struct AdapterDb {
    config: Config,
    next: AtomicUsize,
    decisions: [Mutex<Option<Client>>; 4],
}

impl AdapterDb {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            next: AtomicUsize::new(0),
            decisions: Default::default(),
        }
    }
}

pub async fn dispatch(
    db: &AdapterDb,
    id: &str,
    fingerprint: &str,
    mut body: Value,
) -> Result<Value, ()> {
    if body["schema_version"].as_u64() != Some(1)
        || body.get("installation").is_some()
        || body["action"].as_str().is_none()
    {
        return Err(());
    }
    let mut hash = None;
    let machine = body["action"] == "machine";
    let receipt = body["action"] == "machine-result";
    let files = body["action"] == "files-check";
    if machine {
        body = crate::proof::verify(id, body)?;
    }
    if !machine && (body["action"] == "check" || files) {
        let token = body
            .as_object_mut()
            .ok_or(())?
            .remove("access_token")
            .ok_or(())?;
        let token = token.as_str().filter(|s| s.len() == 43).ok_or(())?;
        hash = Some(Sha256::digest(token.as_bytes()).to_vec());
    }
    let mut slot = if hash.is_some() {
        let n = db.next.fetch_add(1, Ordering::Relaxed) % db.decisions.len();
        Some(db.decisions[n].lock().await)
    } else {
        None
    };
    // Return the backend only on success. A cancellation or disconnect drops
    // this client and fails closed without replaying the interrupted request.
    let client = match slot.as_mut().and_then(|s| s.take()) {
        Some(client) if !client.is_closed() => client,
        _ => database::open(&db.config).await.map_err(|_| ())?,
    };
    let json = body.to_string();
    let row = if files {
        client
            .query_one(
                "SELECT psina.files_rpc($1,$2,$3::text::jsonb,$4)::text",
                &[&id, &fingerprint, &json, &hash],
            )
            .await
    } else if machine
        && body["action"]
            .as_str()
            .is_some_and(|a| a.starts_with("agent/"))
    {
        client
            .query_one(
                "SELECT psina.agent_scope($1,$2,$3::text::jsonb)::text",
                &[&id, &fingerprint, &json],
            )
            .await
    } else if machine || receipt {
        client
            .query_one(
                "SELECT psina.machine_rpc($1,$2,$3::text::jsonb,$4)::text",
                &[&id, &fingerprint, &json, &machine],
            )
            .await
    } else {
        client
            .query_one(
                "SELECT psina.adapter_rpc($1,$2,$3::text::jsonb,$4)::text",
                &[&id, &fingerprint, &json, &hash],
            )
            .await
    }
    .map_err(|_| ())?;
    if let Some(mut slot) = slot {
        *slot = Some(client);
    }
    let value = row
        .try_get::<_, Option<&str>>(0)
        .map_err(|_| ())?
        .ok_or(())?;
    serde_json::from_str(value).map_err(|_| ())
}
