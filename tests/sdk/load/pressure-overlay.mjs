import assert from 'node:assert/strict';

function change(text,anchor,replacement){
  assert.equal(text.split(anchor).length,2,'diagnostic anchor changed');
  return text.replace(anchor,()=>replacement);
}
export function instrument(listener,rpc,auth,local=false){
assert.ok(listener.includes('slots: Arc::new(Semaphore::new(32))'));
listener=change(listener,'struct Channel {',`static SLOTS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();

pub(crate) fn record(event: &'static str) {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    // NoPermits is the observation at acquisition. A permit might already
    // have been returned when inspecting the semaphore a second time.
    let occupied = if event == "full" { 32 } else { 32 - SLOTS.get().unwrap().available_permits() };
    eprintln!("T227 {ms} {event} {occupied}");
}

struct Channel {`);
listener=change(listener,'let mut server = axum_server::from_tcp',`assert!(SLOTS.set(auth.slots.clone()).is_ok());
        record("ready");
        let mut server = axum_server::from_tcp`);
listener=change(listener,'self.slots.clone().try_acquire_owned();',
  `self.slots.clone().try_acquire_owned().inspect_err(|err| {
            if matches!(err, tokio::sync::TryAcquireError::NoPermits) { record("full"); }
        });`);
listener=change(listener,'handshake.await?;', 'handshake.await.inspect_err(|_| record("tls"))?;');
listener=change(listener,'let work = async {','let mut dispatched = false;\n    let work = async {');
listener=change(listener,'adapter::dispatch(&db,','dispatched = true;\n        adapter::dispatch(&db,');
listener=change(listener,'_ => denied(),',`Ok(Err(())) => {
            record(if dispatched { "dispatch" } else { "request" });
            denied()
        }
        Err(_) => { record("timeout"); denied() }`);
rpc=change(rpc,'_ => database::open(&db.config).await.map_err(|_| ())?',
  '_ => database::open(&db.config).await.map_err(|_| crate::adapter_tls::record("connect"))?');
rpc=change(rpc,'    .map_err(|_| ())?;\n    if let Some(mut slot)',`    .map_err(|err| {
        crate::adapter_tls::record(if err.code().is_some_and(|c| c.code() == "40P01") {
            "deadlock"
        } else { "sql" })
    })?;
    if let Some(mut slot)`);
rpc=change(rpc,'\n        .ok_or(())?;\n    serde_json::from_str(value).map_err(|_| ())\n}\n\n#[cfg(test)]',
  '\n        .ok_or_else(|| crate::adapter_tls::record("empty"))?;\n    serde_json::from_str(value).map_err(|_| ())\n}\n\n#[cfg(test)]');
// Report only the explicit false result, never SQL errors or request contents.
auth=change(auth,'            .await?\n            .get(0),\n    )\n}\nasync fn success',
  '            .await.inspect(|row| { if !row.get::<_,bool>(0) { crate::adapter_tls::record("reservation"); } })?\n            .get(0),\n    )\n}\nasync fn success');
auth=change(auth,'service.slots.try_acquire().map_err(|_| Denied)?',
  'service.slots.try_acquire().map_err(|_| { if action == "login" { crate::adapter_tls::record("login_full"); } Denied })?');
auth=change(auth,'reserve(db, login, r).await?;', 'reserve(db, login, r).await.inspect_err(|_| crate::adapter_tls::record("login_reserve"))?;');
auth=change(auth,'phc.clone()).await?;', 'phc.clone()).await.inspect_err(|_| crate::adapter_tls::record("login_password"))?;');
auth=change(auth,'self.consume(&tx, &id, r.field("code")?, true).await?;',
  'self.consume(&tx, &id, r.field("code")?, true).await.inspect_err(|_| crate::adapter_tls::record("login_factor"))?;');
if(local){
  rpc=change(rpc,'    let mut slot = if hash.is_some()', '    let start = std::time::Instant::now();\n    let mut slot = if hash.is_some()');
  rpc=change(rpc,'    let client = match slot.', '    let acquired = start.elapsed().as_micros();\n    let client = match slot.');
  rpc=change(rpc,'    let row = if files {','    let sql = start.elapsed().as_micros();\n    let row = if files {');
  rpc=change(rpc,'    if let Some(mut slot) = slot {',
    '    if slot.is_some() { eprintln!("T227-stage {} {} {}", acquired, sql-acquired, start.elapsed().as_micros()-sql); }\n    if let Some(mut slot) = slot {');
  rpc=change(rpc,'        Some(db.decision_slot().await)', '        crate::adapter_tls::record("enter");\n        Some(db.decision_slot().await)');
}
return [listener,rpc,auth];
}
