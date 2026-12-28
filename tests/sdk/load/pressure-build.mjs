// Instrument ONLY a clean Actions checkout used for the disposable WAL jobs.
// No build flag, logging option or diagnostic route in the shipped issuer.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync} from 'node:fs';

assert.equal(process.env.GITHUB_ACTIONS,'true');
assert.equal(process.env.GITHUB_WORKFLOW,'PSina T227 WAL and checkpoints');
execFileSync('git',['diff','--quiet','HEAD','--','src']);
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
function change(text,anchor,replacement){
  assert.equal(text.split(anchor).length,2,'diagnostic anchor changed');
  return text.replace(anchor,()=>replacement);
}
const tls='src/adapter_tls.rs',db='src/adapter.rs';
let listener=read(tls),rpc=read(db);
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
rpc=change(rpc,'database::open(&db.config).await.map_err(|_| ())?',
  'database::open(&db.config).await.map_err(|_| crate::adapter_tls::record("connect"))?');
rpc=change(rpc,'    .map_err(|_| ())?;\n    if let Some(mut slot)',`    .map_err(|err| {
        crate::adapter_tls::record(if err.code().is_some_and(|c| c.code() == "40P01") {
            "deadlock"
        } else { "sql" })
    })?;
    if let Some(mut slot)`);
rpc=change(rpc,'    .ok_or(())?;\n    serde_json::from_str(value)',
  '    .ok_or_else(|| crate::adapter_tls::record("empty"))?;\n    serde_json::from_str(value)');
writeFileSync(tls,listener);
writeFileSync(db,rpc);
