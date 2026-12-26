//! Windows SCM entry points. Both modes run in an own-process service.
//! The temporary initializer uses the database's virtual account.
use std::{
    ffi::{OsString, c_void},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    sync::{Mutex, OnceLock},
};
use tokio::{runtime::Handle, sync::Notify};

type ServiceMain = extern "system" fn(u32, *mut *mut u16);
type Handler = extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;
#[repr(C)]
struct Entry {
    name: *mut u16,
    callback: Option<ServiceMain>,
}
#[repr(C)]
struct Status {
    kind: u32,
    state: u32,
    controls: u32,
    error: u32,
    specific: u32,
    checkpoint: u32,
    hint: u32,
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const Entry) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        callback: Handler,
        context: *mut c_void,
    ) -> usize;
    fn SetServiceStatus(handle: usize, status: *const Status) -> i32;
}

const STOPPED: u32 = 1;
const START_PENDING: u32 = 2;
const STOP_PENDING: u32 = 3;
const RUNNING: u32 = 4;
const STOP: u32 = 1;
const INTERROGATE: u32 = 4;
const SHUTDOWN: u32 = 5;

struct Service {
    init: bool,
    name: Vec<u16>,
    path: PathBuf,
    runtime: Handle,
}
static SERVICE: OnceLock<Service> = OnceLock::new();
static SIGNAL: Notify = Notify::const_new();
static SCM: Mutex<Option<usize>> = Mutex::new(None);

// The status lock serializes HandlerEx and ServiceMain, including closing
// the SCM status handle exactly once on the final STOPPED notification.
fn report(state: u32, error: u32) -> Result<(), &'static str> {
    let mut slot = SCM.lock().map_err(|_| "service_lock_failed")?;
    let handle = slot.ok_or("service_not_registered")?;
    let (checkpoint, hint) = match state {
        START_PENDING => (1, 120_000),
        STOP_PENDING => (1, 15_000),
        _ => (0, 0),
    };
    let status = Status {
        kind: 0x10, // SERVICE_WIN32_OWN_PROCESS
        state,
        controls: if state == RUNNING { 1 | 4 } else { 0 }, // ACCEPT_STOP and ACCEPT_SHUTDOWN
        error,
        specific: 0,
        checkpoint,
        hint,
    };
    if state == STOPPED {
        *slot = None;
    }
    // SAFETY: RegisterServiceCtrlHandlerExW returned a non-null handle,
    // serialized above. Status is a live repr(C) SERVICE_STATUS.
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err("service_status_failed");
    }
    Ok(())
}

pub fn active() -> bool {
    SERVICE.get().is_some()
}
pub fn running() -> Result<(), &'static str> {
    if active() {
        report(RUNNING, 0)?;
    }
    Ok(())
}
pub async fn shutdown() {
    SIGNAL.notified().await;
}

extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        STOP | SHUTDOWN => {
            let _ = report(STOP_PENDING, 0);
            SIGNAL.notify_one();
            0
        }
        INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

fn execute(service: &Service) -> Result<(), &'static str> {
    report(START_PENDING, 0)?;
    if service.init {
        let working = service.path.join("db");
        let init = service.path.join(r"payload\postgres\bin\initdb.exe");
        let mut password = OsString::from("--pwfile=");
        password.push(working.join("initpw"));
        let target = working.join("new");
        if target.try_exists().unwrap_or(true) || working.join("data").try_exists().unwrap_or(true)
        {
            return Err("cluster_exists");
        }
        let status = Command::new(init)
            .current_dir(&working)
            .arg("-D")
            .arg(target)
            .args([
                "-U",
                "psina_local",
                "--auth=scram-sha-256",
                "--no-locale",
                "--encoding=UTF8",
            ])
            .arg(password)
            .env("LC_ALL", "C")
            .env("TEMP", &working)
            .env("TMP", &working)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "initdb_launch_failed")?;
        if !status.success() {
            return Err("initdb_failed");
        }
        // The one-shot service is ready only after the tool has exited
        // successfully. ServiceMain will immediately close the SCM handle.
        return running();
    }
    let cfg = crate::config::read(&service.path)?;
    service.runtime.block_on(crate::server::serve(cfg, false))
}

extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let Some(service) = SERVICE.get() else { return };
    // SAFETY: the terminated name and callback have static lifetime. No
    // context is passed, and the handler never dereferences event pointers.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(service.name.as_ptr(), control, std::ptr::null_mut())
    };
    if handle == 0 {
        return;
    }
    let Ok(mut slot) = SCM.lock() else { return };
    *slot = Some(handle);
    drop(slot);
    let ok = matches!(std::panic::catch_unwind(|| execute(service)), Ok(Ok(())));
    let _ = report(STOPPED, if ok { 0 } else { 1064 }); // ERROR_EXCEPTION_IN_SERVICE
}

pub fn run(args: &[OsString]) -> Option<ExitCode> {
    let [mode, path] = args else { return None };
    let init = match mode.to_str()? {
        "windows-service" => false,
        "windows-initdb" => true,
        _ => return None,
    };
    let path = PathBuf::from(path);
    let mut name: Vec<u16> = if init { "PSinaDB" } else { "PSina" }
        .encode_utf16()
        .chain([0])
        .collect();
    if !path.is_absolute()
        || SERVICE
            .set(Service {
                init,
                name: name.clone(),
                path,
                runtime: Handle::current(),
            })
            .is_err()
    {
        return Some(ExitCode::FAILURE);
    }
    let table = [
        Entry {
            name: name.as_mut_ptr(),
            callback: Some(service_main),
        },
        Entry {
            name: std::ptr::null_mut(),
            callback: None,
        },
    ];
    // SAFETY: both entries and the NUL-terminated name stay live during the
    // blocking dispatch call. SCM calls service_main on its own OS thread.
    let connected = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    Some(if connected != 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
