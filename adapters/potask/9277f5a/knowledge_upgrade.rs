//! Compile in the patched crate, with the original v6 example in POTASK_OLD.
use potask_store::{Store, backup};
use rusqlite::Connection;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

fn db(path: &Path) -> Connection {
    Connection::open_with_flags(
        path.join("potask.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}

fn source_state(path: &Path, version: i64) {
    let c = db(path);
    let schema: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(schema, version);
    let epoch: String = c
        .query_row("SELECT epoch FROM knowledge_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(epoch, "m11-private-epoch");
}

#[test]
fn upgrade_preserves_local_epoch_and_portable_backup_carries_no_authority() {
    let old = PathBuf::from(std::env::var_os("POTASK_OLD").unwrap())
        .join("target/debug/examples")
        .join(format!("knowledge_seed{}", std::env::consts::EXE_SUFFIX))
        .canonicalize()
        .unwrap();
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("source");
    let snapshot = work.path().join("portable");
    let restored = work.path().join("restored");
    let legacy = || {
        let mut cmd = Command::new(&old);
        cmd.current_dir(work.path());
        cmd
    };
    assert!(legacy().status().unwrap().success());
    source_state(&root, 6);
    let store = Store::open(&root).unwrap();
    source_state(&root, 7);
    store.knowledge_enable_for("m11-private-epoch").unwrap();
    let login = || {
        store.call(
            "auth.login",
            "",
            json!({"username":"lead","password":"testing-password"}),
        )
    };
    let user = login().unwrap();
    let invoke = |op, mut input: serde_json::Value| {
        input["installation"] = json!("pilot");
        store.psina(op, input).unwrap()
    };
    let local = invoke("identify", json!({"token":user["token"]}));
    assert_eq!(local["local_id"], user["user_id"]);
    invoke(
        "link",
        json!({"local_id":user["user_id"],"subject":"artist","token":user["token"]}),
    );
    invoke("mode", json!({"mode":"managed"}));
    assert!(login().is_err());
    backup::create(&root, &snapshot).unwrap();
    backup::verify(&snapshot).unwrap();
    source_state(&root, 7);
    for path in [&snapshot, &restored] {
        if path == &restored {
            backup::restore(&snapshot, &restored, "renew").unwrap();
        }
        let safe: bool = db(path).query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name GLOB 'knowledge_*')
             AND NOT EXISTS(SELECT 1 FROM psina_links)
             AND NOT EXISTS(SELECT 1 FROM psina_pilot)
             AND NOT EXISTS(SELECT 1 FROM psina_logins)
             AND NOT EXISTS(SELECT 1 FROM psina_lease_grants WHERE revoked=0)
             AND EXISTS(SELECT 1 FROM psina_state WHERE installation IS NULL AND mode='standalone')",
            [], |r| r.get(0)).unwrap();
        assert!(safe);
    }
    let recovered = Store::open(&restored).unwrap();
    let restored_owner = recovered
        .call(
            "auth.activate",
            "",
            json!({"username":"lead","password":"testing-password","code":"renew"}),
        )
        .unwrap();
    assert_eq!(restored_owner["user_id"], user["user_id"]);
    backup::resume(&restored).unwrap();
    assert!(legacy().arg("reject-v7").status().unwrap().success());
    source_state(&root, 7);
    invoke("mode", json!({"mode":"standalone"}));
    assert_eq!(login().unwrap()["user_id"], user["user_id"]);
    source_state(&root, 7);
}
