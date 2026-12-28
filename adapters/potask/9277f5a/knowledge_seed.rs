//! Private M11 pilot control. Only create a new directory under a test-owned root.
use potask_store::Store;
use serde_json::json;
use std::path::Path;

fn main() {
    assert_eq!(potask_store::SCHEMA_VERSION, 6);
    let root = Path::new("source");
    if std::env::args().nth(1).as_deref() == Some("reject-v7") {
        assert!(matches!(Store::open(root), Err(e) if e.code == "unsupported_version"));
        return;
    }
    std::fs::create_dir(root).unwrap();
    Store::init(root, "first").unwrap();
    let store = Store::open(root).unwrap();
    store.knowledge_enable_for("m11-private-epoch").unwrap();
    store
        .call(
            "auth.activate",
            "",
            json!({"username":"lead","password":"testing-password","code":"first"}),
        )
        .unwrap();
}
