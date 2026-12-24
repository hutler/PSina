use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=web/lab.html");
    let page = fs::read_to_string("web/lab.html").expect("read lab page");
    assert!(page.contains("{{version}}"));
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(
        out.join("lab.html"),
        page.replace("{{version}}", env!("CARGO_PKG_VERSION")),
    )
    .unwrap();
}
