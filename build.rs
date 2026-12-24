use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=protocol/procwire.h");

    let bindings = bindgen::Builder::default()
        .header("protocol/procwire.h")
        .allowlist_type(".*PROCWIRE.*")
        .allowlist_var("PROCWIRE_.*")
        .generate()
        .expect("Failed to generate bindings");

    let out_dir = PathBuf::from(
        env::var("OUT_DIR").unwrap()
    );

    bindings
        .write_to_file(out_dir.join("bindings.rs"))
        .expect("Failed to write bindings");
}