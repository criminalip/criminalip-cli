use std::process::Command;

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| text.split_whitespace().nth(1).map(str::to_string))
        .unwrap_or_default();
    println!("cargo:rustc-env=CIP_RUSTC_VERSION={version}");
    println!("cargo:rerun-if-changed=build.rs");
    // setup.rs embeds this folder, and the compiler does not see a file that is new or gone in it
    println!("cargo:rerun-if-changed=skills");
    for var in ["CIP_COMMIT", "CIP_DATE"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
}
