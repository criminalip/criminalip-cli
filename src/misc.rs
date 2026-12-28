use super::json::{Value, object, scalar};

pub fn version_info() -> Value {
    let mut v = object([("version", env!("CARGO_PKG_VERSION").into())]);
    for (key, value) in [
        ("commit", option_env!("CIP_COMMIT")),
        ("date", option_env!("CIP_DATE")),
    ] {
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            v[key] = value.into();
        }
    }
    let (os, arch) = platform();
    v["rust"] = format!("rustc {}", env!("CIP_RUSTC_VERSION")).into();
    v["os"] = os.into();
    v["arch"] = arch.into();
    v
}

/// `darwin`, `amd64` and `arm64` rather than Rust's names: the release files use these.
pub fn platform() -> (&'static str, &'static str) {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        os => os,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        arch => arch,
    };
    (os, arch)
}

pub fn short_version(n: &Value) -> String {
    let mut parts: Vec<String> = ["commit", "date"]
        .iter()
        .filter_map(|k| {
            n.get(k)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(String::from)
        })
        .collect();
    parts.push(scalar(n, "rust"));
    parts.push(format!("{}/{}", scalar(n, "os"), scalar(n, "arch")));
    format!("cip {} ({})\n", scalar(n, "version"), parts.join(", "))
}
