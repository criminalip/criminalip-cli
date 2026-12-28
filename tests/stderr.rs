use std::process::{Command, Stdio};

#[test]
fn a_closed_stderr_keeps_the_exit_code() {
    let dir = std::env::temp_dir().join(format!("cip-stderr-test-{}", std::process::id()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_cip"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CIP_") {
            command.env_remove(name);
        }
    }
    command
        .args(["domain", "check", "example.com", "--debug"])
        .env("CIP_BASE_URL", "http://127.0.0.1:9")
        .env("CIP_API_KEY", "testkey-0123456789abcdef")
        .env("CIP_DATA_DIR", &dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for name in ["ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env_remove(name);
    }
    let mut child = command.spawn().unwrap();
    // The failure line comes after a failed connection, so it is written after this end of the pipe is gone.
    drop(child.stderr.take());
    let status = child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(status.code(), Some(1));
}
