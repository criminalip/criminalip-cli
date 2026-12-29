//! `cip setup` against stand-ins for the programs `claude` and `codex`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Its child writes the file `left` after 3 seconds, unless it is ended before.
const SILENT: &str = if cfg!(windows) {
    "cmd /c \"ping -n 4 127.0.0.1 >nul & echo x>\"%~dp0left\"\"\r\nping -n 30 127.0.0.1 >nul"
} else {
    "sh -c 'sleep 3; echo x >\"$0/left\"' \"$(dirname \"$0\")\"\nsleep 30"
};

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cip-setup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn program(dir: &Path, name: &str, body: &str) {
    if cfg!(windows) {
        let text = format!("@echo off\r\n{body}\r\n");
        std::fs::write(dir.join(format!("{name}.cmd")), text).unwrap();
        return;
    }
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn setup(dir: &Path, tools: &str, limit_ms: &str) -> (String, String, i32) {
    let old = std::env::var_os("PATH").unwrap();
    let path = std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&old));
    let out = Command::new(env!("CARGO_BIN_EXE_cip"))
        .args(["setup", "--agent", tools])
        .env("PATH", std::env::join_paths(path).unwrap())
        .env("CIP_DATA_DIR", dir.join("data"))
        .env("CIP_API_KEY", "testkey-0123456789abcdef")
        .env("CIP_SETUP_ANSWER_MS", limit_ms)
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (
        text(&out.stdout),
        text(&out.stderr),
        out.status.code().unwrap(),
    )
}

// Only a development build reads the shorter limit.
#[cfg(debug_assertions)]
#[test]
fn a_codex_that_never_answers_is_ended_and_claude_code_gets_its_skills() {
    let dir = folder("silent");
    program(&dir, "claude", "echo []");
    program(&dir, "codex", SILENT);
    let start = Instant::now();
    let (stdout, stderr, code) = setup(&dir, "claude,codex", "1000");
    let took = start.elapsed();
    let why = "'codex plugin marketplace list --json' gave no answer in 1 seconds";
    assert!(stdout.contains("✓ Claude Code"), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!("not installed: {why}")),
        "{stdout}"
    );
    assert!(stderr.contains(why), "{stderr}");
    assert_eq!(code, 2);
    std::thread::sleep(Duration::from_secs(5).saturating_sub(took));
    assert!(!dir.join("left").exists(), "a program of codex lived on");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_answer_in_time_installs_as_before() {
    let dir = folder("answers");
    program(&dir, "claude", "echo []");
    let answer = r#"{"marketplaces":[],"installed":[]}"#;
    let quote = if cfg!(windows) { "" } else { "'" };
    program(&dir, "codex", &format!("echo {quote}{answer}{quote}"));
    let (stdout, stderr, code) = setup(&dir, "claude,codex", "30000");
    assert!(stdout.contains("✓ Claude Code"), "{stdout}{stderr}");
    assert!(stdout.contains("✓ Codex"), "{stdout}{stderr}");
    assert_eq!((stderr.as_str(), code), ("", 0));
    let _ = std::fs::remove_dir_all(&dir);
}
