//! Runs the hooks of the plugin, on Windows their PowerShell twins; the session start hook gets the
//! real `cip` on PATH.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// The hook as the manifest of this system starts it.
fn hook(name: &str) -> Command {
    let plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../skills/hooks/hooks.json")).unwrap();
    let script = ["SessionStart", "PreToolUse"]
        .iter()
        .filter_map(|event| manifest["hooks"][event][0]["hooks"][0]["command"].as_str())
        .find(|command| command.contains(name))
        .unwrap();
    let mut command = if cfg!(windows) {
        let mut command = Command::new("powershell");
        command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        command
    } else {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    };
    command
        .env("CLAUDE_PLUGIN_ROOT", plugin)
        .env_remove("PLUGIN_ROOT")
        .env_remove("CIP_HOOK_HOST");
    command
}

fn path_with(dir: &Path) -> std::ffi::OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs = std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&path));
    std::env::join_paths(dirs).unwrap()
}

fn note(data_dir: &Path) -> String {
    let bin = Path::new(env!("CARGO_BIN_EXE_cip")).parent().unwrap();
    let out = hook("check-cip")
        .env("PATH", path_with(bin))
        .env("CIP_DATA_DIR", data_dir)
        .env("CIP_NO_UPDATE_NOTIFIER", "1")
        .env_remove("CIP_API_KEY")
        .output()
        .unwrap();
    assert!(out.status.success());
    let answer = String::from_utf8(out.stdout).unwrap();
    if answer.is_empty() {
        return answer;
    }
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    let context = &answer["hookSpecificOutput"]["additionalContext"];
    context.as_str().unwrap_or_default().to_string()
}

#[test]
fn the_start_hook_tells_a_missing_key_from_broken_settings() {
    let dir = std::env::temp_dir().join(format!("cip-hook-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(note(&dir).starts_with("[cip plugin] cip has no API key"));

    let store = dir.join("credentials.json");
    std::fs::write(&store, "{").unwrap();
    let broken = note(&dir);
    assert!(broken.starts_with("[cip plugin] cip cannot read its settings"));
    std::fs::remove_file(&store).unwrap();
    // This one stops cip version as well.
    let config = dir.join("config.yaml");
    std::fs::write(&config, "quiet: [").unwrap();
    assert_eq!(note(&dir), broken);
    std::fs::remove_file(&config).unwrap();

    let key = "testkey-0123456789abcdef";
    let one = format!(r#"{{"active":"default","keys":[{{"name":"default","api_key":"{key}"}}]}}"#);
    std::fs::write(&store, one).unwrap();
    assert_eq!(note(&dir), "");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn scan_guard(input: &str, host: &str) -> std::process::Output {
    let mut child = hook("scan-guard")
        .env("CIP_HOOK_HOST", host)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// The question the scan guard asks about a command: public, private, lite, or none.
fn guarded(command: &str) -> &'static str {
    let input = serde_json::json!({"tool_input": {"command": command}});
    let out = scan_guard(&input.to_string(), "");
    assert!(out.status.success(), "{command}");
    let answer = String::from_utf8(out.stdout).unwrap();
    let policy = include_str!("../skills/hooks/scan-policy.tsv");
    for (kind, want) in [
        ("full-public", "ask"),
        ("full-private", "ask"),
        ("lite", "deny"),
    ] {
        let mut lines = policy.lines().map(|l| l.split('\t').collect::<Vec<_>>());
        let line = lines.find(|l| l[0] == kind).unwrap();
        if answer.contains(line[2]) {
            let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
            let decision = &answer["hookSpecificOutput"]["permissionDecision"];
            assert_eq!(decision, want, "{command}");
            return kind;
        }
    }
    assert!(
        !answer.contains("permissionDecision"),
        "{command}: {answer}"
    );
    "none"
}

#[test]
fn the_scan_guard_sees_the_scan_the_shell_would_run() {
    for (command, want) in [
        ("cip domain check a.com", "none"),
        ("cip domain full scan a.com", "full-public"),
        ("cip domain full scan a.com --private", "full-private"),
        ("cip domain lite scan a.com", "lite"),
        // The value of a flag is not the kind of scan.
        ("cip domain -f full lite scan a.com", "lite"),
        ("cip domain -f full -o scan lite scan a.com", "lite"),
        ("cip domain -f scan full scan a.com", "full-public"),
        ("cip domain full scan lite.com --private", "full-private"),
        // A comment is not run.
        ("# cip domain full scan a.com", "none"),
        ("cip domain full scan a.com # --private", "full-public"),
        ("cip domain full scan a.com;# --private", "full-public"),
        // What follows a comment is.
        ("# don't\ncip domain full scan a.com", "full-public"),
        ("ls # don't\ncip domain lite scan a.com", "lite"),
        // These are not comments.
        ("echo a#b; cip domain full scan a.com", "full-public"),
        ("echo ${#a}; cip domain full scan a.com", "full-public"),
        ("echo '#' ; cip domain full scan a.com", "full-public"),
        ("echo \\# ; cip domain full scan a.com", "full-public"),
        (
            "cmd /c \"echo # & cip domain full scan a.com\"",
            "full-public",
        ),
        ("sh -c 'cip domain full scan a.com'", "full-public"),
        // Help scans nothing.
        ("cip domain lite scan --help", "none"),
        ("cip help domain full scan", "none"),
        (
            "cip domain full scan a.com --private --help",
            "full-private",
        ),
        ("cip domain full scan >--help a.com", "full-public"),
        ("cip domain full scan a.com # --help", "full-public"),
        // One command over two lines, in sh and in PowerShell.
        ("cip domain full scan a.com \\\n  --private", "full-private"),
        (
            "cip domain full scan a.com \\\r\n  --private",
            "full-private",
        ),
        ("cip domain full scan a.com `\n  --private", "full-private"),
        ("cip domain full scan a.com\n echo --private", "full-public"),
        ("# note \\\ncip domain full scan a.com", "full-public"),
        ("echo `date`\ncip domain full scan a.com", "full-public"),
        ("cip domain lite scan>out.json a.com", "lite"),
        // An apostrophe or a quote in a here-document.
        (
            "cat <<E\nIt isn't done.\nE\ncip domain lite scan a.com",
            "lite",
        ),
        (
            "cat <<E\n6\" wide\nE\ncip domain full scan a.com --private",
            "full-private",
        ),
        ("cat <<E\nisn't\n# cip domain lite scan a.com\nE", "none"),
        ("c\"ip\" domain full sc'an' a.com", "full-public"),
        // An escaped quote opens nothing.
        (
            r"echo 'the client'\''s site' && cip domain full scan a.com",
            "full-public",
        ),
        (r"echo it\'s ok; cip domain lite scan a.com", "lite"),
        (r#"echo 6\" ; cip domain lite scan a.com"#, "lite"),
        (r"C:\tools\cip.exe domain lite scan a.com", "lite"),
        // A program named by a variable or a substitution.
        ("$(command -v cip) domain lite scan a.com", "lite"),
        (
            "\"$CIP_BIN\" domain full scan a.com --private",
            "full-private",
        ),
        (
            "& (Get-Command cip).Source domain full scan a.com",
            "full-public",
        ),
        ("$(command -v cip) domain full status 7", "none"),
        ("\"$BIN\" domain lite scan a.com", "lite"),
    ] {
        assert_eq!(guarded(command), want, "{command}");
    }
}

/// hooks.json blocks the command when the guard fails, so input it cannot read must fail.
#[test]
fn the_scan_guard_fails_on_input_it_cannot_read() {
    for input in [
        "",
        "{",
        r#"{"tool_input":{}}"#,
        r#"{"tool_input":{"command":1}}"#,
    ] {
        assert!(!scan_guard(input, "").status.success(), "{input}");
    }
}

/// Codex drops the question of an `ask`, so it gets a refusal.
#[test]
fn codex_is_refused_every_scan() {
    for command in [
        "cip domain full scan a.com",
        "cip domain full scan a.com --private",
        "cip domain lite scan a.com",
    ] {
        let input = serde_json::json!({"tool_input": {"command": command}});
        let out = scan_guard(&input.to_string(), "codex");
        let answer: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let decision = &answer["hookSpecificOutput"]["permissionDecision"];
        assert_eq!(decision, "deny", "{command}");
    }
}

/// A manifest that is not valid JSON would leave the plugin without its guard.
#[test]
fn both_manifests_block_when_the_guard_fails() {
    for text in [
        include_str!("../skills/hooks/hooks.json"),
        include_str!("../skills/hooks/codex-hooks.json"),
    ] {
        let manifest: serde_json::Value = serde_json::from_str(text).unwrap();
        let guard = &manifest["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(guard["onFailure"], "block");
        assert!(guard["command"].as_str().unwrap().contains("scan-guard.sh"));
        let matcher = manifest["hooks"]["PreToolUse"][0]["matcher"].as_str();
        assert!(matcher.is_some_and(|tools| tools.split('|').any(|tool| tool == "Bash")));
    }
    let claude: serde_json::Value =
        serde_json::from_str(include_str!("../skills/hooks/hooks.json")).unwrap();
    assert_eq!(
        claude["hooks"]["PreToolUse"][0]["matcher"],
        "Bash|PowerShell"
    );
}

/// The guard has 10 seconds, and a command it cannot check in time is blocked.
#[test]
fn a_long_command_without_a_scan_is_let_through_quickly() {
    let text = "a line that names cip, 'quotes' and (more)\n".repeat(10_000);
    let started = std::time::Instant::now();
    assert_eq!(guarded(&text), "none");
    assert!(started.elapsed().as_secs() < 8, "{:?}", started.elapsed());
}

/// A stand-in cip, because the check for a new version would reach the network.
#[cfg(unix)]
#[test]
fn the_start_hook_tells_of_a_new_version_once_a_day() {
    let dir = std::env::temp_dir().join(format!("cip-hook-new-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("cip");
    let script = format!(
        "#!/bin/sh\ncase $1 in\nconfig) echo 'data dir: {}/data' ;;\nversion) echo 'cip 0.3.6' ;;\n\
         update) echo '{{\"update_available\":true,\"latest\":\"9.9.9\"}}' ;;\nesac\n",
        dir.display()
    );
    std::fs::write(&fake, script).unwrap();
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let start = || {
        let out = hook("check-cip")
            .env("PATH", path_with(&dir))
            .env_remove("CIP_NO_UPDATE_NOTIFIER")
            .env_remove("CI")
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(start().contains("cip v9.9.9 is available (this is v0.3.6)"));
    assert_eq!(start(), "");
    std::fs::remove_dir_all(&dir).unwrap();
}
