use std::path::{Path, PathBuf};
use std::process::Command;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn data_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cip-config-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cip_with(dir: &Path, args: &[&str], vars: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cip"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CIP_") {
            cmd.env_remove(name);
        }
    }
    cmd.args(args)
        .env("CIP_BASE_URL", "http://127.0.0.1:9")
        .env("CIP_API_KEY", "testkey-0123456789abcdef")
        .env("CIP_DATA_DIR", dir)
        .env("CIP_CREDENTIAL_STORE", "file")
        .envs(vars.iter().copied());
    let out = cmd.output().unwrap();
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn cip(dir: &Path, args: &[&str]) -> Run {
    cip_with(dir, args, &[])
}

fn get(dir: &Path, key: &str) -> String {
    cip(dir, &["config", "get", key]).stdout
}

#[test]
fn set_get_and_unset_round_trip() {
    let dir = data_dir("round-trip");
    assert_eq!(get(&dir, "timeouts.http"), "1m 5s\n");
    for (key, value, shown) in [
        ("timeouts.http", "90s", "1m 30s"),
        ("search.max-pages", "-1", "-1"),
        ("quiet", "true", "true"),
        ("cache.ttl", "0", "0s"),
        ("templates.ip.path", "my ip.tmpl", "my ip.tmpl"),
        ("output-format", "yaml", "yaml"),
    ] {
        let run = cip(&dir, &["config", "set", key, value]);
        assert_eq!((run.code, &*run.stdout, &*run.stderr), (0, "", ""), "{key}");
        assert_eq!(get(&dir, key), format!("{shown}\n"), "{key}");
    }
    let print = cip(&dir, &["config", "print"]).stdout;
    assert!(print.contains("timeouts:\n  http: 1m 30s\n"), "{print}");
    assert!(print.contains("cache:\n  ttl: 0s\n"), "{print}");

    let flag = cip(
        &dir,
        &["config", "get", "timeouts.http", "--timeout-http", "5s"],
    );
    assert_eq!(flag.stdout, "5s\n");
    let var = cip_with(
        &dir,
        &["config", "get", "cache.ttl"],
        &[("CIP_CACHE_TTL", "2m")],
    );
    assert_eq!(var.stdout, "2m\n");

    for _ in 0..2 {
        let run = cip(&dir, &["config", "unset", "timeouts.http"]);
        assert_eq!((run.code, &*run.stdout), (0, ""));
    }
    assert_eq!(get(&dir, "timeouts.http"), "1m 5s\n");
    let file = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    assert!(!file.contains("timeouts"), "{file}");
    assert!(file.contains("max-pages: -1"), "{file}");
}

#[test]
fn refusals_are_usage_errors_and_leave_the_file() {
    let dir = data_dir("refusals");
    let original = "# mine\nquiet: false\n";
    std::fs::write(dir.join("config.yaml"), original).unwrap();
    let lines: [&[&str]; 9] = [
        &["config", "set", "bogus", "1"],
        &["config", "get", "bogus"],
        &["config", "unset", "bogus"],
        &["config", "set", "search.max-pages", "0"],
        &["config", "set", "timeouts.http", "soon"],
        &["config", "set", "timeouts.http", "121s"],
        &["config", "set", "streaming", "maybe"],
        &["config", "set", "output-format", "xml"],
        &["config", "set", "retry-strategy.max-attempts", "many"],
    ];
    for args in lines {
        let run = cip(&dir, args);
        assert_eq!((run.code, &*run.stdout), (2, ""), "{args:?}");
        let fail: serde_json::Value = serde_json::from_str(run.stderr.trim()).unwrap();
        assert_eq!(fail["reason"], "usage", "{args:?}");
    }
    for key in ["api-key", "api_key"] {
        let run = cip(&dir, &["config", "set", key, "testkey-0123456789abcdef"]);
        assert_eq!(run.code, 2);
        let fail: serde_json::Value = serde_json::from_str(run.stderr.trim()).unwrap();
        assert_eq!(fail["next"], "cip auth login");
    }
    let file = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    assert_eq!(file, original);
    assert!(!file.contains("testkey"));

    let run = cip(&dir, &["config", "set", "debug", "true"]);
    assert_eq!(run.code, 0);
    assert!(run.stderr.contains("comments"), "{}", run.stderr);
    std::fs::write(dir.join("config.yaml"), original).unwrap();
    let quiet = cip(&dir, &["config", "set", "debug", "true", "-q"]);
    assert_eq!((quiet.code, &*quiet.stderr), (0, ""));
}

#[test]
fn streaming_and_a_format_it_cannot_write_are_not_stored_together() {
    let pairs = [["output-format", "yaml"], ["streaming", "true"]];
    for (i, [first, second]) in [[pairs[0], pairs[1]], [pairs[1], pairs[0]]]
        .into_iter()
        .enumerate()
    {
        let dir = data_dir(&format!("conflict-{i}"));
        let set = |[key, value]: [&str; 2]| cip(&dir, &["config", "set", key, value]);
        assert_eq!(set(first).code, 0);
        let before = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
        let run = set(second);
        assert_eq!(run.code, 2, "{second:?}");
        assert!(run.stderr.contains(r#""reason":"usage""#), "{}", run.stderr);
        let after = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
        assert_eq!(after, before);
    }

    // An earlier version could store both.
    let dir = data_dir("conflict-repair");
    std::fs::write(
        dir.join("config.yaml"),
        "output-format: yaml\nstreaming: true\n",
    )
    .unwrap();
    assert_eq!(cip(&dir, &["ip", "vpn", "1.1.1.1"]).code, 2);
    assert_eq!(cip(&dir, &["config", "print", "-S"]).code, 2);
    let run = cip(&dir, &["config", "unset", "streaming"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(cip(&dir, &["version"]).code, 0);
}

#[test]
fn a_wrong_value_in_the_file_can_be_repaired() {
    let dir = data_dir("repair");
    let file = dir.join("config.yaml");
    std::fs::write(&file, "output-format: xml\nquiet: true\n").unwrap();
    assert_eq!(cip(&dir, &["version"]).code, 2);
    // A flag wins over the file, so the wrong value is not used.
    assert_eq!(cip(&dir, &["version", "-o", "json"]).code, 0);
    assert_eq!(cip(&dir, &["config", "path"]).code, 0);
    let run = cip(&dir, &["config", "set", "output-format", "nope"]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    let run = cip(&dir, &["config", "unset", "output-format"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "quiet: true\n");
    for (text, code) in [("not-a-url", 2), ("https://api.criminalip.io", 0)] {
        let run = cip(&dir, &["config", "set", "base-url", text]);
        assert_eq!(run.code, code, "{text}");
    }
    let run = cip_with(
        &dir,
        &["config", "get", "spinner.start-stopwatch-after"],
        &[("CIP_SPINNER_START_STOPWATCH_AFTER", "0")],
    );
    assert_eq!(run.stdout, "0\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_key_given_in_the_wrong_place_is_not_printed() {
    let dir = data_dir("masked");
    let key = "wrongplace-0123456789";
    let joined = format!("--api-key{key}");
    let (with_key, activate) = (format!("--with-key={key}"), format!("--activate={key}"));
    for args in [
        &["auth", "login", key][..],
        &["auth", "login", &with_key],
        &["auth", key],
        &["config", "auth", key],
        &["config", "auth", "add", key],
        &["config", "auth", "add", &activate],
        &["config", "auth", "activate", key],
        &["config", "get", key],
        &[key],
        &[&joined, "ip", "vpn", "1.1.1.1"],
    ] {
        let run = cip(&dir, args);
        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("***"), "{}", run.stderr);
        assert!(!run.stderr.contains(key), "{}", run.stderr);
    }
    let empty = dir.join("empty.txt");
    std::fs::write(&empty, "\n").unwrap();
    let empty = empty.to_string_lossy();
    let run = cip(&dir, &["config", "auth", "add", "--value-file", &empty]);
    assert!(run.stderr.contains("has no key"), "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn logout_names_the_key_that_becomes_active() {
    let dir = data_dir("logout");
    let list = r#"{"active":"me","keys":[{"name":"work","api_key":"workkey-1234"},{"name":"me","api_key":"mykey-123456"}]}"#;
    std::fs::write(dir.join("credentials.json"), list).unwrap();
    let run = cip(&dir, &["auth", "logout"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stderr.contains(r#"active key is now "work""#),
        "{}",
        run.stderr
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn settings_changed_at_the_same_time_are_all_kept() {
    let dir = data_dir("together");
    let given = [
        ("timeouts.http", "90s"),
        ("search.max-pages", "2"),
        ("quiet", "true"),
        ("cache.ttl", "2h"),
        ("output-format", "yaml"),
        ("no-color", "true"),
    ];
    std::thread::scope(|scope| {
        for (key, value) in given {
            let dir = &dir;
            scope.spawn(move || assert_eq!(cip(dir, &["config", "set", key, value]).code, 0));
        }
    });
    let file = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    for (key, _) in given {
        let last = key.rsplit('.').next().unwrap();
        assert!(
            file.contains(&format!("{last}: ")),
            "{key} is lost:\n{file}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn a_linked_settings_file_stays_linked() {
    let dir = data_dir("linked");
    let real = dir.join("dotfiles.yaml");
    std::fs::write(&real, "quiet: true\n").unwrap();
    let link = dir.join("config.yaml");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(cip(&dir, &["config", "set", "quiet", "false"]).code, 0);
    assert!(link.is_symlink());
    assert_eq!(std::fs::read_to_string(&real).unwrap(), "quiet: false\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn two_wrong_values_are_repaired_one_at_a_time() {
    let dir = data_dir("two-wrong");
    let file = dir.join("config.yaml");
    let wrong = "output-format: xml\nretry-strategy:\n  backoff: nope\n";
    std::fs::write(&file, wrong).unwrap();
    assert_eq!(
        cip(&dir, &["config", "set", "output-format", "abc"]).code,
        2
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), wrong);
    let run = cip(&dir, &["config", "unset", "output-format"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stderr.contains("still needs repair"), "{}", run.stderr);
    let run = cip(&dir, &["config", "set", "retry-strategy.backoff", "fixed"]);
    assert_eq!((run.code, &*run.stderr), (0, ""));
    assert_eq!(cip(&dir, &["version"]).code, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_long_command_line_error_is_cut() {
    let dir = data_dir("long");
    let flag = format!("--{}", "x".repeat(1000));
    let message = |args: &[&str]| {
        let run = cip(&dir, args);
        let fail: serde_json::Value = serde_json::from_str(&run.stderr).unwrap();
        fail["message"].as_str().unwrap().len()
    };
    assert_eq!(message(&["version", &flag]), 240);
    assert!(message(&["version", "--debug", &flag]) > 1000);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_format_in_the_file_replaces_the_short_default() {
    let dir = data_dir("format");
    assert!(!cip(&dir, &["version"]).stdout.starts_with('{'));
    assert_eq!(
        cip(&dir, &["config", "set", "output-format", "json"]).code,
        0
    );
    assert!(cip(&dir, &["version"]).stdout.starts_with('{'));
    let run = cip(
        &dir,
        &["config", "set", "base-url", "HTTPS://api.criminalip.io"],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_empty_key_flag_is_refused_at_once() {
    let dir = data_dir("empty-key");
    for args in [
        &["auth", "login", "--api-key", ""][..],
        &["config", "auth", "add", "--value", ""],
        &["config", "auth", "add", "--value-file", ""],
        &["auth", "status", "--api-key", ""],
        &["ip", "vpn", "1.1.1.1", "--api-key", " "],
    ] {
        let run = cip(&dir, args);
        assert_eq!(run.code, 2);
        assert!(run.stderr.contains("is empty"), "{}", run.stderr);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_key_piped_by_powershell_is_stored_without_its_mark() {
    let dir = data_dir("mark");
    let text = "pipedkey-0123456789\r\n";
    let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for given in [
        [&[0xef, 0xbb, 0xbf], text.as_bytes()].concat(),
        [&[0xff, 0xfe], &*wide].concat(),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cip"))
            .args(["auth", "login", "--with-key"])
            .env_remove("CIP_API_KEY")
            .env("CIP_CREDENTIAL_STORE", "file")
            .env("CIP_DATA_DIR", &dir)
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        std::io::Write::write_all(&mut stdin, &given).unwrap();
        drop(stdin);
        assert!(child.wait().unwrap().success());
        let stored = std::fs::read_to_string(dir.join("credentials.json")).unwrap();
        assert!(stored.contains("\"pipedkey-0123456789\""), "{stored}");
        std::fs::remove_file(dir.join("credentials.json")).unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_missing_key_names_the_ways_to_enter_one() {
    let dir = data_dir("missing-key");
    for args in [
        &["auth", "login", "--with-key"][..],
        &["config", "auth", "add"],
    ] {
        let run = cip(&dir, args);
        assert_eq!(run.code, 2, "{}", run.stderr);
        let fail: serde_json::Value = serde_json::from_str(&run.stderr).unwrap();
        assert_eq!(fail["reason"], "api_key");
        assert_eq!(fail["message"], "no key on stdin");
        let next = fail["next"].as_str().unwrap();
        for way in ["in a terminal", "stdin", "CIP_API_KEY"] {
            assert!(next.contains(way), "{next}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_answer_that_is_no_key_leaves_the_stored_key() {
    let dir = data_dir("no-key");
    let stored =
        r#"{"active":"default","keys":[{"name":"default","api_key":"testkey-0123456789"}]}"#;
    std::fs::write(dir.join("credentials.json"), stored).unwrap();
    for args in [
        &["auth", "login", "--api-key", "y"][..],
        &["config", "auth", "add", "--value", "two words"],
    ] {
        let run = cip(&dir, args);
        assert_eq!(run.code, 2, "{}", run.stderr);
        assert!(run.stderr.contains("nothing was changed"), "{}", run.stderr);
    }
    let after = std::fs::read_to_string(dir.join("credentials.json")).unwrap();
    assert_eq!(after, stored);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_streaming_setting_leaves_other_commands_alone() {
    let dir = data_dir("streaming");
    assert_eq!(cip(&dir, &["config", "set", "streaming", "yes"]).code, 0);
    assert_eq!(cip(&dir, &["version", "-o", "yaml"]).code, 0);
    assert_eq!(cip(&dir, &["version", "-S", "-o", "yaml"]).code, 2);
    assert_eq!(cip(&dir, &["ip", "vpn", "1.1.1.1", "-o", "yaml"]).code, 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn zero_is_shown_as_the_default_it_means() {
    let dir = data_dir("zero");
    assert_eq!(cip(&dir, &["config", "set", "timeouts.http", "0"]).code, 0);
    assert_eq!(get(&dir, "timeouts.http"), "1m 5s\n");
    let run = cip(
        &dir,
        &["config", "set", "base-url", "http://api.criminalip.io"],
    );
    assert_eq!(run.code, 2, "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn clearing_the_cache_keeps_the_files_of_others() {
    let dir = data_dir("clear");
    let cache = dir.join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let answer = cache.join(format!("{}.json", "0a".repeat(16)));
    std::fs::write(&answer, "{}").unwrap();
    let photo = cache.join("photo.jpg");
    std::fs::write(&photo, "mine").unwrap();
    let clear = ["config", "cache", "clear"];
    assert_eq!(cip(&dir, &clear).code, 0);
    assert!(!answer.exists() && photo.exists());
    std::fs::remove_file(&photo).unwrap();
    assert_eq!(cip(&dir, &clear).code, 0);
    assert!(!cache.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_edit_keeps_what_it_does_not_own() {
    let dir = data_dir("not-ours");
    std::fs::create_dir_all(&dir).unwrap();
    let backup = dir.join("config.cip-tmp2026");
    std::fs::write(&backup, "mine").unwrap();
    let file = dir.join("config.yaml");
    let two = "quiet: false\n---\nother: 1\n";
    std::fs::write(&file, two).unwrap();
    let run = cip(&dir, &["config", "set", "quiet", "true"]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), two);
    assert!(backup.exists());
    for key in ["quiet", "output-format", "base-url", "timeouts.http"] {
        let run = cip(&dir, &["config", "set", key, "mykey-0123456789abcdef"]);
        assert_eq!(run.code, 2, "{}", run.stderr);
        assert!(!run.stderr.contains("0123456789"), "{}", run.stderr);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn logout_deletes_the_keys_of_a_linked_file_and_of_a_broken_write() {
    for all in [false, true] {
        let dir = data_dir(&format!("linked-keys-{all}"));
        let real = dir.join("dotfiles.json");
        let list = r#"{"active":"me","keys":[{"name":"me","api_key":"mykey-123456"}]}"#;
        std::fs::write(&real, list).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("credentials.json")).unwrap();
        let left = dir.join("dotfiles.cip-tmp4242");
        std::fs::write(&left, list).unwrap();
        let args = ["auth", "logout", "--all"];
        let run = cip(&dir, if all { &args } else { &args[..2] });
        assert_eq!(run.code, 0, "{}", run.stderr);
        assert!(!real.exists() && !left.exists());
        // The next key goes where the link points.
        let run = cip(&dir, &["auth", "login", "--api-key", "nextkey-0123456789"]);
        assert_eq!(run.code, 0, "{}", run.stderr);
        assert!(std::fs::read_to_string(&real).unwrap().contains("nextkey"));
        assert!(dir.join("credentials.json").is_symlink());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn a_wrong_flag_without_a_command_is_told_but_broken_settings_are_not() {
    let dir = data_dir("home");
    let run = cip(&dir, &["--jq", ".["]);
    assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{}", run.stderr);
    assert_eq!(cip(&dir, &["-q"]).code, 0);
    std::fs::write(dir.join("config.yaml"), "quiet: [").unwrap();
    let run = cip(&dir, &["-q"]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.contains("cip"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_max_pages_flag_replaces_a_wrong_setting() {
    let dir = data_dir("max-pages");
    std::fs::write(dir.join("config.yaml"), "search:\n  max-pages: 500\n").unwrap();
    let search = |args: &[&str]| cip(&dir, &[&["search", "assets", "x"], args].concat());
    assert_eq!(search(&[]).code, 2);
    // Nothing listens there, so the call was made.
    let run = search(&["-P", "2", "--yes"]);
    assert_eq!(run.code, 1, "{}", run.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn more_than_one_search_page_needs_a_yes() {
    let dir = data_dir("search-yes");
    let search = |args: &[&str]| cip(&dir, &[&["search", "assets", "x"], args].concat());
    let refused = |args: &[&str], most: &str| {
        let run = search(args);
        assert_eq!((run.stdout.as_str(), run.code), ("", 2), "{}", run.stderr);
        assert!(
            run.stderr.contains("nothing was looked up"),
            "{}",
            run.stderr
        );
        assert!(run.stderr.contains(most), "{}", run.stderr);
        assert!(run.stderr.contains("--yes"), "{}", run.stderr);
    };
    // Nothing listens there, so 1 means that the call was made.
    let called = |args: &[&str]| assert_eq!(search(args).code, 1, "{args:?}");
    refused(&["-P", "2"], "up to 200 credits");
    refused(&["-P", "-1"], "up to 10000 credits");
    called(&[]);
    called(&["-P", "1"]);
    called(&["-P", "2", "--yes"]);
    // The last page has no page after it.
    called(&["-p", "1000", "-P", "5"]);
    std::fs::write(dir.join("config.yaml"), "search:\n  max-pages: 3\n").unwrap();
    refused(&[], "up to 300 credits");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A fresh answer in update-check.json is reused, so nothing is downloaded.
#[test]
fn the_update_check_follows_the_output_flags() {
    let dir = data_dir("update-check");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let state = format!(r#"{{"latest":"999.0.0","checked_at":{now},"read_at":{now}}}"#);
    std::fs::write(dir.join("update-check.json"), state).unwrap();
    let check = |args: &[&str]| cip(&dir, &[&["update", "--check"], args].concat());
    let run = check(&[]);
    assert!(
        run.stdout
            .contains(r#""latest":"999.0.0","update_available":true}"#)
    );
    assert_eq!(check(&["--jq", ".latest"]).stdout, "999.0.0\n");
    std::fs::remove_dir_all(&dir).unwrap();
}
