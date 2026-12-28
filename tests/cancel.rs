//! Ctrl-C and a closed stdout must stop the calls that would still spend credits.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Answers each call at once, but holds the one for 9.9.9.2 for a while.
fn serve() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            counted.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                if request.contains("ip=9.9.9.2 ") || request.starts_with("POST /v1/domain/scan") {
                    std::thread::sleep(Duration::from_secs(40));
                }
                // Slow enough that stdout closes before every lookup is done.
                std::thread::sleep(Duration::from_millis(20));
                let body = r#"{"status":200,"is_vpn":true}"#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (base, calls)
}

fn cip(base: &str, name: &str, args: &[&str]) -> Command {
    let dir = std::env::temp_dir().join(format!("cip-cancel-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut command = Command::new(env!("CARGO_BIN_EXE_cip"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CIP_") {
            command.env_remove(name);
        }
    }
    command
        .args(args)
        .env("CIP_BASE_URL", base)
        .env("CIP_API_KEY", "testkey-0123456789abcdef")
        .env("CIP_DATA_DIR", dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn until(what: &str, ready: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Before its handler is set, Ctrl-C ends the process without an exit code.
fn until_ready(child: &Child) {
    let status = format!("/proc/{}/status", child.id());
    if !std::path::Path::new(&status).exists() {
        std::thread::sleep(Duration::from_secs(1));
        return;
    }
    until("the Ctrl-C handler", || {
        let text = std::fs::read_to_string(&status).unwrap();
        let caught = text.lines().find_map(|l| l.strip_prefix("SigCgt:"));
        u64::from_str_radix(caught.unwrap().trim(), 16).unwrap() & 2 != 0
    });
}

fn interrupted(mut child: Child) -> Output {
    let sent = Command::new("sh")
        .args(["-c", &format!("kill -INT {}", child.id())])
        .status();
    assert!(sent.unwrap().success());
    let end = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            panic!("it went on: {:?}", child.wait_with_output());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(130), "{out:?}");
    out
}

#[test]
fn ctrl_c_sends_no_further_call_and_keeps_the_answers() {
    let (base, calls) = serve();
    let ips: Vec<String> = (1..=12).map(|i| format!("9.9.9.{i}")).collect();
    let mut args = vec!["ip", "vpn"];
    args.extend(ips.iter().map(String::as_str));
    let child = cip(&base, "calls", &args).spawn().unwrap();
    until("the second call", || calls.load(Ordering::SeqCst) == 2);
    std::thread::sleep(Duration::from_millis(200));
    let out = interrupted(child);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let answers: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answers.as_array().unwrap().len(), 1);
    let fail: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(fail["reason"], "interrupted");
    assert!(fail["next"].as_str().unwrap().contains("charged"), "{fail}");
    assert_eq!(fail["failed"].as_array().unwrap().len(), 11);
}

#[test]
fn ctrl_c_ends_a_wait_for_stdin() {
    for (name, args) in [
        ("inputs", &["ip", "vpn", "--input-file", "-"][..]),
        ("key", &["auth", "login", "--with-key"]),
    ] {
        let mut child = cip("http://127.0.0.1:9", name, args)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let open = child.stdin.take();
        until_ready(&child);
        interrupted(child);
        drop(open);
    }
}

#[test]
fn a_closed_stdout_stops_the_lookups() {
    let (base, calls) = serve();
    let ips: Vec<String> = (10..=60).map(|i| format!("9.9.9.{i}")).collect();
    let mut args = vec!["ip", "vpn", "-S"];
    args.extend(ips.iter().map(String::as_str));
    let mut child = cip(&base, "closed", &args).spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut String::new()).unwrap();
    drop(out);
    let mut err = String::new();
    let mut stderr = child.stderr.take().unwrap();
    stderr.read_to_string(&mut err).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2), "{err}");
    assert!(
        calls.load(Ordering::SeqCst) < ips.len(),
        "every IP was paid"
    );
    assert!(err.contains("stdout is closed"), "{err}");
}

/// Closing with a part of the request unread would reset the connection.
fn whole_request(stream: &mut std::net::TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap() > 0 {}
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        let named = name.eq_ignore_ascii_case("content-length");
        named.then(|| value.trim().parse().unwrap())
    });
    let mut body = vec![0; length.unwrap_or(0)];
    reader.read_exact(&mut body).unwrap();
    head
}

/// The refresh token works once, so its answer is awaited, but the lookup is not sent again.
#[cfg_attr(not(debug_assertions), ignore = "a release build ignores CIP_OAUTH_*")]
#[test]
fn ctrl_c_while_the_login_is_renewed_does_not_repeat_the_lookup() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let head = whole_request(&mut stream);
            let path = head.split(' ').nth(1).unwrap_or("").to_string();
            log.lock().unwrap().push(path.clone());
            let (status, body) = if path.ends_with("/token") {
                std::thread::sleep(Duration::from_secs(1));
                ("200 OK", r#"{"access_token":"at","refresh_token":"r2"}"#)
            } else if path.contains("apikey") {
                ("200 OK", r#"{"api_key":"newkey-0123456789"}"#)
            } else {
                ("401 Unauthorized", "{}")
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let mut command = cip(&base, "renew", &["ip", "vpn", "1.1.1.1"]);
    let dir = std::env::temp_dir().join(format!("cip-cancel-renew-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let login = serde_json::json!({"active": "d", "keys": [{
        "name": "d", "api_key": "oldkey-0123456789", "refresh_token": "r1",
        "oauth": true, "issuer": base, "auth_url": format!("{base}/auth"),
    }]});
    std::fs::write(dir.join("credentials.json"), login.to_string()).unwrap();
    let child = command
        .env_remove("CIP_API_KEY")
        .env("CIP_OAUTH_ISSUER", &base)
        .env("CIP_OAUTH_URL", format!("{base}/auth"))
        .spawn()
        .unwrap();
    until("the renewal", || seen.lock().unwrap().len() == 2);
    interrupted(child);
    let seen = seen.lock().unwrap();
    let lookups = seen.iter().filter(|p| p.starts_with("/v1/ip/vpn")).count();
    assert_eq!(lookups, 1, "{seen:?}");
    let stored = std::fs::read_to_string(dir.join("credentials.json")).unwrap();
    assert!(stored.contains("r2"), "{stored}");
}

#[test]
fn ctrl_c_during_a_scan_request_warns_that_it_may_have_started() {
    let (base, calls) = serve();
    let args = ["domain", "full", "scan", "example.com"];
    let child = cip(&base, "scan", &args).spawn().unwrap();
    until("the scan request", || calls.load(Ordering::SeqCst) == 1);
    std::thread::sleep(Duration::from_millis(200));
    let out = interrupted(child);
    let line = String::from_utf8(out.stderr).unwrap();
    let fail: serde_json::Value = serde_json::from_str(line.lines().last().unwrap()).unwrap();
    let next = fail["next"].as_str().unwrap();
    assert!(next.contains("do not retry"), "{next}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_second_ctrl_c_ends_a_filter_without_an_end() {
    let (base, calls) = serve();
    let args = ["ip", "vpn", "1.1.1.1", "--jq", "def f: f; f"];
    let child = cip(&base, "endless", &args).spawn().unwrap();
    until("the call", || calls.load(Ordering::SeqCst) == 1);
    std::thread::sleep(Duration::from_millis(500));
    let first = Command::new("sh")
        .args(["-c", &format!("kill -INT {}", child.id())])
        .status();
    assert!(first.unwrap().success());
    std::thread::sleep(Duration::from_millis(200));
    interrupted(child);
}

#[test]
fn a_signal_the_parent_ignores_stays_ignored() {
    let (base, calls) = serve();
    let args = ["ip", "vpn", "1.1.1.1", "--jq", "def f: f; f"];
    let cip = cip(&base, "nohup", &args);
    let mut shell = Command::new("sh");
    shell
        .args(["-c", "trap '' HUP; exec \"$@\"", "sh"])
        .arg(cip.get_program())
        .args(cip.get_args())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (name, value) in cip.get_envs() {
        match value {
            Some(value) => shell.env(name, value),
            None => shell.env_remove(name),
        };
    }
    let mut child = shell.spawn().unwrap();
    until("the call", || calls.load(Ordering::SeqCst) == 1);
    for _ in 0..3 {
        let kill = format!("kill -HUP {}", child.id());
        assert!(
            Command::new("sh")
                .args(["-c", &kill])
                .status()
                .unwrap()
                .success()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(child.try_wait().unwrap().is_none(), "HUP ended it");
    child.kill().unwrap();
    child.wait().unwrap();
}
