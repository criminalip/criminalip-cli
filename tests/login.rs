//! The browser login from its URL to the stored key, against a stand-in login server. A release
//! build ignores the variables that name the server.
#![cfg(debug_assertions)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use base64::Engine;

const KEY: &str = "loginkey-0123456789abcdef";

/// The path and the body of each request.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// `key` is the answer for the API key.
fn login_server(key: &'static str) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut logins = 0;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let path = first.split(' ').nth(1).unwrap_or_default().to_string();
            let answer = match path.as_str() {
                "/oauth2/token" => {
                    logins += 1;
                    format!(r#"{{"access_token":"access-1","refresh_token":"refresh-{logins}"}}"#)
                }
                "/oauth2/apikey" => key.to_string(),
                _ => "{}".to_string(),
            };
            let body = String::from_utf8(body).unwrap();
            log.lock().unwrap().push((path, body));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        }
    });
    (base, seen)
}

fn cip(server: &str, dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cip"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CIP_") {
            command.env_remove(name);
        }
    }
    for name in ["ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env_remove(name);
    }
    command
        .args(args)
        .env("CIP_OAUTH_ISSUER", server)
        .env("CIP_OAUTH_URL", server)
        .env("CIP_DATA_DIR", dir)
        .env("CIP_CREDENTIAL_STORE", "file")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

struct Login {
    code: Option<i32>,
    page: String,
    redirect: String,
    challenge: String,
}

/// Logs in and plays the browser, which comes back with a code.
fn log_in(server: &str, dir: &Path) -> Login {
    come_back(server, dir, server, ("code", "code-1"))
}

fn come_back(server: &str, dir: &Path, issuer: &str, answer: (&str, &str)) -> Login {
    let mut child = cip(server, dir, &["auth", "login", "--no-browser"])
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let asked = lines
        .find_map(|line| url::Url::parse(line.unwrap().trim()).ok())
        .unwrap();
    assert_eq!(asked.path(), "/oauth2/auth");
    let get = |name: &str| {
        let mut pairs = asked.query_pairs();
        pairs.find(|(k, _)| k == name).unwrap().1.into_owned()
    };
    let redirect = get("redirect_uri");
    assert_eq!(get("code_challenge_method"), "S256");
    let mut back = url::Url::parse(&redirect).unwrap();
    back.query_pairs_mut()
        .append_pair(answer.0, answer.1)
        .append_pair("state", &get("state"))
        .append_pair("iss", issuer);
    let mut tab = TcpStream::connect(("127.0.0.1", back.port().unwrap())).unwrap();
    write!(
        tab,
        "GET {}?{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        back.path(),
        back.query().unwrap()
    )
    .unwrap();
    let mut page = String::new();
    tab.read_to_string(&mut page).unwrap();
    lines.for_each(drop);
    Login {
        code: child.wait().unwrap().code(),
        page,
        redirect,
        challenge: get("code_challenge"),
    }
}

fn data_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cip-login-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn fields(body: &str) -> std::collections::HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

#[test]
fn a_browser_login_stores_the_key_of_the_account() {
    let (server, seen) = login_server(r#"{"api_key":"loginkey-0123456789abcdef"}"#);
    let dir = data_dir("stored");
    let login = log_in(&server, &dir);
    assert_eq!(login.code, Some(0));
    assert!(login.page.contains("Login complete"), "{}", login.page);

    let seen = seen.lock().unwrap();
    let paths: Vec<&str> = seen.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["/oauth2/token", "/oauth2/apikey"]);
    let sent = fields(&seen[0].1);
    assert_eq!(sent["grant_type"], "authorization_code");
    assert_eq!(sent["code"], "code-1");
    assert_eq!(sent["redirect_uri"], login.redirect);
    let verifier = &sent["code_verifier"];
    assert!(verifier.len() >= 43);
    let hash = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
    assert_eq!(login.challenge, hash);

    let store = std::fs::read(dir.join("credentials.json")).unwrap();
    let store: serde_json::Value = serde_json::from_slice(&store).unwrap();
    assert_eq!(store["active"], "default");
    assert_eq!(store["keys"][0]["api_key"], KEY);
    assert_eq!(store["keys"][0]["refresh_token"], "refresh-1");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn revoked(seen: &Seen) -> Vec<String> {
    let seen = seen.lock().unwrap();
    let revokes = seen.iter().filter(|(path, _)| path == "/oauth2/revoke");
    revokes
        .map(|(_, body)| fields(body)["token"].clone())
        .collect()
}

#[test]
fn a_login_that_gives_way_is_revoked() {
    let (server, seen) = login_server(r#"{"api_key":"loginkey-0123456789abcdef"}"#);
    let dir = data_dir("replaced");
    assert_eq!(log_in(&server, &dir).code, Some(0));
    assert_eq!(revoked(&seen), [""; 0]);
    assert_eq!(log_in(&server, &dir).code, Some(0));
    assert_eq!(revoked(&seen), ["refresh-1"]);
    let out = cip(&server, &dir, &["auth", "logout"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(revoked(&seen), ["refresh-1", "refresh-2"]);
    assert!(!dir.join("credentials.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_or_foreign_answer_asks_for_no_token() {
    let (server, seen) = login_server("{}");
    let dir = data_dir("refused");
    for (issuer, answer) in [
        (server.as_str(), ("error", "access_denied")),
        ("https://other.example", ("code", "code-1")),
    ] {
        let login = come_back(&server, &dir, issuer, answer);
        assert_eq!(login.code, Some(2), "{issuer}");
        assert!(login.page.contains("Login failed"), "{}", login.page);
    }
    assert!(seen.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_broken_store_is_told_before_the_login() {
    let (server, seen) = login_server("{}");
    let dir = data_dir("broken");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("credentials.json"), "{").unwrap();
    let out = cip(&server, &dir, &["auth", "login", "--no-browser"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("/oauth2/auth"));
    assert!(seen.lock().unwrap().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_login_without_a_key_is_revoked_and_not_stored() {
    let (server, seen) = login_server("{}");
    let dir = data_dir("revoked");
    let login = log_in(&server, &dir);
    assert_eq!(login.code, Some(3));
    assert!(login.page.contains("Login failed"), "{}", login.page);
    let seen = seen.lock().unwrap();
    let (path, body) = seen.last().unwrap();
    assert_eq!(path, "/oauth2/revoke");
    assert_eq!(fields(body)["token"], "refresh-1");
    assert!(!dir.join("credentials.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
