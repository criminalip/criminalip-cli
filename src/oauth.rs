//! The access token only buys the account's API key (`/oauth2/apikey`); the API key is what every
//! call sends, and the refresh token (30 days, rotated on each use) renews it when CIP refuses it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::client::{key_format, new_agent, url_escape};
use super::credentials::{self, Credential, Login, Save, Secrets};
use super::json::Value;
use super::settings::env;
use super::{CipError, Fail, Reason, signal, stderr_line, truncate};

pub const CLIENT_ID: &str = "cip-cli";
const SCOPE: &str = "cip.apikey offline_access";
/// A login the server refuses before asking the user (an unknown client or redirect) ends on a
/// web error page and never calls back.
pub const CALLBACK_WAIT: Duration = Duration::from_secs(300);

const LIVE_ISSUER: &str = "https://search.criminalip.io";
const LIVE_AUTH: &str = "https://api.criminalip.io/auth";
/// After Ctrl-C, how long a request that gets, spends or revokes a refresh token may take: its
/// lost answer would lose the login, or leave it open on the server.
const FINISH: Duration = Duration::from_secs(10);
/// A browser sends its request at once; the 5 minutes and Ctrl-C must not wait on anything slower.
const REQUEST_WAIT: Duration = Duration::from_secs(3);
const MAX_BODY_BYTES: u64 = 64_000;
const DESCRIPTION_BYTES: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub struct Endpoints {
    pub issuer: String,
    pub auth_base: String,
}

impl Endpoints {
    /// A login server taken from the environment would receive the account's API key, so only a
    /// development build (`cargo run`, `cargo test`) reads one.
    pub fn current() -> Result<Endpoints, Fail> {
        let (issuer, auth_base) = if cfg!(debug_assertions) {
            (env("CIP_OAUTH_ISSUER"), env("CIP_OAUTH_URL"))
        } else {
            (None, None)
        };
        Ok(Endpoints::pick(issuer, auth_base)?)
    }

    /// The servers stored with a login renew and revoke it only when they are Criminal IP's, or
    /// this run's own (which differ only in a development build): a login stored by an earlier
    /// version or a hand-edited file could name any server, and the refresh token would go there.
    pub fn of(cred: &Credential, current: &Endpoints) -> Result<Endpoints, Fail> {
        if cred.issuer.is_empty() || cred.auth_url.is_empty() {
            return Ok(current.clone());
        }
        let stored = Endpoints {
            issuer: cred.issuer.trim().trim_end_matches('/').to_string(),
            auth_base: cred.auth_url.trim().trim_end_matches('/').to_string(),
        };
        let criminalip = stored.issuer == LIVE_ISSUER && stored.auth_base == LIVE_AUTH;
        if criminalip || stored == *current {
            return Ok(stored);
        }
        Err(Fail::new(
            Reason::ApiKey,
            format!(
                "the login of {:?} is stored with servers that are not Criminal IP's ({}); run 'cip auth login' again",
                cred.name, stored.issuer
            ),
        ))
    }

    pub fn login(&self) -> Login {
        Login {
            issuer: self.issuer.clone(),
            auth_url: self.auth_base.clone(),
        }
    }

    fn pick(issuer: Option<String>, auth_base: Option<String>) -> Result<Endpoints, CipError> {
        Ok(Endpoints {
            issuer: checked_url(issuer.as_deref().unwrap_or(LIVE_ISSUER), "CIP_OAUTH_ISSUER")?,
            auth_base: checked_url(auth_base.as_deref().unwrap_or(LIVE_AUTH), "CIP_OAUTH_URL")?,
        })
    }
}

/// The issuer goes to the browser opener, so nothing but an http(s) URL with a host may pass.
fn checked_url(url: &str, name: &'static str) -> Result<String, CipError> {
    let url = url.trim().trim_end_matches('/');
    let ok = url::Url::parse(url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some_and(|h| !h.is_empty())
            && u.query().is_none()
            && u.fragment().is_none()
    });
    if ok {
        Ok(url.to_string())
    } else {
        let url = url.to_string();
        Err(CipError::LoginServer { name, url })
    }
}

fn random_text(n: usize) -> Result<String, Fail> {
    let mut bytes = vec![0u8; n];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| Fail::new(Reason::Internal, "the system random generator failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ))
}

pub fn authorize_url(ep: &Endpoints, redirect_uri: &str, challenge: &str, state: &str) -> String {
    let query = [
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", redirect_uri),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("scope", SCOPE),
        ("state", state),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", url_escape(v)))
    .collect::<Vec<_>>()
    .join("&");
    format!("{}/oauth2/auth?{query}", ep.issuer)
}

#[derive(Debug)]
pub enum Callback {
    Other,
    Stray,
    Code(String),
    Refused(Fail),
}

pub fn parse_callback(target: &str, state: &str, issuer: &str) -> Callback {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        return Callback::Other;
    }
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };
    let refused = |text: String| Callback::Refused(Fail::new(Reason::ApiKey, text));
    if get("state") != state {
        return Callback::Stray;
    }
    if get("iss").trim_end_matches('/') != issuer.trim_end_matches('/') {
        return refused(format!(
            "the browser's answer came from issuer {:?}, not {issuer}; run 'cip auth login' again",
            get("iss")
        ));
    }
    let error = get("error");
    if !error.is_empty() {
        let mut text = match error {
            "access_denied" => "the login was declined in the browser".to_string(),
            _ => format!("the login page answered {error}"),
        };
        let description = get("error_description");
        if !description.is_empty() {
            text.push_str(": ");
            text.push_str(&cut(description));
        }
        return refused(text);
    }
    match get("code") {
        "" => refused("the browser's answer has no code".to_string()),
        code => Callback::Code(code.to_string()),
    }
}

fn cut(text: &str) -> String {
    let mut text = text.replace(['\r', '\n'], " ");
    truncate(&mut text, DESCRIPTION_BYTES);
    text
}

/// Windows goes through `rundll32 url.dll,FileProtocolHandler`, which hands the URL to the shell as
/// it is: `cmd /c start` would read the `&` and `%` of the query.
pub fn open_browser(url: &str) -> std::io::Result<()> {
    let (program, args): (&str, &[&str]) = if cfg!(windows) {
        ("rundll32", &["url.dll,FileProtocolHandler"])
    } else if cfg!(target_os = "macos") {
        ("open", &[])
    } else {
        ("xdg-open", &[])
    };
    std::process::Command::new(program)
        .args(args)
        .arg(url)
        .env_remove("CIP_API_KEY")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(drop)
}

pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
}

const LOGIN: &str = "the login";

/// The browser still waits for its page: `Browser::done` once the login is stored.
pub fn browser_login(
    ep: &Endpoints,
    open: bool,
    timeout: Duration,
) -> Result<(Tokens, Browser), Fail> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        Fail::new(
            Reason::Config,
            format!("cannot listen on 127.0.0.1 for the browser's answer: {e}"),
        )
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| Fail::new(Reason::Internal, e.to_string()))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let verifier = random_text(32)?;
    let state = random_text(16)?;
    let url = authorize_url(ep, &redirect_uri, &challenge(&verifier), &state);
    if open && open_browser(&url).is_ok() {
        stderr_line(
            "Opening the Criminal IP login page in your browser. If it does not open, visit:",
        );
    } else {
        stderr_line("Open this URL in a browser to log in to Criminal IP:");
    }
    stderr_line(&format!("  {url}"));
    stderr_line(&format!(
        "Waiting for the browser (up to {} minutes; Ctrl-C to cancel)...",
        CALLBACK_WAIT.as_secs() / 60
    ));
    let (code, browser) = wait_for_code(&listener, &state, &ep.issuer, CALLBACK_WAIT)?;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT_ID),
        ("code", code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
    ];
    let tokens = token(ep, &form, timeout, FINISH, LOGIN)?;
    Ok((tokens, browser))
}

/// Dropped without `done`, the tab gets the failure page, so every error on the way to a stored
/// login reaches the tab.
#[derive(Debug)]
pub struct Browser {
    stream: TcpStream,
    done: bool,
}

impl Browser {
    pub fn done(mut self) {
        self.done = true;
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        reply(&mut self.stream, "200 OK", &result_page(self.done));
    }
}

pub fn wait_for_code(
    listener: &TcpListener,
    state: &str,
    issuer: &str,
    wait: Duration,
) -> Result<(String, Browser), Fail> {
    listener
        .set_nonblocking(true)
        .map_err(|e| Fail::new(Reason::Internal, e.to_string()))?;
    let deadline = Instant::now() + wait;
    loop {
        if signal::cancelled() {
            return Err(Fail::new(
                Reason::Interrupted,
                "the login was cancelled before the browser answered",
            ));
        }
        if Instant::now() >= deadline {
            let mut fail = Fail::new(
                Reason::Timeout,
                format!(
                    "the browser did not come back within {} minutes. If the browser showed an \
                     error page, Criminal IP refused to start the login; if not, the login was not \
                     finished",
                    wait.as_secs() / 60
                ),
            );
            fail.next = Some(
                "run 'cip auth login' again, or 'cip auth login --with-key' to enter an API key"
                    .to_string(),
            );
            return Err(fail);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(result) = answer_browser(stream, state, issuer) {
                    return result;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                return Err(Fail::new(
                    Reason::Internal,
                    format!("the loopback server failed: {e}"),
                ));
            }
        }
    }
}

fn answer_browser(
    mut stream: TcpStream,
    state: &str,
    issuer: &str,
) -> Option<Result<(String, Browser), Fail>> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    // Short: a browser may open a connection it sends nothing on, and the real callback waits.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    let until = Instant::now() + REQUEST_WAIT;
    while !head.windows(4).any(|w| w == b"\r\n\r\n")
        && head.len() < 16_384
        && Instant::now() < until
    {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head);
    let target = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("GET "))
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default();
    let browser = |stream| Browser {
        stream,
        done: false,
    };
    match parse_callback(target, state, issuer) {
        Callback::Other => {
            reply(&mut stream, "404 Not Found", &page("cip", "Not found."));
            None
        }
        Callback::Stray => {
            let page = page(
                "cip: not this login",
                "This answer belongs to another login attempt; cip is still waiting for the current one.",
            );
            reply(&mut stream, "400 Bad Request", &page);
            None
        }
        Callback::Code(code) => Some(Ok((code, browser(stream)))),
        Callback::Refused(fail) => {
            drop(browser(stream));
            Some(Err(fail))
        }
    }
}

fn reply(stream: &mut TcpStream, status: &str, page: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{page}",
        page.len()
    );
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

/// Self-contained: nothing is loaded from the network. Why a login failed is told in the terminal.
fn result_page(done: bool) -> String {
    let (class, title, text, hint) = if done {
        (
            "done",
            "Login complete",
            "You're now signed in to Criminal IP CLI.",
            "You can close this tab and return to your terminal.",
        )
    } else {
        (
            "failed",
            "Login failed",
            "We couldn't sign you in to Criminal IP CLI.",
            "Return to your terminal and run <code>cip auth login</code> again.",
        )
    };
    include_str!("login.html")
        .replace("{{class}}", class)
        .replace("{{title}}", title)
        .replace("{{text}}", text)
        .replace("{{hint}}", hint)
}

fn page(title: &str, text: &str) -> String {
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{0}</title></head><body style=\"font-family:sans-serif;margin:3em\"><h2>{0}</h2><p>{1}</p></body></html>",
        escape(title),
        escape(text)
    )
}

/// The old refresh token is spent: the new one must be stored before anything else, since using
/// the old one again revokes the whole login.
pub fn refresh(ep: &Endpoints, refresh_token: &str, timeout: Duration) -> Result<Tokens, Fail> {
    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", CLIENT_ID),
        ("refresh_token", refresh_token),
    ];
    token(ep, &form, timeout, FINISH, "renewing the login")
}

fn token(
    ep: &Endpoints,
    form: &[(&str, &str)],
    timeout: Duration,
    grace: Duration,
    what: &str,
) -> Result<Tokens, Fail> {
    let url = format!("{}/oauth2/token", ep.auth_base);
    let body =
        post(&url, form, None, timeout, grace, what)?.ok_or_else(|| no_object(what, &url))?;
    let field = |name: &str| {
        body.get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let tokens = Tokens {
        access_token: field("access_token"),
        refresh_token: field("refresh_token"),
    };
    if tokens.access_token.is_empty() {
        return Err(Fail::new(
            Reason::BadResponse,
            format!("{what}: the token answer has no access_token"),
        ));
    }
    Ok(tokens)
}

pub fn api_key(ep: &Endpoints, access_token: &str, timeout: Duration) -> Result<String, Fail> {
    let (url, what) = (
        format!("{}/oauth2/apikey", ep.auth_base),
        "getting the API key",
    );
    let body = post(&url, &[], Some(access_token), timeout, Duration::ZERO, what)?
        .ok_or_else(|| no_object(what, &url))?;
    match body.get("api_key").and_then(Value::as_str).map(str::trim) {
        Some(key) if key_format(key) => Ok(key.to_string()),
        _ => Err(Fail::new(
            Reason::BadResponse,
            "getting the API key: the answer has no usable api_key",
        )),
    }
}

/// Revoking the refresh token ends the whole login. CIP answers 200 for unknown tokens too, and
/// RFC 7009 lets the answer have no body.
pub fn revoke(ep: &Endpoints, refresh_token: &str, timeout: Duration) -> Result<(), Fail> {
    post(
        &format!("{}/oauth2/revoke", ep.auth_base),
        &[("token", refresh_token), ("client_id", CLIENT_ID)],
        None,
        timeout,
        FINISH,
        "revoking the login",
    )
    .map(drop)
}

/// All of it holds the store's lock, and a stored key other than `used` means another cip renewed
/// meanwhile: that key is the answer, and the refresh token (spent by the other) is not used
/// again.
pub fn renew_stored(
    path: &Path,
    name: &str,
    fallback: &Endpoints,
    used: &str,
    timeout: Duration,
    note: &dyn Fn(&str),
) -> Result<String, Fail> {
    let _lock = credentials::lock(path)?;
    let store = credentials::read_store(path)?;
    let Some(cred) = store.find(name) else {
        return Err(Fail::new(
            Reason::ApiKey,
            format!("the stored key {name:?} is gone; run 'cip auth login' again"),
        ));
    };
    let old = credentials::secrets(cred)?;
    if !old.api_key.is_empty() && old.api_key != used {
        return Ok(old.api_key);
    }
    if old.refresh_token.is_empty() {
        return Err(Fail::new(
            Reason::ApiKey,
            format!("the stored key {name:?} cannot be renewed; run 'cip auth login' again"),
        ));
    }
    let ep = Endpoints::of(cred, fallback)?;
    let tokens = refresh(&ep, &old.refresh_token, timeout)?;
    let mut secrets = Secrets {
        api_key: old.api_key.clone(),
        refresh_token: if tokens.refresh_token.is_empty() {
            old.refresh_token.clone()
        } else {
            tokens.refresh_token.clone()
        },
    };
    let login = ep.login();
    let save = |secrets: &Secrets| {
        let saved = credentials::save(path, name, secrets, Some(&login), Save::Renewed)
            .map_err(|e| CipError::LoginNotStored(Box::new(e)))?;
        if let Some(warning) = &saved.warning {
            note(warning);
        }
        Ok::<(), Fail>(())
    };
    save(&secrets)?;
    secrets.api_key = api_key(&ep, &tokens.access_token, timeout)?;
    if secrets.api_key != old.api_key {
        save(&secrets)?;
    }
    Ok(secrets.api_key)
}

fn no_object(what: &str, url: &str) -> Fail {
    Fail::new(
        Reason::BadResponse,
        format!("{what}: the answer of {url} is not a JSON object"),
    )
}

/// Runs on a thread so Ctrl-C ends the wait, after `grace`. None is a 2xx answer that is not a
/// JSON object.
fn post(
    url: &str,
    form: &[(&str, &str)],
    bearer: Option<&str>,
    timeout: Duration,
    grace: Duration,
    what: &str,
) -> Result<Option<serde_json::Map<String, Value>>, Fail> {
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", url_escape(v)))
        .collect::<Vec<_>>()
        .join("&");
    let (url_owned, bearer) = (url.to_string(), bearer.map(str::to_string));
    let (status, raw) = signal::wait_after_cancel(grace, move || {
        send(&url_owned, &body, bearer.as_deref(), timeout)
    })
    .map_err(|fail| Fail::new(fail.reason, format!("{what}: {}", fail.message)))?
    .map_err(|e| {
        let reason = match e {
            ureq::Error::Timeout(_) => Reason::Timeout,
            _ => Reason::Network,
        };
        Fail::new(reason, format!("{what}: the request to {url} failed: {e}"))
    })?;
    let object = match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(object)) => Some(object),
        _ => None,
    };
    if (200..300).contains(&status) {
        return Ok(object);
    }
    let text = |name: &str| {
        object
            .as_ref()
            .and_then(|o| o.get(name))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Err(oauth_error(
        status,
        &text("error"),
        &text("error_description"),
        what,
    ))
}

fn send(
    url: &str,
    body: &str,
    bearer: Option<&str>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), ureq::Error> {
    let mut req = new_agent()
        .post(url)
        .content_type("application/x-www-form-urlencoded");
    if let Some(token) = bearer {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }
    let mut resp = req
        .config()
        .timeout_global(Some(timeout))
        // A followed redirect could carry the tokens in the body to another host.
        .max_redirects(0)
        .build()
        .send(body.as_bytes())?;
    let status = resp.status().as_u16();
    let mut data = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(MAX_BODY_BYTES)
        .read_to_end(&mut data)
        .map_err(ureq::Error::from)?;
    Ok((status, data))
}

pub fn oauth_error(status: u16, error: &str, description: &str, what: &str) -> Fail {
    let mut message = if error.is_empty() {
        format!("{what}: the auth server answered HTTP {status}")
    } else {
        format!("{what}: {error} (HTTP {status})")
    };
    if !description.is_empty() {
        message.push_str(": ");
        message.push_str(&cut(description));
    }
    let (reason, next) = match error {
        "invalid_grant" if what == LOGIN => (
            Reason::ApiKey,
            "the code of the browser was refused or is too old; run 'cip auth login' again",
        ),
        "invalid_grant" => (
            Reason::ApiKey,
            "the browser login has expired or was revoked; run 'cip auth login' again",
        ),
        "invalid_token" | "account_restricted" | "insufficient_scope" => {
            (Reason::ApiKey, "run 'cip auth login' again")
        }
        "api_key_required" => (
            Reason::ApiKey,
            "the account has no API key yet: issue one on the Criminal IP website (My Information), then run 'cip auth login' again",
        ),
        "rate_limited" => (
            Reason::ApiError,
            "wait a minute, then run the same command again",
        ),
        "temporarily_unavailable" => (
            Reason::ApiError,
            "wait a few minutes, then run the same command again",
        ),
        "not_found" => (
            Reason::ApiError,
            "the browser login is not available on this server; use 'cip auth login --with-key'",
        ),
        _ if status >= 500 || status == 429 => (
            Reason::ApiError,
            "wait a few minutes, then run the same command again",
        ),
        _ => (
            Reason::ApiError,
            "use 'cip auth login --with-key', and report the command and this message",
        ),
    };
    Fail {
        next: Some(next.to_string()),
        ..Fail::new(reason, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc_7636() {
        // RFC 7636, appendix B.
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let verifier = random_text(32).unwrap();
        assert_eq!(verifier.len(), 43);
        assert!(
            verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_ne!(verifier, random_text(32).unwrap());
        assert_eq!(challenge(&verifier).len(), 43);
    }

    #[test]
    fn picks_the_live_servers_unless_others_are_given() {
        let live = Endpoints {
            issuer: LIVE_ISSUER.to_string(),
            auth_base: LIVE_AUTH.to_string(),
        };
        assert_eq!(Endpoints::pick(None, None).unwrap(), live);
        let set = Endpoints::pick(
            Some("http://127.0.0.1:1/".to_string()),
            Some("http://127.0.0.1:2/auth/".to_string()),
        )
        .unwrap();
        assert_eq!(set.issuer, "http://127.0.0.1:1");
        assert_eq!(set.auth_base, "http://127.0.0.1:2/auth");
        for bad in [
            "file:///etc/passwd",
            "calc.exe",
            "javascript:alert(1)",
            "https://x/?a=b",
            "x",
        ] {
            let e = Endpoints::pick(Some(bad.to_string()), None).unwrap_err();
            assert!(e.to_string().starts_with("CIP_OAUTH_ISSUER"), "{e}");
        }
        assert!(Endpoints::pick(None, Some("ftp://h".to_string())).is_err());
        assert_eq!(Endpoints::of(&Credential::default(), &live).unwrap(), live);
    }

    #[test]
    fn a_stored_login_renews_only_on_criminalip_servers() {
        let stored = |issuer: &str, auth_url: &str| Credential {
            name: "web".to_string(),
            issuer: issuer.to_string(),
            auth_url: auth_url.to_string(),
            ..Credential::default()
        };
        let live = Endpoints::pick(None, None).unwrap();
        let of = |issuer: &str, auth_url: &str| Endpoints::of(&stored(issuer, auth_url), &live);
        assert_eq!(of(&format!("{LIVE_ISSUER}/"), LIVE_AUTH).unwrap(), live);
        let dev = Endpoints::pick(
            Some("http://127.0.0.1:1".to_string()),
            Some("http://127.0.0.1:2/auth".to_string()),
        )
        .unwrap();
        let ep = Endpoints::of(
            &stored("http://127.0.0.1:1", "http://127.0.0.1:2/auth"),
            &dev,
        );
        assert_eq!(ep.unwrap(), dev);
        for (issuer, auth_url) in [
            ("https://issuer.example", "https://auth.example/auth"),
            (LIVE_ISSUER, "https://auth.example/auth"),
            ("https://search.criminalip.io.evil", LIVE_AUTH),
            ("http://search.criminalip.io", LIVE_AUTH),
            ("http://127.0.0.1:1", "http://127.0.0.1:2/auth"),
        ] {
            let fail = of(issuer, auth_url).unwrap_err();
            assert_eq!(fail.reason, Reason::ApiKey, "{issuer}");
            assert!(fail.message.contains("cip auth login"), "{}", fail.message);
        }
    }

    #[test]
    fn a_login_stored_with_other_servers_stops_before_sending_the_refresh_token() {
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        other.set_nonblocking(true).unwrap();
        let issuer = format!("http://{}", other.local_addr().unwrap());
        let dir = std::env::temp_dir().join(format!("cip-oauth-other-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credentials.json");
        let store = serde_json::json!({"active": "web", "keys": [{
            "name": "web", "api_key": "key-0123456789", "refresh_token": "refresh-1",
            "oauth": true, "issuer": issuer, "auth_url": format!("{issuer}/auth")
        }]});
        std::fs::write(&path, store.to_string()).unwrap();
        let live = Endpoints::pick(None, None).unwrap();
        let renewed = renew_stored(
            &path,
            "web",
            &live,
            "key-0123456789",
            Duration::from_secs(2),
            &|_| {},
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(renewed.unwrap_err().reason, Reason::ApiKey);
        assert!(other.accept().is_err(), "the stored server was called");
    }

    #[test]
    fn the_default_api_logs_in_on_the_live_servers() {
        let s = crate::settings::Settings::defaults(Default::default());
        assert_eq!(s.api_base_url(), "https://api.criminalip.io");
        let ep = Endpoints::pick(None, None).unwrap();
        assert_eq!(
            (ep.issuer.as_str(), ep.auth_base.as_str()),
            (LIVE_ISSUER, LIVE_AUTH)
        );
    }

    #[test]
    fn builds_the_login_url() {
        let ep = Endpoints::pick(None, None).unwrap();
        let url = authorize_url(&ep, "http://127.0.0.1:5555/callback", "abc-_", "st");
        assert_eq!(
            url,
            "https://search.criminalip.io/oauth2/auth?response_type=code&client_id=cip-cli\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A5555%2Fcallback&code_challenge=abc-_\
             &code_challenge_method=S256&scope=cip.apikey%20offline_access&state=st"
        );
    }

    #[test]
    fn reads_the_callback() {
        let iss = "https://search.criminalip.io";
        let ok = "/callback?code=c%2B1&state=s1&iss=https%3A%2F%2Fsearch.criminalip.io";
        assert!(matches!(parse_callback(ok, "s1", iss), Callback::Code(c) if c == "c+1"));
        assert!(matches!(
            parse_callback("/favicon.ico", "s1", iss),
            Callback::Other
        ));
        let refused = |target: &str| match parse_callback(target, "s1", iss) {
            Callback::Refused(fail) => fail.message,
            other => panic!("{other:?}"),
        };
        for stray in [
            "/callback?code=c&state=s2&iss=https://search.criminalip.io",
            "/callback?code=c&iss=https://search.criminalip.io",
            "/callback?error=access_denied&state=s2",
        ] {
            assert!(
                matches!(parse_callback(stray, "s1", iss), Callback::Stray),
                "{stray}"
            );
        }
        assert!(
            refused("/callback?code=c&state=s1&iss=https://evil.example").contains("evil.example")
        );
        assert!(refused("/callback?code=c&state=s1").contains("issuer"));
        assert!(
            refused("/callback?error=access_denied&state=s1&iss=https://search.criminalip.io")
                .contains("declined")
        );
        assert!(
            refused("/callback?error=invalid_scope&error_description=bad%0Ascope&state=s1&iss=https://search.criminalip.io")
                .ends_with("invalid_scope: bad scope")
        );
    }

    #[test]
    fn the_loopback_server_answers_the_browser() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let browser = std::thread::spawn(move || {
            let get = |target: &str| {
                let mut s = TcpStream::connect(addr).unwrap();
                s.write_all(format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                    .unwrap();
                let mut reply = String::new();
                s.read_to_string(&mut reply).unwrap();
                reply
            };
            let idle = TcpStream::connect(addr).unwrap();
            let replies = (
                get("/favicon.ico"),
                get("/callback?code=old&state=other&iss=http%3A%2F%2Fissuer"),
                get("/callback?code=abc&state=st&iss=http%3A%2F%2Fissuer"),
            );
            drop(idle);
            replies
        });
        let (code, tab) =
            wait_for_code(&listener, "st", "http://issuer", Duration::from_secs(20)).unwrap();
        assert_eq!(code, "abc");
        tab.done();
        let (other, stray, done) = browser.join().unwrap();
        assert!(other.starts_with("HTTP/1.1 404"));
        assert!(stray.starts_with("HTTP/1.1 400") && stray.contains("still waiting"));
        assert!(done.starts_with("HTTP/1.1 200") && done.contains("close this tab"));
    }

    fn tab_page(query: &str, done: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut tab = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let request =
            format!("GET /callback?state=st&iss=http%3A%2F%2Fissuer&{query} HTTP/1.1\r\n\r\n");
        tab.write_all(request.as_bytes()).unwrap();
        let answer = wait_for_code(&listener, "st", "http://issuer", Duration::from_secs(20));
        if let Ok((_, browser)) = answer
            && done
        {
            browser.done();
        }
        let mut reply = String::new();
        tab.read_to_string(&mut reply).unwrap();
        assert!(!reply.contains("{{"));
        reply
    }

    #[test]
    fn the_tab_shows_how_the_login_ended() {
        assert!(tab_page("code=abc", true).contains("<h1>Login complete</h1>"));
        let failed = tab_page("code=abc", false);
        assert!(failed.contains("<h1>Login failed</h1>") && failed.contains("cip auth login"));
        assert!(tab_page("error=access_denied", true).contains("<h1>Login failed</h1>"));
    }

    #[test]
    fn a_silent_browser_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fail = wait_for_code(&listener, "st", "http://issuer", Duration::ZERO).unwrap_err();
        assert_eq!(fail.reason, Reason::Timeout);
        assert!(fail.message.contains("error page"));
    }

    #[test]
    fn branches_on_the_error_code() {
        let f = oauth_error(
            400,
            "invalid_grant",
            "refresh token reused",
            "renewing the login",
        );
        assert_eq!(f.reason, Reason::ApiKey);
        assert!(f.next.unwrap().contains("cip auth login"));
        assert_eq!(
            f.message,
            "renewing the login: invalid_grant (HTTP 400): refresh token reused"
        );
        let f = oauth_error(403, "api_key_required", "", "getting the API key");
        assert!(
            f.next
                .unwrap()
                .contains("issue one on the Criminal IP website")
        );
        assert_eq!(
            oauth_error(429, "rate_limited", "", "x").reason,
            Reason::ApiError
        );
        assert!(
            oauth_error(404, "not_found", "", "x")
                .next
                .unwrap()
                .contains("--with-key")
        );
        assert_eq!(
            oauth_error(502, "", "", "x").message,
            "x: the auth server answered HTTP 502"
        );
    }
}
