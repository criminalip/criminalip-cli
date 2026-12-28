//! `ureq` reads the proxy variables (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) and
//! unzips gzip on its own.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once, RwLock};
use std::time::{Duration, Instant};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use super::json::Value;
use super::oauth::{self, Endpoints};
use super::output::visible;
use super::settings::{Backoff, Settings, fmt_duration, write_private};
use super::{CipError, Fail, Reason, misc, signal, stderr_line, truncate};

/// `ip report --full` runs to several MB, and an answer over the limit is lost after CIP charged
/// it.
const MAX_RESPONSE_BYTES: u64 = 32_000_000;
const MAX_ERROR_BODY_BYTES: u64 = 4_000;
/// As long as the longest key, so a key at the end of the body is masked whole before the cut.
const KEY_MARGIN: u64 = 512;
const ERROR_MESSAGE_BYTES: usize = 240;
const MIN_SECRET_BYTES: usize = 8;
pub const NOT_A_KEY: &str = "the API key is not in Criminal IP key format";

/// Whether the text can be an API key at all; only CIP knows if it is one.
pub fn key_format(key: &str) -> bool {
    (8..=512).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
}

const MAY_BE_CHARGED: &str =
    "no usable answer came back, but CIP may have run this command and spent its credits";

#[derive(Clone)]
pub struct Error {
    pub reason: Reason,
    /// The body `status`; 0 when none.
    pub status: i64,
    pub http_status: u16,
    /// The scan id is not known (yet).
    pub scan_not_found: bool,
    pub retryable: bool,
    /// Ctrl-C came after the call was sent and before a final answer.
    unanswered: bool,
    /// The failure of a renewal: CIP had refused the call (401), so it did nothing.
    pub renewing: bool,
    retry_after: Duration,
    pub msg: String,
    pub next: Option<String>,
}

impl Error {
    pub fn new(reason: Reason, msg: impl Into<String>) -> Error {
        Error {
            reason,
            status: 0,
            http_status: 0,
            scan_not_found: false,
            retryable: false,
            unanswered: false,
            renewing: false,
            retry_after: Duration::ZERO,
            msg: msg.into(),
            next: None,
        }
    }

    pub fn classify(&self) -> String {
        let name = serde_json::to_value(self.reason).unwrap_or_default();
        let name = name.as_str().unwrap_or_default();
        match (self.status, self.http_status) {
            (0, 0) => format!("[{name}]"),
            (0, code) => format!("[{name} http {code}]"),
            (status, _) => format!("[{name} {status}]"),
        }
    }

    fn unauthorized(&self) -> bool {
        self.http_status == 401 || self.status == 401
    }

    /// A failure without a status from CIP may have reached CIP and been charged, so only an
    /// answered one is sent again.
    fn sent_again(&self) -> bool {
        self.retryable && (self.http_status != 0 || self.status != 0)
    }

    /// CIP refused the key or the account, not this input, so every other call would fail too.
    /// An HTTP 403 may be about this one input, so it does not count.
    pub fn refuses_all(&self) -> bool {
        self.reason != Reason::Interrupted
            && (self.unauthorized()
                || self.renewing
                || self.reason == Reason::ApiKey
                || self.http_status == 402
                || matches!(self.status, 402 | 403))
    }

    pub fn may_be_charged(&self) -> bool {
        self.unanswered || (self.retryable && !self.sent_again())
    }

    fn from_fail(fail: Fail) -> Error {
        Error {
            next: fail.next,
            ..Error::new(fail.reason, fail.message)
        }
    }

    /// An answer that is of no use, but that CIP gave and charged.
    pub fn charged(&self) -> bool {
        self.reason == Reason::BadResponse && !self.renewing
    }

    /// As long as CIP asks for, when that is long.
    pub fn wait(&self) -> String {
        if self.retry_after > Duration::from_secs(60) {
            fmt_duration(self.retry_after)
        } else {
            "a minute".to_string()
        }
    }

    pub fn fail(&self) -> Fail {
        let reason = self.reason;
        let unanswered = self.may_be_charged();
        let next = self.next.clone().or_else(|| match reason {
            Reason::ApiError if self.retryable => Some(format!(
                "wait {}, then run the same command again",
                self.wait()
            )),
            Reason::Network if unanswered => Some(format!(
                "{MAY_BE_CHARGED}; check the network or proxy before running it again"
            )),
            Reason::Timeout if unanswered => Some(format!(
                "{MAY_BE_CHARGED}; to run it again, give a longer --timeout-http (at most 120s)"
            )),
            Reason::Interrupted if unanswered => Some(format!(
                "{MAY_BE_CHARGED}; the same command again may spend them again"
            )),
            _ => None,
        });
        Fail {
            next,
            ..Fail::new(reason, self.msg.clone())
        }
    }
}

pub struct Request<'a> {
    pub path: &'static str,
    pub params: &'a [(&'a str, &'a str)],
    pub query: &'a [(&'a str, &'a str)],
    /// `POST` with a form body; `GET` otherwise.
    pub form: Option<&'a [(&'a str, &'a str)]>,
    /// None is the number of the settings.
    pub retries: Option<i64>,
}

impl<'a> Request<'a> {
    pub fn get(path: &'static str, query: &'a [(&'a str, &'a str)]) -> Request<'a> {
        Request {
            path,
            params: &[],
            query,
            form: None,
            retries: None,
        }
    }
}

pub struct Client {
    base_url: String,
    agent: ureq::Agent,
    /// Replaced when a refused key of a browser login is renewed.
    api_key: RwLock<String>,
    /// The key before a renewal, which a late answer may still name.
    first_key: String,
    renew: Option<Renew>,
    timeout: Duration,
    debug: bool,
    quiet: bool,
    max_attempts: i64,
    base_delay: Duration,
    max_delay: Duration,
    backoff: Backoff,
    cache_dir: PathBuf,
    cache_ttl: Duration,
    no_cache: bool,
    swept: Once,
    unstored: Once,
}

/// One command renews at most once. The lock keeps its threads from renewing together: a
/// refresh token works once, and using it again revokes the login.
struct Renew {
    path: PathBuf,
    name: String,
    /// The servers of the current base URL, for a login stored without its own.
    endpoints: Endpoints,
    state: Mutex<Renewal>,
}

enum Renewal {
    NotYet,
    Done,
    Failed(Error),
}

/// `cip-cli/<version> (<os>; <arch>)`, the usual shape of a CLI's User-Agent. The gateway's
/// access log is where CLI users are counted, and this lets it count them by version and
/// platform as well.
fn user_agent() -> String {
    let (os, arch) = misc::platform();
    format!("cip-cli/{} ({os}; {arch})", env!("CARGO_PKG_VERSION"))
}

#[expect(
    deprecated,
    reason = "rustls marks the ring provider as lacking post-quantum key exchange"
)]
fn agent(direct: bool) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .user_agent(user_agent())
        .accept("application/json")
        .tls_config(tls);
    // A status poll comes every 5 seconds, and many servers close an idle connection just then.
    let config = config.max_idle_age(Duration::from_secs(4));
    if direct { config.proxy(None) } else { config }
        .build()
        .new_agent()
}

/// The servers of the unit tests are on this computer, where a proxy would not find them.
pub fn new_agent() -> ureq::Agent {
    agent(cfg!(test))
}

const CHECK_BASE_URL: &str = "check the base URL (--base-url, CIP_BASE_URL or config.yaml)";

/// As ureq reads the URL; the host of an IPv6 address keeps its brackets.
pub fn scheme_and_host(base: &str) -> Option<(String, String)> {
    let uri = base.parse::<ureq::http::Uri>().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    if !matches!(&*scheme, "http" | "https") {
        return None;
    }
    let host = uri.host().filter(|h| !h.is_empty())?;
    Some((scheme, host.to_ascii_lowercase()))
}

/// Loopback never leaves this computer, so plain http or a stored key there reaches only a
/// program that already runs on it.
fn this_computer(host: &str) -> bool {
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub fn plain_http_elsewhere(scheme: &str, host: &str) -> bool {
    scheme == "http" && !this_computer(host)
}

/// An agent can be told by a page it read to change the base URL, and a stored key would follow
/// it. A key given with `--api-key` or `CIP_API_KEY` was given for this call, so it goes wherever
/// the base URL points.
pub fn check_stored_key(base: &str) -> Result<(), Error> {
    let host = scheme_and_host(base)
        .map(|(_, host)| host)
        .unwrap_or_default();
    if this_computer(&host) || host == "criminalip.io" || host.ends_with(".criminalip.io") {
        return Ok(());
    }
    Err(Error {
        next: Some(CHECK_BASE_URL.to_string()),
        ..Error::new(
            Reason::Config,
            format!("the stored key goes only to criminalip.io and this computer, not to {base:?}"),
        )
    })
}

impl Client {
    pub fn new(s: &Settings, key: &str) -> Result<Client, Error> {
        let base = s.api_base_url();
        let Some((scheme, host)) = scheme_and_host(base) else {
            return Err(Error::new(
                Reason::Config,
                format!("base URL {base:?} is not a URL; include the scheme (https://)"),
            ));
        };
        if plain_http_elsewhere(&scheme, &host) {
            return Err(Error {
                next: Some(format!("use https://; {CHECK_BASE_URL}")),
                ..Error::new(
                    Reason::Config,
                    format!(
                        "base URL {base:?} is plain http; the API key goes over http only to this computer (localhost, 127.0.0.1, ::1)"
                    ),
                )
            });
        }
        Ok(Client {
            base_url: base.to_string(),
            // A proxy would take a call to this computer, and its key, to another one.
            agent: agent(this_computer(&host)),
            api_key: RwLock::new(key.trim().to_string()),
            first_key: key.trim().to_string(),
            renew: None,
            timeout: s.http_timeout(),
            debug: s.debug,
            quiet: s.quiet,
            max_attempts: s.retry.max_attempts,
            base_delay: s.retry.base_delay,
            max_delay: s.retry.max_delay,
            backoff: s.retry.backoff,
            cache_dir: s.cache_dir(),
            cache_ttl: s.cache_ttl,
            no_cache: s.no_cache,
            swept: Once::new(),
            unstored: Once::new(),
        })
    }

    pub fn renewing(mut self, path: PathBuf, name: String, endpoints: Endpoints) -> Client {
        self.renew = Some(Renew {
            path,
            name,
            endpoints,
            state: Mutex::new(Renewal::NotYet),
        });
        self
    }

    fn key(&self) -> String {
        self.api_key
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn redact(&self, text: &str) -> String {
        let mut text = text.to_string();
        for key in [&self.key(), &self.first_key] {
            if key.len() >= MIN_SECRET_BYTES {
                text = text.replace(key, "***");
            }
        }
        text
    }

    /// An error of this client: the key masked first, then the cut.
    fn error(&self, reason: Reason, msg: &str) -> Error {
        let mut msg = self.redact(msg);
        if !self.debug {
            truncate(&mut msg, ERROR_MESSAGE_BYTES);
        }
        Error::new(reason, msg)
    }

    fn note(&self, line: &str) {
        if !self.quiet {
            stderr_line(&visible(line, &[]));
        }
    }

    fn delay_for(&self, attempt: i64) -> Duration {
        let attempt = u32::try_from(attempt).unwrap_or(u32::MAX);
        let base = match self.backoff {
            Backoff::Fixed => self.base_delay,
            Backoff::Linear => self.base_delay.saturating_mul(attempt),
            Backoff::Exponential => {
                let doubled = 2u32.saturating_pow(attempt.saturating_sub(1));
                self.base_delay.saturating_mul(doubled)
            }
        }
        .min(self.max_delay);
        let mut bytes = [0u8; 4];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
        let jitter = f64::from(u32::from_le_bytes(bytes)) / (f64::from(u32::MAX) + 1.0);
        base.mul_f64(0.5 + jitter)
    }

    pub fn call(&self, req: &Request) -> Result<Value, Error> {
        let used = self.key();
        match self.call_once(req) {
            Err(e)
                if e.unauthorized() && e.reason != Reason::Interrupted && self.renew.is_some() =>
            {
                if self.renew_key(&used)? {
                    self.call_once(req)
                } else {
                    Err(e)
                }
            }
            result => result,
        }
    }

    /// `false` once this command has renewed: CIP refuses the new key too.
    fn renew_key(&self, used: &str) -> Result<bool, Error> {
        let Some(renew) = &self.renew else {
            return Ok(false);
        };
        let mut state = renew.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.key() != used {
            return Ok(true);
        }
        match &*state {
            Renewal::Done => return Ok(false),
            Renewal::Failed(e) => return Err(e.clone()),
            Renewal::NotYet => {}
        }
        self.note("[cip] CIP refused the API key (401); renewing the browser login");
        let note = |line: &str| self.note(line);
        let result = oauth::renew_stored(
            &renew.path,
            &renew.name,
            &renew.endpoints,
            used,
            self.timeout,
            &note,
        );
        match result {
            Ok(key) if key == used => {
                let mut e = Error::new(
                    Reason::ApiKey,
                    "the login was renewed but the account's API key is unchanged, and Criminal IP still refuses it",
                );
                e.next = Some(
                    "check the API key on the Criminal IP website (My Information), then run 'cip auth login' again"
                        .to_string(),
                );
                *state = Renewal::Failed(e.clone());
                Err(e)
            }
            Ok(key) => {
                *self.api_key.write().unwrap_or_else(|e| e.into_inner()) = key;
                *state = Renewal::Done;
                self.note("[cip] got a new API key; calling again");
                Ok(true)
            }
            Err(fail) => {
                let mut e = Error::from_fail(fail);
                e.renewing = true;
                *state = Renewal::Failed(e.clone());
                Err(e)
            }
        }
    }

    /// After Ctrl-C nothing more may reach CIP and be charged: not the inputs that are left, nor
    /// the call that a renewed key would repeat.
    fn call_once(&self, req: &Request) -> Result<Value, Error> {
        if signal::cancelled() {
            let msg = format!("cancelled before calling {}", req.path);
            return Err(self.error(Reason::Interrupted, &msg));
        }
        let api_key = self.key();
        let key = api_key.as_bytes();
        if key.is_empty() {
            return Err(self.error(
                Reason::ApiKey,
                "no API key. Run 'cip auth login', set CIP_API_KEY, or pass --api-key",
            ));
        }
        if !key_format(&api_key) {
            return Err(self.error(Reason::ApiKey, NOT_A_KEY));
        }
        let method = if req.form.is_some() { "POST" } else { "GET" };
        let path = resolve_path(req).map_err(|e| self.error(e.reason(), &e.to_string()))?;
        let mut target = format!("{}{path}", self.base_url);
        if !req.query.is_empty() {
            target.push('?');
            target.push_str(&encode_values(req.query));
        }
        if let Err(e) = target.parse::<ureq::http::Uri>() {
            return Err(self.error(
                Reason::Config,
                &format!("cannot build request URL {target}: {e}"),
            ));
        }
        let shown = self.redact(&target);
        let cache =
            (method == "GET" && CACHED_PATHS.contains(&req.path) && !self.cache_ttl.is_zero())
                .then(|| self.cache_dir.join(cache_name(&api_key, method, &target)));
        if let Some(file) = &cache
            && !self.no_cache
            && let Some((value, age)) = self.cached(file)
        {
            self.debug_line(&format!("[debug] {method} {shown} -> cache hit ({age})"));
            self.note(&format!(
                "[cip] answer from cache ({age} old); --no-cache to call CIP again"
            ));
            return Ok(value);
        }
        let deadline = Instant::now() + self.timeout;
        let mut retries = req.retries.unwrap_or((self.max_attempts - 1).max(0));
        if retries != 0 && (method == "POST" || non_idempotent(&path)) {
            self.note(&format!(
                "[cip] {} is not idempotent; retries {retries} -> 0",
                req.path
            ));
            retries = 0;
        }
        let mut last: Option<Error> = None;
        for attempt in 0..=retries {
            if attempt > 0 {
                let Some(prev) = &last else { break };
                let delay = if prev.retry_after.is_zero() {
                    self.delay_for(attempt)
                } else {
                    prev.retry_after
                };
                let left = deadline.saturating_duration_since(Instant::now());
                if delay > left {
                    // No time for another send, so CIP's own answer (a 429 or a 5xx) is the result.
                    break;
                }
                self.note(&format!(
                    "[cip] retry {attempt}/{retries} {}: {}",
                    req.path, prev.msg
                ));
                if !signal::sleep(delay) {
                    break;
                }
            }
            let started = Instant::now();
            if started >= deadline {
                break;
            }
            match self.attempt(method, &target, req, deadline) {
                Ok((value, bytes)) => {
                    self.debug_line(&format!(
                        "[debug] {method} {shown} -> status 200 in {} ({bytes} bytes)",
                        elapsed(started)
                    ));
                    // A key renewed meanwhile by another thread is another cache name.
                    if let (Some(file), Ok(data)) = (&cache, serde_json::to_vec(&value))
                        && self.key() == api_key
                    {
                        if let Err(e) = write_private(file, &data) {
                            self.unstored.call_once(|| {
                                self.note(&format!(
                                    "[cip] cannot keep answers in {} ({e}); the same command will pay again",
                                    self.cache_dir.display()
                                ));
                            });
                        }
                        self.swept.call_once(|| self.sweep());
                    }
                    return Ok(value);
                }
                Err(mut e) => {
                    self.debug_line(&format!(
                        "[debug] {method} {shown} -> {} in {}: {}",
                        e.classify(),
                        elapsed(started),
                        e.msg
                    ));
                    if signal::cancelled() {
                        e.unanswered = e.retryable || e.charged();
                        e.reason = Reason::Interrupted;
                        e.retryable = false;
                        return Err(e);
                    }
                    if !e.sent_again() {
                        return Err(e);
                    }
                    last = Some(e);
                }
            }
        }
        if signal::cancelled() {
            let msg = format!("cancelled while calling {}", req.path);
            return Err(self.error(Reason::Interrupted, &msg));
        }
        // An answer CIP gave, a 429 or a 5xx, stays the result at the deadline too.
        Err(last.unwrap_or_else(|| {
            let mut e = self.error(
                Reason::Timeout,
                &format!(
                    "deadline of {} exceeded for {}",
                    fmt_duration(self.timeout),
                    req.path
                ),
            );
            e.retryable = true;
            e
        }))
    }

    fn debug_line(&self, line: &str) {
        if self.debug {
            stderr_line(&visible(line, &[]));
        }
    }

    fn cached(&self, file: &Path) -> Option<(Value, String)> {
        let age = std::fs::metadata(file)
            .ok()?
            .modified()
            .ok()?
            .elapsed()
            .ok()?;
        if age >= self.cache_ttl {
            return None;
        }
        let value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
        let age = Duration::from_secs(age.as_secs());
        Some((value, fmt_duration(age)))
    }

    /// What was looked up stays on the disk no longer than its answer is used.
    fn sweep(&self) {
        let files = std::fs::read_dir(&self.cache_dir).into_iter().flatten();
        // The folder may be one the user chose, so only names cip gives are deleted.
        let ours = files
            .flatten()
            .filter(|file| file.file_name().to_str().is_some_and(is_cache_name));
        for file in ours {
            let age = file
                .metadata()
                .and_then(|m| m.modified())
                .map(|m| m.elapsed());
            if matches!(age, Ok(Ok(age)) if age >= self.cache_ttl) {
                let _ = std::fs::remove_file(file.path());
            }
        }
    }

    fn attempt(
        &self,
        method: &'static str,
        target: &str,
        req: &Request,
        deadline: Instant,
    ) -> Result<(Value, usize), Error> {
        let form = req.form.map(encode_values);
        let reply = self
            .send(method, target, form, deadline)
            .map_err(|failure| {
                let mut e = self.error(
                    Reason::Network,
                    &format!("request to {} failed: {}", req.path, failure.text),
                );
                e.retryable = true;
                // Ctrl-C is not the deadline.
                if failure.timeout || (!signal::cancelled() && Instant::now() >= deadline) {
                    e.reason = Reason::Timeout;
                }
                e
            })?;
        if !(200..300).contains(&reply.status) {
            let snippet = reply.body.ok().flatten().unwrap_or_default();
            return Err(self.http_error(reply.status, req.path, reply.retry_after, &snippet));
        }
        let raw = match reply.body {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                let msg = format!(
                    "response for {} exceeds {MAX_RESPONSE_BYTES} bytes",
                    req.path
                );
                let mut e = self.error(Reason::BadResponse, &msg);
                e.next = Some(
                    "do not retry; CIP answered and charged the call, so ask for less, such as without --full"
                        .to_string(),
                );
                return Err(e);
            }
            Err(err) => {
                let msg = format!("could not read response body for {}: {err}", req.path);
                let mut e = self.error(Reason::Network, &msg);
                e.retryable = true;
                // The deadline itself: comparing clocks here would miss one that has just passed.
                let timed_out = err
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<ureq::Error>())
                    .is_some_and(|inner| matches!(inner, ureq::Error::Timeout(_)));
                if !signal::cancelled() && timed_out {
                    e.reason = Reason::Timeout;
                }
                return Err(e);
            }
        };
        let schema = |what: &str| {
            self.error(
                Reason::BadResponse,
                &format!("response for {} {what}", req.path),
            )
        };
        let Ok(Value::Object(mut body)) = serde_json::from_slice(&raw) else {
            return Err(schema("is not a JSON object"));
        };
        let status = match body.get("status") {
            Some(Value::Number(n)) if n.is_i64() => n.as_i64().unwrap_or_default(),
            _ => return Err(schema("has no numeric status field")),
        };
        if status == 200 {
            body.shift_remove("status");
            body.shift_remove("message");
            return Ok((Value::Object(body), raw.len()));
        }
        let mut msg = format!("CIP error status {status} for {}", req.path);
        let said = body
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !said.is_empty() {
            msg.push_str(": ");
            msg.push_str(said);
        }
        let mut e = self.error(Reason::ApiError, &msg);
        e.status = status;
        // CIP answers 420 for other failures too, and only its words tell them apart.
        let said = said.to_ascii_lowercase();
        e.scan_not_found =
            status == 420 && (said.contains("no report") || said.contains("no data"));
        e.retryable = status == 500 || status == 413;
        Err(e)
    }

    fn http_error(&self, code: u16, path: &str, retry_after: Duration, snippet: &[u8]) -> Error {
        let mut msg = format!("CIP responded HTTP {code} for {path}");
        if !snippet.is_empty() {
            msg.push_str(": ");
            let mut text = self.redact(&String::from_utf8_lossy(snippet));
            truncate(&mut text, MAX_ERROR_BODY_BYTES as usize);
            msg.push_str(&text);
        }
        let mut e = self.error(Reason::ApiError, &msg);
        e.http_status = code;
        e.retryable = code >= 500 || code == 429;
        e.retry_after = retry_after;
        if (300..400).contains(&code) {
            e.next = Some(format!("cip does not follow redirects; {CHECK_BASE_URL}"));
        }
        e
    }

    /// Runs the request on a thread and waits for it, so Ctrl-C ends the wait at once. The thread
    /// is left to end with the process.
    fn send(
        &self,
        method: &'static str,
        url: &str,
        form: Option<String>,
        deadline: Instant,
    ) -> Result<Reply, SendFailure> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let (agent, key, url) = (self.agent.clone(), self.key(), url.to_string());
        signal::wait(move || run_request(&agent, method, &url, &key, form.as_deref(), remaining))
            .unwrap_or_else(|fail| {
                Err(SendFailure {
                    text: fail.message,
                    timeout: false,
                })
            })
    }
}

/// `body` is `Ok(None)` when the body is over its limit.
struct Reply {
    status: u16,
    retry_after: Duration,
    body: std::io::Result<Option<Vec<u8>>>,
}

struct SendFailure {
    text: String,
    timeout: bool,
}

/// ureq drops only `Authorization` when it follows a redirect, so a followed redirect would carry
/// `X-Api-Key` to whatever host the answer names.
fn run_request(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    key: &str,
    form: Option<&str>,
    remaining: Duration,
) -> Result<Reply, SendFailure> {
    let sent = if method == "POST" {
        agent
            .post(url)
            .header("X-Api-Key", key)
            .content_type("application/x-www-form-urlencoded")
            .config()
            .timeout_global(Some(remaining))
            .max_redirects(0)
            .build()
            .send(form.unwrap_or_default().as_bytes())
    } else {
        agent
            .get(url)
            .header("X-Api-Key", key)
            .config()
            .timeout_global(Some(remaining))
            .max_redirects(0)
            .build()
            .call()
    };
    let mut resp = sent.map_err(|e| SendFailure {
        text: e.to_string(),
        timeout: matches!(e, ureq::Error::Timeout(_)),
    })?;
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(Duration::ZERO, Duration::from_secs);
    let answered = (200..300).contains(&status);
    let limit = if answered {
        MAX_RESPONSE_BYTES + 1
    } else {
        MAX_ERROR_BODY_BYTES + KEY_MARGIN
    };
    let mut data = Vec::new();
    let body = resp
        .body_mut()
        .as_reader()
        .take(limit)
        .read_to_end(&mut data)
        // An error page is shown up to its limit; half an answer is of no use.
        .map(|_| (!answered || data.len() as u64 <= MAX_RESPONSE_BYTES).then_some(data));
    Ok(Reply {
        status,
        retry_after,
        body,
    })
}

/// Paths that start work on CIP's side: no retry.
fn non_idempotent(path: &str) -> bool {
    matches!(
        path.trim_end_matches('/'),
        "/v1/domain/scan" | "/v1/domain/scan/private" | "/v1/domain/lite/scan"
    )
}

/// Several inputs of these paths are looked up one at a time.
const LOCKED_PATHS: [&str; 14] = [
    "/asset/ip/report",
    "/asset/ip/report/summary",
    "/asset/ip/summary",
    "/asset/search",
    "/banner/stats",
    "/domain/report/{id}",
    "/domain/status/{id}",
    "/exploit/search",
    "/feature/ip/is_safe_dns_server",
    "/feature/ip/malicious-info",
    "/feature/ip/privacy-threat",
    "/feature/ip/suspicious-info",
    "/ip/hosting",
    "/ip/vpn",
];

/// The GET answers kept in the cache: lookups whose answer changes slowly. Scans, scan status and
/// progress are left out because their answer is new each time.
pub const CACHED_PATHS: [&str; 15] = [
    "/v1/asset/ip/report/summary",
    "/v1/asset/ip/summary",
    "/v2/asset/ip/report",
    "/v1/ip/vpn",
    "/v1/ip/hosting",
    "/v3/feature/ip/malicious-info",
    "/v3/feature/ip/suspicious-info",
    "/v2/feature/ip/privacy-threat",
    "/v1/feature/ip/is_safe_dns_server",
    "/v1/domain/quick/hash/view",
    "/v1/banner/stats",
    "/v2/asset/search",
    "/v1/exploit/search",
    "/v2/domain/report/{id}",
    "/v1/domain/lite/report/{id}",
];

/// The cache file of a request: 128 bits of SipHash over the key, method and URL, so the file
/// name does not reveal the key and another key (another plan) gets its own answer. The std
/// hasher's fixed keys keep the name stable between runs; a Rust upgrade that changes it only
/// empties the cache.
fn cache_name(api_key: &str, method: &str, url: &str) -> String {
    let half = |seed: u64| {
        let mut h = DefaultHasher::new();
        (seed, api_key, method, url).hash(&mut h);
        h.finish()
    };
    format!("{:016x}{:016x}.json", half(1), half(2))
}

/// The second ending is that of an unfinished `write_private`.
pub fn is_cache_name(name: &str) -> bool {
    name.split_once('.').is_some_and(|(hex, ending)| {
        hex.len() == 32
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && (ending == "json" || ending.starts_with("cip-tmp"))
    })
}

pub fn locked(path: &str) -> bool {
    let unversioned = match path.strip_prefix("/v") {
        Some(rest) => rest.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => path,
    };
    LOCKED_PATHS.contains(&unversioned)
}

fn resolve_path(req: &Request) -> Result<String, CipError> {
    let mut out = String::new();
    let mut rest = req.path;
    while let Some((before, after)) = rest.split_once('{') {
        let (name, tail) = after
            .split_once('}')
            .expect("the paths are constants of cip");
        let value = req
            .params
            .iter()
            .find(|(k, _)| *k == name)
            .map_or("", |(_, v)| *v);
        if value.is_empty() {
            return Err(CipError::PathParameter(name.to_string()));
        }
        out.push_str(before);
        out.extend(utf8_percent_encode(value, SEGMENT));
        rest = tail;
    }
    out.push_str(rest);
    let lower = out.to_ascii_lowercase();
    if out.contains(['?', '#'])
        || lower.contains("%2e")
        || out.split('/').any(|s| s == "." || s == "..")
    {
        return Err(CipError::PathSegment(out));
    }
    Ok(out)
}

/// Every byte but the unreserved ones of RFC 3986.
const VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// A path segment also keeps the characters CIP reads as they are.
const SEGMENT: &AsciiSet = &VALUE
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b':')
    .remove(b'=')
    .remove(b'@');

/// Text as a URL query or form value with a space as `%20`, the way the OAuth server reads it.
pub fn url_escape(s: &str) -> String {
    utf8_percent_encode(s, VALUE).to_string()
}

pub fn query_escape(s: &str) -> String {
    url_escape(s).replace("%20", "+")
}

fn encode_values(values: &[(&str, &str)]) -> String {
    let mut sorted = values.to_vec();
    sorted.sort_by_key(|(k, _)| *k);
    sorted
        .iter()
        .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn elapsed(started: Instant) -> String {
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    fmt_duration(Duration::from_millis(ms.round() as u64))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::credentials;
    use std::io::Write;
    use std::net::TcpListener;

    const KEY: &str = "testkey-0123456789abcdef";

    fn cache_client(base: &str, dir: &Path, ttl: Duration, no_cache: bool) -> Client {
        let mut s = Settings::defaults(dir.to_path_buf());
        s.base_url = base.to_string();
        s.quiet = true;
        s.retry.base_delay = Duration::from_micros(1);
        s.cache_ttl = ttl;
        s.no_cache = no_cache;
        Client::new(&s, KEY).unwrap_or_else(|e| panic!("{}", e.msg))
    }

    pub(crate) fn client(base: &str) -> Client {
        cache_client(base, Path::new(""), Duration::ZERO, false)
    }

    pub(crate) fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cip-client-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    pub(crate) fn answer(body: &str) -> &'static str {
        let text = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Box::leak(text.into_boxed_str())
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn a_call_waits_65_seconds_unless_set() {
        let mut s = Settings::defaults(Default::default());
        assert_eq!(
            client("http://127.0.0.1:9").timeout,
            Duration::from_secs(65)
        );
        s.timeout_http = Duration::ZERO;
        let c = Client::new(&s, "k").unwrap_or_else(|e| panic!("{}", e.msg));
        assert_eq!(c.timeout, Duration::from_secs(65));
        s.timeout_http = Duration::from_secs(5);
        let c = Client::new(&s, "k").unwrap_or_else(|e| panic!("{}", e.msg));
        assert_eq!(c.timeout, Duration::from_secs(5));
    }

    #[test]
    fn the_gateway_locked_paths_in_any_version() {
        for path in [
            "/asset/ip/report",
            "/asset/ip/report/summary",
            "/asset/ip/summary",
            "/asset/search",
            "/banner/stats",
            "/domain/report/{id}",
            "/domain/status/{id}",
            "/exploit/search",
            "/feature/ip/is_safe_dns_server",
            "/feature/ip/malicious-info",
            "/feature/ip/privacy-threat",
            "/feature/ip/suspicious-info",
            "/ip/hosting",
            "/ip/vpn",
        ] {
            for version in ["/v1", "/v2", "/v3"] {
                assert!(locked(&format!("{version}{path}")), "{version}{path}");
            }
        }
        for path in [
            "/v1/domain/quick/hash/view",
            "/v1/domain/scan",
            "/v1/domain/lite/report/{id}",
        ] {
            assert!(!locked(path), "{path}");
        }
    }

    #[test]
    fn rejects_a_base_url_without_a_scheme() {
        for base in [
            "api.criminalip.io",
            "//example.com",
            "http:",
            "://host",
            "https://bad host",
        ] {
            let mut s = Settings::defaults(Default::default());
            s.base_url = base.to_string();
            let Err(e) = Client::new(&s, "k") else {
                panic!("accepted {base}");
            };
            assert_eq!(
                (e.reason, e.classify()),
                (Reason::Config, "[config]".to_string())
            );
        }
    }

    #[test]
    fn the_key_goes_over_http_only_to_this_computer() {
        let new = |base: &str| {
            let mut s = Settings::defaults(Default::default());
            s.base_url = base.to_string();
            Client::new(&s, KEY).map(drop)
        };
        for base in [
            "http://127.0.0.1:9",
            "http://127.0.0.2:18082",
            "http://localhost:8080",
            "http://LOCALHOST/",
            "http://[::1]:9",
            "https://api.criminalip.io",
            "https://other.example",
        ] {
            assert!(new(base).is_ok(), "{base}");
        }
        for base in [
            "http://api.criminalip.io",
            "http://not-criminalip.example",
            "http://localhost.example",
            "http://127.0.0.1.example",
            "http://10.0.0.1",
            "http://[::ffff:127.0.0.1]",
        ] {
            let Err(e) = new(base) else {
                panic!("accepted {base}");
            };
            assert_eq!(e.reason, Reason::Config, "{base}");
            assert!(e.fail().next.unwrap_or_default().contains("https://"));
        }
    }

    #[test]
    fn a_stored_key_goes_only_to_criminalip_and_this_computer() {
        for base in [
            "https://api.criminalip.io",
            "https://sub.criminalip.io/",
            "https://CriminalIP.io",
            "http://127.0.0.1:9",
            "http://localhost",
            "http://[::1]:9",
        ] {
            assert!(check_stored_key(base).is_ok(), "{base}");
        }
        for base in [
            "https://criminalip.io.evil",
            "https://evilcriminalip.io",
            "https://not-criminalip.example",
            "https://api.criminalip.io@evil.example",
            "https://192.168.0.1",
            "not a url",
        ] {
            let Err(e) = check_stored_key(base) else {
                panic!("accepted {base}");
            };
            assert_eq!(e.reason, Reason::Config, "{base}");
            assert!(e.fail().next.unwrap_or_default().contains("base URL"));
        }
    }

    #[test]
    fn http_error_keeps_status_and_masks_the_key() {
        let mut c = client("http://127.0.0.1:9");
        *c.api_key.get_mut().unwrap() = "secret-key".to_string();
        for code in [400, 429, 500] {
            let e = c.http_error(code, "/x", Duration::from_secs(7), b"");
            assert_eq!(e.msg, format!("CIP responded HTTP {code} for /x"));
            assert_eq!(e.classify(), format!("[api_error http {code}]"));
            assert_eq!(e.retryable, code >= 500 || code == 429);
        }
        let e = c.http_error(400, "/x", Duration::ZERO, b"bad secret-key");
        assert_eq!(e.msg, "CIP responded HTTP 400 for /x: bad ***");
    }

    #[test]
    fn a_busy_status_in_the_body_is_asked_again() {
        for busy in [r#"{"status":500}"#, r#"{"status":413}"#] {
            let (base, server) = serve(vec![answer(busy), answer(r#"{"status":200,"data":1}"#)]);
            let body = client(&base).call(&Request::get("/v1/x", &[]));
            assert_eq!(
                body.map_err(|e| e.msg).unwrap().to_string(),
                r#"{"data":1}"#
            );
            assert_eq!(server.join().unwrap().len(), 2);
        }
    }

    #[test]
    fn an_answer_over_the_limit_is_refused_and_not_asked_again() {
        let size = MAX_RESPONSE_BYTES as usize + 1;
        let head =
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n");
        let (base, server) = serve(vec![[head.into_bytes(), vec![b' '; size]].concat()]);
        let Err(e) = client(&base).call(&Request::get("/v1/x", &[])) else {
            panic!("the answer was taken");
        };
        assert!(e.msg.contains("exceeds"), "{}", e.msg);
        assert!(e.fail().next.unwrap().starts_with("do not retry"));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn a_redirect_ends_the_call_and_the_key_stays_with_cip() {
        let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
        elsewhere.set_nonblocking(true).unwrap();
        let moved = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/v1/x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            elsewhere.local_addr().unwrap()
        );
        let (base, server) = serve(vec![Box::leak(moved.into_boxed_str())]);
        let mut s = Settings::defaults(Default::default());
        s.base_url = base;
        s.quiet = true;
        // A followed redirect would wait on `elsewhere`, which never answers.
        s.timeout_http = Duration::from_secs(2);
        let c = Client::new(&s, KEY).unwrap_or_else(|e| panic!("{}", e.msg));
        let Err(e) = c.call(&Request::get("/v1/x", &[])) else {
            panic!("the call succeeded");
        };
        assert_eq!((e.reason, e.http_status), (Reason::ApiError, 302));
        assert!(e.fail().next.unwrap_or_default().contains("base URL"));
        assert_eq!(server.join().unwrap().len(), 1);
        assert!(elsewhere.accept().is_err(), "the redirect was followed");
    }

    pub(crate) fn serve(
        answers: Vec<impl AsRef<[u8]> + Send + 'static>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::Read;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                // The whole request, body included: closing with unread bytes resets the
                // connection on Windows, and the client sees an error instead of the answer.
                while !whole_request(&request) {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                seen.push(String::from_utf8_lossy(&request).to_string());
                stream.write_all(answer.as_ref()).unwrap();
            }
            seen
        });
        (base, handle)
    }

    fn whole_request(request: &[u8]) -> bool {
        let text = String::from_utf8_lossy(request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        body.len() >= length
    }

    const BUSY: &str = "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nbusy";
    const SLOW_DOWN: &str = "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nslow";

    fn attempts_client(base: &str, max_attempts: i64) -> Client {
        let mut s = Settings::defaults(PathBuf::new());
        s.base_url = base.to_string();
        s.quiet = true;
        s.retry.base_delay = Duration::from_micros(1);
        s.retry.max_attempts = max_attempts;
        Client::new(&s, KEY).unwrap_or_else(|e| panic!("{}", e.msg))
    }

    /// The server thread waits for every answer it was given, so the ones the client did not
    /// ask for are taken here, each by a request for /unused.
    pub(crate) fn take_unused(base: &str, count: usize) {
        use std::io::Read;
        for _ in 0..count {
            let mut stream =
                std::net::TcpStream::connect(base.trim_start_matches("http://")).unwrap();
            stream.write_all(b"GET /unused HTTP/1.1\r\n\r\n").unwrap();
            let _ = stream.read_to_end(&mut Vec::new());
        }
    }

    pub(crate) fn sent_paths(seen: &[String]) -> Vec<&str> {
        seen.iter()
            .map(|request| request.split(' ').nth(1).unwrap_or_default())
            .collect()
    }

    #[test]
    fn only_failures_with_a_status_from_cip_are_sent_again() {
        let c = client("http://127.0.0.1:9");
        for reason in [Reason::Network, Reason::Timeout] {
            let mut e = c.error(reason, "no answer");
            e.retryable = true;
            assert!(!e.sent_again(), "{reason:?}");
        }
        for code in [429, 500, 502, 503] {
            assert!(
                c.http_error(code, "/v1/x", Duration::ZERO, b"")
                    .sent_again(),
                "{code}"
            );
        }
        for code in [400, 401, 403, 404, 302] {
            assert!(
                !c.http_error(code, "/v1/x", Duration::ZERO, b"")
                    .sent_again(),
                "{code}"
            );
        }
    }

    #[test]
    fn max_attempts_counts_every_send() {
        let ok = answer(r#"{"status":200,"data":"fine"}"#);
        for (max_attempts, sends) in [(0, 1), (1, 1), (2, 2), (3, 3)] {
            let (base, server) = serve(vec![BUSY, SLOW_DOWN, BUSY, ok]);
            let result = attempts_client(&base, max_attempts).call(&Request::get("/v1/x", &[]));
            assert!(result.is_err(), "max_attempts {max_attempts}");
            take_unused(&base, 4 - sends);
            let seen = server.join().unwrap();
            let sent = sent_paths(&seen);
            assert_eq!(
                sent.iter().filter(|p| **p == "/v1/x").count(),
                sends,
                "max_attempts {max_attempts}"
            );
        }
    }

    #[test]
    fn a_lost_answer_is_not_sent_again() {
        let ok = answer(r#"{"status":200,"data":"fine"}"#);
        let (base, server) = serve(vec!["", ok]);
        let Err(e) = client(&base).call(&Request::get("/v1/x", &[])) else {
            panic!("the lost answer was asked for again");
        };
        assert_eq!(e.reason, Reason::Network);
        take_unused(&base, 1);
        assert_eq!(sent_paths(&server.join().unwrap()), ["/v1/x", "/unused"]);
    }

    #[test]
    fn a_wait_longer_than_the_budget_gives_cips_answer_at_once() {
        let (base, server) = serve(vec![
            "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: 3600\r\nContent-Length: 4\r\n\r\nslow",
        ]);
        let started = Instant::now();
        let Err(e) = client(&base).call(&Request::get("/v1/x", &[])) else {
            panic!("the call succeeded");
        };
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!((e.reason, e.http_status), (Reason::ApiError, 429));
        assert!(e.fail().next.unwrap().starts_with("wait 1h, "));
        server.join().unwrap();
    }

    #[test]
    fn an_answer_cut_off_by_the_deadline_is_a_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut s = Settings::defaults(PathBuf::new());
        s.base_url = format!("http://{}", listener.local_addr().unwrap());
        s.quiet = true;
        s.timeout_http = Duration::from_millis(500);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0u8; 4096]);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{");
            std::thread::sleep(Duration::from_secs(2));
        });
        let c = Client::new(&s, KEY).unwrap_or_else(|e| panic!("{}", e.msg));
        let e = c.call(&Request::get("/v1/x", &[])).err().unwrap();
        assert_eq!(e.reason, Reason::Timeout);
        assert!(e.fail().next.unwrap().starts_with(MAY_BE_CHARGED));
        server.join().unwrap();
    }

    #[test]
    fn a_long_error_page_is_cut_and_debug_keeps_more_of_it() {
        let page = format!(
            "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 5000\r\n\r\n{}",
            "E".repeat(5000)
        );
        let page: &'static str = Box::leak(page.into_boxed_str());
        for (debug, shown) in [(false, 100..240), (true, 4000..4100)] {
            let (base, server) = serve(vec![page]);
            let mut c = client(&base);
            c.debug = debug;
            let e = c.call(&Request::get("/v1/x", &[])).err().unwrap();
            let marks = e.msg.matches('E').count();
            assert!(shown.contains(&marks), "debug {debug}: {marks}");
            server.join().unwrap();
        }
    }

    #[test]
    fn a_stored_answer_clears_the_expired_ones() {
        let dir = temp_dir("sweep");
        let ok = answer(r#"{"status":200,"data":1}"#);
        let (base, server) = serve(vec![ok, ok]);
        let call = |ip| {
            cache_client(&base, &dir, Duration::from_secs(60), false)
                .call(&Request::get("/v1/ip/vpn", &[("ip", ip)]))
                .unwrap_or_else(|e| panic!("{}", e.msg));
        };
        let stored = || -> Vec<PathBuf> {
            let files = std::fs::read_dir(dir.join("cache")).unwrap();
            files.map(|f| f.unwrap().path()).collect()
        };
        call("1.1.1.1");
        let old = stored().remove(0);
        let file = std::fs::File::options().write(true).open(&old).unwrap();
        file.set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
            .unwrap();
        let other = dir.join("cache").join("notes.json");
        std::fs::write(&other, "mine").unwrap();
        let file = std::fs::File::options().write(true).open(&other).unwrap();
        file.set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
            .unwrap();
        call("8.8.8.8");
        server.join().unwrap();
        assert_eq!(stored().len(), 2);
        assert!(!old.exists() && other.exists());
    }

    #[test]
    fn calls_a_local_server_with_retry() {
        let (base, server) = serve(vec![
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nbusy",
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 49\r\n\r\n{\"a\":1,\"status\":200,\"data\":\"fine\",\"message\":\"ok\"}",
        ]);
        let req = Request {
            query: &[("b", "2"), ("a", "1")],
            retries: Some(1),
            ..Request::get("/v1/x", &[])
        };
        let body = client(&base)
            .call(&req)
            .unwrap_or_else(|e| panic!("{}", e.msg));
        assert_eq!(body.to_string(), r#"{"a":1,"data":"fine"}"#);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen[0].starts_with("GET /v1/x?a=1&b=2 HTTP/1.1\r\n"));
        let lower = seen[0].to_ascii_lowercase();
        assert!(lower.contains("x-api-key: testkey-0123456789abcdef"));
        let (os, arch) = misc::platform();
        let agent = lower
            .lines()
            .find_map(|line| line.strip_prefix("user-agent: "))
            .unwrap_or_default();
        assert!(agent.starts_with("cip-cli/"), "{agent}");
        assert!(agent.ends_with(&format!(" ({os}; {arch})")), "{agent}");
        assert!(lower.contains("accept: application/json"));
    }

    #[test]
    fn a_second_identical_call_is_answered_from_the_cache() {
        let dir = temp_dir("hit");
        let (base, server) = serve(vec![answer(r#"{"status":200,"data":{"vpn":false}}"#)]);
        let c = cache_client(&base, &dir, HOUR, false);
        let req = Request::get("/v1/ip/vpn", &[("ip", "1.1.1.1")]);
        let first = c.call(&req).unwrap_or_else(|e| panic!("{}", e.msg));
        let second = c.call(&req).unwrap_or_else(|e| panic!("{}", e.msg));
        assert_eq!(second, first);
        assert_eq!(server.join().unwrap().len(), 1);
        let files: Vec<_> = std::fs::read_dir(dir.join("cache")).unwrap().collect();
        assert_eq!(files.len(), 1);
        let stored = std::fs::read_to_string(files[0].as_ref().unwrap().path()).unwrap();
        assert_eq!(stored, r#"{"data":{"vpn":false}}"#);
        assert!(!stored.contains(KEY));
        assert!(
            !files[0]
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(KEY)
        );
    }

    #[test]
    fn no_cache_calls_cip_and_stores_the_answer() {
        let dir = temp_dir("no-cache");
        let (base, server) = serve(vec![
            answer(r#"{"status":200,"data":"old"}"#),
            answer(r#"{"status":200,"data":"new"}"#),
        ]);
        let req = Request::get("/v1/banner/stats", &[("query", "port: 22")]);
        let call = |no_cache| {
            cache_client(&base, &dir, HOUR, no_cache)
                .call(&req)
                .unwrap_or_else(|e| panic!("{}", e.msg))
        };
        assert_eq!(call(false)["data"], "old");
        assert_eq!(call(true)["data"], "new");
        assert_eq!(call(false)["data"], "new");
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn failures_scan_status_and_a_zero_ttl_always_call_cip() {
        let dir = temp_dir("miss");
        let ok = answer(r#"{"status":200,"data":{"scan_percentage":50}}"#);
        let (base, server) = serve(vec![
            answer(r#"{"status":400,"message":"bad"}"#),
            ok,
            ok,
            ok,
            ok,
            ok,
        ]);
        let c = cache_client(&base, &dir, HOUR, false);
        let check = Request::get("/v1/domain/quick/hash/view", &[("domain", "example.com")]);
        assert!(c.call(&check).is_err());
        assert!(c.call(&check).is_ok());
        let status = Request {
            params: &[("id", "7")],
            ..Request::get("/v1/domain/status/{id}", &[])
        };
        assert!(c.call(&status).is_ok());
        assert!(c.call(&status).is_ok());
        let off = cache_client(&base, &dir, Duration::ZERO, false);
        let vpn = Request::get("/v1/ip/vpn", &[("ip", "8.8.8.8")]);
        assert!(off.call(&vpn).is_ok());
        assert!(off.call(&vpn).is_ok());
        assert_eq!(server.join().unwrap().len(), 6);
    }

    pub(crate) fn login_client(base: &str, dir: &Path) -> Client {
        let path = dir.join("credentials.json");
        let secrets = credentials::Secrets {
            api_key: KEY.to_string(),
            refresh_token: "refresh-old".to_string(),
        };
        let login = credentials::Login {
            issuer: base.to_string(),
            auth_url: base.to_string(),
        };
        credentials::save(
            &path,
            "",
            &secrets,
            Some(&login),
            credentials::Save::New { activate: true },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        // As a development build set to log in on this server: the stored servers must be
        // Criminal IP's or this run's.
        let ep = Endpoints {
            issuer: base.to_string(),
            auth_base: base.to_string(),
        };
        cache_client(base, dir, Duration::ZERO, false).renewing(path, "default".to_string(), ep)
    }

    const REFUSED: &str =
        "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    #[test]
    fn a_refused_key_of_a_browser_login_is_renewed_once() {
        let dir = temp_dir("renew");
        let (base, server) = serve(vec![
            REFUSED,
            answer(
                r#"{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-new","scope":"cip.apikey offline_access"}"#,
            ),
            answer(r#"{"sub":"u1","api_key":"newkey-0123456789"}"#),
            answer(r#"{"status":200,"data":1}"#),
            REFUSED,
        ]);
        let c = login_client(&base, &dir);
        let body = c
            .call(&Request::get("/v1/x", &[]))
            .unwrap_or_else(|e| panic!("{}", e.msg));
        assert_eq!(body.to_string(), r#"{"data":1}"#);
        // The command has renewed once: a later refusal is the answer.
        let e = c.call(&Request::get("/v1/x", &[])).err();
        assert_eq!(e.map(|e| e.http_status), Some(401));
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 5);
        assert!(seen[1].starts_with("POST /oauth2/token HTTP/1.1\r\n"));
        assert!(
            seen[1]
                .ends_with("grant_type=refresh_token&client_id=cip-cli&refresh_token=refresh-old")
        );
        assert!(seen[2].starts_with("POST /oauth2/apikey HTTP/1.1\r\n"));
        assert!(
            seen[2]
                .to_ascii_lowercase()
                .contains("authorization: bearer access-1")
        );
        assert!(
            seen[3]
                .to_ascii_lowercase()
                .contains("x-api-key: newkey-0123456789")
        );
        let store = credentials::read_store(&dir.join("credentials.json")).unwrap();
        let stored = credentials::secrets(store.active_key().unwrap()).unwrap();
        assert_eq!(
            (stored.api_key.as_str(), stored.refresh_token.as_str()),
            ("newkey-0123456789", "refresh-new")
        );
    }

    #[test]
    fn a_failed_renewal_asks_for_a_new_login_and_is_not_tried_again() {
        let dir = temp_dir("renew-fail");
        let (base, server) = serve(vec![
            REFUSED,
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 68\r\n\r\n{\"error\":\"invalid_grant\",\"error_description\":\"refresh token reused\"}",
            REFUSED,
        ]);
        let c = login_client(&base, &dir);
        for _ in 0..2 {
            let Err(e) = c.call(&Request::get("/v1/x", &[])) else {
                panic!("the call succeeded");
            };
            assert_eq!(e.reason, Reason::ApiKey);
            assert!(e.msg.contains("invalid_grant"), "{}", e.msg);
            let next = e.fail().next.unwrap_or_default();
            assert!(next.contains("cip auth login"), "{next}");
        }
        assert_eq!(server.join().unwrap().len(), 3);
        let (base, server) = serve(vec![REFUSED]);
        let e = client(&base).call(&Request::get("/v1/x", &[]));
        assert_eq!(e.err().map(|e| e.http_status), Some(401));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn an_unchanged_key_is_not_renewed_again() {
        let dir = temp_dir("renew-same");
        let (base, server) = serve(vec![
            REFUSED,
            answer(r#"{"access_token":"access-1","refresh_token":"refresh-new"}"#),
            answer(r#"{"sub":"u1","api_key":"testkey-0123456789abcdef"}"#),
            REFUSED,
        ]);
        let c = login_client(&base, &dir);
        for _ in 0..2 {
            let e = c.call(&Request::get("/v1/x", &[])).err().unwrap();
            assert!(e.msg.contains("unchanged"), "{}", e.msg);
            assert_eq!(e.reason, Reason::ApiKey);
        }
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn a_key_another_process_renewed_is_used_without_a_refresh() {
        let dir = temp_dir("renew-other");
        let (base, server) = serve(vec![REFUSED, answer(r#"{"status":200,"data":2}"#)]);
        let c = login_client(&base, &dir);
        let renewed = credentials::Secrets {
            api_key: "otherkey-0123456789".to_string(),
            refresh_token: "refresh-2".to_string(),
        };
        let login = credentials::Login {
            issuer: base.clone(),
            auth_url: base.clone(),
        };
        credentials::save(
            &dir.join("credentials.json"),
            "",
            &renewed,
            Some(&login),
            credentials::Save::New { activate: true },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let body = c
            .call(&Request::get("/v1/x", &[]))
            .unwrap_or_else(|e| panic!("{}", e.msg));
        assert_eq!(body["data"], 2);
        let seen = server.join().unwrap();
        assert!(
            seen[1]
                .to_ascii_lowercase()
                .contains("x-api-key: otherkey-0123456789")
        );
    }

    #[test]
    fn escapes_like_a_url() {
        assert_eq!(
            utf8_percent_encode("a b/c?d$&+:=@é", SEGMENT).to_string(),
            "a%20b%2Fc%3Fd$&+:=@%C3%A9"
        );
        assert_eq!(
            encode_values(&[("q", "a b&c"), ("ip", "1.2.3.4"), ("q", "+")]),
            "ip=1.2.3.4&q=a+b%26c&q=%2B"
        );
    }

    #[test]
    fn resolves_paths() {
        let req = |params| Request {
            params,
            ..Request::get("/v1/x/{id}", &[])
        };
        assert_eq!(resolve_path(&req(&[("id", "a/b")])).unwrap(), "/v1/x/a%2Fb");
        assert_eq!(
            resolve_path(&req(&[])).unwrap_err().to_string(),
            "cannot build request URL: path parameter {id} has no value"
        );
        assert!(resolve_path(&req(&[("id", "..")])).is_err());
    }
}
