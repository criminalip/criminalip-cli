//! Files of the earlier versions still read: keys with `api_key` in the file, and the first
//! format `{"api_key": "..."}`, which reads as one key named `default`.
//!
//! Commands that change the store hold `lock` from reading it to writing it, so two cip processes
//! do not both spend one refresh token or write back a store the other has changed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::error::Cause;
use super::settings::{env, link_target, write_private};
use super::{CipError, Fail, Reason, signal};

pub const DEFAULT_NAME: &str = "default";

pub const NO_DATE: &str = "0001-01-01T00:00:00Z";

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    #[serde(default = "no_date")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub keychain: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oauth: bool,
    /// Empty for a browser login stored by an earlier version, which renews and revokes with the
    /// servers of the current base URL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_url: String,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Secrets {
    pub api_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub refresh_token: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Login {
    pub issuer: String,
    pub auth_url: String,
}

/// Debug output never shows a secret, only whether it is there.
fn shown(secret: &str) -> &'static str {
    if secret.is_empty() { "" } else { "<redacted>" }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("name", &self.name)
            .field("api_key", &shown(&self.api_key))
            .field("created_at", &self.created_at)
            .field("refresh_token", &shown(&self.refresh_token))
            .field("keychain", &self.keychain)
            .field("oauth", &self.oauth)
            .field("issuer", &self.issuer)
            .field("auth_url", &self.auth_url)
            .finish()
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("api_key", &shown(&self.api_key))
            .field("refresh_token", &shown(&self.refresh_token))
            .finish()
    }
}

fn no_date() -> String {
    NO_DATE.to_string()
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub active: String,
    #[serde(default)]
    pub keys: Vec<Credential>,
    /// Only read: the key of the first file format.
    #[serde(default, skip_serializing)]
    api_key: String,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("active", &self.active)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

pub struct Lock {
    _file: std::fs::File,
}

/// Another cip may hold it for as long as a renewal takes, so Ctrl-C ends the wait.
pub fn lock(path: &Path) -> Result<Lock, Fail> {
    // Two data directories may link to one file.
    let file = lock_path(&link_target(path));
    let failed = |what: &str, e: std::io::Error| {
        Fail::new(
            Reason::Config,
            format!("cannot {what} {}: {e}", file.display()),
        )
    };
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| failed("create the folder of", e))?;
    }
    let mut open = std::fs::OpenOptions::new();
    open.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let handle = open.open(&file).map_err(|e| failed("open", e))?;
    let lock = signal::wait(move || handle.lock().map(|()| Lock { _file: handle }))?
        .map_err(|e| failed("lock", e))?;
    if path.file_stem().is_some_and(|stem| stem == "credentials") {
        remove_leftovers(&link_target(path));
    }
    Ok(lock)
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

pub fn read_store(path: &Path) -> Result<Store, CipError> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Store::default()),
        Err(source) => {
            let path = path.to_path_buf();
            return Err(CipError::Read { path, source });
        }
    };
    let mut store: Store =
        serde_json::from_slice(&data).map_err(|_| CipError::BrokenStore(path.to_path_buf()))?;
    if store.keys.is_empty() && !store.api_key.trim().is_empty() {
        let key = store.api_key.trim().to_string();
        store.add(DEFAULT_NAME, &key, true);
        store.keys[0].created_at = no_date();
    }
    Ok(store)
}

/// A linked file is deleted where it is: the link alone would leave the keys behind.
pub fn remove_store(path: &Path) -> std::io::Result<()> {
    std::fs::remove_file(std::fs::canonicalize(path)?)
}

/// What a cip that was killed in the middle of a write left behind may hold keys. The caller has
/// the lock, so no other cip is writing.
fn remove_leftovers(path: &Path) {
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem()) else {
        return;
    };
    let prefix = format!("{}.cip-tmp", stem.to_string_lossy());
    for file in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = file.file_name();
        let tail = name.to_str().and_then(|name| name.strip_prefix(&prefix));
        if tail.is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric())) {
            let _ = std::fs::remove_file(file.path());
        }
    }
}

pub fn write_store(path: &Path, store: &Store) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(store)? + "\n";
    write_private(path, text.as_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Place {
    File,
    Keychain,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Place::File => "file",
            Place::Keychain => "keychain",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KeySource {
    Flag,
    Env,
    Stored(Place),
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeySource::Flag => f.write_str("flag"),
            KeySource::Env => f.write_str("env"),
            KeySource::Stored(place) => place.fmt(f),
        }
    }
}

impl Credential {
    pub fn place(&self) -> Place {
        if self.keychain.is_empty() {
            Place::File
        } else {
            Place::Keychain
        }
    }
}

#[derive(Default)]
pub struct Resolved {
    pub key: String,
    /// None without a key.
    pub source: Option<KeySource>,
    pub name: String,
    pub refreshable: bool,
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("key", &shown(&self.key))
            .field("source", &self.source)
            .field("name", &self.name)
            .field("refreshable", &self.refreshable)
            .finish()
    }
}

pub fn resolve(flag: &str, path: &Path) -> Result<Resolved, CipError> {
    if !flag.trim().is_empty() {
        return Ok(Resolved {
            key: flag.trim().to_string(),
            source: Some(KeySource::Flag),
            ..Resolved::default()
        });
    }
    if let Some(key) = env("CIP_API_KEY") {
        return Ok(Resolved {
            key,
            source: Some(KeySource::Env),
            ..Resolved::default()
        });
    }
    let store = read_store(path)?;
    let Some(cred) = store.active_key() else {
        return Ok(Resolved::default());
    };
    let secrets = secrets(cred)?;
    if secrets.api_key.is_empty() {
        return Ok(Resolved::default());
    }
    Ok(Resolved {
        key: secrets.api_key,
        source: Some(KeySource::Stored(cred.place())),
        name: cred.name.clone(),
        refreshable: cred.oauth && !secrets.refresh_token.is_empty(),
    })
}

pub fn secrets(cred: &Credential) -> Result<Secrets, CipError> {
    if cred.keychain.is_empty() {
        return Ok(Secrets {
            api_key: cred.api_key.clone(),
            refresh_token: cred.refresh_token.clone(),
        });
    }
    let gone = || CipError::KeychainLost(cred.name.clone());
    let text = keychain::get(&cred.keychain)
        .map_err(|source| CipError::KeychainRead {
            name: cred.name.clone(),
            source,
        })?
        .ok_or_else(gone)?;
    serde_json::from_str(&text).map_err(|_| gone())
}

pub struct Saved {
    pub place: Place,
    pub warning: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Save {
    /// A key the user gave or logged in for. When it cannot be stored, the old one still works.
    New { activate: bool },
    /// The refresh token in the store is spent, so the new one goes over it at once.
    Renewed,
}

/// The caller holds `lock`.
pub fn save(
    path: &Path,
    name: &str,
    secrets: &Secrets,
    login: Option<&Login>,
    how: Save,
) -> Result<Saved, CipError> {
    let mut store = read_store(path)?;
    let name = store_name(name);
    let old = store.find(name).cloned().unwrap_or_default();
    store.add(name, &secrets.api_key, how == Save::New { activate: true });
    let cred = store
        .keys
        .iter_mut()
        .find(|c| c.name == name)
        .expect("add stored it");
    cred.refresh_token = secrets.refresh_token.trim().to_string();
    cred.oauth = login.is_some();
    if how == Save::Renewed {
        cred.created_at = old.created_at.clone();
    }
    if let Some(login) = login {
        cred.issuer = login.issuer.clone();
        cred.auth_url = login.auth_url.clone();
    }
    let mut saved = Saved {
        place: Place::File,
        warning: None,
    };
    if keychain_enabled() {
        let account = if how == Save::Renewed && !old.keychain.is_empty() {
            old.keychain.clone()
        } else {
            new_account(name)
        };
        let text = serde_json::to_string(&Secrets {
            api_key: cred.api_key.clone(),
            refresh_token: cred.refresh_token.clone(),
        })
        .map_err(std::io::Error::from)?;
        // A secret too long for the store (the Windows Credential Manager takes 2560 bytes) is
        // refused here too, and lands in the file.
        match keychain::set(&account, &text) {
            Ok(()) => {
                cred.keychain = account;
                cred.api_key.clear();
                cred.refresh_token.clear();
                saved.place = Place::Keychain;
            }
            Err(e) => {
                saved.warning = Some(format!(
                    "the OS keychain refused the key ({e}); it is stored in {} instead",
                    path.display()
                ));
            }
        }
    }
    let kept = store.find(name).map_or("", |c| c.keychain.as_str());
    let written = write_store(path, &store);
    // Whichever entry the file on the disk does not name would never be found again.
    let unnamed = match &written {
        Ok(()) => &old.keychain,
        Err(_) => kept,
    };
    if !unnamed.is_empty()
        && kept != old.keychain
        && keychain::available()
        && let Err(e) = keychain::delete(unnamed)
    {
        let text = format!("the OS keychain still holds the entry {unnamed:?} of cip ({e})");
        if let Err(source) = written {
            return Err(CipError::StoreWriteLeft { source, left: text });
        }
        saved.warning = Some(match saved.warning {
            Some(first) => format!("{first}; {text}"),
            None => text,
        });
        return Ok(saved);
    }
    written?;
    Ok(saved)
}

pub fn forget(cred: &Credential) -> Result<(), CipError> {
    if cred.keychain.is_empty() || !keychain::available() {
        return Ok(());
    }
    keychain::delete(&cred.keychain).map_err(|source| CipError::KeychainDelete {
        name: cred.name.clone(),
        source,
    })
}

fn keychain_enabled() -> bool {
    let file = || env("CIP_CREDENTIAL_STORE").is_some_and(|v| v.eq_ignore_ascii_case("file"));
    // The keychain of the unit tests is a stand-in, whatever the contributor's setting.
    keychain::available() && (cfg!(test) || !file())
}

/// The random suffix keeps two data directories with a key of the same name from sharing an
/// entry.
fn new_account(name: &str) -> String {
    let mut bytes = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
    let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{name}-{suffix}")
}

pub fn store_name(name: &str) -> &str {
    match name.trim() {
        "" => DEFAULT_NAME,
        name => name,
    }
}

/// The unit tests must not touch the keychain of the machine they run on.
#[cfg(test)]
mod keychain {
    use super::Cause;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct Fake {
        pub entries: BTreeMap<String, String>,
        pub refuses_set: bool,
        pub refuses_delete: bool,
    }

    thread_local! {
        /// None is a machine without a keychain.
        pub static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
    }

    fn with<T>(f: impl FnOnce(&mut Fake) -> Result<T, Cause>) -> Result<T, Cause> {
        FAKE.with_borrow_mut(|fake| f(fake.as_mut().ok_or("no OS keychain")?))
    }

    pub fn available() -> bool {
        FAKE.with_borrow(Option::is_some)
    }

    pub fn get(account: &str) -> Result<Option<String>, Cause> {
        with(|fake| Ok(fake.entries.get(account).cloned()))
    }

    pub fn set(account: &str, secret: &str) -> Result<(), Cause> {
        with(|fake| {
            if fake.refuses_set {
                return Err("refused".into());
            }
            fake.entries.insert(account.to_string(), secret.to_string());
            Ok(())
        })
    }

    pub fn delete(account: &str) -> Result<(), Cause> {
        with(|fake| {
            if fake.refuses_delete {
                return Err("locked".into());
            }
            fake.entries.remove(account);
            Ok(())
        })
    }
}

#[cfg(all(not(test), any(target_os = "windows", target_os = "macos")))]
mod keychain {
    use super::Cause;

    const SERVICE: &str = "cip";

    pub fn available() -> bool {
        true
    }

    fn entry(account: &str) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, account)
    }

    pub fn get(account: &str) -> Result<Option<String>, Cause> {
        match entry(account)?.get_password() {
            Ok(text) => Ok(Some(text)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn set(account: &str, secret: &str) -> Result<(), Cause> {
        Ok(entry(account)?.set_password(secret)?)
    }

    pub fn delete(account: &str) -> Result<(), Cause> {
        match entry(account)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(all(not(test), not(any(target_os = "windows", target_os = "macos"))))]
mod keychain {
    use super::Cause;

    const NONE: &str = "no OS keychain on this platform";

    pub fn available() -> bool {
        false
    }

    pub fn get(_account: &str) -> Result<Option<String>, Cause> {
        Err(NONE.into())
    }

    pub fn set(_account: &str, _secret: &str) -> Result<(), Cause> {
        Err(NONE.into())
    }

    pub fn delete(_account: &str) -> Result<(), Cause> {
        Err(NONE.into())
    }
}

pub fn mask(key: &str) -> String {
    let len = key.chars().count();
    if len <= 8 {
        return "****".to_string();
    }
    let head: String = key.chars().take(4).collect();
    format!("{head}{}", "*".repeat((len - 4).min(12)))
}

pub fn now() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

impl Store {
    pub fn find(&self, name: &str) -> Option<&Credential> {
        self.keys.iter().find(|c| c.name == name)
    }

    pub fn active_key(&self) -> Option<&Credential> {
        self.find(&self.active).filter(|_| !self.active.is_empty())
    }

    pub fn add(&mut self, name: &str, key: &str, activate: bool) {
        let name = store_name(name);
        let cred = Credential {
            name: name.to_string(),
            api_key: key.trim().to_string(),
            created_at: now(),
            ..Credential::default()
        };
        match self.keys.iter_mut().find(|c| c.name == name) {
            Some(slot) => *slot = cred,
            None => self.keys.push(cred),
        }
        if activate || self.active.is_empty() {
            self.active = name.to_string();
        }
    }

    pub fn activate(&mut self, name: &str) -> Result<(), CipError> {
        if self.find(name).is_none() {
            return Err(no_key(name));
        }
        self.active = name.to_string();
        Ok(())
    }

    pub fn delete(&mut self, name: &str) -> Result<(), CipError> {
        let at = self
            .keys
            .iter()
            .position(|c| c.name == name)
            .ok_or_else(|| no_key(name))?;
        self.keys.remove(at);
        if self.active == name {
            self.active = self
                .keys
                .first()
                .map(|c| c.name.clone())
                .unwrap_or_default();
        }
        Ok(())
    }
}

/// Long enough to be an API key put where a name or a command belongs.
pub fn like_key(word: &str) -> bool {
    word.len() >= 20 && word.bytes().all(|b| b.is_ascii_graphic())
}

fn no_key(name: &str) -> CipError {
    let name = if like_key(name) { "***" } else { name };
    CipError::NoStoredKey(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_the_utc_time_to_the_second() {
        let text = now();
        let at = humantime::parse_rfc3339(&text).unwrap();
        let age = std::time::SystemTime::now().duration_since(at).unwrap();
        assert!(age < std::time::Duration::from_secs(5), "{text}");
        assert_eq!(text.len(), "2026-12-03T10:20:30Z".len());
    }

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cip-cred-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("credentials.json")
    }

    #[test]
    fn reads_what_the_first_versions_wrote() {
        // Files of v0.2.0: the keys with an RFC 3339 `created_at`, and the single-key format.
        let path = temp("v2");
        std::fs::write(
            &path,
            "{\n  \"active\": \"work\",\n  \"keys\": [\n    {\n      \"name\": \"work\",\n      \"api_key\": \"abcdefgh12345\",\n      \"created_at\": \"2026-12-03T10:20:30.123456789Z\"\n    }\n  ]\n}\n",
        )
        .unwrap();
        let store = read_store(&path).unwrap();
        assert_eq!(store.active_key().unwrap().api_key, "abcdefgh12345");
        std::fs::write(&path, r#"{"api_key": " legacykey1 "}"#).unwrap();
        let store = read_store(&path).unwrap();
        assert_eq!((store.active.as_str(), store.keys.len()), ("default", 1));
        assert_eq!(store.keys[0].api_key, "legacykey1");
        std::fs::write(&path, "[1]").unwrap();
        assert!(
            read_store(&path)
                .unwrap_err()
                .to_string()
                .contains("not valid JSON")
        );
    }

    #[test]
    fn writes_the_format_v020_reads() {
        let path = temp("write");
        let mut store = Store::default();
        store.add("", " k1234567890 ", false);
        store.add("b", "k2", true);
        write_store(&path, &store).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(
            "{\n  \"active\": \"b\",\n  \"keys\": [\n    {\n      \"name\": \"default\""
        ));
        assert!(text.ends_with("}\n") && !text.contains("\"api_key\": \"\""));
        let back = read_store(&path).unwrap();
        assert_eq!(back.keys, store.keys);
        assert!(back.keys[0].created_at.ends_with('Z') && back.keys[0].created_at.len() == 20);
    }

    #[test]
    fn keeps_a_browser_login_with_its_refresh_token() {
        let path = temp("oauth");
        std::fs::write(&path, r#"{"api_key": "legacykey1"}"#).unwrap();
        let login = Secrets {
            api_key: " key-0123456789 ".to_string(),
            refresh_token: "refresh-1".to_string(),
        };
        let servers = Login {
            issuer: "https://issuer.example".to_string(),
            auth_url: "https://auth.example/auth".to_string(),
        };
        let saved = save(
            &path,
            "web",
            &login,
            Some(&servers),
            Save::New { activate: true },
        )
        .unwrap();
        assert_eq!((saved.place, saved.warning), (Place::File, None));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"refresh_token\": \"refresh-1\",\n      \"oauth\": true"));
        let store = read_store(&path).unwrap();
        assert_eq!((store.active.as_str(), store.keys.len()), ("web", 2));
        let web = store.active_key().unwrap();
        assert_eq!(
            (web.issuer.as_str(), web.auth_url.as_str()),
            ("https://issuer.example", "https://auth.example/auth")
        );
        let shown = format!("{store:?} {:?}", secrets(web).unwrap());
        assert!(
            !shown.contains("key-0123456789") && !shown.contains("refresh-1"),
            "{shown}"
        );
        assert!(shown.contains("<redacted>"));
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains("tmp")
            })
            .count();
        assert_eq!(leftovers, 0);
        let back = secrets(store.active_key().unwrap()).unwrap();
        assert_eq!(back.api_key, "key-0123456789");
        assert_eq!(back.refresh_token, "refresh-1");
        assert!(!store.keys[0].oauth && store.keys[0].refresh_token.is_empty());
        if env("CIP_API_KEY").is_none() {
            let r = resolve("", &path).unwrap();
            assert_eq!(
                (r.key.as_str(), r.source, r.name.as_str(), r.refreshable),
                (
                    "key-0123456789",
                    Some(KeySource::Stored(Place::File)),
                    "web",
                    true
                )
            );
            let r = resolve(" flag-key ", &path).unwrap();
            assert_eq!(
                (r.key.as_str(), r.source, r.refreshable),
                ("flag-key", Some(KeySource::Flag), false)
            );
        }
        let typed = Secrets {
            api_key: "typed-0123456789".to_string(),
            refresh_token: String::new(),
        };
        save(&path, "web", &typed, None, Save::New { activate: false }).unwrap();
        let store = read_store(&path).unwrap();
        let cred = store.find("web").unwrap();
        assert!(!cred.oauth && cred.refresh_token.is_empty());
        assert!(!std::fs::read_to_string(&path).unwrap().contains("oauth"));
    }

    #[test]
    fn a_key_kept_in_the_keychain_is_listed_without_its_secrets() {
        // What a Windows or macOS build writes: no secret in the file.
        let path = temp("keychain");
        std::fs::write(
            &path,
            r#"{"active":"default","keys":[{"name":"default","created_at":"2026-12-14T00:00:00Z","keychain":"default-0a1b2c3d","oauth":true}]}"#,
        )
        .unwrap();
        let store = read_store(&path).unwrap();
        let cred = store.active_key().unwrap();
        assert_eq!(
            (cred.keychain.as_str(), cred.oauth),
            ("default-0a1b2c3d", true)
        );
        assert!(cred.api_key.is_empty());
        assert!(
            secrets(cred)
                .unwrap_err()
                .to_string()
                .contains("OS keychain")
        );
        assert!(forget(cred).is_ok(), "no keychain here holds the entry");
        write_store(&path, &store).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("api_key") && text.contains("\"keychain\": \"default-0a1b2c3d\""));
        let account = new_account("work");
        assert!(account.starts_with("work-") && account.len() == 13);
    }

    fn key(text: &str) -> Secrets {
        Secrets {
            api_key: text.to_string(),
            refresh_token: format!("refresh-{text}"),
        }
    }

    fn entries() -> Vec<String> {
        keychain::FAKE.with_borrow(|fake| {
            let fake = fake.as_ref().unwrap();
            fake.entries.values().cloned().collect()
        })
    }

    fn active(path: &Path) -> String {
        let store = read_store(path).unwrap();
        secrets(store.active_key().unwrap()).unwrap().api_key
    }

    #[test]
    fn a_new_key_leaves_one_keychain_entry() {
        keychain::FAKE.set(Some(keychain::Fake::default()));
        let path = temp("kc-one");
        let new = Save::New { activate: true };
        for text in ["first-key", "second-key"] {
            let saved = save(&path, "", &key(text), None, new).unwrap();
            assert_eq!((saved.place, saved.warning), (Place::Keychain, None));
            assert_eq!(active(&path), text);
            assert_eq!(entries().len(), 1);
        }
        let before = read_store(&path).unwrap().keys[0].keychain.clone();
        save(&path, "", &key("third-key"), None, Save::Renewed).unwrap();
        assert_eq!(read_store(&path).unwrap().keys[0].keychain, before);
        assert_eq!((active(&path).as_str(), entries().len()), ("third-key", 1));
    }

    #[test]
    fn a_keychain_that_refuses_moves_the_key_to_the_file() {
        keychain::FAKE.set(Some(keychain::Fake::default()));
        let path = temp("kc-refuses");
        let new = Save::New { activate: true };
        save(&path, "", &key("first-key"), None, new).unwrap();
        keychain::FAKE.with_borrow_mut(|fake| fake.as_mut().unwrap().refuses_set = true);
        let saved = save(&path, "", &key("second-key"), None, new).unwrap();
        assert_eq!(saved.place, Place::File);
        assert!(saved.warning.unwrap().contains("refused the key"));
        assert_eq!(active(&path), "second-key");
        assert!(entries().is_empty());
    }

    #[test]
    fn a_key_that_cannot_be_listed_leaves_the_old_one_working() {
        for refuses_set in [false, true] {
            keychain::FAKE.set(Some(keychain::Fake::default()));
            let path = temp(&format!("kc-unlisted-{refuses_set}"));
            let new = Save::New { activate: true };
            save(&path, "", &key("first-key"), None, new).unwrap();
            keychain::FAKE.with_borrow_mut(|fake| fake.as_mut().unwrap().refuses_set = refuses_set);
            let old = read_store(&path).unwrap();
            crate::settings::WRITE_FAILS.set(true);
            assert!(save(&path, "", &key("second-key"), None, new).is_err());
            crate::settings::WRITE_FAILS.set(false);
            assert_eq!(read_store(&path).unwrap(), old);
            assert_eq!(active(&path), "first-key");
            assert_eq!(entries().len(), 1);
        }
    }

    #[test]
    fn an_entry_that_stays_behind_is_named() {
        keychain::FAKE.set(Some(keychain::Fake::default()));
        let path = temp("kc-stays");
        let new = Save::New { activate: true };
        save(&path, "", &key("first-key"), None, new).unwrap();
        let old = read_store(&path).unwrap().keys[0].clone();
        keychain::FAKE.with_borrow_mut(|fake| fake.as_mut().unwrap().refuses_delete = true);
        let saved = save(&path, "", &key("second-key"), None, new).unwrap();
        assert!(saved.warning.unwrap().contains(&old.keychain));
        assert_eq!(active(&path), "second-key");
        assert!(forget(&old).unwrap_err().to_string().contains("locked"));
    }

    #[test]
    fn the_lock_keeps_a_second_holder_waiting() {
        let path = temp("lock");
        let held = lock(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = {
            let path = path.clone();
            std::thread::spawn(move || {
                let _second = lock(&path).unwrap();
                tx.send(()).unwrap();
            })
        };
        let early = rx.recv_timeout(std::time::Duration::from_millis(300));
        assert!(early.is_err(), "the second lock did not wait");
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn keeps_the_store_consistent() {
        let mut s = Store::default();
        s.add("a", "key-a", false);
        s.add("b", "key-b", false);
        assert_eq!(s.active, "a");
        s.add("a", "key-a2", false);
        assert_eq!(s.keys.len(), 2);
        s.activate("b").unwrap();
        s.delete("b").unwrap();
        assert_eq!(s.active, "a");
        assert!(s.activate("zz").is_err() && s.delete("zz").is_err());
        assert_eq!(mask("short"), "****");
        assert_eq!(mask("abcdefghij1234567890"), "abcd************");
    }
}
