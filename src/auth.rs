use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::api::note;
use super::cli::{AddArgs, AuthCommand, GlobalArgs, KeysCommand, LoginArgs, LogoutArgs, filled};
use super::client::{NOT_A_KEY, key_format};
use super::credentials::{self, Credential, Place, Save, Secrets, Store};
use super::json::{self, Value, object, scalar};
use super::oauth::{self, Endpoints};
use super::output::{Entity, Output, emit};
use super::settings::{Settings, fmt_duration, word};
use super::validate::{decode, read_text};
use super::{CipError, Done, Fail, Reason, signal, stderr_line, template};

pub fn run(command: &AuthCommand, flags: &GlobalArgs, s: &Settings) -> Done {
    match command {
        AuthCommand::Login(args) => login(args, flags, s),
        AuthCommand::Status => status(flags, s),
        AuthCommand::Logout(args) => logout(args, s),
    }
}

/// `cip config auth`.
pub fn keys(command: &KeysCommand, flags: &GlobalArgs, s: &Settings) -> Done {
    match command {
        KeysCommand::Add(AddArgs {
            name,
            value,
            activate,
            value_file,
        }) => {
            let value = filled("--value", value)?;
            let value_file = filled("--value-file", value_file)?;
            let key = read_key(flags, value, value_file)?;
            add(name, &key, *activate != Some(false), s)
        }
        KeysCommand::List => list(s),
        KeysCommand::Activate(args) => change_store(
            s,
            |store| store.activate(&args.name),
            |_| format!("active key is now {:?}", args.name),
        ),
        KeysCommand::Delete(args) => {
            let _lock = lock(s)?;
            delete(&args.name, read_store(s)?, s)
        }
    }
}

fn read_store(s: &Settings) -> Result<Store, Fail> {
    Ok(credentials::read_store(&s.credentials_path())?)
}

fn lock(s: &Settings) -> Result<credentials::Lock, Fail> {
    credentials::lock(&s.credentials_path())
}

fn write_store(s: &Settings, store: &Store) -> Result<(), Fail> {
    let path = s.credentials_path();
    credentials::write_store(&path, store).map_err(|source| CipError::Write { path, source })?;
    Ok(())
}

fn change_store(
    s: &Settings,
    change: impl FnOnce(&mut Store) -> Result<(), CipError>,
    said: impl FnOnce(&Store) -> String,
) -> Done {
    let _lock = lock(s)?;
    let mut store = read_store(s)?;
    change(&mut store)?;
    write_store(s, &store)?;
    note(s, &said(&store));
    Ok(0)
}

fn short_status(n: &Value) -> String {
    if scalar(n, "configured") != "true" && n.get("error").is_some() {
        return format!(
            "Cannot read the stored key: {}\nstored: {}\nfile: {}\n",
            scalar(n, "error"),
            scalar(n, "stored"),
            scalar(n, "credentials_file")
        );
    }
    if scalar(n, "configured") != "true" {
        return format!(
            "Not authenticated. Run 'cip auth login'. ({})\n",
            scalar(n, "credentials_file")
        );
    }
    let login = match scalar(n, "login").as_str() {
        "browser" => " (browser login)",
        _ => "",
    };
    format!(
        "Authenticated via {}{login}  key {}  active {}\nstored: {}\nfile: {}\n",
        scalar(n, "source"),
        scalar(n, "key"),
        scalar(n, "active"),
        scalar(n, "stored"),
        scalar(n, "credentials_file")
    )
}

fn status(flags: &GlobalArgs, s: &Settings) -> Done {
    let given = flags.key()?;
    let path = s.credentials_path();
    let store = read_store(s)?;
    // A key that cannot be read still lets the stored names be shown.
    let (resolved, unreadable) = match credentials::resolve(given, &path) {
        Ok(resolved) => (resolved, None),
        Err(e) => (credentials::Resolved::default(), Some(e)),
    };
    let stored = store
        .find(&resolved.name)
        .filter(|_| !resolved.name.is_empty());
    let mut result = object([("configured", Value::Bool(!resolved.key.is_empty()))]);
    let fields = result.as_object_mut().expect("an object");
    if let Some(source) = resolved.source {
        fields.insert("source".into(), source.to_string().into());
    }
    if !resolved.key.is_empty() {
        fields.insert("key".into(), credentials::mask(&resolved.key).into());
    }
    if let Some(cred) = stored {
        let login = if cred.oauth { "browser" } else { "key" };
        fields.insert("login".into(), login.into());
        if cred.oauth {
            fields.insert("renewable".into(), Value::Bool(resolved.refreshable));
        }
    }
    if !store.active.is_empty() {
        fields.insert("active".into(), store.active.clone().into());
    }
    let names: Vec<&str> = store.keys.iter().map(|c| c.name.as_str()).collect();
    fields.insert("stored".into(), json::strings(&names));
    fields.insert("credentials_file".into(), path.display().to_string().into());
    if let Some(e) = &unreadable {
        result["error"] = e.to_string().into();
    }
    emit(s, &Output::short(short_status), &result)?;
    if let Some(e) = unreadable {
        return Err(e.into());
    }
    if resolved.key.is_empty() {
        return Err(Fail::new(
            Reason::ApiKey,
            "no API key: none stored, no CIP_API_KEY, no --api-key",
        ));
    }
    Ok(0)
}

fn revoke(s: &Settings, cred: &Credential, secrets: &Secrets) {
    let name = &cred.name;
    if secrets.refresh_token.is_empty() {
        return;
    }
    let ep = Endpoints::current().and_then(|ep| Endpoints::of(cred, &ep));
    match ep.and_then(|ep| oauth::revoke(&ep, &secrets.refresh_token, s.http_timeout())) {
        Ok(()) => note(s, &format!("revoked the browser login of {name:?}")),
        Err(fail) => note(
            s,
            &format!(
                "could not revoke the browser login of {name:?} ({}); deleting it here anyway",
                fail.message
            ),
        ),
    }
}

/// A key that stays in the keychain must stay in the list too: the list alone knows its name there.
fn retire(s: &Settings, cred: &Credential) -> Result<(), Fail> {
    if cred.oauth {
        match credentials::secrets(cred) {
            Ok(secrets) => revoke(s, cred, &secrets),
            Err(e) => note(s, &e.to_string()),
        }
    }
    Ok(credentials::forget(cred)?)
}

fn logout(args: &LogoutArgs, s: &Settings) -> Done {
    let path = s.credentials_path();
    let _lock = lock(s)?;
    let mut store = read_store(s)?;
    if store.keys.is_empty() {
        note(s, &format!("no stored key at {}", path.display()));
        return Ok(0);
    }
    if args.all != Some(true) {
        return delete(&store.active.clone(), store, s);
    }
    let mut failure = None;
    for cred in store.keys.clone() {
        match retire(s, &cred) {
            Ok(()) => store.delete(&cred.name)?,
            Err(fail) => failure = Some(fail),
        }
    }
    if let Some(fail) = failure {
        write_store(s, &store)?;
        return Err(fail);
    }
    credentials::remove_store(&path).map_err(|e| {
        Fail::new(
            Reason::Config,
            format!("cannot delete {}: {e}", path.display()),
        )
    })?;
    note(s, &format!("removed {}", path.display()));
    Ok(0)
}

fn short_path(n: &Value) -> String {
    format!(
        "data dir:     {}\nconfig:       {}\ncredentials:  {}\ntemplates:    {}\n",
        scalar(n, "data_dir"),
        scalar(n, "config"),
        scalar(n, "credentials"),
        scalar(n, "templates")
    )
}

fn display(p: PathBuf) -> Value {
    p.display().to_string().into()
}

pub fn path(s: &Settings) -> Done {
    let result = object([
        ("data_dir", display(s.data_dir.clone())),
        ("config", display(s.data_dir.join("config.yaml"))),
        ("credentials", display(s.credentials_path())),
        ("templates", display(s.templates_dir())),
    ]);
    emit(s, &Output::table(short_path), &result)?;
    Ok(0)
}

fn short_list(n: &Value) -> String {
    let rows = match n {
        Value::Array(rows) if !rows.is_empty() => rows,
        _ => return "No stored keys. Run 'cip auth login' or 'cip config auth add'.\n".to_string(),
    };
    let mut b = format!(
        "{:<2} {:<16} {:<20} {:<9} {:<8} {}\n",
        "", "NAME", "KEY", "STORAGE", "LOGIN", "CREATED"
    );
    for r in rows {
        let mark = if scalar(r, "active") == "true" {
            "*"
        } else {
            " "
        };
        b.push_str(&format!(
            "{:<2} {:<16} {:<20} {:<9} {:<8} {}\n",
            mark,
            scalar(r, "name"),
            scalar(r, "key"),
            scalar(r, "storage"),
            scalar(r, "login"),
            scalar(r, "created_at")
        ));
    }
    b
}

fn list(s: &Settings) -> Done {
    let store = read_store(s)?;
    let rows = store
        .keys
        .iter()
        .map(|c| {
            let mut row = object([
                ("name", c.name.as_str().into()),
                (
                    "key",
                    credentials::secrets(c)
                        .map_or_else(|_| "?".to_string(), |k| credentials::mask(&k.api_key))
                        .into(),
                ),
                ("active", Value::Bool(c.name == store.active)),
                ("storage", c.place().to_string().into()),
                ("login", if c.oauth { "browser" } else { "key" }.into()),
            ]);
            if c.created_at != credentials::NO_DATE {
                row["created_at"] = c.created_at.as_str().into();
            }
            row
        })
        .collect();
    emit(s, &Output::table(short_list), &Value::Array(rows))?;
    Ok(0)
}

fn no_key(message: impl Into<String>) -> Fail {
    Fail {
        next: Some(
            "run the same command in a terminal and type the key, or give the key on stdin; CIP_API_KEY works without storing it"
                .to_string(),
        ),
        ..Fail::new(Reason::ApiKey, message)
    }
}

fn read_key(flags: &GlobalArgs, value: &str, value_file: &str) -> Result<String, Fail> {
    let given = flags.key()?;
    let mut key = value.trim().to_string();
    if key.is_empty() && !value_file.is_empty() {
        let text = read_text(value_file, "--value-file")?;
        key = text.lines().next().unwrap_or_default().trim().to_string();
        if key.is_empty() {
            let why = format!("--value-file {value_file} has no key on its first line");
            return Err(Fail::new(Reason::Input, why));
        }
    }
    if key.is_empty() {
        key = given.trim().to_string();
    }
    if key.is_empty() && std::io::stdin().is_terminal() {
        let _ = write!(std::io::stderr(), "Criminal IP API key: ");
        let read = rpassword::read_password();
        stderr_line("");
        key = read
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::Interrupted => Fail::new(Reason::Interrupted, "cancelled"),
                _ => no_key(format!("cannot read the key: {e}")),
            })?
            .trim()
            .to_string();
    } else if key.is_empty() {
        let line = stdin_line()?;
        if line.is_empty() {
            return Err(no_key("no key on stdin"));
        }
        key = line.trim().to_string();
    }
    if key.is_empty() {
        return Err(no_key(
            "the key is empty; pass --api-key <key>, --value-file <file>, or type it at the prompt",
        ));
    }
    Ok(key)
}

fn stdin_line() -> Result<String, Fail> {
    let line = signal::wait(|| {
        let mut line = Vec::new();
        let read = std::io::stdin().lock().read_until(b'\n', &mut line);
        read.map(|_| decode(&line))
    })?;
    // Ctrl-C ends the program before a pipe too, which must not open the browser.
    if signal::cancelled() {
        return Err(Fail::new(Reason::Interrupted, "cancelled"));
    }
    line.map_err(|e| Fail::new(Reason::Input, format!("cannot read stdin: {e}")))
}

/// Stdin that is not a terminal but ends without a key (an agent's or an IDE's) goes to the
/// browser login.
fn login(args: &LoginArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    if args.with_key == Some(true) || flags.api_key.is_some() {
        return add(&args.name, &read_key(flags, "", "")?, true, s);
    }
    let opens = args.no_browser != Some(true);
    if opens && !std::io::stdin().is_terminal() {
        let read = Arc::new(AtomicBool::new(false));
        if !s.quiet {
            let read = Arc::clone(&read);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                if !read.load(Ordering::SeqCst) {
                    stderr_line(
                        "[cip] waiting for a key on stdin, which is open; for the browser login add --no-browser",
                    );
                }
            });
        }
        let line = stdin_line();
        read.store(true, Ordering::SeqCst);
        let line = line?;
        if !line.trim().is_empty() {
            return add(&args.name, line.trim(), true, s);
        }
    }
    let ep = Endpoints::current()?;
    let timeout = s.http_timeout();
    // A broken credentials.json is told before the user logs in, not after.
    read_store(s)?;
    let (tokens, browser) = oauth::browser_login(&ep, opens, timeout)?;
    let mut browser = Some(browser);
    // A login that ends up stored nowhere is revoked; the tab shows the failure first.
    let mut drop_login = |fail: Fail| {
        drop(browser.take());
        if !tokens.refresh_token.is_empty() {
            let _ = oauth::revoke(&ep, &tokens.refresh_token, timeout);
        }
        fail
    };
    if signal::cancelled() {
        return Err(drop_login(Fail::new(Reason::Interrupted, "cancelled")));
    }
    let key = oauth::api_key(&ep, &tokens.access_token, timeout).map_err(&mut drop_login)?;
    let name = credentials::store_name(&args.name);
    let held = lock(s).map_err(&mut drop_login)?;
    let previous = read_store(s)
        .map_err(&mut drop_login)?
        .find(name)
        .filter(|c| c.oauth)
        .and_then(|c| Some((c.clone(), credentials::secrets(c).ok()?)));
    let secrets = Secrets {
        api_key: key,
        refresh_token: tokens.refresh_token.clone(),
    };
    let shown = save(name, s, &secrets, Some(&ep.login()), true).map_err(&mut drop_login)?;
    drop(held);
    if let Some(browser) = browser {
        browser.done();
    }
    if let Some((cred, old)) = previous
        && !old.refresh_token.is_empty()
        && old.refresh_token != secrets.refresh_token
    {
        // The replaced login's refresh token would otherwise stay valid until it expires.
        if let Ok(old_ep) = Endpoints::of(&cred, &ep) {
            let _ = oauth::revoke(&old_ep, &old.refresh_token, timeout);
        }
    }
    note(s, &format!("logged in to Criminal IP; {shown}"));
    Ok(0)
}

fn save(
    name: &str,
    s: &Settings,
    secrets: &Secrets,
    login: Option<&credentials::Login>,
    activate: bool,
) -> Result<String, Fail> {
    let path = s.credentials_path();
    let saved =
        credentials::save(&path, name, secrets, login, Save::New { activate }).map_err(|e| {
            CipError::KeyNotStored {
                path: path.clone(),
                source: Box::new(e),
            }
        })?;
    if let Some(warning) = &saved.warning {
        note(s, warning);
    }
    let active = if activate || read_store(s)?.active == name {
        ", active"
    } else {
        ""
    };
    Ok(match saved.place {
        Place::Keychain => format!(
            "saved key {name:?} to the OS keychain, listed in {}{active}",
            path.display()
        ),
        Place::File => format!(
            "saved key {name:?} to {}{}{active}",
            path.display(),
            if cfg!(unix) { " (mode 0600)" } else { "" }
        ),
    })
}

fn add(name: &str, key: &str, activate: bool, s: &Settings) -> Done {
    // Before a login or a key in use gives way to an answer meant for another prompt.
    if !key_format(key) {
        return Err(Fail::new(
            Reason::ApiKey,
            format!("{NOT_A_KEY}; nothing was changed"),
        ));
    }
    let name = credentials::store_name(name);
    let held = lock(s)?;
    // Read before the save, which drops the earlier key of that name.
    let previous = read_store(s)?
        .find(name)
        .filter(|c| c.oauth)
        .and_then(|c| Some((c.clone(), credentials::secrets(c).ok()?)));
    let secrets = Secrets {
        api_key: key.to_string(),
        refresh_token: String::new(),
    };
    let shown = save(name, s, &secrets, None, activate)?;
    // The server may answer slowly, and another cip must not wait for it.
    drop(held);
    if let Some((cred, old)) = previous {
        revoke(s, &cred, &old);
    }
    note(s, &shown);
    Ok(0)
}

/// The caller holds the lock from before it read the store.
fn delete(name: &str, mut store: Store, s: &Settings) -> Done {
    let path = s.credentials_path();
    let cred = store.find(name).cloned();
    let was_active = store.active == name;
    store.delete(name)?;
    if let Some(cred) = &cred {
        retire(s, cred)?;
    }
    if store.keys.is_empty() {
        match credentials::remove_store(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Fail::new(
                    Reason::Config,
                    format!("cannot delete {}: {e}", path.display()),
                ));
            }
            _ => {}
        }
    } else {
        write_store(s, &store)?;
    }
    note(s, &format!("deleted key {name:?}"));
    if was_active && !store.active.is_empty() {
        note(s, &format!("active key is now {:?}", store.active));
    }
    Ok(0)
}

fn short_export(n: &Value) -> String {
    match n {
        Value::Array(paths) if !paths.is_empty() => paths
            .iter()
            .map(|p| format!("wrote {}\n", json::text(p)))
            .collect(),
        _ => "nothing written (all templates already exist)\n".to_string(),
    }
}

pub fn export(dir: Option<&str>, s: &Settings) -> Done {
    let dir = dir.map_or_else(|| s.templates_dir(), PathBuf::from);
    std::fs::create_dir_all(&dir).map_err(|e| {
        Fail::new(
            Reason::Config,
            format!("cannot create {}: {e}", dir.display()),
        )
    })?;
    let mut written = Vec::new();
    for entity in [Entity::Ip, Entity::Domain, Entity::Search, Entity::Generic] {
        let path: &Path = &dir.join(format!("{}.tmpl", entity.name()));
        if path.exists() {
            note(s, &format!("skipping {} (exists)", path.display()));
            continue;
        }
        std::fs::write(path, template::builtin(entity)).map_err(|e| {
            Fail::new(
                Reason::Config,
                format!("cannot write {}: {e}", path.display()),
            )
        })?;
        written.push(Value::from(path.display().to_string()));
    }
    emit(s, &Output::table(short_export), &Value::Array(written))?;
    Ok(0)
}

pub fn print(s: &Settings) -> Done {
    let text = yaml_serde::to_string(&config_view(s))
        .map_err(|e| Fail::new(Reason::Output, e.to_string()))?;
    super::output::write_stdout(&text)?;
    Ok(0)
}

pub fn config_view(s: &Settings) -> Value {
    let (r, t) = (&s.retry, &s.templates);
    serde_json::json!({
        "output-format": word(s.output_format),
        "streaming": s.streaming,
        "no-color": s.no_color,
        "quiet": s.quiet,
        "debug": s.debug,
        "base-url": s.api_base_url(),
        "spinner": {"disabled": s.no_spinner, "start-stopwatch-after": s.stopwatch_after.as_secs()},
        "timeouts": {"http": fmt_duration(s.timeout_http)},
        "retry-strategy": {
            "max-attempts": r.max_attempts,
            "base-delay": fmt_duration(r.base_delay),
            "max-delay": fmt_duration(r.max_delay),
            "backoff": word(r.backoff),
        },
        "search": {"max-pages": s.search_max_pages.number()},
        "templates": {
            "ip": {"path": t.ip},
            "domain": {"path": t.domain},
            "search": {"path": t.search},
        },
        "cache": {"ttl": fmt_duration(s.cache_ttl)},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_a_key_that_cannot_be_read() {
        let shown = short_status(&serde_json::json!({
            "configured": false, "stored": ["work"], "error": "locked", "credentials_file": "f",
        }));
        assert!(
            shown.contains("locked") && shown.contains("work"),
            "{shown}"
        );
    }
}
