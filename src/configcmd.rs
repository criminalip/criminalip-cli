use serde::Deserialize;
use yaml_serde::{Mapping, Value};

use super::api::note;
use super::auth::config_view;
use super::client::{is_cache_name, plain_http_elsewhere, scheme_and_host};
use super::credentials;
use super::credentials::like_key;
use super::output::write_stdout;
use super::settings::{
    KEYS, Kind, Settings, check_file, check_values, parse_duration, write_private,
};
use super::{Done, Fail, Reason};

fn kind_of(key: &str) -> Result<Kind, Fail> {
    if let Some(&(_, kind)) = KEYS.iter().find(|(k, _)| *k == key) {
        return Ok(kind);
    }
    // An API key has no dot; a misspelt setting usually has.
    let key = if like_key(key) && !key.contains('.') {
        "***"
    } else {
        key
    };
    if key == "***" || key.to_ascii_lowercase().contains("key") {
        return Err(Fail {
            next: Some("cip auth login".to_string()),
            ..Fail::usage(format!(
                "{key:?} is not a config key; the API key is stored with 'cip auth login'"
            ))
        });
    }
    Err(Fail {
        next: Some("cip config print".to_string()),
        ..Fail::usage(format!(
            "unknown key {key:?}; a key is a dotted path of 'cip config print', e.g. timeouts.http"
        ))
    })
}

fn parse(key: &str, kind: Kind, text: &str) -> Result<Value, Fail> {
    let text = text.trim();
    let bad = |what: &str| Fail::usage(format!("{key} takes {what}, got {text:?}"));
    match kind {
        Kind::Bool => match text.to_ascii_lowercase().as_str() {
            "1" | "t" | "true" | "y" | "yes" | "on" => Ok(Value::Bool(true)),
            "0" | "f" | "false" | "n" | "no" | "off" => Ok(Value::Bool(false)),
            _ => Err(bad("true or false")),
        },
        Kind::Integer => text
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| bad("an integer")),
        Kind::Duration => parse_duration(text)
            .map(|_| Value::from(text))
            .map_err(|_| bad("a duration such as 90s, 5m or 1h")),
        Kind::Text => Ok(Value::from(text)),
    }
}

pub fn get(key: &str, s: &Settings) -> Done {
    kind_of(key)?;
    let view = yaml_serde::to_value(config_view(s))
        .map_err(|e| Fail::new(Reason::Internal, e.to_string()))?;
    let value = key
        .split('.')
        .try_fold(&view, |v, part| v.get(part))
        .ok_or_else(|| Fail::new(Reason::Internal, format!("config print has no {key}")))?;
    let line = match value {
        // Empty in the settings means the default, and the value in effect is asked for.
        Value::String(_) if key == "base-url" => format!("{}\n", s.api_base_url()),
        Value::String(text) => format!("{text}\n"),
        other => {
            yaml_serde::to_string(other).map_err(|e| Fail::new(Reason::Output, e.to_string()))?
        }
    };
    write_stdout(&line)?;
    Ok(0)
}

/// An API key given as a value is not printed.
pub fn set(key: &str, text: &str, s: &Settings) -> Done {
    let word = text.trim();
    set_value(key, text, s).map_err(|mut fail| {
        if like_key(word) && !word.contains("://") {
            fail.message = fail.message.replace(word, "***");
        }
        fail
    })
}

fn set_value(key: &str, text: &str, s: &Settings) -> Done {
    let value = parse(key, kind_of(key)?, text)?;
    if key == "base-url" && !text.trim().is_empty() {
        let wants = match scheme_and_host(text.trim()) {
            None => "a URL with its scheme (https://)",
            Some((scheme, host)) if plain_http_elsewhere(&scheme, &host) => {
                "an https:// URL (http:// only for this computer)"
            }
            Some(_) => "",
        };
        if !wants.is_empty() {
            return Err(Fail::usage(format!("{key} takes {wants}, got {text:?}")));
        }
    }
    // Alone, so another wrong value in the file does not hide this one.
    let mut alone = Mapping::new();
    insert(&mut alone, key, value.clone());
    let alone = yaml_serde::to_string(&alone).map_err(|e| Fail::usage(e.to_string()))?;
    check_values(alone.as_bytes()).map_err(|e| e.as_usage())?;
    edit(s, |doc| {
        insert(doc, key, value);
        true
    })
}

pub fn unset(key: &str, s: &Settings) -> Done {
    kind_of(key)?;
    edit(s, |doc| remove(doc, key))
}

/// Checked before the write, so a refused value leaves the file as it was. A file that was wrong
/// before may stay wrong elsewhere: its values are repaired one at a time.
fn edit(s: &Settings, change: impl FnOnce(&mut Mapping) -> bool) -> Done {
    let path = s.data_dir.join("config.yaml");
    // From the read to the write, so two commands at once do not undo each other.
    let _lock = credentials::lock(&path)?;
    let config_fail = |e: String| Fail::new(Reason::Config, format!("{}: {e}", path.display()));
    let old = match std::fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(config_fail(e.to_string())),
    };
    let mut docs = yaml_serde::Deserializer::from_slice(&old);
    let mut doc = match docs.next() {
        Some(first) => Option::<Mapping>::deserialize(first)
            .map_err(|e| config_fail(e.to_string()))?
            .unwrap_or_default(),
        None => Mapping::new(),
    };
    // Only the first is read, and writing it back would lose the others.
    if docs.next().is_some() {
        return Err(config_fail(
            "it holds more than one YAML document; edit it by hand".to_string(),
        ));
    }
    if !change(&mut doc) {
        return Ok(0);
    }
    let text = yaml_serde::to_string(&doc).map_err(|e| config_fail(e.to_string()))?;
    if let Err(e) = check_file(text.as_bytes()) {
        if check_file(&old).is_ok() {
            return Err(e.as_usage());
        }
        note(
            s,
            &format!("[cip] {} still needs repair: {e}", path.display()),
        );
    }
    write_private(&path, text.as_bytes()).map_err(|e| config_fail(e.to_string()))?;
    let had_comments = String::from_utf8_lossy(&old)
        .lines()
        .any(|line| line.starts_with('#') || line.contains(" #"));
    if had_comments {
        note(
            s,
            &format!(
                "[cip] {} was rewritten without its comments",
                path.display()
            ),
        );
    }
    Ok(0)
}

fn insert(map: &mut Mapping, key: &str, value: Value) {
    let Some((head, rest)) = key.split_once('.') else {
        map.insert(key.into(), value);
        return;
    };
    let child = map.entry(head.into()).or_insert(Value::Null);
    if !child.is_mapping() {
        *child = Value::Mapping(Mapping::new());
    }
    if let Value::Mapping(child) = child {
        insert(child, rest, value);
    }
}

fn remove(map: &mut Mapping, key: &str) -> bool {
    let Some((head, rest)) = key.split_once('.') else {
        return map.shift_remove(key).is_some();
    };
    let Some(Value::Mapping(child)) = map.get_mut(head) else {
        return false;
    };
    let removed = remove(child, rest);
    if child.is_empty() {
        map.shift_remove(head);
    }
    removed
}

pub fn clear_cache(s: &Settings) -> Done {
    let dir = s.cache_dir();
    // The data folder may be one the user chose, so only the files cip wrote are deleted.
    let removed = std::fs::read_dir(&dir).and_then(|files| {
        for file in files {
            let file = file?;
            if file.file_name().to_str().is_some_and(is_cache_name) {
                match std::fs::remove_file(file.path()) {
                    // Another cip was faster.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    other => other?,
                }
            }
        }
        // Fails while other files are in it.
        let _ = std::fs::remove_dir(&dir);
        Ok(())
    });
    match removed {
        Ok(()) => note(
            s,
            &format!("removed the cached answers in {}", dir.display()),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            note(s, &format!("no cache at {}", dir.display()));
        }
        Err(e) => {
            return Err(Fail::new(
                Reason::Config,
                format!("cannot delete {}: {e}", dir.display()),
            ));
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(prefix: &str, v: &Value, out: &mut Vec<String>) {
        let Value::Mapping(map) = v else {
            out.push(prefix.to_string());
            return;
        };
        for (k, v) in map {
            let k = k.as_str().unwrap_or_default();
            match prefix {
                "" => leaves(k, v, out),
                _ => leaves(&format!("{prefix}.{k}"), v, out),
            }
        }
    }

    #[test]
    fn the_keys_are_what_config_print_writes() {
        let view = yaml_serde::to_value(config_view(&Settings::defaults(Default::default())));
        let mut printed = Vec::new();
        leaves("", &view.unwrap(), &mut printed);
        let keys: Vec<String> = KEYS.iter().map(|(k, _)| k.to_string()).collect();
        assert_eq!(printed, keys);
    }
}
