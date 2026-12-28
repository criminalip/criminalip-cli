use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use yaml_serde::{Mapping, Value};

use super::{CipError, Settings, parse_duration};

#[derive(Clone, Copy)]
pub enum Kind {
    Bool,
    Integer,
    Duration,
    Text,
}

/// In the order `config print` writes them.
pub const KEYS: [(&str, Kind); 18] = [
    ("output-format", Kind::Text),
    ("streaming", Kind::Bool),
    ("no-color", Kind::Bool),
    ("quiet", Kind::Bool),
    ("debug", Kind::Bool),
    ("base-url", Kind::Text),
    ("spinner.disabled", Kind::Bool),
    ("spinner.start-stopwatch-after", Kind::Integer),
    ("timeouts.http", Kind::Duration),
    ("retry-strategy.max-attempts", Kind::Integer),
    ("retry-strategy.base-delay", Kind::Duration),
    ("retry-strategy.max-delay", Kind::Duration),
    ("retry-strategy.backoff", Kind::Text),
    ("search.max-pages", Kind::Integer),
    ("templates.ip.path", Kind::Text),
    ("templates.domain.path", Kind::Text),
    ("templates.search.path", Kind::Text),
    ("cache.ttl", Kind::Duration),
];

pub fn apply(data: &[u8], s: &mut Settings) -> Result<(), CipError> {
    let Some(doc) = yaml_serde::Deserializer::from_slice(data).next() else {
        return Ok(());
    };
    let Some(file) = Option::<Mapping>::deserialize(doc)? else {
        return Ok(());
    };
    for (key, _) in KEYS {
        let Some(v) = lookup(&file, key)? else {
            continue;
        };
        match key {
            "output-format" => {
                s.set_format(text(key, v)?);
                s.format_in_file = true;
            }
            "streaming" => s.streaming = read(key, v)?,
            "no-color" => s.no_color = read(key, v)?,
            "quiet" => s.quiet = read(key, v)?,
            "debug" => s.debug = read(key, v)?,
            "base-url" => s.base_url = text(key, v)?,
            "spinner.disabled" => s.no_spinner = read(key, v)?,
            "spinner.start-stopwatch-after" => {
                s.stopwatch_after = Duration::from_secs(read(key, v)?)
            }
            "timeouts.http" => s.timeout_http = duration(key, v)?,
            "retry-strategy.max-attempts" => s.retry.max_attempts = read(key, v)?,
            "retry-strategy.base-delay" => s.retry.base_delay = duration(key, v)?,
            "retry-strategy.max-delay" => s.retry.max_delay = duration(key, v)?,
            "retry-strategy.backoff" => s.set_backoff(text(key, v)?),
            "search.max-pages" => s.search_max_pages = read::<i64>(key, v)?.into(),
            "templates.ip.path" => s.templates.ip = text(key, v)?,
            "templates.domain.path" => s.templates.domain = text(key, v)?,
            "templates.search.path" => s.templates.search = text(key, v)?,
            "cache.ttl" => s.cache_ttl = duration(key, v)?,
            _ => {}
        }
    }
    Ok(())
}

fn lookup<'a>(mut map: &'a Mapping, key: &str) -> Result<Option<&'a Value>, CipError> {
    let mut name = key;
    while let Some((head, rest)) = name.split_once('.') {
        match map.get(head).map(untag) {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::Mapping(inner)) => map = inner,
            Some(other) => {
                let group = &key[..key.len() - rest.len() - 1];
                return read::<Mapping>(group, other).map(|_| None);
            }
        }
        name = rest;
    }
    Ok(map.get(name).filter(|v| !v.is_null()))
}

fn at(key: &str, e: impl Into<CipError>) -> CipError {
    CipError::Setting {
        key: key.to_string(),
        source: Box::new(e.into()),
    }
}

fn untag(v: &Value) -> &Value {
    match v {
        Value::Tagged(tagged) => &tagged.value,
        v => v,
    }
}

fn read<T: DeserializeOwned>(key: &str, v: &Value) -> Result<T, CipError> {
    T::deserialize(untag(v)).map_err(|e| at(key, e))
}

fn text(key: &str, v: &Value) -> Result<String, CipError> {
    match untag(v) {
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        v => read(key, v),
    }
}

fn duration(key: &str, v: &Value) -> Result<Duration, CipError> {
    parse_duration(&text(key, v)?).map_err(|e| at(key, e))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::{Backoff, Format, MaxPages};
    use super::{CipError, Settings, apply};

    fn load(yaml: &str) -> Result<Settings, CipError> {
        let mut s = Settings::defaults(Default::default());
        apply(yaml.as_bytes(), &mut s).map(|()| s)
    }

    #[test]
    fn every_key_is_read() {
        let s = load(
            "output-format: yaml\nstreaming: true\nno-color: true\nquiet: true\ndebug: true\n\
             base-url: http://x\nspinner:\n  disabled: true\n  start-stopwatch-after: 9\n\
             timeouts:\n  http: 1m30s\nretry-strategy:\n  max-attempts: 5\n  base-delay: 2s\n  \
             max-delay: 1m\n  backoff: linear\nsearch:\n  max-pages: -1\n\
             templates:\n  ip:\n    path: a.tpl\n  domain:\n    path: b.tpl\n  search:\n    path: c.tpl\n\
             cache:\n  ttl: 10m\n",
        )
        .unwrap();
        assert_eq!(s.output_format, Format::Yaml);
        assert!(s.streaming && s.no_color && s.quiet && s.debug && s.no_spinner);
        assert_eq!(s.base_url, "http://x");
        assert_eq!(s.stopwatch_after, Duration::from_secs(9));
        assert_eq!(s.timeout_http, Duration::from_secs(90));
        assert_eq!(s.retry.max_attempts, 5);
        assert_eq!(s.retry.base_delay, Duration::from_secs(2));
        assert_eq!(s.retry.max_delay, Duration::from_secs(60));
        assert_eq!(s.retry.backoff, Backoff::Linear);
        assert_eq!(s.search_max_pages, MaxPages::All);
        assert_eq!(s.templates.ip, "a.tpl");
        assert_eq!(s.templates.domain, "b.tpl");
        assert_eq!(s.templates.search, "c.tpl");
        assert_eq!(s.cache_ttl, Duration::from_secs(600));
    }

    #[test]
    fn missing_null_and_unknown_keys_keep_the_defaults() {
        for yaml in [
            "# nothing\n",
            "\n",
            "---\n",
            "null\n",
            "spinner:\nunknown: 1\n",
            "x: [1, 2]\n",
        ] {
            let s = load(yaml).unwrap_or_else(|e| panic!("{yaml:?}: {e}"));
            assert_eq!(s.output_format, Format::Json, "{yaml:?}");
            assert_eq!(s.retry.max_attempts, 2, "{yaml:?}");
        }
    }

    #[test]
    fn only_the_first_document_counts() {
        let s = load("quiet: true\n---\nquiet: false\n").unwrap();
        assert!(s.quiet);
    }

    #[test]
    fn wrong_types_and_bad_documents_fail() {
        for yaml in [
            "streaming: maybe\n",
            "retry-strategy:\n  max-attempts: many\n",
            "timeouts:\n  http: 30\n",
            "timeouts:\n  http: soon\n",
            "spinner:\n  start-stopwatch-after: -1\n",
            "spinner: [1]\n",
            "- a\n- b\n",
            "just text\n",
            "quiet: true\nquiet: false\n",
            "quiet: [\n",
        ] {
            assert!(load(yaml).is_err(), "{yaml:?}");
        }
    }
}
