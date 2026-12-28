//! A value is a `serde_json::Value` with the key order the API sent.

pub use serde_json::Value;

use anstyle::{AnsiColor, Reset, Style};

/// YAML and tree keys, as yq colours them.
pub const CYAN: Style = AnsiColor::Cyan.on_default();

/// The bright ones of the 16 basic colours, which every terminal draws from its own theme; a
/// terminal without 24-bit colour reads the numbers of a `38;2;r;g;b` code as separate codes and
/// paints backgrounds instead.
const KEY: Style = AnsiColor::BrightBlue.on_default();
const MUTED: Style = AnsiColor::BrightBlack.on_default();
pub const RED: Style = AnsiColor::BrightRed.on_default();
pub const GREEN: Style = AnsiColor::BrightGreen.on_default();
pub const YELLOW: Style = AnsiColor::BrightYellow.on_default();

/// The detection flags `-o short` reports in red; JSON paints a `true` under one of them red.
const RISK_FLAGS: &[&str] = &[
    "anonymous_vpn_detection",
    "is_anonymous_vpn",
    "is_darkweb",
    "is_malicious",
    "is_proxy",
    "is_scanner",
    "is_snort",
    "is_tor",
    "is_vpn",
    "proxy_ip",
    "scanner_ip",
    "tor_ip",
    "vpn_ip",
];

pub fn level_colour(value: &str) -> Option<Style> {
    match value.to_ascii_lowercase().as_str() {
        "safe" => Some(GREEN),
        "low" | "moderate" | "suspicious" | "unknown" => Some(YELLOW),
        "dangerous" | "critical" | "malicious" => Some(RED),
        _ => None,
    }
}

pub fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

pub fn strings<S: AsRef<str>>(items: &[S]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(s.as_ref())).collect())
}

pub fn get<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .filter(|p| !p.is_empty())
        .try_fold(v, |cur, part| match cur {
            Value::Object(map) => map.get(part),
            Value::Array(items) => part.parse::<usize>().ok().and_then(|i| items.get(i)),
            _ => None,
        })
}

pub fn children(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Object(map)) => map.values().collect(),
        Some(Value::Array(items)) => items.iter().collect(),
        _ => Vec::new(),
    }
}

pub fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn show(v: &Value) -> String {
    match v {
        Value::Null => "-".to_string(),
        other => text(other),
    }
}

pub fn scalar(v: &Value, path: &str) -> String {
    get(v, path).map_or_else(|| "-".to_string(), show)
}

pub fn path_parts(path: &str) -> Vec<&str> {
    path.split('.').filter(|p| !p.is_empty()).collect()
}

pub fn select<S: AsRef<str>>(v: &Value, parts: &[S]) -> Option<Value> {
    let Some((part, rest)) = parts.split_first() else {
        return Some(v.clone());
    };
    match v {
        Value::Object(map) => select(map.get(part.as_ref())?, rest),
        Value::Array(items) => match part.as_ref().parse::<usize>() {
            Ok(i) => select(items.get(i)?, rest),
            Err(_) => {
                // An element without the value keeps its place as null, so two paths into one
                // array still pair up by position.
                let found: Vec<Option<Value>> = items.iter().map(|i| select(i, parts)).collect();
                found.iter().any(Option::is_some).then(|| {
                    Value::Array(found.into_iter().map(Option::unwrap_or_default).collect())
                })
            }
        },
        _ => None,
    }
}

pub fn has(record: &Value, path: &str) -> bool {
    let parts = path_parts(path);
    !parts.is_empty() && select(record, &parts).is_some()
}

/// A name on an array keeps one element per element (`{}` where the path was missing), and a
/// number keeps its element at its own index until every path has merged, so `a.0.x` and
/// `a.1.y` stay two elements; the indexes no path picked are dropped at the end.
pub fn pick<S: AsRef<str>>(record: &Value, paths: &[S]) -> Value {
    let mut out = Picked::Fields(Vec::new());
    for path in paths {
        let parts = path_parts(path.as_ref());
        if let Some(found) = picked(record, &parts).filter(|_| !parts.is_empty()) {
            merge(&mut out, found);
        }
    }
    out.into_value()
}

#[derive(Clone)]
enum Picked {
    Whole(Value),
    Fields(Vec<(String, Picked)>),
    Items(Vec<Option<Picked>>),
}

impl Picked {
    fn into_value(self) -> Value {
        match self {
            Picked::Whole(v) => v,
            Picked::Fields(fields) => Value::Object(
                fields
                    .into_iter()
                    .map(|(key, p)| (key, p.into_value()))
                    .collect(),
            ),
            Picked::Items(items) => Value::Array(
                items
                    .into_iter()
                    .flatten()
                    .map(Picked::into_value)
                    .collect(),
            ),
        }
    }
}

fn picked(v: &Value, parts: &[&str]) -> Option<Picked> {
    let Some((&part, rest)) = parts.split_first() else {
        return Some(Picked::Whole(v.clone()));
    };
    match v {
        Value::Object(map) => Some(Picked::Fields(vec![(
            part.to_string(),
            picked(map.get(part)?, rest)?,
        )])),
        Value::Array(items) => match part.parse::<usize>() {
            Ok(i) => {
                let found = picked(items.get(i)?, rest)?;
                let mut slots = vec![None; i];
                slots.push(Some(found));
                Some(Picked::Items(slots))
            }
            Err(_) => {
                let each: Vec<Option<Picked>> = items.iter().map(|i| picked(i, parts)).collect();
                each.iter().any(Option::is_some).then(|| {
                    let empty = || Picked::Fields(Vec::new());
                    Picked::Items(
                        each.into_iter()
                            .map(|e| Some(e.unwrap_or_else(empty)))
                            .collect(),
                    )
                })
            }
        },
        _ => None,
    }
}

fn merge(into: &mut Picked, from: Picked) {
    match (into, from) {
        (Picked::Whole(_), _) => {}
        (Picked::Fields(into), Picked::Fields(from)) => {
            for (key, value) in from {
                match into.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, slot)) => merge(slot, value),
                    None => into.push((key, value)),
                }
            }
        }
        (Picked::Items(into), Picked::Items(from)) => {
            for (i, value) in from.into_iter().enumerate() {
                match (into.get_mut(i), value) {
                    (Some(Some(slot)), Some(value)) => merge(slot, value),
                    (Some(slot @ None), value) => *slot = value,
                    (Some(Some(_)), None) => {}
                    (None, value) => into.push(value),
                }
            }
        }
        (slot, from) => *slot = from,
    }
}

#[derive(Clone, Copy)]
pub struct Palette(pub bool);

impl Palette {
    pub fn paint(self, style: Style, s: &str) -> String {
        if self.0 {
            format!("{style}{s}{Reset}")
        } else {
            s.to_string()
        }
    }
}

fn quoted(s: &str) -> String {
    escaped(&Value::from(s).to_string())
}

/// JSON text leaves DEL and the C1 codes as they are, and some terminals run those. Inside a string
/// their escape reads back as the same character, and outside one there are none.
pub fn escaped(json: &str) -> String {
    super::output::visible(json, super::output::LAYOUT)
}

pub fn pretty(v: &Value, pal: Palette) -> String {
    let mut out = String::new();
    indent(&mut out, v, None, pal, 0);
    out.push('\n');
    out
}

fn indent(out: &mut String, v: &Value, key: Option<&str>, pal: Palette, depth: usize) {
    let pad = "  ".repeat(depth + 1);
    let (open, close, empty) = match v {
        Value::Object(m) => ("{", "}", m.is_empty()),
        Value::Array(a) => ("[", "]", a.is_empty()),
        leaf => return out.push_str(&painted_leaf(leaf, key, pal)),
    };
    out.push_str(&pal.paint(MUTED, open));
    if !empty {
        let rows: Vec<(Option<&String>, &Value)> = match v {
            Value::Object(m) => m.iter().map(|(k, v)| (Some(k), v)).collect(),
            _ => children(Some(v)).into_iter().map(|v| (None, v)).collect(),
        };
        for (i, (key, value)) in rows.iter().enumerate() {
            if i > 0 {
                out.push_str(&pal.paint(MUTED, ","));
            }
            out.push('\n');
            out.push_str(&pad);
            if let Some(key) = key {
                out.push_str(&pal.paint(KEY, &quoted(key)));
                out.push_str(": ");
            }
            indent(out, value, key.map(String::as_str), pal, depth + 1);
        }
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    }
    out.push_str(&pal.paint(MUTED, close));
}

fn painted_leaf(v: &Value, key: Option<&str>, pal: Palette) -> String {
    let colour = match v {
        Value::String(s) => level_colour(s),
        Value::Bool(true) if key.is_some_and(|k| RISK_FLAGS.contains(&k)) => Some(RED),
        Value::Null => Some(MUTED),
        _ => None,
    };
    match colour {
        Some(code) => pal.paint(code, &escaped(&v.to_string())),
        None => escaped(&v.to_string()),
    }
}

pub fn compact(v: &Value) -> String {
    escaped(&format!("{v}\n"))
}

pub fn tree(v: &Value, pal: Palette) -> String {
    let mut out = pal.paint(CYAN, "data");
    out.push_str(&summary(v));
    out.push('\n');
    branches(&mut out, v, pal, "");
    out
}

fn summary(v: &Value) -> String {
    match v {
        Value::Object(m) => format!("  {{{}}}", m.len()),
        Value::Array(a) => format!("  [{}]", a.len()),
        scalar => format!(": {}", super::output::visible(&scalar.to_string(), &[])),
    }
}

fn branches(out: &mut String, v: &Value, pal: Palette, prefix: &str) {
    let rows: Vec<(String, &Value)> = match v {
        Value::Object(m) => m
            .iter()
            .map(|(k, v)| (pal.paint(CYAN, &super::output::visible(k, &[])), v))
            .collect(),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("[{i}]"), v))
            .collect(),
        _ => return,
    };
    let last = rows.len().saturating_sub(1);
    for (i, (label, child)) in rows.into_iter().enumerate() {
        let (branch, next) = if i == last {
            ("└─ ", "   ")
        } else {
            ("├─ ", "│  ")
        };
        out.push_str(&format!("{prefix}{branch}{label}{}\n", summary(child)));
        branches(out, child, pal, &format!("{prefix}{next}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_key_order_and_indents() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":[1,{"c":null}],"e":{},"f":[]}"#).unwrap();
        let want = "{\n  \"b\": 1,\n  \"a\": [\n    1,\n    {\n      \"c\": null\n    }\n  ],\n  \"e\": {},\n  \"f\": []\n}\n";
        assert_eq!(pretty(&v, Palette(false)), want);
        assert_eq!(
            compact(&v),
            "{\"b\":1,\"a\":[1,{\"c\":null}],\"e\":{},\"f\":[]}\n"
        );
        let painted = pretty(
            &json!({"a": "x", "s": "Dangerous", "is_tor": true, "ok": true, "n": [1, null]}),
            Palette(true),
        );
        for part in [
            format!("{MUTED}{{{Reset}\n"),
            format!("{KEY}\"a\"{Reset}: \"x\"{MUTED},{Reset}\n"),
            format!("{KEY}\"s\"{Reset}: {RED}\"Dangerous\"{Reset}"),
            format!("{KEY}\"is_tor\"{Reset}: {RED}true{Reset}"),
            format!("{KEY}\"ok\"{Reset}: true"),
            format!("{MUTED}[{Reset}\n    1{MUTED},{Reset}\n    {MUTED}null{Reset}"),
        ] {
            assert!(painted.contains(&part), "{part:?} in {painted:?}");
        }
    }

    #[test]
    fn paths_and_scalars() {
        let v = json!({"a": {"b": [10, 20]}, "n": null, "s": "x"});
        assert_eq!(scalar(&v, "a.b.1"), "20");
        assert_eq!(scalar(&v, "n"), "-");
        assert_eq!(scalar(&v, "zz"), "-");
        assert_eq!(scalar(&v, "a.b"), "[10,20]");
    }

    #[test]
    fn picks_paths_that_exist() {
        let rec = json!({"a": [5, 6], "b": {"c": 1, "d": 2}, "e": "s"});
        assert_eq!(
            pick(&rec, &["e", "b.c"]).to_string(),
            r#"{"e":"s","b":{"c":1}}"#
        );
        assert_eq!(
            pick(&rec, &["b.c", "b"]).to_string(),
            r#"{"b":{"c":1,"d":2}}"#
        );
        assert_eq!(pick(&rec, &["x", ".", ""]).to_string(), "{}");
        assert_eq!(pick(&rec, &["a.1"]).to_string(), r#"{"a":[6]}"#);
    }

    #[test]
    fn a_name_on_an_array_picks_from_every_element() {
        let rec = json!({
            "ip": "1.1.1.1",
            "current_open_ports": {"TCP": [
                {"port": 80, "proto": "http", "x": 1},
                {"port": 443, "x": 2},
                {"x": 3}
            ]},
            "tags": ["a", "b"]
        });
        assert_eq!(
            pick(&rec, &["current_open_ports.TCP.port"]),
            json!({"current_open_ports": {"TCP": [{"port": 80}, {"port": 443}, {}]}})
        );
        assert_eq!(
            pick(
                &rec,
                &[
                    "ip",
                    "current_open_ports.TCP.port",
                    "current_open_ports.TCP.proto"
                ]
            ),
            json!({"ip": "1.1.1.1", "current_open_ports": {"TCP": [
                {"port": 80, "proto": "http"}, {"port": 443}, {}
            ]}})
        );
        assert_eq!(pick(&rec, &["tags.name"]), json!({}));
        assert_eq!(
            select(&rec, &path_parts("current_open_ports.TCP.port")),
            Some(json!([80, 443, null]))
        );
        assert!(has(&rec, "current_open_ports.TCP.proto"));
        assert!(!has(&rec, "current_open_ports.UDP"));
        assert!(!has(&rec, "."));
    }

    #[test]
    fn numbered_paths_keep_their_own_elements() {
        let rec = json!({"filters": [
            {"name": "ip", "example": "ip: 1.1.1.1"},
            {"name": "port", "example": "port: 3389"},
            {"name": "product", "example": "product: nginx"}
        ], "t": ["a", null]});
        assert_eq!(
            pick(&rec, &["filters.0.name", "filters.1.example"]),
            json!({"filters": [{"name": "ip"}, {"example": "port: 3389"}]})
        );
        assert_eq!(
            pick(&rec, &["filters.1.name"]),
            json!({"filters": [{"name": "port"}]})
        );
        assert_eq!(
            pick(&rec, &["filters.2.example", "filters.name"]),
            json!({"filters": [
                {"name": "ip"}, {"name": "port"}, {"example": "product: nginx", "name": "product"}
            ]})
        );
        assert_eq!(
            pick(&rec, &["filters", "filters.1.name"]),
            json!({"filters": rec["filters"]})
        );
        assert_eq!(pick(&rec, &["t.1"]), json!({"t": [null]}));
    }

    #[test]
    fn json_text_holds_no_control_code_a_terminal_runs() {
        let v = json!({"k\u{9b}": "a\u{9b}2J\u{9d}\u{7f}\u{1b}[31m\n\t한"});
        for text in [pretty(&v, Palette(false)), compact(&v)] {
            assert!(
                !text.contains(|c: char| c.is_control() && c != '\n'),
                "{text}"
            );
            assert!(text.contains("a\\u009b2J"), "{text}");
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), v);
        }
        assert!(!pretty(&v, Palette(true)).contains('\u{9b}'));
    }

    #[test]
    fn draws_a_tree() {
        let v = json!({"a": [1], "b": "x\u{9b}2J"});
        let want = "data  {2}\n├─ a  [1]\n│  └─ [0]: 1\n└─ b: \"x\\u009b2J\"\n";
        assert_eq!(tree(&v, Palette(false)), want);
    }
}
