use anstyle::{Ansi256Color, AnsiColor, Style};
use minijinja::value::ValueKind;
use minijinja::{Environment, Error, ErrorKind, Value};

use crate::json::{self, GREEN, Palette, RED, YELLOW, level_colour};

const ORANGE: Style = Ansi256Color(208).on_default();
const GRAY: Style = AnsiColor::BrightBlack.on_default();
const BOLD: Style = Style::new().bold();
const BLUE: Style = AnsiColor::BrightBlue.on_default();

/// minijinja without `preserve_order` sorts map keys, so a loop and `json` see them in the same
/// order every time.
pub fn context(root: &json::Value, limit: Option<u64>) -> Value {
    let mut vars = root.as_object().cloned().unwrap_or_default();
    vars.insert("_root".to_string(), root.clone());
    vars.insert("_limit".to_string(), limit.into());
    Value::from_serialize(vars)
}

fn text(v: &Value, nested: bool) -> String {
    match v.kind() {
        ValueKind::Undefined | ValueKind::None if nested => "<nil>".to_string(),
        ValueKind::Undefined | ValueKind::None => String::new(),
        ValueKind::Seq | ValueKind::Iterable => {
            let items: Vec<String> = v
                .try_iter()
                .map(|it| it.map(|i| text(&i, true)).collect())
                .unwrap_or_default();
            format!("[{}]", items.join(" "))
        }
        ValueKind::Map => {
            let items: Vec<String> = v
                .try_iter()
                .map(|keys| {
                    keys.map(|k| {
                        let item = v.get_item(&k).unwrap_or(Value::UNDEFINED);
                        format!("{k}:{}", text(&item, true))
                    })
                    .collect()
                })
                .unwrap_or_default();
            format!("map[{}]", items.join(" "))
        }
        _ => v.to_string(),
    }
}

fn to_pretty(v: Value) -> Result<String, Error> {
    // serde_json holds integers up to u64, so a larger one that a template computed is an error.
    let value = serde_json::to_value(&v)
        .map_err(|e| Error::new(ErrorKind::InvalidOperation, format!("json: {e}")))?;
    let mut out = json::pretty(&value, Palette(false));
    out.pop();
    Ok(out)
}

fn default(v: Value, fallback: Option<Value>) -> Value {
    if v.is_undefined() || v.is_none() || v.as_str() == Some("") {
        fallback.unwrap_or_else(|| Value::from(""))
    } else {
        v
    }
}

pub fn add_filters(env: &mut Environment<'_>, pal: Palette) {
    let colours = [
        ("red", RED),
        ("blue", BLUE),
        ("orange", ORANGE),
        ("yellow", YELLOW),
        ("green", GREEN),
        ("gray", GRAY),
        ("bold", BOLD),
    ];
    for (name, code) in colours {
        env.add_filter(name, move |v: Value| pal.paint(code, &text(&v, false)));
    }
    env.add_filter("level", move |v: Value| {
        let value = text(&v, false);
        match level_colour(&value) {
            Some(code) => pal.paint(code, &value),
            None => value,
        }
    });
    env.add_filter("json", to_pretty);
    env.add_filter("default", default);
}
