use jaq_core::data::JustLut;
use jaq_core::load::{self, Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Vars};
use jaq_json::Val;
use serde::Deserialize;

use super::CipError;
use super::json::Value;

/// It holds the program but no values, so the lookup threads share it.
pub struct Filter(jaq_core::Filter<JustLut<Val>>);

pub fn compile(code: &str) -> Result<Filter, CipError> {
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs());
    let arena = Arena::default();
    let modules = Loader::new(defs)
        .load(&arena, File { code, path: () })
        .map_err(|errors| {
            let errors = errors.into_iter().flat_map(|(_, e)| load_errors(e));
            CipError::JqFilter(errors.collect::<Vec<_>>().join("; "))
        })?;
    Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map(Filter)
        .map_err(|errors| {
            let errors = errors
                .into_iter()
                .flat_map(|(_, undefined)| undefined)
                .map(|(name, kind)| format!("undefined {} {name}", kind.as_str()));
            CipError::JqFilter(errors.collect::<Vec<_>>().join("; "))
        })
}

/// jaq places an error by the text it found there (a token, or the rest of the filter), empty at
/// the end of the filter.
fn near(rest: &str) -> String {
    match rest.chars().take(20).collect::<String>() {
        rest if rest.is_empty() => "at the end".to_string(),
        rest => format!("at {rest:?}"),
    }
}

fn load_errors(e: load::Error<&str>) -> Vec<String> {
    match e {
        load::Error::Io(errors) => errors
            .into_iter()
            .map(|(path, e)| format!("cannot load {path}: {e}"))
            .collect(),
        load::Error::Lex(errors) => errors
            .into_iter()
            .map(|(expect, rest)| format!("expected {} {}", expect.as_str(), near(rest)))
            .collect(),
        load::Error::Parse(errors) => errors
            .into_iter()
            .map(|(expect, rest)| format!("expected {} {}", expect.as_str(), near(rest)))
            .collect(),
    }
}

impl Filter {
    pub fn run(&self, input: &Value) -> Result<Vec<Value>, CipError> {
        let input = Val::deserialize(input).map_err(|e| CipError::JqRun(e.to_string()))?;
        let ctx = Ctx::<JustLut<Val>>::new(&self.0.lut, Vars::new([]));
        self.0
            .id
            .run((ctx, input))
            .map(|out| {
                // jaq's own unwrapping of `halt` would end cip without its exit code or message.
                out.map(value).map_err(|e| {
                    CipError::JqRun(match e.get_halt() {
                        Ok(_) => "halt is not available; use empty or error".to_string(),
                        Err(e) => e.get_err().map_or_else(
                            |_| "break without its label".to_string(),
                            |e| e.to_string(),
                        ),
                    })
                })
            })
            .collect()
    }
}

fn value(v: Val) -> Value {
    match v {
        Val::TStr(text) | Val::BStr(text) => {
            Value::String(String::from_utf8_lossy(&text).into_owned())
        }
        Val::Arr(items) => items.iter().cloned().map(value).collect(),
        Val::Obj(fields) => fields
            .iter()
            .map(|(key, field)| {
                let key = match key {
                    Val::TStr(text) | Val::BStr(text) => String::from_utf8_lossy(text).into_owned(),
                    other => other.to_string(),
                };
                (key, value(field.clone()))
            })
            .collect(),
        // JSON has no NaN and no infinity.
        other => serde_json::from_str(&other.to_string()).unwrap_or(Value::Null),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(code: &str, input: Value) -> Result<Vec<Value>, CipError> {
        compile(code)?.run(&input)
    }

    #[test]
    fn halt_is_an_error_and_not_the_end_of_cip() {
        for code in ["halt", "halt(5)", "halt_error"] {
            assert!(
                run(code, json!(1))
                    .unwrap_err()
                    .to_string()
                    .contains("halt"),
                "{code}"
            );
        }
    }

    #[test]
    fn runs_a_filter_and_keeps_key_order() {
        let input = json!([{"b": 1, "a": "x"}, {"b": 2, "a": "y"}]);
        assert_eq!(
            run(".[].a", input.clone()).unwrap(),
            vec![json!("x"), json!("y")]
        );
        assert_eq!(
            run(".[0] | {b, a, c: (.b + 0.5)}", input.clone()).unwrap(),
            vec![json!({"b": 1, "a": "x", "c": 1.5})]
        );
        assert_eq!(
            run("map(select(.b > 1)) | length", input).unwrap(),
            vec![json!(1)]
        );
    }

    #[test]
    fn a_number_json_does_not_have_is_null() {
        assert_eq!(
            run(
                "{a, r: (.z / .z), l: [1, nan, infinite]}",
                json!({"a": "x", "z": 0})
            )
            .unwrap(),
            vec![json!({"a": "x", "r": null, "l": [1, null, null]})]
        );
        assert_eq!(run("nan", json!(1)).unwrap(), vec![json!(null)]);
    }

    #[test]
    fn a_bad_filter_does_not_compile() {
        for code in [".[", "foo", ".a |", "$x"] {
            let Err(e) = compile(code) else {
                panic!("{code:?} compiled");
            };
            assert_ne!(e.to_string(), "--jq: ", "{code:?}");
        }
        assert!(compile("nosuch(1)").is_err_and(|e| e.to_string().contains("nosuch")));
    }

    #[test]
    fn a_run_time_error_is_an_error() {
        assert!(run(".a", json!(5)).is_err());
        assert!(run("error(\"stop\")", json!(null)).is_err_and(|e| e.to_string().contains("stop")));
    }
}
