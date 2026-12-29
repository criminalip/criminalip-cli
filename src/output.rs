use std::io::{IsTerminal, Write};

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use super::json::{self, Palette, Value};
use super::settings::{Format, Settings};
use super::{CipError, Fail, Reason, csv, jq, stderr_line, template};

#[derive(Clone, Copy)]
pub enum Entity {
    Ip,
    Domain,
    Search,
    Generic,
}

impl Entity {
    pub fn name(self) -> &'static str {
        match self {
            Entity::Ip => "ip",
            Entity::Domain => "domain",
            Entity::Search => "search",
            Entity::Generic => "generic",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Records {
    Itself,
    At(&'static str),
}

pub struct Output {
    pub entity: Entity,
    pub short: Option<fn(&Value) -> String>,
    pub default_short: bool,
    pub records: Records,
    /// CIP cuts each list of the answer, and its count, at this many records.
    pub limit: Option<u64>,
}

impl Output {
    pub fn generic() -> Output {
        Output::entity(Entity::Generic)
    }

    pub fn short(short: fn(&Value) -> String) -> Output {
        Output {
            short: Some(short),
            ..Output::generic()
        }
    }

    pub fn table(short: fn(&Value) -> String) -> Output {
        Output {
            default_short: true,
            ..Output::short(short)
        }
    }

    pub fn entity(entity: Entity) -> Output {
        Output {
            entity,
            short: None,
            default_short: false,
            records: Records::Itself,
            limit: None,
        }
    }

    pub fn records_at(self, path: &'static str) -> Output {
        Output {
            records: Records::At(path),
            ..self
        }
    }
}

pub fn palette(s: &Settings) -> Palette {
    let forced = std::env::var_os("FORCE_COLOR").is_some_and(|v| !v.is_empty());
    Palette(!s.no_color && (forced || std::io::stdout().is_terminal()))
}

fn format(s: &Settings, o: &Output) -> Format {
    // The short text of a command needs the fields that -f may leave out.
    if o.default_short && s.default_short() && s.fields.is_empty() {
        Format::Short
    } else {
        s.output_format
    }
}

/// Runs before a command calls CIP, so a template that cannot work costs no credits.
pub fn check(s: &Settings, o: &Output) -> Result<(), Fail> {
    let explicit = match format(s, o) {
        Format::Template => s.template_flag.as_str(),
        Format::Short if o.short.is_none() => "",
        _ => return Ok(()),
    };
    Ok(template::check(s, explicit, o.entity)?)
}

pub fn render(s: &Settings, o: &Output, v: &Value) -> Result<String, CipError> {
    let whole = v;
    let picked;
    let v = if s.fields.is_empty() {
        v
    } else {
        note_missing_fields(s, records(v, o.records));
        picked = pick_records(v, o.records, &s.fields);
        &picked
    };
    let pal = palette(s);
    if let Some(filter) = &s.jq {
        return jq_text(
            filter,
            v,
            (s.output_format != Format::Compact).then_some(pal),
        );
    }
    match format(s, o) {
        Format::Json => Ok(json::pretty(v, pal)),
        Format::Compact => Ok(json::compact(v)),
        Format::Yaml => yaml(v, pal),
        Format::Tree => Ok(json::tree(v, pal)),
        Format::Csv => {
            // A `--fields` path such as `filters.1.name` counts elements in the response; the
            // picked record no longer has the elements before it.
            let text = csv::write(&records(whole, o.records), &s.fields)?;
            Ok(if stdout_is_file() {
                format!("\u{feff}{text}")
            } else {
                text
            })
        }
        Format::Short => match o.short {
            Some(short) => Ok(short(&visible_value(v))),
            None => template::write(s, "", o.entity, &visible_value(v), o.limit, pal),
        },
        Format::Template => template::write(
            s,
            &s.template_flag,
            o.entity,
            &visible_value(v),
            o.limit,
            pal,
        ),
    }
}

pub fn emit(s: &Settings, o: &Output, v: &Value) -> Result<(), Fail> {
    write_stdout(&render(s, o, v)?)
}

pub fn line_text(s: &Settings, record: &Value) -> Result<String, CipError> {
    let picked;
    let record = if s.fields.is_empty() {
        record
    } else {
        picked = json::pick(record, &s.fields);
        &picked
    };
    match &s.jq {
        Some(filter) => jq_text(filter, record, None),
        None => Ok(json::compact(record)),
    }
}

pub fn note_missing_fields<'v>(s: &Settings, records: impl IntoIterator<Item = &'v Value>) {
    let mut missing: Vec<&String> = s.fields.iter().collect();
    for record in records {
        missing.retain(|path| !json::has(record, path));
    }
    if !s.quiet {
        for path in missing {
            stderr_line(&format!(
                "[cip] --fields: no record has {}",
                visible(path, &[])
            ));
        }
    }
}

fn records(v: &Value, at: Records) -> Vec<&Value> {
    let (found, itself) = match at {
        Records::Itself => (Some(v), true),
        Records::At(path) => (json::get(v, path), false),
    };
    match found {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(record) if itself => vec![record],
        _ => Vec::new(),
    }
}

fn pick_records(v: &Value, at: Records, fields: &[String]) -> Value {
    let mut out = v.clone();
    let found = match at {
        Records::Itself => Some(&mut out),
        Records::At(path) => out.pointer_mut(&format!("/{}", path.replace('.', "/"))),
    };
    match found {
        Some(Value::Array(items)) => {
            for item in items {
                *item = json::pick(item, fields);
            }
        }
        Some(record) if matches!(at, Records::Itself) => *record = json::pick(record, fields),
        _ => {}
    }
    out
}

fn jq_text(filter: &jq::Filter, v: &Value, pretty: Option<Palette>) -> Result<String, CipError> {
    let outputs = filter.run(v)?;
    Ok(outputs
        .iter()
        .map(|out| match (out, pretty) {
            (Value::String(text), _) => format!("{}\n", visible(text, LAYOUT)),
            (other, Some(pal)) => json::pretty(other, pal),
            (other, None) => json::compact(other),
        })
        .collect())
}

/// Excel reads UTF-8 CSV only after a byte order mark; a reader of a pipe or a terminal does not
/// want one, so it goes only to a regular file.
#[cfg(unix)]
fn stdout_is_file() -> bool {
    std::os::fd::AsFd::as_fd(&std::io::stdout())
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|f| f.metadata())
        .is_ok_and(|m| m.is_file())
}

/// As on unix, but Windows reports a pipe as a file too; only a file on a disk has a creation
/// time.
#[cfg(windows)]
fn stdout_is_file() -> bool {
    use std::os::windows::fs::MetadataExt;
    std::os::windows::io::AsHandle::as_handle(&std::io::stdout())
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|f| f.metadata())
        .is_ok_and(|m| m.is_file() && m.creation_time() != 0)
}

#[cfg(not(any(unix, windows)))]
fn stdout_is_file() -> bool {
    false
}

/// Widths are terminal columns, so wide characters line up; the last column is not padded, so no
/// line ends in spaces.
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|h| h.width()).collect();
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.width());
        }
    }
    let last = header.len().saturating_sub(1);
    let mut out = String::new();
    let header: Vec<String> = header.iter().map(ToString::to_string).collect();
    for row in std::iter::once(&header).chain(rows) {
        let mut line = String::new();
        for (i, (cell, w)) in row.iter().zip(&widths).enumerate() {
            line.push_str(cell);
            if i < last {
                line.push_str(&" ".repeat(w - cell.width() + 2));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub const LAYOUT: &[char] = &['\t', '\n'];

/// A scanned host writes its own banners and titles, and a terminal runs the control codes in
/// them (clearing the screen, recolouring, rewriting a line). Text for people shows each as its
/// JSON escape instead, so the trick stays visible.
pub fn visible(text: &str, keep: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && !keep.contains(&c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

fn visible_value(v: &Value) -> Value {
    match v {
        Value::String(text) => Value::String(visible(text, LAYOUT)),
        Value::Array(items) => Value::Array(items.iter().map(visible_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (visible(key, LAYOUT), visible_value(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// One line, so a host's text with line breaks keeps the table whole.
pub fn cell(text: &str, max: Option<usize>) -> String {
    let flat = visible(text, &[]);
    let Some(max) = max.filter(|&max| flat.width() > max) else {
        return flat;
    };
    let mut cut = String::new();
    let mut used = 0;
    for c in flat.chars() {
        let w = c.width().unwrap_or(0);
        if used + w + 1 > max {
            break;
        }
        used += w;
        cut.push(c);
    }
    cut.push('…');
    cut
}

/// On a terminal only, so a pipe gets the whole text.
pub fn cut_on_terminal(max: usize) -> Option<usize> {
    std::io::stdout().is_terminal().then_some(max)
}

pub fn write_stdout(text: &str) -> Result<(), Fail> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| Fail {
            next: Some(
                "check where stdout goes: a full disk or a program that stopped reading".into(),
            ),
            ..Fail::new(Reason::Output, format!("write stdout: {e}"))
        })
}

fn yaml(v: &Value, pal: Palette) -> Result<String, CipError> {
    let text = yaml_serde::to_string(v).map_err(CipError::YamlOutput)?;
    if !pal.0 {
        return Ok(text);
    }
    Ok(text
        .lines()
        .map(|line| format!("{}\n", color_line(line, pal)))
        .collect())
}

fn color_line(line: &str, pal: Palette) -> String {
    let trimmed = line.trim_start_matches([' ', '-']);
    let prefix = &line[..line.len() - trimmed.len()];
    match trimmed.split_once(": ") {
        None if trimmed.ends_with(':') => format!("{prefix}{}", pal.paint(json::CYAN, trimmed)),
        None => line.to_string(),
        Some((key, v)) => format!("{prefix}{}: {v}", pal.paint(json::CYAN, key)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn writes_yaml_in_key_order() {
        let mut s = Settings::defaults(Default::default());
        s.output_format = Format::Yaml;
        s.no_color = true;
        let text = render(&s, &Output::generic(), &json!({"b": 1, "a": [true, null]})).unwrap();
        assert_eq!(text, "b: 1\na:\n- true\n- null\n");
    }

    fn settings(format: Format, fields: &[&str], filter: Option<&str>) -> Settings {
        let mut s = Settings::defaults(Default::default());
        s.output_format = format;
        s.no_color = true;
        s.quiet = true;
        s.fields = fields.iter().map(ToString::to_string).collect();
        s.jq = filter.map(|code| jq::compile(code).unwrap());
        s
    }

    #[test]
    fn fields_apply_to_each_record_and_keep_the_rest() {
        let search = json!({"query": "q", "total": 2, "results": [
            {"ip_address": "1.1.1.1", "port": 80, "title": "a"},
            {"ip_address": "8.8.8.8", "port": 53}
        ]});
        let o = Output::entity(Entity::Search).records_at("results");
        let s = settings(Format::Compact, &["ip_address", "title"], None);
        assert_eq!(
            render(&s, &o, &search).unwrap(),
            "{\"query\":\"q\",\"total\":2,\"results\":[{\"ip_address\":\"1.1.1.1\",\"title\":\"a\"},{\"ip_address\":\"8.8.8.8\"}]}\n"
        );
        let many = json!([{"ip": "1.1.1.1", "vpn": true, "x": 1}, {"ip": "8.8.8.8", "vpn": false}]);
        let s = settings(Format::Compact, &["ip", "vpn"], None);
        assert_eq!(
            render(&s, &Output::generic(), &many).unwrap(),
            "[{\"ip\":\"1.1.1.1\",\"vpn\":true},{\"ip\":\"8.8.8.8\",\"vpn\":false}]\n"
        );
        assert_eq!(
            render(&s, &Output::generic(), &many[0]).unwrap(),
            "{\"ip\":\"1.1.1.1\",\"vpn\":true}\n"
        );
    }

    #[test]
    fn csv_of_one_object_is_one_row() {
        let one = json!({"ip": "1.1.1.1", "score": {"inbound": "Safe"}});
        let text = render(
            &settings(Format::Csv, &["score.inbound"], None),
            &Output::generic(),
            &one,
        );
        assert_eq!(
            text.unwrap().trim_start_matches('\u{feff}'),
            "score.inbound\nSafe\n"
        );
    }

    #[test]
    fn jq_runs_after_fields_and_writes_strings_bare() {
        let rows = json!([
            {"command": "cip a", "credit": "1", "write": false},
            {"command": "cip b", "credit": "0", "write": true}
        ]);
        let o = Output::table(|_| "short\n".to_string());
        let render = |s: Settings| render(&s, &o, &rows).unwrap();
        assert_eq!(
            render(settings(Format::Json, &[], Some(".[0].command"))),
            "cip a\n"
        );
        assert_eq!(
            render(settings(Format::Json, &["command", "credit"], Some(".[1]"))),
            "{\n  \"command\": \"cip b\",\n  \"credit\": \"0\"\n}\n"
        );
        assert_eq!(
            render(settings(Format::Compact, &[], Some(".[] | {write}"))),
            "{\"write\":false}\n{\"write\":true}\n"
        );
        assert_eq!(render(settings(Format::Json, &[], Some("empty"))), "");
    }

    #[test]
    fn table_columns_line_up_in_terminal_columns() {
        let rows = vec![
            vec![
                "1.1.1.1:80".to_string(),
                "로그인 페이지".to_string(),
                "a".to_string(),
            ],
            vec!["8.8.8.8:53".to_string(), "x".to_string(), String::new()],
        ];
        assert_eq!(
            table(&["HOST", "TITLE", "Z"], &rows),
            "HOST        TITLE          Z\n\
             1.1.1.1:80  로그인 페이지  a\n\
             8.8.8.8:53  x\n"
        );
    }

    #[test]
    fn a_cell_is_one_line_cut_to_its_columns() {
        assert_eq!(
            cell("a\r\n\tb\u{1b}[31m\u{9b}", None),
            r"a\u000d\u000a\u0009b\u001b[31m\u009b"
        );
        assert_eq!(cell("abcdef", Some(6)), "abcdef");
        assert_eq!(cell("abcdefg", Some(6)), "abcde…");
        assert_eq!(cell("가나다라", Some(6)), "가나…");
        assert_eq!(cell("가나다라", None), "가나다라");
    }

    #[test]
    fn text_for_people_shows_a_hosts_control_codes_as_escapes() {
        let answer =
            json!({"ip": "1.1.1.1", "isp": "\u{1b}[2J\u{1b}[31mFAKE\u{1b}[0m\u{7}\r\tx\ny"});
        let shown = r"\u001b[2J\u001b[31mFAKE\u001b[0m\u0007\u000d";
        let template =
            std::env::temp_dir().join(format!("cip-visible-{}.tmpl", std::process::id()));
        std::fs::write(&template, "{{ isp }}").unwrap();
        let mut user = settings(Format::Template, &[], None);
        user.template_flag = template.to_string_lossy().into_owned();
        let shorts = Output::short(|v| json::scalar(v, "isp"));
        let cases = [
            (
                settings(Format::Short, &[], None),
                Output::entity(Entity::Ip),
            ),
            (settings(Format::Short, &[], None), shorts),
            (user, Output::generic()),
            (settings(Format::Json, &[], Some(".isp")), Output::generic()),
            (
                settings(Format::Compact, &[], Some(".isp")),
                Output::generic(),
            ),
        ];
        for (s, o) in cases {
            let text = render(&s, &o, &answer).unwrap();
            assert!(text.contains(&format!("{shown}\tx\ny")), "{text}");
            assert!(!text.contains(['\u{1b}', '\u{7}', '\r']), "{text:?}");
        }
        let _ = std::fs::remove_file(&template);
        for format in [Format::Json, Format::Compact] {
            let s = settings(format, &[], None);
            let text = render(&s, &Output::generic(), &answer).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), answer);
            let pal = Palette(false);
            let same = if format == Format::Json {
                json::pretty(&answer, pal)
            } else {
                json::compact(&answer)
            };
            assert_eq!(text, same);
        }
    }

    #[test]
    fn a_filter_that_fails_on_the_result_is_an_output_error() {
        let s = settings(Format::Json, &[], Some(".a"));
        let Err(e) = render(&s, &Output::generic(), &json!([1])) else {
            panic!("rendered");
        };
        let fail = Fail::from(e);
        assert_eq!(fail.reason, Reason::Output);
        assert!(fail.next.is_some_and(|next| next.contains("without --jq")));
    }
}
