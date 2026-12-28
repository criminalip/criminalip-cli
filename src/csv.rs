use super::CipError;
use super::json::{self, Value};
use super::output::{LAYOUT, visible};

pub fn write(records: &[&Value], fields: &[String]) -> Result<String, CipError> {
    let columns: Vec<(String, Vec<&str>)> = if fields.is_empty() {
        let mut leaves = Vec::new();
        for record in records {
            leaf_paths(record, &mut Vec::new(), &mut leaves);
        }
        leaves
            .into_iter()
            .map(|keys| (keys.join("."), keys))
            .collect()
    } else {
        fields
            .iter()
            .map(|f| (f.clone(), json::path_parts(f)))
            .collect()
    };
    let mut out = ::csv::Writer::from_writer(Vec::new());
    let fail = |e: ::csv::Error| CipError::Csv(e.into());
    let header = |(name, _): &(String, _)| formula_safe(visible(name, LAYOUT));
    out.write_record(columns.iter().map(header)).map_err(fail)?;
    for record in records {
        out.write_record(
            columns
                .iter()
                .map(|(_, keys)| cell(json::select(record, keys))),
        )
        .map_err(fail)?;
    }
    let bytes = out
        .into_inner()
        .map_err(|e| CipError::Csv(e.to_string().into()))?;
    String::from_utf8(bytes).map_err(|e| CipError::Csv(e.into()))
}

fn leaf_paths<'v>(v: &'v Value, keys: &mut Vec<&'v str>, found: &mut Vec<Vec<&'v str>>) {
    match v {
        Value::Object(map) if !map.is_empty() || keys.is_empty() => {
            for (key, child) in map {
                keys.push(key);
                leaf_paths(child, keys, found);
                keys.pop();
            }
        }
        _ if !found.contains(keys) => found.push(keys.clone()),
        _ => {}
    }
}

fn cell(v: Option<Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => formula_safe(visible(&text, LAYOUT)),
        Some(other) => visible(&other.to_string(), LAYOUT),
    }
}

/// Excel runs a cell that starts with one of these as a formula, so text a scanned host wrote
/// could run there (OWASP CSV injection); a leading `'` makes Excel show it as text.
fn formula_safe(text: String) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t']) {
        format!("'{text}")
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn csv(records: &[Value], fields: &[&str]) -> String {
        let records: Vec<&Value> = records.iter().collect();
        let fields: Vec<String> = fields.iter().map(ToString::to_string).collect();
        write(&records, &fields).unwrap()
    }

    #[test]
    fn columns_are_the_leaf_paths_in_first_seen_order() {
        let rows = [
            json!({"ip": "1.1.1.1", "score": {"in": "Safe", "out": 2}, "ports": [80, 443]}),
            json!({"ip": "8.8.8.8", "tag": null, "score": {"in": "Low"}, "empty": {}}),
        ];
        assert_eq!(
            csv(&rows, &[]),
            "ip,score.in,score.out,ports,tag,empty\n\
             1.1.1.1,Safe,2,\"[80,443]\",,\n\
             8.8.8.8,Low,,,,{}\n"
        );
    }

    #[test]
    fn fields_choose_the_columns_and_their_order() {
        let rows = [json!({"a": 1, "b": {"c": true}, "list": [{"p": 1}, {"p": 2}]})];
        assert_eq!(
            csv(&rows, &["b.c", "missing", "a", "list.p"]),
            "b.c,missing,a,list.p\ntrue,,1,\"[1,2]\"\n"
        );
    }

    #[test]
    fn a_value_missing_in_an_array_keeps_its_place() {
        let rows = [json!({"ports": [
            {"no": 22, "app": "OpenSSH", "cve": [{"id": 1, "s": 9}, {"id": 2}]},
            {"no": 80},
            {"no": 443, "app": "nginx", "cve": [{"id": 3}]}
        ]})];
        assert_eq!(
            csv(
                &rows,
                &["ports.no", "ports.app", "ports.cve.s", "ports.none"]
            ),
            "ports.no,ports.app,ports.cve.s,ports.none\n\
             \"[22,80,443]\",\"[\"\"OpenSSH\"\",null,\"\"nginx\"\"]\",\"[[9,null],null,null]\",\n"
        );
    }

    #[test]
    fn text_that_excel_would_run_starts_with_a_quote() {
        let rows = [json!({
            "eq": "=1+1", "plus": "+1", "minus": "-1", "at": "@x", "tab": "\tx",
            "plain": "a=b", "number": -1, "korean": "한글"
        })];
        assert_eq!(csv(&[json!({"=1+1": 1})], &[]), "'=1+1\n1\n");
        assert_eq!(
            csv(&rows, &[]),
            "eq,plus,minus,at,tab,plain,number,korean\n\
             '=1+1,'+1,'-1,'@x,'\tx,a=b,-1,한글\n"
        );
    }

    #[test]
    fn text_cells_show_a_hosts_control_codes_as_escapes() {
        let rows = [json!({
            "title": "\u{1b}[2J\u{7}a\nb", "\u{1b}[31mkey": "\rx", "list": ["\u{9b}31m"]
        })];
        assert_eq!(
            csv(&rows, &[]),
            "title,\\u001b[31mkey,list\n\"\\u001b[2J\\u0007a\nb\",\\u000dx,\"[\"\"\\u009b31m\"\"]\"\n"
        );
    }

    #[test]
    fn no_records_is_the_header_alone() {
        assert_eq!(csv(&[], &["a", "b"]), "a,b\n");
        assert_eq!(csv(&[], &[]), "\"\"\n");
    }
}
