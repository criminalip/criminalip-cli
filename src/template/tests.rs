use super::{builtin, render, resolve, write};
use crate::json::{Palette, Value};
use crate::output::Entity;
use crate::settings::Settings;

const PLAIN: Palette = Palette(false);

fn parse(data: &str) -> Value {
    serde_json::from_str(data).unwrap()
}

fn run(body: &str, data: &str) -> String {
    match render(body, "t.tmpl", &parse(data), None, PLAIN) {
        Ok(out) => out,
        Err((_, err)) => panic!("{body}: {err}"),
    }
}

fn failure(body: &str, data: &str) -> (String, String) {
    match render(body, "t.tmpl", &parse(data), None, PLAIN) {
        Ok(_) => panic!("{body} must fail"),
        Err((written, err)) => (written, err.to_string()),
    }
}

#[test]
fn fields_are_variables_and_root_is_the_whole() {
    let data = r#"{"a":"x","n":3,"l":[1,"b"],"m":{"k":"v"},"t":true}"#;
    for (body, want) in [
        ("{{ a }} {{ n }} {{ m.k }} {{ l[1] }}", "x 3 v b\n"),
        ("{% for i in l %}[{{ i }}]{% endfor %}", "[1][b]\n"),
        ("{% if t %}yes{% else %}no{% endif %}", "yes\n"),
        ("{{ missing.deeper | default('-') }}", "-\n"),
        ("{{ _root.a }} {{ _root is mapping }}", "x True\n"),
        ("{{ a }}\n", "x\n\n"),
    ] {
        assert_eq!(run(body, data), want, "{body}");
    }
    assert_eq!(
        run("{% for i in _root %}{{ i }}{% endfor %}", "[1,2]"),
        "12\n"
    );
}

#[test]
fn helpers() {
    let data =
        r#"{"e":"","z":0,"nul":null,"l":["a",null,2],"o":{"b":1,"a":[1]},"x":1.5,"s":"<&>"}"#;
    for (body, want) in [
        ("{{ e | default('-') }}{{ nul | default('-') }}", "--\n"),
        ("{{ z | default('-') }}{{ no | default() }}.", "0.\n"),
        ("{{ x | yellow }} {{ x }}", "1.5 1.5\n"),
        (
            "{{ l | red }} {{ o | blue }} {{ nul | gray }}.",
            "[a <nil> 2] map[a:[1] b:1] .\n",
        ),
        ("{{ s | json }}", "\"<&>\"\n"),
        (
            "{{ o | json }}",
            "{\n  \"a\": [\n    1\n  ],\n  \"b\": 1\n}\n",
        ),
    ] {
        assert_eq!(run(body, data), want, "{body}");
    }
    let out = render(
        "{{ a | red }}",
        "t.tmpl",
        &parse(r#"{"a":"x"}"#),
        None,
        Palette(true),
    )
    .unwrap();
    assert_eq!(out, "\x1b[91mx\x1b[0m\n");
}

#[test]
fn level_paints_scores_and_verdicts_by_what_they_mean() {
    let paint = |value: &str, pal: Palette| {
        let data = serde_json::json!({ "v": value });
        render("{{ v | level }}|{{ v | bold }}", "t.tmpl", &data, None, pal).unwrap()
    };
    for (value, code) in [
        ("Safe", "92"),
        ("safe", "92"),
        ("Low", "93"),
        ("Moderate", "93"),
        ("suspicious", "93"),
        ("unknown", "93"),
        ("Dangerous", "91"),
        ("CRITICAL", "91"),
        ("malicious", "91"),
    ] {
        assert_eq!(
            paint(value, Palette(true)),
            format!("\x1b[{code}m{value}\x1b[0m|\x1b[1m{value}\x1b[0m\n"),
            "{value}"
        );
        assert_eq!(paint(value, PLAIN), format!("{value}|{value}\n"));
    }
    for value in ["registered", "High", ""] {
        assert_eq!(
            paint(value, Palette(true)),
            format!("{value}|\x1b[1m{value}\x1b[0m\n"),
            "{value}"
        );
    }
}

#[test]
fn built_in_templates_render() {
    let ip = parse(
        r#"{"ip":"1.2.3.4","ip_scoring":{"inbound":"High","outbound":"Low","is_malicious":true},
"summary":{"connection":{"ip_address_owner":"Acme","hostname":null,"connected_domains":0},
"detection":{"vpn_ip":true,"hosting_ip":true},"security":{"abuse_record":3,"vulnerabilities":1,"open_ports":2}},
"current_open_ports":{"TCP":[{"port":80,"has_vulnerability":true},{"port":443}],"UDP":[]},"issue":["x","y"]}"#,
    );
    let domain = parse(
        r#"[{"target":"a.com","classified":"trusted_only","calls":1},{"target":"b.com","classified":"mixed","calls":2,"data":{"result":"r","type":"t","reg_dtime":"d","call_count":4}}]"#,
    );
    let search = parse(
        r#"{"total":9,"returned":1,"pages":1,"results":[{"ip_address":"1.1.1.1","open_port_no":80,"service_name":"http","software":[{"product":"nginx","version":"1.2"},{"product":"openssl","version":null}],"country":"KR","has_cve":true,"title":"T"}]}"#,
    );
    let generic = parse(r#"{"b":[1],"a":null}"#);
    for (entity, data, want) in [
        (
            Entity::Ip,
            &ip,
            "IP:              1.2.3.4\n\
Inbound:         High\n\
Outbound:        Low\n\
Malicious:       true\n\
Owner:           Acme\n\
Domains:         0\n\
Flags:           vpn hosting\n\
Abuse reports:   3\n\
Vulnerabilities: 1\n\
Open ports:      2\n\
TCP:             80! 443\n\
Issues:          x, y
",
        ),
        (
            Entity::Domain,
            &domain,
            "Domain:     a.com\n\
Verdict:    trusted_only\n\
Calls:      1\n\
\n\
Domain:     b.com\n\
Verdict:    mixed\n\
Calls:      2\n\
Result:     r\n\
Type:       t\n\
Registered: d\n\
Lookups:    4\n",
        ),
        (
            Entity::Search,
            &search,
            "Total: 9   Returned: 1   Pages: 1\n\n1.1.1.1:80  http  nginx 1.2, openssl  KR   CVE\n  title: T\n\n",
        ),
        (
            Entity::Generic,
            &generic,
            "{\n  \"a\": null,\n  \"b\": [\n    1\n  ]\n}\n\n",
        ),
    ] {
        let out = render(builtin(entity), "builtin", data, None, PLAIN).unwrap();
        assert_eq!(out, want, "{}", entity.name());
    }
}

#[test]
fn the_ip_template_picks_the_lines_of_info_and_report() {
    let info = parse(
        r#"{"ip":"8.8.8.8","score":{"inbound":"Safe","outbound":"Dangerous"},"country":"United States","country_code":"us","region":null,"city":null,"isp":"Google LLC","org_name":"Google","as_no":15169,"postal_code":null,"latitude":37.751,"longitude":-97.822}"#,
    );
    let report = parse(
        r#"{"ip":"1.1.1.1","issues":{"is_vpn":false,"is_cloud":true,"is_tor":true,"is_hosting":true},"score":{"inbound":"Safe","outbound":"Safe"},
"domain":{"count":20,"data":[]},"whois":{"count":1,"data":[{"as_name":"Cloudflare, Inc.","as_no":13335,"org_name":"Cloudflare","org_country_code":null}]},
"hostname":{"count":1,"data":[{"domain_name_full":"one.one.one.one"}]},
"port":{"count":4,"data":[{"open_port_no":53,"socket":"udp"},{"open_port_no":80,"socket":"tcp"},{"open_port_no":53,"socket":"tcp"},{"open_port_no":80,"socket":"tcp"}]},
"vulnerability":{"count":0,"data":[]}}"#,
    );
    let both = Value::Array(vec![info.clone(), report.clone()]);
    let info_text = "IP:              8.8.8.8\n\
Inbound:         Safe\n\
Outbound:        Dangerous\n\
ISP:             Google LLC\n\
Organization:    Google\n\
AS:              15169\n\
Country:         United States\n\
Location:        37.751, -97.822";
    let report_text = "IP:              1.1.1.1\n\
Inbound:         Safe\n\
Outbound:        Safe\n\
Organization:    Cloudflare\n\
AS:              13335 Cloudflare, Inc.\n\
Hostname:        one.one.one.one\n\
Domains:         20\n\
Flags:           tor hosting cloud\n\
Vulnerabilities: 0\n\
Open ports:      4\n\
TCP:             80 53\n\
UDP:             53";
    let ip = |data: &Value, pal| render(builtin(Entity::Ip), "builtin", data, None, pal).unwrap();
    assert_eq!(ip(&info, PLAIN), format!("{info_text}\n"));
    assert_eq!(ip(&report, PLAIN), format!("{report_text}\n"));
    assert_eq!(ip(&both, PLAIN), format!("{info_text}\n\n{report_text}\n"));
    let painted = ip(&info, Palette(true));
    assert!(
        painted.starts_with("IP:              \x1b[1m8.8.8.8\x1b[0m\n"),
        "{painted}"
    );
    assert!(
        painted.contains("Inbound:         \x1b[92mSafe\x1b[0m\n"),
        "{painted}"
    );
    assert!(
        painted.contains("Outbound:        \x1b[91mDangerous\x1b[0m\n"),
        "{painted}"
    );
    for line in painted.lines() {
        assert!(!line.ends_with(' '), "{line:?}");
    }
}

#[test]
fn a_section_at_the_limit_is_marked_as_cut() {
    let section = |count: usize, item: &str| {
        let data: Vec<Value> = (0..count).map(|_| parse(item)).collect();
        serde_json::json!({"count": count, "data": data})
    };
    let report = |count: usize| {
        serde_json::json!({
            "ip": "1.1.1.1",
            "domain": section(count, "{}"),
            "vulnerability": section(count, "{}"),
            "hostname": section(count, r#"{"domain_name_full":"a.com"}"#),
            "port": section(count, r#"{"open_port_no":53,"socket":"udp"}"#),
        })
    };
    let ip =
        |data: &Value, limit| render(builtin(Entity::Ip), "builtin", data, limit, PLAIN).unwrap();
    let cut = ip(&report(20), Some(20));
    for line in [
        "a.com ...",
        "Domains:         20+",
        "Vulnerabilities: 20+",
        "Open ports:      20+",
        "UDP:             53 ...",
    ] {
        assert!(cut.contains(&format!("{line}\n")), "{line}: {cut}");
    }
    let whole = ip(&report(20), None);
    assert!(!whole.contains('+') && !whole.contains("..."), "{whole}");
    assert_eq!(ip(&report(19), Some(20)), ip(&report(19), None));
    // Each IP of a list is judged by its own sections.
    let both = ip(&Value::Array(vec![report(20), report(3)]), Some(20));
    let few = ip(&report(3), None);
    assert_eq!(both, format!("{}\n\n{few}", cut.trim_end()));
    for data in ["null", "{}", r#"{"count":0,"data":null}"#] {
        let text = format!(
            r#"{{"ip":"1.1.1.1","domain":{data},"vulnerability":{data},"hostname":{data},"port":{data}}}"#
        );
        let empty = parse(&text);
        assert_eq!(ip(&empty, Some(20)), ip(&empty, None), "{data}");
    }
}

#[test]
fn a_syntax_error_prints_nothing() {
    for body in ["{{ a", "{% if a %}x", "{{ a | }}", "{% nope %}"] {
        let (out, err) = failure(body, r#"{"a":1}"#);
        assert_eq!(out, "", "{body}");
        assert!(err.starts_with("template t.tmpl: "), "{err}");
    }
}

#[test]
fn an_execution_error_prints_what_was_written() {
    let (out, err) = failure("1.1.1.1 {{ nope() }} later", "{}");
    assert_eq!(out, "1.1.1.1 ");
    assert!(err.starts_with("template t.tmpl: "), "{err}");
    assert!(err.contains("nope"), "{err}");
}

fn scratch(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("cip-template-{name}-{}", std::process::id()))
}

#[test]
fn a_file_read_or_parse_error_is_the_answer() {
    let dir = scratch("read-error");
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("source.tmpl").to_string_lossy().into_owned();
    let settings = Settings::defaults(dir.clone());
    let write = || write(&settings, &path, Entity::Generic, &Value::Null, None, PLAIN);
    std::fs::create_dir(&path).unwrap();
    let error = std::fs::read(&path).unwrap_err();
    assert_eq!(
        write().unwrap_err().to_string(),
        format!("cannot read template {path}: {error}")
    );
    std::fs::remove_dir(&path).unwrap();
    assert!(resolve(&settings, &path, Entity::Generic).is_err());
    std::fs::write(&path, b"prefix {{ 1 + 1 }}").unwrap();
    assert_eq!(write().unwrap(), "prefix 2\n");
    std::fs::write(&path, b"prefix\n{{\n").unwrap();
    let text = write().unwrap_err().to_string();
    assert!(text.starts_with(&format!("template {path}: ")), "{text}");
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn the_built_in_template_runs_when_no_file_exists() {
    let settings = Settings::defaults(scratch("no-data-dir"));
    let data = parse(r#"{"target":"x.com","classified":"trusted_only","calls":2}"#);
    let out = write(&settings, "", Entity::Domain, &data, None, PLAIN);
    assert_eq!(
        out.unwrap(),
        "Domain:     x.com\nVerdict:    trusted_only\nCalls:      2\n"
    );
}

#[test]
fn json_refuses_an_integer_it_cannot_hold() {
    let data = r#"{"big":18446744073709551615}"#;
    assert_eq!(run("{{ big | json }}", data), "18446744073709551615\n");
    let (written, err) = failure("{{ (big + 1) | json }}", data);
    assert_eq!(written, "");
    assert!(err.contains("json:"), "{err}");
}
