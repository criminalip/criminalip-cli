use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut data = Vec::new();
            let mut buf = [0u8; 8192];
            // A connection closed with part of a request unread is reset, the answer lost.
            while !whole(&data) {
                match stream.read(&mut buf) {
                    Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let request = String::from_utf8_lossy(&data).to_string();
            let body = answer(request.lines().next().unwrap_or(""));
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

fn whole(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request).to_ascii_lowercase();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"));
    body.len() >= length.map_or(0, |n| n.trim().parse().unwrap())
}

fn answer(request_line: &str) -> String {
    if request_line.contains("/v2/asset/ip/report") {
        let count = if request_line.contains("full=true") {
            38
        } else {
            20
        };
        let ports = vec![r#"{"open_port_no":53,"socket":"udp"}"#; count].join(",");
        format!(
            r#"{{"status":200,"vulnerability":{{"count":{count},"data":[]}},"port":{{"count":{count},"data":[{ports}]}}}}"#
        )
    } else if request_line.contains("/v1/asset/ip/report/summary") {
        r#"{"status":200,"summary":{"security":{"vulnerabilities":20,"open_ports":20}}}"#
            .to_string()
    } else if request_line.contains("/v1/ip/vpn") {
        let vpn = request_line.contains("1.1.1.1");
        format!(r#"{{"status":200,"message":"ok","is_vpn":{vpn},"tags":["a"]}}"#)
    } else if request_line.contains("/v2/asset/search") && request_line.contains("nocount") {
        r#"{"status":200,"message":"ok","data":{"result":[{"ip_address":"1.1.1.1"}]}}"#.to_string()
    } else if request_line.contains("/v2/asset/search") && request_line.contains("paged") {
        let query = request_line.split(['?', ' ']).nth(2).unwrap();
        let offset = query.split('&').find_map(|p| p.strip_prefix("offset="));
        let offset: usize = offset.unwrap().parse().unwrap();
        if offset > 0 && request_line.contains("shrunk") {
            return r#"{"status":200,"data":{"count":0,"result":[]}}"#.to_string();
        }
        if offset > 0 && request_line.contains("broken") {
            return r#"{"status":400,"message":"no"}"#.to_string();
        }
        if offset > 0 && request_line.contains("busy") {
            return r#"{"status":500,"message":"busy"}"#.to_string();
        }
        let hosts: Vec<String> = (offset..250.min(offset + 100))
            .map(|n| format!(r#"{{"port":{n}}}"#))
            .collect();
        format!(
            r#"{{"status":200,"data":{{"count":250,"result":[{}]}}}}"#,
            hosts.join(",")
        )
    } else if request_line.contains("/v2/asset/search") {
        r#"{"status":200,"message":"ok","data":{"count":2,"result":[
            {"ip_address":"1.1.1.1","port":80,"title":"=x"},
            {"ip_address":"8.8.8.8","port":53}
        ]}}"#
            .to_string()
    } else if request_line.contains("/v1/exploit/search") && request_line.contains("nomatch") {
        r#"{"status":200,"message":"ok","data":{"groups":[],"count":0,"result":[]}}"#.to_string()
    } else if request_line.contains("/v1/exploit/search") && request_line.contains("offset=20") {
        r#"{"status":200,"data":{"count":21,"result":[{"edb_id":21}]}}"#.to_string()
    } else if request_line.contains("/v1/exploit/search") && request_line.contains("oddcount") {
        r#"{"status":200,"data":{"count":0,"result":[{"edb_id":5}]}}"#.to_string()
    } else if request_line.contains("/v2/domain/report/6") {
        r#"{"status":200}"#.to_string()
    } else if request_line.contains("/v2/domain/report/5") {
        r#"{"status":200,"message":"ok","data":null}"#.to_string()
    } else if request_line.contains("/v2/domain/report/8")
        || request_line.contains("/v1/domain/lite/report/8")
    {
        r#"{"status":200,"message":"ok","data":{"main":"a.com"}}"#.to_string()
    } else if request_line.contains("/v2/domain/report/9")
        || request_line.contains("/v1/domain/lite/report/9")
    {
        r#"{"status":420,"message":"No Data"}"#.to_string()
    } else if request_line.contains("/v1/exploit/search") {
        r#"{"status":200,"message":"ok","data":{"count":1,"result":[{"edb_id":1,"title":"t"}]}}"#
            .to_string()
    } else if request_line.contains("/v1/banner/stats") {
        r#"{"status":200,"data":{"count":3,"result":{}}}"#.to_string()
    } else if request_line.contains("/v1/domain/scan") {
        r#"{"status":200,"data":{"scan_id":7}}"#.to_string()
    } else if request_line.contains("/v1/domain/status/7") {
        r#"{"status":200,"data":{"scan_percentage":30}}"#.to_string()
    } else if request_line.contains("/v1/domain/lite/scan") {
        r#"{"status":200,"message":"ok","data":{"scan_id":7,"query":"example.com"}}"#.to_string()
    } else if request_line.contains("/v1/domain/quick/hash/view") {
        r#"{"status":200,"message":"ok","data":{"call_count":3,"domain":"a.com","reg_dtime":"d","result":"malicious","type":"t"}}"#
            .to_string()
    } else {
        r#"{"status":500,"message":"no such path in this test"}"#.to_string()
    }
}

fn cip(base: &str, args: &[&str]) -> (String, String, i32) {
    cip_with(base, args, &[])
}

fn cip_with(base: &str, args: &[&str], vars: &[(&str, &str)]) -> (String, String, i32) {
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "cip-output-test-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    ));
    let mut command = Command::new(env!("CARGO_BIN_EXE_cip"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CIP_") {
            command.env_remove(name);
        }
    }
    command
        .args(args)
        .env("CIP_BASE_URL", base)
        .env("CIP_API_KEY", "testkey-0123456789abcdef")
        .env("CIP_DATA_DIR", &dir);
    for name in [
        "CIP_OUTPUT_FORMAT",
        "CIP_STREAMING",
        "CIP_QUIET",
        "CIP_NO_COLOR",
        "NO_COLOR",
        "FORCE_COLOR",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        command.env_remove(name);
    }
    command.envs(vars.iter().copied());
    let out = command.output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
        out.status.code().unwrap_or(-1),
    )
}

fn sorted_lines(text: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_unstable();
    lines
}

#[test]
fn every_spelling_of_the_format_flag_gives_the_same_output() {
    let base = "http://127.0.0.1:9";
    let json = cip(base, &["-o", "json", "version"]);
    assert_eq!(json.2, 0, "{}", json.1);
    for args in [
        &["--output", "json", "version"][..],
        &["-O", "json", "version"],
        &["--output-format", "json", "version"],
        &["--json", "version"],
        &["-v", "-o", "json"],
    ] {
        assert_eq!(cip(base, args), json, "{args:?}");
    }
    let csv = cip(base, &["-o", "csv", "commands"]);
    assert!(csv.0.starts_with("command,credit,write,"), "{}", csv.0);
    assert_eq!(cip(base, &["--csv", "commands"]), csv);
    let version = cip(base, &["version"]);
    assert_eq!(version.2, 0);
    assert_eq!(cip(base, &["-v"]), version);
    assert_eq!(cip(base, &["--version"]), version);
}

#[test]
fn every_page_is_another_part_of_the_list() {
    let base = serve();
    let ports = |out: &str| -> Vec<u64> {
        let out: serde_json::Value = serde_json::from_str(out).unwrap();
        let hosts = out["results"].as_array().unwrap();
        assert_eq!(out["returned"], hosts.len());
        hosts.iter().map(|h| h["port"].as_u64().unwrap()).collect()
    };
    let all = cip(&base, &["search", "assets", "paged", "-P", "-1", "--yes"]);
    assert_eq!(all.2, 0, "{}", all.1);
    assert_eq!(ports(&all.0), (0..250).collect::<Vec<_>>());
    let cost = "up to 100 pages \u{d7} 100 records = up to 10000 credits";
    assert!(all.1.contains(cost), "{}", all.1);
    let second = cip(&base, &["search", "assets", "paged", "-p", "2"]);
    assert_eq!(ports(&second.0), (100..200).collect::<Vec<_>>());
    // Refused records are told although a page fails, and a filter that refuses all stops at once.
    let filter = "if .port < 50 then error(\"no\") else .port end";
    let args = [
        "search",
        "assets",
        "paged broken",
        "-P",
        "-1",
        "--yes",
        "-S",
        "--jq",
    ];
    let refused = cip(&base, &[&args[..], &[filter]].concat());
    assert_eq!(refused.0.lines().count(), 50);
    assert!(
        refused.1.contains("50 of 100 records not written"),
        "{}",
        refused.1
    );
    assert!(
        refused.1.contains("\"message\":\"page 2 failed: "),
        "{}",
        refused.1
    );
    // The failed page stays the reason when the filter refuses the pages before it too.
    let filter = [
        "search",
        "assets",
        "paged broken",
        "-P",
        "2",
        "--yes",
        "--jq",
        "error(\"no\")",
    ];
    let both = cip(&base, &filter);
    assert_eq!((both.0.as_str(), both.2), ("", 1), "{}", both.1);
    assert!(both.1.contains("page 2 failed"), "{}", both.1);
    // CIP refused page 2 for good; a busy one is asked for again without the page paid for.
    assert!(both.1.contains("do not retry"), "{}", both.1);
    for (pages, left) in [("3", "-p 2 -P 2 --yes "), ("-1", "-p 2 -P 99 --yes ")] {
        let vars = [("CIP_RETRY_STRATEGY_MAX_ATTEMPTS", "0")];
        let busy = cip_with(
            &base,
            &["search", "assets", "paged busy", "-P", pages, "--yes"],
            &vars,
        );
        assert_eq!(busy.2, 1, "{}", busy.1);
        assert!(busy.1.contains(left), "{}", busy.1);
    }
    let none = cip(&base, &[&args[..], &["error(\"no\")"]].concat());
    assert_eq!((none.0.as_str(), none.2), ("", 2), "{}", none.1);
    assert!(!none.1.contains("page 2"), "{}", none.1);
    // What was paid for is written although the next page failed.
    let broken = cip(
        &base,
        &["search", "assets", "paged broken", "-P", "-1", "--yes"],
    );
    assert_ne!(broken.2, 0);
    assert!(broken.1.contains("page 2 failed"), "{}", broken.1);
    assert_eq!(ports(&broken.0), (0..100).collect::<Vec<_>>());
}

#[test]
fn flags_that_shape_the_output_are_followed_or_refused() {
    let base = serve();
    let version = cip(&base, &["version", "-f", "version"]);
    let version: serde_json::Value = serde_json::from_str(&version.0).unwrap();
    assert_eq!(version.as_object().unwrap().len(), 1);
    let ignored = cip(&base, &["ip", "vpn", "1.1.1.1", "--template", "x"]);
    assert_eq!((ignored.0.as_str(), ignored.2), ("", 2));
    // Every record answered, so only the filter needs another run.
    let filter = "if .is_vpn then .is_vpn else error(\"no\") end";
    let args = ["ip", "vpn", "1.1.1.1", "8.8.8.8", "-S", "--jq", filter];
    let refused = cip(&base, &args);
    assert_eq!(refused.0, "true\n");
    assert!(
        refused.1.contains("correct the --jq filter"),
        "{}",
        refused.1
    );
}

#[test]
fn reports_and_offsets_ask_for_what_was_named() {
    let base = serve();
    let next = cip(
        &base,
        &[
            "search",
            "exploits",
            "x",
            "--offset",
            "20",
            "--jq",
            ".data.result[].edb_id",
        ],
    );
    assert_eq!(next.0, "21\n", "{}", next.1);
    for kind in ["full", "lite"] {
        let found = cip(
            &base,
            &["domain", kind, "report", "8", "--jq", ".data.main"],
        );
        assert_eq!((found.0.as_str(), found.2), ("a.com\n", 0), "{}", found.1);
        let missing = cip(&base, &["domain", kind, "report", "9", "--jq", ".found"]);
        assert_eq!(
            (missing.0.as_str(), missing.2),
            ("false\n", 0),
            "{}",
            missing.1
        );
    }
}

#[test]
fn a_misspelt_template_filter_costs_no_call() {
    let file = std::env::temp_dir().join(format!("cip-filter-{}.tmpl", std::process::id()));
    std::fs::write(&file, "{{ is_vpn | nosuch }}").unwrap();
    let path = file.to_string_lossy();
    // Nothing listens there: a call would end in 1.
    let args = [
        "ip",
        "vpn",
        "1.1.1.1",
        "-o",
        "template",
        "--template",
        &path,
    ];
    let run = cip("http://127.0.0.1:9", &args);
    std::fs::remove_file(&file).unwrap();
    assert_eq!(run.2, 2, "{}", run.1);
    assert!(run.1.contains("nosuch"), "{}", run.1);
}

#[test]
fn public_false_starts_no_scan() {
    let args = ["domain", "full", "scan", "example.com", "--public=false"];
    let (_, err, code) = cip("http://127.0.0.1:9", &args);
    assert_eq!(code, 2);
    assert!(err.contains(r#""reason":"usage""#), "{err}");
}

#[test]
fn a_name_in_two_cases_is_one_lookup() {
    let base = serve();
    let (out, err, code) = cip(
        &base,
        &["domain", "check", "Example.com", "example.COM", "a.com"],
    );
    assert_eq!(code, 0, "{err}");
    let checked: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(checked.as_array().unwrap().len(), 2, "{out}");
}

#[test]
fn fields_and_jq_apply_to_each_streamed_lookup() {
    let base = serve();
    let ips = ["ip", "vpn", "1.1.1.1", "8.8.8.8", "-S"];
    let (out, err, code) = cip(&base, &[&ips[..], &["-f", "ip,is_vpn,nosuch"]].concat());
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        sorted_lines(&out),
        [
            r#"{"ip":"1.1.1.1","is_vpn":true}"#,
            r#"{"ip":"8.8.8.8","is_vpn":false}"#
        ]
    );
    assert!(
        err.contains("[cip] --fields: no record has nosuch"),
        "{err}"
    );
    let (out, err, code) = cip(
        &base,
        &[&ips[..], &["--jq", r#""\(.ip) \(.is_vpn)""#]].concat(),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(sorted_lines(&out), ["1.1.1.1 true", "8.8.8.8 false"]);
}

#[test]
fn search_records_are_the_listed_hosts_and_exploits() {
    let base = serve();
    let (out, err, code) = cip(
        &base,
        &[
            "search",
            "assets",
            "port: 80",
            "-o",
            "compact",
            "-f",
            "ip_address",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "{\"query\":\"port: 80\",\"total\":2,\"page\":1,\"pages\":1,\"page_size\":100,\"returned\":2,\"results\":[{\"ip_address\":\"1.1.1.1\"},{\"ip_address\":\"8.8.8.8\"}]}\n"
    );
    let (out, ..) = cip(&base, &["search", "assets", "port: 80", "-S", "-f", "port"]);
    assert_eq!(out, "{\"port\":80}\n{\"port\":53}\n");
    let (out, ..) = cip(&base, &["search", "assets", "port: 80", "--csv"]);
    assert_eq!(out, "ip_address,port,title\n1.1.1.1,80,'=x\n8.8.8.8,53,\n");
    let (out, ..) = cip(
        &base,
        &[
            "search", "exploits", "CVE-1", "-o", "compact", "-f", "edb_id",
        ],
    );
    assert_eq!(
        out,
        "{\"data\":{\"count\":1,\"result\":[{\"edb_id\":1}]}}\n"
    );
}

#[test]
fn a_bad_filter_stops_before_any_call() {
    let (out, err, code) = cip(
        "http://127.0.0.1:9",
        &["ip", "vpn", "1.1.1.1", "--jq", ".["],
    );
    assert_eq!((out.as_str(), code), ("", 2));
    assert!(err.contains(r#""reason":"usage""#), "{err}");
}

#[test]
fn terminal_lines_stay_off_a_pipe_and_stdout_keeps_the_answer() {
    let base = serve();
    let (out, err, code) = cip(&base, &["search", "exploits", "nomatch", "-o", "compact"]);
    assert_eq!(
        (out.as_str(), err.as_str(), code),
        (
            "{\"data\":{\"groups\":[],\"count\":0,\"result\":[]}}\n",
            "",
            0
        )
    );
    let (out, err, code) = cip(&base, &["search", "exploits", "nomatch", "-o", "short"]);
    assert_eq!(
        (out.as_str(), err.as_str(), code),
        ("Total:    0\nReturned: 0\n", "", 0)
    );
    let (out, err, code) = cip(&base, &["domain", "lite", "scan", "example.com"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("{\n  \"scan_id\": \"7\","), "{out}");
    assert!(
        err.starts_with("[cip] domain lite scan is a write"),
        "{err}"
    );
    assert!(!err.contains('\u{2713}'), "{err}");
}

/// A lookup that is not cached is paid for on every run.
#[test]
fn the_same_paid_command_is_answered_from_the_cache() {
    let base = serve();
    let dir = std::env::temp_dir().join(format!("cip-cached-{}", std::process::id()));
    let vars = [("CIP_DATA_DIR", dir.to_str().unwrap())];
    for args in [
        &["search", "stats", "x"][..],
        &["search", "assets", "x"],
        &["search", "exploits", "x"],
        &["domain", "check", "a.com"],
        &["domain", "full", "report", "8"],
        &["domain", "lite", "report", "8"],
    ] {
        let first = cip_with(&base, args, &vars);
        assert!(!first.1.contains("from cache"), "{args:?}: {}", first.1);
        let second = cip_with(&base, args, &vars);
        assert!(second.1.contains("from cache"), "{args:?}: {}", second.1);
        assert_eq!((first.0, first.2), (second.0, second.2), "{args:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A caller that is killed while it waits would lose the ID it paid for.
#[test]
fn a_waiting_scan_tells_its_id_to_a_pipe() {
    let args = ["domain", "full", "scan", "example.com"];
    let wait = ["--wait", "--wait-timeout", "1s"];
    let waited = cip(&serve(), &[&args[..], &wait].concat());
    assert_eq!(waited.2, 124, "{}", waited.1);
    let told = "full scan started (scan_id 7)";
    assert!(waited.1.contains(told), "{}", waited.1);
}

/// Excel needs the mark, and a reader of a pipe does not want it.
#[test]
fn only_a_csv_file_starts_with_a_byte_order_mark() {
    let piped = cip("http://127.0.0.1:9", &["--csv", "commands"]).0;
    assert!(piped.starts_with("command,"), "{piped}");
    let path = std::env::temp_dir().join(format!("cip-bom-{}.csv", std::process::id()));
    let status = Command::new(env!("CARGO_BIN_EXE_cip"))
        .args(["--csv", "commands"])
        .env(
            "CIP_DATA_DIR",
            std::env::temp_dir().join("cip-no-such-folder"),
        )
        .stdout(std::fs::File::create(&path).unwrap())
        .status()
        .unwrap();
    assert!(status.success());
    let file = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(file, format!("\u{feff}{piped}"));
}

#[test]
fn colour_only_when_asked_for_and_never_on_a_plain_pipe() {
    let base = serve();
    let short = ["domain", "check", "a.com", "-o", "short"];
    let help = ["search", "exploits", "--help"];
    for args in [&short[..], &help] {
        let (plain, _, code) = cip(&base, args);
        assert_eq!(code, 0);
        assert!(!plain.contains('\u{1b}'), "{plain}");
        let (painted, ..) = cip_with(&base, args, &[("FORCE_COLOR", "1")]);
        assert!(painted.contains('\u{1b}'), "{painted}");
        for (off, vars) in [
            (&[][..], &[("FORCE_COLOR", "1"), ("NO_COLOR", "1")][..]),
            (&["--no-color"], &[("FORCE_COLOR", "1")]),
            (&["--no-color=true"], &[("FORCE_COLOR", "1")]),
        ] {
            let (out, ..) = cip_with(&base, &[args, off].concat(), vars);
            assert_eq!(out, plain, "{args:?} {off:?} {vars:?}");
        }
    }
    let (out, ..) = cip_with(&base, &short, &[("FORCE_COLOR", "1")]);
    assert!(
        out.contains("Result:     \u{1b}[91mmalicious\u{1b}[0m\n"),
        "{out}"
    );
}

#[test]
fn a_filter_that_fails_on_every_streamed_lookup_fails_the_command() {
    let base = serve();
    let ips = ["ip", "vpn", "1.1.1.1", "8.8.8.8", "-S", "--jq"];
    let (out, err, code) = cip(&base, &[&ips[..], &[r#"error("stop")"#]].concat());
    assert_eq!((out.as_str(), code), ("", 2), "{err}");
    assert!(err.contains(r#""reason":"output""#), "{err}");

    let one = r#"if .is_vpn then .ip else error("stop") end"#;
    let (out, err, code) = cip(&base, &[&ips[..], &[one]].concat());
    assert_eq!((out.as_str(), code), ("1.1.1.1\n", 0), "{err}");
    assert!(err.contains(r#""reason":"partial""#), "{err}");
}

#[test]
fn a_scan_whose_result_cannot_be_printed_keeps_its_id() {
    let scan = ["domain", "lite", "scan", "example.com", "--jq"];
    let (out, err, code) = cip(&serve(), &[&scan[..], &[r#"error("stop")"#]].concat());
    assert_eq!((out.as_str(), code), ("", 2), "{err}");
    let line = err.lines().last().unwrap_or_default();
    let fail: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(fail["reason"], "output");
    let message = fail["message"].as_str().unwrap_or_default();
    assert!(message.starts_with("scan 7 started; --jq: "), "{message}");
    assert_eq!(fail["next"], "cip domain lite status 7 --wait");
}

#[test]
fn a_bad_template_stops_before_any_call() {
    let file = std::env::temp_dir().join(format!("cip-bad-template-{}.tmpl", std::process::id()));
    std::fs::write(&file, "{{\n").unwrap();
    let broken = file.to_string_lossy().into_owned();
    for command in [
        &["ip", "summary", "1.1.1.1"][..],
        &["domain", "check", "a.com"],
        &["domain", "lite", "scan", "a.com"],
        &["domain", "full", "scan", "a.com", "--wait"],
        &["domain", "full", "status", "7"],
        &["domain", "full", "report", "7"],
        &["search", "assets", "port: 80"],
        &["search", "stats", "port: 80"],
        &["search", "exploits", "CVE-1"],
    ] {
        for template in ["no-such-file.tmpl", &broken] {
            // Nothing listens there, so a call would end as network.
            let args = [command, &["-o", "template", "--template", template]].concat();
            let (out, err, code) = cip("http://127.0.0.1:9", &args);
            assert_eq!((out.as_str(), code), ("", 2), "{args:?} {err}");
            assert!(err.contains(r#""reason":"output""#), "{args:?} {err}");
            assert!(!err.contains("is a write"), "{args:?} {err}");
        }
    }
    let _ = std::fs::remove_file(&file);
}

#[cfg(unix)]
#[test]
fn a_template_from_a_pipe_is_read_once() {
    let fifo = std::env::temp_dir().join(format!("cip-template-pipe-{}", std::process::id()));
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let path = fifo.to_string_lossy().into_owned();
    let writer = std::thread::spawn({
        let fifo = fifo.clone();
        move || std::fs::write(fifo, "vpn={{ is_vpn }}").unwrap()
    });
    let args = ["ip", "vpn", "1.1.1.1", "-o", "template", "--template"];
    let (out, err, code) = cip(&serve(), &[&args[..], &[path.as_str()]].concat());
    writer.join().unwrap();
    let _ = std::fs::remove_file(&fifo);
    assert_eq!((out.as_str(), code), ("vpn=True\n", 0), "{err}");
}

#[test]
fn a_wrong_count_does_not_hide_the_paid_records() {
    let base = serve();
    let odd = cip(&base, &["search", "exploits", "oddcount", "-o", "compact"]);
    assert_eq!(odd.2, 3, "{}", odd.1);
    assert!(odd.0.contains(r#"{"edb_id":5}"#), "{}", odd.0);
    assert!(odd.1.contains(r#""reason":"bad_response""#), "{}", odd.1);
    // An empty page that says 0 ends the search and keeps the total told before.
    let args = ["search", "assets", "paged shrunk", "-P", "-1", "--yes"];
    let (out, err, code) = cip(&base, &args);
    assert_eq!(code, 0, "{err}");
    let out: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&out["total"], &out["returned"]),
        (&250.into(), &100.into())
    );
}

#[test]
fn an_empty_report_is_a_bad_response() {
    for id in ["5", "6"] {
        let (out, err, code) = cip(&serve(), &["domain", "full", "report", id]);
        assert_eq!((out.as_str(), code), ("", 3), "{err}");
        assert!(err.contains("the scan report is empty"), "{err}");
    }
}

#[test]
fn only_a_report_without_full_marks_what_may_be_cut() {
    let base = serve();
    let short = |args: &[&str]| {
        cip(
            &base,
            &[&["ip"], args, &["1.1.1.1", "-o", "short"]].concat(),
        )
        .0
    };
    assert_eq!(
        short(&["report"]),
        "IP:              1.1.1.1\nVulnerabilities: 20+\nOpen ports:      20+\nUDP:             53 ...\n"
    );
    assert_eq!(
        short(&["report", "--full"]),
        "IP:              1.1.1.1\nVulnerabilities: 38\nOpen ports:      38\nUDP:             53\n"
    );
    assert_eq!(
        short(&["summary"]),
        "IP:              1.1.1.1\nVulnerabilities: 20\nOpen ports:      20\n"
    );
    let count = cip(&base, &["ip", "report", "1.1.1.1", "--jq", ".port.count"]);
    assert_eq!(count.0, "20\n");
}

#[test]
fn a_page_without_a_count_is_printed_and_fails() {
    let base = serve();
    let search = [
        "search", "assets", "nocount", "-P", "2", "--yes", "-o", "compact",
    ];
    let (out, err, code) = cip(&base, &search);
    assert_eq!(code, 3, "{err}");
    assert_eq!(
        out,
        "{\"query\":\"nocount\",\"total\":null,\"page\":1,\"pages\":1,\"page_size\":100,\"returned\":1,\"results\":[{\"ip_address\":\"1.1.1.1\"}]}\n"
    );
    assert!(err.contains(r#""reason":"bad_response""#), "{err}");
    let (out, err, code) = cip(&base, &[&search[..], &["-S"]].concat());
    assert_eq!(
        (out.as_str(), code),
        ("{\"ip_address\":\"1.1.1.1\"}\n", 3),
        "{err}"
    );
}

#[test]
fn a_record_the_filter_refuses_does_not_hide_the_paid_ones() {
    let base = serve();
    let filter = r#"if .port == 80 then error("no") else .port end"#;
    let (out, err, code) = cip(&base, &["search", "assets", "x", "-S", "--jq", filter]);
    assert_eq!((&*out, code), ("53\n", 0), "{err}");
    assert!(
        err.contains(r#""reason":"partial","message":"1 of 2 records"#),
        "{err}"
    );
    let (_, err, code) = cip(&base, &["search", "assets", "x", "-S", "--jq", "error"]);
    assert_eq!(code, 2, "{err}");
}
