use super::api::{self, note, tell};
use super::cli::{AssetsArgs, ExploitsArgs, GlobalArgs, QueryArgs};
use super::client::{Error, Request};
use super::json::{self, Value, children, get, object, scalar};
use super::output::{self, Entity, Output, cell, cut_on_terminal, table, write_stdout};
use super::settings::{MaxPages, Settings};
use super::validate::{LAST_PAGE, page, search_query};
use super::{CipError, Done, Fail, Reason, truncate};

const AGGS: [(&str, &str); 6] = [
    ("country_agg", "Country"),
    ("port_agg", "Port"),
    ("product_agg", "Product"),
    ("service_name_agg", "Service"),
    ("as_name_agg", "AS name"),
    ("favicons_agg", "Favicon"),
];

const NO_RESULTS: &str = "[cip] no results; check the query syntax with 'cip search help'";
const NO_EXPLOITS: &str =
    "[cip] no results; search exploits takes 'cve_id: CVE-2014-0160' or 'edb_id: 43134'";

const TITLE_COLUMNS: usize = 50;

fn filled(text: String) -> String {
    if text.is_empty() {
        "-".to_string()
    } else {
        cell(&text, None)
    }
}

fn shown(v: &Value, path: &str) -> String {
    filled(scalar(v, path))
}

fn listing(total: String, header: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = format!("Total:    {total}\nReturned: {}\n", rows.len());
    if !rows.is_empty() {
        out.push('\n');
        out.push_str(&table(header, rows));
    }
    out
}

fn short_assets(v: &Value) -> String {
    assets_table(v, cut_on_terminal(TITLE_COLUMNS))
}

fn assets_table(v: &Value, title_max: Option<usize>) -> String {
    let rows: Vec<Vec<String>> = children(get(v, "results"))
        .into_iter()
        .map(|r| {
            let software: Vec<String> = children(get(r, "software"))
                .into_iter()
                .map(|sw| {
                    [scalar(sw, "product"), scalar(sw, "version")]
                        .into_iter()
                        .filter(|part| part != "-" && !part.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .filter(|sw| !sw.is_empty())
                .collect();
            let has_cve = get(r, "has_cve") == Some(&Value::Bool(true));
            let title = shown(r, "title");
            vec![
                format!("{}:{}", shown(r, "ip_address"), shown(r, "open_port_no")),
                shown(r, "service_name"),
                filled(software.join(", ")),
                shown(r, "country"),
                shown(r, "as_name"),
                if has_cve { "yes" } else { "-" }.to_string(),
                cell(&title, title_max),
            ]
        })
        .collect();
    let header = [
        "HOST", "SERVICE", "SOFTWARE", "COUNTRY", "AS", "CVE", "TITLE",
    ];
    listing(scalar(v, "total"), &header, &rows)
}

fn short_exploits(v: &Value) -> String {
    exploits_table(v, cut_on_terminal(TITLE_COLUMNS))
}

fn exploits_table(v: &Value, title_max: Option<usize>) -> String {
    let rows: Vec<Vec<String>> = children(get(v, "data.result"))
        .into_iter()
        .map(|r| {
            let cves: Vec<String> = children(get(r, "cve_id"))
                .into_iter()
                .map(json::text)
                .collect();
            vec![
                shown(r, "edb_id"),
                filled(cves.join(", ")),
                shown(r, "type"),
                shown(r, "platform"),
                shown(r, "edb_reg_date"),
                cell(&shown(r, "title"), title_max),
            ]
        })
        .collect();
    let header = ["EDB-ID", "CVE", "TYPE", "PLATFORM", "DATE", "TITLE"];
    listing(scalar(v, "data.count"), &header, &rows)
}

fn none_found(v: &Value, count_path: &str) -> bool {
    get(v, count_path).and_then(Value::as_i64) == Some(0)
}

fn short_stats(n: &Value) -> String {
    let mut b = format!("Total: {}\n", scalar(n, "data.count"));
    for (key, title) in AGGS {
        let buckets = children(get(n, &format!("data.result.{key}")));
        if buckets.is_empty() {
            continue;
        }
        b.push_str(&format!("\n{title}:\n"));
        for bk in buckets {
            b.push_str(&format!(
                "  {:>10}  {}\n",
                scalar(bk, "doc_count"),
                cell(&scalar(bk, "key"), None)
            ));
        }
    }
    b
}

/// Without an output the caller prints a bare number, which no format changes.
fn banner_stats(
    args: &QueryArgs,
    flags: &GlobalArgs,
    s: &Settings,
    o: Option<&Output>,
) -> Result<Value, Fail> {
    let query = search_query(&args.query)?;
    let c = api::client(flags, s)?;
    if let Some(o) = o {
        output::check(s, o)?;
    }
    let mut sp = api::spinner(s, "Counting...");
    let stats = c.call(&Request::get("/v1/banner/stats", &[("query", &query)]));
    sp.stop();
    stats.map_err(|e| e.fail())
}

pub fn stats(args: &QueryArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let o = Output::short(short_stats);
    let stats = banner_stats(args, flags, s, Some(&o))?;
    check_data(&stats)?;
    if get(&stats, "data.count").is_some() {
        host_count(&stats).map_err(|e| e.fail())?;
    }
    output::emit(s, &o, &stats)?;
    if none_found(&stats, "data.count") {
        tell(s, NO_RESULTS);
    }
    Ok(0)
}

fn host_count(stats: &Value) -> Result<i64, Error> {
    stats
        .get("data")
        .and_then(|d| d.get("count"))
        .and_then(Value::as_i64)
        .filter(|n| *n >= 0)
        .ok_or_else(|| {
            Error::new(
                Reason::BadResponse,
                "stats response has no data.count, or one that is no count",
            )
        })
}

pub fn count(args: &QueryArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let n = host_count(&banner_stats(args, flags, s, None)?).map_err(|e| e.fail())?;
    write_stdout(&json::compact(&n.into()))?;
    if n == 0 {
        tell(s, NO_RESULTS);
    }
    Ok(0)
}

const PAGE_MAY_BE_CHARGED: &str = "CIP may already have charged this page, and running the command \
                                   again may charge it twice; before you do, wait";

/// `search count` refuses an answer without a count, so the others do not show one as a result.
fn check_data(body: &Value) -> Result<(), Fail> {
    if matches!(get(body, "data"), Some(Value::Object(_))) {
        return Ok(());
    }
    Err(Fail::new(
        Reason::BadResponse,
        "the answer has no data object",
    ))
}

pub fn exploits(args: &ExploitsArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let query = search_query(&args.query)?;
    let offset = args.offset.to_string();
    let c = api::client(flags, s)?;
    let output = Output::short(short_exploits).records_at("data.result");
    output::check(s, &output)?;
    let mut sp = api::spinner(s, "Searching exploits...");
    let body = c.call(&Request {
        // CIP charges each returned exploit, so a retry would charge the page twice.
        retries: Some(0),
        ..Request::get(
            "/v1/exploit/search",
            &[("query", &query), ("offset", &offset)],
        )
    });
    sp.stop();
    let body = body.map_err(|e| {
        let mut fail = e.fail();
        if e.retryable {
            fail.next = Some(format!("{PAGE_MAY_BE_CHARGED} {}", e.wait()));
        }
        fail
    })?;
    check_data(&body)?;
    if !matches!(
        get(&body, "data.result"),
        None | Some(Value::Null | Value::Array(_))
    ) {
        return Err(Fail::new(
            Reason::BadResponse,
            "exploit response has a data.result that is not a list",
        ));
    }
    if let Some(count) = get(&body, "data.count").filter(|n| !n.is_null()) {
        let some = !children(get(&body, "data.result")).is_empty();
        // A page without its records is no answer, unless it lies after the last one.
        let listed = matches!(get(&body, "data.result"), Some(Value::Array(_)));
        let fits = |n: i64| {
            if some {
                n > 0
            } else {
                n >= 0 && (listed || n <= args.offset)
            }
        };
        if !count.as_i64().is_some_and(fits) {
            if some {
                // These records were paid for: they are written, the error goes to stderr.
                output::emit(s, &output, &body)?;
            }
            return Err(Fail::new(
                Reason::BadResponse,
                format!(
                    "exploit response has a data.count of {count}, which does not fit its records"
                ),
            ));
        }
    }
    output::emit(s, &output, &body)?;
    if none_found(&body, "data.count") {
        tell(s, NO_EXPLOITS);
    }
    Ok(0)
}

struct Page {
    count: Option<i64>,
    head: Vec<(String, Value)>,
    result: Vec<Value>,
}

/// `offset` is the number of records on the pages before this one.
fn decode_page(data: Option<&Value>, offset: i64) -> Result<Page, CipError> {
    let Some(Value::Object(data)) = data else {
        return Err(CipError::SearchPage("data is not an object"));
    };
    let result = match data.get("result") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return Err(CipError::SearchPage("data.result is not a list")),
    };
    let given = data.get("count").filter(|n| !n.is_null());
    // No records at all, and records after it: one of the two is wrong.
    let count = given
        .and_then(Value::as_i64)
        .filter(|n| *n > 0 || (*n == 0 && result.is_empty()));
    if result.is_empty() {
        if given.is_some() && count.is_none() {
            return Err(CipError::SearchPage("data.count is not a count"));
        }
        if !matches!(data.get("result"), Some(Value::Array(_))) && count.is_some_and(|n| n > offset)
        {
            return Err(CipError::SearchPage("data.result is missing"));
        }
    }
    Ok(Page {
        count,
        head: data
            .iter()
            .filter(|(k, _)| *k != "count" && *k != "result" && !OWN_NAMES.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        result,
    })
}

/// The names `Merged` fills itself, which a field of CIP's answer must not replace.
const OWN_NAMES: [&str; 7] = [
    "query",
    "total",
    "page",
    "pages",
    "page_size",
    "returned",
    "results",
];

struct Merged<'a> {
    query: &'a str,
    total: Option<i64>,
    page: i64,
    pages: i64,
    page_size: i64,
    head: Vec<(String, Value)>,
    results: Vec<Value>,
}

impl Merged<'_> {
    fn value(&self) -> Value {
        let mut v = object([
            ("query", self.query.into()),
            ("total", self.total.into()),
            ("page", self.page.into()),
            ("pages", self.pages.into()),
            ("page_size", self.page_size.into()),
            ("returned", self.results.len().into()),
        ]);
        for (name, value) in &self.head {
            v[name.as_str()] = value.clone();
        }
        v["results"] = Value::Array(self.results.clone());
        v
    }
}

/// The pages before a failure; with `-S` they are written already.
fn write_pages(s: &Settings, output: &Output, merged: &Merged) -> Result<(), Fail> {
    if s.streaming {
        output::note_missing_fields(s, &merged.results);
        return Ok(());
    }
    output::emit(s, output, &merged.value())
}

pub fn assets(args: &AssetsArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let (path, page_size) = ("/v2/asset/search", 100);
    let query = search_query(&args.search.query)?;
    let first = page(args.page)?;
    let max_pages = args.max_pages.map_or(s.search_max_pages, MaxPages::from);
    let Some(most) = max_pages.checked() else {
        return Err(Fail::usage(format!(
            "--max-pages must be -1 (all) or between 1 and {}",
            MaxPages::MOST
        )));
    };
    let c = api::client(flags, s)?;
    let output = Output {
        short: Some(short_assets),
        ..Output::entity(Entity::Search).records_at("results")
    };
    output::check(s, &output)?;
    let limit = most.min(LAST_PAGE - first + 1);
    let most_records = limit * page_size;
    api::confirm_pages(s, limit as usize, most_records as usize, args.yes)?;
    if limit > 1 {
        note(
            s,
            &format!(
                "[cip] fetching up to {limit} pages \u{d7} {page_size} records = up to {most_records} credits, retries not counted"
            ),
        );
    }
    let mut merged = Merged {
        query: &query,
        total: None,
        page: first,
        pages: 0,
        page_size,
        head: Vec::new(),
        results: Vec::new(),
    };
    let (mut refused, mut first_refusal) = (0, None::<Fail>);
    // Paid records that --jq refused are told with every ending of the search.
    let unwritten = |refused: usize, all: usize, first: &Option<Fail>| {
        first
            .as_ref()
            .map(|fail| format!("{refused} of {all} records not written: {}", fail.message))
    };
    let mut sp = api::spinner(s, "Searching...");
    for i in 0..limit {
        let current = first + i;
        sp.set_message(&format!("Searching page {current}..."));
        let before = (current - 1) * page_size;
        let offset = before.to_string();
        let query_values = [("query", query.as_str()), ("offset", offset.as_str())];
        let pg = c.call(&Request::get(path, &query_values)).and_then(|body| {
            decode_page(body.get("data"), before).map_err(|e| Error::new(e.reason(), e.to_string()))
        });
        let pg = match pg {
            Ok(pg) => pg,
            Err(e) if merged.pages > 0 => {
                // The earlier pages were paid for: they are written, the error goes to stderr.
                sp.stop();
                let written = write_pages(s, &output, &merged);
                let mut fail = e.fail();
                if e.retryable || e.may_be_charged() || e.reason == Reason::Interrupted {
                    // The same command again could pay for the earlier pages twice.
                    let left = limit - i;
                    let charged = if e.may_be_charged() {
                        "; CIP may already have charged this page".to_string()
                    } else if e.retryable {
                        format!("; before you do, wait {}", e.wait())
                    } else {
                        String::new()
                    };
                    let yes = if left > 1 { " --yes" } else { "" };
                    fail.next = Some(format!(
                        "run the command again with -p {current} -P {left}{yes} for the pages that are missing{charged}"
                    ));
                }
                fail.message = format!("page {current} failed: {}", fail.message);
                if let Some(text) = unwritten(refused, merged.results.len(), &first_refusal) {
                    if !s.debug {
                        // The whole line is cut at 240 bytes, and both parts must be seen.
                        truncate(&mut fail.message, 120);
                    }
                    fail.message = format!("{}; {text}", fail.message);
                }
                // Why the search stopped, and what it may have cost, comes first.
                if let Err(e) = written {
                    fail.message = format!("{}; {}", fail.message, e.message);
                }
                return Err(fail);
            }
            Err(e) => return Err(e.fail()),
        };
        if merged.pages == 0 {
            merged.head = pg.head;
        }
        merged.pages += 1;
        // An empty page ends the search with or without a count.
        let empty = pg.result.is_empty().then(|| merged.total.unwrap_or(0));
        // A last page that says 0 does not undo the records before it.
        let given = pg.count.filter(|n| *n > 0 || merged.results.is_empty());
        let count = given.or(empty);
        merged.total = count.or(merged.total);
        let ended = pg.result.is_empty() || count.is_some_and(|n| current * page_size >= n);
        for record in pg.result {
            if s.streaming {
                // These records are paid for, so one that --jq refuses does not stop the others.
                match output::line_text(s, &record) {
                    Ok(text) => write_stdout(&text)?,
                    Err(e) => {
                        refused += 1;
                        first_refusal.get_or_insert(e.into());
                    }
                }
            }
            merged.results.push(record);
        }
        if count.is_none() {
            // These records were paid for: they are written, the error goes to stderr.
            sp.stop();
            let written = write_pages(s, &output, &merged);
            let mut message = format!(
                "search response has no usable data.count; stopped after page {current}, and there may be more"
            );
            if let Some(text) = unwritten(refused, merged.results.len(), &first_refusal) {
                // A long line is cut at its end, and why the search stopped must be seen.
                message = format!("{message}; {text}");
            }
            if let Err(e) = written {
                message = format!("{message}; {}", e.message);
            }
            return Err(Fail::new(Reason::BadResponse, message));
        }
        // A filter that has refused every record would refuse the next ones too, and they cost
        // credits.
        if ended || (refused > 0 && refused == merged.results.len()) {
            break;
        }
    }
    sp.stop();
    if s.streaming {
        output::note_missing_fields(s, &merged.results);
    } else {
        output::emit(s, &output, &merged.value())?;
    }
    if merged.total == Some(0) {
        tell(s, NO_RESULTS);
    }
    let all = merged.results.len();
    let Some(message) = unwritten(refused, all, &first_refusal) else {
        return Ok(0);
    };
    if let Some(fail) = first_refusal.filter(|_| refused == all) {
        return Err(fail);
    }
    Err(Fail {
        next: Some(api::CORRECT_THE_FILTER.to_string()),
        ..Fail::new(Reason::Partial, message)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pages_of(query: &str, max_pages: i64) -> AssetsArgs {
        AssetsArgs {
            search: QueryArgs {
                query: query.to_string(),
            },
            page: 1,
            max_pages: Some(max_pages),
            yes: Some(true),
        }
    }

    fn with_key() -> GlobalArgs {
        GlobalArgs {
            api_key: Some("testkey-0123456789abcdef".to_string()),
            ..GlobalArgs::default()
        }
    }

    #[test]
    fn max_pages_outside_the_range_is_a_usage_error() {
        let s = Settings::defaults("unused".into());
        for pages in [-7, 0, 1 << 31, (1 << 53) + 1, i64::MAX, i64::MIN] {
            let args = pages_of("country: kr port: 3389", pages);
            let fail = assets(&args, &GlobalArgs::default(), &s).unwrap_err();
            assert_eq!(fail.reason, Reason::Usage, "{pages}");
            assert_eq!(
                fail.message,
                "--max-pages must be -1 (all) or between 1 and 100"
            );
        }
    }

    #[test]
    fn count_is_data_count_or_a_bad_response() {
        let stats = json!({"data": {"count": 2, "result": {"port_agg": []}}});
        assert_eq!(host_count(&stats).ok(), Some(2));
        for stats in [
            json!({"data": {"result": {}}}),
            json!({"data": {"count": "2"}}),
            json!({"data": {"count": 2.5}}),
            json!({"data": {"count": -1}}),
        ] {
            let Err(e) = host_count(&stats) else {
                panic!("{stats} has a count");
            };
            assert_eq!(e.fail().reason.code(), 3, "{stats}");
        }
    }

    #[test]
    fn assets_and_exploits_are_tables_under_their_totals() {
        let assets = json!({"total": 9, "returned": 2, "results": [
            {"ip_address": "1.1.1.1", "open_port_no": 443, "service_name": "HTTPS",
             "software": [{"product": "nginx", "version": "1.2"}, {"product": "openssl", "version": null}],
             "country": "KR", "as_name": "AS1", "has_cve": true, "title": "Login\npage of a very long title that runs past fifty columns"},
            {"ip_address": "8.8.8.8", "open_port_no": 53, "service_name": null, "software": [],
             "country": "", "as_name": "GOOGLE", "has_cve": false}
        ]});
        let rows = "HOST         SERVICE  SOFTWARE            COUNTRY  AS      CVE  TITLE\n\
             1.1.1.1:443  HTTPS    nginx 1.2, openssl  KR       AS1     yes  ";
        let last = "\n8.8.8.8:53   -        -                   -        GOOGLE  -    -\n";
        let title = r"Login\u000apage of a very long title that runs past fifty columns";
        assert_eq!(
            assets_table(&assets, None),
            format!("Total:    9\nReturned: 2\n\n{rows}{title}{last}")
        );
        assert_eq!(
            assets_table(&assets, Some(50)),
            format!("Total:    9\nReturned: 2\n\n{rows}{}…{last}", &title[..49])
        );
        let exploits = json!({"data": {"count": 1, "result": [
            {"edb_id": 29989, "cve_id": ["CVE-2006-5911", "CVE-2006-5912"], "type": "WEBAPPS",
             "platform": "PHP", "edb_reg_date": "2007-05-08", "title": "Campsite 2.6.1"}
        ]}});
        assert_eq!(
            exploits_table(&exploits, None),
            "Total:    1\nReturned: 1\n\n\
             EDB-ID  CVE                           TYPE     PLATFORM  DATE        TITLE\n\
             29989   CVE-2006-5911, CVE-2006-5912  WEBAPPS  PHP       2007-05-08  Campsite 2.6.1\n"
        );
        let none = json!({"data": {"count": 0, "result": []}});
        assert_eq!(exploits_table(&none, None), "Total:    0\nReturned: 0\n");
        assert!(none_found(&none, "data.count"));
        assert!(!none_found(&exploits, "data.count"));
        assert!(!none_found(&json!({"data": {}}), "data.count"));
    }

    #[test]
    fn stats_keys_show_a_hosts_control_codes_as_escapes() {
        let stats = json!({"data": {"count": 3, "result": {"product_agg": [
            {"key": "\u{1b}[2J\u{1b}[31mFAKE\u{1b}[0m\u{7}\n       999  forged", "doc_count": 3}
        ]}}});
        let key = r"\u001b[2J\u001b[31mFAKE\u001b[0m\u0007\u000a       999  forged";
        assert_eq!(
            short_stats(&stats),
            format!("Total: 3\n\nProduct:\n  {:>10}  {key}\n", 3)
        );
    }

    #[test]
    fn a_failed_exploit_page_is_not_asked_for_again() {
        use crate::client::tests::{answer, sent_paths, serve, take_unused};
        let args = ExploitsArgs {
            query: "x".to_string(),
            offset: 0,
        };
        let flags = with_key();
        let (base, server) = serve(vec![
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            answer(r#"{"status":200,"data":{"count":0,"result":[]}}"#),
        ]);
        let s = Settings {
            base_url: base.clone(),
            quiet: true,
            cache_ttl: std::time::Duration::ZERO,
            ..Settings::defaults(Default::default())
        };
        let f = exploits(&args, &flags, &s).unwrap_err();
        take_unused(&base, 1);
        let seen = server.join().unwrap();
        assert_eq!(sent_paths(&seen)[1], "/unused");
        assert_eq!(f.reason, Reason::ApiError);
        let next = f.next.unwrap();
        assert!(next.starts_with(super::PAGE_MAY_BE_CHARGED), "{next}");
        assert!(next.ends_with("wait a minute"), "{next}");

        let (base_url, server) = serve(vec![
            "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: 3600\r\nContent-Length: 0\r\n\r\n",
        ]);
        let f = exploits(
            &args,
            &flags,
            &Settings {
                base_url,
                quiet: true,
                ..Settings::defaults(Default::default())
            },
        )
        .unwrap_err();
        server.join().unwrap();
        assert!(f.next.unwrap().ends_with("wait 1h"));

        for data in [
            r#"{"status":200,"data":{"count":1,"result":"none"}}"#,
            r#"{"status":200,"data":{"count":1}}"#,
            r#"{"status":200,"data":{"count":0,"result":[{"edb_id":1}]}}"#,
            r#"{"status":200,"data":{"count":-1,"result":[]}}"#,
            r#"{"status":200,"data":null}"#,
        ] {
            let (base_url, server) = serve(vec![answer(data)]);
            let s = Settings {
                base_url,
                quiet: true,
                cache_ttl: std::time::Duration::ZERO,
                ..Settings::defaults(Default::default())
            };
            let f = exploits(&args, &flags, &s).unwrap_err();
            assert_eq!(server.join().unwrap().len(), 1);
            assert_eq!(f.reason, Reason::BadResponse, "{data}");
        }
    }

    #[test]
    fn a_broken_later_page_keeps_the_pages_received() {
        use crate::client::tests::{answer, serve};
        let args = pages_of("port: 80", 2);
        let flags = with_key();
        for streaming in [false, true] {
            let (base, server) = serve(vec![
                answer(
                    r#"{"status":200,"data":{"count":200,"result":[{"ip_address":"1.1.1.1"}]}}"#,
                ),
                answer(r#"{"status":200,"data":{"count":200,"result":"broken"}}"#),
            ]);
            let s = Settings {
                base_url: base,
                quiet: true,
                streaming,
                cache_ttl: std::time::Duration::ZERO,
                ..Settings::defaults(Default::default())
            };
            let f = assets(&args, &flags, &s).unwrap_err();
            assert_eq!(server.join().unwrap().len(), 2);
            assert_eq!(f.reason, Reason::BadResponse);
            assert_eq!(
                f.message,
                "page 2 failed: search response has no data.result list: data.result is not a list"
            );
        }
    }

    #[test]
    fn the_merged_pages_carry_the_first_page_head() {
        let body = json!({"data": {
            "groups": [{"filter": "port: 80"}],
            "returned": 250,
            "count": 2,
            "result": [{"ip_address": "1.1.1.1"}]
        }});
        for data in [
            json!({"count": 250}),
            json!({"count": -1, "result": []}),
            json!({"count": "2", "result": []}),
        ] {
            assert!(decode_page(Some(&data), 0).is_err(), "{data}");
        }
        for data in [json!({}), json!({"count": 100}), json!({"count": 0})] {
            assert!(decode_page(Some(&data), 100).is_ok(), "{data}");
        }
        let pg = decode_page(body.get("data"), 0).unwrap_or_else(|e| panic!("{e}"));
        let merged = Merged {
            query: "port: 80",
            total: pg.count,
            page: 1,
            pages: 1,
            page_size: 100,
            head: pg.head,
            results: pg.result,
        };
        let v = merged.value();
        let keys: Vec<&str> = v
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect())
            .unwrap_or_default();
        assert_eq!(
            keys,
            [
                "query",
                "total",
                "page",
                "pages",
                "page_size",
                "returned",
                "groups",
                "results"
            ]
        );
        assert_eq!(v["groups"], json!([{"filter": "port: 80"}]));
        assert_eq!((&v["total"], &v["returned"]), (&json!(2), &json!(1)));
    }
}
