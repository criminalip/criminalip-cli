use std::fmt;
use std::time::{Duration, Instant};

use super::api::{self, Emitter, note, tell};
use super::cli::{CheckArgs, FullScanArgs, GlobalArgs, ScanArgs, ScanIdArgs, StatusArgs};
use super::client::{Client, Error, Request};
use super::json::{Value, object, scalar};
use super::output::{self, Entity, Output};
use super::settings::{Settings, fmt_duration};
use super::signal;
use super::spinner::Spinner;
use super::validate::{domain_target, gather_inputs, refang, scan_id, target_key};
use super::{Done, Fail, Reason};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScanKind {
    Full,
    Lite,
}

impl fmt::Display for ScanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ScanKind::Full => "full",
            ScanKind::Lite => "lite",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ScanState {
    Done,
    Failed,
    NoWebsite,
    NotStarted,
    InProgress,
    NotFound,
}

impl ScanState {
    fn at(percentage: f64) -> ScanState {
        if percentage == -2.0 {
            ScanState::NoWebsite
        } else if percentage < 0.0 {
            ScanState::Failed
        } else if percentage == 0.0 {
            ScanState::NotStarted
        } else if percentage >= 100.0 {
            ScanState::Done
        } else {
            ScanState::InProgress
        }
    }

    fn is_final(self) -> bool {
        match self {
            ScanState::Done | ScanState::Failed | ScanState::NoWebsite => true,
            ScanState::NotStarted | ScanState::InProgress | ScanState::NotFound => false,
        }
    }
}

impl fmt::Display for ScanState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ScanState::Done => "done",
            ScanState::Failed => "failed",
            ScanState::NoWebsite => "no_website",
            ScanState::NotStarted => "not_started",
            ScanState::InProgress => "in_progress",
            ScanState::NotFound => "not_found",
        })
    }
}

const CHECK_PATH: &str = "/v1/domain/quick/hash/view";

fn verdict(target: &str, classified: &str, source: &str, data: Value) -> Value {
    object([
        ("target", target.into()),
        ("classified", classified.into()),
        ("source", source.into()),
        ("calls", 1.into()),
        ("data", data),
    ])
}

/// CIP's `data` names the domain only when its list knows it.
fn check_domain(c: &Client, domain: &str) -> Result<Value, Error> {
    let body = c.call(&Request::get(CHECK_PATH, &[("domain", domain)]))?;
    if !matches!(
        body.get("data"),
        None | Some(Value::Null | Value::Object(_))
    ) {
        return Err(Error::new(
            Reason::BadResponse,
            "domain response has a data that is not an object",
        ));
    }
    Ok(
        match body.get("data").filter(|d| d.get("domain").is_some()) {
            Some(data) => {
                let result = data.get("result").and_then(Value::as_str).map(str::trim);
                let known = result.is_some_and(|r| !r.is_empty() && r != "unknown");
                let classified = if known { "registered" } else { "unknown" };
                verdict(domain, classified, "hash", data.clone())
            }
            None => verdict(domain, "unregistered", "", Value::Null),
        },
    )
}

fn target(s: &Settings, raw: &str) -> Result<String, Fail> {
    let sent = domain_target(raw)?;
    if sent != raw.trim() {
        note(
            s,
            &format!("[cip] {} -> {sent}", output::visible(raw.trim(), &[])),
        );
    }
    Ok(sent)
}

pub fn check(args: &CheckArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let mut domains: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in gather_inputs(
        &args.domains,
        args.input_file.as_deref().unwrap_or_default(),
    )? {
        // Two spellings of one name, such as its punycode or capitals, would pay for the same
        // answer twice.
        let sent = target(s, &raw)?;
        if seen.insert(target_key(&sent)) {
            domains.push(sent);
        }
    }
    let c = api::client(flags, s)?;
    let o = Output::entity(Entity::Domain);
    output::check(s, &o)?;
    api::confirm(s, domains.len(), args.yes)?;
    let mut sp = api::spinner(s, &format!("Checking {} domain(s)...", domains.len()));
    let mut em = Emitter::new(s, o);
    em.fan_out(CHECK_PATH, &domains, String::as_str, |d| {
        check_domain(&c, d)
    });
    sp.stop();
    em.finish(domains.len() == 1)
}

fn percent(p: f64) -> Value {
    if p.fract() == 0.0 && p.abs() < 1e15 {
        Value::from(p as i64)
    } else {
        Value::from(p)
    }
}

fn scan_status(c: &Client, id: &str, st: ScanKind) -> Result<(ScanState, Option<f64>), Error> {
    let ids = [("id", id)];
    let lite_query = [("scan_id", id)];
    let req = match st {
        ScanKind::Lite => Request::get("/v1/domain/lite/progress", &lite_query),
        ScanKind::Full => Request {
            params: &ids,
            ..Request::get("/v1/domain/status/{id}", &[])
        },
    };
    let body = match c.call(&req) {
        Ok(body) => body,
        Err(e) if e.scan_not_found => return Ok((ScanState::NotFound, None)),
        Err(mut e) => {
            if e.may_be_charged() {
                e.next = Some("run the same command again; it costs no credits".to_string());
            }
            return Err(e);
        }
    };
    let pct = body
        .get("data")
        .and_then(|d| d.get("scan_percentage"))
        .and_then(Value::as_f64)
        .ok_or_else(|| {
            Error::new(
                Reason::BadResponse,
                "status response has no numeric data.scan_percentage",
            )
        })?;
    Ok((ScanState::at(pct), Some(pct)))
}

fn next_step(state: ScanState, id: &str, st: ScanKind) -> String {
    match state {
        ScanState::Done => format!("cip domain {st} report {id}"),
        ScanState::InProgress => "poll again in a few seconds (or use --wait)".to_string(),
        ScanState::NotStarted => "queued; poll again in a few seconds (or use --wait)".to_string(),
        ScanState::Failed => {
            format!("the scan failed; start a new one with 'cip domain {st} scan' if needed")
        }
        ScanState::NoWebsite => {
            "no website answered at this domain; a report will not be produced".to_string()
        }
        ScanState::NotFound => format!(
            "no report for this scan_id yet; if it was just created wait a few seconds and poll again, otherwise check the id and that it came from 'cip domain {st} scan'"
        ),
    }
}

fn still_not_found(id: &str, st: ScanKind, waited: Duration) -> String {
    format!(
        "no scan with this scan_id after {}; check the id and that it came from 'cip domain {st} scan', or if it was just created run 'cip domain {st} status {id} --wait' again",
        fmt_duration(waited)
    )
}

fn short_status(n: &Value) -> String {
    format!(
        "{} ({}): {}  {}%\n{}\n",
        scalar(n, "scan_id"),
        scalar(n, "scan_type"),
        scalar(n, "state"),
        scalar(n, "scan_percentage"),
        scalar(n, "next")
    )
}

/// The terminal line once a scan has its id, so a person keeps the id even when the wait fails.
fn started(st: ScanKind, id: &str) -> String {
    format!("\u{2713} {st} scan started (scan_id {id}); next: cip domain {st} status {id} --wait")
}

const POLL_EVERY: Duration = Duration::from_secs(5);

/// CIP may not show a new scan at once, so an unknown id is asked for again this long.
const NOT_FOUND_FOR: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Wait {
    timeout: Duration,
    every: Duration,
    /// None for a scan that this command started: its id cannot be a typo.
    not_found_for: Option<Duration>,
}

impl Wait {
    fn for_new_scan(timeout: Duration) -> Wait {
        Wait {
            timeout,
            every: POLL_EVERY,
            not_found_for: None,
        }
    }

    fn for_given_id(timeout: Duration) -> Wait {
        Wait {
            not_found_for: Some(NOT_FOUND_FOR),
            ..Wait::for_new_scan(timeout)
        }
    }
}

const SCAN_MAY_HAVE_STARTED: &str = "do not retry; the scan may have started and spent its credits, so look for it on the Criminal IP website before scanning again";

pub fn full_scan(args: &FullScanArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let query = target(s, &refang(&args.scan.target))?;
    // `--public=false` names no other kind of scan, and a public one cannot be taken back.
    if args.public == Some(false) {
        return Err(Fail::usage(
            "--public=false starts no scan; give --private for a private one (20 credits)",
        ));
    }
    let private = args.private == Some(true);
    scan(&query, private, args.scan.wait(), flags, s, ScanKind::Full)
}

pub fn lite_scan(args: &ScanArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let query = target(s, &refang(&args.target))?;
    scan(&query, false, args.wait(), flags, s, ScanKind::Lite)
}

fn scan(
    query: &str,
    private: bool,
    wait: Option<Duration>,
    flags: &GlobalArgs,
    s: &Settings,
    st: ScanKind,
) -> Done {
    let c = api::client(flags, s)?;
    let wait = wait.map(Wait::for_new_scan);
    let o = match wait {
        Some(_) => Output::short(short_status),
        None => Output::generic(),
    };
    output::check(s, &o)?;
    note(
        s,
        &format!(
            "[cip] domain {st} scan is a write: CIP will visit {query} and create a new report"
        ),
    );
    let result = start_scan(&c, s, query, st, private, wait)?;
    output::emit(s, &o, &result).map_err(|f| after_start(scalar(&result, "scan_id"), st, f))?;
    Ok(0)
}

/// The scan has already spent its credits, so a later failure still hands over its id.
fn after_start(id: String, st: ScanKind, f: Fail) -> Fail {
    Fail {
        message: format!("scan {id} started; {}", f.message),
        next: Some(format!("cip domain {st} status {id} --wait")),
        ..f
    }
}

fn start_scan(
    c: &Client,
    s: &Settings,
    query: &str,
    st: ScanKind,
    private: bool,
    wait: Option<Wait>,
) -> Result<Value, Fail> {
    let values = [("query", query)];
    let request = match (st, private) {
        // A GET that starts a scan.
        (ScanKind::Lite, _) => Request::get("/v1/domain/lite/scan", &values),
        (ScanKind::Full, true) => Request {
            form: Some(&values),
            ..Request::get("/v1/domain/scan/private", &[])
        },
        (ScanKind::Full, false) => Request {
            form: Some(&values),
            ..Request::get("/v1/domain/scan", &[])
        },
    };
    let mut sp = api::spinner(s, "Starting scan...");
    let body = c.call(&Request {
        retries: Some(0),
        ..request
    });
    sp.stop();
    let body = body.map_err(|e| {
        let mut fail = e.fail();
        // CIP may have started the scan before the answer was lost, so running the command again
        // could pay for a second scan.
        let unusable = e.reason == Reason::BadResponse && !e.renewing;
        if e.retryable || e.may_be_charged() || unusable {
            fail.next = Some(SCAN_MAY_HAVE_STARTED.to_string());
        }
        fail
    })?;
    let data = body.get("data");
    let given = data.and_then(|d| d.get("scan_id"));
    let id = match given {
        Some(Value::String(id)) => scan_id(id).ok(),
        Some(Value::Number(id)) => id.as_u64().map(|id| id.to_string()),
        _ => None,
    }
    .ok_or_else(|| Fail {
        next: Some(SCAN_MAY_HAVE_STARTED.to_string()),
        ..Fail::new(
            Reason::BadResponse,
            format!(
                "scan response has no usable data.scan_id: {}",
                given.map_or("missing".to_string(), Value::to_string)
            ),
        )
    })?;
    if wait.is_some() {
        // A caller that is killed while it waits would lose the ID it paid for.
        note(s, &started(st, &id));
    } else {
        tell(s, &started(st, &id));
    }
    if let Some(wait) = wait {
        let mut sp = api::spinner(s, "Waiting for scan...");
        let result = wait_for_scan(c, &id, st, wait, &sp);
        sp.stop();
        return result.map_err(|f| after_start(id, st, f));
    }
    let shown_query = data
        .and_then(|d| d.get("query"))
        .and_then(Value::as_str)
        .filter(|q| !q.is_empty());
    Ok(object([
        ("scan_id", id.as_str().into()),
        ("query", shown_query.unwrap_or(query).into()),
        ("scan_type", st.to_string().into()),
        ("private", Value::Bool(private)),
        (
            "next",
            format!("cip domain {st} status {id}  (then 'cip domain {st} report {id}' once state is done)").into(),
        ),
    ]))
}

fn status_object(c: &Client, id: &str, st: ScanKind) -> Result<(Value, ScanState), Fail> {
    let (state, pct) = scan_status(c, id, st).map_err(|e| e.fail())?;
    let result = object([
        ("scan_id", id.into()),
        ("scan_type", st.to_string().into()),
        ("state", state.to_string().into()),
        ("scan_percentage", pct.map_or(Value::Null, percent)),
        ("next", next_step(state, id, st).into()),
    ]);
    Ok((result, state))
}

fn wait_for_scan(
    c: &Client,
    id: &str,
    st: ScanKind,
    wait: Wait,
    sp: &Spinner,
) -> Result<Value, Fail> {
    let start = Instant::now();
    let deadline = start + wait.timeout;
    // A shorter --wait-timeout ends the wait first.
    let mut give_up = wait.not_found_for.filter(|limit| *limit <= wait.timeout);
    loop {
        let (mut result, state) = status_object(c, id, st)?;
        if state.is_final() {
            return Ok(result);
        }
        if state != ScanState::NotFound {
            give_up = None;
        }
        if let Some(limit) = give_up.filter(|limit| start.elapsed() >= *limit) {
            result["next"] = still_not_found(id, st, limit).into();
            return Ok(result);
        }
        if Instant::now() >= deadline {
            let msg = format!(
                "scan {id} still {state} after {}",
                fmt_duration(wait.timeout)
            );
            return Err(Fail {
                next: Some(format!("cip domain {st} status {id} --wait")),
                ..Fail::new(Reason::Timeout, msg)
            });
        }
        sp.set_message(&format!(
            "Scan {id}: {state} ({}%), waiting...",
            result["scan_percentage"].as_f64().unwrap_or(0.0)
        ));
        let end = give_up.map_or(deadline, |limit| start + limit);
        let left = end.saturating_duration_since(Instant::now());
        if !signal::sleep(wait.every.min(left)) {
            return Err(Fail::new(Reason::Interrupted, "cancelled while waiting"));
        }
    }
}

pub fn status(args: &StatusArgs, flags: &GlobalArgs, s: &Settings, st: ScanKind) -> Done {
    let id = scan_id(&args.scan.scan_id)?;
    let c = api::client(flags, s)?;
    let o = Output::short(short_status);
    output::check(s, &o)?;
    let mut sp = api::spinner(s, "Checking scan status...");
    let result = if let Some(timeout) = args.wait() {
        wait_for_scan(&c, &id, st, Wait::for_given_id(timeout), &sp)
    } else {
        status_object(&c, &id, st).map(|(result, _)| result)
    };
    sp.stop();
    output::emit(s, &o, &result?)?;
    Ok(0)
}

pub fn report(args: &ScanIdArgs, flags: &GlobalArgs, s: &Settings, st: ScanKind) -> Done {
    let id = scan_id(&args.scan_id)?;
    let c = api::client(flags, s)?;
    let o = Output::generic();
    output::check(s, &o)?;
    let ids = [("id", id.as_str())];
    let path = match st {
        ScanKind::Lite => "/v1/domain/lite/report/{id}",
        ScanKind::Full => "/v2/domain/report/{id}",
    };
    let req = Request {
        params: &ids,
        ..Request::get(path, &[])
    };
    let mut sp = api::spinner(s, "Fetching report...");
    let body = c.call(&req);
    sp.stop();
    let result = match body {
        Ok(body)
            if body
                .as_object()
                .is_some_and(|fields| fields.values().all(Value::is_null)) =>
        {
            return Err(Fail::new(Reason::BadResponse, "the scan report is empty"));
        }
        Ok(body) => body,
        Err(e) if e.scan_not_found => object([
            ("found", Value::Bool(false)),
            ("scan_id", id.as_str().into()),
            ("scan_type", st.to_string().into()),
            ("next", format!("cip domain {st} status {id}").into()),
        ]),
        Err(e) => return Err(e.fail()),
    };
    output::emit(s, &o, &result)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reason;
    use crate::client::tests::{answer, client, sent_paths, serve, take_unused};

    fn progress(pct: i64) -> &'static str {
        answer(&format!(
            r#"{{"status":200,"data":{{"scan_percentage":{pct}}}}}"#
        ))
    }

    const STARTED: &str = r#"{"status":200,"data":{"scan_id":7,"query":"example.com"}}"#;
    const NOT_FOUND: &str = r#"{"status":420,"message":"no report"}"#;
    const FAST: Wait = Wait {
        timeout: Duration::from_secs(60),
        every: Duration::from_millis(1),
        not_found_for: Some(Duration::from_secs(60)),
    };
    const NO_TIME: Wait = Wait {
        timeout: Duration::ZERO,
        ..FAST
    };

    fn quiet() -> Settings {
        Settings {
            quiet: true,
            ..Settings::defaults(Default::default())
        }
    }

    fn first_line(request: &str) -> &str {
        request.lines().next().unwrap_or_default()
    }

    #[test]
    fn the_verdict_follows_the_domain_list() {
        for (data, classified) in [
            (r#"{"domain":"a.com","result":"malicious"}"#, "registered"),
            (r#"{"domain":"a.com","result":"unknown"}"#, "unknown"),
            (r#"{"domain":"a.com","result":null}"#, "unknown"),
            (r#"{"call_count":3}"#, "unregistered"),
            ("null", "unregistered"),
        ] {
            let body = format!(r#"{{"status":200,"data":{data}}}"#);
            let (base, server) = serve(vec![answer(&body)]);
            let verdict = check_domain(&client(&base), "a.com").map_err(|e| e.fail().message);
            let verdict = verdict.unwrap();
            server.join().unwrap();
            assert_eq!(verdict["classified"], classified, "{data}");
            assert_eq!(
                verdict["data"].is_null(),
                classified == "unregistered",
                "{data}"
            );
        }
    }

    #[test]
    fn scan_wait_polls_the_status_until_it_is_final() {
        for (st, scan_line, status_line) in [
            (
                ScanKind::Full,
                "POST /v1/domain/scan HTTP/1.1",
                "GET /v1/domain/status/7 HTTP/1.1",
            ),
            (
                ScanKind::Lite,
                "GET /v1/domain/lite/scan?query=example.com HTTP/1.1",
                "GET /v1/domain/lite/progress?scan_id=7 HTTP/1.1",
            ),
        ] {
            let (base, server) = serve(vec![
                answer(STARTED),
                progress(0),
                progress(40),
                progress(100),
            ]);
            let result = start_scan(
                &client(&base),
                &quiet(),
                "example.com",
                st,
                false,
                Some(FAST),
            )
            .unwrap_or_else(|f| panic!("{}", f.message));
            assert_eq!(
                result.to_string(),
                format!(
                    r#"{{"scan_id":"7","scan_type":"{st}","state":"done","scan_percentage":100,"next":"cip domain {st} report 7"}}"#
                )
            );
            let seen: Vec<String> = server.join().unwrap();
            let lines: Vec<&str> = seen.iter().map(|r| first_line(r)).collect();
            assert_eq!(lines, [scan_line, status_line, status_line, status_line]);
        }
    }

    #[test]
    fn scan_wait_prints_what_status_wait_prints() {
        let (base, server) = serve(vec![answer(STARTED), progress(50), progress(-2)]);
        let after_scan = start_scan(
            &client(&base),
            &quiet(),
            "example.com",
            ScanKind::Full,
            true,
            Some(FAST),
        )
        .unwrap_or_else(|f| panic!("{}", f.message));
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("POST /v1/domain/scan/private HTTP/1.1\r\n"));
        assert!(
            seen[0].ends_with("\r\n\r\nquery=example.com"),
            "{}",
            seen[0]
        );
        let (base, server) = serve(vec![progress(50), progress(-2)]);
        let sp = Spinner::start(false, "", Duration::ZERO);
        let status = wait_for_scan(&client(&base), "7", ScanKind::Full, FAST, &sp)
            .unwrap_or_else(|f| panic!("{}", f.message));
        server.join().unwrap();
        assert_eq!(after_scan, status);
        assert_eq!(status["state"], "no_website");
    }

    #[test]
    fn an_id_that_stays_unknown_ends_the_wait() {
        let limit = Duration::from_millis(200);
        // The last sleep is cut to the limit, and a timeout as long as the limit does not win.
        let wait = Wait {
            timeout: limit,
            every: Duration::from_secs(60),
            not_found_for: Some(limit),
        };
        // Not joined: a slow first check reaches the limit alone, and the second answer stays.
        let (base, _server) = serve(vec![answer(NOT_FOUND), answer(NOT_FOUND)]);
        let sp = Spinner::start(false, "", Duration::ZERO);
        let start = Instant::now();
        let result = wait_for_scan(&client(&base), "7", ScanKind::Lite, wait, &sp)
            .unwrap_or_else(|f| panic!("{}", f.message));
        assert!(start.elapsed() < wait.every);
        assert_eq!(result["state"], "not_found");
        assert_eq!(result["scan_id"], "7");
        let next = result["next"].as_str().unwrap();
        assert!(next.contains("check the id"), "{next}");
        assert!(next.contains("cip domain lite status 7 --wait"), "{next}");
    }

    #[test]
    fn a_scan_just_started_is_waited_for_until_the_timeout() {
        let hour = Duration::from_secs(3600);
        assert_eq!(Wait::for_new_scan(hour).not_found_for, None);
        assert_eq!(Wait::for_given_id(hour).not_found_for, Some(NOT_FOUND_FOR));

        let wait = Wait {
            timeout: Duration::from_millis(200),
            every: Duration::from_secs(60),
            not_found_for: None,
        };
        // Not joined, for the same reason as above.
        let (base, _server) = serve(vec![answer(STARTED), answer(NOT_FOUND), answer(NOT_FOUND)]);
        let f = start_scan(
            &client(&base),
            &quiet(),
            "example.com",
            ScanKind::Lite,
            false,
            Some(wait),
        )
        .unwrap_err();
        assert_eq!(f.reason, Reason::Timeout);
        assert!(f.message.starts_with("scan 7 started; "), "{}", f.message);
        assert_eq!(f.next.as_deref(), Some("cip domain lite status 7 --wait"));
    }

    #[test]
    fn a_scan_seen_once_is_waited_for_past_the_not_found_limit() {
        let wait = Wait {
            every: Duration::from_millis(300),
            not_found_for: Some(Duration::from_millis(200)),
            ..FAST
        };
        let sp = Spinner::start(false, "", Duration::ZERO);
        for replies in [
            vec![progress(0), answer(NOT_FOUND), progress(40), progress(100)],
            vec![progress(40), progress(40), progress(100)],
        ] {
            let (base, server) = serve(replies);
            let status = wait_for_scan(&client(&base), "7", ScanKind::Full, wait, &sp)
                .unwrap_or_else(|f| panic!("{}", f.message));
            server.join().unwrap();
            assert_eq!(status["state"], "done");
        }
        let (base, server) = serve(vec![answer(NOT_FOUND), answer(NOT_FOUND), progress(100)]);
        let status = wait_for_scan(&client(&base), "7", ScanKind::Full, FAST, &sp)
            .unwrap_or_else(|f| panic!("{}", f.message));
        server.join().unwrap();
        assert_eq!(status["state"], "done");
    }

    #[test]
    fn a_wait_timeout_under_the_not_found_limit_still_times_out() {
        let (base, server) = serve(vec![answer(NOT_FOUND)]);
        let sp = Spinner::start(false, "", Duration::ZERO);
        let f = wait_for_scan(&client(&base), "7", ScanKind::Full, NO_TIME, &sp).unwrap_err();
        server.join().unwrap();
        assert_eq!(f.reason, Reason::Timeout);
        assert_eq!(f.message, "scan 7 still not_found after 0s");
    }

    #[test]
    fn a_failed_wait_keeps_the_scan_id() {
        let (base, server) = serve(vec![answer(STARTED), progress(30)]);
        let f = start_scan(
            &client(&base),
            &quiet(),
            "example.com",
            ScanKind::Lite,
            false,
            Some(NO_TIME),
        )
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(f.reason, Reason::Timeout);
        assert_eq!(f.reason.code(), 124);
        assert_eq!(
            f.message,
            "scan 7 started; scan 7 still in_progress after 0s"
        );
        assert_eq!(f.next.as_deref(), Some("cip domain lite status 7 --wait"));

        let (base, server) = serve(vec![
            answer(STARTED),
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}",
        ]);
        let f = start_scan(
            &client(&base),
            &quiet(),
            "example.com",
            ScanKind::Full,
            true,
            Some(FAST),
        )
        .unwrap_err();
        server.join().unwrap();
        assert!(f.message.starts_with("scan 7 started; "), "{}", f.message);
        assert_eq!(f.next.as_deref(), Some("cip domain full status 7 --wait"));
    }

    #[test]
    fn a_scan_that_may_have_started_is_not_run_again() {
        let hung_up = "";
        let busy =
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        for (st, private) in [
            (ScanKind::Full, false),
            (ScanKind::Full, true),
            (ScanKind::Lite, false),
        ] {
            for reply in [hung_up, busy] {
                let (base, server) = serve(vec![reply, answer(STARTED)]);
                let f = start_scan(&client(&base), &quiet(), "example.com", st, private, None)
                    .unwrap_err();
                take_unused(&base, 1);
                assert_eq!(sent_paths(&server.join().unwrap())[1], "/unused");
                assert_eq!(
                    f.next.as_deref(),
                    Some(SCAN_MAY_HAVE_STARTED),
                    "{st} private={private} reply={reply:?}"
                );
            }
        }

        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = Settings {
            base_url: format!("http://{}", silent.local_addr().unwrap()),
            timeout_http: Duration::from_millis(300),
            ..quiet()
        };
        let c = Client::new(&s, "testkey-0123456789abcdef").unwrap_or_else(|e| panic!("{}", e.msg));
        let f = start_scan(&c, &s, "example.com", ScanKind::Full, false, None).unwrap_err();
        assert_eq!(f.reason, Reason::Timeout);
        assert_eq!(f.next.as_deref(), Some(SCAN_MAY_HAVE_STARTED));

        let (base, server) = serve(vec![
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        ]);
        let f = start_scan(
            &client(&base),
            &quiet(),
            "example.com",
            ScanKind::Full,
            false,
            None,
        )
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(f.reason, Reason::ApiError);
        assert_eq!(f.next, None);
    }

    /// CIP refused the call, so there is no scan to look for.
    #[test]
    fn a_login_that_cannot_be_renewed_is_not_told_as_a_started_scan() {
        use crate::client::tests::{login_client, temp_dir};
        let dir = temp_dir("scan-renew");
        let (base, server) = serve(vec![
            "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            answer("<html>"),
        ]);
        let c = login_client(&base, &dir);
        let f = start_scan(&c, &quiet(), "example.com", ScanKind::Full, false, None).unwrap_err();
        server.join().unwrap();
        assert_eq!(f.reason, Reason::BadResponse);
        assert_ne!(f.next.as_deref(), Some(SCAN_MAY_HAVE_STARTED));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_started_line_names_the_id_and_the_status_command() {
        assert_eq!(
            started(ScanKind::Full, "12345"),
            "\u{2713} full scan started (scan_id 12345); next: cip domain full status 12345 --wait"
        );
        assert_eq!(
            started(ScanKind::Lite, "7"),
            "\u{2713} lite scan started (scan_id 7); next: cip domain lite status 7 --wait"
        );
    }

    #[test]
    fn status_wait_times_out_with_a_longer_timeout_next() {
        let (base, server) = serve(vec![progress(30)]);
        let sp = Spinner::start(false, "", Duration::ZERO);
        let f = wait_for_scan(&client(&base), "7", ScanKind::Full, NO_TIME, &sp).unwrap_err();
        server.join().unwrap();
        assert_eq!(f.reason, Reason::Timeout);
        assert_eq!(f.next.as_deref(), Some("cip domain full status 7 --wait"));
    }

    #[test]
    fn a_scan_answer_without_a_usable_id_is_a_bad_response() {
        let start = |id: &str, wait| {
            let reply = answer(&format!(r#"{{"status":200,"data":{{"scan_id":{id}}}}}"#));
            let (base, server) = serve(vec![reply]);
            let result = start_scan(
                &client(&base),
                &quiet(),
                "a.com",
                ScanKind::Lite,
                false,
                wait,
            );
            assert_eq!(server.join().unwrap().len(), 1, "{id}");
            result
        };
        for id in ["null", r#""""#, r#"" ""#, "{}", "[7]", "true", "-1", "7.5"] {
            for wait in [None, Some(FAST)] {
                let f = start(id, wait).unwrap_err();
                assert_eq!(f.reason, Reason::BadResponse, "{id}");
                assert_eq!(f.next.as_deref(), Some(SCAN_MAY_HAVE_STARTED), "{id}");
                assert!(f.message.ends_with(id), "{}", f.message);
            }
        }
        let (base, server) = serve(vec![answer("not json")]);
        let f = start_scan(
            &client(&base),
            &quiet(),
            "a.com",
            ScanKind::Lite,
            false,
            None,
        )
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(f.reason, Reason::BadResponse);
        assert_eq!(f.next.as_deref(), Some(SCAN_MAY_HAVE_STARTED));
        for (id, want) in [("7", "7"), (r#""abc123""#, "abc123")] {
            let result = start(id, None).unwrap_or_else(|f| panic!("{}", f.message));
            assert_eq!(result["scan_id"], want);
        }
    }

    #[test]
    fn two_spellings_of_one_domain_are_checked_once() {
        let args = CheckArgs {
            domains: ["b\u{fc}cher.example", "xn--bcher-kva.example"]
                .map(String::from)
                .into(),
            input_file: None,
            yes: None,
        };
        let flags = GlobalArgs {
            api_key: Some("testkey-0123456789abcdef".to_string()),
            ..GlobalArgs::default()
        };
        let (base, server) = serve(vec![answer(r#"{"status":200,"data":{}}"#)]);
        let s = Settings {
            base_url: base,
            cache_ttl: Duration::ZERO,
            ..quiet()
        };
        let done = check(&args, &flags, &s);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(first_line(&seen[0]).contains("domain=xn--bcher-kva.example"));
        assert_eq!(done.unwrap_or_else(|f| panic!("{}", f.message)), 0);
    }
}
