use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use super::cli::GlobalArgs;
use super::client::{self, Client, Error};
use super::credentials::KeySource;
use super::json::{Palette, Value};
use super::oauth::Endpoints;
use super::output::{self, Output};
use super::settings::Settings;
use super::spinner::Spinner;
use super::{Fail, Lookup, Reason, credentials, setup, stderr_line};

pub const FAN_OUT_LIMIT: usize = 5;
/// The most targets that one command looks up without asking.
const ASK_ABOVE: usize = 100;

pub fn client(flags: &GlobalArgs, s: &Settings) -> Result<Client, Fail> {
    let path = s.credentials_path();
    let resolved = credentials::resolve(flags.key()?, &path)?;
    if resolved.key.is_empty() {
        return Err(Fail::new(
            Reason::ApiKey,
            "no API key. Run 'cip auth login', set CIP_API_KEY, or pass --api-key",
        ));
    }
    let mut c = Client::new(s, &resolved.key).map_err(|e| e.fail())?;
    if matches!(resolved.source, Some(KeySource::Stored(_))) {
        client::check_stored_key(s.api_base_url()).map_err(|e| e.fail())?;
    }
    if resolved.refreshable {
        c = c.renewing(path, resolved.name, Endpoints::current()?);
    }
    Ok(c)
}

pub fn spinner(s: &Settings, message: &str) -> Spinner {
    // Lines that arrive while it turns would land behind it.
    let shares = s.streaming && std::io::stdout().is_terminal();
    let enabled = !s.quiet && !s.no_spinner && !shares && std::io::stderr().is_terminal();
    Spinner::start(enabled, message, s.stopwatch_after)
}

pub fn note(s: &Settings, line: &str) {
    if !s.quiet {
        // A server's own words may be in it.
        stderr_line(&output::visible(line, output::LAYOUT));
    }
}

/// Terminal only: an agent reading a pipe gets the same stdout and exit code without it.
pub fn tell(s: &Settings, line: &str) {
    if std::io::stderr().is_terminal() {
        note(s, line);
    }
}

/// Every target is one call that CIP charges for, so a long list, such as a wrong file, is not
/// looked up before the user agrees.
pub fn confirm(s: &Settings, count: usize, yes: Option<bool>) -> Result<(), Fail> {
    ask_above(s, count, yes, || Ask {
        question: format!("Look up {count} targets? That is {count} calls to Criminal IP."),
        what: format!("{count} targets"),
        next: format!("ask the user whether to look up all {count}"),
    })
}

/// CIP charges each record, and the pages asked for can hold this many.
pub fn confirm_pages(
    s: &Settings,
    pages: usize,
    records: usize,
    yes: Option<bool>,
) -> Result<(), Fail> {
    ask_above(s, records, yes, || Ask {
        question: format!("Fetch up to {pages} pages? That is up to {records} credits."),
        what: format!("up to {records} records"),
        next: format!("ask the user whether to spend up to {records} credits"),
    })
}

struct Ask {
    question: String,
    what: String,
    next: String,
}

fn ask_above(
    s: &Settings,
    count: usize,
    yes: Option<bool>,
    ask: impl FnOnce() -> Ask,
) -> Result<(), Fail> {
    if count <= ASK_ABOVE || yes == Some(true) {
        return Ok(());
    }
    let Ask {
        question,
        what,
        next,
    } = ask();
    let next = format!("{next}, then run the same command with --yes");
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(Fail {
            next: Some(next),
            ..Fail::new(
                Reason::Input,
                format!(
                    "nothing was looked up: {what} are more than {ASK_ABOVE}, and that needs a yes"
                ),
            )
        });
    }
    let answer = setup::menu(&question, &["Yes", "No"], 1, Palette(!s.no_color));
    match answer.map_err(|f| unanswered(f, next))? {
        Some(0) => Ok(()),
        _ => Err(Fail::new(
            Reason::Interrupted,
            "cancelled; nothing was looked up",
        )),
    }
}

/// The menu names the help of `cip setup` when it cannot read a key, which is no help here.
fn unanswered(f: Fail, next: String) -> Fail {
    match f.reason {
        Reason::Input => Fail {
            next: Some(next),
            ..f
        },
        _ => f,
    }
}

pub fn fan_out<I: Sync, R: Send>(inputs: &[I], limit: usize, f: impl Fn(&I) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<R>>> = inputs.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..limit.clamp(1, inputs.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= inputs.len() {
                        break;
                    }
                    *slots[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(f(&inputs[i]));
                }
            });
        }
    });
    slots
        .into_iter()
        .filter_map(|slot| slot.into_inner().unwrap_or_else(|e| e.into_inner()))
        .collect()
}

/// An interrupt or a timeout comes before the others: its exit code differs.
pub fn first_error<K, E: std::borrow::Borrow<Error>>(failed: &[(K, E)]) -> Option<usize> {
    let first = |reason| failed.iter().position(|(_, e)| e.borrow().reason == reason);
    first(Reason::Interrupted)
        .or_else(|| first(Reason::Timeout))
        .or((!failed.is_empty()).then_some(0))
}

pub struct Emitter<'a> {
    s: &'a Settings,
    o: Output,
    results: Vec<Value>,
    failed: Vec<(String, Failed)>,
    /// stdout takes no more lines, as after `| head -1`.
    closed: AtomicBool,
}

enum Failed {
    Cip(Error),
    /// Not sent, because CIP had refused the key or the account for this reason.
    Unasked(Reason),
    Write(Fail),
}

impl<'a> Emitter<'a> {
    pub fn new(s: &'a Settings, o: Output) -> Emitter<'a> {
        Emitter {
            s,
            o,
            results: Vec::new(),
            failed: Vec::new(),
            closed: AtomicBool::new(false),
        }
    }

    pub fn fan_out<I: Sync>(
        &mut self,
        path: &str,
        inputs: &[I],
        name: impl Fn(&I) -> &str,
        f: impl Fn(&I) -> Result<Value, Error> + Sync,
    ) {
        let limit = if client::locked(path) {
            1
        } else {
            FAN_OUT_LIMIT
        };
        let (s, closed) = (self.s, &self.closed);
        let refused = OnceLock::new();
        let results = fan_out(inputs, limit, |input| {
            if closed.load(Ordering::SeqCst) {
                let unasked = "not looked up: stdout is closed";
                return Err(Failed::Write(Fail::new(Reason::Output, unasked)));
            }
            if let Some(reason) = refused.get() {
                return Err(Failed::Unasked(*reason));
            }
            let value = f(input).map_err(|e| {
                if e.refuses_all() {
                    let _ = refused.set(e.reason);
                }
                Failed::Cip(e)
            })?;
            if s.streaming {
                let text = output::line_text(s, &value).map_err(|e| Failed::Write(e.into()))?;
                output::write_stdout(&text).map_err(|fail| {
                    closed.store(true, Ordering::SeqCst);
                    Failed::Write(fail)
                })?;
            }
            Ok::<Value, Failed>(value)
        });
        for (input, result) in inputs.iter().zip(results) {
            match result {
                Ok(value) => self.results.push(value),
                Err(failure) => self.failed.push((name(input).to_string(), failure)),
            }
        }
    }

    pub fn finish(mut self, single_input: bool) -> Result<u8, Fail> {
        // A script must not read a cut-off run as a finished one.
        let interrupted = self
            .failed
            .iter()
            .any(|(_, f)| matches!(f, Failed::Cip(e) if e.reason == Reason::Interrupted));
        let closed = self.closed.load(Ordering::SeqCst);
        if closed && !interrupted && self.results.is_empty() {
            let unwritten = |f: &Failed| matches!(f, Failed::Write(_));
            self.failed.sort_by_key(|(_, f)| !unwritten(f));
            self.failed.truncate(1);
        }
        let calls: Vec<(&str, &Error)> = self
            .failed
            .iter()
            .filter_map(|(input, f)| match f {
                Failed::Cip(e) => Some((input.as_str(), e)),
                Failed::Write(_) | Failed::Unasked(_) => None,
            })
            .collect();
        let written = self.results.len();
        if written == 0
            && let Some(i) = first_error(&calls)
        {
            let first = calls[i].1;
            let mut fail = first.fail();
            if self.failed.len() > 1 {
                fail.next = again(&self.failed).or(fail.next);
                fail.failed = lookups(self.failed);
            }
            return Err(fail);
        }
        if written == 0
            && !self.failed.is_empty()
            && let (input, Failed::Write(mut fail)) = self.failed.remove(0)
        {
            if !self.failed.is_empty() {
                let (reason, message) = (fail.reason, fail.message.clone());
                fail.failed = lookups(self.failed);
                fail.failed.insert(
                    0,
                    Lookup {
                        input,
                        reason,
                        message,
                    },
                );
            }
            return Err(fail);
        }
        let printed = if self.s.streaming {
            output::note_missing_fields(self.s, &self.results);
            Ok(())
        } else {
            let value = match self.results.len() {
                1 if single_input => self.results.remove(0),
                _ => Value::Array(self.results),
            };
            output::emit(self.s, &self.o, &value)
        };
        if self.failed.is_empty() {
            return printed.map(|()| 0);
        }
        let stopped = self
            .failed
            .iter()
            .any(|(_, f)| matches!(f, Failed::Unasked(_)));
        let refused = |f: &Failed| matches!(f, Failed::Write(_));
        let next = if !closed && self.failed.iter().all(|(_, f)| refused(f)) {
            CORRECT_THE_FILTER.to_string()
        } else {
            let next = again(&self.failed).unwrap_or_else(|| Reason::Partial.next(""));
            if !closed && self.failed.iter().any(|(_, f)| refused(f)) {
                format!("{next}; for those with output, {CORRECT_THE_FILTER}")
            } else {
                next
            }
        };
        let next = if stopped {
            format!("check the API key and the plan, then {next}")
        } else {
            next
        };
        let reason = if closed {
            Reason::Output
        } else {
            Reason::Partial
        };
        let (reason, cancelled) = if interrupted {
            (Reason::Interrupted, "cancelled; ")
        } else {
            (reason, "")
        };
        let message = format!(
            "{cancelled}{} of {} inputs failed",
            self.failed.len(),
            written + self.failed.len()
        );
        let failed = lookups(self.failed);
        if let Err(mut fail) = printed {
            fail.failed = failed;
            if interrupted {
                fail.reason = Reason::Interrupted;
            }
            return Err(fail);
        }
        Err(Fail {
            failed,
            next: Some(next),
            ..Fail::new(reason, message)
        })
    }
}

fn lookups(failed: Vec<(String, Failed)>) -> Vec<Lookup> {
    failed
        .into_iter()
        .map(|(input, f)| {
            let (reason, message) = match f {
                Failed::Cip(e) => (e.reason, e.msg),
                Failed::Write(f) => (f.reason, f.message),
                Failed::Unasked(reason) => (reason, UNASKED.to_string()),
            };
            Lookup {
                input,
                reason,
                message,
            }
        })
        .collect()
}

/// How to go on without paying twice, or None when no failed input can have cost anything. A
/// lookup that was not started because stdout closed is a `Write` too, but costs nothing.
fn again(failed: &[(String, Failed)]) -> Option<String> {
    let calls = || {
        failed.iter().filter_map(|(_, f)| match f {
            Failed::Cip(e) => Some(e),
            Failed::Write(_) | Failed::Unasked(_) => None,
        })
    };
    let text = if !failed.is_empty() && calls().filter(|e| e.charged()).count() == failed.len() {
        "do not retry the inputs under failed; CIP charged their answers, which cip cannot use"
    } else if calls().any(Error::charged) {
        NOT_THE_CHARGED
    } else if calls().any(Error::may_be_charged) {
        ONLY_THE_FAILED
    } else {
        return None;
    };
    Some(text.to_string())
}

const UNASKED: &str = "not looked up: CIP refused the API key or the plan in an earlier call";

const NOT_THE_CHARGED: &str = "run the same command again with only the inputs under failed that \
                               are not bad_response: CIP charged those answers, and may have \
                               charged the inputs that got no answer";

const ONLY_THE_FAILED: &str = "run the same command again with only the inputs under failed; CIP \
                               may already have charged those that got no answer";

/// With `-S`, for records that `--jq` refused.
pub const CORRECT_THE_FILTER: &str = "correct the --jq filter, then run the command again; with \
                                      --no-cache or a cache.ttl of 0 that pays again";

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Each call stays until `want` run at once, so a busy machine does not hide the others.
    fn run(path: &str, want: usize) -> (usize, Vec<u64>) {
        let s = Settings::defaults(Default::default());
        let mut em = Emitter::new(&s, Output::generic());
        let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let started = Mutex::new(Vec::new());
        let inputs: Vec<u64> = (0..12).collect();
        em.fan_out(
            path,
            &inputs,
            |_| "",
            |&i| {
                started.lock().unwrap().push(i);
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                let until = Instant::now() + Duration::from_secs(10);
                while most.load(Ordering::SeqCst) < want && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(1));
                }
                std::thread::sleep(Duration::from_millis(20 + (i * 7) % 30));
                running.fetch_sub(1, Ordering::SeqCst);
                Ok(Value::from(i))
            },
        );
        let answers: Vec<Value> = inputs.iter().map(|&i| Value::from(i)).collect();
        assert_eq!(em.results, answers, "{path}");
        (most.load(Ordering::SeqCst), started.into_inner().unwrap())
    }

    /// 40 inputs that fail with `error`, the first `good` of them answered.
    fn refused_run(good: usize, error: &Error) -> (usize, Fail) {
        let s = Settings::defaults(Default::default());
        let mut em = Emitter::new(&s, Output::generic());
        let calls = AtomicUsize::new(0);
        let inputs: Vec<String> = (0..40).map(|i| i.to_string()).collect();
        em.fan_out("/v1/ip/vpn", &inputs, String::as_str, |i| {
            calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            if i.parse::<usize>().unwrap() < good {
                return Ok(Value::from(1));
            }
            Err(error.clone())
        });
        let fail = em.finish(false).err().unwrap();
        (calls.into_inner(), fail)
    }

    #[test]
    fn a_menu_that_reads_no_key_names_yes() {
        let of_setup = |reason| Fail {
            next: Some("cip setup --help".to_string()),
            ..Fail::new(reason, "cannot read keys")
        };
        let next = "ask the user, then run the same command with --yes";
        let fail = unanswered(of_setup(Reason::Input), next.to_string());
        assert_eq!(
            (fail.reason, fail.next.as_deref()),
            (Reason::Input, Some(next))
        );
        let fail = unanswered(
            Fail::new(Reason::Interrupted, "cancelled"),
            next.to_string(),
        );
        assert_eq!((fail.reason, fail.next), (Reason::Interrupted, None));
    }

    #[test]
    fn a_refused_key_ends_the_calls_and_names_the_inputs_left() {
        let refusal = |http, status| {
            let mut e = Error::new(Reason::ApiError, "refused");
            (e.http_status, e.status) = (http, status);
            e
        };
        for (http, status) in [(401, 0), (402, 0), (0, 401), (0, 403)] {
            let (calls, fail) = refused_run(0, &refusal(http, status));
            assert!(calls <= FAN_OUT_LIMIT, "{http} {status}: {calls} calls");
            assert_eq!((fail.reason, fail.failed.len()), (Reason::ApiError, 40));
            assert_eq!(fail.message, "refused");
            assert_eq!(fail.failed[39].message, UNASKED);
        }
        let (calls, fail) = refused_run(10, &refusal(401, 0));
        assert!(calls <= 10 + FAN_OUT_LIMIT, "{calls} calls");
        assert_eq!((fail.reason, fail.failed.len()), (Reason::Partial, 30));
        assert!(fail.next.unwrap().starts_with("check the API key"));
        for (http, status) in [(403, 0), (404, 0), (429, 0), (503, 0), (0, 420), (0, 500)] {
            let (calls, _) = refused_run(0, &refusal(http, status));
            assert_eq!(calls, 40, "{http} {status}");
        }
    }

    #[test]
    fn only_a_long_list_needs_a_yes() {
        let s = Settings::defaults(Default::default());
        assert!(confirm(&s, 100, None).is_ok());
        assert!(confirm(&s, 101, Some(true)).is_ok());
        assert!(confirm_pages(&s, 1, 100, None).is_ok());
        assert!(confirm_pages(&s, 2, 200, Some(true)).is_ok());
    }

    #[test]
    fn a_closed_stdout_comes_before_a_failed_call() {
        let s = Settings::defaults(Default::default());
        let mut em = Emitter::new(&s, Output::generic());
        let call = Error::new(Reason::ApiError, "busy".to_string());
        let write = Fail::new(Reason::Output, "stdout is closed");
        em.failed = vec![
            ("a".to_string(), Failed::Cip(call)),
            ("b".to_string(), Failed::Write(write)),
        ];
        em.closed = AtomicBool::new(true);
        assert_eq!(em.finish(false).err().unwrap().reason, Reason::Output);
    }

    #[test]
    fn a_run_without_an_answer_names_every_input_and_what_ended_it() {
        let run = |reasons: &[Reason], answered: bool| {
            let s = Settings::defaults(Default::default());
            let mut em = Emitter::new(&s, Output::generic());
            if answered {
                em.results.push(Value::from(1));
            }
            em.failed = reasons
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut e = Error::new(*r, "no".to_string());
                    e.retryable = *r == Reason::Network;
                    (i.to_string(), Failed::Cip(e))
                })
                .collect();
            em.finish(false).err().unwrap()
        };
        let failed = |reasons: &[Reason]| run(reasons, false);
        for answered in [false, true] {
            let next = |reasons: &[Reason]| run(reasons, answered).next.unwrap_or_default();
            let mixed = [Reason::ApiError, Reason::Network, Reason::BadResponse];
            assert_eq!(next(&mixed), NOT_THE_CHARGED);
            assert_eq!(next(&mixed[..2]), ONLY_THE_FAILED);
            assert!(next(&[Reason::BadResponse; 2]).starts_with("do not retry"));
        }
        assert!(
            run(&[Reason::BadResponse], true)
                .next
                .unwrap()
                .starts_with("do not retry")
        );
        assert_eq!(
            run(&[Reason::ApiError], true).next.unwrap(),
            Reason::Partial.next("")
        );
        let all = failed(&[Reason::Timeout, Reason::Interrupted]);
        assert_eq!((all.reason, all.failed.len()), (Reason::Interrupted, 2));
        let charged = failed(&[Reason::ApiError, Reason::Network]);
        assert_eq!(charged.reason, Reason::ApiError);
        assert_eq!(charged.next.as_deref(), Some(ONLY_THE_FAILED));
        assert!(failed(&[Reason::ApiError]).failed.is_empty());
    }

    #[test]
    fn locked_paths_go_one_at_a_time_others_five() {
        let (most, started) = run("/v2/feature/ip/privacy-threat", 1);
        assert_eq!(most, 1);
        assert_eq!(started, (0..12).collect::<Vec<_>>());
        assert_eq!(run("/v1/domain/quick/hash/view", 5).0, 5);
    }
}
