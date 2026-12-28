mod api;
mod auth;
mod cli;
mod client;
mod commands;
mod configcmd;
mod credentials;
mod csv;
mod domain;
mod error;
mod ip;
mod jq;
mod json;
mod misc;
mod oauth;
mod output;
mod search;
mod searchhelp;
mod settings;
mod setup;
mod signal;
mod spinner;
mod template;
mod update;
mod validate;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use cli::{
    CacheCommand, CipCommand, ConfigCommand, DomainCommand, FullCommand, GlobalArgs, LiteCommand,
    SearchCommand, TemplatesCommand,
};
use domain::ScanKind;
use error::{CipError, Fail, Lookup, Reason};

type Done = Result<u8, Fail>;

fn truncate(text: &mut String, max: usize) {
    if text.len() > max {
        let cut = (0..=max)
            .rev()
            .find(|&i| text.is_char_boundary(i))
            .unwrap_or(0);
        text.truncate(cut);
    }
}

fn masked(text: &str, flag_keys: &[&str], cut: bool) -> String {
    let env_key = std::env::var_os("CIP_API_KEY").map(|v| v.to_string_lossy().into_owned());
    let mut text = text.to_string();
    for secret in flag_keys.iter().copied().chain(env_key.as_deref()) {
        let secret = secret.trim();
        if secret.len() >= 8 {
            text = text.replace(secret, "***");
        }
    }
    if cut {
        truncate(&mut text, 240);
    }
    text
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    run(&args)
}

pub fn run(args: &[OsString]) -> ExitCode {
    signal::install();
    // The Windows console prints ANSI escapes as text until a program turns on VT processing, and
    // the console of Windows PowerShell 5.1 starts with it off. Without a console there is nothing
    // to colour, so a failure is ignored.
    #[cfg(windows)]
    let _ = enable_ansi_support::enable_ansi_support();
    let words: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    #[cfg(windows)]
    update::delete_replaced();
    let line = match cli::parse(&words) {
        cli::Parse::Run(line) => line,
        cli::Parse::Help(help) => {
            let text = cli::help_text(&help, &colored(words, settings::Settings::load().ok()));
            return finish(output::write_stdout(&text).map(|()| 0), "", &[], true);
        }
        cli::Parse::Home(flags) => {
            let settings = match settings::Settings::prepare(&flags, None) {
                Ok(settings) => Some(settings),
                // Broken settings must not stop the help, but a wrong flag is told.
                Err(fail) if settings::Settings::usable() => {
                    return finish(
                        Err(fail),
                        "",
                        &unparsed_keys(&words),
                        flags.debug != Some(true),
                    );
                }
                Err(_) => None,
            };
            if let Some(settings) = &settings {
                let check = update::start(settings);
                update::greet(settings, check);
            }
            let text = cli::help_text(&cli::home(), &colored(words, settings));
            return finish(output::write_stdout(&text).map(|()| 0), "", &[], true);
        }
        cli::Parse::Usage(fail) => {
            let cut = !words.iter().any(|w| w == "--debug");
            return finish(Err(fail), "", &unparsed_keys(&words), cut);
        }
    };
    let flags = &line.flags;
    // After an update this process is still the old version and would tell of the new one.
    let tells = !matches!(line.command, CipCommand::Update(_));
    let mut check = None;
    let (settings, result) = match settings::Settings::prepare(flags, Some(&line.command)) {
        Ok(settings) => {
            if tells {
                check = update::start(&settings);
            }
            let result = dispatch(&line.command, flags, &settings);
            (Some(settings), result)
        }
        Err(fail) => (None, Err(fail)),
    };
    let code = finish(
        result,
        &line.path,
        flags.api_key.as_deref().as_slice(),
        settings
            .as_ref()
            .map_or(flags.debug != Some(true), |s| !s.debug),
    );
    if let Some(s) = settings.as_ref().filter(|_| tells) {
        update::notify(s, check);
    }
    code
}

/// The color setting goes before the words, whose own `--no-color` wins. A broken setting must not
/// hide the screen that tells how to get help.
fn colored(mut words: Vec<String>, settings: Option<settings::Settings>) -> Vec<String> {
    if settings.is_some_and(|s| s.no_color) {
        words.insert(0, "--no-color".to_string());
    }
    words
}

/// clap's error for a refused command line may quote any word, the key included.
fn unparsed_keys(words: &[String]) -> Vec<&str> {
    let after_flag = |word: &'_ String| -> Option<usize> {
        ["--api-key", "--with-key", "--value"]
            .iter()
            .find(|flag| word.starts_with(**flag))
            .map(|flag| flag.len())
    };
    words
        .iter()
        .enumerate()
        .filter_map(|(i, word)| match &word[after_flag(word)?..] {
            // `--with-key` takes no value, so a flag may follow it.
            "" => words
                .get(i + 1)
                .map(String::as_str)
                .filter(|next| word == "--api-key" || !next.starts_with('-')),
            // Without its space or `=`, as in `--api-keyabc...`. `--value-file` is another flag.
            rest => rest.strip_prefix('=').or_else(|| {
                Some(rest).filter(|rest| !rest.starts_with('-') && credentials::like_key(rest))
            }),
        })
        .collect()
}

/// One line on stderr. `eprintln!` panics when the write fails, which it does once stderr's reader
/// has gone (`2>&1 | head -1`). stderr carries only notices and the failure line, so losing them
/// must not turn the exit code into a panic's 101.
pub(crate) fn stderr_line(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

fn finish(result: Done, command: &str, flag_keys: &[&str], cut: bool) -> ExitCode {
    let mut fail = match result {
        Ok(code) => return ExitCode::from(code),
        Err(fail) => fail,
    };
    let next = fail
        .next
        .take()
        .unwrap_or_else(|| fail.reason.next(command));
    fail.next = Some(masked(&next, flag_keys, false));
    fail.message = masked(&fail.message, flag_keys, cut);
    for lookup in &mut fail.failed {
        lookup.input = masked(&lookup.input, flag_keys, false);
        lookup.message = masked(&lookup.message, flag_keys, cut);
    }
    let line = serde_json::to_string(&fail).expect("strings and unit variants serialize");
    stderr_line(&json::escaped(&line));
    ExitCode::from(fail.reason.code())
}

fn dispatch(command: &CipCommand, flags: &GlobalArgs, s: &settings::Settings) -> Done {
    match command {
        CipCommand::Ip(command) => ip::lookup(command, flags, s),
        CipCommand::Search(command) => match command {
            SearchCommand::Assets(args) => search::assets(args, flags, s),
            SearchCommand::Stats(args) => search::stats(args, flags, s),
            SearchCommand::Count(args) => search::count(args, flags, s),
            SearchCommand::Exploits(args) => search::exploits(args, flags, s),
            SearchCommand::Help => output::emit(
                s,
                &output::Output::short(searchhelp::short),
                &searchhelp::content(),
            )
            .map(|()| 0),
        },
        CipCommand::Domain(command) => match command {
            DomainCommand::Check(args) => domain::check(args, flags, s),
            DomainCommand::Full(command) => match command {
                FullCommand::Scan(args) => domain::full_scan(args, flags, s),
                FullCommand::Status(args) => domain::status(args, flags, s, ScanKind::Full),
                FullCommand::Report(args) => domain::report(args, flags, s, ScanKind::Full),
            },
            DomainCommand::Lite(command) => match command {
                LiteCommand::Scan(args) => domain::lite_scan(args, flags, s),
                LiteCommand::Status(args) => domain::status(args, flags, s, ScanKind::Lite),
                LiteCommand::Report(args) => domain::report(args, flags, s, ScanKind::Lite),
            },
        },
        CipCommand::Auth(command) => auth::run(command, flags, s),
        CipCommand::Setup(args) => setup::run(args, flags, s),
        CipCommand::Config(command) => match command {
            ConfigCommand::Print => auth::print(s),
            ConfigCommand::Get(args) => configcmd::get(&args.key, s),
            ConfigCommand::Set(args) => {
                let (key, value) = args.pair();
                configcmd::set(key, value, s)
            }
            ConfigCommand::Unset(args) => configcmd::unset(&args.key, s),
            ConfigCommand::Cache(CacheCommand::Clear) => configcmd::clear_cache(s),
            ConfigCommand::Path => auth::path(s),
            ConfigCommand::Auth(command) => auth::keys(command, flags, s),
            ConfigCommand::Templates(TemplatesCommand::Export(args)) => {
                auth::export(args.dir.as_deref(), s)
            }
        },
        CipCommand::Commands => output::emit(
            s,
            &output::Output::table(commands::short),
            &commands::table(),
        )
        .map(|()| 0),
        CipCommand::Version => output::emit(
            s,
            &output::Output::table(misc::short_version),
            &misc::version_info(),
        )
        .map(|()| 0),
        CipCommand::Update(args) => update::run(args, s),
        CipCommand::Completion(shell) => {
            output::write_stdout(&cli::completion((*shell).into())).map(|()| 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::unparsed_keys;

    #[test]
    fn finds_the_key_of_a_refused_command_line() {
        let words = |w: &[&str]| w.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(unparsed_keys(&words(&["--api-key", "k1", "x"])), ["k1"]);
        assert_eq!(unparsed_keys(&words(&["x", "--api-key=k2"])), ["k2"]);
        let twice = words(&["--api-key", "k1", "--api-key=k2"]);
        assert_eq!(unparsed_keys(&twice), ["k1", "k2"]);
        assert!(unparsed_keys(&words(&["x", "--api-key"])).is_empty());
        assert!(unparsed_keys(&words(&["x", "--api-keys"])).is_empty());
    }

    #[test]
    fn finds_a_key_glued_to_any_flag_that_is_about_a_key() {
        let key = "testkey-0123456789abcdef";
        for flag in ["--api-key", "--with-key", "--value"] {
            let words = [format!("{flag}{key}")];
            assert_eq!(unparsed_keys(&words), [key], "{flag}");
        }
        let flags = ["--with-key", "--no-browser"].map(String::from);
        assert!(unparsed_keys(&flags).is_empty());
        let file = ["--value-file=/home/me/a-long-name.txt".to_string()];
        assert!(unparsed_keys(&file).is_empty());
    }
}
