mod configfile;

pub use configfile::{KEYS, Kind};

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use clap::ValueEnum;

use super::cli::{AssetsArgs, CipCommand, ConfigCommand, DomainCommand, GlobalArgs, SearchCommand};
use super::{CipError, Fail, jq};

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
pub enum Format {
    Json,
    Compact,
    Yaml,
    Tree,
    Short,
    Template,
    Csv,
}

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
pub enum Backoff {
    Fixed,
    Linear,
    Exponential,
}

/// What a flag, a variable or config.yaml calls the value.
pub fn word(value: impl ValueEnum) -> String {
    value
        .to_possible_value()
        .map(|v| v.get_name().to_string())
        .unwrap_or_default()
}

pub fn words<T: ValueEnum>() -> Vec<String> {
    T::value_variants().iter().cloned().map(word).collect()
}

/// A wait ends at an `Instant` this much later, and that sum panics when it is too far away.
const LONGEST: Duration = Duration::from_nanos(i64::MAX as u64);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MaxPages {
    /// -1 in config.yaml, a variable and `--max-pages`.
    All,
    /// Any other number; `checked` refuses those out of range.
    UpTo(i64),
}

impl MaxPages {
    pub const MOST: i64 = 100;

    pub fn number(self) -> i64 {
        match self {
            MaxPages::All => -1,
            MaxPages::UpTo(n) => n,
        }
    }

    /// How many pages a search may read, or None when the number is out of range.
    pub fn checked(self) -> Option<i64> {
        match self {
            MaxPages::All => Some(MaxPages::MOST),
            MaxPages::UpTo(n) => (1..=MaxPages::MOST).contains(&n).then_some(n),
        }
    }
}

impl From<i64> for MaxPages {
    fn from(n: i64) -> MaxPages {
        match n {
            -1 => MaxPages::All,
            n => MaxPages::UpTo(n),
        }
    }
}

const DEFAULT_BASE_URL: &str = "https://api.criminalip.io";

pub struct Retry {
    pub max_attempts: i64,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub backoff: Backoff,
    /// As `unknown_format`.
    pub unknown_backoff: Option<String>,
}

#[derive(Default)]
pub struct Templates {
    pub ip: String,
    pub domain: String,
    pub search: String,
}

pub struct Settings {
    pub output_format: Format,
    /// A word that names no format, kept until `validate` because a flag may still replace it.
    pub unknown_format: Option<String>,
    pub format_set: bool,
    /// config.yaml names a format, so the `short` default of some commands gives way to it.
    pub format_in_file: bool,
    pub fields: Vec<String>,
    pub jq: Option<jq::Filter>,
    pub streaming: bool,
    pub debug: bool,
    pub timeout_http: Duration,
    pub no_color: bool,
    pub quiet: bool,
    pub data_dir: PathBuf,
    pub template_flag: String,
    /// The body and name that `template::check` read.
    pub template: OnceLock<(String, String)>,
    pub no_spinner: bool,
    pub stopwatch_after: Duration,
    pub base_url: String,
    pub retry: Retry,
    pub search_max_pages: MaxPages,
    pub templates: Templates,
    pub cache_ttl: Duration,
    pub no_cache: bool,
}

impl Settings {
    pub(super) fn defaults(data_dir: PathBuf) -> Settings {
        Settings {
            output_format: Format::Json,
            unknown_format: None,
            format_set: false,
            format_in_file: false,
            fields: Vec::new(),
            jq: None,
            streaming: false,
            debug: false,
            timeout_http: Duration::from_secs(65),
            no_color: false,
            quiet: false,
            data_dir,
            template_flag: String::new(),
            template: OnceLock::new(),
            no_spinner: false,
            stopwatch_after: Duration::from_secs(5),
            base_url: String::new(),
            retry: Retry {
                max_attempts: 2,
                base_delay: Duration::from_secs(1),
                max_delay: Duration::from_secs(30),
                backoff: Backoff::Exponential,
                unknown_backoff: None,
            },
            search_max_pages: MaxPages::UpTo(1),
            templates: Templates::default(),
            cache_ttl: Duration::from_secs(3600),
            no_cache: false,
        }
    }

    fn set_format(&mut self, text: String) {
        (self.output_format, self.unknown_format) = match Format::from_str(&text, false) {
            Ok(format) => (format, None),
            Err(_) => (Format::Json, Some(text)),
        };
    }

    fn set_backoff(&mut self, text: String) {
        (self.retry.backoff, self.retry.unknown_backoff) = match Backoff::from_str(&text, false) {
            Ok(backoff) => (backoff, None),
            Err(_) => (Backoff::Exponential, Some(text)),
        };
    }

    /// Whether the file and the variables are fine, whatever the flags are.
    pub fn usable() -> bool {
        Settings::load().is_ok_and(|s| s.validate().is_ok())
    }

    /// No command is `cip` alone.
    pub fn prepare(flags: &GlobalArgs, command: Option<&CipCommand>) -> Result<Settings, Fail> {
        // These commands repair the file or show where it is, so what is wrong in it must not stop
        // them. `set` and `unset` still check what they write.
        let mut s = if let Some(CipCommand::Config(
            ConfigCommand::Set(_) | ConfigCommand::Unset(_) | ConfigCommand::Path,
        )) = command
        {
            match Settings::load().and_then(|s| s.validate().map(|()| s)) {
                Ok(s) => s,
                Err(_) => Settings::defaults(data_dir()?),
            }
        } else {
            Settings::load()?
        };
        if let Some(format) = chosen_format(flags)? {
            s.set_format(format.to_string());
            s.format_set = true;
        }
        s.fields = flags
            .fields
            .iter()
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();
        for (given, dst) in [
            (flags.streaming, &mut s.streaming),
            (flags.no_color, &mut s.no_color),
            (flags.no_spinner, &mut s.no_spinner),
            (flags.quiet, &mut s.quiet),
            (flags.debug, &mut s.debug),
        ] {
            *dst = given.unwrap_or(*dst);
        }
        s.timeout_http = flags.timeout_http.unwrap_or(s.timeout_http);
        if let Some(url) = &flags.base_url {
            s.base_url = url.clone();
        }
        if let Some(CipCommand::Search(SearchCommand::Assets(AssetsArgs {
            max_pages: Some(_),
            ..
        }))) = command
        {
            // `search assets` checks the flag itself.
            s.search_max_pages = Settings::defaults(PathBuf::new()).search_max_pages;
        }
        s.template_flag = flags.template.clone().unwrap_or_default();
        if flags.template.is_some() && s.output_format != Format::Template {
            return Err(Fail::usage("--template works only with -o template"));
        }
        s.no_cache = flags.no_cache == Some(true);
        // 0 means the default, and `config` shows the value in effect.
        let defaults = Settings::defaults(PathBuf::new());
        for (value, default) in [
            (&mut s.timeout_http, defaults.timeout_http),
            (&mut s.retry.base_delay, defaults.retry.base_delay),
            (&mut s.retry.max_delay, defaults.retry.max_delay),
        ] {
            if value.is_zero() {
                *value = default;
            }
        }
        // After the flags, so a flag can replace a wrong value of the file or a variable.
        s.validate()?;
        let json_out = s.json_out();
        // As a setting it is for the commands that write lines; the others ignore it.
        let streams = matches!(
            command,
            Some(
                CipCommand::Ip(_)
                    | CipCommand::Domain(DomainCommand::Check(_))
                    | CipCommand::Search(SearchCommand::Assets(_))
            )
        );
        if s.streaming && !json_out && (streams || flags.streaming.is_some()) {
            return Err(Fail::usage(format!(
                "--streaming writes NDJSON and cannot be combined with -o {}",
                word(s.output_format)
            )));
        }
        if let Some(filter) = &flags.jq {
            if !json_out {
                return Err(Fail::usage(format!(
                    "--jq writes JSON and cannot be combined with -o {}",
                    word(s.output_format)
                )));
            }
            s.jq = Some(jq::compile(filter)?);
        }
        Ok(s)
    }

    pub fn load() -> Result<Settings, CipError> {
        let dir = data_dir()?;
        let path = dir.join("config.yaml");
        let mut s = Settings::defaults(dir);
        match std::fs::read(&path) {
            Ok(data) if !data.is_empty() => {
                configfile::apply(&data, &mut s).map_err(|e| CipError::SettingsFile {
                    path,
                    source: Box::new(e),
                })?
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(CipError::Read { path, source }),
        }
        s.apply_env()?;
        Ok(s)
    }

    fn apply_env(&mut self) -> Result<(), CipError> {
        let wrong = |name, value, wants| CipError::Variable { name, value, wants };
        if let Some(v) = env("CIP_OUTPUT_FORMAT") {
            self.set_format(v);
        }
        if let Some(v) = env("CIP_BASE_URL") {
            self.base_url = v;
        }
        if let Some(v) = env("CIP_RETRY_STRATEGY_BACKOFF") {
            self.set_backoff(v);
        }
        for (name, dst) in [
            ("CIP_STREAMING", &mut self.streaming),
            ("CIP_NO_COLOR", &mut self.no_color),
            ("CIP_QUIET", &mut self.quiet),
            ("CIP_DEBUG", &mut self.debug),
            ("CIP_SPINNER_DISABLED", &mut self.no_spinner),
        ] {
            if let Some(v) = env(name) {
                *dst = match v.to_ascii_lowercase().as_str() {
                    "1" | "t" | "true" | "y" | "yes" | "on" => true,
                    "0" | "f" | "false" | "n" | "no" | "off" => false,
                    _ => return Err(wrong(name, v, "a boolean")),
                };
            }
        }
        // FORCE_COLOR and NO_COLOR win over CIP_NO_COLOR; NO_COLOR last.
        if std::env::var_os("FORCE_COLOR").is_some_and(|v| !v.is_empty()) {
            self.no_color = false;
        }
        if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            self.no_color = true;
        }
        let integer = |name: &'static str| {
            env(name)
                .map(|v| v.parse::<i64>().map_err(|_| wrong(name, v, "an integer")))
                .transpose()
        };
        if let Some(n) = integer("CIP_RETRY_STRATEGY_MAX_ATTEMPTS")? {
            self.retry.max_attempts = n;
        }
        if let Some(n) = integer("CIP_SEARCH_MAX_PAGES")? {
            self.search_max_pages = n.into();
        }
        if let Some(v) = env("CIP_SPINNER_START_STOPWATCH_AFTER") {
            self.stopwatch_after = v.parse().map(Duration::from_secs).map_err(|_| {
                wrong(
                    "CIP_SPINNER_START_STOPWATCH_AFTER",
                    v,
                    "a number of seconds",
                )
            })?;
        }
        for (name, dst) in [
            ("CIP_TIMEOUTS_HTTP", &mut self.timeout_http),
            ("CIP_RETRY_STRATEGY_BASE_DELAY", &mut self.retry.base_delay),
            ("CIP_RETRY_STRATEGY_MAX_DELAY", &mut self.retry.max_delay),
            ("CIP_CACHE_TTL", &mut self.cache_ttl),
        ] {
            if let Some(v) = env(name) {
                *dst =
                    parse_duration(&v).map_err(|_| wrong(name, v, "a duration (e.g. 30s, 1m)"))?;
            }
        }
        Ok(())
    }

    fn json_out(&self) -> bool {
        matches!(self.output_format, Format::Json | Format::Compact)
    }

    fn validate(&self) -> Result<(), CipError> {
        let outside = |key, range| Err(CipError::OutOfRange { key, range });
        if let Some(text) = &self.unknown_format {
            return Err(CipError::UnknownFormat(text.clone()));
        }
        if let Some(text) = &self.retry.unknown_backoff {
            return Err(CipError::UnknownBackoff(text.clone()));
        }
        if !(0..=10).contains(&self.retry.max_attempts) {
            return outside("retry-strategy.max-attempts", "between 0 and 10");
        }
        if self.timeout_http > Duration::from_secs(120) {
            return outside("timeouts.http", "between 0 and 120s");
        }
        if self.search_max_pages.checked().is_none() {
            return outside("search.max-pages", "-1 (all) or between 1 and 100");
        }
        Ok(())
    }

    pub fn default_short(&self) -> bool {
        !self.format_set
            && !self.format_in_file
            && std::env::var_os("CIP_OUTPUT_FORMAT").is_none_or(|v| v.is_empty())
            && self.output_format == Format::Json
    }

    pub fn configured_template(&self, entity: &str) -> &str {
        match entity {
            "ip" => &self.templates.ip,
            "domain" => &self.templates.domain,
            "search" => &self.templates.search,
            _ => "",
        }
    }

    /// Longer than the server's own limit, so a slow call ends with the server's answer or error,
    /// not this client's timeout.
    pub fn http_timeout(&self) -> Duration {
        if self.timeout_http.is_zero() {
            Duration::from_secs(65)
        } else {
            self.timeout_http.min(Duration::from_secs(120))
        }
    }

    /// The client and the choice of login servers both read this, so an empty `base-url` cannot
    /// send them to different servers.
    pub fn api_base_url(&self) -> &str {
        let base = self.base_url.trim_end_matches('/');
        if base.is_empty() {
            DEFAULT_BASE_URL
        } else {
            base
        }
    }

    pub fn credentials_path(&self) -> PathBuf {
        self.data_dir.join("credentials.json")
    }

    pub fn templates_dir(&self) -> PathBuf {
        self.data_dir.join("templates")
    }

    pub fn plugin_dir(&self) -> PathBuf {
        self.data_dir.join("plugin")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache")
    }
}

/// The variables are left out, so a value they would hide is checked too.
pub fn check_values(data: &[u8]) -> Result<Settings, CipError> {
    let mut s = Settings::defaults(PathBuf::new());
    configfile::apply(data, &mut s)?;
    s.validate()?;
    Ok(s)
}

pub fn check_file(data: &[u8]) -> Result<(), CipError> {
    let s = check_values(data)?;
    if s.streaming && !s.json_out() {
        return Err(CipError::StreamingFormat(s.output_format));
    }
    Ok(())
}

/// Renamed over the target from a temporary file, so another `cip` never reads half of it.
/// A linked file, as in a dotfiles folder, stays linked: its target is locked and replaced.
pub fn link_target(path: &Path) -> PathBuf {
    let Ok(target) = std::fs::read_link(path) else {
        return path.to_path_buf();
    };
    // The target may be gone, as after a logout; the link is kept then too.
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.parent().unwrap_or(Path::new("")).join(target))
}

#[cfg(test)]
thread_local! {
    /// A test turns this on to see what a write that fails leaves behind.
    pub static WRITE_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    if WRITE_FAILS.get() {
        return Err(std::io::Error::other("the test refuses the write"));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let path = &link_target(path);
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    // Private from the start (0600 on Unix), and removed unless it is renamed over the target.
    // The cleanup of leftover key files and the cache sweep know the file by this name.
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!("{stem}.cip-tmp"))
        .tempfile_in(dir.unwrap_or(Path::new(".")))?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map(drop).map_err(|e| e.error)
}

fn chosen_format(flags: &GlobalArgs) -> Result<Option<&str>, Fail> {
    let mut chosen: Vec<&str> = flags.output.as_deref().into_iter().collect();
    for (given, name) in [(flags.json, "json"), (flags.csv, "csv")] {
        if given == Some(true) {
            chosen.push(name);
        }
    }
    match chosen.as_slice() {
        [] => Ok(None),
        [first, rest @ ..] if rest.iter().all(|f| f == first) => Ok(Some(first)),
        _ => Err(Fail::usage(format!(
            "-o, --json and --csv chose different formats ({}); give one",
            chosen.join(", ")
        ))),
    }
}

pub fn env(name: &str) -> Option<String> {
    let v = std::env::var_os(name)?.to_string_lossy().trim().to_string();
    (!v.is_empty()).then_some(v)
}

pub fn data_dir() -> Result<PathBuf, CipError> {
    if let Some(dir) = env("CIP_DATA_DIR").or_else(|| env("CIP_CONFIG_DIR")) {
        return Ok(PathBuf::from(dir));
    }
    dirs::config_dir()
        .map(|base| base.join("cip"))
        .ok_or(CipError::NoDataDir)
}

pub fn fmt_duration(d: Duration) -> String {
    humantime::format_duration(d).to_string()
}

/// A negative time is refused here, for the flags, the variables and config.yaml alike.
pub fn parse_duration(text: &str) -> Result<Duration, CipError> {
    humantime::parse_duration(text)
        .ok()
        .filter(|d| *d <= LONGEST)
        .ok_or_else(|| CipError::Duration(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::super::Reason;
    use super::super::cli::{Parse, parse};
    use super::*;

    fn chosen(words: &[&str]) -> Result<Option<String>, Reason> {
        let words: Vec<String> = words.iter().map(ToString::to_string).collect();
        let Parse::Run(line) = parse(&words) else {
            panic!("{words:?} did not parse");
        };
        chosen_format(&line.flags)
            .map(|f| f.map(str::to_string))
            .map_err(|fail| fail.reason)
    }

    #[test]
    fn output_flags_choose_one_format() {
        for (words, want) in [
            (&["version"][..], None),
            (&["-o", "yaml", "version"], Some("yaml")),
            (&["-O", "yaml", "version"], Some("yaml")),
            (&["--output-format=compact", "version"], Some("compact")),
            (&["--json", "version"], Some("json")),
            (&["--csv", "version"], Some("csv")),
            (&["-o", "csv", "--csv", "version"], Some("csv")),
            (&["--json=false", "version"], None),
        ] {
            assert_eq!(chosen(words), Ok(want.map(String::from)), "{words:?}");
        }
        for words in [
            &["-o", "yaml", "--csv", "version"][..],
            &["--json", "--csv", "version"],
            &["-o", "compact", "--json", "version"],
        ] {
            assert_eq!(chosen(words), Err(Reason::Usage), "{words:?}");
        }
    }

    #[test]
    fn an_unknown_output_format_is_refused_by_name() {
        let mut s = Settings::defaults(PathBuf::from("unused"));
        for (format, quoted) in [
            ("", r#""""#),
            ("héllo wörld", r#""héllo wörld""#),
            ("👍🏽 thumbs", r#""👍🏽 thumbs""#),
            ("日本語", r#""日本語""#),
            ("e\u{301}", r#""e\u{301}""#),
            ("İstanbul", r#""İstanbul""#),
            ("straße", r#""straße""#),
            ("ılık ırmak", r#""ılık ırmak""#),
            (
                "👨\u{200d}👩\u{200d}👧 family",
                r#""👨\u{200d}👩\u{200d}👧 family""#,
            ),
        ] {
            s.set_format(format.to_string());
            assert_eq!(
                s.validate().unwrap_err().to_string(),
                format!(
                    "output-format must be one of json, compact, yaml, tree, short, template, csv, got {quoted}"
                )
            );
        }
    }

    #[test]
    fn durations_round_trip() {
        for (ns, text) in [
            (0, "0s"),
            (1_500, "1us 500ns"),
            (500_000_000, "500ms"),
            (30_000_000_000, "30s"),
            (90_500_000_000, "1m 30s 500ms"),
            (3_600_000_000_000, "1h"),
        ] {
            let d = Duration::from_nanos(ns);
            assert_eq!(fmt_duration(d), text);
            assert_eq!(parse_duration(text).unwrap(), d, "{text}");
        }
        for (text, ns) in [
            ("1m30.5s", 90_500_000_000),
            ("1h0m0s", 3_600_000_000_000),
            ("0", 0),
        ] {
            assert_eq!(
                parse_duration(text).unwrap(),
                Duration::from_nanos(ns),
                "{text}"
            );
        }
        for bad in ["", "1", "1x", ".s", "s", "-1.5h", "-1s", "400y"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }
}
