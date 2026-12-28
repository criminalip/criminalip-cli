use std::io;
use std::path::PathBuf;

use serde::Serialize;

use super::settings::{Format, word, words};

/// The exit codes are a public contract.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Usage,
    Input,
    ApiKey,
    Config,
    Output,
    ApiError,
    Network,
    BadResponse,
    Timeout,
    Interrupted,
    Partial,
    Internal,
}

impl Reason {
    pub fn code(self) -> u8 {
        match self {
            Reason::Partial => 0,
            Reason::ApiError | Reason::Network | Reason::Internal => 1,
            Reason::Usage | Reason::Input | Reason::ApiKey | Reason::Config | Reason::Output => 2,
            Reason::BadResponse => 3,
            Reason::Timeout => 124,
            Reason::Interrupted => 130,
        }
    }

    pub fn next(self, command: &str) -> String {
        match self {
            Reason::Usage | Reason::Input if command.is_empty() => "cip --help".to_string(),
            Reason::Usage | Reason::Input => format!("cip {command} --help"),
            Reason::ApiKey => "cip auth login".to_string(),
            Reason::Config => {
                "fix the setting or file named in message (flag, CIP_* variable, config.yaml or credentials.json)".to_string()
            }
            Reason::Output => "run the same command with -o json".to_string(),
            Reason::ApiError => "do not retry; check the input, the API key and the plan".to_string(),
            Reason::Network => {
                "check the network or proxy, then run the same command again".to_string()
            }
            Reason::BadResponse => "do not retry; report the command and this message".to_string(),
            Reason::Timeout => {
                "run the same command again with a longer --timeout-http (at most 120s)".to_string()
            }
            Reason::Interrupted => "run the same command again".to_string(),
            Reason::Partial => {
                "run the same command again with only the inputs under failed".to_string()
            }
            Reason::Internal => "report the command and this message as a bug".to_string(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Fail {
    pub reason: Reason,
    pub message: String,
    pub next: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<Lookup>,
}

#[derive(Debug, Serialize)]
pub struct Lookup {
    pub input: String,
    pub reason: Reason,
    pub message: String,
}

impl Fail {
    pub fn new(reason: Reason, message: impl Into<String>) -> Fail {
        Fail {
            reason,
            message: message.into(),
            next: None,
            failed: Vec::new(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Fail {
        Fail::new(Reason::Usage, message)
    }
}

/// What a library or the OS answered, where cip only passes the words on.
pub type Cause = Box<dyn std::error::Error + Send + Sync>;

/// Every failure below the commands. `Fail` is the line a command prints for it.
#[derive(Debug, thiserror::Error)]
pub enum CipError {
    #[error("cannot read {}: {source}", .path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("cannot write {}: {source}", .path.display())]
    Write { path: PathBuf, source: io::Error },

    #[error("cannot determine the config directory (set CIP_DATA_DIR)")]
    NoDataDir,
    #[error("{}: {source}", .path.display())]
    SettingsFile {
        path: PathBuf,
        source: Box<CipError>,
    },
    #[error("{key}: {source}")]
    Setting { key: String, source: Box<CipError> },
    #[error(transparent)]
    Yaml(#[from] yaml_serde::Error),
    #[error("invalid duration {0:?}")]
    Duration(String),
    #[error("{name}={value:?} is not {wants}")]
    Variable {
        name: &'static str,
        value: String,
        wants: &'static str,
    },
    #[error("output-format must be one of {formats}, got {0:?}", formats = words::<Format>().join(", "))]
    UnknownFormat(String),
    #[error("retry-strategy.backoff must be fixed, linear or exponential, got {0:?}")]
    UnknownBackoff(String),
    #[error("{key} must be {range}")]
    OutOfRange {
        key: &'static str,
        range: &'static str,
    },
    #[error(
        "streaming true needs output-format json or compact, got {format:?}; unset one of the two first",
        format = word(*.0)
    )]
    StreamingFormat(Format),
    #[error("{name} {url:?} is not an http(s) URL")]
    LoginServer { name: &'static str, url: String },

    #[error(
        "{} is not valid JSON; repair it, or move it away and run 'cip auth login' again",
        .0.display()
    )]
    BrokenStore(PathBuf),
    #[error("no stored key named {0:?}")]
    NoStoredKey(String),
    #[error("the key {0:?} is not in the OS keychain any more; run 'cip auth login' again")]
    KeychainLost(String),
    #[error("cannot read the key {name:?} from the OS keychain: {source}")]
    KeychainRead { name: String, source: Cause },
    #[error("cannot delete the key {name:?} from the OS keychain: {source}; it is still listed")]
    KeychainDelete { name: String, source: Cause },
    #[error("{0}")]
    StoreWrite(#[from] io::Error),
    /// `left` names the keychain entry that no list names any more.
    #[error("{source}; {left}")]
    StoreWriteLeft { source: io::Error, left: String },
    #[error("cannot store the key in {}: {source}", .path.display())]
    KeyNotStored {
        path: PathBuf,
        source: Box<CipError>,
    },
    #[error("the login was renewed but cannot be stored ({0}); run 'cip auth login' again")]
    LoginNotStored(#[source] Box<CipError>),

    #[error("{value:?} cannot be converted to punycode: {source}")]
    Punycode { value: String, source: Cause },
    #[error("cannot build request URL: path parameter {{{0}}} has no value")]
    PathParameter(String),
    #[error("cannot build request URL: path contains a segment that is not allowed: {0}")]
    PathSegment(String),
    #[error("search response has no data.result list: {0}")]
    SearchPage(&'static str),

    #[error("--jq: {0}")]
    JqFilter(String),
    #[error("--jq: {0}")]
    JqRun(String),
    #[error("{0}")]
    YamlOutput(#[source] yaml_serde::Error),
    #[error("write csv: {0}")]
    Csv(#[source] Cause),
    #[error("cannot read template {path}: {source}")]
    TemplateRead { path: String, source: io::Error },
    #[error("template {name}: {}", with_causes(.source))]
    Template {
        name: String,
        source: minijinja::Error,
    },
    #[error("template {name}: {source}")]
    TemplateWrite { name: String, source: io::Error },
}

impl CipError {
    pub fn reason(&self) -> Reason {
        match self {
            CipError::Read { .. }
            | CipError::Write { .. }
            | CipError::NoDataDir
            | CipError::SettingsFile { .. }
            | CipError::Setting { .. }
            | CipError::Yaml(_)
            | CipError::Duration(_)
            | CipError::Variable { .. }
            | CipError::UnknownFormat(_)
            | CipError::UnknownBackoff(_)
            | CipError::OutOfRange { .. }
            | CipError::StreamingFormat(_)
            | CipError::LoginServer { .. }
            | CipError::BrokenStore(_)
            | CipError::KeychainLost(_)
            | CipError::KeychainRead { .. }
            | CipError::KeychainDelete { .. }
            | CipError::StoreWrite(_)
            | CipError::StoreWriteLeft { .. }
            | CipError::KeyNotStored { .. }
            | CipError::LoginNotStored(_)
            | CipError::PathParameter(_)
            | CipError::PathSegment(_) => Reason::Config,
            CipError::NoStoredKey(_) | CipError::Punycode { .. } => Reason::Input,
            CipError::SearchPage(_) => Reason::BadResponse,
            CipError::JqFilter(_) => Reason::Usage,
            CipError::JqRun(_)
            | CipError::YamlOutput(_)
            | CipError::Csv(_)
            | CipError::TemplateRead { .. }
            | CipError::Template { .. }
            | CipError::TemplateWrite { .. } => Reason::Output,
        }
    }

    /// None leaves it to the reason.
    fn next(&self) -> Option<&'static str> {
        match self {
            CipError::KeychainLost(_) | CipError::KeychainRead { .. } => Some(
                "set CIP_API_KEY, unlock the OS keychain, or set CIP_CREDENTIAL_STORE=file and run 'cip auth login' again",
            ),
            CipError::KeychainDelete { .. } => {
                Some("unlock the OS keychain, then run the same command again")
            }
            CipError::JqFilter(_) => Some(
                "fix the --jq filter (jq syntax; in PowerShell 5.1 write each \" inside it as \\\")",
            ),
            CipError::JqRun(_) => Some(
                "run the same command without --jq to see what the filter got, then fix the filter; with --no-cache or a cache.ttl of 0 that pays again",
            ),
            _ => None,
        }
    }

    /// The same failure when the wrong value stands on the command line, not in a file.
    pub fn as_usage(&self) -> Fail {
        Fail::usage(self.to_string())
    }
}

impl From<CipError> for Fail {
    fn from(e: CipError) -> Fail {
        Fail {
            next: e.next().map(str::to_string),
            ..Fail::new(e.reason(), e.to_string())
        }
    }
}

fn with_causes(e: &minijinja::Error) -> String {
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        text.push_str(&format!(": {c}"));
        cause = c.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_stay_the_public_ones() {
        let codes = [
            (Reason::Usage, 2),
            (Reason::Input, 2),
            (Reason::ApiKey, 2),
            (Reason::Config, 2),
            (Reason::Output, 2),
            (Reason::ApiError, 1),
            (Reason::Network, 1),
            (Reason::Internal, 1),
            (Reason::BadResponse, 3),
            (Reason::Timeout, 124),
            (Reason::Interrupted, 130),
            (Reason::Partial, 0),
        ];
        for (reason, code) in codes {
            assert_eq!(reason.code(), code, "{reason:?}");
        }
        let line = serde_json::to_string(&Reason::ApiKey).unwrap();
        assert_eq!(line, r#""api_key""#);
    }

    #[test]
    fn a_keychain_failure_tells_the_way_around_the_keychain() {
        let fail = Fail::from(CipError::KeychainLost("work".to_string()));
        assert_eq!(fail.reason, Reason::Config);
        assert!(
            fail.next
                .is_some_and(|n| n.contains("CIP_CREDENTIAL_STORE=file"))
        );
        // Its words alone do not make it one.
        let path = PathBuf::from("OS keychain").join("credentials.json");
        assert_eq!(Fail::from(CipError::BrokenStore(path)).next, None);
    }
}
