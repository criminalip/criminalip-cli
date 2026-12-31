mod args;

pub use args::*;

use std::io::IsTerminal;

use clap::builder::StyledStr;
use clap::builder::styling::{AnsiColor, Style, Styles};
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Command, CommandFactory, FromArgMatches};
use clap_complete::Shell;

use super::credentials::like_key;
use super::{Fail, Reason};

pub enum Parse {
    Run(Box<Line>),
    Help(StyledStr),
    /// `cip` alone.
    Home(Box<GlobalArgs>),
    Usage(Fail),
}

pub struct Line {
    /// As the user reads it, such as `ip vpn`.
    pub path: String,
    pub flags: GlobalArgs,
    pub command: CipCommand,
}

/// `--api-key "$KEY"` with an unset variable must not fall back to another key, the prompt or
/// the browser.
pub fn filled<'a>(flag: &str, given: &'a Option<String>) -> Result<&'a str, Fail> {
    match given {
        Some(text) if text.trim().is_empty() => {
            Err(Fail::new(Reason::ApiKey, format!("{flag} is empty")))
        }
        given => Ok(given.as_deref().unwrap_or_default()),
    }
}

impl GlobalArgs {
    pub fn key(&self) -> Result<&str, Fail> {
        filled("--api-key", &self.api_key)
    }
}

pub fn parse(words: &[String]) -> Parse {
    let mut root = command();
    let refused = |root: &Command, err: &clap::Error| {
        let text = without_key(root, words, err);
        Parse::Usage(Fail {
            next: Some(next_command(root, words, err)),
            ..Fail::usage(clap_message(&text))
        })
    };
    let matches = match root
        .try_get_matches_from_mut(std::iter::once("cip".to_string()).chain(words.iter().cloned()))
    {
        Ok(matches) => matches,
        Err(err) => {
            return match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => Parse::Help(err.render()),
                _ => refused(&root, &err),
            };
        }
    };
    let mut names = Vec::new();
    let mut cmd = &mut root;
    let mut leaf = &matches;
    while let Some((name, sub)) = leaf.subcommand() {
        names.push(name);
        cmd = cmd
            .find_subcommand_mut(name)
            .expect("clap matched a command of this tree");
        leaf = sub;
    }
    let path = names.join(" ");
    let version = VersionFlag::from_arg_matches(&matches).is_ok_and(|v| v.given);
    if version && !path.is_empty() {
        return Parse::Usage(Fail {
            next: Some("cip -v".to_string()),
            ..Fail::usage(format!(
                "-v, --version takes no command; run 'cip -v' or 'cip {path}' alone"
            ))
        });
    }
    if cmd.has_subcommands() && !path.is_empty() {
        return Parse::Help(cmd.render_help());
    }
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => return refused(&root, &err),
    };
    let (path, command) = match cli.command {
        Some(command) => (path, command),
        None if version => ("version".to_string(), CipCommand::Version),
        None => return Parse::Home(Box::new(cli.global)),
    };
    Parse::Run(Box::new(Line {
        path,
        flags: cli.global,
        command,
    }))
}

/// What `cip` alone shows; `cip --help` has every option.
pub fn home() -> StyledStr {
    let h = header("");
    let c = AnsiColor::BrightBlue.on_default();
    let dim = Style::new().dimmed();
    let mut text = format!("{h}cip — Criminal IP CLI{h:#}\n\n{HOME_ABOUT}\n\n");
    text.push_str(&format!("{h}Usage:{h:#}\n  cip [OPTIONS] <COMMAND>\n\n"));
    text.push_str(&format!("{h}Available Commands:{h:#}\n"));
    for (name, what) in HOME_COMMANDS {
        text.push_str(&format!("  {c}{name:<10}{c:#}  {what}\n"));
    }
    text.push_str(&format!("\n{h}Quick Start:{h:#}\n"));
    for (line, what) in HOME_START {
        text.push_str(&format!("  {c}{line:<28}{c:#}   {what}\n"));
    }
    text.push_str("\nMost API commands consume credits. Run 'cip commands' for details.\n\n");
    text.push_str(&format!("{dim}Run 'cip --help' for all options.{dim:#}\n"));
    text.push_str(&format!(
        "{dim}Run 'cip <command> --help' for command-specific help.{dim:#}\n\n"
    ));
    text.push_str("Documentation: https://docs.criminalip.io\n");
    text.into()
}

/// Help comes before the settings are read, so `--no-color` is looked for in the words.
pub fn help_text(help: &StyledStr, words: &[String]) -> String {
    let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    let yes = |v: &str| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "1" | "t" | "true" | "y" | "yes" | "on"
        )
    };
    let mut off = std::env::var("CIP_NO_COLOR").is_ok_and(|v| yes(&v));
    if set("FORCE_COLOR") {
        off = false;
    }
    if set("NO_COLOR") {
        off = true;
    }
    for word in words {
        if word == "--no-color" {
            off = true;
        } else if let Some(v) = word.strip_prefix("--no-color=") {
            off = yes(v);
        }
    }
    if !off && (set("FORCE_COLOR") || std::io::stdout().is_terminal()) {
        help.ansi().to_string()
    } else {
        help.to_string()
    }
}

/// clap writes its error over several lines (`error: `, tips, a `Usage:` block, a `--help` hint);
/// a failure is one line, so only the error and the tips are kept.
fn clap_message(text: &str) -> String {
    text.split("\n\n")
        .filter(|part| !part.starts_with("Usage:") && !part.starts_with("For more information"))
        .flat_map(str::lines)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.strip_prefix("error: ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `cip auth login <key>` and `--with-key=<key>` are slips that would print the key back into a log
/// or an agent's transcript.
fn without_key(root: &Command, words: &[String], err: &clap::Error) -> String {
    let text = err.to_string();
    if let Some(ContextValue::String(word)) = err.get(ContextKind::InvalidSubcommand)
        && like_key(word)
    {
        return text.replace(&format!("'{word}'"), "'***'");
    }
    let command = help_command(root, words);
    if !command.starts_with("cip auth") && !command.starts_with("cip config auth") {
        return text;
    }
    let given = |kind| match err.get(kind) {
        Some(ContextValue::String(word)) if !word.is_empty() => Some(word.as_str()),
        _ => None,
    };
    [
        given(ContextKind::InvalidArg).filter(|arg| !arg.starts_with('-')),
        given(ContextKind::InvalidValue),
    ]
    .into_iter()
    .flatten()
    .fold(text, |text, word| {
        text.replace(&format!("'{word}'"), "'***'")
    })
}

/// An older cip lacks commands and flags that newer instructions name, and an agent that meets one
/// would otherwise work around it.
fn next_command(root: &Command, words: &[String], err: &clap::Error) -> String {
    let next = help_command(root, words);
    let unknown = match (err.kind(), err.get(ContextKind::InvalidArg)) {
        (ErrorKind::InvalidSubcommand, _) => true,
        (ErrorKind::UnknownArgument, Some(ContextValue::String(arg))) => arg.starts_with('-'),
        _ => false,
    };
    if unknown && next.ends_with("--help") {
        format!("{next}; if it is still missing, ask the user to run: cip update")
    } else {
        next
    }
}

/// What to run after a refused command line: its command's `--help`, or for `domain scan` (a
/// command that no longer exists) the same line with `domain full scan`. That one is not run for
/// the user: it starts a scan and spends credits.
fn help_command(root: &Command, words: &[String]) -> String {
    let waits = |arg: &clap::Arg| arg.get_action().takes_values() && !arg.is_require_equals_set();
    let takes_value = |word: &str| {
        if let Some(long) = word.strip_prefix("--") {
            return root.get_arguments().any(|arg| {
                waits(arg)
                    && arg
                        .get_long_and_visible_aliases()
                        .is_some_and(|names| names.contains(&long))
            });
        }
        // In `-qo json` the last letter takes the next word; in `-ojson` the value is in the word.
        let Some(letters) = word.strip_prefix('-') else {
            return false;
        };
        let first = letters.char_indices().find(|(_, c)| {
            root.get_arguments().any(|arg| {
                waits(arg)
                    && arg
                        .get_short_and_visible_aliases()
                        .is_some_and(|names| names.contains(c))
            })
        });
        first.is_some_and(|(i, c)| i + c.len_utf8() == letters.len())
    };
    // Only flags may stand before it: in `search assets domain scan` the words are a query.
    let first = (0..words.len())
        .find(|&i| !words[i].starts_with('-') && (i == 0 || !takes_value(&words[i - 1])));
    if let Some(i) =
        first.filter(|&i| words[i..].starts_with(&["domain", "scan"].map(String::from)))
    {
        let line: Option<Vec<String>> = words.iter().map(|word| quoted(word)).collect();
        return line.map_or("cip domain full scan --help".to_string(), |mut line| {
            line.insert(i + 1, "full".to_string());
            format!("cip {}", line.join(" "))
        });
    }
    let mut cmd = root;
    let mut line = vec!["cip"];
    for (i, word) in words.iter().enumerate() {
        if i > 0 && takes_value(&words[i - 1]) {
            continue;
        }
        if let Some(sub) = cmd.find_subcommand(word) {
            line.push(sub.get_name());
            cmd = sub;
        }
    }
    line.push("--help");
    line.join(" ")
}

/// The word as a shell takes it whole (sh and PowerShell alike), or None when quotes are not enough.
/// An agent runs `next` as it stands, and the word may be a URL of an untrusted page.
fn quoted(word: &str) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=%+".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return Some(word.to_string());
    }
    // PowerShell ends a string at the curly quotes too.
    let ends = |c: char| c.is_control() || "'\u{2018}\u{2019}\u{201a}\u{201b}".contains(c);
    (!word.contains(ends)).then(|| format!("'{word}'"))
}

pub fn completion(shell: Shell) -> String {
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut command(), "cip", &mut script);
    String::from_utf8_lossy(&script).into_owned()
}

const ROOT_STYLES: Styles = Styles::styled()
    .header(AnsiColor::BrightBlue.on_default().bold())
    .usage(AnsiColor::BrightBlue.on_default().bold());

fn header(path: &str) -> Style {
    let styles = if path.is_empty() {
        ROOT_STYLES
    } else {
        Styles::styled()
    };
    *styles.get_header()
}

/// The text goes before the usage line rather than in `long_about`, because clap puts each
/// option on two lines in the help of a command that has a long description.
fn settle(cmd: Command, path: &str) -> Command {
    let text = cmd
        .get_long_about()
        .or(cmd.get_about())
        .map(ToString::to_string);
    let text = text.unwrap_or_default();
    let text = match CREDITS.iter().find(|(p, _)| *p == path) {
        Some((_, credits)) => match text.split_once("\n\n") {
            Some((first, rest)) => format!("{first}\n\nCredits: {credits}\n\n{rest}"),
            None => format!("{text}\n\nCredits: {credits}"),
        },
        None => text,
    };
    let cmd = cmd
        // A group alone is answered by `parse` with the group's help.
        .subcommand_required(false)
        .arg_required_else_help(false)
        .term_width(0)
        .long_about(None)
        .before_help(text)
        .help_template("{before-help}{usage-heading} {usage}\n\n{all-args}{after-help}");
    let cmd = match examples(path) {
        Some(text) => cmd.after_help(text),
        None => cmd,
    };
    cmd.mut_subcommands(|sub| {
        let path = format!("{path} {}", sub.get_name());
        settle(sub, path.trim_start())
    })
}

fn examples(path: &str) -> Option<String> {
    let lines: Vec<(&str, &str)> = EXAMPLES
        .iter()
        .filter(|(p, _)| *p == path)
        .filter_map(|(_, line)| line.split_once(" # "))
        .collect();
    let width = lines.iter().map(|(line, _)| line.len()).max()?;
    let header = header(path);
    let mut text = format!("{header}Examples:{header:#}");
    for (line, what) in lines {
        text.push_str(&format!("\n  {line:width$}  # {what}"));
    }
    Some(text)
}

#[rustfmt::skip]
const UNUSED_FLAGS: &[(&[&str], &[&str])] = &[
    (&["completion bash", "completion fish", "completion powershell", "completion zsh", "config set", "config unset", "config cache clear", "config auth activate"],
     &["output", "json", "csv", "fields", "jq", "template", "streaming", "no-cache", "base-url", "api-key", "timeout-http", "debug", "no-spinner"]),
    (&["config auth delete"],
     &["output", "json", "csv", "fields", "jq", "template", "streaming", "no-cache", "api-key", "debug", "no-spinner"]),
    (&["setup"],
     &["output", "json", "csv", "fields", "jq", "template", "streaming", "no-cache", "base-url", "api-key", "timeout-http", "debug"]),
    (&["update"], &["template", "streaming", "no-cache", "base-url", "api-key", "timeout-http", "debug"]),
    (&["search count"], &["output", "json", "csv", "fields", "jq", "template", "streaming"]),
    (&["version", "commands", "search help", "config path", "config auth list", "config templates export"],
     &["streaming", "no-cache", "base-url", "api-key", "timeout-http", "debug", "no-spinner"]),
    (&["auth status"], &["streaming", "no-cache", "base-url", "timeout-http", "debug", "no-spinner"]),
    (&["config auth add"],
     &["output", "json", "csv", "fields", "jq", "template", "streaming", "no-cache", "base-url", "timeout-http", "debug", "no-spinner"]),
    (&["config print", "config get"], &["output", "json", "csv", "fields", "jq", "template", "api-key", "no-cache"]),
    (&["auth login"], &["output", "json", "csv", "fields", "jq", "template", "streaming", "no-cache", "no-spinner"]),
    (&["auth logout"], &["output", "json", "csv", "fields", "jq", "template", "streaming", "no-cache", "api-key", "no-spinner"]),
];

/// clap copies the global flags into the subcommands when it builds the tree, so this runs on a
/// built command.
fn hide_unused(cmd: Command, path: &str) -> Command {
    let unused = UNUSED_FLAGS
        .iter()
        .find(|(paths, _)| paths.contains(&path))
        .map_or(&[][..], |(_, flags)| flags);
    cmd.mut_args(|arg| {
        let hide = arg.is_hide_set() || arg.get_long().is_some_and(|name| unused.contains(&name));
        arg.hide(hide)
    })
    .mut_subcommands(|sub| {
        let path = format!("{path} {}", sub.get_name());
        hide_unused(sub, path.trim_start())
    })
}

pub fn command() -> Command {
    let h = header("");
    let examples = examples("").unwrap_or_default();
    let mut root = settle(Cli::command(), "").after_help(format!(
        "{examples}\n\n{h}Exit codes:{h:#}\n{EXIT_CODES}\n\n{POWERSHELL_QUOTES}"
    ));
    // Clap hands the root's styles to every subcommand when it builds the tree, so the blue is
    // set on the root after the build.
    root.build();
    hide_unused(root, "").styles(ROOT_STYLES)
}

fn scan_long(group: &str, start: &str) -> String {
    format!("{start}\n\n{}", SCAN_LONG_END.replace("GROUP", group))
}

fn report_long(contents: &str) -> String {
    DOMAIN_REPORT_LONG.replace("CONTENTS", contents)
}

const COMPLETION_LONG: &str = "Generate the autocompletion script for cip for the specified shell.
See each sub-command's help for details on how to use the generated script.";

/// PowerShell 5.1 hands an argument's `"` to a program only when it is written `\"`.
const POWERSHELL_QUOTES: &str = r#"PowerShell 5.1: write each " inside an argument as \", e.g. --jq '.[] | \"\(.ip) \(.ip_scoring.inbound)\"'"#;

/// Only the lines whose flags change the cost name the credits.
#[rustfmt::skip]
const EXAMPLES: &[(&str, &str)] = &[
    ("",                         "cip auth login # log in with the browser and store the API key"),
    ("",                         "cip ip summary 8.8.8.8 # threat summary of an IP"),
    ("",                         "cip search stats 'country: kr port: 3389' # how many hosts match, and where"),
    ("",                         "cip domain check example.com # known verdict of a domain, no scan"),
    ("ip",                       "cip ip info 8.8.8.8 -o short # owner and location, for people"),
    ("ip",                       "cip ip vpn 1.1.1.1,8.8.8.8 # two IPs in one command"),
    ("ip summary",               "cip ip summary 1.1.1.1 # threat summary as JSON"),
    ("ip summary",               "cip ip summary 1.1.1.1 8.8.8.8 -o short # two IPs, for people"),
    ("ip summary",               "cip ip summary -i ips.txt -S # IPs from a file, one JSON line each"),
    ("ip info",                  "cip ip info 8.8.8.8 -f isp,as_no,country # only these fields"),
    ("ip report",                "cip ip report 1.1.1.1 -o short # its ports, and how many CVEs and domains, for people"),
    ("ip report",                "cip ip report 1.1.1.1 --full -o yaml # every record of each section"),
    ("ip vpn",                   "cip ip vpn 1.1.1.1 # VPN, Tor and proxy flags"),
    ("ip vpn",                   "cip ip vpn 1.1.1.1 8.8.8.8 --jq '.[] | select(.is_vpn) | .ip' # only the IPs that are VPNs"),
    ("ip hosting",               "cip ip hosting 1.1.1.1 -f ip,is_hosting # the hosting flag only"),
    ("ip malicious",             "cip ip malicious 1.1.1.1 --jq '.actor.data[].name' # names of the hacking groups"),
    ("ip suspicious",            "cip ip suspicious 1.1.1.1 -f score,issues # threat level and issue flags"),
    ("ip privacy-threat",        "cip ip privacy-threat 1.1.1.1 -f webcam,iot,admin_page,nas # exposed devices only"),
    ("ip safe-dns",              "cip ip safe-dns 8.8.8.8 --jq '.is_safe_dns_server' # true or false"),
    ("search",                   "cip search stats 'country: kr port: 3389' # how many hosts match, and where"),
    ("search",                   "cip search assets 'ip: 1.1.1.1' -o short # the hosts, for people"),
    ("search assets",            "cip search assets 'ip: 1.1.1.1' # the hosts as JSON"),
    ("search assets",            "cip search assets 'product: nginx port: 443' -o short # first page, for people"),
    ("search assets",            "cip search assets 'country: kr port: 3389' -P 3 -S # 3 pages as NDJSON, up to 300 credits"),
    ("search stats",             "cip search stats 'country: kr port: 3389' # total and distributions"),
    ("search stats",             "cip search stats 'product: nginx' -o short # the same, for people"),
    ("search count",             "cip search count 'country: kr port: 3389' # the number only"),
    ("search count",             "cip search count 'cve_id: CVE-2014-0160' # hosts with this CVE"),
    ("search exploits",          "cip search exploits 'cve_id: CVE-2014-0160' # public exploits of a CVE"),
    ("search exploits",          "cip search exploits 'edb_id: 43134' -o short # one Exploit-DB entry, for people"),
    ("search exploits",          "cip search exploits 'cve_id: CVE-2006-5911' --offset 20 # the next page"),
    ("search help",              "cip search help -o short # the filter reference, for people"),
    ("domain",                   "cip domain check example.com # known verdict, no scan"),
    ("domain",                   "cip domain full scan example.com --wait # scan and wait for it to finish"),
    ("domain",                   "cip domain full report <scan_id> # read the finished report"),
    ("domain",                   "cip domain lite scan example.com --wait # faster, smaller scan"),
    ("domain check",             "cip domain check example.com # known verdict, no scan"),
    ("domain check",             "cip domain check example.com https://example.org/login -o short # two targets, for people"),
    ("domain check",             "cip domain check -i domains.txt -S # domains from a file, one JSON line each"),
    ("domain full",              "cip domain full scan example.com --wait # scan and wait for it to finish"),
    ("domain full",              "cip domain full report <scan_id> # read the finished report"),
    ("domain full scan",         "cip domain full scan example.com --wait # scan and wait for it to finish"),
    ("domain full scan",         "cip domain full scan example.com --private # out of the public list, 20 credits"),
    ("domain full status",       "cip domain full status <scan_id> --wait --wait-timeout 10m # wait up to 10 minutes"),
    ("domain full report",       "cip domain full report <scan_id> -o yaml # the finished report as YAML"),
    ("domain lite",              "cip domain lite scan example.com --wait # scan and wait for it to finish"),
    ("domain lite",              "cip domain lite report <scan_id> # read the finished report"),
    ("domain lite scan",         "cip domain lite scan example.com --wait # scan and wait for it to finish"),
    ("domain lite status",       "cip domain lite status <scan_id> --wait --wait-timeout 10m # wait up to 10 minutes"),
    ("domain lite report",       "cip domain lite report <scan_id> -o yaml # the finished report as YAML"),
    ("auth",                     "cip auth login # log in with the browser"),
    ("auth login",               "cip auth login --no-browser # print the login URL instead of opening it"),
    ("auth login",               "cip auth login --with-key --name work # enter a key instead, named work"),
    ("auth status",              "cip auth status -o short # where the key comes from"),
    ("auth logout",              "cip auth logout --all # delete every stored key"),
    ("setup",                    "cip setup # choose Claude Code, Codex or both"),
    ("setup",                    "cip setup --agent claude,codex # both, without a question"),
    ("config",                   "cip config print # the settings in effect"),
    ("config print",             "cip config print > config-backup.yaml # save them to a file"),
    ("config get",               "cip config get cache.ttl # the value in effect"),
    ("config set",               "cip config set output-format short # -o short by default"),
    ("config unset",             "cip config unset output-format # back to the default"),
    ("config cache",             "cip config cache clear # delete the cached answers"),
    ("config cache clear",       "cip config cache clear # delete the cached answers"),
    ("config path",              "cip config path # where the settings, keys and templates are"),
    ("config auth",              "cip config auth list # the stored keys, masked"),
    ("config auth add",          "cip config auth add --name work # prompt for a key named work"),
    ("config auth add",          "cip config auth add --name ci --value-file key.txt --activate=false # from a file, kept inactive"),
    ("config auth list",         "cip config auth list # the stored keys, masked"),
    ("config auth activate",     "cip config auth activate work # use the key named work"),
    ("config auth delete",       "cip config auth delete work # delete the key named work"),
    ("config templates",         "cip config templates export # write the built-in templates to edit"),
    ("config templates export",  "cip config templates export ./templates # into a directory of your choice"),
    ("commands",                 "cip commands -o json # the table as JSON"),
    ("commands",                 "cip commands --jq '.[] | select(.write) | .command' # commands that write on the server"),
    ("version",                  "cip version # version, commit and build date"),
    ("update",                   "cip update # update to the latest version"),
    ("update",                   "cip update --check # is there a newer version, as JSON"),
    ("completion",               "cip completion bash # script for bash"),
    ("completion",               "cip completion powershell # script for PowerShell"),
    ("completion bash",          "source <(cip completion bash) # completion in this shell"),
    ("completion bash",          "cip completion bash > /etc/bash_completion.d/cip # in every new shell"),
    ("completion fish",          "cip completion fish | source # completion in this shell"),
    ("completion fish",          "cip completion fish > ~/.config/fish/completions/cip.fish # in every new shell"),
    ("completion powershell",    "cip completion powershell | Out-String | Invoke-Expression # completion in this shell"),
    ("completion zsh",           "source <(cip completion zsh) # completion in this shell"),
    ("completion zsh",           "cip completion zsh > \"${fpath[1]}/_cip\" # in every new shell"),
];

#[rustfmt::skip]
const CREDITS: &[(&str, &str)] = &[
    ("ip summary", "1 per IP"),
    ("ip info", "1 per IP"),
    ("ip report", "1 per IP"),
    ("ip vpn", "1 per IP"),
    ("ip hosting", "1 per IP"),
    ("ip malicious", "1 per IP"),
    ("ip suspicious", "1 per IP"),
    ("ip privacy-threat", "1 per IP"),
    ("ip safe-dns", "1 per IP"),
    ("search assets", "1 per returned record, up to 100 per page; -P -1 fetches up to 100 pages (10,000)"),
    ("search stats", "1"),
    ("search count", "1"),
    ("search exploits", "1 per returned exploit. Requires the Starter plan or higher"),
    ("domain check", "1 per domain"),
    ("domain full scan", "10, or 20 with --private (which requires the Starter plan or higher)"),
    ("domain full report", "1"),
    ("domain lite scan", "3"),
    ("domain lite report", "1"),
];

const EXIT_CODES: &str = "  0    success
  1    CIP or transport failure
  2    usage, input, key, settings or output problem
  3    unexpected response shape
  124  timeout
  130  interrupted";

const HOME_ABOUT: &str = "Access Criminal IP's threat intelligence from your terminal.
Investigate IP addresses and domains, search internet-facing assets,
and automate security workflows with scripts and AI agents.";

const HOME_COMMANDS: [(&str, &str); 11] = [
    ("ip", "Investigate IP addresses"),
    ("domain", "Investigate domains and URLs"),
    ("search", "Search internet-facing assets and exploits"),
    ("auth", "Manage authentication"),
    ("setup", "Install skills for Claude Code and Codex"),
    ("config", "Manage CLI configuration"),
    ("commands", "List commands and credit costs"),
    ("version", "Show version information"),
    ("update", "Update or view upgrade instructions"),
    ("completion", "Generate shell completion scripts"),
    ("help", "Show help for a command"),
];

const HOME_START: [(&str, &str); 4] = [
    ("cip auth login", "Log in to Criminal IP"),
    ("cip setup", "Install skills for AI agents"),
    ("cip ip summary 8.8.8.8", "Get an IP threat summary"),
    ("cip domain check example.com", "Check domain reputation"),
];

const ROOT_LONG: &str = r####"cip — Criminal IP CLI, the command-line client for Criminal IP.

Results go to stdout as JSON (or -o compact, yaml, tree, short, template, csv;
-f keeps chosen fields, --jq runs a jq filter); notices and retry logs go to
stderr, and a failure writes one JSON line there with reason, message and next.

Settings: flags > CIP_* environment variables > $CIP_DATA_DIR/config.yaml > defaults.
API key: --api-key > CIP_API_KEY > 'cip auth login' (OS keychain, or a file with mode 0600).
Most calls spend Criminal IP credits; 'cip commands' lists the cost of each."####;

const AUTH_LONG: &str = r####"The key is read from --api-key, then CIP_API_KEY, then the active key stored by
'cip auth login'. 'cip auth login' logs in with the browser and stores the
account's API key; --with-key stores a key from Criminal IP > My Information.

The secrets go to the Windows Credential Manager or the macOS keychain (service
'cip'); on Linux, when the keychain fails, or with CIP_CREDENTIAL_STORE=file they
stay in credentials.json (mode 0600) under $CIP_DATA_DIR, which always lists the
stored keys. Several named keys can be kept and switched with 'cip config auth'.

A key from a browser login is renewed by itself when CIP refuses it (the login
lasts 30 days from its last use); 'cip auth logout' revokes it."####;

const SETUP_LONG: &str = r####"Installs the Criminal IP skills that come with this cip in Claude Code and Codex,
as the plugin cip@criminalip. It asks which of the two to use and shows only the
ones on PATH. --agent installs without asking.

The plugin is unpacked to $CIP_DATA_DIR/plugin and added from there with
'claude plugin' and 'codex plugin'. Claude Code keeps reading that folder, so do
not delete it. After 'cip update', run cip setup again to update the skills; a tool
that already has this version is left alone.

Skills that came from another address are replaced only when you agree on a
terminal. With --agent, that tool is not changed and the command exits with 2."####;

const UPDATE_LONG: &str = r####"Reads the latest version from packages.criminalip.io and, when it is newer,
downloads it, compares its SHA-256 checksum and replaces cip.

Only a cip that the installer of the install guide put in place is replaced:
~/.local/bin/cip or ~/bin/cip, or %LOCALAPPDATA%\Programs\cip\cip.exe on
Windows. For a Linux package it prints the command to run, and for any other
place the install guide.

--check changes nothing and prints one JSON line with current, latest and
update_available; -o, -f and --jq change its shape. It reuses an answer up to a
day old."####;

const LOGIN_LONG: &str = r####"Opens the Criminal IP login page in the browser, waits up to 5 minutes for it to
come back to http://127.0.0.1:<port>/callback, and stores the account's API key
with the login's refresh token. --no-browser prints the URL instead (open it on
this machine: the answer comes back to this machine's 127.0.0.1).

The key is entered instead with --with-key (hidden prompt, or stdin when it is
not a terminal) or --api-key <key>. Without them, stdin that is not a terminal
is read first: a key there is stored as before, and stdin that ends empty (an
agent's or an IDE's) goes on to the browser login. --no-browser does not read it.

The key comes from https://search.criminalip.io, whatever the API base URL is."####;

const COMMANDS_LONG: &str = r####"Every command with what it costs in credits, whether it starts a scan on the
server ("write"), and when to use it."####;

const CONFIG_LONG: &str = r####"Settings live in $CIP_DATA_DIR/config.yaml (default: the OS config directory,
e.g. ~/.config/cip/config.yaml). Every key except templates.*.path can also be
set with a CIP_* environment variable; flags win over both. 'cip config print' shows the
effective values with the key names to use in the file.

'cip config set <key> <value>' writes one key, 'cip config unset <key>' removes
it, and 'cip config get <key>' prints the value in effect. set and unset rewrite
the file without its comments. The API key is not a config key: 'cip auth login'.

Answers of read commands are kept in $CIP_DATA_DIR/cache for cache.ttl (default
1h, CIP_CACHE_TTL, 0 turns it off); --no-cache calls CIP again, and
'cip config cache clear' deletes them. Scans and scan status are never cached."####;

const TEMPLATES_LONG: &str = r####"Templates are Jinja files. Built-in ones exist for ip, domain and search results;
'export' writes them to $CIP_DATA_DIR/templates/ so you can edit them, and edited
files are picked up automatically ('search assets -o short' is a fixed table, so
the search template needs -o template). A result's keys are variables ({{ ip }},
{{ summary.connection.hostname }}); _root is the whole result. Filters: red, blue,
orange, yellow, green, gray, bold, level (a threat score or verdict in its color),
json, and the Jinja ones (default, join, upper, lower, length)."####;

const DOMAIN_LONG: &str = r####"Domain flow: check (instant verdict) -> scan (write: CIP visits the site) -> status
-> report.

  full   phishing indicators, certificates, exposed files, tech stack
  lite   domain score, DNS and mapped IPs only, faster; always public

full and lite scans live in different id spaces: read an id from 'domain full scan'
with 'domain full status' and 'domain full report', and one from 'domain lite scan'
with the lite ones. The other group does not know the id: status answers not_found
and report answers found=false."####;

const DOMAIN_FULL_LONG: &str = r####"Full analysis: phishing indicators, certificates, mapped IPs, exposed files and
tech stack. scan (write) -> status -> report.
Ids from 'domain full scan' work only with 'domain full status' and 'domain full report'."####;

const DOMAIN_LITE_LONG: &str = r####"Lite analysis, faster: domain score, DNS and mapped IPs. Always public.
scan (write) -> status -> report.
Ids from 'domain lite scan' work only with 'domain lite status' and 'domain lite report'."####;

const DOMAIN_CHECK_LONG: &str = r####"Instant verdict from what CIP already knows, without scanning. Asks CIP's
domain list once. "classified" tells what the list said:

  registered      the list has a verdict (see "data.result")
  unknown         the list answered but CIP has no history
  unregistered    the list does not know the domain

"unregistered" is NOT a safe verdict. It only means the name is not on the list.
Several domains (space or comma separated; a URL keeps its own commas), --input-file
and -S streaming are accepted. More than 100 ask first; --yes looks them up
without asking."####;

const DOMAIN_REPORT_LONG: &str = r####"Result of a completed scan: CONTENTS.
A missing report returns found=false rather than an error; check 'status' in the
same group first."####;

const DOMAIN_FULL_SCAN_LONG: &str = r####"Changes external state: CIP connects to the website and creates a new full
report, listed publicly unless --private. Before calling it, run 'domain check'
(instant verdict)."####;

const DOMAIN_LITE_SCAN_LONG: &str = r####"Changes external state: CIP connects to the website and creates a new lite
report (domain score, DNS and mapped IPs only, faster than full). Always public.
Before calling it, run 'domain check' (instant verdict)."####;

const SCAN_LONG_END: &str = r####"Scans are asynchronous. The output gives scan_id; poll 'domain GROUP status' until
state is "done", then read 'domain GROUP report'.
Never retried: a retry would start a second scan.

--wait starts the scan, then polls its status every 5 seconds like
'domain GROUP status --wait' and prints the same status object. The polls cost 0
credits; the report is not fetched. If the wait times out (exit 124) or is
cancelled (exit 130), the error keeps the scan_id and names
'cip domain GROUP status <scan_id> --wait' to resume."####;

const DOMAIN_STATUS_LONG: &str = r####"Progress of a scan started with 'scan' in the same group. "state" is one of:
done, in_progress, not_started, failed, no_website, not_found.

not_found is not an error: right after the scan the id may not be visible
yet, and a typo or someone else's id lands here too. Polling is free.

--wait polls every 5 seconds until the state is final (done, failed, no_website)
or --wait-timeout passes (exit 124). An id that is not_found in every check of the
first minute ends the wait with that state (exit 0)."####;

const IP_LONG: &str = r####"Look up one or many public IPv4 addresses. Every subcommand accepts several
IPs (space or comma separated), --input-file/-i (one per line, - for stdin),
defanged forms such as 8[.]8[.]8[.]8, and streams with -S. IPv6 and private/reserved
ranges are rejected before any call. More than 100 IPs ask first; --yes looks them
up without asking."####;

const IP_INFO_LONG: &str = r####"Who owns the IP and where it is. ISP, organization, ASN, country, region,
city, coordinates and postal code. No threat verdict; use 'ip summary' for that."####;

const IP_REPORT_LONG: &str = r####"Everything 'ip summary' only counted, as lists: each open port with product,
version and vulnerability flag, detected CVEs with scores, connected domains,
whois and abuse history. Responses can reach 180 KB.

Each section lists at most 20 records; --full sends full=true and lists every
record, which can be several MB. An answer over 32 MB is refused. Without --full,
-o short writes 20+ for a count of 20 and ends a list of 20 with ..., because
there may be more."####;

const IP_SUMMARY_LONG: &str = r####"Start here for any IP. One call returns the inbound/outbound threat level,
malicious flag, open TCP/UDP ports with vulnerability flags, detection flags
(VPN, Tor, proxy, hosting, mobile, CDN, scanner) and security counters.

Need owner and location only: 'ip info'. Need full port/CVE/domain lists: 'ip report'.
Need yes/no on one property: 'ip vpn', 'ip hosting', 'ip malicious' (with the
associated hacking groups), 'ip suspicious', 'ip privacy-threat', 'ip safe-dns'."####;

const SEARCH_LONG: &str = r####"Find many hosts that match a filter query such as 'country: kr port: 3389'.
Run 'cip search help' for the filter list and examples (no network call).

Wrong filters are NOT reported as errors. CIP returns zero results silently.
If a result is empty, check "groups" in the output of 'search stats' or 'search
assets': how CIP read the query, as filters and free-text keywords."####;

const SEARCH_ASSETS_LONG: &str = r####"Host list for a filter query, 100 records per page. A broad query fills every
page, so narrow the query, or run 'search stats' first for the total and
distributions.

  --page/-p        first CIP page to fetch (1-based)
  --max-pages/-P   how many pages to fetch from there; -1 = all (up to 100). More
                   than one page asks first and names the most credits it can cost.
  --yes            fetch more than one page without asking
  --fields/-f      keep only these dot-paths in each record, e.g. ip_address,open_port_no
  -S               stream each record as NDJSON as pages arrive"####;

const SEARCH_STATS_LONG: &str = r####"How many hosts match and where they are, without listing them. Distribution by
country, port, product, service, AS name and favicon hash. Always start here
before a listing."####;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn run(words: &[&str]) -> Parse {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        parse(&words)
    }

    fn leaf(words: &[&str]) -> Line {
        match run(words) {
            Parse::Run(line) => *line,
            Parse::Help(text) => panic!("{words:?}: {text}"),
            Parse::Home(_) => panic!("{words:?}: no command"),
            Parse::Usage(fail) => panic!("{words:?}: {}", fail.message),
        }
    }

    /// The arguments of the command the words name.
    macro_rules! args {
        ($words:expr, $command:pat => $args:expr) => {
            match leaf($words).command {
                $command => $args,
                _ => panic!("{:?} is another command", $words),
            }
        };
    }

    fn ip(words: &[&str]) -> IpArgs {
        let CipCommand::Ip(command) = leaf(words).command else {
            panic!("{words:?} is another command");
        };
        match command {
            IpCommand::Report(args) => args.ip,
            IpCommand::Summary(args)
            | IpCommand::Info(args)
            | IpCommand::Vpn(args)
            | IpCommand::Hosting(args)
            | IpCommand::Malicious(args)
            | IpCommand::Suspicious(args)
            | IpCommand::PrivacyThreat(args)
            | IpCommand::SafeDns(args) => args,
        }
    }

    fn usage(words: &[&str]) -> String {
        match run(words) {
            Parse::Usage(fail) => fail.message,
            _ => panic!("{words:?} parsed"),
        }
    }

    #[test]
    fn the_suggested_line_is_safe_to_paste() {
        let next =
            |target: &str| help_command(&command(), &["domain", "scan", target].map(String::from));
        assert_eq!(next("example.com"), "cip domain full scan example.com");
        assert_eq!(
            next("https://a.example/x?a=1&b=$(id)"),
            "cip domain full scan 'https://a.example/x?a=1&b=$(id)'"
        );
        for target in ["x';id;'", "x\u{2019};id", "x\nid"] {
            assert_eq!(next(target), "cip domain full scan --help", "{target:?}");
        }
    }

    #[test]
    fn the_tree_is_consistent() {
        command().debug_assert();
    }

    fn leaves(cmd: &Command, path: &str, out: &mut Vec<String>) {
        for sub in cmd.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            let path = format!("{path} {}", sub.get_name())
                .trim_start()
                .to_string();
            if sub.has_subcommands() {
                // clap's own `help`; `search help` is a command of cip.
                if sub.get_name() != "help" {
                    leaves(sub, &path, out);
                }
            } else {
                out.push(path);
            }
        }
    }

    /// `cip commands` is what an agent reads before it spends credits.
    #[test]
    fn the_command_table_and_the_help_name_the_same_commands_and_costs() {
        let mut all = Vec::new();
        leaves(&command(), "", &mut all);
        let within = |leaf: &str, path: &str| {
            leaf == path || leaf.strip_prefix(path).is_some_and(|r| r.starts_with(' '))
        };
        let mut rows = Vec::new();
        let table = crate::commands::table();
        for row in table.as_array().unwrap() {
            let words: Vec<&str> = row["command"].as_str().unwrap()["cip ".len()..]
                .split(' ')
                .take_while(|word| !word.starts_with(['<', '[', '|']))
                .collect();
            let (last, group) = words.split_last().unwrap();
            for name in last.split('|') {
                let path = [group, &[name]].concat().join(" ");
                assert!(all.iter().any(|leaf| within(leaf, &path)), "{path}");
                rows.push((path, row["credit"].as_str().unwrap()));
            }
        }
        for leaf in &all {
            let mut costs = rows
                .iter()
                .filter(|(path, _)| within(leaf, path))
                .peekable();
            assert!(costs.peek().is_some(), "cip commands lacks {leaf}");
            let help = CREDITS.iter().find(|(path, _)| path == leaf);
            for (_, cost) in costs {
                let first = cost.split(' ').next().unwrap();
                assert_eq!(first != "0", help.is_some(), "{leaf}");
                if let Some((_, text)) = help
                    && first.parse::<u32>().is_ok()
                {
                    let mut numbers = text.split(|c: char| !c.is_ascii_digit());
                    assert!(numbers.any(|n| n == first), "{leaf}: {cost} and {text}");
                }
            }
        }
        for (path, _) in CREDITS {
            assert!(all.iter().any(|leaf| leaf == path), "{path}");
        }
        let writes: Vec<(&str, &str)> = table
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["write"] == true)
            .map(|row| {
                let cost = row["credit"].as_str().unwrap().split(' ').next().unwrap();
                (row["command"].as_str().unwrap(), cost)
            })
            .collect();
        assert_eq!(
            writes,
            [
                ("cip domain full scan <domain> [--public] [--wait]", "10"),
                ("cip domain full scan <domain> --private [--wait]", "20"),
                ("cip domain lite scan <domain> [--wait]", "3"),
            ]
        );
    }

    #[test]
    fn a_flag_value_is_not_taken_for_a_command() {
        let help = |line: &str| {
            let words: Vec<String> = line.split(' ').map(String::from).collect();
            help_command(&command(), &words)
        };
        assert_eq!(help("-f ip search assets x"), "cip search assets --help");
        assert_eq!(
            help("--fields ip search assets x"),
            "cip search assets --help"
        );
        assert_eq!(help("--fields=ip ip vpn x"), "cip ip vpn --help");
        assert_eq!(help("-O ip search bogus"), "cip search --help");
        let query = help("search assets domain scan");
        assert_eq!(query, "cip search assets --help");
        assert_eq!(
            help("-o json domain scan x"),
            "cip -o json domain full scan x"
        );
        assert_eq!(help("--output-format ip search x"), "cip search --help");
    }

    #[test]
    fn names_aliases_and_positionals() {
        assert_eq!(leaf(&["config", "auth", "add"]).path, "config auth add");
        let args = ip(&["ip", "summary", "1.1.1.1", "-i", "-", "8.8.8.8"]);
        assert_eq!(args.ips, ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(args.input_file.as_deref(), Some("-"));
        assert!(ip(&["ip", "summary"]).ips.is_empty());
    }

    #[test]
    fn global_flags_before_and_after_the_command() {
        let lines: [&[&str]; 6] = [
            &["-q", "-O", "yaml", "ip", "summary"],
            &["-q", "-o", "yaml", "ip", "summary"],
            &["ip", "summary", "-qOyaml"],
            &["ip", "summary", "-qoyaml"],
            &["ip", "-q", "summary", "--output-format=yaml"],
            &["ip", "-q", "summary", "--output", "yaml"],
        ];
        for words in lines {
            let flags = leaf(words).flags;
            assert_eq!(flags.quiet, Some(true), "{words:?}");
            assert_eq!(flags.output.as_deref(), Some("yaml"), "{words:?}");
            assert_eq!(flags.debug, None);
        }
        let flags = leaf(&["-S", "--quiet=false", "version"]).flags;
        assert_eq!((flags.streaming, flags.quiet), (Some(true), Some(false)));
    }

    #[test]
    fn typed_values() {
        let line = leaf(&[
            "search",
            "assets",
            "q",
            "-f",
            "ip_address,port",
            "-f",
            "title",
        ]);
        assert_eq!(line.flags.fields, ["ip_address", "port", "title"]);
        let given = args!(
            &["search", "assets", "q", "-P", "-1", "-p", "3"],
            CipCommand::Search(SearchCommand::Assets(args)) => args);
        assert_eq!((given.max_pages, given.page), (Some(-1), 3));
        let plain = args!(
            &["search", "assets", "q"],
            CipCommand::Search(SearchCommand::Assets(args)) => args);
        assert_eq!((plain.max_pages, plain.page), (None, 1));
        let scan = |words: &[&str]| match leaf(words).command {
            CipCommand::Domain(DomainCommand::Full(FullCommand::Scan(args))) => args.scan.wait(),
            CipCommand::Domain(DomainCommand::Lite(LiteCommand::Scan(args))) => args.wait(),
            CipCommand::Domain(
                DomainCommand::Full(FullCommand::Status(args))
                | DomainCommand::Lite(LiteCommand::Status(args)),
            ) => args.wait(),
            _ => panic!("{words:?} is another command"),
        };
        for st in ["full", "lite"] {
            for command in ["status", "scan"] {
                let words = ["domain", st, command, "x", "-w", "--wait-timeout", "1m"];
                assert_eq!(scan(&words[..4]), None);
                assert_eq!(scan(&words[..5]), Some(Duration::from_secs(30 * 60)));
                assert_eq!(scan(&words), Some(Duration::from_secs(60)));
            }
        }
        for (text, ms) in [("30s", 30_000), ("1ms", 1), ("1m30s", 90_000)] {
            let flags = leaf(&["--timeout-http", text, "version"]).flags;
            assert_eq!(flags.timeout_http, Some(Duration::from_millis(ms)));
        }
        let activate = |words: &[&str]| {
            args!(
                words,
                CipCommand::Config(ConfigCommand::Auth(KeysCommand::Add(args))) => args)
            .activate
        };
        assert_eq!(activate(&["config", "auth", "add"]), None);
        let off = ["config", "auth", "add", "--activate=false"];
        assert_eq!(activate(&off), Some(false));
    }

    #[test]
    fn output_flags_are_global() {
        for words in [
            &["commands", "-f", "command,credit", "--jq", ".[0]", "--json"][..],
            &["-f", "command,credit", "--jq", ".[0]", "--json", "commands"],
            &[
                "ip",
                "vpn",
                "1.1.1.1",
                "-f",
                "command",
                "-f",
                "credit",
                "--jq=.[0]",
                "--json",
            ],
        ] {
            let flags = leaf(words).flags;
            assert_eq!(flags.fields, ["command", "credit"], "{words:?}");
            assert_eq!(flags.jq.as_deref(), Some(".[0]"), "{words:?}");
            assert_eq!((flags.json, flags.csv), (Some(true), None), "{words:?}");
        }
        let flags = leaf(&["search", "exploits", "q", "--csv"]).flags;
        assert_eq!(flags.csv, Some(true));
    }

    #[test]
    fn dash_v_is_the_version_command_at_the_root_only() {
        for words in [
            &["-v"][..],
            &["--version"],
            &["-v", "-o", "json"],
            &["-o", "json", "-v"],
        ] {
            let line = leaf(words);
            assert_eq!(line.path, "version", "{words:?}");
            assert!(matches!(line.command, CipCommand::Version), "{words:?}");
        }
        let flags = leaf(&["-v", "-o", "json"]).flags;
        assert_eq!(flags.output.as_deref(), Some("json"));
        let Parse::Usage(fail) = run(&["-v", "ip", "vpn", "1.1.1.1"]) else {
            panic!("cip -v ip vpn parsed");
        };
        assert_eq!(fail.reason.code(), 2);
        assert!(fail.message.contains("ip vpn"), "{}", fail.message);
        for words in [&["ip", "vpn", "1.1.1.1", "-v"][..], &["version", "-v"]] {
            assert!(usage(words).contains("'-v'"), "{words:?}");
        }
    }

    #[test]
    fn help_names_the_output_flags_and_their_aliases() {
        let Parse::Help(root) = run(&["--help"]) else {
            panic!("no help");
        };
        let root = root.to_string();
        assert!(root.contains("-v, --version"), "{root}");
        assert!(root.contains("[aliases: -O, --output-format]"), "{root}");
        for flag in [
            "-o, --output <FORMAT>",
            "--json",
            "--csv",
            "-f, --fields",
            "--jq <FILTER>",
        ] {
            assert!(root.contains(flag), "{flag}: {root}");
        }
        let Parse::Help(ip) = run(&["ip", "vpn", "--help"]) else {
            panic!("no help");
        };
        let ip = ip.to_string();
        assert!(!ip.contains("--version"), "{ip}");
        assert!(ip.contains("-o, --output <FORMAT>"), "{ip}");
        let script = completion(Shell::Bash);
        for word in ["--version", "--output", "--output-format", "--jq", "--csv"] {
            assert!(script.contains(word), "{word}");
        }
    }

    fn help(words: &[&str]) -> StyledStr {
        match run(words) {
            Parse::Help(help) => help,
            _ => panic!("{words:?}: no help"),
        }
    }

    #[test]
    fn a_group_alone_shows_its_help_screen() {
        assert_eq!(
            help(&["ip"]).to_string(),
            help(&["ip", "--help"]).to_string()
        );
    }

    #[test]
    fn cip_alone_lists_every_command_on_a_short_screen() {
        assert!(matches!(run(&[]), Parse::Home(_)));
        assert!(matches!(run(&["--no-color"]), Parse::Home(_)));
        let mut listed: Vec<_> = HOME_COMMANDS.iter().map(|(name, _)| *name).collect();
        let root = command();
        let mut found: Vec<_> = root.get_subcommands().map(Command::get_name).collect();
        listed.sort_unstable();
        found.sort_unstable();
        assert_eq!(listed, found);
        for (line, _) in HOME_START {
            let words: Vec<_> = line.split(' ').skip(1).collect();
            assert!(matches!(run(&words), Parse::Run(_)), "{line}");
        }
        let text = home().to_string();
        assert!(!text.contains('\u{1b}'));
        assert!(
            text.lines().all(|line| line.chars().count() <= 80),
            "{text}"
        );
    }

    #[test]
    fn only_the_first_screen_is_blue() {
        assert!(home().ansi().to_string().contains("94m"));
        for words in [&["--help"][..], &["-h"]] {
            assert!(help(words).ansi().to_string().contains("94m"), "{words:?}");
        }
        for words in [&["ip"][..], &["ip", "vpn", "--help"], &["help", "ip"]] {
            let text = help(words).ansi().to_string();
            assert!(
                !text.contains("94m") && text.contains("4m"),
                "{words:?}: {text}"
            );
        }
    }

    #[test]
    fn global_flags_have_their_own_heading_and_unused_ones_are_hidden() {
        let vpn = help(&["ip", "vpn", "--help"]).to_string();
        let (own, global) = vpn.split_once("\nGlobal Options:\n").unwrap();
        assert!(
            own.contains("--input-file") && !own.contains("--jq"),
            "{vpn}"
        );
        assert!(
            global.contains("--jq") && global.contains("--api-key"),
            "{vpn}"
        );
        let one_line = |l: &str| l.contains("--output <FORMAT>") && l.contains("json | compact");
        assert!(vpn.lines().any(one_line), "{vpn}");
        let bash = help(&["completion", "bash", "--help"]).to_string();
        assert!(!bash.contains("--jq") && bash.contains("--quiet"), "{bash}");
        let flags = leaf(&["completion", "bash", "--jq", "."]).flags;
        assert_eq!(flags.jq.as_deref(), Some("."));
        let root = command();
        for name in UNUSED_FLAGS.iter().flat_map(|(_, flags)| *flags) {
            let known = root.get_arguments().any(|arg| arg.get_long() == Some(name));
            assert!(known, "--{name} is hidden but does not exist");
        }
        let print = help(&["config", "print", "--help"]).to_string();
        assert!(
            !print.contains("--output") && print.contains("--timeout-http"),
            "{print}"
        );
    }

    fn paths(cmd: &Command, path: &str, found: &mut Vec<String>) {
        for sub in cmd
            .get_subcommands()
            .filter(|c| c.get_name() != "help" || path == "search")
        {
            let sub_path = format!("{path} {}", sub.get_name())
                .trim_start()
                .to_string();
            found.push(sub_path.clone());
            paths(sub, &sub_path, found);
        }
    }

    fn shell_words(line: &str) -> Vec<String> {
        let mut words = vec![String::new()];
        let mut quoted = false;
        for c in line.chars() {
            match c {
                '\'' => quoted = !quoted,
                ' ' if !quoted => words.push(String::new()),
                c => words.last_mut().unwrap().push(c),
            }
        }
        words.retain(|w| !w.is_empty());
        words
    }

    #[test]
    fn every_command_ends_its_help_with_examples() {
        let mut found = Vec::new();
        paths(&command(), "", &mut found);
        let mut listed: Vec<&str> = EXAMPLES.iter().map(|(path, _)| *path).collect();
        listed.dedup();
        assert_eq!(listed.remove(0), "");
        assert_eq!(found, listed);
        for path in &found {
            let mut words: Vec<&str> = path.split(' ').collect();
            words.push("--help");
            let Parse::Help(help) = run(&words) else {
                panic!("{path}: no help");
            };
            assert!(
                help.to_string().contains("\nExamples:\n  "),
                "{path}: {help}"
            );
        }
        let Parse::Help(root) = run(&["--help"]) else {
            panic!("no help");
        };
        let root = root.to_string();
        assert!(root.contains("\nExamples:\n  cip "), "{root}");
        assert!(root.contains("\nExit codes:\n  0    success\n"), "{root}");
        assert!(
            root.ends_with("as \\\", e.g. --jq '.[] | \\\"\\(.ip) \\(.ip_scoring.inbound)\\\"'\n"),
            "{root}"
        );
    }

    #[test]
    fn every_example_is_a_command_line_cip_runs() {
        for (path, example) in EXAMPLES {
            let Some((line, what)) = example.split_once(" # ") else {
                panic!("{path}: {example} does not say what it shows");
            };
            assert!(!what.trim().is_empty(), "{example}");
            let line = line.replace("<scan_id>", "1");
            let command = line.split(['|', '>']).next().unwrap_or_default();
            let command = command
                .trim()
                .trim_start_matches("source <(")
                .trim_end_matches(')');
            let words = shell_words(command);
            assert_eq!(words[0], "cip", "{example}");
            let names = words[1..].join(" ");
            let runs_its_command =
                names.starts_with(path) || (*path == "version" && names.starts_with("-v"));
            assert!(runs_its_command, "{example}");
            if let Parse::Usage(fail) =
                run(&words[1..].iter().map(String::as_str).collect::<Vec<_>>())
            {
                panic!("{example}: {}", fail.message);
            }
        }
    }

    #[test]
    fn ip_lookups_take_several_ips() {
        for name in [
            "vpn",
            "hosting",
            "malicious",
            "suspicious",
            "privacy-threat",
            "safe-dns",
        ] {
            let words = ["ip", name, "1.1.1.1", "8.8.8.8,9.9.9.9", "-S", "-i", "-"];
            let args = ip(&words);
            assert_eq!(args.ips, ["1.1.1.1", "8.8.8.8,9.9.9.9"]);
            assert_eq!(args.input_file.as_deref(), Some("-"));
            assert_eq!(leaf(&words).flags.streaming, Some(true));
        }
        let full =
            |words: &[&str]| args!(words, CipCommand::Ip(IpCommand::Report(args)) => args).full;
        assert_eq!(full(&["ip", "report", "1.1.1.1", "--full"]), Some(true));
        assert_eq!(full(&["ip", "report", "1.1.1.1"]), None);
        assert!(usage(&["ip", "vpn", "1.1.1.1", "--full"]).contains("--full"));
    }

    #[test]
    fn search_count_and_exploits() {
        let count = args!(
            &["search", "count", "port: 80"],
            CipCommand::Search(SearchCommand::Count(args)) => args);
        assert_eq!(count.query, "port: 80");
        let exploits = |words: &[&str]| args!(words, CipCommand::Search(SearchCommand::Exploits(args)) => args);
        assert_eq!(exploits(&["search", "exploits", "q"]).offset, 0);
        let next = exploits(&["search", "exploits", "CVE-2014-0160", "--offset", "40"]);
        assert_eq!((next.query.as_str(), next.offset), ("CVE-2014-0160", 40));
        assert!(usage(&["search", "exploits", "q", "--offset", "-1"]).contains("-1"));
    }

    #[test]
    fn domain_scans_are_grouped_by_depth() {
        for st in ["full", "lite"] {
            for command in ["scan", "status", "report"] {
                let words = ["domain", st, command, "x"];
                assert_eq!(leaf(&words).path, words[..3].join(" "));
            }
        }
        let private = |flags: &[&str]| {
            args!(
                &[&["domain", "full", "scan", "example.com"], flags].concat(),
                CipCommand::Domain(DomainCommand::Full(FullCommand::Scan(args))) => args)
            .private
        };
        assert_eq!(private(&[]), None);
        assert_eq!(private(&["--public"]), None);
        assert_eq!(private(&["--private"]), Some(true));
    }

    #[test]
    fn config_keys_and_the_cache() {
        let set = args!(
            &["config", "set", "search.max-pages", "-1"],
            CipCommand::Config(ConfigCommand::Set(args)) => args);
        assert_eq!(set.pair(), ("search.max-pages", "-1"));
        let get = args!(
            &["config", "get", "cache.ttl"],
            CipCommand::Config(ConfigCommand::Get(args)) => args);
        assert_eq!(get.key, "cache.ttl");
        assert_eq!(
            leaf(&["config", "cache", "clear"]).path,
            "config cache clear"
        );
        assert!(usage(&["config", "set", "quiet"]).contains("<VALUE>"));
        let flags = leaf(&["ip", "vpn", "1.1.1.1", "--no-cache"]).flags;
        assert_eq!(flags.no_cache, Some(true));
    }

    #[test]
    fn usage_errors() {
        assert!(usage(&["ip", "summary", "--bogus"]).contains("--bogus"));
        assert!(usage(&["domain", "lite", "status"]).contains("<SCAN_ID>"));
        assert!(usage(&["domain", "full", "status", "a", "b"]).contains("'b'"));
        assert!(usage(&["bogus"]).contains("bogus"));
        assert!(usage(&["version", "x"]).contains("'x'"));
        assert!(usage(&["--timeout-http", "1x", "version"]).contains("1x"));
    }

    #[test]
    fn usage_errors_are_one_line_with_the_help_to_read() {
        for (words, next) in [
            (
                &["ip", "summary", "--bogus"][..],
                "cip ip summary --help; if it is still missing, ask the user to run: cip update",
            ),
            (
                &["domain", "full", "status", "a", "b"],
                "cip domain full status --help",
            ),
            (
                &["-q", "domain", "full", "status"],
                "cip domain full status --help",
            ),
            (
                &["ip", "pivot", "1.1.1.1"],
                "cip ip --help; if it is still missing, ask the user to run: cip update",
            ),
            (
                &["bogus"],
                "cip --help; if it is still missing, ask the user to run: cip update",
            ),
            (
                &["domain", "scan", "example.com", "--private"],
                "cip domain full scan example.com --private",
            ),
        ] {
            let Parse::Usage(fail) = run(words) else {
                panic!("{words:?} parsed");
            };
            assert!(!fail.message.contains('\n'), "{}", fail.message);
            assert!(!fail.message.starts_with("error:"), "{}", fail.message);
            assert!(!fail.message.contains("Usage:"), "{}", fail.message);
            assert_eq!(fail.next.as_deref(), Some(next));
        }
    }

    #[test]
    fn text_that_is_no_subcommand_is_a_usage_error() {
        let groups: [(&[&str], &[&str]); 5] = [
            (&["auth"], &[]),
            (&["ip"], &["1.1.1.1,8.8.8.8", "-O", "short"]),
            (
                &["search"],
                &["country: kr port: 3389", "-P", "1", "-f", "ip_address"],
            ),
            (&["domain"], &["example.com"]),
            (&["domain", "full"], &["68412108", "--wait"]),
        ];
        let texts = [
            "",
            "a\u{a0}b",
            "e\u{301}",
            "héllo wörld",
            "ılık ırmak",
            "İstanbul",
            "straße",
            "日本語",
            "👍🏽 thumbs",
            "👨\u{200d}👩\u{200d}👧 family",
        ];
        for (group, rest) in groups {
            for text in texts {
                let words = [group, &[text], rest].concat();
                let Parse::Usage(fail) = run(&words) else {
                    panic!("{words:?} parsed");
                };
                let tip = match (group, text) {
                    (["auth"], "İstanbul") => "; tip: a similar subcommand exists: 'status'",
                    (["search"], "straße") => "; tip: a similar subcommand exists: 'stats'",
                    (["domain", "full"], "İstanbul") => {
                        "; tip: some similar subcommands exist: 'scan', 'status'"
                    }
                    _ => "",
                };
                assert_eq!(fail.reason, Reason::Usage, "{words:?}");
                assert_eq!(
                    fail.message,
                    format!("unrecognized subcommand '{text}'{tip}"),
                    "{words:?}"
                );
                assert_eq!(
                    fail.next,
                    Some(format!(
                        "cip {} --help; if it is still missing, ask the user to run: cip update",
                        group.join(" ")
                    )),
                    "{words:?}"
                );
            }
        }
    }

    #[test]
    fn a_negative_scan_id_is_a_usage_error() {
        for (id, flag) in [("-7", "-7"), ("-1", "-1"), ("-9223372036854775808", "-9")] {
            for words in [
                &["domain", "full", "status", id, "--wait"][..],
                &["domain", "full", "report", id],
            ] {
                let Parse::Usage(fail) = run(words) else {
                    panic!("{words:?} parsed");
                };
                assert_eq!(fail.reason, Reason::Usage, "{words:?}");
                assert_eq!(
                    fail.message,
                    format!(
                        "unexpected argument '{flag}' found; tip: to pass '{flag}' as a value, use '-- {flag}'"
                    ),
                    "{words:?}"
                );
                assert_eq!(
                    fail.next,
                    Some(format!(
                        "cip domain full {} --help; if it is still missing, ask the user to run: cip update",
                        words[2]
                    )),
                    "{words:?}"
                );
            }
        }
    }

    #[test]
    fn removed_commands_are_usage_errors() {
        let lines: [&[&str]; 19] = [
            &["view", "1.1.1.1"],
            &["credits"],
            &["me"],
            &["aggregate", "q", "port"],
            &["auth", "verify"],
            &["ip", "pivot", "1.1.1.1"],
            &["ip", "hacking-group", "1.1.1.1"],
            &["ip", "check", "1.1.1.1"],
            &["ip", "check", "--checks", "vpn", "1.1.1.1"],
            &["search", "banners", "q"],
            &["search", "assets", "q", "--count"],
            &["domain", "reports"],
            &["domain", "reports", "example.com", "-s", "lite"],
            &["domain", "scan", "example.com"],
            &["domain", "status", "1"],
            &["domain", "report", "1"],
            &["domain", "full", "status", "1", "-t", "lite"],
            &[
                "domain",
                "full",
                "scan",
                "example.com",
                "--public",
                "--private",
            ],
            &["domain", "lite", "scan", "example.com", "--private"],
        ];
        for words in lines {
            usage(words);
        }
    }

    #[test]
    fn the_value_of_grouped_short_flags_is_not_a_command() {
        let key = "testkey-0123456789abcdef";
        for flags in [&["-qo", "ip"][..], &["-o", "ip"], &["-qoip"]] {
            let Parse::Usage(fail) = run(&[flags, &["auth", "login", key]].concat()) else {
                panic!("{flags:?} parsed");
            };
            assert!(!fail.message.contains(key), "{flags:?}: {}", fail.message);
        }
        let Parse::Usage(fail) = run(&["-qf", "ip", "search", "assets", "--bogus"]) else {
            panic!("parsed");
        };
        assert!(fail.next.unwrap().starts_with("cip search assets --help"));
    }

    #[test]
    fn help_goes_to_stdout() {
        assert!(matches!(run(&["ip"]), Parse::Help(_)));
        assert!(matches!(run(&["ip", "summary", "-h"]), Parse::Help(_)));
        assert!(matches!(run(&["help", "ip"]), Parse::Help(_)));
        // `search help` is a command of its own, not the help of `search`.
        assert!(matches!(
            leaf(&["search", "help"]).command,
            CipCommand::Search(SearchCommand::Help)
        ));
    }

    #[test]
    fn completion_scripts() {
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            assert!(completion(shell).contains("summary"), "{shell}");
        }
    }
}
