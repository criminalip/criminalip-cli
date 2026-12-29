//! The commands and their flags. Names, aliases and value names are a public contract.

use std::time::Duration;

use clap::builder::BoolishValueParser;
use clap::{Arg, ArgAction, Args, Parser, Subcommand, value_parser};
use clap_complete::Shell;

use super::super::settings::parse_duration;
use super::super::setup::Tool;
use super::*;

/// For `#[arg(switch())]`: a flag that also takes `=BOOL`, so a script can turn off what a setting
/// turned on. None is a flag that was not given.
trait Switch {
    fn switch(self) -> Arg;
}

impl Switch for Arg {
    fn switch(self) -> Arg {
        self.action(ArgAction::Set)
            .num_args(0..=1)
            .require_equals(true)
            .default_missing_value("true")
            .hide_possible_values(true)
            .value_name("BOOL")
            .value_parser(BoolishValueParser::new())
    }
}

#[derive(Parser)]
#[command(
    name = "cip",
    about = "Criminal IP CLI",
    long_about = ROOT_LONG,
    override_usage = "cip [OPTIONS] <COMMAND>"
)]
pub struct Cli {
    #[command(flatten)]
    pub version: VersionFlag,
    #[command(flatten, next_help_heading = "Global Options")]
    pub global: GlobalArgs,
    #[command(subcommand)]
    pub command: Option<CipCommand>,
}

#[derive(Args)]
pub struct VersionFlag {
    /// print version information, as 'cip version' does
    #[arg(short = 'v', long = "version")]
    pub given: bool,
}

#[derive(Args, Default)]
pub struct GlobalArgs {
    /// API key for this call only (visible in process lists; prefer CIP_API_KEY or 'cip auth login')
    #[arg(long, value_name = "KEY", global = true)]
    pub api_key: Option<String>,
    /// API base URL (default $CIP_BASE_URL or https://api.criminalip.io)
    #[arg(long, value_name = "URL", global = true)]
    pub base_url: Option<String>,
    /// same as -o csv
    #[arg(long, switch(), global = true)]
    pub csv: Option<bool>,
    /// log every request and response to stderr; do not truncate errors
    #[arg(long, switch(), global = true)]
    pub debug: Option<bool>,
    /// keep only these dot paths in each record, e.g. ip,score.inbound (a name on a list applies to each element)
    #[arg(short, long, value_name = "LIST", value_delimiter = ',', global = true)]
    pub fields: Vec<String>,
    /// jq filter on the result, e.g. --jq '.[].ip'; strings print without quotes (PowerShell 5.1: write " inside the filter as \")
    #[arg(long, value_name = "FILTER", global = true)]
    pub jq: Option<String>,
    /// same as -o json
    #[arg(long, switch(), global = true)]
    pub json: Option<bool>,
    /// call CIP instead of answering from the cache (the answer is still stored)
    #[arg(long, switch(), global = true)]
    pub no_cache: Option<bool>,
    /// disable ANSI colors (also NO_COLOR)
    #[arg(long, switch(), global = true)]
    pub no_color: Option<bool>,
    /// disable the progress spinner
    #[arg(long, switch(), global = true)]
    pub no_spinner: Option<bool>,
    /// json | compact | yaml | tree | short | template | csv (default json)
    #[arg(
        short,
        long,
        value_name = "FORMAT",
        visible_short_alias = 'O',
        visible_alias = "output-format",
        global = true
    )]
    pub output: Option<String>,
    /// suppress notices, retry logs and the spinner
    #[arg(short, long, switch(), global = true)]
    pub quiet: Option<bool>,
    /// stream results as NDJSON as they arrive (multi-asset and multi-page commands)
    #[arg(short = 'S', long, switch(), global = true)]
    pub streaming: Option<bool>,
    /// template file for -o template (default: configured or built-in per entity)
    #[arg(long, value_name = "FILE", global = true)]
    pub template: Option<String>,
    /// budget per call including retries, e.g. 65s (default 65s)
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, global = true)]
    pub timeout_http: Option<Duration>,
}

#[derive(Subcommand)]
pub enum CipCommand {
    /// Investigate IP addresses (start with 'ip summary')
    #[command(subcommand, long_about = IP_LONG)]
    Ip(IpCommand),
    /// Find hosts by filter query (start with 'search stats')
    #[command(subcommand, long_about = SEARCH_LONG, disable_help_subcommand = true)]
    Search(SearchCommand),
    /// Investigate domains and URLs (start with 'domain check')
    #[command(subcommand, long_about = DOMAIN_LONG)]
    Domain(DomainCommand),
    /// Log in, inspect or remove the stored API key
    #[command(subcommand, long_about = AUTH_LONG)]
    Auth(AuthCommand),
    /// Install the Criminal IP skills in Claude Code and Codex
    #[command(long_about = SETUP_LONG)]
    Setup(SetupArgs),
    /// Show and change settings, manage stored keys, templates and the cache
    #[command(subcommand, long_about = CONFIG_LONG)]
    Config(ConfigCommand),
    /// List every command with its credit cost
    #[command(long_about = COMMANDS_LONG)]
    Commands,
    /// Print version information
    Version,
    /// Update cip to the latest version
    #[command(long_about = UPDATE_LONG)]
    Update(UpdateArgs),
    /// Generate the autocompletion script for the specified shell
    #[command(subcommand, long_about = COMPLETION_LONG)]
    Completion(CompletionCommand),
}

#[derive(Subcommand)]
pub enum IpCommand {
    /// Threat summary: score, open ports, detection flags
    #[command(long_about = IP_SUMMARY_LONG)]
    Summary(IpArgs),
    /// Ownership and location: ISP, organization, ASN, coordinates
    #[command(long_about = IP_INFO_LONG)]
    Info(IpArgs),
    /// Full report: ports, CVEs and connected domains, up to 20 of each; --full for all
    #[command(long_about = IP_REPORT_LONG)]
    Report(IpReportArgs),
    /// Is it a VPN, Tor or proxy exit?
    Vpn(IpArgs),
    /// Is it in a hosting or cloud range?
    Hosting(IpArgs),
    /// Malicious verdict, hacking groups (actor), IDS/vuln/scan counts
    Malicious(IpArgs),
    /// Threat level, issue flags, abuse reports
    Suspicious(IpArgs),
    /// Exposed webcam, IoT, admin page or NAS
    PrivacyThreat(IpArgs),
    /// Is it a safe public DNS server, and why
    SafeDns(IpArgs),
}

#[derive(Args)]
pub struct IpArgs {
    /// public IPv4 addresses, space or comma separated
    #[arg(value_name = "IP")]
    pub ips: Vec<String>,
    /// read IPs from a file (one per line) or - for stdin; overrides arguments
    #[arg(short, long, value_name = "FILE")]
    pub input_file: Option<String>,
    /// look up more than 100 without asking
    #[arg(long, switch())]
    pub yes: Option<bool>,
}

#[derive(Args)]
pub struct IpReportArgs {
    #[command(flatten)]
    pub ip: IpArgs,
    /// every record in each section; without it each section lists at most 20 (sends full=true)
    #[arg(long, switch())]
    pub full: Option<bool>,
}

#[derive(Subcommand)]
pub enum SearchCommand {
    /// List matching hosts, 100 per page
    #[command(long_about = SEARCH_ASSETS_LONG)]
    Assets(AssetsArgs),
    /// Counts and distributions by country, port, product, ASN
    #[command(long_about = SEARCH_STATS_LONG)]
    Stats(QueryArgs),
    /// Number of matching hosts only
    Count(QueryArgs),
    /// Public exploits (Exploit-DB) by CVE or EDB-ID, one page per call
    Exploits(ExploitsArgs),
    /// Filter names, syntax and example queries (no network call)
    Help,
}

#[derive(Args)]
pub struct QueryArgs {
    /// filter query, e.g. 'country: kr port: 3389'
    pub query: String,
}

#[derive(Args)]
pub struct AssetsArgs {
    #[command(flatten)]
    pub search: QueryArgs,
    /// first page to fetch, 1 to 1000 (CIP pages are fixed at 100 records)
    #[arg(
        short,
        long,
        value_name = "N",
        default_value_t = 1,
        allow_negative_numbers = true
    )]
    pub page: i64,
    // The default stands in the text: as a default of clap it would hide whether the flag was
    // given, and without the flag the setting counts.
    /// pages to fetch; -1 for all, up to 100 pages and 10,000 credits, retries not counted. Default from config search.max-pages [default: 1]
    #[arg(short = 'P', long, value_name = "N", allow_negative_numbers = true)]
    pub max_pages: Option<i64>,
    /// fetch more than one page without asking
    #[arg(long, switch())]
    pub yes: Option<bool>,
}

#[derive(Args)]
pub struct ExploitsArgs {
    /// filter query, e.g. 'cve_id: CVE-2014-0160'
    pub query: String,
    /// records to skip; the page size is set by CIP
    #[arg(
        long,
        value_name = "N",
        default_value_t = 0,
        allow_negative_numbers = true,
        value_parser = value_parser!(i64).range(0..)
    )]
    pub offset: i64,
}

#[derive(Subcommand)]
pub enum DomainCommand {
    /// Is the domain already known as malicious or trusted?
    #[command(long_about = DOMAIN_CHECK_LONG)]
    Check(CheckArgs),
    /// Full scan: phishing indicators, certificates, exposed files, tech stack
    #[command(subcommand, long_about = DOMAIN_FULL_LONG)]
    Full(FullCommand),
    /// Lite scan: domain score, DNS and mapped IPs, faster
    #[command(subcommand, long_about = DOMAIN_LITE_LONG)]
    Lite(LiteCommand),
}

#[derive(Args)]
pub struct CheckArgs {
    /// domain or URL
    #[arg(value_name = "DOMAIN_OR_URL")]
    pub domains: Vec<String>,
    /// read domains from a file (one per line) or - for stdin; overrides arguments
    #[arg(short, long, value_name = "FILE")]
    pub input_file: Option<String>,
    /// look up more than 100 without asking
    #[arg(long, switch())]
    pub yes: Option<bool>,
}

#[derive(Subcommand)]
pub enum FullCommand {
    /// Start a full scan. WRITE: CIP visits the site and creates a report
    #[command(long_about = scan_long("full", DOMAIN_FULL_SCAN_LONG))]
    Scan(FullScanArgs),
    /// Has the scan finished? (free, safe to poll; --wait blocks until done)
    #[command(long_about = DOMAIN_STATUS_LONG)]
    Status(StatusArgs),
    /// Read a finished scan
    #[command(long_about = report_long(
        "phishing indicators, certificates, mapped IPs,\nexposed files and tech stack"
    ))]
    Report(ScanIdArgs),
}

#[derive(Subcommand)]
pub enum LiteCommand {
    /// Start a lite scan. WRITE: CIP visits the site and creates a report
    #[command(long_about = scan_long("lite", DOMAIN_LITE_SCAN_LONG))]
    Scan(ScanArgs),
    /// Has the scan finished? (free, safe to poll; --wait blocks until done)
    #[command(long_about = DOMAIN_STATUS_LONG)]
    Status(StatusArgs),
    /// Read a finished scan
    #[command(long_about = report_long("domain score, DNS records and mapped IPs"))]
    Report(ScanIdArgs),
}

#[derive(Args)]
pub struct FullScanArgs {
    // Ahead of the flags of `scan`, as the help lists them.
    /// list the result publicly (the default, 10 credits)
    #[arg(long, switch(), conflicts_with = "private")]
    pub public: Option<bool>,
    /// keep the result out of the public list (20 credits; Starter plan or higher)
    #[arg(long, switch())]
    pub private: Option<bool>,
    #[command(flatten)]
    pub scan: ScanArgs,
}

const WAIT_TIMEOUT: &str =
    "give up waiting after this long (exit 124); a status check already sent is waited for";

#[derive(Args)]
pub struct ScanArgs {
    /// domain or URL
    #[arg(value_name = "DOMAIN_OR_URL")]
    pub target: String,
    /// after starting the scan, poll its status until it reaches a final state
    #[arg(short, long, switch())]
    wait: Option<bool>,
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, default_value = "30m", help = WAIT_TIMEOUT)]
    wait_timeout: Duration,
}

impl ScanArgs {
    /// How long to wait, or None without `--wait`.
    pub fn wait(&self) -> Option<Duration> {
        (self.wait == Some(true)).then_some(self.wait_timeout)
    }
}

#[derive(Args)]
pub struct StatusArgs {
    #[command(flatten)]
    pub scan: ScanIdArgs,
    /// poll until the scan reaches a final state
    #[arg(short, long, switch())]
    wait: Option<bool>,
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, default_value = "30m", help = WAIT_TIMEOUT)]
    wait_timeout: Duration,
}

impl StatusArgs {
    /// How long to wait, or None without `--wait`.
    pub fn wait(&self) -> Option<Duration> {
        (self.wait == Some(true)).then_some(self.wait_timeout)
    }
}

#[derive(Args)]
pub struct ScanIdArgs {
    /// scan_id printed by 'scan' in the same group (full or lite)
    pub scan_id: String,
}

#[derive(Subcommand)]
pub enum AuthCommand {
    /// Log in with the browser and store the account's API key (or --with-key)
    #[command(long_about = LOGIN_LONG)]
    Login(LoginArgs),
    /// Where the key comes from, masked (exit 2 when none)
    Status,
    /// Revoke the browser login and delete the active stored key (--all: every key)
    Logout(LogoutArgs),
}

#[derive(Args)]
pub struct LoginArgs {
    /// name for the stored key
    #[arg(short, long, default_value = "default")]
    pub name: String,
    /// enter an API key instead (hidden prompt on a terminal, else stdin)
    #[arg(long, switch(), conflicts_with = "no_browser")]
    pub with_key: Option<bool>,
    /// do not open a browser; print the login URL to open elsewhere
    #[arg(long, switch())]
    pub no_browser: Option<bool>,
}

#[derive(Args)]
pub struct LogoutArgs {
    /// delete every stored key
    #[arg(long, switch())]
    pub all: Option<bool>,
}

#[derive(Args)]
pub struct SetupArgs {
    /// install without asking; several with commas
    #[arg(long, value_enum, value_delimiter = ',')]
    pub agent: Vec<Tool>,
}

#[derive(Args)]
pub struct UpdateArgs {
    /// only print the current and the latest version as one JSON line
    #[arg(long, switch())]
    pub check: Option<bool>,
}

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Print the effective configuration (YAML)
    Print,
    /// Print the value in effect for one key
    Get(KeyArgs),
    /// Write one key to config.yaml (the file's comments are not kept)
    Set(SetArgs),
    /// Remove one key from config.yaml, back to its default
    Unset(KeyArgs),
    /// Manage the cached answers
    #[command(subcommand)]
    Cache(CacheCommand),
    /// Print the data directory and the files inside it
    Path,
    /// Manage several named API keys (add, list, activate, delete)
    #[command(subcommand)]
    Auth(KeysCommand),
    /// Manage output templates for -o short / -o template
    #[command(subcommand, long_about = TEMPLATES_LONG)]
    Templates(TemplatesCommand),
}

#[derive(Args)]
pub struct KeyArgs {
    /// a key from 'cip config print', e.g. timeouts.http
    pub key: String,
}

#[derive(Args)]
pub struct SetArgs {
    /// a key from 'cip config print' and its value, e.g. timeouts.http 90s
    #[arg(
        value_names = ["KEY", "VALUE"],
        num_args = 2,
        // A Vec appends by default, which puts "..." behind VALUE in the usage line.
        action = ArgAction::Set,
        allow_negative_numbers = true,
        required = true
    )]
    key_and_value: Vec<String>,
}

impl SetArgs {
    /// clap lets nothing but two values through.
    pub fn pair(&self) -> (&str, &str) {
        (&self.key_and_value[0], &self.key_and_value[1])
    }
}

#[derive(Subcommand)]
pub enum CacheCommand {
    /// Delete every cached answer
    Clear,
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// Add a key (--value, --value-file, --api-key, or prompt)
    Add(AddArgs),
    /// List stored keys (masked)
    List,
    /// Make a stored key the active one
    Activate(NameArgs),
    /// Delete a stored key
    Delete(NameArgs),
}

#[derive(Args)]
pub struct AddArgs {
    /// name for the key
    #[arg(short, long, default_value = "default")]
    pub name: String,
    /// the key value (visible in process lists)
    #[arg(long, value_name = "KEY")]
    pub value: Option<String>,
    /// make it the active key (the default; --activate=false keeps the current one, and a first key is always active)
    #[arg(long, switch())]
    pub activate: Option<bool>,
    /// read the key from a file, or - for stdin
    #[arg(long, value_name = "FILE")]
    pub value_file: Option<String>,
}

#[derive(Args)]
pub struct NameArgs {
    /// name of a stored key
    pub name: String,
}

#[derive(Subcommand)]
pub enum TemplatesCommand {
    /// Write the built-in templates to the templates directory (or a given dir)
    Export(ExportArgs),
}

#[derive(Args)]
pub struct ExportArgs {
    /// directory to write to
    pub dir: Option<String>,
}

#[derive(Clone, Copy, Subcommand)]
pub enum CompletionCommand {
    /// Generate the autocompletion script for the bash shell
    Bash,
    /// Generate the autocompletion script for the fish shell
    Fish,
    /// Generate the autocompletion script for the powershell shell
    Powershell,
    /// Generate the autocompletion script for the zsh shell
    Zsh,
}

impl From<CompletionCommand> for Shell {
    fn from(command: CompletionCommand) -> Shell {
        match command {
            CompletionCommand::Bash => Shell::Bash,
            CompletionCommand::Fish => Shell::Fish,
            CompletionCommand::Powershell => Shell::PowerShell,
            CompletionCommand::Zsh => Shell::Zsh,
        }
    }
}
