use std::ffi::OsStr;
use std::io::{IsTerminal, Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use dialoguer::console::Term;
use dialoguer::theme::Theme;
use dialoguer::{Error as MenuError, Select};
use include_dir::{Dir, File, include_dir};
use process_wrap::std::CommandWrap;
#[cfg(windows)]
use process_wrap::std::JobObject;
#[cfg(unix)]
use process_wrap::std::ProcessGroup;

use super::api::spinner;
use super::cli::{GlobalArgs, SetupArgs};
use anstyle::Style;

use super::json::{GREEN, Palette, RED, Value, YELLOW};
use super::output::{palette, visible, write_stdout};
use super::settings::{Settings, env, write_private};
use super::{Done, Fail, Reason, credentials, signal, stderr_line};

/// Inside cip, so an install needs no repository address and the skills match the commands of
/// this version.
static SKILLS: Dir = include_dir!("$CARGO_MANIFEST_DIR/skills");
const MARKETPLACE_FILE: &str = include_str!("../.claude-plugin/marketplace.json");
const MARKETPLACE: &str = "criminalip";
const PLUGIN: &str = "cip@criminalip";
/// Names the files cip put in `skills`, one on a line.
const INSTALLED_LIST: &str = "installed-files.txt";
/// Codex asks its server for the plugin list, and that can take without end.
const ANSWER_LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, clap::ValueEnum)]
pub enum Tool {
    Claude,
    Codex,
}

#[derive(Debug, PartialEq)]
struct State {
    source: Source,
    installed: Option<Installed>,
}

/// Where the tool's `criminalip` marketplace comes from.
#[derive(Debug, PartialEq)]
enum Source {
    Missing,
    Ours,
    Other(String),
}

#[derive(Debug, PartialEq)]
struct Installed {
    version: String,
    enabled: bool,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Installed,
    Updated {
        from: String,
    },
    Current,
    Kept,
    /// The skills come from this other address and nobody was there to agree to replace them.
    Foreign(String),
    Failed(String),
}

enum Plan {
    Apply(PathBuf, State),
    Settled(Outcome, bool),
}

struct Report {
    tool: Tool,
    outcome: Outcome,
    /// The user turned the plugin off in the tool, and it stays off.
    off: bool,
}

impl Tool {
    const ALL: [Tool; 2] = [Tool::Claude, Tool::Codex];

    /// The value of `--agent`, and the name of the program.
    fn id(self) -> &'static str {
        match self {
            Tool::Claude => "claude",
            Tool::Codex => "codex",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Tool::Claude => "Claude Code",
            Tool::Codex => "Codex",
        }
    }

    /// Reads the answers of `plugin marketplace list --json` and `plugin list --json`.
    fn state(self, marketplaces: &str, plugins: &str, folder: &Path) -> Option<State> {
        let marketplaces: Value = serde_json::from_str(marketplaces).ok()?;
        let plugins: Value = serde_json::from_str(plugins).ok()?;
        let (marketplaces, plugins) = match self {
            Tool::Claude => (marketplaces.as_array()?, plugins.as_array()?),
            Tool::Codex => (
                marketplaces["marketplaces"].as_array()?,
                plugins["installed"].as_array()?,
            ),
        };
        let source = match marketplaces.iter().find(|m| m["name"] == MARKETPLACE) {
            None => Source::Missing,
            Some(m) => match self.address(m) {
                address if same_folder(address, folder) => Source::Ours,
                address => Source::Other(visible(&without_login(address), &[])),
            },
        };
        let installed = plugins.iter().find(|p| match self {
            Tool::Claude => p["id"] == PLUGIN && p["scope"] == "user",
            Tool::Codex => p["pluginId"] == PLUGIN,
        });
        Some(State {
            source,
            installed: installed.map(|p| Installed {
                version: visible(p["version"].as_str().unwrap_or_default(), &[]),
                enabled: p["enabled"] != false,
            }),
        })
    }

    fn address(self, marketplace: &Value) -> &str {
        let places: &[&str] = match self {
            Tool::Claude => &["/url", "/repo", "/path", "/installLocation"],
            Tool::Codex => &["/marketplaceSource/source", "/root"],
        };
        places
            .iter()
            .find_map(|place| marketplace.pointer(place)?.as_str())
            .unwrap_or_default()
    }

    /// The `plugin` commands that take the tool from this state to the plugin in `folder`.
    fn steps<'a>(self, state: &State, folder: &'a str, version: &str) -> Vec<Vec<&'a str>> {
        let mut steps = Vec::new();
        // Claude Code moves the name to the new folder; Codex refuses a name it already has.
        if self == Tool::Codex && matches!(state.source, Source::Other(_)) {
            steps.push(vec!["marketplace", "remove", MARKETPLACE]);
        }
        if state.source != Source::Ours {
            steps.push(vec!["marketplace", "add", folder]);
        }
        if !state.is_current(version) {
            let verb = match (self, &state.installed) {
                (Tool::Claude, None) => "install",
                (Tool::Claude, Some(_)) => "update",
                (Tool::Codex, _) => "add",
            };
            steps.push(vec![verb, PLUGIN]);
        }
        steps
    }
}

impl State {
    fn is_current(&self, version: &str) -> bool {
        self.source == Source::Ours
            && self
                .installed
                .as_ref()
                .is_some_and(|i| i.version == version)
    }

    fn is_off(&self) -> bool {
        self.installed.as_ref().is_some_and(|i| !i.enabled)
    }

    /// What the steps from this state came to.
    fn outcome(self, version: &str) -> Outcome {
        if self.is_current(version) {
            return Outcome::Current;
        }
        match self.installed {
            Some(old) if old.version != version => Outcome::Updated { from: old.version },
            _ => Outcome::Installed,
        }
    }
}

impl Outcome {
    /// Why the skills of this cip are not in the tool.
    fn problem(&self) -> Option<String> {
        match self {
            Outcome::Foreign(address) => Some(format!(
                "it already has the Criminal IP skills from {address}"
            )),
            Outcome::Failed(reason) => Some(reason.clone()),
            _ => None,
        }
    }
}

pub fn run(args: &SetupArgs, flags: &GlobalArgs, s: &Settings) -> Done {
    let found: Vec<(Tool, PathBuf)> = Tool::ALL
        .into_iter()
        .filter_map(|tool| Some((tool, find(&std::env::var_os("PATH")?, tool.id())?)))
        .collect();
    let asks = args.agent.is_empty();
    // The questions go to stderr, so a stdout that is a pipe does not take their color away.
    let pal = Palette(!s.no_color);
    let chosen = if asks {
        choose(
            &found.iter().map(|(tool, _)| *tool).collect::<Vec<_>>(),
            pal,
        )?
    } else {
        Tool::ALL
            .into_iter()
            .filter(|tool| args.agent.contains(tool))
            .collect()
    };
    if chosen.is_empty() {
        return nothing_changed();
    }
    let folder = std::path::absolute(s.plugin_dir()).map_err(|e| unwritten(&s.plugin_dir(), &e))?;
    let version = version();
    // Every question comes before the first change, so a run that stops at one changes nothing.
    let mut plans = Vec::new();
    for tool in chosen {
        let program = found.iter().find(|(t, _)| *t == tool).map(|(_, path)| path);
        let plan = plan(tool, program, &folder, &version, asks.then_some(pal), s);
        let Some(plan) = settle(plan, |why| Some(Plan::Settled(why, false)))? else {
            return nothing_changed();
        };
        plans.push((tool, plan));
    }
    if asks {
        stderr_line("");
    }
    if plans
        .iter()
        .any(|(_, plan)| matches!(plan, Plan::Apply(..)))
    {
        unpack(&folder).map_err(|e| unwritten(&folder, &e))?;
    }
    let mut reports = Vec::new();
    for (tool, plan) in plans {
        let (outcome, off) = match plan {
            Plan::Settled(outcome, off) => (outcome, off),
            Plan::Apply(program, state) => {
                let off = state.is_off();
                let applied = apply(tool, &program, state, &folder, &version, s);
                (settle(applied, |why| why)?, off)
            }
        };
        reports.push(Report { tool, outcome, off });
    }
    write_stdout(&screen(&reports, &version, has_key(flags, s), palette(s)))?;
    failure(&reports).map_or(Ok(0), Err)
}

fn nothing_changed() -> Done {
    write_stdout("Nothing was changed.\n").map(|()| 0)
}

/// A tool's own failure leaves the other tool its turn. Ctrl-C and a question without an answer
/// end the command.
fn settle<T>(result: Result<T, Fail>, failed: impl Fn(Outcome) -> T) -> Result<T, Fail> {
    match result {
        Err(fail) if fail.reason == Reason::Config => Ok(failed(Outcome::Failed(fail.message))),
        other => other,
    }
}

/// None when the user cancels the question.
fn plan(
    tool: Tool,
    program: Option<&PathBuf>,
    folder: &Path,
    version: &str,
    asks: Option<Palette>,
    s: &Settings,
) -> Result<Option<Plan>, Fail> {
    let program = program.ok_or_else(|| Fail::new(Reason::Config, "it was not found on PATH"))?;
    let mut sp = spinner(s, &format!("Checking {}...", tool.name()));
    let limit = answer_limit();
    let marketplaces = ask(tool, program, &["marketplace", "list", "--json"], limit)?;
    let plugins = ask(tool, program, &["list", "--json"], limit)?;
    sp.stop();
    let state = tool.state(&marketplaces, &plugins, folder).ok_or_else(|| {
        let id = tool.id();
        let why = format!("cannot read the answer of '{id} plugin list --json'; update {id}");
        Fail::new(Reason::Config, why)
    })?;
    let off = state.is_off();
    let other = match &state.source {
        Source::Other(address) => Some(address.clone()),
        _ => None,
    };
    if let (Some(address), None) = (&other, asks) {
        return Ok(Some(Plan::Settled(Outcome::Foreign(address.clone()), off)));
    }
    // Adding a plugin turns it on in Codex, and Codex has no command to turn it off again.
    if tool == Tool::Codex && off && !state.is_current(version) {
        return Ok(Some(Plan::Settled(Outcome::Kept, off)));
    }
    if let (Some(address), Some(pal)) = (other, asks) {
        stderr_line(&format!(
            "\n{} already has the Criminal IP skills from {address}.",
            tool.name()
        ));
        match menu(
            "Replace them with the ones in this cip?",
            &["Yes", "No"],
            1,
            pal,
        )? {
            Some(0) => {}
            Some(_) => return Ok(Some(Plan::Settled(Outcome::Kept, off))),
            None => return Ok(None),
        }
    }
    Ok(Some(Plan::Apply(program.clone(), state)))
}

fn apply(
    tool: Tool,
    program: &Path,
    state: State,
    folder: &Path,
    version: &str,
    s: &Settings,
) -> Result<Outcome, Fail> {
    let _spinner = spinner(s, &format!("Installing the skills in {}...", tool.name()));
    let earlier = match &state.source {
        Source::Other(address) if tool == Tool::Codex => {
            // Read now: Codex forgets it with the marketplace.
            let config = codex_config().and_then(|path| std::fs::read_to_string(path).ok());
            let known = config.and_then(|text| registration(&text));
            Some(known.unwrap_or_else(|| vec![address.clone()]))
        }
        _ => None,
    };
    let mut removes = false;
    for step in tool.steps(&state, &folder.to_string_lossy(), version) {
        removes |= step.contains(&"remove");
        if let Err(fail) = call(program, &step) {
            return Err(match &earlier {
                Some(earlier) if removes => put_back(program, earlier, fail),
                _ => fail,
            });
        }
    }
    Ok(state.outcome(version))
}

fn codex_config() -> Option<PathBuf> {
    let home = env("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| Some(dirs::home_dir()?.join(".codex")))?;
    Some(home.join("config.toml"))
}

/// What `codex plugin marketplace add` needs to get the present marketplace again. The answer of
/// `marketplace list --json` leaves out the branch and the sparse paths.
fn registration(config: &str) -> Option<Vec<String>> {
    let config: toml::Table = config.parse().ok()?;
    let entry = config.get("marketplaces")?.get(MARKETPLACE)?;
    let mut args = vec![entry.get("source")?.as_str()?.to_string()];
    if let Some(branch) = entry.get("ref").and_then(toml::Value::as_str) {
        args.extend(["--ref".to_string(), branch.to_string()]);
    }
    let sparse = entry.get("sparse_paths").and_then(toml::Value::as_array);
    for path in sparse.into_iter().flatten().filter_map(toml::Value::as_str) {
        args.extend(["--sparse".to_string(), path.to_string()]);
    }
    Some(args)
}

/// Codex takes a new address for a name only after the old one is removed, so a failure after
/// that would leave the user without the skills they had. Codex kept the plugin's own setting, so
/// the marketplace alone brings the plugin back.
fn put_back(program: &Path, earlier: &[String], fail: Fail) -> Fail {
    let shown: Vec<String> = earlier
        .iter()
        .map(|arg| visible(&without_login(arg), &[]))
        .map(|arg| {
            if arg.contains(' ') {
                format!("\"{arg}\"")
            } else {
                arg
            }
        })
        .collect();
    let by_hand = format!("codex plugin marketplace add {}", shown.join(" "));
    // Nothing more can be run after Ctrl-C.
    if fail.reason == Reason::Interrupted {
        return Fail {
            next: Some(format!(
                "if the earlier Criminal IP skills are gone from Codex, run: {by_hand}"
            )),
            ..fail
        };
    }
    // The new address is there when only the plugin itself failed.
    let _ = call(program, &["marketplace", "remove", MARKETPLACE]);
    let mut add = vec!["marketplace", "add"];
    add.extend(earlier.iter().map(String::as_str));
    let end = match call(program, &add) {
        Ok(_) => format!("the earlier skills from {} were put back", shown[0]),
        Err(_) => format!("the earlier skills could not be put back; to do it, run: {by_hand}"),
    };
    Fail {
        message: format!("{}; {end}", fail.message),
        ..fail
    }
}

/// No tool when the user cancels, or says no to the only one.
fn choose(found: &[Tool], pal: Palette) -> Result<Vec<Tool>, Fail> {
    if found.is_empty() {
        return Err(Fail {
            next: Some("cip setup".to_string()),
            ..Fail::new(
                Reason::Config,
                "Claude Code or Codex was not found. Install one, then run: cip setup",
            )
        });
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(needs_agent(found));
    }
    stderr_line("");
    if let [tool] = found {
        let question = format!("Install Criminal IP skills for {}?", tool.name());
        let yes = menu(&question, &["Yes", "No"], 0, pal)? == Some(0);
        return Ok(if yes { vec![*tool] } else { Vec::new() });
    }
    let items = [Tool::Claude.name(), Tool::Codex.name(), "Both"];
    Ok(
        match menu("Install Criminal IP skills for:", &items, 2, pal)? {
            Some(0) => vec![Tool::Claude],
            Some(1) => vec![Tool::Codex],
            Some(_) => Tool::ALL.to_vec(),
            None => Vec::new(),
        },
    )
}

fn needs_agent(found: &[Tool]) -> Fail {
    let line = |ids: &str| format!("'cip setup --agent {ids}'");
    let next = match found {
        [tool] => format!(
            "ask the user whether to install them for {}, then run {}",
            tool.name(),
            line(tool.id())
        ),
        _ => format!(
            "ask the user whether to install them for Claude Code, Codex or both, then run {}, {} or {}",
            line("claude"),
            line("codex"),
            line("claude,codex")
        ),
    };
    Fail {
        next: Some(next),
        ..Fail::usage(
            "nothing was changed: cip setup asks where to install the skills, and this is not a terminal",
        )
    }
}

/// The place of the chosen item, or None on Esc.
pub fn menu(
    question: &str,
    items: &[&'static str],
    default: usize,
    pal: Palette,
) -> Result<Option<usize>, Fail> {
    let (question, items) = (question.to_string(), items.to_vec());
    let answer = signal::wait(move || {
        Select::with_theme(&Menu(pal))
            .with_prompt(question)
            .items(items)
            .default(default)
            .report(true)
            .interact_opt()
    });
    if !matches!(answer, Ok(Ok(_))) {
        // The menu hides the cursor and brings it back only after an answer.
        let _ = Term::stderr().show_cursor();
    }
    answer?.map_err(|MenuError::IO(e)| {
        // On Unix the menu reads Ctrl-C as a key, so this can come before the signal is seen.
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Fail::new(Reason::Interrupted, "cancelled");
        }
        Fail {
            next: Some("cip setup --help".to_string()),
            ..Fail::new(
                Reason::Input,
                format!("cannot read keys from this terminal, so nothing was changed: {e}"),
            )
        }
    })
}

struct Menu(Palette);

impl Theme for Menu {
    fn format_select_prompt(&self, f: &mut dyn std::fmt::Write, prompt: &str) -> std::fmt::Result {
        let title = self.0.paint(YELLOW.bold(), prompt);
        let keys = self.0.paint(
            Style::new().dimmed(),
            "  ↑/↓ move  Enter select  Esc cancel",
        );
        write!(f, "{title}\n{keys}\n")
    }

    fn format_select_prompt_selection(
        &self,
        f: &mut dyn std::fmt::Write,
        prompt: &str,
        sel: &str,
    ) -> std::fmt::Result {
        write!(f, "{prompt} {sel}")
    }

    fn format_select_prompt_item(
        &self,
        f: &mut dyn std::fmt::Write,
        text: &str,
        active: bool,
    ) -> std::fmt::Result {
        if active {
            let row = format!(" → (●) {text}");
            write!(f, "{}", self.0.paint(GREEN.bold(), &row))
        } else {
            write!(f, "   (○) {text}")
        }
    }
}

/// A relative folder of PATH is left out, so a program planted in the current folder is not run.
/// npm installs a tool as a `.cmd` file on Windows, which the extensions of PATHEXT find.
fn find(path: &OsStr, name: &str) -> Option<PathBuf> {
    let folders = std::env::split_paths(path).filter(|dir| dir.is_absolute());
    which::which_in(name, std::env::join_paths(folders).ok(), "").ok()
}

fn plugin_command(program: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command.arg("plugin").args(args).stdin(Stdio::null());
    command.env_remove("CIP_API_KEY");
    command
}

fn cannot_run(program: &Path, e: &std::io::Error) -> Fail {
    let why = format!("cannot run {}: {e}", program.display());
    Fail::new(Reason::Config, why)
}

/// A development build takes another limit, so a test need not wait for the whole one.
fn answer_limit() -> Duration {
    env("CIP_SETUP_ANSWER_MS")
        .filter(|_| cfg!(debug_assertions))
        .and_then(|ms| ms.parse().ok())
        .map_or(ANSWER_LIMIT, Duration::from_millis)
}

/// For a command that only reads: one that changes something could be cut off halfway.
fn ask(tool: Tool, program: &Path, args: &[&str], limit: Duration) -> Result<String, Fail> {
    let out =
        output_within(plugin_command(program, args), limit).map_err(|e| cannot_run(program, &e))?;
    match out {
        Some(out) => answer(program, &out),
        None if signal::cancelled() => Err(Fail::new(Reason::Interrupted, "cancelled")),
        None => {
            let line = format!("{} plugin {}", tool.id(), args.join(" "));
            let why = format!("'{line}' gave no answer in {} seconds", limit.as_secs());
            Err(Fail::new(Reason::Config, why))
        }
    }
}

/// None when the time is up or the user pressed Ctrl-C. The program is ended then, with every
/// program it started: `codex.cmd` runs node, which runs Codex itself.
fn output_within(mut command: Command, limit: Duration) -> std::io::Result<Option<Output>> {
    // Files, since a pipe that nobody reads fills up and stops the program.
    let (mut stdout, mut stderr) = (tempfile::tempfile()?, tempfile::tempfile()?);
    command
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    let mut command = CommandWrap::from(command);
    #[cfg(windows)]
    command.wrap(JobObject);
    #[cfg(unix)]
    command.wrap(ProcessGroup::leader());
    let mut child = command.spawn()?;
    let end = Instant::now() + limit;
    let status = loop {
        // The wrapper itself also waits for what the program leaves running in the background.
        if let Some(status) = child.inner_mut().try_wait()? {
            break status;
        }
        if Instant::now() >= end || !signal::sleep(Duration::from_millis(50)) {
            child.kill()?;
            return Ok(None);
        }
    };
    let read = |file: &mut std::fs::File| {
        let mut bytes = Vec::new();
        file.rewind()?;
        file.read_to_end(&mut bytes).map(|_| bytes)
    };
    Ok(Some(Output {
        status,
        stdout: read(&mut stdout)?,
        stderr: read(&mut stderr)?,
    }))
}

fn call(program: &Path, args: &[&str]) -> Result<String, Fail> {
    let mut command = plugin_command(program, args);
    let out = signal::wait(move || command.output())?.map_err(|e| cannot_run(program, &e))?;
    answer(program, &out)
}

fn answer(program: &Path, out: &Output) -> Result<String, Fail> {
    // Ctrl-C reaches the tool too, and it may end before the wait sees the signal.
    if signal::cancelled() {
        return Err(Fail::new(Reason::Interrupted, "cancelled"));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() {
        return Ok(stdout.into_owned());
    }
    let why = reason(&String::from_utf8_lossy(&out.stderr), &stdout)
        .unwrap_or_else(|| format!("{} ended with {}", program.display(), out.status));
    Err(Fail::new(Reason::Config, why))
}

/// Claude Code writes its reason after `✘`, sometimes on the line of its progress text.
fn reason(stderr: &str, stdout: &str) -> Option<String> {
    let last = |text: &str| {
        let line = text.lines().rev().map(str::trim).find(|l| !l.is_empty())?;
        let line = line.rsplit('✘').next().unwrap_or(line);
        let line = match line.split_once("\"...") {
            Some((progress, rest)) if progress.starts_with("Installing plugin") => rest,
            _ => line,
        };
        let line = line.trim();
        let line = line.strip_prefix("Error: ").unwrap_or(line);
        // A git error names its address, which may carry a token.
        let secrets = regex::Regex::new(r#"://(?:[^/\s@]+@)?([^\s?\#'"]*)(?:[?\#][^\s'"]*)?"#)
            .expect("a constant pattern");
        let line = secrets.replace_all(line, "://$1");
        (!line.is_empty()).then(|| visible(&line, &[]))
    };
    last(stderr).or_else(|| last(stdout))
}

/// The folder may not exist yet, and Codex writes a local one with Windows' `\\?\` prefix.
fn same_folder(address: &str, folder: &Path) -> bool {
    match (Path::new(address).canonicalize(), folder.canonicalize()) {
        (Ok(there), Ok(here)) => there == here,
        _ => Path::new(address.strip_prefix(r"\\?\").unwrap_or(address)) == folder,
    }
}

/// A git address may carry a token, which must not reach the screen or an agent.
fn without_login(address: &str) -> String {
    match url::Url::parse(address) {
        Ok(mut url)
            if url.has_host()
                && (!url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()) =>
        {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        _ => address.to_string(),
    }
}

fn files(dir: &Dir<'static>) -> Vec<&'static File<'static>> {
    let mut found: Vec<_> = dir.files().collect();
    for sub in dir.dirs() {
        found.extend(files(sub));
    }
    found
}

fn version() -> String {
    SKILLS
        .get_file(".claude-plugin/plugin.json")
        .and_then(|file| serde_json::from_slice::<Value>(file.contents()).ok())
        .and_then(|manifest| Some(manifest["version"].as_str()?.to_string()))
        .expect("the plugin manifest names a version")
}

fn skill_count() -> usize {
    files(&SKILLS)
        .iter()
        .filter(|file| file.path().ends_with("SKILL.md"))
        .count()
}

/// Claude Code reads this folder while it runs, so files are replaced one by one and the folder
/// is never emptied. The manifests come last: until then the old version stays.
fn unpack(folder: &Path) -> std::io::Result<()> {
    let skills = folder.join("skills");
    let mut files = files(&SKILLS);
    // Files are replaced and those of an older version deleted, which must not happen in the
    // target of a link.
    let marketplace = folder.join(".claude-plugin").join("marketplace.json");
    let paths = files.iter().map(|file| skills.join(file.path()));
    for path in paths.chain([marketplace.clone()]) {
        let mut inside = path.ancestors().take_while(|dir| dir.starts_with(folder));
        if let Some(link) = inside.find(|dir| dir.is_symlink()) {
            return Err(std::io::Error::other(format!(
                "{} is a link; remove the link and run the command again",
                link.display()
            )));
        }
    }
    files.sort_by_key(|file| file.path().ends_with("plugin.json"));
    write_changed(&marketplace, MARKETPLACE_FILE.as_bytes())?;
    let mut names = Vec::new();
    for file in files {
        write_changed(&skills.join(file.path()), file.contents())?;
        names.push(file.path().to_string_lossy().replace('\\', "/"));
    }
    names.sort();
    let list = folder.join(INSTALLED_LIST);
    // Without a list nothing is deleted: cip 0.3.8 and older wrote none, and all of them installed
    // the same files.
    let old = std::fs::read_to_string(&list).unwrap_or_default();
    prune(
        &skills,
        old.lines().filter(|old| !names.iter().any(|n| n == old)),
    )?;
    write_changed(&list, (names.join("\n") + "\n").as_bytes())
}

fn write_changed(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if std::fs::read(path).is_ok_and(|old| old == data) {
        return Ok(());
    }
    write_private(path, data)
}

/// Deletes files that an earlier cip installed, and the folders that this empties. Any other file
/// in there is the user's.
fn prune<'a>(skills: &Path, gone: impl Iterator<Item = &'a str>) -> std::io::Result<()> {
    for name in gone {
        let name = Path::new(name);
        let inside = |part| matches!(part, std::path::Component::Normal(_));
        if name.as_os_str().is_empty() || !name.components().all(inside) {
            continue;
        }
        let path = skills.join(name);
        let folders = || path.ancestors().skip(1).take_while(|dir| *dir != skills);
        if folders().any(Path::is_symlink) {
            continue;
        }
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // Fails at the first folder that still holds a file.
        let _ = folders().try_for_each(std::fs::remove_dir);
    }
    Ok(())
}

fn unwritten(folder: &Path, e: &std::io::Error) -> Fail {
    let why = format!("cannot write the skills to {}: {e}", folder.display());
    Fail::new(Reason::Config, why)
}

/// From the list of keys alone: reading the secret may open a keychain prompt.
fn has_key(flags: &GlobalArgs, s: &Settings) -> bool {
    flags.key().is_ok_and(|key| !key.is_empty())
        || env("CIP_API_KEY").is_some()
        || credentials::read_store(&s.credentials_path())
            .is_ok_and(|store| store.active_key().is_some())
}

fn screen(reports: &[Report], version: &str, has_key: bool, pal: Palette) -> String {
    let done = || pal.paint(GREEN.bold(), "✓");
    let mut text = String::new();
    for Report { tool, outcome, off } in reports {
        let (mark, said) = match outcome {
            Outcome::Installed => (done(), format!("{} skills installed", skill_count())),
            Outcome::Updated { from } => (done(), format!("updated {from} → {version}")),
            Outcome::Current => (done(), "already up to date".to_string()),
            Outcome::Kept => ("-".to_string(), "left as it is".to_string()),
            Outcome::Foreign(_) | Outcome::Failed(_) => (
                pal.paint(RED.bold(), "✗"),
                format!("not installed: {}", outcome.problem().unwrap_or_default()),
            ),
        };
        text.push_str(&format!("{mark} {:<14}{said}", tool.name()));
        if *off && outcome.problem().is_none() {
            text.push_str(&format!(" (turned off in {})", tool.name()));
        }
        text.push('\n');
        let retry = match outcome {
            Outcome::Foreign(_) => "cip setup".to_string(),
            Outcome::Failed(_) => format!("cip setup --agent {}", tool.id()),
            _ => continue,
        };
        text.push_str(&format!("{:16}Try again: {retry}\n", ""));
    }
    let changed: Vec<Tool> = reports
        .iter()
        .filter(|r| !r.off && matches!(r.outcome, Outcome::Installed | Outcome::Updated { .. }))
        .map(|r| r.tool)
        .collect();
    let mut next = Vec::new();
    if !has_key {
        next.push("Log in: cip auth login".to_string());
    }
    if !changed.is_empty() {
        let names: Vec<&str> = changed.iter().map(|tool| tool.name()).collect();
        next.push(format!("Restart {}", names.join(" and ")));
    }
    if changed.contains(&Tool::Codex) {
        next.push("In Codex, run /hooks and approve the cip hooks".to_string());
    }
    if !next.is_empty() {
        text.push_str("\nNext steps:\n");
    }
    for (i, step) in next.iter().enumerate() {
        text.push_str(&format!("  {}. {step}\n", i + 1));
    }
    if !changed.is_empty() {
        text.push_str("\nThen ask: \"Is 8.8.8.8 malicious?\"\n");
    }
    text
}

fn failure(reports: &[Report]) -> Option<Fail> {
    let failed: Vec<(Tool, String)> = reports
        .iter()
        .filter_map(|r| Some((r.tool, r.outcome.problem()?)))
        .collect();
    if failed.is_empty() {
        return None;
    }
    let why: Vec<String> = failed
        .iter()
        .map(|(tool, why)| format!("in {}: {why}", tool.name()))
        .collect();
    let ids: Vec<&str> = failed.iter().map(|(tool, _)| tool.id()).collect();
    let foreign = reports
        .iter()
        .any(|r| matches!(r.outcome, Outcome::Foreign(_)));
    let next = if foreign {
        "ask the user to run 'cip setup' in their own terminal, which asks before it replaces them"
            .to_string()
    } else {
        format!("cip setup --agent {}", ids.join(","))
    };
    Some(Fail {
        next: Some(next),
        ..Fail::new(
            Reason::Config,
            format!("skills not installed {}", why.join("; ")),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIT: &str = "https://gitlab.example.com/cip/cipcli.git";

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cip-setup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn installed(version: &str, enabled: bool) -> Option<Installed> {
        Some(Installed {
            version: version.to_string(),
            enabled,
        })
    }

    fn state(source: Source, installed: Option<Installed>) -> State {
        State { source, installed }
    }

    fn other() -> Source {
        Source::Other(GIT.to_string())
    }

    #[test]
    fn reads_the_lists_of_claude_code() {
        let here = folder("claude");
        let read = |m: Value, p: Value| Tool::Claude.state(&m.to_string(), &p.to_string(), &here);
        let none = || serde_json::json!([]);
        assert_eq!(read(none(), none()), Some(state(Source::Missing, None)));

        let ours = serde_json::json!([
            {"name": "other", "source": "git", "url": "https://example.com/x.git"},
            {"name": "criminalip", "source": "directory", "path": here, "installLocation": here},
        ]);
        let plugins = serde_json::json!([
            {"id": "x@inline", "version": "9", "scope": "user", "enabled": true},
            {"id": "cip@criminalip", "version": "0.1.0", "scope": "project", "enabled": true},
            {"id": "cip@criminalip", "version": "0.2.4", "scope": "user", "enabled": false,
             "folderVersion": "0.2.5"},
        ]);
        assert_eq!(
            read(ours.clone(), plugins.clone()),
            Some(state(Source::Ours, installed("0.2.4", false)))
        );
        let project_only = Value::Array(plugins.as_array().unwrap()[..2].to_vec());
        assert_eq!(read(ours, project_only), Some(state(Source::Ours, None)));

        let git = serde_json::json!([
            {"name": "criminalip", "source": "git", "url": GIT, "installLocation": here},
        ]);
        assert_eq!(read(git, none()), Some(state(other(), None)));
        assert_eq!(Tool::Claude.state("not JSON", "[]", &here), None);
        std::fs::remove_dir_all(here).unwrap();
    }

    #[test]
    fn reads_the_lists_of_codex() {
        let here = folder("codex");
        let read = |m: Value, p: Value| Tool::Codex.state(&m.to_string(), &p.to_string(), &here);
        let none = || serde_json::json!({"installed": [], "available": []});
        let marketplaces = |m: Value| serde_json::json!({ "marketplaces": [m] });
        let nothing = serde_json::json!({"marketplaces": []});
        assert_eq!(read(nothing, none()), Some(state(Source::Missing, None)));

        let plugins = serde_json::json!({"installed": [
            {"pluginId": "cip@criminalip", "version": "0.2.4", "installed": true, "enabled": true},
        ], "available": []});
        // `canonicalize` spells the folder the way Codex does, with `\\?\` on Windows.
        for m in [
            serde_json::json!({"name": "criminalip", "root": here}),
            serde_json::json!({"name": "criminalip", "root": here, "marketplaceSource":
                {"sourceType": "local", "source": here.canonicalize().unwrap()}}),
        ] {
            assert_eq!(
                read(marketplaces(m), plugins.clone()),
                Some(state(Source::Ours, installed("0.2.4", true)))
            );
        }
        let git = serde_json::json!({"name": "criminalip", "root": here,
            "marketplaceSource": {"sourceType": "git", "source": GIT}});
        assert_eq!(read(marketplaces(git), none()), Some(state(other(), None)));
        assert_eq!(Tool::Codex.state("[]", "[]", &here), None);
        std::fs::remove_dir_all(here).unwrap();
    }

    #[test]
    fn a_folder_that_is_gone_is_still_ours() {
        let gone = std::env::temp_dir().join("cip-setup-gone");
        let text = gone.to_str().unwrap();
        assert!(same_folder(text, &gone));
        assert!(same_folder(&format!(r"\\?\{text}"), &gone));
        assert!(!same_folder(GIT, &gone));
    }

    #[test]
    fn a_token_in_a_git_address_is_not_shown() {
        for with in [
            "https://oauth2:glpat-secret@example.com/a.git",
            "https://glpat-secret@example.com/a.git",
        ] {
            assert_eq!(without_login(with), "https://example.com/a.git");
        }
        for plain in [GIT, "owner/repo", r"C:\Users\me\cip", "/home/me/cip"] {
            assert_eq!(without_login(plain), plain);
        }
    }

    fn steps(tool: Tool, state: &State) -> Vec<String> {
        tool.steps(state, "DIR", "0.2.5")
            .iter()
            .map(|step| step.join(" "))
            .collect()
    }

    #[test]
    fn runs_only_the_commands_the_state_needs() {
        let add = "marketplace add DIR";
        let old = || installed("0.2.4", true);
        let new = || installed("0.2.5", true);
        let cases: [(State, &[&str], &[&str], Outcome); 6] = [
            (
                state(Source::Missing, None),
                &[add, "install cip@criminalip"],
                &[add, "add cip@criminalip"],
                Outcome::Installed,
            ),
            (
                state(Source::Ours, None),
                &["install cip@criminalip"],
                &["add cip@criminalip"],
                Outcome::Installed,
            ),
            (
                state(Source::Ours, old()),
                &["update cip@criminalip"],
                &["add cip@criminalip"],
                Outcome::Updated {
                    from: "0.2.4".to_string(),
                },
            ),
            (state(Source::Ours, new()), &[], &[], Outcome::Current),
            (
                state(other(), None),
                &[add, "install cip@criminalip"],
                &["marketplace remove criminalip", add, "add cip@criminalip"],
                Outcome::Installed,
            ),
            (
                state(other(), new()),
                &[add, "update cip@criminalip"],
                &["marketplace remove criminalip", add, "add cip@criminalip"],
                Outcome::Installed,
            ),
        ];
        for (state, claude, codex, outcome) in cases {
            assert_eq!(steps(Tool::Claude, &state), claude, "{state:?}");
            assert_eq!(steps(Tool::Codex, &state), codex, "{state:?}");
            assert_eq!(state.outcome("0.2.5"), outcome);
        }
    }

    fn report(tool: Tool, outcome: Outcome) -> Report {
        Report {
            tool,
            outcome,
            off: false,
        }
    }

    fn shown(reports: &[Report], has_key: bool) -> String {
        screen(reports, "0.2.5", has_key, Palette(false))
    }

    #[test]
    fn shows_an_install_in_both_tools() {
        let both = Tool::ALL.map(|tool| report(tool, Outcome::Installed));
        assert_eq!(
            shown(&both, true),
            "✓ Claude Code   11 skills installed
✓ Codex         11 skills installed

Next steps:
  1. Restart Claude Code and Codex
  2. In Codex, run /hooks and approve the cip hooks

Then ask: \"Is 8.8.8.8 malicious?\"
"
        );
        assert!(failure(&both).is_none());
    }

    #[test]
    fn login_is_the_first_step_without_a_key() {
        let claude = [report(Tool::Claude, Outcome::Installed)];
        assert!(shown(&claude, false).contains(
            "\nNext steps:\n  1. Log in: cip auth login\n  2. Restart Claude Code\n\nThen ask"
        ));
        let current = [report(Tool::Claude, Outcome::Current)];
        assert_eq!(
            shown(&current, false),
            "✓ Claude Code   already up to date\n\nNext steps:\n  1. Log in: cip auth login\n"
        );
    }

    #[test]
    fn next_steps_name_only_the_tools_that_changed() {
        let from = "0.2.4".to_string();
        let updated = report(Tool::Codex, Outcome::Updated { from });
        let text = shown(&[report(Tool::Claude, Outcome::Current), updated], true);
        assert!(
            text.starts_with(
                "✓ Claude Code   already up to date\n✓ Codex         updated 0.2.4 → 0.2.5\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  1. Restart Codex\n  2. In Codex, run /hooks"),
            "{text}"
        );
        let quiet = [
            Report {
                off: true,
                ..report(Tool::Claude, Outcome::Current)
            },
            report(Tool::Codex, Outcome::Kept),
        ];
        assert_eq!(
            shown(&quiet, true),
            "✓ Claude Code   already up to date (turned off in Claude Code)
- Codex         left as it is
"
        );
        assert!(failure(&quiet).is_none());
        let from = "0.2.4".to_string();
        let off = Report {
            off: true,
            ..report(Tool::Claude, Outcome::Updated { from })
        };
        assert_eq!(
            shown(&[off], true),
            "✓ Claude Code   updated 0.2.4 → 0.2.5 (turned off in Claude Code)\n"
        );
    }

    #[test]
    fn one_failed_tool_fails_the_command_and_keeps_the_other() {
        let mixed = [
            report(Tool::Claude, Outcome::Installed),
            report(Tool::Codex, Outcome::Failed("no space left".to_string())),
        ];
        assert_eq!(
            shown(&mixed, true),
            "✓ Claude Code   11 skills installed
✗ Codex         not installed: no space left
                Try again: cip setup --agent codex

Next steps:
  1. Restart Claude Code

Then ask: \"Is 8.8.8.8 malicious?\"
"
        );
        let fail = failure(&mixed).unwrap();
        assert_eq!(fail.reason, Reason::Config);
        assert_eq!(fail.message, "skills not installed in Codex: no space left");
        assert_eq!(fail.next.as_deref(), Some("cip setup --agent codex"));
    }

    #[test]
    fn skills_from_another_address_send_the_user_to_the_question() {
        let foreign = [report(Tool::Codex, Outcome::Foreign(GIT.to_string()))];
        assert_eq!(
            shown(&foreign, true),
            format!(
                "✗ Codex         not installed: it already has the Criminal IP skills from {GIT}
                Try again: cip setup\n"
            )
        );
        let fail = failure(&foreign).unwrap();
        assert!(fail.message.contains(GIT));
        assert!(
            fail.next
                .unwrap()
                .starts_with("ask the user to run 'cip setup'")
        );
    }

    #[test]
    fn marks_are_bold_green_and_bold_red() {
        let mixed = [
            report(Tool::Claude, Outcome::Current),
            report(Tool::Codex, Outcome::Failed("x".to_string())),
        ];
        let text = screen(&mixed, "0.2.5", true, Palette(true));
        assert!(
            text.contains("\u{1b}[1m\u{1b}[92m✓\u{1b}[0m Claude Code"),
            "{text:?}"
        );
        assert!(
            text.contains("\u{1b}[1m\u{1b}[91m✗\u{1b}[0m Codex"),
            "{text:?}"
        );
    }

    #[test]
    fn keeps_only_the_reason_a_tool_gives() {
        for (stderr, stdout, want) in [
            (
                "✘ Failed to install plugin \"cip@criminalip\": not found\n",
                "Installing plugin \"cip@criminalip\"...\n",
                Some("Failed to install plugin \"cip@criminalip\": not found"),
            ),
            (
                "warning: x\nError: marketplace 'criminalip' is already added\n\n",
                "",
                Some("marketplace 'criminalip' is already added"),
            ),
            (
                "",
                "Installing plugin \"cip@criminalip\"...✘ no\u{1b}[2J space",
                Some(r"no\u001b[2J space"),
            ),
            ("", "Installing plugin \"cip@criminalip\"...", None),
            (" \n", "", None),
        ] {
            assert_eq!(
                reason(stderr, stdout).as_deref(),
                want,
                "{stderr:?} {stdout:?}"
            );
        }
    }

    #[test]
    fn finds_a_program_only_in_the_absolute_folders_of_path() {
        let dir = folder("path");
        let (first, second) = (dir.join("first"), dir.join("second"));
        let file = if cfg!(windows) { "codex.cmd" } else { "codex" };
        for folder in [&first, &second] {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join(file), "").unwrap();
        }
        // npm puts a shell script without an extension next to the .cmd, and on unix a file that
        // may not be run is no program.
        std::fs::write(first.join("claude"), "").unwrap();
        #[cfg(unix)]
        for folder in [&first, &second] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(folder.join(file), mode).unwrap();
        }
        let path = std::env::join_paths([Path::new("first"), &first, &second]).unwrap();
        assert_eq!(find(&path, "codex"), Some(first.join(file)));
        assert_eq!(find(&path, "claude"), None);
        assert_eq!(find(OsStr::new("first"), "codex"), None);
        assert_eq!(find(OsStr::new(""), "codex"), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn on_disk(dir: &Path, root: &Path, found: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                on_disk(&path, root, found);
            } else {
                let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                found.push((name.replace('\\', "/"), std::fs::read(&path).unwrap()));
            }
        }
    }

    fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut found = Vec::new();
        on_disk(root, root, &mut found);
        found.sort();
        found
    }

    #[test]
    fn an_address_is_shown_without_what_may_be_a_token() {
        assert_eq!(
            reason(
                "fatal: cannot read 'https://me:tok@git.example/r.git?token=s'",
                ""
            )
            .unwrap(),
            "fatal: cannot read 'https://git.example/r.git'"
        );
        for (address, shown) in [
            (
                "https://me:pw@git.example/r.git?token=s#t",
                "https://git.example/r.git",
            ),
            ("https://git.example/r.git", "https://git.example/r.git"),
            (r"C:\a#b", r"C:\a#b"),
        ] {
            assert_eq!(without_login(address), shown);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_skills_folder_is_left_alone() {
        let dir = folder("linked");
        let mine = dir.join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::write(mine.join("note.md"), "mine").unwrap();
        let plugin = dir.join("plugin");
        for link in [
            ".claude-plugin/marketplace.json",
            "skills",
            "skills/cip-setup",
            "skills/cip-setup/SKILL.md",
        ] {
            let link = plugin.join(link);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&mine, &link).unwrap();
            assert!(unpack(&plugin).is_err(), "{}", link.display());
            assert_eq!(std::fs::read_dir(&mine).unwrap().count(), 1);
            std::fs::remove_file(&link).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unpacks_the_plugin_of_this_repository_over_an_older_one() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = folder("unpack");
        unpack(&dir).unwrap();
        assert_eq!(tree(&dir.join("skills")), tree(&repo.join("skills")));
        assert_eq!(
            tree(&dir.join(".claude-plugin")),
            tree(&repo.join(".claude-plugin"))
        );

        let fresh = tree(&dir);
        let skills = dir.join("skills");
        std::fs::write(skills.join("cip-setup/SKILL.md"), "old").unwrap();
        std::fs::remove_file(skills.join("NOTICE")).unwrap();
        std::fs::create_dir_all(skills.join("cip-gone/references")).unwrap();
        std::fs::write(skills.join("cip-gone/references/a.md"), "old").unwrap();
        let list = dir.join(INSTALLED_LIST);
        let names = std::fs::read_to_string(&list).unwrap();
        std::fs::write(&list, format!("cip-gone/references/a.md\n{names}")).unwrap();
        unpack(&dir).unwrap();
        assert_eq!(tree(&dir), fresh);
        assert!(!skills.join("cip-gone").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_the_user_added_stays() {
        let dir = folder("user-files");
        unpack(&dir).unwrap();
        let skills = dir.join("skills");
        std::fs::write(dir.join("outside.md"), "mine").unwrap();
        std::fs::create_dir_all(skills.join("my-skill")).unwrap();
        let mine = [
            skills.join("my-skill/SKILL.md"),
            skills.join("cip-setup/notes.md"),
            dir.join("outside.md"),
        ];
        for path in &mine {
            std::fs::write(path, "mine").unwrap();
        }
        let list = dir.join(INSTALLED_LIST);
        let names = std::fs::read_to_string(&list).unwrap();
        // As cip 0.3.8 left it, then with a list that names a file outside the folder.
        std::fs::remove_file(&list).unwrap();
        unpack(&dir).unwrap();
        assert_eq!(std::fs::read_to_string(&list).unwrap(), names);
        std::fs::write(&list, format!("../outside.md\n\n{names}")).unwrap();
        unpack(&dir).unwrap();
        for path in &mine {
            assert_eq!(std::fs::read_to_string(path).unwrap(), "mine", "{path:?}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn earlier_skills_that_cannot_come_back_are_named() {
        let earlier = ["https://me:token@example.test/o/r", "--ref", "rel"].map(String::from);
        let by_hand = "codex plugin marketplace add https://example.test/o/r --ref rel";
        let gone = Path::new("no-such-codex");
        let fail = put_back(gone, &earlier, Fail::new(Reason::Config, "disk is full"));
        assert!(
            fail.message.starts_with("disk is full; "),
            "{}",
            fail.message
        );
        assert!(fail.message.ends_with(by_hand), "{}", fail.message);
        let fail = put_back(gone, &earlier, Fail::new(Reason::Interrupted, "cancelled"));
        assert!(fail.next.unwrap().ends_with(by_hand));
    }

    #[test]
    fn reads_how_codex_got_its_marketplace() {
        let git = r#"
[marketplaces.criminalip]
source_type = "git"
source = "https://example.test/o/r"
ref = "rel"
sparse_paths = ["skills", ".claude-plugin"]
"#;
        assert_eq!(
            registration(git).unwrap().join(" "),
            "https://example.test/o/r --ref rel --sparse skills --sparse .claude-plugin"
        );
        let local = "[marketplaces.criminalip]\nsource = '\\\\?\\C:\\my skills'\n";
        assert_eq!(registration(local).unwrap(), [r"\\?\C:\my skills"]);
        assert_eq!(registration("[marketplaces.other]\nsource = 'x'\n"), None);
    }

    #[test]
    fn both_manifests_name_the_version_and_the_skills_that_are_counted() {
        let codex = SKILLS.get_file(".codex-plugin/plugin.json").unwrap();
        let codex: Value = serde_json::from_slice(codex.contents()).unwrap();
        assert_eq!(codex["version"], version());
        assert_eq!(codex["skills"].as_array().unwrap().len(), skill_count());
    }

    #[test]
    fn the_menu_marks_one_item_and_ends_as_one_line() {
        let mut shown = String::new();
        let menu = Menu(Palette(false));
        menu.format_select_prompt(&mut shown, "Install for:")
            .unwrap();
        for (item, active) in [("Codex", false), ("Both", true)] {
            shown.push('\n');
            menu.format_select_prompt_item(&mut shown, item, active)
                .unwrap();
        }
        assert_eq!(
            shown,
            "Install for:\n  ↑/↓ move  Enter select  Esc cancel\n\n   (○) Codex\n → (●) Both"
        );
        let mut done = String::new();
        menu.format_select_prompt_selection(&mut done, "Install for:", "Both")
            .unwrap();
        assert_eq!(done, "Install for: Both");
    }

    #[test]
    fn an_agent_is_told_only_of_the_tools_on_this_pc() {
        let one = needs_agent(&[Tool::Codex]);
        assert_eq!(one.reason, Reason::Usage);
        assert!(one.message.starts_with("nothing was changed"));
        let next = one.next.unwrap();
        assert!(
            next.contains("--agent codex'") && !next.contains("claude"),
            "{next}"
        );
        let both = needs_agent(&Tool::ALL).next.unwrap();
        for ids in ["claude", "codex", "claude,codex"] {
            assert!(
                both.contains(&format!("'cip setup --agent {ids}'")),
                "{both}"
            );
        }
    }
}
