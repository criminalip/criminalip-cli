use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::builder::styling::{AnsiColor, Style};
use semver::Version;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::api::{note, spinner};
use super::cli::UpdateArgs;
use super::client::new_agent;
use super::misc::platform;
use super::output::{self, Output, write_stdout};
use super::settings::{Settings, write_private};
use super::{Done, Fail, Reason, signal, stderr_line};

const RELEASES: &str = "https://packages.criminalip.io/cli";
const INSTALL_GUIDE: &str = "https://docs.criminalip.io/cli/install/";
const DAY_SECS: u64 = 24 * 60 * 60;
const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a command that ended sooner waits for the check.
const CHECK_WAIT: Duration = Duration::from_secs(1);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_DOWNLOAD: u64 = 100 * 1024 * 1024;
const RUN_AGAIN: &str = "check the network or proxy, then run the same command again";

#[derive(Default, Serialize, Deserialize)]
struct State {
    checked_at: u64,
    /// When `latest` was last read, which a failed check leaves alone.
    #[serde(default)]
    read_at: u64,
    #[serde(default)]
    latest: String,
}

/// A file of its own: the check thread may write its state while the command is ending.
#[derive(Default, Serialize, Deserialize)]
struct Shown {
    shown_at: u64,
}

fn wanted(quiet: bool, terminal: bool, var: impl Fn(&str) -> bool) -> bool {
    terminal && !quiet && !var("CIP_NO_UPDATE_NOTIFIER") && !var("CI")
}

fn version(text: &str) -> Option<Version> {
    Version::parse(text.trim().trim_start_matches('v')).ok()
}

fn running() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("cargo accepts only semver")
}

/// A distribution that updates cip itself sets this when it builds.
fn updated_elsewhere() -> bool {
    option_env!("CIP_DISABLE_UPDATE_CHECK").is_some()
}

fn notices_wanted(s: &Settings) -> bool {
    let var = |name: &str| std::env::var_os(name).is_some();
    !updated_elsewhere() && wanted(s.quiet, std::io::stderr().is_terminal(), var)
}

/// Only a development build reads another address: one set by a page an agent read would
/// otherwise choose the program that replaces cip.
fn releases() -> String {
    std::env::var("CIP_RELEASES_URL")
        .ok()
        .filter(|_| cfg!(debug_assertions))
        .unwrap_or_else(|| RELEASES.to_string())
}

fn state_path(s: &Settings) -> PathBuf {
    s.data_dir.join("update-check.json")
}

fn shown_path(s: &Settings) -> PathBuf {
    s.data_dir.join("update-notice.json")
}

fn read<T: DeserializeOwned + Default>(path: &Path) -> T {
    std::fs::read(path)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default()
}

fn save<T: Serialize>(path: &Path, value: &T) {
    if let Ok(data) = serde_json::to_vec(value) {
        let _ = write_private(path, &data);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A clock that went back past the last time counts as due too.
fn due(last: u64, now: u64) -> bool {
    last > now || now - last >= DAY_SECS
}

/// The day's check, on its own thread while the command runs.
pub struct Check {
    done: Receiver<()>,
    until: Instant,
}

/// The day is saved before the check, so an unreachable server delays one command a day, not
/// every command.
pub fn start(s: &Settings) -> Option<Check> {
    if !notices_wanted(s) {
        return None;
    }
    let path = state_path(s);
    let last: State = read(&path);
    if !due(last.checked_at, now()) {
        return None;
    }
    save(
        &path,
        &State {
            checked_at: now(),
            ..last
        },
    );
    let (tx, done) = channel();
    std::thread::spawn(move || {
        if let Ok(latest) = latest(&releases(), CHECK_TIMEOUT) {
            save(&path, &checked(&latest));
        }
        let _ = tx.send(());
    });
    Some(Check {
        done,
        until: Instant::now() + CHECK_WAIT,
    })
}

/// A command such as `cip` or `cip version` ends before any server can answer, and the thread
/// would end with it.
fn wait(check: Option<Check>) {
    if let Some(check) = check {
        let left = check.until.saturating_duration_since(Instant::now());
        let _ = check.done.recv_timeout(left);
    }
}

fn checked(latest: &Version) -> State {
    State {
        checked_at: now(),
        read_at: now(),
        latest: latest.to_string(),
    }
}

/// `progress` gets the bytes read so far and the size of the file, when the server names it.
fn get(url: &str, timeout: Duration, progress: impl Fn(u64, Option<u64>)) -> Result<Vec<u8>, Fail> {
    let failed = |reason, why: String| Fail {
        next: Some(RUN_AGAIN.to_string()),
        ..Fail::new(reason, format!("GET {url}: {why}"))
    };
    let sent = |e: ureq::Error| match e {
        ureq::Error::Timeout(_) => failed(Reason::Timeout, e.to_string()),
        e => failed(Reason::Network, e.to_string()),
    };
    let mut reply = new_agent()
        .get(url)
        .header("Accept", "*/*")
        .config()
        .timeout_global(Some(timeout))
        .https_only(url.starts_with("https://"))
        .build()
        .call()
        .map_err(sent)?;
    if !reply.status().is_success() {
        let status = reply.status().as_u16();
        return Err(failed(Reason::Network, format!("HTTP {status}")));
    }
    let size = reply.body().content_length();
    let mut body = reply.body_mut().with_config().limit(MAX_DOWNLOAD).reader();
    let mut data = Vec::new();
    let mut part = [0; 64 * 1024];
    loop {
        match body.read(&mut part) {
            Ok(0) => return Ok(data),
            Ok(n) => data.extend_from_slice(&part[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(sent(e.into())),
        }
        progress(data.len() as u64, size);
    }
}

fn latest(releases: &str, timeout: Duration) -> Result<Version, Fail> {
    #[derive(Deserialize)]
    struct Latest {
        version: String,
    }
    let url = format!("{releases}/latest.json");
    let body = get(&url, timeout, |_, _| {})?;
    serde_json::from_slice::<Latest>(&body)
        .ok()
        .and_then(|latest| version(&latest.version))
        .ok_or_else(|| Fail::new(Reason::BadResponse, format!("{url} names no version")))
}

fn notice(this: &Version, latest: &str, colour: bool) -> Option<String> {
    let latest = version(latest).filter(|latest| latest > this)?;
    let green = if colour {
        AnsiColor::BrightGreen.on_default().bold()
    } else {
        Style::new()
    };
    Some(format!(
        "{green}A new version of Criminal IP CLI is available: v{this} → v{latest}{green:#}\nRun 'cip update' to update."
    ))
}

/// Above the first screen, every time: no result there could be buried under it.
pub fn greet(s: &Settings, check: Option<Check>) {
    wait(check);
    if !notices_wanted(s) {
        return;
    }
    let latest = read::<State>(&state_path(s)).latest;
    if let Some(text) = notice(&running(), &latest, !s.no_color) {
        stderr_line(&format!("{text}\n"));
    }
}

pub fn notify(s: &Settings, check: Option<Check>) {
    wait(check);
    if !notices_wanted(s) || !due(read::<Shown>(&shown_path(s)).shown_at, now()) {
        return;
    }
    let latest = read::<State>(&state_path(s)).latest;
    if let Some(text) = notice(&running(), &latest, !s.no_color) {
        stderr_line(&format!("\n{text}"));
        save(&shown_path(s), &Shown { shown_at: now() });
    }
}

pub fn run(args: &UpdateArgs, s: &Settings) -> Done {
    let this = running();
    if args.check == Some(true) {
        return check(&this, s);
    }
    // Before the network: once another update replaces this file, Linux no longer names its path.
    let exe = std::env::current_exe()
        .and_then(|exe| exe.canonicalize())
        .map_err(|e| Fail::new(Reason::Internal, format!("cannot find this program: {e}")))?;
    let base = releases();
    let mut sp = spinner(s, "Checking for a new version...");
    let latest = signal::wait({
        let base = base.clone();
        move || latest(&base, UPDATE_TIMEOUT)
    })??;
    sp.stop();
    save(&state_path(s), &checked(&latest));
    if latest <= this {
        note(s, &format!("[cip] v{this} is the latest version"));
        return Ok(0);
    }
    match installed(&exe) {
        Installed::Directly(path) => {
            note(s, &format!("[cip] v{this} -> v{latest}"));
            let mut sp = spinner(s, "Downloading...");
            let show = sp.downloader();
            let binary = signal::wait(move || download(&base, &latest, show))??;
            sp.stop();
            note(s, "[cip] checksum ok");
            replace(&path, &binary).map_err(|e| not_replaced(&path, &e))?;
            note(s, &format!("[cip] updated: {}", path.display()));
            if s.plugin_dir().exists() {
                note(s, "[cip] run 'cip setup' to update the agent skills too");
            }
            Ok(0)
        }
        Installed::Package(package) => {
            note(
                s,
                &format!("[cip] v{latest} is available (this is v{this})"),
            );
            note(
                s,
                &format!("[cip] cip was installed from {}; run:", package.name),
            );
            write_stdout(&format!("{}\n", package.command(&latest))).map(|()| 0)
        }
        Installed::Unknown => {
            note(
                s,
                &format!("[cip] v{latest} is available (this is v{this})"),
            );
            note(
                s,
                &format!(
                    "[cip] cip update does not replace {}; update it the way you installed it, or follow the install guide:",
                    exe.display().to_string().trim_start_matches(r"\\?\")
                ),
            );
            write_stdout(&format!("{INSTALL_GUIDE}\n")).map(|()| 0)
        }
    }
}

fn not_replaced(path: &Path, e: &std::io::Error) -> Fail {
    // Only an update on Windows leaves the old program under this name.
    let old = PathBuf::from(format!("{}.replaced", path.display()));
    let next = if path.exists() {
        format!(
            "close other cip processes, check that you can write to {}, then run the same command again",
            path.parent().unwrap_or(path).display()
        )
    } else if old.exists() {
        format!(
            "cip is missing: rename {} back to {}",
            old.display(),
            path.display()
        )
    } else {
        format!("cip is missing: install it again, see {INSTALL_GUIDE}")
    };
    Fail {
        next: Some(next),
        ..Fail::new(
            Reason::Config,
            format!("cannot replace {}: {e}", path.display()),
        )
    }
}

fn check(this: &Version, s: &Settings) -> Done {
    let state: State = read(&state_path(s));
    let latest = match version(&state.latest)
        .filter(|latest| latest >= this && !due(state.read_at, now()))
    {
        Some(latest) => latest,
        None => {
            let latest = signal::wait(|| latest(&releases(), CHECK_TIMEOUT))??;
            save(&state_path(s), &checked(&latest));
            latest
        }
    };
    let answer = serde_json::json!({
        "current": this.to_string(),
        "latest": latest.to_string(),
        "update_available": latest > *this,
    });
    // One line unless a flag asks for another shape.
    if s.format_set || s.jq.is_some() || !s.fields.is_empty() {
        output::emit(s, &Output::generic(), &answer)?;
    } else {
        write_stdout(&format!("{answer}\n"))?;
    }
    Ok(0)
}

enum Installed {
    /// By an install block of the README.
    Directly(PathBuf),
    Package(&'static Package),
    Unknown,
}

struct Package {
    name: &'static str,
    /// Exits with 0 when the package manager owns the file given as its last argument.
    owner: &'static [&'static str],
    suffix: &'static str,
    install: &'static str,
}

const PACKAGES: [Package; 4] = [
    Package {
        name: "a deb package",
        owner: &["dpkg", "-S"],
        suffix: "deb",
        install: "sudo apt install",
    },
    Package {
        name: "an rpm package",
        owner: &["rpm", "-qf"],
        suffix: "rpm",
        install: "sudo dnf install",
    },
    Package {
        name: "an apk package",
        owner: &["apk", "info", "--who-owns"],
        suffix: "apk",
        install: "sudo apk add --allow-untrusted",
    },
    Package {
        name: "an Arch package",
        owner: &["pacman", "-Qo"],
        suffix: "pkg.tar.zst",
        install: "sudo pacman -U",
    },
];

impl Package {
    fn command(&self, latest: &Version) -> String {
        let (os, arch) = platform();
        let file = format!("criminalip-cli_{latest}_{os}_{arch}.{}", self.suffix);
        format!(
            "curl -fsSLO {RELEASES}/releases/v{latest}/{file} && {} ./{file}",
            self.install
        )
    }

    fn owns(&self, exe: &Path) -> bool {
        std::process::Command::new(self.owner[0])
            .args(&self.owner[1..])
            .arg(exe)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
}

/// `exe` has its links followed, so a link to a package manager's copy is not taken for a direct
/// install.
fn installed(exe: &Path) -> Installed {
    if updated_elsewhere() {
        return Installed::Unknown;
    }
    if let Some(path) = direct_paths().into_iter().find(|path| is_file(path, exe)) {
        return Installed::Directly(path);
    }
    if exe != Path::new("/usr/bin/cip") {
        return Installed::Unknown;
    }
    PACKAGES
        .iter()
        .find(|package| package.owns(exe))
        .map_or(Installed::Unknown, Installed::Package)
}

fn direct_paths() -> Vec<PathBuf> {
    let (base, places): (_, &[&str]) = if cfg!(windows) {
        ("LOCALAPPDATA", &[r"Programs\cip\cip.exe"])
    } else {
        ("HOME", &[".local/bin/cip", "bin/cip"])
    };
    std::env::var_os(base).map_or_else(Vec::new, |dir| {
        places
            .iter()
            .map(|place| Path::new(&dir).join(place))
            .collect()
    })
}

fn is_file(path: &Path, exe: &Path) -> bool {
    path.parent()
        .and_then(|dir| dir.canonicalize().ok())
        .zip(path.file_name())
        .is_some_and(|(dir, name)| dir.join(name) == exe)
}

fn download(
    releases: &str,
    latest: &Version,
    progress: impl Fn(u64, Option<u64>),
) -> Result<Vec<u8>, Fail> {
    let (os, arch) = platform();
    let suffix = if cfg!(windows) { "zip" } else { "tar.gz" };
    let file = format!("cip_{latest}_{os}_{arch}.{suffix}");
    let dir = format!("{releases}/releases/v{latest}");
    let sums = get(&format!("{dir}/checksums.txt"), DOWNLOAD_TIMEOUT, |_, _| {})?;
    let archive = get(&format!("{dir}/{file}"), DOWNLOAD_TIMEOUT, progress)?;
    let bad = |why: String| Fail {
        next: Some("run the same command again; if it fails again, report this message".into()),
        ..Fail::new(
            Reason::BadResponse,
            format!("{why}; cip was not changed ({dir}/{file})"),
        )
    };
    let sums = String::from_utf8_lossy(&sums);
    let listed = listed_sum(&sums, &file)
        .ok_or_else(|| bad("checksums.txt does not list the file".into()))?;
    if !sha256(&archive).eq_ignore_ascii_case(listed) {
        return Err(bad("the checksum does not match".into()));
    }
    unpack(&archive).map_err(|e| bad(format!("cannot unpack the file: {e}")))
}

fn listed_sum<'a>(sums: &'a str, file: &str) -> Option<&'a str> {
    sums.lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .find(|(_, name)| name.trim_start_matches([' ', '*']).trim_end() == file)
        .map(|(sum, _)| sum)
}

fn sha256(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(windows)]
fn unpack(archive: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive))?;
    let mut binary = Vec::new();
    std::io::copy(&mut zip.by_name("cip.exe")?, &mut binary)?;
    Ok(binary)
}

#[cfg(unix)]
fn unpack(archive: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for entry in tar.entries()? {
        let mut entry = entry?;
        if entry.path()?.as_ref() == Path::new("cip") {
            let mut binary = Vec::new();
            std::io::copy(&mut entry, &mut binary)?;
            return Ok(binary);
        }
    }
    Err(std::io::ErrorKind::NotFound.into())
}

fn replace(path: &Path, binary: &[u8]) -> std::io::Result<()> {
    if binary.is_empty() {
        return Err(std::io::Error::other("the program in the release is empty"));
    }
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let mut fresh = tempfile::Builder::new()
        .prefix(".cip-update-")
        .tempfile_in(dir.unwrap_or(Path::new(".")))?;
    // The temporary file starts private, and a program without its bits cannot run.
    #[cfg(unix)]
    fresh
        .as_file()
        .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    std::io::Write::write_all(&mut fresh, binary)?;
    fresh.as_file().sync_all()?;
    // Closed before the swap, since Windows does not rename an open file. What a failed swap
    // leaves is removed when this goes out of scope.
    let fresh = fresh.into_temp_path();
    swap(path, &fresh)
}

#[cfg(unix)]
fn swap(path: &Path, fresh: &Path) -> std::io::Result<()> {
    std::fs::rename(fresh, path)
}

/// Windows lets a running program be renamed but not deleted or overwritten.
#[cfg(windows)]
fn swap(path: &Path, fresh: &Path) -> std::io::Result<()> {
    let old = replaced_path(path);
    std::fs::rename(path, &old)?;
    std::fs::rename(fresh, path).inspect_err(|_| {
        let _ = std::fs::rename(&old, path);
    })
}

#[cfg(windows)]
fn replaced_path(path: &Path) -> PathBuf {
    path.with_file_name("cip.exe.replaced")
}

/// The program an update replaced was still running then, so a later run deletes it.
#[cfg(windows)]
pub fn delete_replaced() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(replaced_path(&exe));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::{answer, serve};

    fn v(text: &str) -> Version {
        version(text).unwrap()
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cip-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tells_only_of_a_newer_release() {
        assert!(notice(&v("0.3.0"), "v0.3.1", false).is_some());
        for latest in ["0.3.0", "v0.2.9", "", "dev", "soon"] {
            assert_eq!(notice(&v("v0.3.0"), latest, false), None, "{latest:?}");
        }
        assert_eq!(version("dev"), None);
        assert_eq!(version("c3fab66"), None);
    }

    #[test]
    fn names_both_versions_in_bold_green() {
        let text = |colour| notice(&v("1.0.0"), "1.1.0", colour).unwrap();
        assert_eq!(
            text(false),
            "A new version of Criminal IP CLI is available: v1.0.0 → v1.1.0\nRun 'cip update' to update."
        );
        let green = text(true);
        assert!(
            green.starts_with("\u{1b}[1m\u{1b}[92mA new version"),
            "{green:?}"
        );
        assert!(green.contains("v1.1.0\u{1b}[0m\nRun"), "{green:?}");
    }

    #[test]
    fn only_on_a_terminal_without_quiet_ci_or_the_opt_out() {
        let none = |_: &str| false;
        assert!(wanted(false, true, none));
        assert!(!wanted(true, true, none));
        assert!(!wanted(false, false, none));
        for set in ["CIP_NO_UPDATE_NOTIFIER", "CI"] {
            assert!(!wanted(false, true, |name: &str| name == set), "{set}");
        }
    }

    #[cfg(unix)]
    fn pack(binary: &[u8]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut tar = tar::Builder::new(gz);
        for (name, data) in [("LICENSE", &b"text"[..]), ("cip", binary)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            tar.append_data(&mut header, name, data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[cfg(windows)]
    fn pack(binary: &[u8]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in [("LICENSE", &b"text"[..]), ("cip.exe", binary)] {
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file(name, options).unwrap();
            std::io::Write::write_all(&mut zip, data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn takes_the_program_out_of_a_release_whose_checksum_matches() {
        let program = b"\x7fthe new cip\0\xff".repeat(1000);
        let archive = pack(&program);
        let (os, arch) = platform();
        let suffix = if cfg!(windows) { "zip" } else { "tar.gz" };
        let file = format!("cip_0.4.0_{os}_{arch}.{suffix}");
        let http = |body: &[u8]| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            [head.as_bytes(), body].concat()
        };
        let sums = |sum: &str| http(format!("{sum}  {file}\n").as_bytes());
        let (base, server) = serve(vec![
            sums(&sha256(&archive)),
            http(&archive),
            sums(&sha256(b"another file")),
            http(&archive),
        ]);
        let get = || download(&base, &v("0.4.0"), |_, _| {});
        assert!(get().unwrap() == program);
        let fail = get().unwrap_err();
        assert_eq!(fail.reason, Reason::BadResponse);
        assert!(fail.message.contains("the checksum does not match"));
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("GET /releases/v0.4.0/checksums.txt "));
        assert!(seen[1].starts_with(&format!("GET /releases/v0.4.0/{file} ")));
    }

    #[test]
    fn due_once_a_day() {
        assert!(due(0, 1_000_000));
        assert!(!due(1_000_000, 1_000_000 + DAY_SECS - 1));
        assert!(due(1_000_000, 1_000_000 + DAY_SECS));
        assert!(due(2_000_000, 1_000_000));
    }

    #[test]
    fn reads_the_version_of_latest_json() {
        let (base, server) = serve(vec![
            answer(r#"{"version":"v0.4.0","date":"2026-12-14"}"#),
            "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 20\r\n\r\n{\"version\":\"v9.9.9\"}",
            answer("<html>"),
        ]);
        assert_eq!(latest(&base, CHECK_TIMEOUT).unwrap(), v("0.4.0"));
        assert_eq!(
            latest(&base, CHECK_TIMEOUT).unwrap_err().reason,
            Reason::Network
        );
        assert_eq!(
            latest(&base, CHECK_TIMEOUT).unwrap_err().reason,
            Reason::BadResponse
        );
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("GET /latest.json "), "{}", seen[0]);
        assert!(!seen[0].to_lowercase().contains("x-api-key"), "{}", seen[0]);
    }

    #[test]
    fn a_wrong_or_missing_checksum_stops_the_download() {
        let (os, arch) = platform();
        let suffix = if cfg!(windows) { "zip" } else { "tar.gz" };
        let line = format!("{}  cip_0.4.0_{os}_{arch}.{suffix}\n", "0".repeat(64));
        let (base, server) = serve(vec![
            answer(&line),
            answer("not the file"),
            answer("0000  another_file\n"),
            answer("not the file"),
        ]);
        for why in ["does not match", "does not list"] {
            let fail = download(&base, &v("0.4.0"), |_, _| {}).unwrap_err();
            assert_eq!(fail.reason, Reason::BadResponse);
            assert!(fail.message.contains(why), "{}", fail.message);
        }
        server.join().unwrap();
    }

    #[test]
    fn tells_how_much_of_the_file_is_here() {
        let (base, server) = serve(vec![answer("twelve bytes")]);
        let last = std::cell::Cell::new((0, None));
        let data = get(&base, CHECK_TIMEOUT, |got, size| last.set((got, size))).unwrap();
        assert_eq!(data, b"twelve bytes");
        assert_eq!(last.get(), (12, Some(12)));
        server.join().unwrap();
    }

    #[test]
    fn reads_a_sum_by_its_whole_file_name() {
        let sums = "aa  x_cip.zip\nbb *cip.zip\r\ncc  cip.zip.sig\n";
        assert_eq!(listed_sum(sums, "cip.zip"), Some("bb"));
        assert_eq!(listed_sum(sums, "cip"), None);
    }

    #[test]
    fn replaces_the_program_and_leaves_no_new_file_behind() {
        let dir = folder("replace");
        let path = dir.join("cip.exe");
        std::fs::write(&path, "old").unwrap();
        replace(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !["cip.exe", "cip.exe.replaced"].contains(&name.as_str()))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_swap_keeps_the_old_program() {
        let dir = folder("swap");
        let path = dir.join("cip.exe");
        std::fs::write(&path, "old").unwrap();
        assert!(swap(&path, &dir.join("missing")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn says_how_to_get_a_missing_program_back() {
        let dir = folder("missing");
        let path = dir.join("cip.exe");
        let next = |path: &Path| {
            let e = std::io::ErrorKind::PermissionDenied.into();
            not_replaced(path, &e).next.unwrap()
        };
        assert!(next(&path).contains("install it again"));
        std::fs::write(dir.join("cip.exe.replaced"), "old").unwrap();
        assert!(next(&path).contains("cip.exe.replaced back to"));
        std::fs::write(&path, "old").unwrap();
        assert!(next(&path).ends_with("run the same command again"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_the_install_folder_itself_is_a_direct_install() {
        let dir = folder("where");
        let path = dir.join("cip.exe");
        std::fs::write(&path, "x").unwrap();
        let exe = path.canonicalize().unwrap();
        assert!(is_file(&path, &exe));
        assert!(!is_file(&dir.join("bin").join("cip.exe"), &exe));
        assert!(matches!(installed(&exe), Installed::Unknown));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_package_is_updated_with_its_own_manager() {
        let line = PACKAGES[0].command(&v("0.3.6"));
        let (os, arch) = platform();
        assert_eq!(
            line,
            format!(
                "curl -fsSLO https://packages.criminalip.io/cli/releases/v0.3.6/criminalip-cli_0.3.6_{os}_{arch}.deb && sudo apt install ./criminalip-cli_0.3.6_{os}_{arch}.deb"
            )
        );
    }
}
