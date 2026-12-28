use std::io::Read;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::{NoExpand, Regex};

use super::{CipError, Fail, Reason, signal};

fn refused<T>(text: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::new(Reason::Input, text))
}

fn pattern(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| panic!("constant pattern {p}: {e}"))
}

pub fn refang(s: &str) -> String {
    static DOT: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\\\."));
    static COLON: LazyLock<Regex> = LazyLock::new(|| pattern(r"\[\s*:\s*\]|\(\s*:\s*\)|\\:"));
    static SLASH: LazyLock<Regex> = LazyLock::new(|| pattern(r"\[\s*/\s*\]|\(\s*/\s*\)"));
    static HXXP: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)^hxxps?://"));
    let s = DOT.replace_all(s.trim(), NoExpand("."));
    let s = COLON.replace_all(&s, NoExpand(":"));
    let s = SLASH.replace_all(&s, NoExpand("/"));
    HXXP.replace(&s, |c: &regex::Captures| {
        c[0].replace('x', "t").replace('X', "T")
    })
    .into_owned()
}

fn reserved_range(a: u8, b: u8, c: u8) -> Option<&'static str> {
    Some(match (a, b, c) {
        (0, _, _) => "\"this network\" (0.0.0.0/8)",
        (10, _, _) => "private (10.0.0.0/8)",
        (127, _, _) => "loopback (127.0.0.0/8)",
        (100, 64..=127, _) => "CGNAT (100.64.0.0/10)",
        (169, 254, _) => "link-local (169.254.0.0/16)",
        (172, 16..=31, _) => "private (172.16.0.0/12)",
        (192, 168, _) => "private (192.168.0.0/16)",
        (192, 0, 0) => "protocol assignment (192.0.0.0/24)",
        (198, 18..=19, _) => "benchmarking (198.18.0.0/15)",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "documentation (RFC 5737)",
        (224.., _, _) => "multicast/reserved (224.0.0.0/3)",
        _ => return None,
    })
}

pub fn public_ipv4(value: &str) -> Result<String, Fail> {
    let value = value.trim();
    let Ok(ip) = value.parse::<Ipv4Addr>() else {
        return refused(format!(
            "{value:?} is not an IPv4 address (IPv6, domains and URLs are not accepted here)"
        ));
    };
    let [a, b, c, _] = ip.octets();
    match reserved_range(a, b, c) {
        Some(name) => refused(format!(
            "{value} is a {name} address; Criminal IP only looks up public IPv4"
        )),
        None => Ok(value.to_string()),
    }
}

pub fn ipv4_literal(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

static SCHEME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z][A-Za-z0-9+.-]*:"));

fn host_of(value: &str) -> Option<String> {
    if SCHEME.is_match(value) {
        let uri: ureq::http::Uri = value.parse().ok()?;
        if !matches!(
            uri.scheme_str()?.to_ascii_lowercase().as_str(),
            "http" | "https"
        ) {
            return None;
        }
        // `Uri` lets a port that is not a number through.
        let bad_port = uri
            .authority()?
            .as_str()
            .rsplit('@')
            .next()?
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.contains('[') && port.parse::<u16>().is_err());
        return uri.host().filter(|_| !bad_port).map(str::to_string);
    }
    (!value.contains(['/', ' ', '?', '#', '@', '\t'])).then(|| value.to_string())
}

fn valid_hostname(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && labels.len() >= 2
        // A name that ends in a number is an IPv4 address to every resolver, such as 192.168.1.
        && !labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// A URL with a scheme as a browser sends it (the host in punycode, the path and query
/// percent-encoded as UTF-8), or a bare host in punycode; both by UTS #46.
fn to_ascii(value: &str) -> Result<String, CipError> {
    if SCHEME.is_match(value) {
        url::Url::parse(value).map(String::from).map_err(Into::into)
    } else {
        idna::domain_to_ascii(value).map_err(|_| "not a valid internationalized name".into())
    }
    .map_err(|source| CipError::Punycode {
        value: value.to_string(),
        source,
    })
}

pub fn domain_target(value: &str) -> Result<String, Fail> {
    let value = value.trim();
    let value = &if value.is_ascii() {
        value.to_string()
    } else {
        to_ascii(value)?
    };
    if !(3..=500).contains(&value.chars().count()) {
        return refused("domain must be 3 to 500 characters");
    }
    let Some(host) = host_of(value).filter(|h| !h.is_empty()) else {
        return refused(format!("{value:?} is not a hostname or http(s) URL"));
    };
    if ipv4_literal(&host) {
        return refused(format!(
            "{host:?} is an IP address; use 'cip ip summary' instead"
        ));
    }
    if !valid_hostname(&host) {
        return refused(format!("hostname {host:?} does not follow DNS rules"));
    }
    Ok(value.to_string())
}

/// Equal for spellings of one target: the case of its host, punycode, a URL without its last `/`.
pub fn target_key(value: &str) -> String {
    to_ascii(value).unwrap_or_else(|_| value.to_string())
}

pub fn scan_id(value: &str) -> Result<String, Fail> {
    let value = value.trim();
    let ok = (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        return refused(
            "scan id may contain only letters, digits, '_' and '-' (1 to 64 characters)",
        );
    }
    Ok(value.to_string())
}

pub fn search_query(value: &str) -> Result<String, Fail> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 1000 {
        return refused("query must be 1 to 1000 characters");
    }
    Ok(value.to_string())
}

pub const LAST_PAGE: i64 = 1000;

pub fn page(n: i64) -> Result<i64, Fail> {
    if (1..=LAST_PAGE).contains(&n) {
        Ok(n)
    } else {
        Err(Fail::usage(format!(
            "--page must be between 1 and {LAST_PAGE}"
        )))
    }
}

/// A pipe, named or not, may never end, so Ctrl-C ends the wait.
pub fn read_text(file: &str, flag: &str) -> Result<String, Fail> {
    let path = file.to_string();
    let read = signal::wait(move || {
        if path != "-" {
            return std::fs::read(path);
        }
        let mut data = Vec::new();
        std::io::stdin().read_to_end(&mut data).map(|_| data)
    })?;
    // Ctrl-C ends the program before a pipe too, and its text is then cut short.
    if signal::cancelled() {
        return Err(Fail::new(Reason::Interrupted, "cancelled"));
    }
    read.map(|data| decode(&data))
        .or_else(|e| refused(format!("cannot read {flag} {file}: {e}")))
}

/// PowerShell 5.1 starts a file with a byte order mark, and `>` writes it in UTF-16.
pub fn decode(data: &[u8]) -> String {
    match data {
        [0xff, 0xfe, rest @ ..] => {
            let units = rest.as_chunks().0.iter().copied().map(u16::from_le_bytes);
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(data).into_owned(),
    }
}

/// A comma stays in its URL unless another URL follows it.
fn split_urls(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, _) in line.match_indices(',') {
        let next = refang(&line[i + 1..]).to_ascii_lowercase();
        if next.starts_with("http://") || next.starts_with("https://") {
            parts.push(&line[start..i]);
            start = i + 1;
        }
    }
    parts.push(&line[start..]);
    parts
}

pub fn gather_inputs(args: &[String], input_file: &str) -> Result<Vec<String>, Fail> {
    let text = match input_file {
        "" => args.join("\n"),
        file => read_text(file, "--input-file")?,
    };
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // A comma is legal in a URL's path, so a line that holds a URL is one target.
    // A comment is a whole line, commas included.
    let lines = text.lines().filter(|l| !l.trim_start().starts_with('#'));
    let parts = lines.flat_map(|line| {
        if refang(line).contains("://") {
            split_urls(line)
        } else {
            line.split(',').collect()
        }
    });
    for part in parts {
        let value = refang(part);
        if !value.is_empty() && !value.starts_with('#') && seen.insert(value.clone()) {
            out.push(value);
        }
    }
    if out.is_empty() {
        return refused(
            "no targets given; pass them as arguments or with --input-file (use - for stdin)",
        );
    }
    Ok(out)
}

pub fn gather_ips(args: &[String], input_file: &str) -> Result<Vec<String>, Fail> {
    gather_inputs(args, input_file)?
        .iter()
        .map(|raw| public_ipv4(raw))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err<T>(r: Result<T, Fail>) -> String {
        r.err().map(|f| f.message).unwrap_or_default()
    }

    #[test]
    fn reads_the_files_powershell_writes() {
        let text = "1.1.1.1\r\n8.8.8.8\r\n";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode(text.as_bytes()), text);
        assert_eq!(decode(format!("\u{feff}{text}").as_bytes()), text);
        assert_eq!(decode(&[&[0xff, 0xfe], &utf16[..]].concat()), text);
    }

    #[test]
    fn a_comma_before_a_url_ends_the_one_before_it() {
        let line = "https://a.com/x,y,https://b.com/?u=1,2, hxxps[:]//c[.]com/z";
        assert_eq!(
            gather_inputs(&[line.to_string()], "").unwrap(),
            [
                "https://a.com/x,y",
                "https://b.com/?u=1,2",
                "https://c.com/z"
            ]
        );
    }

    #[test]
    fn a_comment_holds_no_targets() {
        let path = std::env::temp_dir().join(format!("cip-comment-{}", std::process::id()));
        std::fs::write(&path, " # seen: 1.1.1.1, 8.8.8.8\n9.9.9.9, 1.0.0.1\n").unwrap();
        let inputs = gather_inputs(&[], &path.to_string_lossy()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(inputs, ["9.9.9.9", "1.0.0.1"]);
    }

    #[test]
    fn spellings_of_one_target_have_one_key() {
        for (one, other) in [
            ("Example.COM", "example.com"),
            ("xn--BCHER-kva.example", "b\u{fc}cher.example"),
            ("https://WWW.Example.com", "https://www.example.com/"),
            (
                "https://b\u{fc}cher.example",
                "https://xn--bcher-kva.example/",
            ),
        ] {
            assert_eq!(target_key(one), target_key(other), "{one}");
        }
        assert_ne!(target_key("https://a.com/A"), target_key("https://a.com/a"));
    }

    #[test]
    fn ips() {
        assert_eq!(public_ipv4(" 1.1.1.1 ").unwrap(), "1.1.1.1");
        assert!(err(public_ipv4("10.0.0.1")).contains("private (10.0.0.0/8)"));
        assert!(err(public_ipv4("100.64.0.1")).contains("CGNAT"));
        assert!(err(public_ipv4("192.0.0.8")).contains("protocol assignment"));
        for ip in ["198.18.0.1", "198.19.255.254"] {
            assert!(err(public_ipv4(ip)).contains("benchmarking"), "{ip}");
        }
        for ip in ["192.0.1.1", "198.17.0.1", "198.20.0.1"] {
            assert_eq!(public_ipv4(ip).unwrap(), ip);
        }
        for bad in [
            "01.1.1.1",
            "::ffff:1.1.1.1",
            "1.1.1.256",
            "2001:db8::1",
            "example.com",
            "",
        ] {
            assert!(
                err(public_ipv4(bad)).contains("is not an IPv4 address"),
                "{bad}"
            );
        }
    }

    #[test]
    fn domains_and_urls() {
        for (url, good) in [
            ("http://user:pw@evil.com/x", true),
            ("http://user:pw@evil.com:8080/x", true),
            ("http://user:pw@evil.com:port/x", false),
        ] {
            assert_eq!(host_of(url).as_deref(), good.then_some("evil.com"), "{url}");
        }
        for ok in [
            "example.com",
            "a-b.example.co.kr",
            "https://example.com/a?b=c",
            "HTTP://Example.com:8080",
        ] {
            assert_eq!(domain_target(&format!(" {ok} ")).unwrap(), ok, "{ok}");
        }
        assert!(err(domain_target("ab")).contains("3 to 500"));
        assert!(err(domain_target("localhost")).contains("DNS rules"));
        assert!(err(domain_target("-a.example.com")).contains("DNS rules"));
        assert!(err(domain_target("192.168.1")).contains("DNS rules"));
        assert!(err(domain_target("http://127.1/")).contains("DNS rules"));
        assert!(err(domain_target("1.2.3.4")).contains("IP address"));
        assert!(err(domain_target("http://1.2.3.4/x")).contains("IP address"));
        for bad in [
            "ftp://example.com",
            "example.com/path",
            "a b.com",
            "http://",
            "http://[::1]/",
        ] {
            assert!(domain_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn non_ascii_hosts_are_sent_in_punycode() {
        for (input, sent) in [
            ("네이버.한국", "xn--950bt9s8xi.xn--3e0b707e"),
            (" 네이버.한국 ", "xn--950bt9s8xi.xn--3e0b707e"),
            (
                "https://한국.kr/경로?q=값",
                "https://xn--3e0b707e.kr/%EA%B2%BD%EB%A1%9C?q=%EA%B0%92",
            ),
            ("Example.COM", "Example.COM"),
            ("HTTPS://Example.COM/A", "HTTPS://Example.COM/A"),
        ] {
            assert_eq!(domain_target(input).unwrap(), sent, "{input}");
        }
        for bad in [
            "xn--zz.한국",
            "https://xn--zz.한국/",
            "네이버.한국/경로",
            "한국",
        ] {
            let fail = domain_target(bad).unwrap_err();
            assert_eq!(fail.reason, Reason::Input, "{bad}");
        }
    }

    #[test]
    fn refangs_defanged_input() {
        assert_eq!(refang(" 8[.]8[ . ]8(.)8 "), "8.8.8.8");
        assert_eq!(
            refang("hXXps[:]//example{.}com[/]a"),
            "hTTps://example.com/a"
        );
        assert_eq!(refang(r"example\.com"), "example.com");
        assert_eq!(refang("hxxp://a[.]b"), "http://a.b");
        for host in ["xhxxp", "hxxp.example", "hxxps.example", "hxxpshop.example"] {
            assert_eq!(refang(host), host);
        }
    }

    #[test]
    fn text_that_is_no_target_is_refused_as_input() {
        for (text, as_ip, as_domain) in [
            (
                "héllo wörld",
                r#""héllo wörld""#,
                r#""xn--hllo wrld-b4a2m" is not a hostname or http(s) URL"#,
            ),
            (
                "👍🏽 thumbs",
                r#""👍🏽 thumbs""#,
                r#""xn-- thumbs-hc94ftua" is not a hostname or http(s) URL"#,
            ),
            (
                "日本語",
                r#""日本語""#,
                r#"hostname "xn--wgv71a119e" does not follow DNS rules"#,
            ),
            (
                "e\u{301}",
                r#""e\u{301}""#,
                r#"hostname "xn--9ca" does not follow DNS rules"#,
            ),
            (
                "İstanbul",
                r#""İstanbul""#,
                r#"hostname "xn--istanbul-o0e" does not follow DNS rules"#,
            ),
            (
                "straße",
                r#""straße""#,
                r#"hostname "xn--strae-oqa" does not follow DNS rules"#,
            ),
            (
                "ılık ırmak",
                r#""ılık ırmak""#,
                r#""xn--lk rmak-qfbbc" is not a hostname or http(s) URL"#,
            ),
            (
                "👨\u{200d}👩\u{200d}👧 family",
                r#""👨\u{200d}👩\u{200d}👧 family""#,
                r#""👨\u{200d}👩\u{200d}👧 family" cannot be converted to punycode: not a valid internationalized name"#,
            ),
            (
                "a\u{a0}b",
                r#""a\u{a0}b""#,
                r#""a b" is not a hostname or http(s) URL"#,
            ),
        ] {
            let ip = gather_ips(&[text.to_string()], "").unwrap_err();
            assert_eq!(ip.reason, Reason::Input, "{text:?}");
            assert_eq!(
                ip.message,
                format!(
                    "{as_ip} is not an IPv4 address (IPv6, domains and URLs are not accepted here)"
                )
            );
            let domain = domain_target(text).unwrap_err();
            assert_eq!(domain.reason, Reason::Input, "{text:?}");
            assert_eq!(domain.message, as_domain);
        }
        let none = gather_inputs(&[String::new()], "").unwrap_err();
        assert_eq!(none.reason, Reason::Input);
        assert_eq!(
            none.message,
            "no targets given; pass them as arguments or with --input-file (use - for stdin)"
        );
        let query = search_query("").unwrap_err();
        assert_eq!(query.reason, Reason::Input);
        assert_eq!(query.message, "query must be 1 to 1000 characters");
    }

    #[test]
    fn gathers_targets() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let got = gather_inputs(&args(&["1.1.1.1,8[.]8.8.8", "#x", "1.1.1.1", ""]), "").unwrap();
        assert_eq!(got, ["1.1.1.1", "8.8.8.8"]);
        let urls = [
            "https://www.example.com/news,1.html",
            "hxxps[:]//example[.]com/a,b",
            "a.com,b.com",
        ];
        assert_eq!(
            gather_inputs(&args(&urls), "").unwrap(),
            [
                "https://www.example.com/news,1.html",
                "https://example.com/a,b",
                "a.com",
                "b.com"
            ]
        );
        let file = std::env::temp_dir().join(format!("cip-targets-{}.txt", std::process::id()));
        std::fs::write(&file, urls.join("\n")).unwrap();
        let from_file = gather_inputs(&[], &file.to_string_lossy());
        let _ = std::fs::remove_file(&file);
        assert_eq!(from_file.unwrap(), gather_inputs(&args(&urls), "").unwrap());
        assert!(gather_inputs(&args(&[",,"]), "").is_err());
        assert!(gather_ips(&args(&["10.0.0.1"]), "").is_err());
    }
}
