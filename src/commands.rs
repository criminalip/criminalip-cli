use super::json::{Value, object, scalar};

#[rustfmt::skip]
const COMMAND_TABLE: &[(&str, &str, bool, &str)] = &[
    ("cip ip summary <ip>...", "1 per IP", false, "Threat summary: score, open ports, detection flags. Start here for IPs."),
    ("cip ip info <ip>...", "1 per IP", false, "Ownership and location only: ISP, organization, ASN, coordinates."),
    ("cip ip report <ip>... [--full]", "1 per IP", false, "Lists of ports, CVEs and connected domains, up to 20 of each; --full for all."),
    ("cip ip vpn <ip>...", "1 per IP", false, "Is it a VPN, Tor or proxy exit?"),
    ("cip ip hosting <ip>...", "1 per IP", false, "Is it in a hosting or cloud range?"),
    ("cip ip malicious <ip>...", "1 per IP", false, "Malicious verdict, hacking groups (actor), IDS/vuln/scan counts."),
    ("cip ip suspicious <ip>...", "1 per IP", false, "Threat level, issue flags, abuse reports."),
    ("cip ip privacy-threat <ip>...", "1 per IP", false, "Exposed webcam, IoT, admin page or NAS."),
    ("cip ip safe-dns <ip>...", "1 per IP", false, "Is it a safe public DNS server, and why."),
    ("cip search stats <query>", "1", false, "Counts and six distributions for a filter query. Start here for searches."),
    ("cip search count <query>", "1", false, "Number of matching hosts only."),
    ("cip search assets <query> [-p N] [-P N]", "returned records (page of 100)", false, "Host list; multi-page with -P."),
    ("cip search exploits <query> [--offset N]", "1 per returned exploit", false, "Public exploits for a CVE or EDB-ID; one page per call, --offset to page."),
    ("cip search help", "0 (no network)", false, "Filter names, syntax, examples, pitfalls."),
    ("cip domain check <domain>...", "1 per domain", false, "Instant verdict from CIP's domain list. Start here for domains."),
    ("cip domain full scan <domain> [--public] [--wait]", "10 (--wait adds only 0-credit status polls)", true, "Start a public full scan (certificates, exposed files, tech stack). CIP visits the site. --wait prints the final status."),
    ("cip domain full scan <domain> --private [--wait]", "20 (--wait adds only 0-credit status polls)", true, "Start a full scan kept out of the public list. CIP visits the site. --wait prints the final status."),
    ("cip domain full status <scan_id> [--wait]", "0", false, "Full scan progress; safe to poll; --wait blocks until final."),
    ("cip domain full report <scan_id>", "1", false, "Finished full scan result."),
    ("cip domain lite scan <domain> [--wait]", "3 (--wait adds only 0-credit status polls)", true, "Start a lite scan (domain score, DNS, mapped IPs); always public. CIP visits the site. --wait prints the final status."),
    ("cip domain lite status <scan_id> [--wait]", "0", false, "Lite scan progress; safe to poll; --wait blocks until final."),
    ("cip domain lite report <scan_id>", "1", false, "Finished lite scan result."),
    ("cip auth login|status|logout", "0", false, "Browser login or key entry, inspect, revoke and delete the stored key."),
    ("cip setup [--agent claude,codex]", "0", false, "Install or update the Criminal IP skills in Claude Code and Codex; --agent installs without asking."),
    ("cip config print|path|auth|templates", "0", false, "Effective settings, data dir, named keys, output templates."),
    ("cip config get|set|unset <key> [value]", "0", false, "Read, write or remove one config.yaml key (the keys of 'config print'); not the API key."),
    ("cip config cache clear", "0", false, "Delete the cached answers (read commands reuse an answer for cache.ttl, default 1h)."),
    ("cip commands", "0", false, "This table: credit cost and write flag of each command."),
    ("cip update [--check]", "0", false, "Update cip to the latest version; --check only prints whether there is one."),
    ("cip completion bash|zsh|fish|powershell", "0", false, "Shell completion script."),
    ("cip version | cip -v | cip --version", "0", false, "Build information."),
];

pub fn table() -> Value {
    Value::Array(
        COMMAND_TABLE
            .iter()
            .map(|&(command, credit, write, description)| {
                object([
                    ("command", command.into()),
                    ("credit", credit.into()),
                    ("write", Value::Bool(write)),
                    ("description", description.into()),
                ])
            })
            .collect(),
    )
}

pub fn short(n: &Value) -> String {
    let Value::Array(rows) = n else {
        return String::new();
    };
    let mut out = String::new();
    for r in rows {
        let write = if scalar(r, "write") == "true" {
            "  [WRITE]"
        } else {
            ""
        };
        out.push_str(&format!(
            "{}\n    credits: {}{}\n    {}\n",
            scalar(r, "command"),
            scalar(r, "credit"),
            write,
            scalar(r, "description")
        ));
    }
    out
}
