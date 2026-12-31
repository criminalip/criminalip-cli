# Criminal IP CLI

[![Release](https://img.shields.io/github/v/release/criminalip/criminalip-cli)](https://github.com/criminalip/criminalip-cli/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-docs.criminalip.io-informational)](https://docs.criminalip.io)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)

**Criminal IP CLI** (`cip`) is the official command-line interface for [Criminal IP](https://www.criminalip.io), a cyber threat intelligence search engine.

Investigate IP addresses, discover internet-facing assets, and assess domain risks from your terminal. Use it in security workflows and CI/CD pipelines, or let AI agents such as Claude Code and Codex work with it.

[Quick start](#quick-start) · [Usage](#usage) · [AI agents](#ai-agent-integration) · [Automation](#automation) · [Credits](#credits) · [Installation](#installation) · [Reference](docs/reference.md) · [Documentation](https://docs.criminalip.io)

## Features

- **IP intelligence:** threat scores, open ports, known vulnerabilities, ownership, and VPN, Tor, and proxy indicators for public IPv4 addresses
- **Asset search:** internet-facing hosts and services by country, port, product, and other filters
- **Domain intelligence:** domain reputation and detailed scan reports
- **AI agent integration:** skills for Claude Code and Codex, installed with one command
- **Automation:** JSON, CSV, YAML, and NDJSON output, built-in jq filters, and documented exit codes
- **Credit visibility:** the credit cost of every command, with `cip commands`
- **Standalone binary:** a single executable for macOS, Linux, and Windows, with no runtime to install

## Quick start

You need a [Criminal IP account](https://search.criminalip.io/register) with an API key. If your account has no key yet, generate one on the [My Information](https://search.criminalip.io/mypage/information) page first.

**1. Install**

macOS and Linux:

```bash
curl -fsSL https://packages.criminalip.io/cli/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://packages.criminalip.io/cli/install.ps1 | iex
```

> [!TIP]
> To review the installer first, read the [shell script](https://packages.criminalip.io/cli/install.sh) or the [PowerShell script](https://packages.criminalip.io/cli/install.ps1). For other ways to install, see [Installation](#installation).

**2. Authenticate** in a new terminal:

```bash
cip auth login    # authenticate through your browser
cip auth status   # check which key is in use
```

To enter an API key instead, for example over SSH, run `cip auth login --with-key`. See [Authentication](https://docs.criminalip.io/cli/authentication/).

**3. Look up an IP address** (1 credit):

```bash
cip ip summary 8.8.8.8 -o short
```

**Sample output with fictional data** (not the result for the address above):

```text
IP:              203.0.113.7
Inbound:         Critical
Outbound:        Moderate
Malicious:       true
Owner:           Example Hosting
Country:         NL
Hostname:        host.example.net
Domains:         3
Flags:           vpn hosting scanner
Abuse reports:   12
Vulnerabilities: 4
Open ports:      3
TCP:             22! 80 443
```

`!` marks a port with a known vulnerability.

## Usage

These are the most common commands. For all commands and options, see [Commands](https://docs.criminalip.io/cli/commands/) or run `cip <command> --help`.

### IP intelligence

All `ip` commands cost 1 credit per IP address.

```bash
cip ip summary 1.1.1.1 8.8.8.8 -o short   # threat summary
cip ip report 1.1.1.1 --full              # all ports, vulnerabilities, and connected domains
cip ip malicious 1.1.1.1                  # malicious verdict and associated hacking groups
cip ip vpn -i ips.txt --csv > vpn.csv     # VPN, Tor, and proxy check for a list of addresses
```

### Asset and exploit search

Start with `search stats` to see how many hosts match:

```bash
cip search help                               # filters and syntax (free)
cip search stats 'country: kr port: 3389'     # counts and distributions (1 credit)
cip search assets 'ip: 1.1.1.1'               # matching hosts and services (1 credit per record)
cip search exploits 'cve_id: CVE-2014-0160'   # public exploits (1 credit per exploit, Starter plan or higher)
```

`search assets` returns one page of up to 100 records by default. Request additional pages with `-P`. Each page adds to the cost. An unrecognized filter name returns 0 results, not an error. Separate filters with spaces, not commas: a comma can cause a filter to be ignored and return more records, which costs more credits.

### Domain intelligence

Check the reputation of a domain without scanning it (1 credit):

```bash
cip domain check example.com
```

`unregistered` means that the domain is not on Criminal IP's domain list. It does not mean that the domain is safe.

> [!WARNING]
> A scan sends real traffic to the target site. Scan only sites that you are authorized to test. Full scans are listed publicly unless you add `--private`. Lite scans are always public. `cip` cannot remove a public result.

Run a full scan that is not listed publicly (20 credits, Starter plan or higher), then get the report (1 credit):

```bash
cip domain full scan YOUR_DOMAIN --private --wait   # prints the final status with the scan_id
cip domain full report SCAN_ID
```

## AI agent integration

With Claude Code or Codex already installed, add the Criminal IP skills:

```bash
cip setup
```

Restart the agent, then ask in your own words:

- "Check the reputation of 1.1.1.1."
- "How many hosts in Korea expose RDP?"
- "Is example.com a known phishing domain?"

The skills use your existing `cip` login, so never paste an API key into a chat. Requests from an agent use credits, and one prompt can trigger several requests. If the agent asks for network access or approval, grant only what the task needs.

> [!IMPORTANT]
> Hooks guard against unintended domain scans. In Codex, they do nothing until you approve them in `/hooks`. The hooks are a safeguard, not a guarantee, so use your agent's permission rules to enforce limits.

For the list of skills and the scan rules, see [Agent Skills](https://docs.criminalip.io/skills/).

## Automation

In CI, set the `CIP_API_KEY` environment variable. `cip` does not write that key to disk.

```bash
cip ip summary 1.1.1.1 --jq '.ip_scoring.inbound'                 # a single value, no jq required
cip search assets 'ip: 1.1.1.1' -f ip_address,open_port_no --csv  # selected fields as CSV
cip ip summary -i ips.txt -S                                      # one JSON line per address (NDJSON)
```

Results go to stdout. Notices and errors go to stderr, and a failure is a single line of JSON. The exit code is `0` on success and nonzero on failure.

> [!IMPORTANT]
> A batch lookup exits with `0` if at least one input succeeds, even when all others fail. In that case, stderr has an error object with `"reason":"partial"` and a `failed` list. Check it before you treat the batch as complete.

See [Output formats](https://docs.criminalip.io/cli/output/), [Exit codes and errors](https://docs.criminalip.io/cli/exit-codes/), and [Configuration](https://docs.criminalip.io/cli/configuration/).

## Credits

Most lookups use credits from your Criminal IP plan.

| Command | Credits |
|---|---|
| `ip` commands | 1 per address |
| `search stats`, `search count` | 1 |
| `search assets` | 1 per record returned, up to 100 per page |
| `search exploits` | 1 per exploit returned (Starter plan or higher) |
| `domain check` | 1 per domain |
| `domain full scan` | 10 |
| `domain full scan --private` | 20 (Starter plan or higher) |
| `domain lite scan` | 3 |
| `domain full report`, `domain lite report` | 1 |
| Scan status, `search help`, and all other commands | 0 |

`cip commands` shows the list for your installed version.

By default, `cip` caches eligible API responses on your computer for one hour. A request served from the cache uses no credits, and `cip` says so on stderr. Use `--no-cache` to request fresh data. A failed request can still use credits: see [API behavior](docs/reference.md#api-behavior).

## Installation

The [install commands](#quick-start) work on macOS, Linux, and Windows. To choose a version or folder, or to download `cip` directly, see [Install](https://docs.criminalip.io/cli/install/).

Packages for Debian and Ubuntu (`.deb`), Fedora and RHEL (`.rpm`), Alpine (`.apk`), and Arch Linux are also available. See the [installation guide](docs/installation.md#linux-packages), which also covers [building from source](docs/installation.md#build-from-source) and [uninstalling](docs/installation.md#uninstall).

To update an installation from the install script:

```bash
cip update
```

## Security and privacy

- **API keys** are stored in the Windows Credential Manager or the macOS keychain. On Linux, or if the keychain is not available, they are stored as plain text in `credentials.json` in your data folder.
- **Telemetry:** `cip` does not collect or send usage analytics. Requests include the `cip` version, operating system, and architecture.
- **Update checks** run at most once a day. Set `CIP_NO_UPDATE_NOTIFIER=1` to turn them off.
- **Cached responses** are stored unencrypted on your computer. Delete them with `cip config cache clear`.

To report a vulnerability, follow the [security policy](SECURITY.md). Do not disclose it in a public issue, and never include API keys in a report.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to build and test Criminal IP CLI.

## License

[Apache License 2.0](LICENSE). Copyright 2026 AI SPERA Inc. The licenses of the software inside `cip` are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
