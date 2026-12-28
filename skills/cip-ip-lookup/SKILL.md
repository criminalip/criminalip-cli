---
name: cip-ip-lookup
description: Looks up a known IP address in Criminal IP with the cip CLI, covering threat score, owner, ISP, ASN, country, open ports, CVEs and connected domains (`cip ip summary`, `cip ip info`, `cip ip report`). Use when the analyst asks what an IP is, who owns or runs it, where it is, which ports or services are open, which vulnerabilities it has, or wants a full IP report. VPN, Tor, proxy, hosting and public-DNS questions go to cip-ip-network; malicious verdicts, hacking groups and exposed cameras or NAS go to cip-ip-threat. Also use when interpreting the output of these commands. Criminal IP data changes over time, so look an IP up here rather than answering from memory, even for a well-known address.
---

# IP lookup

Read `references/shared-rules.md` in this skill's folder before running cip.

| Question | Command |
|---|---|
| What is this IP, is anything risky open (default) | `cip ip summary <ip>` |
| Only who owns it: ISP, organization, ASN, location | `cip ip info <ip>` |
| Ports with their banners, CVEs, connected domains, whois history, up to 20 of each | `cip ip report <ip>` |
| Every port or every CVE | `cip ip report <ip> --full` |

Several IPs go in one call: `cip ip summary <ip> <ip>`.

Without `--full`, a section of 20 records may be cut. `--full` returns every record and runs to several MB. Save it to a file and read only the fields needed with `-f` or `--jq`.

## Fields

- `summary`: `ip_scoring` (`inbound`, `outbound`, `is_malicious`), `summary.connection.ip_address_owner`, `summary.detection.*` flags, `summary.security.open_ports`, `current_open_ports.TCP[]` and `UDP[]`, `issue[]`.
- `report`: `score` (`inbound`, `outbound`), `issues.is_*` flags, `port.data[]` (`open_port_no`, `socket`, `protocol`, `port_status`, `banner`, `software[]`, `confirmed_time`), `vulnerability.data[]`, `whois.data[]`, `domain.data[]`, `hostname.data[]`.
- `timestamp` is when the answer was fetched. `port.data[].confirmed_time` is when CIP last observed that port, and `port_status` describes that moment, not today.
- `whois.data[]` can hold several records with different owners or countries. Report each with its `confirmed_time`.
- Zero open ports means CIP has not observed any, not that the host exposes nothing.
