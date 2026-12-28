---
name: cip-ip-network
description: Answers yes-or-no network questions about an IP with the cip CLI, covering VPN, Tor or proxy exits (`cip ip vpn`), hosting or cloud ranges (`cip ip hosting`), and whether it is a safe public DNS resolver (`cip ip safe-dns`). Use when the analyst asks if an IP is a VPN, Tor exit, proxy or anonymizer, a cloud or hosting server, or a public DNS resolver, or whether activity from an IP can be attributed to its owner. Also use when interpreting the output of these commands. Criminal IP data changes over time, so check here rather than answering from memory.
---

# IP network type

Read `references/shared-rules.md` in this skill's folder before running cip.

| Question | Command |
|---|---|
| VPN, Tor, proxy or anonymizer exit | `cip ip vpn <ip>` |
| Hosting or cloud range | `cip ip hosting <ip>` |
| Public DNS resolver, and whether it is safe | `cip ip safe-dns <ip>` |

Run only the command for the property asked about.

## Fields

- `vpn`: `is_vpn`, `is_tor`, `is_proxy`, `is_anonymous_vpn`, `vpn_info`.
- `hosting`: `is_hosting`, `hosting_info.cloud_ip_range_matching` (`ip_range`, `cloud_service`), `hosting_info.as_name_include_hosting_or_cloud`, `hosting_info.domain_exist_more_than_5`.
- `safe-dns`: `is_safe_dns_server`, and `reason` (`is_malicious_ip`, `opened_unusual_port`, `has_dns_vulnerability`, `is_unpublic_dns`).
- `false` means CIP's data does not list the IP for that property. It does not prove the opposite.
- A hosting range, a VPN exit or a public resolver is shared by many parties. The owner in whois is the provider, not whoever ran the service, so attributing activity to that owner needs other evidence.
