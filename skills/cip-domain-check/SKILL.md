---
name: cip-domain-check
description: "Gives an instant verdict on a domain or URL from Criminal IP's domain list with the cip CLI (`cip domain check`). Use when the analyst asks whether a domain or URL is safe, malicious or phishing, or wants a quick domain reputation check. Also use when the analyst asks to scan a domain for its certificates, exposed files or technologies: this skill never scans, and the analyst starts a scan by typing /cip:cip-domain-full (in Codex, $cip:cip-domain-full). Also use when interpreting `cip domain check` output. Verdicts change over time, so check here rather than judging the domain from its name."
---

# Domain verdict

Read `references/shared-rules.md` in this skill's folder before running cip.

```bash
cip domain check <domain-or-url> [<domain-or-url> ...]
```

- `classified` is `registered` (in CIP's list, with `data.result` and `data.type`), `unknown` (in the list without a verdict) or `unregistered` (not in the list, `data` is null). Only `registered` carries a verdict.
- `data.reg_dtime` is when the domain entered CIP's list.
- This skill never starts a scan. A scan makes CIP visit the site, so the analyst starts it with `/cip:cip-domain-full <domain>` (in Codex, `$cip:cip-domain-full <domain>`); tell them so when they ask for one.
