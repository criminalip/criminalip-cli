---
name: cip-domain-lite
description: Reads an existing Criminal IP lite scan of a domain by its scan ID with the cip CLI (`cip domain lite status`, `cip domain lite report`). Lite scans are always public, so this skill does not start one; a private scan runs through /cip:cip-domain-full (in Codex, $cip:cip-domain-full). Runs only when the analyst invokes it by name.
disable-model-invocation: true
---

# Domain lite scan

Read `references/shared-rules.md` in this skill's folder before running cip.

A lite scan is always public: CIP visits the site and the result joins its public scan list. This plugin does not start one, and its hook blocks `cip domain lite scan`. For a new scan, point the analyst to `/cip:cip-domain-full` (in Codex, `$cip:cip-domain-full`), which can run a private full scan.

With a scan ID:

1. `cip domain lite status <scan_id>`, repeated in separate calls until `state` is `done`. `failed` and `no_website` are final too: there is no report, so tell the analyst and stop. If `not_found` is still the answer after 2 minutes, the ID is wrong, or belongs to a full scan or to another account: stop and say so. Do not use `--wait`; a Bash call stops at 10 minutes.
2. `cip domain lite report <scan_id>`.
