---
name: cip-domain-full
description: Runs a Criminal IP full scan of a domain with the cip CLI, private or public as the analyst chooses, and reads its result, covering certificates, exposed files, technology stack, DNS records and mapped IPs (`cip domain full scan`, `cip domain full status`, `cip domain full report`). Runs only when the analyst invokes it by name, because the scan makes Criminal IP visit the target site.
disable-model-invocation: true
---

# Domain full scan

Read `references/shared-rules.md` in this skill's folder before running cip.

Run these steps in order. If the analyst already has a scan ID, start at step 3.

1. Unless the analyst already said which, ask with AskUserQuestion whether to run a private or a public scan, and say that CIP will visit the site either way. If AskUserQuestion is not available, ask in the reply and wait.
   - Private (recommended): the result stays out of CIP's public list. It costs more; `cip commands` lists the costs.
   - Public: the result joins CIP's public list, where anyone can see what the scan found, such as exposed files and the origin IP. cip has no command that removes it.
2. `cip domain full scan <domain> --private`, or `--public` if the analyst chose public, and note the `scan_id`. Always pass one of the two: with neither, cip scans publicly. The plugin's hook asks the analyst to confirm either scan. In Codex, whose hooks cannot ask, the hook blocks the scan instead: give the analyst that command to run in their own terminal, and continue at step 3 with the `scan_id` they share.
   If the scan call errored, timed out or lost its output, do not run it again: tell the analyst a new scan visits the site again and is billed again, and run it only if they say so.
3. `cip domain full status <scan_id>`, repeated in separate calls until `state` is `done`. Do not use `--wait`: it can block for up to 30 minutes, and a Bash call stops at 10. `failed` and `no_website` are final too: there is no report, so tell the analyst and stop. `not_found` right after the scan starts means wait a few seconds and poll again; if it is still `not_found` after 2 minutes, stop and say so.
4. `cip domain full report <scan_id>`. The report is large: save it to a file and read the parts needed with `--jq`.

## Report fields

- `data.report_time` is when CIP scanned the site.
- `data.main_domain_info` (`domain_score`, `title`, `real_ip`, `dns_ip_asn`, `domain_created`, `domain_registrar`), `data.mapped_ip[]`, `data.connected_ip[]`.
- `data.file_exposure.*` (exposed `git_config`, `phpinfo`, `ds_store`, `docker_registry` and similar), `data.certificates[]`, `data.main_certificate`, `data.technologies[]`, `data.dns_record.*`.
- An IP the domain resolves to can be a CDN edge rather than the origin server; `real_ip` is CIP's view of the origin.
