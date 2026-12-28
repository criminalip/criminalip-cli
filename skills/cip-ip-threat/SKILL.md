---
name: cip-ip-threat
description: Checks an IP for threat evidence in Criminal IP with the cip CLI, covering the malicious verdict and linked hacking groups (`cip ip malicious`), threat level, issue flags and abuse reports (`cip ip suspicious`), and exposed webcams, IoT devices, admin pages or NAS (`cip ip privacy-threat`). Use when the analyst asks whether an IP is malicious, dangerous or reported for abuse, which hacking group or threat actor uses it, or whether it exposes cameras, NAS or admin pages. Also use when interpreting the output of these commands. Criminal IP data changes over time, so check here rather than answering from memory.
---

# IP threat evidence

Read `references/shared-rules.md` in this skill's folder before running cip.

| Question | Command |
|---|---|
| Malicious? Which hacking group? | `cip ip malicious <ip>` |
| Threat level, issue flags, abuse reports | `cip ip suspicious <ip>` |
| Exposed webcam, IoT device, admin page or NAS | `cip ip privacy-threat <ip>` |

Run only the command for the property asked about. Each costs 1 credit per IP.

## Fields

- `malicious`: `is_malicious` is CIP's verdict. `is_actor` and `actor.data[]` (`name`, `actor_dtime`) are hacking-group links with the date of the link.
- Direct observation: `scanning_record` (hits on CIP's sensors) and `ids` (IDS alerts). List entries: `ip_category.data[]` (`type`, `detect_source`, `confirmed_time`). An empty `detect_source` names no source.
- `privacy-threat`: `webcam`, `iot`, `admin_page`, `nas` (each `count` and `data`), plus `other_ports`.
- `timestamp` is when the answer was fetched; the `*_dtime` and `confirmed_time` fields are when CIP recorded each item.

## Judgment

- A hacking group in the response does not settle attribution; the analyst confirms it. For indicators that do not support attribution, see `references/attribution-noise.md` in this skill's folder.
- No verdict (`is_malicious` false, no actor) does not mean safe.
