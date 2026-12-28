---
name: cip-search-count
description: Counts the hosts and services matching a Criminal IP filter query with the cip CLI and breaks them down by country, AS, port, service, product and favicon (`cip search stats`, `cip search count`). Use when the analyst asks how many, how widespread, or for a distribution or breakdown, such as how many RDP servers are exposed in a country. Host lists go to cip-search-assets; writing or fixing a query goes to cip-search-query. Also use when interpreting `cip search stats` or `cip search count` output. Counts change daily, so get them here rather than from memory.
---

# Search counts

Read `references/shared-rules.md` in this skill's folder before running cip.

| Question | Command |
|---|---|
| How many, and how they spread (default) | `cip search stats '<query>'` |
| Only the number | `cip search count '<query>'` |

A query is `filter: value` conditions joined with spaces, never commas: `country: kr port: 3389`. For filter names and syntax, see cip-search-query or run `cip search help`.

## Reading the result

- `search count` prints only the number, so check the query with `cip search stats`; soon after `search count` its answer normally comes from the cache.
- `data.groups` shows how CIP parsed the query. Every intended condition must appear under `filters`. A condition missing there, or listed under `keywords`, was not applied, and the count is for a different query.
- `data.count` counts service records, one IP and port each, not machines or devices. `data.result.*_agg` lists the top values by country, AS, port, service, product and favicon.
- A count is what CIP has collected and indexed, not an internet-wide total.
- Zero results: check `data.groups` first. If the query parsed as intended, CIP may not scan that port or hold that data, so zero is not "not exposed".
