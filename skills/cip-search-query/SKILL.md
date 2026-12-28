---
name: cip-search-query
description: Writes and debugs Criminal IP search queries using the cip CLI's offline filter reference (`cip search help`), covering filter names, syntax, translation from other engines, and why a query returns zero or a strange count. Use when the analyst asks how to write a Criminal IP query, which filter to use, how to translate a Shodan, Censys or FOFA query, or why a search returns nothing or too much.
---

# Search queries

Read `references/shared-rules.md` in this skill's folder before running cip.

Run `cip search help` first. It lists the filters with examples, the syntax and known pitfalls, and makes no network call.

## Syntax

- Conditions are `filter: value`, joined with spaces: `product: nginx port: 8443 country: jp`. Never join them with commas; CIP silently drops a filter.
- A name that is not a filter becomes a free-text keyword, without an error.
- `OR` binds looser than the space between conditions. `country: kr port: 3389 OR port: 22` means (Korea and 3389) or port 22 anywhere. Group with parentheses: `country: kr (port: 3389 OR port: 22)`.
- A quoted value matches as a whole and is far narrower than the same words unquoted: `title: "Sign in"`. For titles that contain several words, repeat the filter: `title: sign title: in`.
- Some filters work although `cip search help` does not list them, such as `jarm`. Confirm each in `data.groups`.

## Translating other engines

Map each condition to a CIP filter from `cip search help` (for example Shodan `http.title` to `title`, `org` to `org_name`). Drop conditions with no CIP filter and say so.

## Debugging zero or odd counts

Run `cip search stats '<query>'` and read `data.groups`: every intended condition must be under `filters`. A missing condition, a keyword where a filter was meant, or an OR without parentheses explains most wrong counts. If the query parsed as intended and still returns zero, CIP may not hold that data.
