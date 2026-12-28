---
name: cip-search-assets
description: Fetches the hosts and services (IP, port, service, product, page title) that match a Criminal IP filter query with the cip CLI (`cip search assets`), 100 records per page. Use when the analyst wants a host or IP list, or an export of matching services to CSV or a file. Counts and distributions go to cip-search-count. Also use when interpreting a host list fetched with `cip search assets`.
---

# Search host lists

Read `references/shared-rules.md` in this skill's folder before running cip.

1. Size the list with `cip search stats '<query>'` and check `data.groups` (cip-search-count).
2. Over 1,000 records: tell the analyst the size and ask how many to fetch before going on.
3. Fetch and save to a file:

```bash
cip search assets '<query>' -f ip_address,open_port_no,title -P <pages> -o json --streaming=false > hosts.json
cip search assets '<query>' -f ip_address,open_port_no --csv --streaming=false -P <pages> > hosts.csv
```

- Keep the single quotes around the query: in double quotes the shell would run a `$(...)` in it.
- Keep `-o json` or `--csv`, and `--streaming=false`, when writing a file: without them the analyst's settings decide the format of the file.
- A page is 100 records. `-p N` is the first page, `-P N` how many pages from there. No flag limits the record count below a page.
- `-S` streams the records as NDJSON.
- `-f` keeps only the listed fields. Record fields include `ip_address`, `open_port_no`, `service_name`, `product`, `title`, `country`, `as_name`, `has_cve` and `scan_dtime` (when CIP scanned that service).
- `total` is every match; `returned` is how many records this call fetched. A list with `returned` below `total` is partial.
- Before saying hosts in a list share an operator, read `references/attribution-noise.md` in this skill's folder: tool defaults such as a default JARM or certificate are shared by unrelated operators, whatever their count.
