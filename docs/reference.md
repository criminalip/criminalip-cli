# Criminal IP CLI reference

The details behind the [README](../README.md). For installation and updates, see the [installation guide](installation.md). "CIP" stands for the Criminal IP API here.

- [Agent skills setup](#agent-skills-setup)
- [Conventions](#conventions): output, formats, exit codes, errors, cache
- [Settings](#settings)
- [Authentication](#authentication)
- [API behavior](#api-behavior)
- [Credits and scans](#credits-and-scans)

## Agent skills setup

```bash
cip setup                         # choose Claude Code, Codex or both
cip setup --agent claude,codex    # both, without a question
```

`cip setup` unpacks the plugin to `plugin/` in the data directory and adds it from there with `claude plugin` and `codex plugin`. Claude Code keeps reading that folder, so do not delete it.
Run it again after `cip update` to update the skills. A tool that already has this version is left alone, and a plugin you turned off stays off.
If the skills in a tool came from another address, `cip setup` asks before it replaces them. With `--agent` it changes nothing in that tool and exits with 2.
Esc at a question ends `cip setup` without a change.
Without a terminal and without `--agent`, it changes nothing and exits with 2.
[skills/README.md](../skills/README.md) covers the Codex hook approval, updates, and notes for each operating system.

To install the plugin from the repository instead:

```bash
claude plugin marketplace add criminalip/criminalip-cli
claude plugin install cip@criminalip

codex plugin marketplace add criminalip/criminalip-cli
codex plugin add cip@criminalip
```

## Conventions

| Item | Rule |
|---|---|
| Output | One result on stdout. By default it is the CIP answer with **only the envelope (`status` and `message`) removed**. Every other key, value, and key order stays as CIP sent it, except that an integer over 64 bits is rounded. An ip command adds the queried `ip` as the last key only when the answer object has no `ip` key, so that records in an array can be told apart. The CLI builds its own result only for `search assets` (the pages joined), `search count` (one number), `domain check` (a verdict object), scans and `status` (a state object), and a `report` that is not found (`found: false`) |
| `-o` | `json` (default, indented, CIP key order kept), `compact` (one line), `yaml` (YAML 1.2: a YAML 1.1 reader such as PyYAML takes a plain `NO` for false), `tree`, `short`, `template` (`--template <file>`), and `csv`. `short` is for people: `ip summary`, `info`, `report`, and `domain check` print a block of aligned labels, `search assets` and `exploits` print a table, `search stats`, `search help`, `status`, `auth status`, `commands`, and `version` have their own screens, and the rest print json with sorted keys. `-O` and `--output-format` are aliases of `-o`. A template that cannot be read or parsed exits with 2 **before CIP is called**. `--json` and `--csv` are the same as `-o json` and `-o csv`. Two different formats together exit with 2. `commands`, `version`, `config path`, `config auth list`, and `config templates export` default to `short` when no `-f` is given and neither `-o` nor the settings name a format. `short`, `template`, and `csv` show control characters, such as the escape codes a scanned host can put in a banner or a title, as JSON escapes like `\u001b`, so they cannot clear or recolor the terminal; `short` tables and `search stats` lines show tabs and line breaks that way too. `json` and `compact` keep the original bytes |
| Record | The unit that `-f` and `csv` work on, and `--jq` with `-S`. For `search assets` it is an element of `results[]`, for `search exploits` an element of `data.result[]`, and for other commands the result itself (each element, if the result is an array). `search count` prints one number, and `config print` and `config get` print YAML, so they ignore `-o`, `-f`, and `--jq` (a pair that no command takes, such as `--jq` with `-o yaml`, still exits with 2) |
| `-f` | A global flag of every command. It takes comma-separated dot paths to keep in each record (`-f ip,score.inbound`). A number is an array index. A name that meets an array applies to every element, and the nesting stays. A path that no record has prints `[cip] --fields: no record has <path>` on stderr |
| `--jq` | Runs a jq filter on the result with the built-in jaq, so jq does not need to be installed. It runs after `-f`, and strings print without quotes, with control characters other than tab and line break shown as JSON escapes like `\u001b` (the original bytes are in `-o json`). It works with json and compact only. It gets the whole result (`.results[].ip_address` for `search assets`), and with `-S` each record: one that the filter refuses is left out and reported as `partial`. `halt` is an error, and jaq lacks a few jq functions such as `@csv` and `@tsv` (use `-o csv` for a table). A wrong filter exits with 2 **before CIP is called**. In PowerShell 5.1, write a double quote inside the filter as `\"` |
| `csv` | One record per line. The columns follow the `-f` paths, or the leaf paths in the order they first appear. Arrays and objects are one-line JSON. When `-f` picks a field inside an array, an element without that field is `null` in it, so the columns pair up by position. A null cell is empty, and the header line is always there, and it is one empty name (`""`) when there is neither a record nor `-f` to name a column. When stdout is a file, a UTF-8 BOM goes first so that Excel reads non-ASCII text (a pipe or a terminal gets no BOM). A text cell that starts with `= + - @` or a tab gets a leading `'` so that Excel does not run it as a formula. PowerShell 5.1 re-encodes output it redirects, so make files for Excel in cmd or PowerShell 7 |
| `-v` | `cip -v` and `cip --version` are the same as `cip version`. They work at the top level only |
| `-S` | For commands with many assets or pages, prints one NDJSON line per item as it arrives (the `ip` commands, `domain check`, and `search assets`; the others ignore it). It works with json and compact only. With `--jq`, a text result is printed without quotes, so the lines are NDJSON only if the filter gives objects, arrays or numbers (or `@json`). When stdout closes early, as with `head -1`, no further input is looked up and the exit code is 2 |
| stderr | Write notices, credit warnings, retry logs, and the JSON line of a failed command. `-q` turns off the notices and logs. The failure line always prints. The spinner shows only when stderr is a terminal, and `cip update` shows its download there as a bar |
| Terminal notes | Only when stderr is a terminal and `-q` is off. A search with 0 results prints `[cip] no results; ...` (`search assets`, `exploits`, `stats`, and `count`). A scan that gets a scan_id prints `✓ full scan started (scan_id <id>); next: cip domain full status <id> --wait`. With `--wait` this line goes to a pipe too, before the wait begins, so a caller that stops early still has the ID. Pipes and agents see no other of these lines, and stdout and the exit code do not change |
| Exit codes | **0** success, **1** CIP, transport, or internal failure, **2** usage, input, key, settings, or output problem, **3** CIP answer of an unexpected shape, **124** timeout, **130** Ctrl-C. After Ctrl-C no further call is sent; a second Ctrl-C ends `cip` at once |
| Failure line | `{"reason":"api_key","message":"no API key. Run 'cip auth login', set CIP_API_KEY, or pass --api-key","next":"cip auth login"}` is one line that `jq` can read. `reason` is one of `usage`, `input`, `api_key`, `config`, `output` (exit 2), `api_error`, `network`, `internal` (1), `bad_response` (3), `timeout` (124), `interrupted` (130), and `partial` (0). `next` is one command to run or one sentence; for an unknown command or flag it is the command's `--help`, then a request to have the user run `cip update`, because an older `cip` lacks newer commands. `message` is cut at 240 bytes (`--debug` keeps it whole and also logs each request and answer on one line). Keys show as `***` |
| Partial failure | When some inputs of a multi-asset lookup fail, stdout gets the successes, stderr gets one `partial` line (`failed` lists `input`, `reason`, and `message` for each input), and the exit code is 0. `next` says so when CIP may have charged an input that got no answer. Ctrl-C in the middle also prints the successes and `failed`, but as `interrupted` with exit code 130. When all inputs fail, the line and exit code are those of Ctrl-C if it was pressed, otherwise of the first timeout, otherwise of the first call that failed (a record that `--jq` refused counts only when no call did), and `failed` lists every input. When a search fails on page 2 or later, stdout gets the pages received, and stderr gets the failure line with a `message` of `page N failed: ...` and its exit code. When a page has records but no count, the search stops there: stdout gets the pages received (`total` is null if no page gave one), and the exit code is 3 |
| Input checks | Private and reserved IPv4, IPv6, and malformed host names are refused **before CIP is called**. They cost 0 credits |
| Non-ASCII domains | A domain or URL with non-ASCII characters is sent as punycode, and stderr prints `[cip] bücher.example -> xn--bcher-kva.example`. When both spellings are given, the name is looked up once. The path and query of a URL are UTF-8 percent-encoded. A name that cannot be converted is an input error (exit 2) |
| Cache | Answers are kept for **1 hour**, and older ones are deleted when a new one is stored. The same key and the same request do not call CIP again (0 credits), and stderr prints `[cip] answer from cache (<age> old); --no-cache to call CIP again`. The cached commands are the 9 `ip` commands, `domain check`, `search stats`, `search count`, `search assets`, `search exploits`, `domain full report`, and `domain lite report`. Scans, `status`, and failed answers are not cached. An answer with `"status": 200` whose content has an unexpected shape (exit 3) is, because CIP charged it: `--no-cache` asks again |
| New version notice | Once a day `cip` reads `latest.json`, and a command that ends sooner waits up to 1 second for it. When a newer version exists, it prints `A new version of Criminal IP CLI is available: v<current> → v<new>` in bold green and `Run 'cip update' to update.` on stderr after the command ends, at most once a day. `cip` alone shows the same lines above its first screen every time. The notice shows only when stderr is a terminal, and `-q`, `CI`, or `CIP_NO_UPDATE_NOTIFIER` turns it off. stdout and the exit code do not change |
| What is sent | API requests and the `latest.json` request carry `User-Agent: cip-cli/<version> (<os>; <arch>)`, such as `cip-cli/1.0.1 (windows; amd64)`. No usage data (telemetry) is sent |
| Color | On when stdout is a terminal. `--no-color` and `NO_COLOR` turn it off, and `FORCE_COLOR` turns it on for pipes (`NO_COLOR` wins when both are set). Apart from the green new version notice and `cip setup` (green `✓`, red `✗`, and the yellow title and green row of its questions), green, yellow, and red are used only for threat scores, verdicts and detection flags: Safe and safe are green, Low, Moderate, suspicious, and unknown are yellow, and Dangerous, Critical, and malicious are red. In JSON, keys are bright blue, those verdicts take the same colors, `true` on a detection flag such as `is_malicious` or `vpn_ip` is red, null, brackets and commas are gray, and every other value keeps the terminal's color. All of them are bright colors of the 16 basic terminal colors, so the terminal's theme sets the exact shade, and terminals without 24-bit color, such as the macOS Terminal, show them too. YAML and tree keys are cyan. The IP or domain in `-o short` is bold. Help is colored under the same conditions: `cip` and `cip --help` have blue titles (`cip` alone also has blue command names), and the help of every other command has bold, underlined titles. Other text uses the terminal's default color. On Windows, `cip` turns on VT processing for the console at start, so color codes do not print as text in a Windows PowerShell 5.1 console |

## Settings

A flag wins over an environment variable, which wins over `config.yaml`, which wins over the default.

The data directory is `CIP_DATA_DIR` (`CIP_CONFIG_DIR` still works). Without it, the directory is `cip/` under the OS config directory
(`$XDG_CONFIG_HOME/cip` or `~/.config/cip` on Linux, `~/Library/Application Support/cip` on macOS, and `%AppData%\cip` on Windows). It holds `config.yaml`, `credentials.json`, `templates/`, `cache/`, `plugin/` (the agent skills that `cip setup` unpacks), `update-check.json`, `update-notice.json`, and the plugin's `plugin-update-check-*`.
`cip config path` prints the location, and `cip config print` prints the settings in effect.

```bash
cip config get timeouts.http        # the value in effect, one line (flag, then env, then file, then default)
cip config set timeouts.http 90s    # change one key in config.yaml; prints nothing on success
cip config unset timeouts.http      # go back to the default
cip config cache clear              # delete the cache
```

The keys are the dot paths that `cip config print` shows. A wrong key or value, or `streaming` together with an `output-format` other than json and compact, leaves the file alone and exits with 2. `set` and `unset` rewrite the file, so its comments are lost (stderr says so). When the file already has other wrong values, repair them one at a time; stderr names the next one.
The API key is not a setting. Store it with `cip auth login`.

| Key (config.yaml) | Flag | Environment variable | Default |
|---|---|---|---|
| `output-format` | `-o` (`-O`, `--output-format`, `--json`, `--csv`) | `CIP_OUTPUT_FORMAT` | json |
| `streaming` | `-S` | `CIP_STREAMING` | false |
| `no-color` | `--no-color` | `CIP_NO_COLOR`, `NO_COLOR`, `FORCE_COLOR` | false |
| `spinner.disabled` | `--no-spinner` | `CIP_SPINNER_DISABLED` | false |
| `spinner.start-stopwatch-after` | | `CIP_SPINNER_START_STOPWATCH_AFTER` | 5 (seconds) |
| `quiet` | `-q` | `CIP_QUIET` | false |
| `debug` | `--debug` | `CIP_DEBUG` | false |
| `base-url` | `--base-url` | `CIP_BASE_URL` | https://api.criminalip.io |
| `timeouts.http` | `--timeout-http` | `CIP_TIMEOUTS_HTTP` | 65s (one whole call, retries included; at most 120s) |
| `retry-strategy.max-attempts` | | `CIP_RETRY_STRATEGY_MAX_ATTEMPTS` | 2 (sends in all, the first included; 0 and 1 send once; at most 10) |
| `retry-strategy.base-delay` | | `CIP_RETRY_STRATEGY_BASE_DELAY` | 1s |
| `retry-strategy.max-delay` | | `CIP_RETRY_STRATEGY_MAX_DELAY` | 30s |
| `retry-strategy.backoff` | | `CIP_RETRY_STRATEGY_BACKOFF` | exponential (or fixed, linear) |
| `search.max-pages` | `-P` | `CIP_SEARCH_MAX_PAGES` | 1 (-1 is all, at most 100) |
| `templates.{ip,domain,search}.path` | `--template` | | built-in templates |
| `cache.ttl` | `--no-cache` (skip the cache for this call, then store the new answer) | `CIP_CACHE_TTL` | 1h (0 turns it off) |
| | | `CIP_NO_UPDATE_NOTIFIER` (any value) | new version notice on |

The key comes from `--api-key`, then `CIP_API_KEY`, then the active stored key. For several named keys, use `cip config auth add|list|activate|delete`. The next section covers storing keys and logging in.

**Where the key may go.** Any key goes over https, or over plain http only to this computer (`localhost`, `127.0.0.1`, `::1`). A stored key (from `cip auth login` or `config auth add`) goes only to `criminalip.io` and its subdomains, and to this computer. A call to this computer does not go through a proxy. Otherwise the command stops before calling (exit 2, `config`), and `next` asks you to check the base URL. To use a server elsewhere, give its key with `--api-key` or `CIP_API_KEY`.

## Authentication

```bash
cip auth login                       # log in to Criminal IP in the browser and store the account's API key
cip auth login --no-browser          # print the login URL on stderr instead of opening a browser
cip auth login --with-key --name ci  # enter a key yourself (hidden prompt in a terminal, stdin otherwise)
cip auth status                      # where the key comes from (flag, env, file, keychain) and whether it is a browser login; the key is masked
cip auth logout                      # revoke the login on the server, then delete the active key (--all deletes every key)
```

- **The browser login is the default.** It is OAuth 2.0 authorization code with PKCE (S256), for the public client `cip-cli`, with the scope `cip.apikey offline_access`.
  `cip` waits on `/callback` at a free port of `127.0.0.1` (5 minutes, Ctrl-C cancels). It trades the code for tokens, then gets the account's API key from `/oauth2/apikey`. A callback with a wrong `iss` ends the login with exit 2.
  The browser opens with `rundll32 url.dll,FileProtocolHandler` on Windows, `open` on macOS, and `xdg-open` on Linux. The URL is also printed on stderr every time.
- **A callback of another login (a different state) gets HTTP 400, and the wait goes on.**
- **The login exits with 124 if the browser does not come back within 5 minutes.** When the server cannot start the login (it refuses the client or the redirect), the browser shows an error page and no callback arrives. The failure line mentions that case.
- **You can enter a key yourself.** `--with-key`, `--api-key <key>`, and stdin that is not a terminal (a pipe or a redirect) work without a flag: `cip` reads stdin first and stores a key it finds there. When stdin ends empty (an agent's or an IDE's), the browser login starts. With `--no-browser`, `cip` does not read stdin. To store a key under another name, use `cip config auth add`. `CIP_API_KEY` supplies a key without storing it.
- **If the account has no API key,** the login succeeds but stores nothing (`api_key_required`). Issue a key on the Criminal IP website first.
- **The browser login uses** `https://search.criminalip.io` (login page) and `https://api.criminalip.io/auth` (token server), whatever `base-url` is. A login is stored with its servers, and it renews and revokes only with the servers that `cip` knows: a login stored with others stops and asks for `cip auth login` again.

**Where keys are stored.** Secrets (the API key and the refresh token) go to the Windows Credential Manager or the macOS keychain (service `cip`, account `<key name>-<8 random characters>`).
On Linux, when the keychain fails, or with `CIP_CREDENTIAL_STORE=file`, they go to `credentials.json` as plain text (mode 0600 on Linux and macOS; on Windows, the default permissions of the folder). On every OS, `credentials.json` is the list: names, the active key, creation times, where each secret is, and whether it came from a browser login. Files from earlier versions still load.

**Automatic renewal.** When CIP refuses a key from a browser login with HTTP 401 (or a body status of 401), `cip` uses the refresh token to get a new access token, calls `/oauth2/apikey`, stores the new key and the **new refresh token**, and sends the call once more.
A refresh token changes on every use (it lasts 30 days), and using a spent token revokes the whole login. So `cip` stores the new token first, and one command renews at most once across all its calls. A renewal that fails with `invalid_grant` exits with 2, and `next` says to run `cip auth login`.
If the call still gets 401 after the renewal, it fails. If the key that came back is the same key, the failure line asks you to log in again.
Renewal runs under the store lock (`credentials.json.lock`). If another `cip` process renewed first, `cip` uses the stored new key and does not spend the refresh token again. Every command that changes the store takes the same lock, and files are written to a temporary file that is then renamed into place.
The list records the servers of each login (issuer and token server), and renewal and revocation use them. Keys that earlier versions stored without servers use the login servers above.
Keys from `--api-key`, `CIP_API_KEY`, or direct entry are never renewed. `config auth list` shows the masked key, where it is stored (keychain or file), and how it was added (browser or key).

**Revocation.** `auth logout` and `config auth delete` revoke the refresh token of a browser login with `/oauth2/revoke`, then delete the key from the keychain or the file. A failed revocation is reported, and the deletion goes on. When the keychain refuses the deletion, the key stays listed and the command exits with 2. When the active key is deleted and others are left, the first of them becomes active, and stderr names it. Logging in again or storing a key under the same name also revokes the earlier login.

## API behavior

How `cip` handles the answers of the Criminal IP API. The code is in `src/client.rs`.

- **Errors also come with HTTP 200.** The `status` in the body tells success from failure. On success, `cip` removes `status` and `message` and prints the rest on stdout.
- **Retries** happen only when CIP answers with HTTP 5xx, 429, or body status 500 or 413, up to `retry-strategy.max-attempts` sends in all. 400, 401, 403, 412, and 420 are final. `cip` follows a `Retry-After` in seconds when CIP sends it; when that wait does not fit in `timeouts.http`, the 429 or 5xx is the result at once.
- **A call without an answer is not sent again.** A refused connection, a dropped answer, or a timeout may come after CIP received the call and charged it, so `cip` stops with exit 1 (or 124 for a timeout), and `next` says that the call may have been charged.
- **Writes are never retried.** Every POST and `/v1/domain/lite/scan` (a GET that creates a scan) get 0 retries, whatever the settings say.
- **Redirects are not followed.** The key travels in `X-Api-Key`, so following a 3xx answer could hand it to another host. A 3xx answer ends the command with exit 1 (`api_error`), and `next` asks you to check the base URL.
- **`search assets` follows `retry-strategy.max-attempts`.** A page costs one credit per record returned, so if CIP charges a page that failed with 5xx, each retry can cost up to 100 more credits. The `up to N credits` that `cip` announces leaves retries out. `search exploits` is not retried, because CIP charges the same page twice.
- **Full and lite domain scans have separate ID spaces.** That is why there are two groups, `domain full` and `domain lite`. An ID from a scan works only with `status` and `report` of the same group. The other group does not know it: a full ID gives `not_found` from `domain lite status` and `found: false` from `domain lite report`.
- **Body status 420 with "No report" or "No data"** means that the scan_id does not exist. `cip` returns it as a value: `state: not_found` or `found: false`.
- **An answer without a verdict from `domain check` is not an error.** `cip` asks the domain list (`/v1/domain/quick/hash/view`) once and sorts the answer by `classified`. **`unregistered` is not a safe verdict.**
- **More than 100 targets need a yes.** `cip ip ...` and `cip domain check` ask before the first call when a terminal is there to answer. Without one (a pipe, CI, an agent, or a list on stdin) they call nothing and exit with 2, and `next` names `--yes`, which looks up all of them without asking. 100 or fewer run without asking. Repeated targets count once.
- **More than one page needs a yes.** `cip search assets` asks the same way before the first call when `-P` or `search.max-pages` allows more than one page (100 records), and names the most credits that the pages can cost. One page runs without asking.
- **A refused key ends the run.** When CIP answers one of several targets with 401, 402, or a body status of 403, `cip` starts no more calls. Answers that already came are printed, and every target that was not looked up is listed under `failed`.
- **Searches do not report a wrong filter as an error.** They come back with 0 results (`search assets` then costs 0 credits, `search stats` and `search count` still cost 1). `cip search help` lists the filters and their traps.
- An answer body over 32 MB is refused (exit 3, and CIP has charged it), and an error body is cut at 4 KB. The key in use shows as `***` in every error and log.

## Credits and scans

The credits are the values that Criminal IP declares for each call. There is no balance API, so `cip` cannot show what a call was charged.
A command answered from the cache does not call CIP, so it costs 0 (see Cache under [Conventions](#conventions)).

A scan with `--wait` starts the scan, asks for its state every 5 seconds, and prints the final state object (the same shape as `status --wait`). It does not fetch the report.
If the state is `not_found` from the first check on, `status --wait` stops after 1 minute, prints that state, and exits with 0. A shorter `--wait-timeout` ends first, with 124. Once any other state is seen, this limit no longer applies. It never applies to `scan --wait`, which waits for the scan it started until `--wait-timeout`.
If the wait ends in a timeout (124), Ctrl-C (130), or a failed status call, or the result cannot be printed (such as a `--jq` filter that fails on it), the failure line's `message` starts with `scan <id> started; ` and `next` is `cip domain <full|lite> status <id> --wait`, so the scan you paid for is not lost.
If the scan request itself ends in a transport failure, a timeout, HTTP 5xx or 429, or Ctrl-C, or the answer has no usable scan_id (exit 3), CIP may still have started the scan and spent its credits. `next` then says not to retry and to look for the scan on the Criminal IP website first.
