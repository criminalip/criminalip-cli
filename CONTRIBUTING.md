# Contributing to Criminal IP CLI

Thank you for helping with Criminal IP CLI. For a bug, open an issue with the command, the failure line from stderr, and the output of `cip version`. Remove API keys first. For a larger change, open an issue before you write the code.

Report security problems as the [security policy](SECURITY.md) describes, not in a public issue.

Before you open a pull request, run `make check`. In the pull request, say what changed and why.

## Build and check

```bash
make check            # cargo fmt, clippy (-D warnings), and test
make build            # dist/cip (release build)
cargo install --locked --path .   # build and install this checkout
make cross            # every release target, into dist/ (needs cargo-zigbuild, and cargo-xwin for Windows)
```

## Dependencies and source layout

`cip` is built and tested with the Rust version in `rust-toolchain.toml`. The dependencies are clap, clap_complete, ureq (rustls with OS certificate checks), thiserror (the list of failures), serde, serde_json (key order kept), yaml_serde (YAML), minijinja (templates), regex, ctrlc and libc (Ctrl-C, and signals the parent ignores), dialoguer (the questions of `cip setup`), rpassword (key prompt), ring (PKCE, state random values, and SHA-256; rustls already uses it), base64, keyring (Windows and macOS keychains, on those two targets only), csv (`-o csv`), jaq (`--jq`), url, idna (non-ASCII domains), include_dir (the agent skills inside `cip`), semver (version comparison), zip (Windows) or tar and flate2 (macOS and Linux) for `cip update`, unicode-width (table cell width), and enable-ansi-support (Windows console color).

```
src/main.rs                 runs a command, prints the one-line failure JSON (exit code per reason), masks keys
src/error.rs                the failures, each with its reason, exit code and next step
src/cli/args.rs             the commands and their flags as structs (clap derive), each flag with its help line
src/cli.rs                  parsing, long help text, examples, usage errors, completion scripts (clap, clap_complete)
src/client.rs               shared client layer over ureq (key, retry policy, error rules, masking, timeout and cancel)
src/settings.rs             config.yaml (serde structs in settings/configfile.rs), CIP_* variables, validation
src/credentials.rs          named key store (the list in credentials.json 0600, secrets in the OS keychain or that file, old format upgraded)
src/oauth.rs                browser login (PKCE, loopback callback, tokens, API key, renewal, revocation)
src/json.rs                 JSON values (serde_json, key order kept), json (colored), compact, tree, -f path selection
src/csv.rs, jq.rs           -o csv (csv) and --jq (jaq)
src/signal.rs, spinner.rs   Ctrl-C (exit code 130) and the progress line
src/template.rs             -o template and short: minijinja (Jinja syntax), built-in templates (template/builtin.rs), filters (template/value.rs)
src/output.rs               result to stdout: records, -f, --jq, format, -S lines
src/api.rs                  lookups of many inputs, notices
src/ip.rs, search.rs, domain.rs, auth.rs, misc.rs, commands.rs   commands
src/validate.rs             input checks
src/configcmd.rs            config get, set, unset, and cache clear
src/setup.rs                cip setup: unpacks the agent skills and adds them to Claude Code and Codex
src/update.rs               cip update, and the new version notice (latest.json once a day)
src/searchhelp.rs           static data of the search syntax
tests/cmd/                  recorded commands that do not reach the network (cargo test runs them)
```

## Tests

`cargo test` never touches the real API or your real home directory. Each recorded case in `tests/cmd/` (trycmd format: arguments, exit code, stdout, and stderr)
runs in its own temporary folder, against an address where nothing listens (`127.0.0.1:9`), with a fake key.

```bash
TRYCMD=overwrite cargo test --test cmd   # rewrite the expected output after you have checked what changed
```

`TRYCMD=overwrite` also rewrites the exit code (`status.code`) with the real value, and on Windows it writes `\` as `/`. After a rewrite, check with `git diff` that no `.toml` file changed and that no `\` is left.

## No secrets in the binary

The server enforces authentication, credits, and plans, not the client.
**Do not put secrets in the binary.** `strings` finds them in a compiled binary. If logic needs protection, move it behind the API and let the CLI receive only the result.
