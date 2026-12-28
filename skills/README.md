# Criminal IP CLI skills

Claude Code and Codex skills for the Criminal IP CLI (`cip`). They help an OSINT analyst query Criminal IP, pick the fields that matter, and get a first-pass judgment with the evidence fields behind it. The analyst owns scope, final judgment, attribution, notification, sharing, budget, and any direct connection to a target.

## Install

The plugin runs on macOS, Linux and Windows. Install in this order.

1. **Install cip** by following the official cip install guide in your own terminal. These skills need cip 0.3.0 or later.
2. **Store your API key** in your own terminal. Do not paste the key into the chat.

   ```bash
   cip auth login
   ```

3. **Install the plugin** with cip, in your own terminal. The plugin is inside cip, so this needs no repository address. Choose Claude Code, Codex or both, then restart them.

   ```bash
   cip setup
   ```

   cip 0.3.5 and earlier do not have `cip setup`. There, or to install without it, add the plugin from the repository with the commands below. The plugin is its `skills/` folder, and both agents copy only that folder; your git must be able to clone the repository.

   Claude Code:

   ```bash
   claude plugin marketplace add criminalip/criminalip-cli
   claude plugin install cip@criminalip
   ```

   Codex (CLI or desktop app):

   ```bash
   codex plugin marketplace add criminalip/criminalip-cli
   codex plugin add cip@criminalip
   ```

4. **Codex only: approve the hooks.** Codex runs a plugin's hooks only after you approve them in `/hooks`, and asks again whenever an update changes a hook script. Until then nothing checks your cip setup or blocks domain scans, full and lite.

When a session starts, a hook checks that cip is installed, on PATH, logged in and at least 0.3.0, and tells the agent what is missing. Once a day it also checks for a newer cip and shows you the command to update it; it never updates cip itself. That check can delay the start by up to 3 seconds, and setting `CIP_NO_UPDATE_NOTIFIER` turns it off.

To update, run `cip update` and then `cip setup` in your terminal, and restart Claude Code and Codex (cip 0.3.5 and earlier do not have these commands: follow the install guide once more). If you installed the plugin from the repository URL, `cip setup` asks before it replaces it; to keep that install in Codex, run `codex plugin marketplace upgrade criminalip` instead and restart Codex.

In Codex, call a skill by name, such as `$cip:cip-ip-lookup`: Codex shows the model only skill names, not descriptions, so it picks skills less reliably on its own.

`cip` needs network access to reach the Criminal IP API, and the Codex sandbox blocks the network by default. When Codex asks for approval, check the command and grant only the access that the task needs.

### macOS and Linux

- **PATH for the desktop apps.** The cip installer puts cip in `~/.local/bin` and adds that folder to PATH in `~/.zshrc` (or `~/.bashrc`), which a terminal reads. If you start Claude or Codex from the Dock or as a desktop app and the session reports that cip is not on PATH, add the same line to `~/.zprofile` (bash: `~/.bash_profile`) and restart the app:

  ```bash
  export PATH="$HOME/.local/bin:$PATH"
  ```

- **Keep login files quiet for Codex.** Codex runs hooks through your login shell (`$SHELL -lc`). If `~/.zshenv`, `~/.zprofile`, `~/.zlogin` or `~/.bash_profile` prints anything, Codex cannot read the hook's answer and stops blocking domain scans.

## Skills

| Skill | Commands | Questions it takes |
|---|---|---|
| `cip-ip-lookup` | `ip summary`, `ip info`, `ip report` | What is this IP? Who owns it? Which ports and CVEs? |
| `cip-ip-network` | `ip vpn`, `ip hosting`, `ip safe-dns` | Is it a VPN, Tor or proxy? Cloud hosting? A public DNS resolver? |
| `cip-ip-threat` | `ip malicious`, `ip suspicious`, `ip privacy-threat` | Is it malicious? Which hacking group? Any exposed devices? |
| `cip-search-count` | `search stats`, `search count` | How many? Breakdown by country or port |
| `cip-search-assets` | `search assets` | List the hosts that match a query |
| `cip-search-exploits` | `search exploits` | Is there a public exploit for this CVE? |
| `cip-search-query` | `search help` | How do I write this query? Why zero results? |
| `cip-domain-check` | `domain check` | Is this domain safe? Is it phishing? |
| `cip-domain-full` | `domain full scan --private` or `--public`, `status`, `report` | Full scan of a domain; run it with `/cip:cip-domain-full` (Codex: you run the scan, `$cip:cip-domain-full` reads it) |
| `cip-domain-lite` | `domain lite status`, `report` | Read an existing lite scan; run it with `/cip:cip-domain-lite` (Codex: `$cip:cip-domain-lite`) |
| `cip-setup` | `auth`, `setup`, `config`, `commands`, `update`, `version` | Install, login, settings, costs, version, update |

For what each command costs, run `cip commands`.

## Scans

A domain scan makes Criminal IP visit the target site, so the two scan skills run only when you call them by name. Before a full scan, `cip-domain-full` asks whether to run it private or public and recommends private: a public result is listed on Criminal IP for anyone to see, and cip cannot remove it. A lite scan is always public, so the plugin does not start one; `cip-domain-lite` only reads a scan you already have.

A PreToolUse hook asks before any full scan, with a warning when it is public, and blocks any lite scan. Codex hooks cannot ask, so in Codex the hook blocks full scans as well: the skill gives you the scan command to run in your own terminal, then reads the result from the scan ID. The hooks are a best-effort safeguard, not a guaranteed block: they match command text, and each agent's permission rules are what enforce allow and deny.
