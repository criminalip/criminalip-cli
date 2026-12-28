---
name: cip-setup
description: Sets up and checks the cip CLI that the Criminal IP skills run on, covering installation, updates, login, version, settings, cached answers and per-command costs (`cip auth`, `cip setup`, `cip update`, `cip config`, `cip commands`, `cip version`). Use when cip is missing or not on PATH, reports no API key, rejects a command as unrecognized, or when the analyst asks what commands cost, how to log in, which version is installed, how to update it, or how to get fresh data instead of a cached answer. Also use when the analyst pastes an API key into the chat.
---

# cip setup

| Situation | What to do |
|---|---|
| cip is not installed | The analyst installs it from the official cip install guide in their own terminal. Do not write out install commands. |
| No API key | The analyst runs `cip auth login` in their own terminal. It opens the Criminal IP login page in the browser and stores the account's API key; the login renews itself and lasts 30 days from its last use. To type a key from Criminal IP > My Information instead, they run `cip auth login --with-key`, which asks for it at a hidden prompt (cip before 0.3.2 always asks this way). `cip auth status` shows where the key comes from, masked. |
| A command is unrecognized | Run `cip version`. Below 0.3.0, the analyst updates cip from the official install guide; these skills use the 0.3.0 command tree. |
| A newer cip is available | `cip update --check` tells whether there is one. Run `cip update` only when the analyst asks for the update; otherwise mention it and go on. If it prints a command or the install guide instead of updating, or this cip has no `update` command, the analyst does that in their own terminal. |
| The Criminal IP skills are missing or old in Claude Code or Codex | The analyst runs `cip setup` in their own terminal. It asks which of the two to use and installs or updates the skills there; then they restart that tool. If this cip has no `setup` command, they update cip first. |
| What things cost | `cip commands` lists every command with its cost. |
| Fresh data | Read commands reuse an answer for 1 hour. Add `--no-cache` to one command, or run `cip config cache clear`. |
| Settings | `cip config print` shows the effective settings; `cip config get <key>` shows one, and `cip config set <key> <value>` changes it. |

Never take an API key in the chat and never pass one with `--api-key`, which shows it in the process list. If the analyst pastes a key, do not repeat or use it; tell them to log in with `cip auth login` (or store a key with `cip auth login --with-key`) and to treat the pasted key as exposed.
