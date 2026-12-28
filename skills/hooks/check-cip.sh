#!/bin/sh
# check-cip.ps1 is the twin that runs on Windows without Git Bash; keep the messages the same in
# both. The answer is one JSON object: systemMessage reaches the user, additionalContext the agent.

context= message=
say() { context="${context:+$context\\n}$(escape "[cip plugin] $1")"; }
tell() { message=$(escape "[cip plugin] $1"); }
escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

finish() {
  [ -n "$context$message" ] || exit 0
  printf '{'
  [ -z "$message" ] || printf '"systemMessage":"%s",' "$message"
  printf '"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"%s"}}\n' "$context"
  exit 0
}

# Checked at most once a day in each agent, so a resumed or cleared session does not repeat it.
check_update() {
  [ -z "${CIP_NO_UPDATE_NOTIFIER+set}${CI+set}" ] || return
  dir=$(cip config path --streaming=false -o short 2>/dev/null | sed -n 's/^data dir: *//p' | tr -d '\r')
  [ -n "$dir" ] || return
  stamp="$dir/plugin-update-check-${CIP_HOOK_HOST:-claude}"
  today=$(date +%Y-%m-%d)
  [ "$(cat "$stamp" 2>/dev/null)" != "$today" ] || return
  mkdir -p "$dir" 2>/dev/null
  # Without the stamp the notice would come back in every session.
  { printf '%s\n' "$today" >"$stamp"; } 2>/dev/null || return
  answer=$(cip update --check 2>&1)
  case $answer in
  *'"update_available":true'*)
    latest=$(printf '%s' "$answer" | sed -n 's/.*"latest":"\([^"]*\)".*/\1/p' | head -n 1)
    tell "cip v$latest is available (this is v$version). Run in your terminal: cip update"
    say "cip $latest is available; $version is installed."
    ;;
  *"unrecognized subcommand 'update'"*)
    tell "cip v$version is an old version without 'cip update'. Install the latest version once from https://docs.criminalip.io/cli/install/"
    say "cip $version is installed; it is an old version without the update command."
    ;;
  esac
}

if ! command -v cip >/dev/null 2>&1; then
  if [ -n "$LOCALAPPDATA" ] && [ -f "$LOCALAPPDATA/Programs/cip/cip.exe" ]; then
    dir="$LOCALAPPDATA\\Programs\\cip"
  elif [ -f "$HOME/.local/bin/cip" ]; then
    dir="$HOME/.local/bin"
  elif [ -f "$HOME/bin/cip" ]; then
    dir="$HOME/bin"
  elif [ -f /usr/bin/cip ]; then
    dir=/usr/bin
  else
    say "The cip CLI is not installed, so the cip skills cannot run. When the analyst asks for something that needs cip, tell them to install it by following the official cip install guide, then restart Claude Code or Codex."
    finish
  fi
  say "cip is installed in $dir, but that folder is not on PATH, so the cip skills cannot run it. Tell the analyst to add $dir to PATH and restart Claude Code or Codex."
  finish
fi

# The output names the key, masked or not; only the exit code and the reason may leave this script.
# With -o json a broken output template cannot fail the check. Another reason says nothing of the key.
key=ok
if ! failure=$(cip auth status -o json 2>&1 >/dev/null); then
  case $failure in
  *'"reason":"config"'* | *'"reason":"usage"'*) key=unreadable ;;
  *'"reason":"api_key"'*) key=missing ;;
  esac
fi

version=$(cip version -o short 2>/dev/null | awk 'match($0, /[0-9]+\.[0-9]+\.[0-9]+/) { print substr($0, RSTART, RLENGTH); exit }')
if [ -z "$version" ] && [ "$key" = unreadable ]; then
  : # Broken settings stop cip version too, and an update would not repair them.
elif [ -z "$version" ]; then
  say "cip did not report its version. The cip skills are written for the cip 0.3.0 command tree; tell the analyst to update cip by following the official cip install guide."
else
  major=${version%%.*}
  minor=${version#*.}
  minor=${minor%%.*}
  if [ "$major" -eq 0 ] && [ "$minor" -lt 3 ]; then
    say "cip $version is older than 0.3.0. The cip skills are written for the cip 0.3.0 command tree; tell the analyst to update cip by following the official cip install guide."
  fi
  check_update
fi

if [ "$key" = unreadable ]; then
  say "cip cannot read its settings or its stored keys, so cip calls may fail. Tell the analyst to run 'cip auth status' in their own terminal, outside this chat, and to fix what its last line names. Never ask them to paste the key into the chat."
elif [ "$key" = missing ]; then
  say "cip has no API key, so every cip call will fail. Tell the analyst to run 'cip auth login' in their own terminal, outside this chat. Never ask them to paste the key into the chat."
fi
finish
