#!/bin/sh
# scan-guard.ps1 is the twin that runs on Windows without Git Bash.
# hooks.json (Claude Code) and codex-hooks.json (Codex) both set onFailure: block, so any failure
# exits 1 and blocks the call.
#
# jq is not installed on analyst machines, so awk decodes the one JSON string it needs,
# tool_input.command; matching the raw JSON text would also match the description field.

case $0 in */*) here=${0%/*} ;; *) here=. ;; esac
SCAN_POLICY="$here/scan-policy.tsv" LC_ALL=C awk '
function fail(msg) {
  printf "scan-guard: %s\n", msg > "/dev/stderr"
  exit 1
}

function load_policy(file,    line, f) {
  while ((getline line < file) > 0) {
    sub(/\r$/, "", line)
    if (line == "" || line ~ /^#/) continue
    if (split(line, f, "\t") != 3 || (f[2] != "ask" && f[2] != "deny")) fail("bad line in " file ": " line)
    DECISION[f[1]] = f[2]
    REASON[f[1]] = f[3]
  }
  if (!("full-public" in DECISION) || !("full-private" in DECISION) || !("lite" in DECISION) || !("codex-ask" in DECISION))
    fail(file " must give full-public, full-private, lite and codex-ask")
}

function command_field(s,    p, out, e) {
  if (!(p = index(s, "\"tool_input\""))) return NONE
  s = substr(s, p + 12)
  while ((p = index(s, "\"command\""))) {
    s = substr(s, p + 9)
    sub(/^[ \t\r\n]*/, "", s)
    if (substr(s, 1, 1) != ":") continue
    sub(/^:[ \t\r\n]*/, "", s)
    if (substr(s, 1, 1) != "\"") return NONE
    s = substr(s, 2)
    out = ""
    while (match(s, /["\\]/)) {
      out = out substr(s, 1, RSTART - 1)
      if (substr(s, RSTART, 1) == "\"") return out
      e = substr(s, RSTART + 1, 1)
      if (e == "u") {
        out = out codepoint(substr(s, RSTART + 2, 4))
        s = substr(s, RSTART + 6)
        continue
      }
      if (e == "n") e = "\n"
      else if (e == "t") e = "\t"
      else if (e == "r") e = "\r"
      else if (e == "b" || e == "f") e = " "
      out = out e
      s = substr(s, RSTART + 2)
    }
    return NONE
  }
  return NONE
}

function codepoint(hex,    n, i) {
  n = 0
  for (i = 1; i <= 4; i++) n = n * 16 + index("0123456789abcdef", tolower(substr(hex, i, 1))) - 1
  return (n > 0 && n < 128) ? sprintf("%c", n) : "?"
}

# Close enough to sh and PowerShell word splitting for this check, not a full parser. SUBST marks
# a double-quoted part holding $( or a backtick, which both shells expand. A # at the start of a
# word opens a comment, and an apostrophe in one must not hide the next line. Text for a launcher
# keeps its # because cmd has no such comment. A line that ends in \ or in a backtick after a
# space goes on in the next one, but not inside a comment.
function tokenize(s, comments,    c, cur, has, q, sb, p, part, closed, word, seg) {
  NT = 0; cur = ""; has = 0; q = 0; sb = 0; word = 1
  while (s != "") {
    if (comments && word && !has && substr(s, 1, 1) == "#") {
      if (!(p = index(s, "\n"))) break
      s = substr(s, p)
    }
    if (!match(s, /[ \t\r\n;|&(){}<>`"\047]/)) { cur = cur s; has = 1; break }
    seg = substr(s, 1, RSTART - 1)
    if (seg != "") { cur = cur seg; has = 1 }
    c = substr(s, RSTART, 1)
    s = substr(s, RSTART + 1)
    # In sh a quote after an odd number of backslashes is a character, not the start of a string.
    if ((c == "\047" || c == "\"") && match(seg, /\\+$/) && RLENGTH % 2) {
      cur = substr(cur, 1, length(cur) - 1) c; word = 0
      continue
    }
    if (c == "\n" && cur ~ /\\$/) { cur = substr(cur, 1, length(cur) - 1); has = (cur != ""); continue }
    if (c == "`" && word && !has && substr(s, 1, 1) == "\n") { s = substr(s, 2); continue }
    word = index(" \t\r\n;|&(<>", c)
    if (c == "\047") {
      if (!(p = index(s, "\047"))) { p = length(s) + 1; unclosed(s, comments) }
      cur = cur substr(s, 1, p - 1); s = substr(s, p + 1); has = 1; q = 1
    } else if (c == "\"") {
      part = ""; closed = 0; q = s
      while (match(s, /[\\`"]/)) {
        part = part substr(s, 1, RSTART - 1)
        if (substr(s, RSTART, 1) == "\"") { s = substr(s, RSTART + 1); closed = 1; break }
        part = part substr(s, RSTART, 2)
        s = substr(s, RSTART + 2)
      }
      if (!closed) { unclosed(q, comments); part = part s; s = "" }
      if (index(part, "$(") || index(part, "`")) sb = 1
      cur = cur part; has = 1; q = 1
    } else {
      if (has) { NT++; TEXT[NT] = cur; QUOTED[NT] = q; SUBST[NT] = sb; SEP[NT] = 0 }
      cur = ""; has = 0; q = 0; sb = 0
      if (c == "<" || c == ">") { NT++; TEXT[NT] = c; QUOTED[NT] = 0; SUBST[NT] = 0; SEP[NT] = 0 }
      else if (c != " " && c != "\t" && c != "\r") { NT++; TEXT[NT] = ""; QUOTED[NT] = 0; SUBST[NT] = 0; SEP[NT] = 1 }
    }
  }
  if (has) { NT++; TEXT[NT] = cur; QUOTED[NT] = q; SUBST[NT] = sb; SEP[NT] = 0 }
}

# An apostrophe in the text of a here-document closes nowhere, and must not hide the lines after it.
function unclosed(s, comments,    p) {
  if ((p = index(s, "\n")) && QN < 50) { QUEUE[++QN] = substr(s, p + 1); TOP[QN] = comments }
}

function base(t) {
  t = tolower(t)
  while (match(t, /[\/\\]/)) t = substr(t, RSTART + 1)
  sub(/\.exe$/, "", t)
  return t
}

# Only a --help right after the command counts: later words may be the value of a flag.
# The value of a flag may be one of the words too, so a lite before any scan counts as a lite scan.
function scan_kind(a, z,    i, t, d, k, found, priv, pub) {
  d = 0; k = ""; found = 0
  if (a <= z && tolower(TEXT[a]) == "help") return ""
  for (i = a; i <= z; i++) {
    t = tolower(TEXT[i])
    if (!d) { if (t == "domain") d = 1; continue }
    if (t == "lite" || (t == "full" && k == "")) k = t
    if (t != "scan" || k == "" || (i < z && TEXT[i + 1] ~ /^(-h|--help)$/)) continue
    if (k == "lite") return "lite"
    found = 1
  }
  if (!found) return ""
  priv = 0; pub = 0
  for (i = a; i <= z; i++) {
    t = tolower(TEXT[i])
    if (t == "--") break
    if (t ~ /^--public/) pub = 1
    else if (t ~ /^--private(=(y|yes|t|true|on|1))?$/) priv = 1
    else if (t ~ /^--private=/) pub = 1
  }
  return (priv && !pub) ? "full-private" : "full-public"
}

function note(kind,    rank) {
  # Among equal decisions a public or lite scan wins, so the analyst sees the public warning.
  rank = (DECISION[kind] == "deny" ? 4 : 2) + (kind == "full-private" ? 0 : 1)
  if (rank > BEST_RANK) { BEST_RANK = rank; BEST = kind }
}

# Quoted words that a shell will run are checked too: arguments of a shell or eval in the same
# command, and double-quoted $( ) or backtick parts.
function analyze(s, comments,    i, j, start, b, launcher, kind) {
  tokenize(s, comments)
  start = 1
  for (i = 1; i <= NT + 1; i++) {
    if (i <= NT && !SEP[i]) continue
    launcher = 0
    for (j = start; j < i; j++) {
      b = base(TEXT[j])
      if (b ~ /cip$/ && (kind = scan_kind(j + 1, i - 1)) != "") note(kind)
      if (QUOTED[j] && (launcher || SUBST[j]) && QN < 50) QUEUE[++QN] = TEXT[j]
      if (b in LAUNCHERS) launcher = 1
    }
    # A program named by a variable or by $(command -v cip): what is left begins with its arguments.
    b = tolower(TEXT[start])
    if (start < i && b == "domain" && (kind = scan_kind(start, i - 1)) != "") note(kind)
    if (start < i && b ~ /^[$.]/ && (kind = scan_kind(start + 1, i - 1)) != "") note(kind)
    start = i + 1
  }
}

{ json = json $0 "\n" }

END {
  NONE = "\001"
  split("sh bash zsh dash ksh powershell pwsh cmd wsl eval iex invoke-expression", names, " ")
  for (i in names) LAUNCHERS[names[i]] = 1
  load_policy(ENVIRON["SCAN_POLICY"])
  command = command_field(json)
  if (command == NONE) fail("the hook input has no tool_input.command string")
  # sh drops a backslash and PowerShell a backtick before a character, and both join a line that
  # ends in one, so s\can runs scan. The copy without them also turns C:\tools\cip.exe into one
  # word that ends in cip. The original is still read: its backticks mark sh command substitution.
  gsub(/\r\n/, "\n", command)
  plain = command
  gsub(/[\\`]\r?\n/, "", plain)
  gsub(/[\\`]/, "", plain)
  # A long command without these words, quoted or not, holds no scan and is not taken apart.
  words = tolower(plain)
  gsub(/["\047]/, "", words)
  if (!index(words, "domain") || !index(words, "scan")) exit 0
  # The program is cip by name, or comes from a variable or a substitution.
  if (!index(words, "cip") && !index(words, "$")) exit 0
  QN = 1; QUEUE[1] = command; TOP[1] = 1
  if (plain != command) { QUEUE[++QN] = plain; TOP[QN] = 1 }
  for (n = 1; n <= QN; n++) analyze(QUEUE[n], TOP[n])
  if (BEST != "") {
    # Codex treats an ask decision as a failed hook and drops its reason, so under Codex
    # an ask kind gets the codex-ask answer, which tells the model how the analyst runs the scan.
    k = (ENVIRON["CIP_HOOK_HOST"] == "codex" && DECISION[BEST] == "ask") ? "codex-ask" : BEST
    printf "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"%s\",\"permissionDecisionReason\":\"%s\"}}\n", DECISION[k], REASON[k]
  }
  exit 0
}
'
