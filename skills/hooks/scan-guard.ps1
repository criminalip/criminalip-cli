# The twin of scan-guard.sh for Windows without Git Bash.
# hooks.json and codex-hooks.json pipe this file into Invoke-Expression, which the execution
# policy does not govern, so $PSScriptRoot is empty and the plugin folder comes from
# CLAUDE_PLUGIN_ROOT, which Codex also sets.
# Any error stops the script with exit 1, and onFailure: block then blocks the call.
$ErrorActionPreference = 'Stop'

function Read-ScanPolicy([string]$Path) {
    $policy = @{}
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $f = $line.Split("`t")
        if ($f.Count -ne 3 -or ($f[1] -cne 'ask' -and $f[1] -cne 'deny')) { throw "bad line in ${Path}: $line" }
        $policy[$f[0]] = @{ Decision = $f[1]; Reason = $f[2] }
    }
    foreach ($kind in 'full-public', 'full-private', 'lite', 'codex-ask') {
        if (-not $policy.ContainsKey($kind)) { throw "$Path must give full-public, full-private, lite and codex-ask" }
    }
    $policy
}

# Close enough to sh and PowerShell word splitting for this check, not a full parser. Subst marks
# a double-quoted part holding $( or a backtick, which both shells expand. A # at the start of a
# word opens a comment, and an apostrophe in one must not hide the next line. Text for a launcher
# keeps its # because cmd has no such comment. A line that ends in \ or in a backtick after a
# space goes on in the next one, but not inside a comment.
function Split-Command([string]$s, [bool]$comments) {
    $special = [char[]]" `t`r`n;|&(){}<>``""'"
    $dqSpecial = [char[]]'\`"'
    $tokens = [System.Collections.Generic.List[object]]::new()
    $cur = [System.Text.StringBuilder]::new()
    $has = $false; $quoted = $false; $subst = $false
    $i = 0; $n = $s.Length; $word = $true
    while ($i -lt $n) {
        if ($comments -and $word -and -not $has -and $s[$i] -eq [char]'#') {
            $i = $s.IndexOf([char]"`n", $i)
            if ($i -lt 0) { break }
        }
        $j = $s.IndexOfAny($special, $i)
        if ($j -lt 0) { [void]$cur.Append($s, $i, $n - $i); $has = $true; break }
        if ($j -gt $i) { [void]$cur.Append($s, $i, $j - $i); $has = $true }
        $c = $s[$j]
        # In sh a quote after an odd number of \ is a character, as in 'it'\''s'.
        if ($c -eq [char]"'" -or $c -eq [char]'"') {
            $k = $j
            while ($k -gt $i -and $s[$k - 1] -eq [char]'\') { $k-- }
            if (($j - $k) % 2) {
                [void]$cur.Remove($cur.Length - 1, 1).Append($c); $i = $j + 1; $word = $false
                continue
            }
        }
        $i = $j + 1
        if ($c -eq [char]"`n" -and $cur.Length -gt 0 -and $cur[$cur.Length - 1] -eq [char]'\') {
            [void]$cur.Remove($cur.Length - 1, 1); $has = $cur.Length -gt 0
            continue
        }
        if ($c -eq [char]'`' -and $word -and -not $has -and $i -lt $n -and $s[$i] -eq [char]"`n") { $i++; continue }
        $word = " `t`r`n;|&(<>".IndexOf($c) -ge 0
        if ($c -eq [char]"'") {
            $k = $s.IndexOf([char]"'", $i)
            if ($k -lt 0) { $k = $n; Add-Unclosed $s $i $comments }
            [void]$cur.Append($s, $i, $k - $i); $i = $k + 1; $has = $true; $quoted = $true
        } elseif ($c -eq [char]'"') {
            $part = [System.Text.StringBuilder]::new(); $open = $i
            while ($true) {
                $k = $s.IndexOfAny($dqSpecial, $i)
                if ($k -lt 0) { [void]$part.Append($s, $i, $n - $i); $i = $n; Add-Unclosed $s $open $comments; break }
                [void]$part.Append($s, $i, $k - $i)
                if ($s[$k] -eq [char]'"') { $i = $k + 1; break }
                $len = [Math]::Min(2, $n - $k)
                [void]$part.Append($s, $k, $len); $i = $k + $len
            }
            $text = $part.ToString()
            if ($text.Contains('$(') -or $text.Contains('`')) { $subst = $true }
            [void]$cur.Append($text); $has = $true; $quoted = $true
        } else {
            if ($has) { $tokens.Add(@{ Text = $cur.ToString(); Quoted = $quoted; Subst = $subst; Sep = $false }) }
            [void]$cur.Clear(); $has = $false; $quoted = $false; $subst = $false
            if ($c -eq [char]'<' -or $c -eq [char]'>') {
                $tokens.Add(@{ Text = "$c"; Quoted = $false; Subst = $false; Sep = $false })
            } elseif ($c -ne [char]' ' -and $c -ne [char]"`t" -and $c -ne [char]"`r") {
                $tokens.Add(@{ Text = ''; Quoted = $false; Subst = $false; Sep = $true })
            }
        }
    }
    if ($has) { $tokens.Add(@{ Text = $cur.ToString(); Quoted = $quoted; Subst = $subst; Sep = $false }) }
    , $tokens
}

# An apostrophe in the text of a here-document closes nowhere, and must not hide the lines after it.
function Add-Unclosed([string]$s, [int]$from, [bool]$comments) {
    $p = $s.IndexOf([char]"`n", $from)
    if ($p -ge 0 -and $queue.Count -lt 50) { $queue.Add($s.Substring($p + 1)); $top.Add($comments) }
}

function Get-ProgramName([string]$t) {
    $t = $t.ToLowerInvariant()
    $t = $t.Substring($t.LastIndexOfAny([char[]]'/\') + 1)
    if ($t.EndsWith('.exe')) { $t = $t.Substring(0, $t.Length - 4) }
    $t
}

# Only a --help right after the command counts: later words may be the value of a flag.
# The value of a flag may be one of the words too, so a lite before any scan counts as a lite scan.
function Get-ScanKind([string[]]$words) {
    $domain = $false; $kind = ''; $scan = $false; $next = 0
    if ($words.Count -gt 0 -and $words[0] -eq 'help') { return '' }
    foreach ($w in $words) {
        $next++
        $t = $w.ToLowerInvariant()
        if (-not $domain) { if ($t -ceq 'domain') { $domain = $true }; continue }
        if ($t -ceq 'lite' -or ($t -ceq 'full' -and $kind -eq '')) { $kind = $t }
        if ($t -cne 'scan' -or $kind -eq '' -or ($next -lt $words.Count -and $words[$next] -cmatch '^(-h|--help)$')) { continue }
        if ($kind -ceq 'lite') { return 'lite' }
        $scan = $true
    }
    if (-not $scan) { return '' }
    $private = $false; $public = $false
    foreach ($w in $words) {
        $t = $w.ToLowerInvariant()
        if ($t -ceq '--') { break }
        if ($t.StartsWith('--public')) { $public = $true }
        elseif ($t -cmatch '^--private(=(y|yes|t|true|on|1))?$') { $private = $true }
        elseif ($t.StartsWith('--private=')) { $public = $true }
    }
    if ($private -and -not $public) { 'full-private' } else { 'full-public' }
}

$root = if ($env:CIP_HOOK_HOST -ceq 'codex' -and $env:PLUGIN_ROOT) { $env:PLUGIN_ROOT } elseif ($env:CLAUDE_PLUGIN_ROOT) { $env:CLAUDE_PLUGIN_ROOT } else { $env:PLUGIN_ROOT }
$policy = Read-ScanPolicy (Join-Path $root 'hooks/scan-policy.tsv')
$launchers = 'sh', 'bash', 'zsh', 'dash', 'ksh', 'powershell', 'pwsh', 'cmd', 'wsl', 'eval', 'iex', 'invoke-expression'

$reader = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)
$command = (ConvertFrom-Json $reader.ReadToEnd()).tool_input.command
if ($command -isnot [string]) { throw 'the hook input has no tool_input.command string' }
# sh drops a backslash and PowerShell a backtick before a character, and both join a line that
# ends in one, so s\can runs scan. The copy without them also turns C:\tools\cip.exe into one
# word that ends in cip. The original is still read: its backticks mark sh command substitution.
$command = $command.Replace("`r`n", "`n")
$plain = $command -replace '[\\`]\r?\n', '' -replace '[\\`]', ''
# A long command without these words, quoted or not, holds no scan and is not taken apart.
$bare = $plain -replace '["'']', ''
foreach ($word in 'domain', 'scan') {
    if ($bare.IndexOf($word, [StringComparison]::OrdinalIgnoreCase) -lt 0) { exit 0 }
}
# The program is cip by name, or comes from a variable or a substitution.
if ($bare.IndexOf('cip', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and -not $bare.Contains('$')) { exit 0 }

# Quoted words that a shell will run are checked too: arguments of a shell or eval in the same
# command, and double-quoted $( ) or backtick parts.
$queue = [System.Collections.Generic.List[string]]::new()
$top = [System.Collections.Generic.List[bool]]::new()
$queue.Add($command); $top.Add($true)
if ($plain -cne $command) { $queue.Add($plain); $top.Add($true) }
$best = ''; $bestRank = 0
for ($q = 0; $q -lt $queue.Count; $q++) {
    $tokens = Split-Command $queue[$q] $top[$q]
    $start = 0
    for ($i = 0; $i -le $tokens.Count; $i++) {
        if ($i -lt $tokens.Count -and -not $tokens[$i].Sep) { continue }
        $launcher = $false
        # A program named by a variable or by (Get-Command cip).Source: what is left begins with
        # its arguments.
        $first = if ($start -lt $i) { $tokens[$start].Text } else { '' }
        $from = if ($first -eq 'domain') { $start - 1 } elseif ($first -match '^[$.]') { $start } else { -2 }
        for ($j = $start - 1; $j -lt $i; $j++) {
            if ($j -lt $start -and $j -ne $from) { continue }
            $name = if ($j -lt $start) { '' } else { Get-ProgramName $tokens[$j].Text }
            if ($j -eq $from -or $name.EndsWith('cip', [StringComparison]::Ordinal)) {
                $words = @(for ($k = $j + 1; $k -lt $i; $k++) { $tokens[$k].Text })
                $kind = Get-ScanKind $words
                if ($kind -ne '') {
                    # Among equal decisions a public or lite scan wins, so the analyst sees the public warning.
                    $rank = $(if ($policy[$kind].Decision -ceq 'deny') { 4 } else { 2 }) + $(if ($kind -ceq 'full-private') { 0 } else { 1 })
                    if ($rank -gt $bestRank) { $bestRank = $rank; $best = $kind }
                }
            }
            if ($j -lt $start) { continue }
            if ($tokens[$j].Quoted -and ($launcher -or $tokens[$j].Subst) -and $queue.Count -lt 50) { $queue.Add($tokens[$j].Text); $top.Add($false) }
            if ($launchers -ccontains $name) { $launcher = $true }
        }
        $start = $i + 1
    }
}

if ($best -ne '') {
    $answer = $policy[$best]
    # Codex treats an ask decision as a failed hook and drops its reason, so under Codex
    # an ask kind gets the codex-ask answer, which tells the model how the analyst runs the scan.
    if ($env:CIP_HOOK_HOST -ceq 'codex' -and $answer.Decision -ceq 'ask') { $answer = $policy['codex-ask'] }
    [Console]::Out.Write(('{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"{0}","permissionDecisionReason":"{1}"}}}}' -f $answer.Decision, $answer.Reason) + "`n")
}
exit 0
