# The twin of check-cip.sh for Windows without Git Bash; keep the messages the same in both.

$script:context = @()
$script:message = ''
function Add-Note([string]$Text) { $script:context += "[cip plugin] $Text" }
function Set-Message([string]$Text) { $script:message = "[cip plugin] $Text" }

function Complete-Hook {
    if (-not $script:context -and -not $script:message) { exit 0 }
    $answer = [ordered]@{}
    if ($script:message) { $answer.systemMessage = $script:message }
    $answer.hookSpecificOutput = [ordered]@{ hookEventName = 'SessionStart'; additionalContext = $script:context -join "`n" }
    $json = ConvertTo-Json -Compress $answer
    # The console code page would break a non-ASCII folder name, and with it the whole answer.
    $json = [regex]::Replace($json, '[^\x00-\x7f]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
    [Console]::Out.WriteLine($json)
    exit 0
}

# Checked at most once a day in each agent, so a resumed or cleared session does not repeat it.
function Test-Update([string]$Cip, [string]$Version) {
    if ((Test-Path Env:CIP_NO_UPDATE_NOTIFIER) -or (Test-Path Env:CI)) { return }
    # cip writes UTF-8, and Windows PowerShell would read a non-ASCII folder in the console code page.
    $start = [Diagnostics.ProcessStartInfo]::new($Cip, 'config path --streaming=false -o short')
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    try {
        $run = [Diagnostics.Process]::Start($start)
        $text = $run.StandardOutput.ReadToEnd(); $run.WaitForExit()
    } catch { return }
    $dir = if ($text -match '(?m)^data dir: *(.+)$') { $Matches[1].Trim() }
    if (-not $dir) { return }
    $agent = if ($env:CIP_HOOK_HOST) { $env:CIP_HOOK_HOST } else { 'claude' }
    $stamp = Join-Path $dir "plugin-update-check-$agent"
    $today = [DateTime]::Now.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    try {
        if ([IO.File]::Exists($stamp) -and [IO.File]::ReadAllText($stamp).Trim() -eq $today) { return }
        [void][IO.Directory]::CreateDirectory($dir)
        # Without the stamp the notice would come back in every session.
        [IO.File]::WriteAllText($stamp, "$today`n")
    } catch { return }
    # As text: Windows PowerShell wraps a program's stderr in error records.
    $answer = (& $Cip update --check 2>&1 | ForEach-Object { "$_" }) -join "`n"
    if ($answer -match '"update_available":true' -and $answer -match '"latest":"([^"]*)"') {
        $latest = $Matches[1]
        Set-Message "cip v$latest is available (this is v$Version). Run in your terminal: cip update"
        Add-Note "cip $latest is available; $Version is installed."
    } elseif ($answer.Contains("unrecognized subcommand 'update'")) {
        Set-Message "cip v$Version is an old version without 'cip update'. Install the latest version once from https://docs.criminalip.io/cli/install/"
        Add-Note "cip $Version is installed; it is an old version without the update command."
    }
}

$cip = Get-Command cip -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $cip) {
    $dir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Programs\cip' }
    if ($dir -and (Test-Path -LiteralPath (Join-Path $dir 'cip.exe'))) {
        Add-Note "cip is installed in $dir, but that folder is not on PATH, so the cip skills cannot run it. Tell the analyst to add $dir to PATH and restart Claude Code or Codex."
    } else {
        Add-Note 'The cip CLI is not installed, so the cip skills cannot run. When the analyst asks for something that needs cip, tell them to install it by following the official cip install guide, then restart Claude Code or Codex.'
    }
    Complete-Hook
}

# The output names the key, masked or not; only the exit code and the reason may leave this script.
# With -o json a broken output template cannot fail the check. Another reason says nothing of the key.
$failure = (& $cip.Source auth status -o json 2>&1 | ForEach-Object { "$_" }) -join "`n"
$failed = $LASTEXITCODE -ne 0
$unreadable = $failed -and $failure -match '"reason":"(config|usage)"'
$missing = $failed -and $failure -match '"reason":"api_key"'

$version = (& $cip.Source version -o short 2>$null | Out-String)
if ($version -notmatch '(\d+)\.(\d+)\.(\d+)') {
    # Broken settings stop cip version too, and an update would not repair them.
    if (-not $unreadable) {
        Add-Note 'cip did not report its version. The cip skills are written for the cip 0.3.0 command tree; tell the analyst to update cip by following the official cip install guide.'
    }
} else {
    $version = $Matches[0]
    if ([version]$version -lt [version]'0.3.0') {
        Add-Note "cip $version is older than 0.3.0. The cip skills are written for the cip 0.3.0 command tree; tell the analyst to update cip by following the official cip install guide."
    }
    Test-Update $cip.Source $version
}

if ($unreadable) {
    Add-Note "cip cannot read its settings or its stored keys, so cip calls may fail. Tell the analyst to run 'cip auth status' in their own terminal, outside this chat, and to fix what its last line names. Never ask them to paste the key into the chat."
} elseif ($missing) {
    Add-Note "cip has no API key, so every cip call will fail. Tell the analyst to run 'cip auth login' in their own terminal, outside this chat. Never ask them to paste the key into the chat."
}
Complete-Hook
