#Requires -Version 5.1
<#
.SYNOPSIS
    ARMOR-III Configuration GUI (v2.2)
    Native PowerShell 5.1 WinForms GUI for managing ARMOR-III settings.toml and ETP exceptions.

.DESCRIPTION
    Replaces the legacy ARMOR-III_User_GUI.ps1 to work with the new TOML/CSV-based
    configuration system, keeping the same operating model: hardcoded SharePoint locations
    at the top of the file, automatic authentication as the signed-in Windows user, and a
    read / refresh / edit / PUT-back cycle against the master copy.

    What changed from the legacy tool is only the payload. The legacy one generated
    QM4Auth.xml and QM4Conf.xml; this one edits src/config/settings.toml and
    data/etp_exemptions.csv - the exact two files the Python pipeline reads - and adds
    validation safeguards around them (single-line-array round-trip checking, BOM-less
    UTF-8 writes, refusal to save after a failed load).

    DEPLOYMENT: fill in the constants under "DEPLOYMENT CONSTANTS" below before shipping.
    Until they are filled in, the tool runs against local files only and never touches the
    network, so it is safe to launch from a fresh checkout.

    This tool only exposes settings that the Python pipeline actually consumes. Keys that
    exist in settings.toml but have no consumer in src/ are deliberately NOT editable here
    (see "DORMANT / UNCONSUMED KEYS" below) - an editor for them would imply they do
    something, which is worse than not offering one.

    DORMANT / UNCONSUMED KEYS (intentionally not editable):
      [quarantine].circuit_breaker_threshold - read by main.py to construct CircuitBreaker,
          but Pipeline Phase 5 never calls CircuitBreaker.check() (see CLAUDE.md). Shown
          read-only so an admin can see the value without believing they are tuning a live
          safety net. apply_safety_thresholds / max_systems_per_plugin is the live cap.
      [quarantine].infinite_days         - a sentinel ("never") used for countdown display;
          editing it does not change policy.
      (max_sys_q_overrides, max_patch_age, standard_allowance_days and plugins_always_q
      were removed from settings.toml outright - if an old copy of the file still carries
      them, this tool ignores them and they can be deleted by hand.)

.NOTES
    File Name    : ARMOR-III_Config_GUI.ps1
    Prerequisite : PowerShell 5.1 (Windows, STA) - WinForms
#>

#region Script Setup and Security
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# SharePoint On-Prem is commonly TLS 1.2 only; .NET Framework 4.x under PS 5.1 does not
# always negotiate it by default.
try {
    [System.Net.ServicePointManager]::SecurityProtocol = `
        [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
} catch {
    # Older framework without Tls12 in the enum - nothing we can do, carry on.
}

# =============================================================================
#  DEPLOYMENT CONSTANTS - EDIT THIS BLOCK, THEN SHIP THE SCRIPT
# =============================================================================
#  Everything the tool needs in order to find SharePoint lives here, the way the legacy
#  ARMOR-III_User_GUI.ps1 carried its own $SHAREPOINT_URL / $CONFIG_DIR / $ETP_File /
#  $LOG_DIR / $LOG_FILE block at the top of the file. An operator must never have to set
#  an environment variable, pass an argument, or edit anything below this block to run
#  the tool against the real site.
#
#  Authentication is the signed-in Windows account - UseDefaultCredentials plus the
#  X-FORMS_BASED_AUTH_ACCEPTED header (see Get-WebClient), exactly as the legacy tool did
#  it. There are no credentials stored here and none should ever be added: the pipeline
#  itself runs as a gMSA and this tool is a human-operated admin tool, so the SharePoint
#  ACL is the access control.
#
#  Any value left as FILLER (or blank) is treated as NOT CONFIGURED, and the tool then
#  works purely against the local files under $ROOT_DIR without touching the network.
#  That is what keeps a fresh checkout usable: an unfilled "http://FILLER/..." URL would
#  otherwise stall on DNS resolution for every load and then disable saving.
#
#  $SP_LOG_DIR accepts either an http(s) document library or a UNC/local path - see
#  Publish-SessionLog, which writes the two differently on purpose.
# -----------------------------------------------------------------------------
$SP_SITE_URL     = "FILLER"                              # e.g. https://sharepoint.example.com/sites/ARMOR
$SP_CONFIG_DIR   = "$SP_SITE_URL/FILLER"                 # document library holding the two config files
$SP_SETTINGS_URL = "$SP_CONFIG_DIR/settings.toml"        # master copy of settings.toml
$SP_ETP_URL      = "$SP_CONFIG_DIR/etp_exemptions.csv"   # master copy of the ETP exemption list
$SP_LOG_DIR      = "FILLER"                              # e.g. \\server\share\ARMOR\logs  -or-  https://.../Logs
$SP_LOG_FILE     = "$SP_LOG_DIR/ARMOR-III_Config_GUI.log" # append target, used only when $SP_LOG_DIR is UNC/local
# =============================================================================

$SCRIPT_VERSION = "2.2.0"

function Test-DeploymentValue {
    <#
        A deployment constant counts as configured only when it is non-empty and carries
        no leftover FILLER placeholder. The placeholder is matched anywhere in the string,
        not just as the whole value, so a half-filled "https://real.site/FILLER" is caught
        too - that URL resolves, the site answers with its own HTML error page, and
        DownloadString would hand that page back as if it were settings.toml.
    #>
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value -notmatch '(?i)FILLER')
}

# Environment overrides, for a developer pointing the tool at a scratch library without
# editing (and then having to un-edit) the constants above. Unset variables change nothing,
# so the shipped configuration is whatever the block above says.
if ($env:ARMOR_SP_CONFIG_DIR) {
    $SP_CONFIG_DIR   = $env:ARMOR_SP_CONFIG_DIR.TrimEnd('/')
    $SP_SETTINGS_URL = "$SP_CONFIG_DIR/settings.toml"
    $SP_ETP_URL      = "$SP_CONFIG_DIR/etp_exemptions.csv"
}
if ($env:ARMOR_SP_LOG_DIR) {
    $SP_LOG_DIR  = $env:ARMOR_SP_LOG_DIR.TrimEnd('/')
    $SP_LOG_FILE = "$SP_LOG_DIR/ARMOR-III_Config_GUI.log"
}

# Resolved remote targets. $null means "not configured" so every consumer can test the
# variable itself rather than re-deriving the FILLER rule (and getting it subtly wrong).
$global:SP_CONFIG_DIR   = if (Test-DeploymentValue $SP_CONFIG_DIR)   { $SP_CONFIG_DIR }   else { $null }
$global:SP_SETTINGS_URL = if (Test-DeploymentValue $SP_SETTINGS_URL) { $SP_SETTINGS_URL } else { $null }
$global:SP_ETP_URL      = if (Test-DeploymentValue $SP_ETP_URL)      { $SP_ETP_URL }      else { $null }
$global:SP_LOG_DIR      = if (Test-DeploymentValue $SP_LOG_DIR)      { $SP_LOG_DIR }      else { $null }
$global:SP_LOG_FILE     = if (Test-DeploymentValue $SP_LOG_FILE)     { $SP_LOG_FILE }     else { $null }

# Both config files must be reachable for SharePoint mode. Half-configured is not a mode:
# loading settings.toml from the master copy while reading the ETP CSV off a stale local
# file would hand the reviewer a mixed view of two different generations of config.
$global:SP_ENABLED = ($null -ne $global:SP_SETTINGS_URL) -and ($null -ne $global:SP_ETP_URL)

# Canonical on-disk locations. These MUST match what the Python side reads, otherwise the
# GUI edits a file nothing consumes:
#   ConfigProvider.settings_path = <root>/src/config/settings.toml
#   Pipeline etp_path            = ConfigProvider.data_path / etp_exemptions.csv
$global:ROOT_DIR       = $PSScriptRoot
$global:SETTINGS_PATH  = Join-Path (Join-Path (Join-Path $PSScriptRoot "src") "config") "settings.toml"
$global:ETP_PATH       = Join-Path (Join-Path $PSScriptRoot "data") "etp_exemptions.csv"

$global:SETTINGS_FILE = "settings.toml"
$global:ETP_FILE      = "etp_exemptions.csv"

# Canonical ETP CSV header. EtpManager.load() requires 'Hostname' and 'PluginID' to be
# present or it drops the row, and is_exempt() reads the expiration from 'Expiration Date'
# (with the space). A row whose expiration column is named anything else parses as "no
# expiration", which never returns True - the exemption silently does nothing. Do not
# rename these without changing src/core/etp_manager.py.
$global:ETP_HEADERS = @('Hostname', 'PluginID', 'Justification', 'Expiration Date')

# Expiration formats EtpManager.is_exempt() can actually parse. Anything else is logged by
# the pipeline as "Invalid ETP expiration date format" and the exemption does not apply.
$global:ETP_DATE_FORMATS = @('yyyy-MM-dd', 'MM/dd/yyyy')

$global:REGIONS    = @('EUR', 'CON', 'PAC', 'ENT')
$global:SEVERITIES = @('Critical', 'High', 'Medium', 'Low')
$global:LOG_LEVELS = @('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')

# In-Memory State
$global:settingsContent = $null    # raw settings.toml text; mutated by targeted splices
$global:settingsLoaded  = $false   # false => a load failed; saving is blocked (see Save-Configs)
$global:etpRows         = @()      # array of PSCustomObject with $global:ETP_HEADERS fields
$global:etpLoaded       = $false
$global:isModified      = $false
$global:suspendTracking = $false   # set while populating controls, so that does not mark dirty
$global:parseWarnings   = @()      # keys the regex reader could not safely round-trip

# Session identity & log buffer. The legacy tool buffered its whole session in memory and
# flushed it to the share at the end (Upload-LogsToShare); this keeps that shape, because
# what the log is actually for is answering "who flipped CON's approve_pending, and when" -
# a per-line network write would make the tool unusable over a slow link and would still
# lose the tail if it crashed.
# PS 5.1 cannot assign from a try/catch expression (that arrived in PS 7), so this is a
# plain assignment plus a best-effort upgrade.
$global:SESSION_USER = $env:USERNAME
try { $global:SESSION_USER = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { }
$global:SESSION_START = Get-Date
# DOMAIN\user is not a legal filename or URL segment, and the timestamp is what keeps two
# operators working on the same day from overwriting each other in the http(s) branch of
# Publish-SessionLog.
$global:SESSION_LOG_NAME = "ARMOR-III_Config_GUI_" +
    ($global:SESSION_USER -replace '[^A-Za-z0-9._-]', '_') + "_" +
    $global:SESSION_START.ToString('yyyyMMdd_HHmmss') + ".log"
$global:LOG_BUFFER  = @()
# Index of the first buffered line not yet written out; see Get-UnflushedLog.
$global:LOG_FLUSHED = 0

# Form Globals
$global:mainForm    = $null
$global:statusLabel = $null
$global:logConsole  = $null
$global:btnSave     = $null
$global:lvETP       = $null
$global:ui          = @{}          # control registry: logical key -> control
#endregion

#region Helper: Logging
function Write-Log {
    param (
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR", "SECURITY")]
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMsg = "[$timestamp] [$Level] $Message"
    # Buffered first, so a line written before Build-UI runs (or after the console is
    # disposed on close) still reaches the published log.
    $global:LOG_BUFFER += $logMsg
    if ($global:logConsole) {
        $global:logConsole.AppendText("$logMsg`r`n")
        $global:logConsole.SelectionStart = $global:logConsole.TextLength
        $global:logConsole.ScrollToCaret()
    }
    Write-Host $logMsg
}

function Initialize-SessionLog {
    # Session banner, matching the legacy Initialize-Logger: the published log is
    # append-only per share, so without a delimiter two sessions run together illegibly.
    $global:LOG_BUFFER = @()
    $global:LOG_FLUSHED = 0
    $global:LOG_BUFFER += ""
    $global:LOG_BUFFER += "------------------------------------------------------------"
    Write-Log "ARMOR-III Configuration Manager v$SCRIPT_VERSION started" -Level SECURITY
    Write-Log "User: $global:SESSION_USER" -Level SECURITY
    Write-Log "Host: $env:COMPUTERNAME" -Level INFO
    if ($global:SP_ENABLED) {
        Write-Log "SharePoint config library: $global:SP_CONFIG_DIR"
    } else {
        Write-Log "SharePoint is not configured (deployment constants still hold FILLER) - local files only." -Level WARN
    }
}

function Show-ErrorBox {
    param([string]$Message, [string]$Title = "Error")
    [System.Windows.Forms.MessageBox]::Show(
        $Message, $Title,
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
}

function Show-InfoBox {
    param([string]$Message, [string]$Title = "ARMOR-III")
    [System.Windows.Forms.MessageBox]::Show(
        $Message, $Title,
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
}
#endregion

#region Helper: TOML Engine (regex-based, for PowerShell 5.1 - no TOML parser available)
# This engine assumes the flat shape settings.toml is kept in: one `key = value` per line,
# arrays and inline tables written on a single line. It reads and writes strings, integers,
# booleans, single-line arrays and single-line inline tables. If a value it manages spills
# across multiple lines it REFUSES to parse it (records a parse warning and blocks saving)
# rather than silently mangling the file.

function Get-DominantNewline {
    param([string]$Content)
    if ($null -eq $Content) { return "`r`n" }
    $crlf = ([regex]::Matches($Content, "`r`n")).Count
    $lf   = ([regex]::Matches($Content, "`n")).Count - $crlf
    if ($lf -gt $crlf) { return "`n" }
    return "`r`n"
}

function Split-TomlValueAndComment {
    # Splits `"foo" # note` into value/comment, ignoring '#' inside a quoted string.
    param([string]$Text)
    $inString = $false
    $escaped  = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($escaped) { $escaped = $false; continue }
        if ($inString -and $ch -eq [char]'\') { $escaped = $true; continue }
        if ($ch -eq [char]'"') { $inString = -not $inString; continue }
        if ((-not $inString) -and $ch -eq [char]'#') {
            return @{ Value = $Text.Substring(0, $i).TrimEnd(); Comment = $Text.Substring($i).Trim() }
        }
    }
    return @{ Value = $Text.TrimEnd(); Comment = "" }
}

function Get-TomlSectionMatch {
    param([string]$Content, [string]$Section)
    # From the `[section]` header up to (not including) the next line starting with '['.
    # Escaped so `[quarantine]` never matches `[quarantine.exemptions]`.
    $pattern = '(?ims)^\[' + [regex]::Escape($Section) + '\].*?(?=^\[|\Z)'
    return [regex]::Match($Content, $pattern)
}

function Get-TomlKeyMatch {
    param([string]$SectionBlock, [string]$Key)
    # Group 1 is the value text (everything after '=' on that line, comment included).
    # Deliberately NOT anchored with '$': in .NET multiline mode '$' matches only before a
    # '\n', so on a CRLF file the position after [^\r\n]* sits before '\r' and the whole
    # match fails - every key would read as absent and Set-TomlValue would append a
    # DUPLICATE key, which tomllib rejects outright ("Cannot overwrite a value").
    # [^\r\n]* already stops at the line terminator, so no anchor is needed.
    $pattern = '(?im)^[ \t]*' + [regex]::Escape($Key) + '[ \t]*=[ \t]*([^\r\n]*)'
    return [regex]::Match($SectionBlock, $pattern)
}

function Get-TomlValue {
    # Raw (still TOML-encoded) value text for a key, or $null when absent.
    param([string]$Content, [string]$Section, [string]$Key)
    if ([string]::IsNullOrEmpty($Content)) { return $null }
    $sec = Get-TomlSectionMatch -Content $Content -Section $Section
    if (-not $sec.Success) { return $null }
    $keyMatch = Get-TomlKeyMatch -SectionBlock $sec.Value -Key $Key
    if (-not $keyMatch.Success) { return $null }
    return (Split-TomlValueAndComment -Text $keyMatch.Groups[1].Value).Value
}

function ConvertFrom-TomlString {
    param([string]$Raw)
    if ($null -eq $Raw) { return "" }
    $v = $Raw.Trim()
    if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) {
        $v = $v.Substring(1, $v.Length - 2)
        # Basic-string escapes we can produce on the way out.
        $v = $v -replace '\\"', '"'
        $v = $v -replace '\\\\', '\'
    } elseif ($v.Length -ge 2 -and $v.StartsWith("'") -and $v.EndsWith("'")) {
        $v = $v.Substring(1, $v.Length - 2)   # literal string: no escapes
    }
    return $v
}

function Get-TomlString {
    param([string]$Content, [string]$Section, [string]$Key, [string]$Default = "")
    $raw = Get-TomlValue -Content $Content -Section $Section -Key $Key
    if ($null -eq $raw -or $raw -eq "") { return $Default }
    return (ConvertFrom-TomlString -Raw $raw)
}

function Get-TomlInt {
    param([string]$Content, [string]$Section, [string]$Key, [int]$Default = 0)
    $raw = Get-TomlValue -Content $Content -Section $Section -Key $Key
    if ($null -eq $raw) { return $Default }
    $parsed = 0
    if ([int]::TryParse($raw.Trim(), [ref]$parsed)) { return $parsed }
    return $Default
}

function Get-TomlBool {
    param([string]$Content, [string]$Section, [string]$Key, [bool]$Default = $false)
    $raw = Get-TomlValue -Content $Content -Section $Section -Key $Key
    if ($null -eq $raw) { return $Default }
    switch ($raw.Trim().ToLower()) {
        'true'  { return $true }
        'false' { return $false }
        default { return $Default }
    }
}

function Get-TomlArray {
    # Single-line array of strings -> string[]. Returns $null if the value is not a
    # complete single-line array (caller then records a parse warning).
    param([string]$Content, [string]$Section, [string]$Key)
    # NOTE on `return ,@(...)`: PowerShell unrolls an empty array returned from a function
    # into $null, which the caller cannot tell apart from this function's "could not parse"
    # signal - an empty `plugins_never_q = []` would be reported as a parse failure and
    # disable saving. The unary comma returns the array itself, empty or not.
    $raw = Get-TomlValue -Content $Content -Section $Section -Key $Key
    if ($null -eq $raw) { return ,@() }
    $v = $raw.Trim()
    if (-not ($v.StartsWith('[') -and $v.EndsWith(']'))) { return $null }

    $inner = $v.Substring(1, $v.Length - 2)
    if ($inner.Trim() -eq "") { return ,@() }

    $items    = New-Object System.Collections.Generic.List[string]
    $current  = New-Object System.Text.StringBuilder
    $inString = $false
    $escaped  = $false
    foreach ($ch in $inner.ToCharArray()) {
        if ($escaped) { [void]$current.Append($ch); $escaped = $false; continue }
        if ($inString -and $ch -eq [char]'\') { [void]$current.Append($ch); $escaped = $true; continue }
        if ($ch -eq [char]'"') { $inString = -not $inString; [void]$current.Append($ch); continue }
        if ((-not $inString) -and $ch -eq [char]',') {
            $items.Add((ConvertFrom-TomlString -Raw $current.ToString()))
            [void]$current.Clear()
            continue
        }
        [void]$current.Append($ch)
    }
    if ($inString) { return $null }   # unterminated - refuse rather than guess
    $tail = $current.ToString().Trim()
    if ($tail -ne "") { $items.Add((ConvertFrom-TomlString -Raw $tail)) }
    return ,@($items | Where-Object { $_ -ne "" })
}

function Get-TomlInlineTable {
    # Single-line inline table `{ a = 1, b = 2 }` -> ordered hashtable of raw value text.
    # Returns $null when it is not a complete single-line inline table.
    param([string]$Content, [string]$Section, [string]$Key)
    $raw = Get-TomlValue -Content $Content -Section $Section -Key $Key
    if ($null -eq $raw) { return $null }
    $v = $raw.Trim()
    if (-not ($v.StartsWith('{') -and $v.EndsWith('}'))) { return $null }

    $result = [ordered]@{}
    $inner  = $v.Substring(1, $v.Length - 2)
    foreach ($pair in ($inner -split ',')) {
        if ($pair.Trim() -eq "") { continue }
        $kv = $pair -split '=', 2
        if ($kv.Count -ne 2) { return $null }
        $result[$kv[0].Trim()] = $kv[1].Trim()
    }
    return $result
}

function Format-TomlString {
    param([string]$Value)
    if ($null -eq $Value) { $Value = "" }
    $escaped = $Value -replace '\\', '\\'      # backslashes first...
    $escaped = $escaped -replace '"', '\"'     # ...then quotes
    return '"' + $escaped + '"'
}

function Format-TomlArray {
    param([string[]]$Values)
    if ($null -eq $Values -or $Values.Count -eq 0) { return '[]' }
    return '[' + (($Values | ForEach-Object { Format-TomlString -Value $_ }) -join ', ') + ']'
}

function Format-TomlInlineTable {
    param([System.Collections.IDictionary]$Table)
    $parts = @()
    foreach ($k in $Table.Keys) { $parts += "$k = $($Table[$k])" }
    return '{ ' + ($parts -join ', ') + ' }'
}

function Set-TomlValue {
    <#
        Splices an already-formatted TOML literal into place. The caller supplies the exact
        literal (via the Format-Toml* helpers) instead of this function guessing the type
        from the text - guessing is how `repository_id = "2"` (a string the Python side
        expects) silently became `repository_id = 2` (an int), and how a plugin ID typed
        into an exemption list became a bare int that never matches VulnRecord.plugin_id
        (a str).

        Preserves the key's existing indentation, spacing and trailing comment, and only
        rewrites the value span - everything else in the file is byte-for-byte untouched.
    #>
    param(
        [string]$Content,
        [string]$Section,
        [string]$Key,
        [string]$Literal
    )

    $newline = Get-DominantNewline -Content $Content
    $sec = Get-TomlSectionMatch -Content $Content -Section $Section

    if ($sec.Success) {
        $block    = $sec.Value
        $keyMatch = Get-TomlKeyMatch -SectionBlock $block -Key $Key

        if ($keyMatch.Success) {
            $valueGroup = $keyMatch.Groups[1]
            $split      = Split-TomlValueAndComment -Text $valueGroup.Value
            $newValue   = $Literal
            if ($split.Comment -ne "") { $newValue = "$Literal  $($split.Comment)" }

            $newBlock = $block.Substring(0, $valueGroup.Index) +
                        $newValue +
                        $block.Substring($valueGroup.Index + $valueGroup.Length)
        } else {
            # Append the key after the section's last non-blank line, keeping any blank
            # lines that separate this section from the next.
            $tailMatch = [regex]::Match($block, '(?s)^(.*?)(\s*)\z')
            $core = $tailMatch.Groups[1].Value
            $tail = $tailMatch.Groups[2].Value
            $newBlock = $core + $newline + "$Key = $Literal" + $tail
        }

        return $Content.Substring(0, $sec.Index) + $newBlock + $Content.Substring($sec.Index + $sec.Length)
    }

    # Section absent - append it at EOF.
    return $Content.TrimEnd() + $newline + $newline + "[$Section]" + $newline + "$Key = $Literal" + $newline
}
#endregion

#region SharePoint / File I/O
function Get-WebClient {
    $wc = New-Object System.Net.WebClient
    $wc.UseDefaultCredentials = $true
    $wc.Headers.Add("X-FORMS_BASED_AUTH_ACCEPTED", "f")
    $wc.Headers.Add("User-Agent", "ARMOR-III-GUI/$SCRIPT_VERSION-PS")
    $wc.Encoding = [System.Text.Encoding]::UTF8
    return $wc
}

function Write-TextFileNoBom {
    <#
        PS 5.1's `Set-Content -Encoding UTF8` writes a UTF-8 BOM. Python's tomllib decodes
        with plain utf-8, so a BOM makes settings.toml fail to parse - and
        ConfigProvider.load() re-raises on parse failure, so main.py logs CRITICAL and
        exits 1. Every pipeline run would break. Always write BOM-less UTF-8.
    #>
    param([string]$Path, [string]$Content)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    if (Test-Path -LiteralPath $Path) {
        Copy-Item -LiteralPath $Path -Destination "$Path.bak" -Force
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Read-TextFile {
    param([string]$Path)
    # utf8 with BOM detection, so a BOM someone else introduced is stripped on read.
    return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
}

function Add-TextFileNoBom {
    # Append without a BOM. PS 5.1's `Add-Content -Encoding UTF8` writes one at the head of
    # a file it creates, which would then sit in the middle of nothing useful; the rest of
    # this tool is careful about BOMs and the log should not be the exception.
    param([string]$Path, [string]$Content)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($Path, $Content, $utf8NoBom)
}

function Get-UnflushedLog {
    # Only the lines not yet written out. Publish-SessionLog runs at every save as well as
    # on close, so without a high-water mark the second flush would append the whole
    # session again and the share would accumulate one duplicate per save.
    $total = @($global:LOG_BUFFER).Count
    if ($total -le $global:LOG_FLUSHED) { return "" }
    $slice = @($global:LOG_BUFFER)[$global:LOG_FLUSHED..($total - 1)]
    return (($slice -join "`r`n") + "`r`n")
}

function Publish-SessionLog {
    <#
        Flushes this session's buffered log to $SP_LOG_DIR, falling back to a file beside
        the script when that fails - the legacy tool's Upload-LogsToShare, with one
        deliberate change.

        A UNC/local $SP_LOG_DIR is APPENDED to, exactly as the legacy tool did.
        An http(s) $SP_LOG_DIR gets its own per-session file instead, because appending
        over HTTP means download-modify-upload, and that silently drops one operator's
        entries whenever two people have the tool open at once. This log exists to record
        who authorized a region for quarantine; losing entries is the one failure it
        cannot have, and a directory of per-session files costs nothing to read. That
        branch PUTs the whole buffer every time, so the session file is always complete
        and the flush mark below does not constrain it.

        Always returns rather than throwing: a log that cannot be written must not take
        the tool down with it, because the configuration write it is describing has
        already happened.
    #>
    if (@($global:LOG_BUFFER).Count -eq 0) { return $true }

    if ($global:SP_LOG_DIR) {
        # Logged before the buffer is read, so the destination is recorded in the very
        # file it is being written to.
        Write-Log "Publishing session log to $global:SP_LOG_DIR"
        $total = @($global:LOG_BUFFER).Count
        try {
            if ($global:SP_LOG_DIR -match '^(?i)https?://') {
                $wc = Get-WebClient
                $target = $global:SP_LOG_DIR.TrimEnd('/') + "/" + $global:SESSION_LOG_NAME
                $wc.UploadString($target, "PUT", ((@($global:LOG_BUFFER) -join "`r`n") + "`r`n")) | Out-Null
            } else {
                $delta = Get-UnflushedLog
                if ($delta -ne "") { Add-TextFileNoBom -Path $global:SP_LOG_FILE -Content $delta }
            }
            $global:LOG_FLUSHED = $total
            return $true
        } catch {
            Write-Log "Could not publish the session log to $($global:SP_LOG_DIR): $($_.Exception.Message)" -Level ERROR
        }
    }

    # Local fallback. Also the normal path when logging is simply not configured, so a
    # session always leaves a record behind on the operator's own machine. Note that a
    # remote failure followed by a later remote success leaves the failed window only in
    # this file - the mark advances on whichever destination actually accepted the lines.
    try {
        $fallback = Join-Path (Join-Path $global:ROOT_DIR "logs") $global:SESSION_LOG_NAME
        $total = @($global:LOG_BUFFER).Count
        $delta = Get-UnflushedLog
        if ($delta -ne "") { Add-TextFileNoBom -Path $fallback -Content $delta }
        $global:LOG_FLUSHED = $total
        Write-Log "Session log written locally to $fallback"
        return $false
    } catch {
        # Nowhere left to write. Deliberately silent: a MessageBox here would fire on the
        # way out of the form and be the last thing an operator saw after a good save.
        return $false
    }
}
#endregion

#region ETP CSV handling
function Get-CsvField {
    # StrictMode-safe field read: the PSObject.Properties indexer returns $null for an
    # absent column instead of throwing (which is what `$row.Reason` did on a file whose
    # real column is 'Justification').
    param($Row, [string[]]$Names)
    foreach ($name in $Names) {
        $prop = $Row.PSObject.Properties[$name]
        if ($prop -and $null -ne $prop.Value) {
            $value = [string]$prop.Value
            if ($value.Trim() -ne "") { return $value.Trim() }
        }
    }
    return ""
}

function ConvertTo-EtpRows {
    <#
        Parses ETP CSV text into canonical rows. Tolerates the header names the previous
        version of this GUI wrote ('Reason' / 'Expiration') so a file it mangled can be
        loaded and repaired; always writes the canonical headers back out.
    #>
    param([string]$CsvText)
    $rows = @()
    if ([string]::IsNullOrWhiteSpace($CsvText)) { return $rows }

    $parsed = @($CsvText | ConvertFrom-Csv)
    foreach ($row in $parsed) {
        $hostName = Get-CsvField -Row $row -Names @('Hostname', 'HostName', 'Host')
        $plugin   = Get-CsvField -Row $row -Names @('PluginID', 'Plugin ID', 'PluginId')
        if ($hostName -eq "" -and $plugin -eq "") { continue }
        $rows += [PSCustomObject][ordered]@{
            'Hostname'        = $hostName
            'PluginID'        = $plugin
            'Justification'   = Get-CsvField -Row $row -Names @('Justification', 'Reason')
            'Expiration Date' = Get-CsvField -Row $row -Names @('Expiration Date', 'ExpirationDate', 'Expiration')
        }
    }
    # `,` so an empty file yields an empty array rather than $null - @($null).Count is 1,
    # which would report one row and then iterate over a $null "row".
    return ,$rows
}

function Format-CsvHeader {
    param([string]$Name)
    return '"' + ($Name -replace '"', '""') + '"'
}

function ConvertFrom-EtpRows {
    # Emits RFC4180 CSV via ConvertTo-Csv, so a justification containing a comma or quote
    # cannot corrupt the file (the previous version concatenated fields by hand).
    param($Rows)
    if ($null -eq $Rows -or @($Rows).Count -eq 0) {
        return (($global:ETP_HEADERS | ForEach-Object { Format-CsvHeader $_ }) -join ',') + "`r`n"
    }
    return ((@($Rows) | ConvertTo-Csv -NoTypeInformation) -join "`r`n") + "`r`n"
}

function Test-EtpExpiration {
    # Returns the parsed date, or $null when the text is not in a format
    # EtpManager.is_exempt() can read.
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $parsed = [datetime]::MinValue
    foreach ($fmt in $global:ETP_DATE_FORMATS) {
        if ([datetime]::TryParseExact($Text.Trim(), $fmt, [System.Globalization.CultureInfo]::InvariantCulture,
                                      [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) {
            return $parsed
        }
    }
    return $null
}
#endregion

#region Load / Save
function Get-RemoteOrLocal {
    <#
        Returns @{ Text = <content>; Ok = <bool> }. Ok is $false only when a source that
        should have been readable failed - a missing local file on a fresh install is a
        legitimate "nothing there yet" and returns Ok=$true with $null text.
    #>
    param([string]$FileName, [string]$RemoteUrl, [string]$LocalPath)

    if (Test-DeploymentValue $RemoteUrl) {
        try {
            $wc = Get-WebClient
            Write-Log "Downloading $FileName from $RemoteUrl"
            $text = $wc.DownloadString($RemoteUrl)
            return @{ Text = $text; Ok = $true }
        } catch {
            Write-Log "Failed to download $FileName from SharePoint: $($_.Exception.Message)" -Level ERROR
            return @{ Text = $null; Ok = $false }
        }
    }

    if (Test-Path -LiteralPath $LocalPath) {
        try {
            Write-Log "Loading $FileName from $LocalPath"
            return @{ Text = (Read-TextFile -Path $LocalPath); Ok = $true }
        } catch {
            Write-Log "Failed to read $($LocalPath): $($_.Exception.Message)" -Level ERROR
            return @{ Text = $null; Ok = $false }
        }
    }

    Write-Log "$FileName not found at $LocalPath (and SharePoint is not configured)." -Level WARN
    return @{ Text = $null; Ok = $true }
}

function Load-Configs {
    $global:statusLabel.Text = "Loading configurations..."
    [System.Windows.Forms.Application]::DoEvents()

    # 1. settings.toml
    $settings = Get-RemoteOrLocal -FileName $global:SETTINGS_FILE -RemoteUrl $global:SP_SETTINGS_URL -LocalPath $global:SETTINGS_PATH
    if ($settings.Ok -and $null -ne $settings.Text -and $settings.Text.Trim() -ne "") {
        $global:settingsContent = $settings.Text
        $global:settingsLoaded  = $true
        if ($global:SP_ENABLED) {
            # SharePoint is the master copy; refresh the file the pipeline actually reads.
            Write-TextFileNoBom -Path $global:SETTINGS_PATH -Content $global:settingsContent
            Write-Log "Cached settings.toml to $global:SETTINGS_PATH"
        }
    } else {
        $global:settingsContent = $null
        $global:settingsLoaded  = $false
        Write-Log "settings.toml could not be loaded - editing and saving are disabled." -Level ERROR
    }

    # 2. etp_exemptions.csv
    $etp = Get-RemoteOrLocal -FileName $global:ETP_FILE -RemoteUrl $global:SP_ETP_URL -LocalPath $global:ETP_PATH
    if ($etp.Ok) {
        $global:etpRows   = ConvertTo-EtpRows -CsvText $etp.Text
        $global:etpLoaded = $true
        if ($global:SP_ENABLED -and $null -ne $etp.Text) {
            Write-TextFileNoBom -Path $global:ETP_PATH -Content $etp.Text
        }
        Write-Log "Loaded $(@($global:etpRows).Count) ETP exemption row(s)."
    } else {
        $global:etpRows   = @()
        $global:etpLoaded = $false
        Write-Log "etp_exemptions.csv could not be loaded - editing and saving are disabled." -Level ERROR
    }

    Update-UIFromState

    $global:isModified = $false
    $canSave = $global:settingsLoaded -and $global:etpLoaded -and (@($global:parseWarnings).Count -eq 0)
    if ($global:btnSave) { $global:btnSave.Enabled = $canSave }

    if (-not $canSave) {
        $global:statusLabel.Text = "Loaded with errors - saving disabled"
        if (@($global:parseWarnings).Count -gt 0) {
            Show-ErrorBox ("settings.toml contains values this editor cannot safely rewrite:`r`n`r`n  " +
                (@($global:parseWarnings) -join "`r`n  ") +
                "`r`n`r`nThis editor requires arrays and inline tables to be written on a single line." +
                "`r`nSaving is disabled so the file is not corrupted. Fix the file by hand, then reload.") `
                "Cannot Edit Safely"
        } elseif (-not ($global:settingsLoaded -and $global:etpLoaded)) {
            Show-ErrorBox ("One or more configuration files could not be loaded. Saving is disabled so an " +
                "incomplete file is not written over the master copy.`r`n`r`nSee the log on the " +
                "'SharePoint & Logs' tab for details.") "Load Failed"
        }
    } else {
        $global:statusLabel.Text = "Ready"
    }
}

function Save-Configs {
    # Refuses to write when the load failed. Without this, a network blip during load left
    # $settingsContent empty, and the save then pushed a file containing only the handful
    # of GUI-managed keys - destroying severity thresholds, exemptions, security groups and
    # region definitions in the master copy.
    if (-not $global:settingsLoaded -or -not $global:etpLoaded) {
        Show-ErrorBox ("Cannot save: the configuration did not load cleanly, so writing now would " +
            "overwrite the master copy with incomplete data.`r`n`r`nReload first.") "Save Blocked"
        return
    }
    if (@($global:parseWarnings).Count -gt 0) {
        Show-ErrorBox "Cannot save: settings.toml contains values this editor cannot safely rewrite." "Save Blocked"
        return
    }

    $global:statusLabel.Text = "Saving configurations..."
    [System.Windows.Forms.Application]::DoEvents()

    $etpText = ConvertFrom-EtpRows -Rows $global:etpRows

    try {
        Write-TextFileNoBom -Path $global:SETTINGS_PATH -Content $global:settingsContent
        Write-Log "Wrote $global:SETTINGS_PATH"

        Write-TextFileNoBom -Path $global:ETP_PATH -Content $etpText
        Write-Log "Wrote $global:ETP_PATH"
    } catch {
        Write-Log "Failed to write configuration to disk: $($_.Exception.Message)" -Level ERROR
        Show-ErrorBox "Failed to write configuration to disk: $($_.Exception.Message)"
        $global:statusLabel.Text = "Save failed"
        return
    }

    if ($global:SP_ENABLED) {
        try {
            $wc = Get-WebClient
            Write-Log "PUT $global:SP_SETTINGS_URL" -Level SECURITY
            $wc.UploadString($global:SP_SETTINGS_URL, "PUT", $global:settingsContent) | Out-Null

            $wc = Get-WebClient
            Write-Log "PUT $global:SP_ETP_URL" -Level SECURITY
            $wc.UploadString($global:SP_ETP_URL, "PUT", $etpText) | Out-Null
        } catch {
            Write-Log "Failed to upload to SharePoint: $($_.Exception.Message)" -Level ERROR
            Publish-SessionLog | Out-Null
            Show-ErrorBox ("Local files were written, but the SharePoint upload failed:`r`n`r`n" +
                "$($_.Exception.Message)`r`n`r`nThe local copies and SharePoint are now out of sync.")
            $global:statusLabel.Text = "Saved locally; SharePoint upload failed"
            return
        }
    }

    Write-Log "Successfully saved all configurations." -Level SECURITY
    # Flushed at every save rather than only on close: a save is the event the log exists
    # to record, and a crash or a killed process between here and form-close would take
    # the whole record of it with it.
    Publish-SessionLog | Out-Null
    $global:statusLabel.Text = "Ready"
    $global:isModified = $false
    Show-InfoBox "Configurations saved successfully." "Success"
}
#endregion

#region UI State <-> settings.toml
function Set-ControlValue {
    param([string]$Key, $Value)
    $ctl = $global:ui[$Key]
    if ($null -eq $ctl) { return }
    if ($ctl -is [System.Windows.Forms.CheckBox]) {
        $ctl.Checked = [bool]$Value
    } elseif ($ctl -is [System.Windows.Forms.ComboBox]) {
        $idx = $ctl.Items.IndexOf([string]$Value)
        if ($idx -ge 0) { $ctl.SelectedIndex = $idx } else { $ctl.SelectedIndex = 0 }
    } else {
        $ctl.Text = [string]$Value
    }
}

function Get-ControlText {
    param([string]$Key)
    $ctl = $global:ui[$Key]
    if ($null -eq $ctl) { return "" }
    return ([string]$ctl.Text).Trim()
}

function Get-ControlChecked {
    param([string]$Key)
    $ctl = $global:ui[$Key]
    if ($null -eq $ctl) { return $false }
    return [bool]$ctl.Checked
}

function Get-ControlLines {
    # Multi-line textbox -> trimmed, de-duplicated, non-empty lines.
    param([string]$Key)
    $ctl = $global:ui[$Key]
    if ($null -eq $ctl) { return @() }
    $lines = @($ctl.Text -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    return ,@($lines | Select-Object -Unique)
}

function Read-ArrayOrWarn {
    param([string]$Section, [string]$Key)
    $values = Get-TomlArray -Content $global:settingsContent -Section $Section -Key $Key
    if ($null -eq $values) {
        $global:parseWarnings += "[$Section].$Key"
        return ,@()
    }
    return ,$values
}

function Update-UIFromState {
    $global:suspendTracking = $true
    $global:parseWarnings = @()
    try {
        if ($global:settingsLoaded) {
            # Authorization
            foreach ($r in $global:REGIONS) {
                Set-ControlValue "auth.$r" (Get-TomlBool -Content $global:settingsContent -Section "authorization.$r" -Key "approve_pending" -Default $false)
            }

            # System / thresholds
            # Mirror ConfigProvider: an unrecognised log_level falls back to INFO with a
            # warning. Without this the combo would land on its first item (DEBUG) and a
            # later save would silently switch the pipeline to debug logging.
            $logLevel = (Get-TomlString -Content $global:settingsContent -Section "system" -Key "log_level" -Default "INFO").ToUpper()
            if ($logLevel -notin $global:LOG_LEVELS) {
                Write-Log "Invalid [system].log_level '$logLevel' in settings.toml - showing INFO." -Level WARN
                $logLevel = "INFO"
            }
            Set-ControlValue "system.log_level" $logLevel
            Set-ControlValue "system.utc_offset" (Get-TomlInt -Content $global:settingsContent -Section "system" -Key "display_utc_offset_hours" -Default 0)
            Set-ControlValue "q.max_systems"     (Get-TomlInt -Content $global:settingsContent -Section "quarantine" -Key "max_systems_per_plugin" -Default 300)
            Set-ControlValue "q.min_age"         (Get-TomlInt -Content $global:settingsContent -Section "quarantine" -Key "min_system_age" -Default 3)
            Set-ControlValue "q.circuit_breaker" (Get-TomlInt -Content $global:settingsContent -Section "quarantine" -Key "circuit_breaker_threshold" -Default 50)
            Set-ControlValue "ad.vip_attribute"  (Get-TomlString -Content $global:settingsContent -Section "ad" -Key "vip_extension_attribute" -Default "extensionAttribute7")

            # Severity thresholds (inline tables)
            foreach ($sev in $global:SEVERITIES) {
                $table = Get-TomlInlineTable -Content $global:settingsContent -Section "quarantine.severity_thresholds" -Key $sev
                if ($null -eq $table) {
                    if ($null -ne (Get-TomlValue -Content $global:settingsContent -Section "quarantine.severity_thresholds" -Key $sev)) {
                        $global:parseWarnings += "[quarantine.severity_thresholds].$sev"
                    }
                    continue
                }
                foreach ($field in @('min', 'max', 'quarantine_days', 'poam')) {
                    $value = ""
                    if ($table.Contains($field)) { $value = $table[$field] }
                    Set-ControlValue "sev.$sev.$field" $value
                }
            }

            # Exemptions (single-line arrays)
            Set-ControlValue "ex.ous"             ((Read-ArrayOrWarn "quarantine.exemptions" "ous") -join "`r`n")
            Set-ControlValue "ex.plugins_never_q" ((Read-ArrayOrWarn "quarantine.exemptions" "plugins_never_q") -join "`r`n")
            Set-ControlValue "ex.vip_groups"      ((Read-ArrayOrWarn "quarantine.exemptions" "vip_groups") -join "`r`n")
            Set-ControlValue "ex.vip_types"       ((Read-ArrayOrWarn "quarantine.exemptions" "vip_types") -join "`r`n")

            # Regions: Tenable + security groups
            foreach ($r in $global:REGIONS) {
                Set-ControlValue "region.$r.tenable_url"   (Get-TomlString -Content $global:settingsContent -Section "regions.$r" -Key "tenable_url")
                Set-ControlValue "region.$r.repository_id" (Get-TomlString -Content $global:settingsContent -Section "regions.$r" -Key "repository_id")
                foreach ($g in @('workstation', 'server', 'pre_q_workstation', 'pre_q_server')) {
                    Set-ControlValue "sg.$r.$g" (Get-TomlString -Content $global:settingsContent -Section "regions.$r.security_groups" -Key $g)
                }
            }
        }

        Update-EtpListView
    } finally {
        $global:suspendTracking = $false
    }
}

function Update-EtpListView {
    if ($null -eq $global:lvETP) { return }
    $global:lvETP.BeginUpdate()
    try {
        $global:lvETP.Items.Clear()
        foreach ($row in @($global:etpRows)) {
            $item = New-Object System.Windows.Forms.ListViewItem($row.Hostname)
            $item.SubItems.Add($row.PluginID) | Out-Null
            $item.SubItems.Add($row.Justification) | Out-Null
            $item.SubItems.Add($row.'Expiration Date') | Out-Null

            # Mirror EtpManager.is_exempt(): an unparseable or past date means the row does
            # nothing at runtime, so make that visible here instead of at scan time.
            $expires = Test-EtpExpiration -Text $row.'Expiration Date'
            if ($null -eq $expires) {
                $item.ForeColor = [System.Drawing.Color]::Firebrick
                $item.ToolTipText = "Unreadable expiration date - this exemption will NOT apply."
            } elseif ($expires -le (Get-Date)) {
                $item.ForeColor = [System.Drawing.Color]::Gray
                $item.ToolTipText = "Expired - this exemption no longer applies."
            }
            $global:lvETP.Items.Add($item) | Out-Null
        }
    } finally {
        $global:lvETP.EndUpdate()
    }
}

function Test-IntField {
    param([string]$Key, [string]$Label, [int]$Min, [int]$Max, [ref]$Result)
    $text = Get-ControlText $Key
    $parsed = 0
    if (-not [int]::TryParse($text, [ref]$parsed)) {
        Show-ErrorBox "$Label must be a whole number (got '$text')." "Validation Error"
        return $false
    }
    if ($parsed -lt $Min -or $parsed -gt $Max) {
        Show-ErrorBox "$Label must be between $Min and $Max (got $parsed)." "Validation Error"
        return $false
    }
    $Result.Value = $parsed
    return $true
}

function Save-StateFromUI {
    <#
        Validates every managed field, then splices them into $global:settingsContent.
        Returns $true only if the resulting text round-trips: every value is read back with
        the same parser the pipeline-facing writer used, so a bad regex splice is caught
        here rather than by ConfigProvider raising mid-run.
    #>
    if (-not $global:settingsLoaded) {
        Show-ErrorBox "settings.toml is not loaded; nothing to apply." "Validation Error"
        return $false
    }

    # --- Validate scalars -------------------------------------------------
    $maxSystems = 0; $minAge = 0; $utcOffset = 0
    if (-not (Test-IntField "q.max_systems" "Max Systems per Plugin" 1 5000 ([ref]$maxSystems))) { return $false }
    if (-not (Test-IntField "q.min_age" "Min System Age (days)" 0 3650 ([ref]$minAge)))          { return $false }
    # Same -12..14 bound ConfigProvider enforces; outside it the pipeline warns and ignores the value.
    if (-not (Test-IntField "system.utc_offset" "Report UTC Offset (hours)" -12 14 ([ref]$utcOffset))) { return $false }
    # circuit_breaker_threshold is deliberately not written back - it is displayed read-only.

    $vipAttribute = Get-ControlText "ad.vip_attribute"
    if ($vipAttribute -eq "") {
        Show-ErrorBox "VIP extension attribute cannot be empty." "Validation Error"
        return $false
    }

    # --- Validate severity thresholds ------------------------------------
    $severityTables = @{}
    foreach ($sev in $global:SEVERITIES) {
        $table = [ordered]@{}
        foreach ($field in @('min', 'max', 'quarantine_days', 'poam')) {
            $value = 0
            if (-not (Test-IntField "sev.$sev.$field" "$sev / $field" 0 99999 ([ref]$value))) { return $false }
            $table[$field] = $value
        }
        if ($table['min'] -gt $table['quarantine_days']) {
            Show-ErrorBox ("$sev: 'min' ($($table['min'])) cannot be greater than 'quarantine_days' " +
                "($($table['quarantine_days'])). A vulnerability would become quarantine-eligible " +
                "before it is even visible.") "Validation Error"
            return $false
        }
        $severityTables[$sev] = $table
    }

    # --- Validate exemption lists ----------------------------------------
    $pluginsNeverQ = Get-ControlLines "ex.plugins_never_q"
    foreach ($p in $pluginsNeverQ) {
        if ($p -notmatch '^\d+$') {
            Show-ErrorBox ("'$p' is not a valid plugin ID in 'Never Quarantine Plugins'. " +
                "Enter numeric Tenable plugin IDs, one per line.") "Validation Error"
            return $false
        }
    }
    $ous       = Get-ControlLines "ex.ous"
    $vipGroups = Get-ControlLines "ex.vip_groups"
    $vipTypes  = Get-ControlLines "ex.vip_types"

    # --- Validate regions -------------------------------------------------
    $regionValues = @{}
    foreach ($r in $global:REGIONS) {
        $url  = Get-ControlText "region.$r.tenable_url"
        $repo = Get-ControlText "region.$r.repository_id"
        if ($url -ne "" -and $url -notmatch '^https?://') {
            Show-ErrorBox "$r Tenable URL must start with http:// or https:// (got '$url')." "Validation Error"
            return $false
        }
        if ($repo -ne "" -and $repo -notmatch '^\s*\d+(\s*,\s*\d+)*\s*$') {
            Show-ErrorBox "$r repository ID must be a number, or numbers separated by commas such as 2, 9 (got '$repo')." "Validation Error"
            return $false
        }
        if ($repo -ne "") {
            # ConfigProvider.split_repository_ids() refuses a repeated id at run time and
            # compares by value ("02" is "2"), so refuse it here before it is saved.
            $seenRepoIds = @{}
            foreach ($token in ($repo -split ',')) {
                $id = $token.Trim().TrimStart('0')
                if ($id -eq "") { $id = "0" }
                if ($seenRepoIds.ContainsKey($id)) {
                    Show-ErrorBox ("$r repository ID lists repository $id more than once (got '$repo'). " +
                        "Each repository may appear only once - the pipeline refuses a repeated id.") "Validation Error"
                    return $false
                }
                $seenRepoIds[$id] = $true
            }
        }
        $groups = @{}
        foreach ($g in @('workstation', 'server', 'pre_q_workstation', 'pre_q_server')) {
            $name = Get-ControlText "sg.$r.$g"
            if ($name -eq "") {
                Show-ErrorBox ("$r security group '$g' cannot be empty - the reconciler resolves this " +
                    "name in AD every run.") "Validation Error"
                return $false
            }
            $groups[$g] = $name
        }
        $regionValues[$r] = @{ Url = $url; Repo = $repo; Groups = $groups }
    }

    # --- Apply -------------------------------------------------------------
    $c = $global:settingsContent

    $c = Set-TomlValue -Content $c -Section "system" -Key "log_level" -Literal (Format-TomlString (Get-ControlText "system.log_level"))
    $c = Set-TomlValue -Content $c -Section "system" -Key "display_utc_offset_hours" -Literal ([string]$utcOffset)
    $c = Set-TomlValue -Content $c -Section "quarantine" -Key "max_systems_per_plugin" -Literal ([string]$maxSystems)
    $c = Set-TomlValue -Content $c -Section "quarantine" -Key "min_system_age" -Literal ([string]$minAge)
    $c = Set-TomlValue -Content $c -Section "ad" -Key "vip_extension_attribute" -Literal (Format-TomlString $vipAttribute)

    foreach ($r in $global:REGIONS) {
        $literal = 'false'
        if (Get-ControlChecked "auth.$r") { $literal = 'true' }
        $c = Set-TomlValue -Content $c -Section "authorization.$r" -Key "approve_pending" -Literal $literal
    }

    foreach ($sev in $global:SEVERITIES) {
        $c = Set-TomlValue -Content $c -Section "quarantine.severity_thresholds" -Key $sev `
                           -Literal (Format-TomlInlineTable -Table $severityTables[$sev])
    }

    # Plugin IDs are quoted: EligibilityEngine compares them against VulnRecord.plugin_id,
    # which is a str. A bare int here never matches and the exemption silently does nothing.
    $c = Set-TomlValue -Content $c -Section "quarantine.exemptions" -Key "ous"             -Literal (Format-TomlArray $ous)
    $c = Set-TomlValue -Content $c -Section "quarantine.exemptions" -Key "plugins_never_q" -Literal (Format-TomlArray $pluginsNeverQ)
    $c = Set-TomlValue -Content $c -Section "quarantine.exemptions" -Key "vip_groups"      -Literal (Format-TomlArray $vipGroups)
    $c = Set-TomlValue -Content $c -Section "quarantine.exemptions" -Key "vip_types"       -Literal (Format-TomlArray $vipTypes)

    foreach ($r in $global:REGIONS) {
        # repository_id stays a quoted string ("2" or "2, 9"): ConfigProvider.get_repository_ids()
        # parses it into a list of ids (split_repository_ids) - keep the string form it reads.
        $c = Set-TomlValue -Content $c -Section "regions.$r" -Key "tenable_url"   -Literal (Format-TomlString $regionValues[$r].Url)
        $c = Set-TomlValue -Content $c -Section "regions.$r" -Key "repository_id" -Literal (Format-TomlString $regionValues[$r].Repo)
        foreach ($g in @('workstation', 'server', 'pre_q_workstation', 'pre_q_server')) {
            $c = Set-TomlValue -Content $c -Section "regions.$r.security_groups" -Key $g `
                               -Literal (Format-TomlString $regionValues[$r].Groups[$g])
        }
    }

    # --- Verify the splice round-trips ------------------------------------
    $problems = Test-SettingsRoundTrip -Content $c -MaxSystems $maxSystems -MinAge $minAge `
                    -UtcOffset $utcOffset -SeverityTables $severityTables -Ous $ous -PluginsNeverQ $pluginsNeverQ `
                    -VipGroups $vipGroups -VipTypes $vipTypes -RegionValues $regionValues
    if (@($problems).Count -gt 0) {
        Show-ErrorBox ("Internal check failed - the edited settings.toml did not read back as expected, " +
            "so it was NOT applied:`r`n`r`n  " + (@($problems) -join "`r`n  ")) "Save Aborted"
        return $false
    }

    $global:settingsContent = $c
    $global:isModified = $true
    Write-Log "Settings validated and applied in memory (not yet saved)."
    return $true
}

function Test-SettingsRoundTrip {
    <#
        Re-reads every managed key from the edited text and compares it to what we intended
        to write. Guards against the regex splice landing in the wrong place - the exact
        failure mode CLAUDE.md warns about, and the one ConfigProvider.load() would
        otherwise surface as a CRITICAL mid-run.
    #>
    param(
        [string]$Content, [int]$MaxSystems, [int]$MinAge, [int]$UtcOffset, [hashtable]$SeverityTables,
        [string[]]$Ous, [string[]]$PluginsNeverQ, [string[]]$VipGroups, [string[]]$VipTypes,
        [hashtable]$RegionValues
    )
    $problems = @()

    if ((Get-TomlInt -Content $Content -Section "quarantine" -Key "max_systems_per_plugin" -Default -1) -ne $MaxSystems) {
        $problems += "[quarantine].max_systems_per_plugin did not round-trip"
    }
    # -99 sentinel: 0 is a legitimate offset, so it cannot double as "not found".
    if ((Get-TomlInt -Content $Content -Section "system" -Key "display_utc_offset_hours" -Default -99) -ne $UtcOffset) {
        $problems += "[system].display_utc_offset_hours did not round-trip"
    }
    if ((Get-TomlInt -Content $Content -Section "quarantine" -Key "min_system_age" -Default -1) -ne $MinAge) {
        $problems += "[quarantine].min_system_age did not round-trip"
    }
    foreach ($sev in $global:SEVERITIES) {
        $table = Get-TomlInlineTable -Content $Content -Section "quarantine.severity_thresholds" -Key $sev
        if ($null -eq $table) { $problems += "[quarantine.severity_thresholds].$sev did not round-trip"; continue }
        foreach ($field in @('min', 'max', 'quarantine_days', 'poam')) {
            if (-not $table.Contains($field) -or [string]$table[$field] -ne [string]$SeverityTables[$sev][$field]) {
                $problems += "[quarantine.severity_thresholds].$sev.$field did not round-trip"
            }
        }
    }
    $checks = @(
        @{ Key = 'ous';             Expected = $Ous },
        @{ Key = 'plugins_never_q'; Expected = $PluginsNeverQ },
        @{ Key = 'vip_groups';      Expected = $VipGroups },
        @{ Key = 'vip_types';       Expected = $VipTypes }
    )
    foreach ($check in $checks) {
        $actual = Get-TomlArray -Content $Content -Section "quarantine.exemptions" -Key $check.Key
        if ($null -eq $actual -or (@($actual) -join '|') -ne (@($check.Expected) -join '|')) {
            $problems += "[quarantine.exemptions].$($check.Key) did not round-trip"
        }
    }
    foreach ($r in $global:REGIONS) {
        foreach ($g in @('workstation', 'server', 'pre_q_workstation', 'pre_q_server')) {
            if ((Get-TomlString -Content $Content -Section "regions.$r.security_groups" -Key $g) -ne $RegionValues[$r].Groups[$g]) {
                $problems += "[regions.$r.security_groups].$g did not round-trip"
            }
        }
    }
    # `,` is load-bearing: a bare `return $problems` unrolls the empty (all-checks-passed)
    # array to $null, and @($null).Count is 1 - so a clean run would report one nameless
    # problem and abort EVERY save.
    return ,$problems
}
#endregion

#region UI Builders
function Register-ChangeTracking {
    param($Control)
    $handler = { if (-not $global:suspendTracking) { $global:isModified = $true } }
    if ($Control -is [System.Windows.Forms.CheckBox]) {
        $Control.Add_CheckedChanged($handler)
    } elseif ($Control -is [System.Windows.Forms.ComboBox]) {
        $Control.Add_SelectedIndexChanged($handler)
    } elseif ($Control -is [System.Windows.Forms.TextBox]) {
        $Control.Add_TextChanged($handler)
    }
}

function New-FieldTable {
    param([int]$Columns = 2)
    $table = New-Object System.Windows.Forms.TableLayoutPanel
    $table.Dock = [System.Windows.Forms.DockStyle]::Fill
    $table.ColumnCount = $Columns
    $table.AutoScroll = $true
    $table.Padding = New-Object System.Windows.Forms.Padding(12, 12, 12, 12)
    $table.GrowStyle = [System.Windows.Forms.TableLayoutPanelGrowStyle]::AddRows
    [void]$table.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 260)))
    for ($i = 1; $i -lt $Columns; $i++) {
        [void]$table.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    }
    return $table
}

function Add-NoteRow {
    param($Table, [string]$Text, [switch]$Bold)
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $true
    $label.MaximumSize = New-Object System.Drawing.Size(620, 0)
    $label.Margin = New-Object System.Windows.Forms.Padding(3, 8, 3, 8)
    if ($Bold) {
        $label.Font = New-Object System.Drawing.Font($global:mainForm.Font, [System.Drawing.FontStyle]::Bold)
    } else {
        $label.ForeColor = [System.Drawing.SystemColors]::GrayText
    }
    $row = $Table.RowCount
    [void]$Table.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $Table.Controls.Add($label, 0, $row)
    $Table.SetColumnSpan($label, $Table.ColumnCount)
    $Table.RowCount = $row + 1
}

function Add-FieldRow {
    param(
        $Table,
        [string]$LabelText,
        [string]$UiKey,
        [ValidateSet('Text', 'MultiLine', 'Check', 'Combo')]
        [string]$Kind = 'Text',
        [string[]]$Items = @(),
        [int]$Height = 0,
        [switch]$ReadOnly
    )
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $LabelText
    $label.AutoSize = $true
    $label.Anchor = [System.Windows.Forms.AnchorStyles]::Left
    $label.Margin = New-Object System.Windows.Forms.Padding(3, 8, 3, 3)

    switch ($Kind) {
        'Check' {
            $control = New-Object System.Windows.Forms.CheckBox
            $control.AutoSize = $true
        }
        'Combo' {
            $control = New-Object System.Windows.Forms.ComboBox
            $control.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
            foreach ($item in $Items) { [void]$control.Items.Add($item) }
            $control.Width = 200
        }
        'MultiLine' {
            $control = New-Object System.Windows.Forms.TextBox
            $control.Multiline = $true
            $control.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
            $control.Anchor = [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
            $control.Height = $(if ($Height -gt 0) { $Height } else { 90 })
            $control.Font = New-Object System.Drawing.Font("Consolas", 9)
        }
        default {
            $control = New-Object System.Windows.Forms.TextBox
            $control.Anchor = [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
        }
    }
    $control.Margin = New-Object System.Windows.Forms.Padding(3, 5, 12, 5)
    if ($ReadOnly) {
        if ($control -is [System.Windows.Forms.TextBox]) {
            $control.ReadOnly = $true
            $control.BackColor = [System.Drawing.SystemColors]::Control
        } else {
            $control.Enabled = $false
        }
    } else {
        Register-ChangeTracking -Control $control
    }

    $row = $Table.RowCount
    [void]$Table.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $Table.Controls.Add($label, 0, $row)
    $Table.Controls.Add($control, 1, $row)
    $Table.RowCount = $row + 1

    if ($UiKey) { $global:ui[$UiKey] = $control }
    return $control
}
#endregion

#region ETP row dialog
function Show-EtpRowDialog {
    param([string]$Title, $Row)

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = $Title
    $dlg.ClientSize = New-Object System.Drawing.Size(560, 250)
    $dlg.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterParent
    $dlg.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $dlg.MinimizeBox = $false
    $dlg.MaximizeBox = $false
    $dlg.Font = $global:mainForm.Font

    $fields = [ordered]@{
        'Hostname'        = 'Hostname:'
        'PluginID'        = 'Plugin ID(s):'
        'Justification'   = 'Justification:'
        'Expiration Date' = 'Expiration Date:'
    }
    $boxes = @{}
    $y = 18
    foreach ($field in $fields.Keys) {
        $label = New-Object System.Windows.Forms.Label
        $label.Text = $fields[$field]
        $label.Location = New-Object System.Drawing.Point(16, ($y + 3))
        $label.AutoSize = $true
        $dlg.Controls.Add($label)

        $box = New-Object System.Windows.Forms.TextBox
        $box.Location = New-Object System.Drawing.Point(150, $y)
        $box.Width = 385
        if ($Row) { $box.Text = [string]$Row.$field }
        $dlg.Controls.Add($box)
        $boxes[$field] = $box
        $y += 34
    }

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = ("Plugin ID: a numeric ID, a comma-separated list, or ALL for the whole host." +
                  "`r`nExpiration Date: yyyy-MM-dd or MM/dd/yyyy - required. Any other format is " +
                  "unreadable by the`r`npipeline and the exemption silently will not apply.")
    $hint.Location = New-Object System.Drawing.Point(16, ($y + 2))
    $hint.AutoSize = $true
    $hint.ForeColor = [System.Drawing.SystemColors]::GrayText
    $dlg.Controls.Add($hint)

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "OK"
    $btnOk.Location = New-Object System.Drawing.Point(360, 205)
    $btnOk.Width = 85
    $dlg.Controls.Add($btnOk)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.Location = New-Object System.Drawing.Point(455, 205)
    $btnCancel.Width = 85
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $dlg.Controls.Add($btnCancel)
    $dlg.CancelButton = $btnCancel
    $dlg.AcceptButton = $btnOk

    # GetNewClosure() captures $dlg and $boxes from this function's scope. The form is
    # referenced directly rather than via $this/FindForm(), which is not reliably bound
    # inside a closure-wrapped event handler.
    $btnOk.Add_Click({
        $form = $dlg
        $hostName = $boxes['Hostname'].Text.Trim()
        $plugin   = $boxes['PluginID'].Text.Trim()
        $just     = $boxes['Justification'].Text.Trim()
        $expires  = $boxes['Expiration Date'].Text.Trim()

        if ($hostName -eq "") { Show-ErrorBox "Hostname is required." "Validation Error"; return }
        if ($plugin -eq "")   { Show-ErrorBox "Plugin ID is required (use ALL for the whole host)." "Validation Error"; return }

        foreach ($p in ($plugin -split ',')) {
            $trimmed = $p.Trim()
            if ($trimmed -ne 'ALL' -and $trimmed -notmatch '^\d+$') {
                Show-ErrorBox "'$trimmed' is not a valid plugin ID. Use numeric IDs or ALL." "Validation Error"
                return
            }
        }
        if ($null -eq (Test-EtpExpiration -Text $expires)) {
            Show-ErrorBox ("Expiration Date must be yyyy-MM-dd or MM/dd/yyyy.`r`n`r`nA blank or " +
                "unreadable date is not treated as 'never expires' - EtpManager.is_exempt() only " +
                "returns true for a date it can parse that is still in the future, so the exemption " +
                "would silently do nothing.") "Validation Error"
            return
        }

        $form.Tag = [PSCustomObject][ordered]@{
            'Hostname'        = $hostName
            'PluginID'        = (($plugin -split ',' | ForEach-Object { $_.Trim() }) -join ', ')
            'Justification'   = $just
            'Expiration Date' = $expires
        }
        $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $form.Close()
    }.GetNewClosure())

    $result = $dlg.ShowDialog($global:mainForm)
    $value = $dlg.Tag
    $dlg.Dispose()
    if ($result -eq [System.Windows.Forms.DialogResult]::OK) { return $value }
    return $null
}
#endregion

#region WinForms Construction
function Build-UI {
    $global:mainForm = New-Object System.Windows.Forms.Form
    $global:mainForm.Text = "ARMOR-III Configuration Manager (PowerShell 5.1)"
    $global:mainForm.ClientSize = New-Object System.Drawing.Size(980, 720)
    $global:mainForm.MinimumSize = New-Object System.Drawing.Size(860, 620)
    $global:mainForm.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
    $global:mainForm.Font = New-Object System.Drawing.Font("Segoe UI", 9)
    # Font-based auto scaling keeps the layout usable at 125%/150% DPI, which the previous
    # absolute-pixel layout did not survive.
    $global:mainForm.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $global:mainForm.Icon = [System.Drawing.SystemIcons]::Shield

    # Status strip is added first and docked bottom; the tab control is anchored (not
    # docked) so the two cannot fight over the client area regardless of z-order.
    $statusStrip = New-Object System.Windows.Forms.StatusStrip
    $global:statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
    $global:statusLabel.Text = "Initializing..."
    [void]$statusStrip.Items.Add($global:statusLabel)
    $global:mainForm.Controls.Add($statusStrip)

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Location = New-Object System.Drawing.Point(10, 10)
    $tabs.Size = New-Object System.Drawing.Size(960, 622)
    $tabs.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor `
                   [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
    $global:mainForm.Controls.Add($tabs)

    # Action bar. Reload/Save live on the form rather than inside a tab so they are
    # reachable from whichever tab the operator is editing - the legacy tool kept its
    # buttons on the form too, just showing a different pair per tab. Anchored, not docked,
    # for the same reason the tab control is: the status strip below is docked, and mixing
    # the two makes the final geometry depend on z-order.
    $actionBar = New-Object System.Windows.Forms.FlowLayoutPanel
    $actionBar.Location = New-Object System.Drawing.Point(10, 640)
    $actionBar.Size = New-Object System.Drawing.Size(960, 40)
    $actionBar.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor `
                        [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
    $actionBar.FlowDirection = [System.Windows.Forms.FlowDirection]::LeftToRight
    $actionBar.WrapContents = $false
    $global:mainForm.Controls.Add($actionBar)

    $btnPull = New-Object System.Windows.Forms.Button
    $btnPull.Text = "Refresh from SharePoint"
    $btnPull.Width = 200
    $btnPull.Height = 32
    $actionBar.Controls.Add($btnPull)
    $btnPull.Add_Click({
        if ($global:isModified) {
            $confirm = [System.Windows.Forms.MessageBox]::Show(
                "You have unsaved changes. Reloading discards them. Continue?",
                "Unsaved Changes",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning)
            if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }
        }
        Load-Configs
    })

    $global:btnSave = New-Object System.Windows.Forms.Button
    $global:btnSave.Text = "Validate && Publish"
    $global:btnSave.Width = 200
    $global:btnSave.Height = 32
    $actionBar.Controls.Add($global:btnSave)
    $global:btnSave.Add_Click({ if (Save-StateFromUI) { Save-Configs } })

    if (-not $global:SP_ENABLED) {
        $btnPull.Text = "Reload local files"
        $global:btnSave.Text = "Validate && Save locally"
    }

    # --- Tab 1: Region Authorization -------------------------------------
    $tabAuth = New-Object System.Windows.Forms.TabPage
    $tabAuth.Text = "Region Authorization"
    $tabs.Controls.Add($tabAuth)
    $authTable = New-FieldTable
    $tabAuth.Controls.Add($authTable)

    Add-NoteRow -Table $authTable -Text "Approve pending quarantine actions" -Bold
    Add-NoteRow -Table $authTable -Text ("Setting a region's flag promotes EVERY item in that region's current " +
        "snapshot pending_approval bucket into the approval store on the next run - it is all-or-nothing by design. " +
        "Everything in that bucket has at least one vulnerability that has actually reached Quarantine and is not " +
        "exempt for any reason; exempted assets are listed separately and are never promoted, because an exemption " +
        "blocks Quarantine regardless of approval. " +
        "The pipeline resets the flag to false itself once the promotion has run, so it authorizes exactly one run.")
    foreach ($r in $global:REGIONS) {
        Add-FieldRow -Table $authTable -LabelText "$r - approve_pending" -UiKey "auth.$r" -Kind Check | Out-Null
    }

    # --- Tab 2: System Thresholds ----------------------------------------
    $tabThresholds = New-Object System.Windows.Forms.TabPage
    $tabThresholds.Text = "System Thresholds"
    $tabs.Controls.Add($tabThresholds)
    $thresholdTable = New-FieldTable
    $tabThresholds.Controls.Add($thresholdTable)

    Add-NoteRow -Table $thresholdTable -Text "Live policy settings" -Bold
    Add-FieldRow -Table $thresholdTable -LabelText "Max Systems per Plugin:" -UiKey "q.max_systems" | Out-Null
    Add-NoteRow -Table $thresholdTable -Text ("The mass-action safety cap. If one plugin ID makes this many devices " +
        "(or more) quarantine-eligible in a run, eligibility is revoked for every vulnerability that plugin drives, " +
        "regardless of approval state.")
    Add-FieldRow -Table $thresholdTable -LabelText "Min System Age (days):" -UiKey "q.min_age" | Out-Null
    Add-NoteRow -Table $thresholdTable -Text ("Protective downgrade: a host younger than this in AD (whenCreated) is " +
        "held at Pre-Quarantine instead of Quarantine. It is not hidden from review.")
    Add-FieldRow -Table $thresholdTable -LabelText "Log Level:" -UiKey "system.log_level" -Kind Combo -Items $global:LOG_LEVELS | Out-Null
    Add-FieldRow -Table $thresholdTable -LabelText "Report UTC Offset (hours):" -UiKey "system.utc_offset" | Out-Null
    Add-NoteRow -Table $thresholdTable -Text ("Whole hours from -12 to 14 (e.g. -10 for Hawaii). Cosmetic only: it shifts the " +
        "Timestamp line of the human-readable execution report. Logs, audit records, snapshots and every " +
        "eligibility calculation stay UTC.")
    Add-FieldRow -Table $thresholdTable -LabelText "VIP Extension Attribute:" -UiKey "ad.vip_attribute" | Out-Null
    Add-NoteRow -Table $thresholdTable -Text "The AD attribute on the seeAlso-linked user that holds the VIP type (VIP method 2)."

    Add-NoteRow -Table $thresholdTable -Text "Dormant (shown for reference, not editable)" -Bold
    Add-FieldRow -Table $thresholdTable -LabelText "Circuit Breaker Threshold:" -UiKey "q.circuit_breaker" -ReadOnly | Out-Null
    Add-NoteRow -Table $thresholdTable -Text ("CircuitBreaker is constructed from this value but Pipeline Phase 5 never " +
        "calls check(), so changing it would have no effect on any run. 'Max Systems per Plugin' above is the live " +
        "mass-action safety net.")

    # --- Tab 3: Severity Thresholds --------------------------------------
    $tabSeverity = New-Object System.Windows.Forms.TabPage
    $tabSeverity.Text = "Severity Thresholds"
    $tabs.Controls.Add($tabSeverity)
    # FlowLayoutPanel rather than absolute positions: the grid AutoSizes, so its final
    # height is not known until layout has run and anything positioned from $grid.Bottom
    # at build time would land on top of it.
    $severityPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $severityPanel.Dock = [System.Windows.Forms.DockStyle]::Fill
    $severityPanel.FlowDirection = [System.Windows.Forms.FlowDirection]::TopDown
    $severityPanel.WrapContents = $false
    $severityPanel.AutoScroll = $true
    $severityPanel.Padding = New-Object System.Windows.Forms.Padding(12)
    $tabSeverity.Controls.Add($severityPanel)

    $grid = New-Object System.Windows.Forms.TableLayoutPanel
    $grid.AutoSize = $true
    $grid.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $grid.ColumnCount = 5
    $grid.RowCount = 1
    $severityPanel.Controls.Add($grid)

    $headers = @('Severity', 'min (visible after)', 'max', 'quarantine_days', 'poam')
    for ($col = 0; $col -lt $headers.Count; $col++) {
        $header = New-Object System.Windows.Forms.Label
        $header.Text = $headers[$col]
        $header.AutoSize = $true
        $header.Font = New-Object System.Drawing.Font($global:mainForm.Font, [System.Drawing.FontStyle]::Bold)
        $header.Margin = New-Object System.Windows.Forms.Padding(6, 6, 12, 6)
        $grid.Controls.Add($header, $col, 0)
    }
    $rowIndex = 1
    foreach ($sev in $global:SEVERITIES) {
        $label = New-Object System.Windows.Forms.Label
        $label.Text = $sev
        $label.AutoSize = $true
        $label.Margin = New-Object System.Windows.Forms.Padding(6, 9, 12, 6)
        $grid.Controls.Add($label, 0, $rowIndex)

        $col = 1
        foreach ($field in @('min', 'max', 'quarantine_days', 'poam')) {
            $box = New-Object System.Windows.Forms.TextBox
            $box.Width = 110
            $box.Margin = New-Object System.Windows.Forms.Padding(6)
            Register-ChangeTracking -Control $box
            $grid.Controls.Add($box, $col, $rowIndex)
            $global:ui["sev.$sev.$field"] = $box
            $col++
        }
        $rowIndex++
    }

    $severityNote = New-Object System.Windows.Forms.Label
    $severityNote.Text = ("Age in days since the vulnerability was first seen." +
        "`r`n  age < min                        -> Compliant (not yet reportable)" +
        "`r`n  min <= age < quarantine_days     -> Pre-Quarantine" +
        "`r`n  age >= quarantine_days           -> Quarantine-eligible (still needs an approval)" +
        "`r`n`r`nNote: only 'min' and 'quarantine_days' drive the phase decision in EligibilityEngine today;" +
        "`r`n'max' and 'poam' are stored and reported but do not change the outcome.")
    $severityNote.Margin = New-Object System.Windows.Forms.Padding(6, 18, 6, 6)
    $severityNote.AutoSize = $true
    $severityNote.ForeColor = [System.Drawing.SystemColors]::GrayText
    $severityPanel.Controls.Add($severityNote)

    # --- Tab 4: Exemptions ------------------------------------------------
    $tabExemptions = New-Object System.Windows.Forms.TabPage
    $tabExemptions.Text = "Exemptions"
    $tabs.Controls.Add($tabExemptions)
    $exemptionTable = New-FieldTable
    $tabExemptions.Controls.Add($exemptionTable)

    Add-NoteRow -Table $exemptionTable -Text "One entry per line. Blank lines and duplicates are dropped on save." -Bold
    Add-FieldRow -Table $exemptionTable -LabelText "Excluded OUs:" -UiKey "ex.ous" -Kind MultiLine -Height 80 | Out-Null
    Add-NoteRow -Table $exemptionTable -Text ("Substring match against the asset's distinguishedName, case-insensitive. " +
        "Protective downgrade only: a matching host is held at Pre-Quarantine, not removed from review.")
    Add-FieldRow -Table $exemptionTable -LabelText "Never-Quarantine Plugin IDs:" -UiKey "ex.plugins_never_q" -Kind MultiLine -Height 80 | Out-Null
    Add-NoteRow -Table $exemptionTable -Text "Numeric Tenable plugin IDs. Absolute: a matching finding is Compliant and affects no other finding."
    Add-FieldRow -Table $exemptionTable -LabelText "VIP Groups:" -UiKey "ex.vip_groups" -Kind MultiLine -Height 80 | Out-Null
    Add-NoteRow -Table $exemptionTable -Text ("Matched by exact (case-insensitive) equality against the values in the " +
        "computer's memberOf, so these must be full DNs (CN=...,OU=...,DC=...), not short group names.")
    Add-FieldRow -Table $exemptionTable -LabelText "Approved VIP Types:" -UiKey "ex.vip_types" -Kind MultiLine -Height 80 | Out-Null
    Add-NoteRow -Table $exemptionTable -Text ("Values of the VIP extension attribute (see System Thresholds) that qualify " +
        "the seeAlso-linked user as a VIP.")

    # --- Tab 5: Regions & Security Groups --------------------------------
    $tabRegions = New-Object System.Windows.Forms.TabPage
    $tabRegions.Text = "Regions && Security Groups"
    $tabs.Controls.Add($tabRegions)
    $regionScroll = New-Object System.Windows.Forms.FlowLayoutPanel
    $regionScroll.Dock = [System.Windows.Forms.DockStyle]::Fill
    $regionScroll.FlowDirection = [System.Windows.Forms.FlowDirection]::TopDown
    $regionScroll.WrapContents = $false
    $regionScroll.AutoScroll = $true
    $regionScroll.Padding = New-Object System.Windows.Forms.Padding(10)
    $tabRegions.Controls.Add($regionScroll)

    foreach ($r in $global:REGIONS) {
        $box = New-Object System.Windows.Forms.GroupBox
        $box.Text = "Region $r"
        $box.Width = 880
        # Six rows at ~31px plus the group box chrome. Explicit rather than AutoSize: a
        # Dock=Fill child inside an AutoSize GroupBox has no stable measurement to size to.
        $box.Height = 250
        $box.Margin = New-Object System.Windows.Forms.Padding(4, 4, 4, 10)

        $inner = New-FieldTable
        $inner.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 6)
        $inner.AutoScroll = $false
        $box.Controls.Add($inner)

        Add-FieldRow -Table $inner -LabelText "Tenable URL:"            -UiKey "region.$r.tenable_url"   | Out-Null
        Add-FieldRow -Table $inner -LabelText "Repository ID:"          -UiKey "region.$r.repository_id" | Out-Null
        Add-FieldRow -Table $inner -LabelText "Quarantine (WS):"        -UiKey "sg.$r.workstation"       | Out-Null
        Add-FieldRow -Table $inner -LabelText "Quarantine (Server):"    -UiKey "sg.$r.server"            | Out-Null
        Add-FieldRow -Table $inner -LabelText "Pre-Quarantine (WS):"    -UiKey "sg.$r.pre_q_workstation" | Out-Null
        Add-FieldRow -Table $inner -LabelText "Pre-Quarantine (Server):" -UiKey "sg.$r.pre_q_server"     | Out-Null

        $regionScroll.Controls.Add($box)
    }

    # --- Tab 6: ETP Exceptions -------------------------------------------
    $tabEtp = New-Object System.Windows.Forms.TabPage
    $tabEtp.Text = "ETP Exceptions"
    $tabs.Controls.Add($tabEtp)

    $etpLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $etpLayout.Dock = [System.Windows.Forms.DockStyle]::Fill
    $etpLayout.ColumnCount = 1
    $etpLayout.RowCount = 3
    $etpLayout.Padding = New-Object System.Windows.Forms.Padding(10)
    [void]$etpLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$etpLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$etpLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $tabEtp.Controls.Add($etpLayout)

    $global:lvETP = New-Object System.Windows.Forms.ListView
    $global:lvETP.Dock = [System.Windows.Forms.DockStyle]::Fill
    $global:lvETP.View = [System.Windows.Forms.View]::Details
    $global:lvETP.FullRowSelect = $true
    $global:lvETP.GridLines = $true
    $global:lvETP.MultiSelect = $false
    $global:lvETP.ShowItemToolTips = $true
    $global:lvETP.Columns.Add("Hostname", 220) | Out-Null
    $global:lvETP.Columns.Add("PluginID", 140) | Out-Null
    $global:lvETP.Columns.Add("Justification", 330) | Out-Null
    $global:lvETP.Columns.Add("Expiration Date", 160) | Out-Null
    $etpLayout.Controls.Add($global:lvETP, 0, 0)

    $etpButtons = New-Object System.Windows.Forms.FlowLayoutPanel
    $etpButtons.AutoSize = $true
    $etpButtons.Dock = [System.Windows.Forms.DockStyle]::Fill
    $etpLayout.Controls.Add($etpButtons, 0, 1)

    $btnAddEtp = New-Object System.Windows.Forms.Button
    $btnAddEtp.Text = "Add..."
    $btnAddEtp.Width = 120
    $etpButtons.Controls.Add($btnAddEtp)
    $btnAddEtp.Add_Click({
        $newRow = Show-EtpRowDialog -Title "Add ETP Exception" -Row $null
        if ($newRow) {
            $global:etpRows = @($global:etpRows) + $newRow
            $global:isModified = $true
            Update-EtpListView
            Write-Log "Added ETP exemption for $($newRow.Hostname) (plugin(s) $($newRow.PluginID))." -Level SECURITY
        }
    })

    $btnEditEtp = New-Object System.Windows.Forms.Button
    $btnEditEtp.Text = "Edit..."
    $btnEditEtp.Width = 120
    $etpButtons.Controls.Add($btnEditEtp)
    $btnEditEtp.Add_Click({
        if ($global:lvETP.SelectedIndices.Count -eq 0) {
            Show-InfoBox "Select a row to edit." "Nothing Selected"
            return
        }
        $index = $global:lvETP.SelectedIndices[0]
        $updated = Show-EtpRowDialog -Title "Edit ETP Exception" -Row @($global:etpRows)[$index]
        if ($updated) {
            $rows = @($global:etpRows)
            $rows[$index] = $updated
            $global:etpRows = $rows
            $global:isModified = $true
            Update-EtpListView
            Write-Log "Edited ETP exemption for $($updated.Hostname)." -Level SECURITY
        }
    })

    $btnDelEtp = New-Object System.Windows.Forms.Button
    $btnDelEtp.Text = "Delete Selected"
    $btnDelEtp.Width = 140
    $etpButtons.Controls.Add($btnDelEtp)
    $btnDelEtp.Add_Click({
        if ($global:lvETP.SelectedIndices.Count -eq 0) {
            Show-InfoBox "Select a row to delete." "Nothing Selected"
            return
        }
        $index = $global:lvETP.SelectedIndices[0]
        $row = @($global:etpRows)[$index]
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Remove the exemption for $($row.Hostname) (plugin(s) $($row.PluginID))?",
            "Confirm Delete",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning)
        if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
            $rows = New-Object System.Collections.ArrayList
            $rows.AddRange(@($global:etpRows))
            $rows.RemoveAt($index)
            $global:etpRows = $rows.ToArray()
            $global:isModified = $true
            Update-EtpListView
            Write-Log "Removed ETP exemption for $($row.Hostname)." -Level SECURITY
        }
    })

    $global:lvETP.Add_DoubleClick({ $btnEditEtp.PerformClick() }.GetNewClosure())

    $etpNote = New-Object System.Windows.Forms.Label
    $etpNote.AutoSize = $true
    $etpNote.ForeColor = [System.Drawing.SystemColors]::GrayText
    $etpNote.Text = ("Written as $($global:ETP_HEADERS -join ', ') - the exact headers EtpManager reads. " +
        "Greyed rows are expired; red rows have an unreadable date and will not apply.")
    $etpLayout.Controls.Add($etpNote, 0, 2)

    # --- Tab 7: SharePoint & Logs ----------------------------------------
    $tabSharePoint = New-Object System.Windows.Forms.TabPage
    $tabSharePoint.Text = "SharePoint && Logs"
    $tabs.Controls.Add($tabSharePoint)

    $spLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $spLayout.Dock = [System.Windows.Forms.DockStyle]::Fill
    $spLayout.ColumnCount = 1
    $spLayout.RowCount = 3
    $spLayout.Padding = New-Object System.Windows.Forms.Padding(10)
    [void]$spLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$spLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$spLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $tabSharePoint.Controls.Add($spLayout)

    # Reload/Save are on the form's action bar, reachable from every tab; this tab is the
    # answer to "where is this tool actually reading and writing right now", which is the
    # first thing to check when an edit does not show up in a pipeline run.
    $spHeader = New-Object System.Windows.Forms.Label
    $spHeader.AutoSize = $true
    $spHeader.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
    $spHeader.Margin = New-Object System.Windows.Forms.Padding(3, 3, 3, 8)
    if ($global:SP_ENABLED) {
        $spHeader.Text = "SharePoint mode - the master copy is remote"
    } else {
        $spHeader.Text = "Local mode - SharePoint is not configured"
        $spHeader.ForeColor = [System.Drawing.Color]::DarkOrange
    }
    $spLayout.Controls.Add($spHeader, 0, 0)

    $notConfigured = "not configured (still FILLER in the deployment constants)"
    $settingsRemote = $global:SP_SETTINGS_URL; if (-not $settingsRemote) { $settingsRemote = $notConfigured }
    $etpRemote      = $global:SP_ETP_URL;      if (-not $etpRemote)      { $etpRemote      = $notConfigured }
    if ($global:SP_LOG_DIR) {
        if ($global:SP_LOG_DIR -match '^(?i)https?://') {
            $logTarget = "$global:SP_LOG_DIR (one file per session: $global:SESSION_LOG_NAME)"
        } else {
            $logTarget = "$global:SP_LOG_FILE (appended)"
        }
    } else {
        $logTarget = "$notConfigured - falling back to $(Join-Path $global:ROOT_DIR 'logs')"
    }

    $pathInfo = New-Object System.Windows.Forms.Label
    $pathInfo.AutoSize = $true
    $pathInfo.Margin = New-Object System.Windows.Forms.Padding(3, 0, 3, 10)
    $pathInfo.Text = ("Remote settings.toml : $settingsRemote" +
                      "`r`nRemote ETP CSV       : $etpRemote" +
                      "`r`nSession log          : $logTarget" +
                      "`r`n" +
                      "`r`nLocal settings.toml  : $global:SETTINGS_PATH" +
                      "`r`nLocal ETP CSV        : $global:ETP_PATH" +
                      "`r`nOperator             : $global:SESSION_USER" +
                      "`r`n`r`nRefresh pulls the master copy and caches it over the local files the pipeline reads. " +
                      "Publish writes those local files (keeping a .bak of the previous version) and then PUTs both " +
                      "back to SharePoint. Everything is written as UTF-8 without a BOM - a BOM makes settings.toml " +
                      "unparseable by the pipeline, which fails every run.")
    $spLayout.Controls.Add($pathInfo, 0, 1)

    $global:logConsole = New-Object System.Windows.Forms.TextBox
    $global:logConsole.Multiline = $true
    $global:logConsole.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
    $global:logConsole.Dock = [System.Windows.Forms.DockStyle]::Fill
    $global:logConsole.ReadOnly = $true
    $global:logConsole.Font = New-Object System.Drawing.Font("Consolas", 9)
    $spLayout.Controls.Add($global:logConsole, 0, 2)

    # Backfill everything logged before this control existed (the session banner, and the
    # SharePoint-not-configured warning), so the console shows the whole session rather
    # than starting mid-way through it.
    if (@($global:LOG_BUFFER).Count -gt 0) {
        $global:logConsole.AppendText((@($global:LOG_BUFFER) -join "`r`n") + "`r`n")
    }

    # param(...) rather than $_ - the event args are passed positionally to the handler.
    $global:mainForm.Add_FormClosing({
        param($eventSender, $eventArgs)
        if ($global:isModified) {
            $confirm = [System.Windows.Forms.MessageBox]::Show(
                "You have unsaved changes. Close without saving?",
                "Unsaved Changes",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning)
            if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) {
                $eventArgs.Cancel = $true
                return
            }
        }
        # Only once the close is going through - a cancelled close is not the end of the
        # session, and publishing here would split one session across two log files.
        Write-Log "ARMOR-III Configuration Manager closed" -Level SECURITY
        Publish-SessionLog | Out-Null
    })

    Write-Log "GUI Application Initialized."
    Write-Log "settings.toml: $global:SETTINGS_PATH"
    Write-Log "ETP CSV:       $global:ETP_PATH"
}
#endregion

# Run
Initialize-SessionLog
Build-UI
Load-Configs
[System.Windows.Forms.Application]::Run($global:mainForm)
$global:mainForm.Dispose()
