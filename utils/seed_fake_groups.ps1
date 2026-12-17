<#
.SYNOPSIS
  Seed, report on, or empty the FAKE security groups used by utils/fake_group_run.py.

.DESCRIPTION
  Windows, ActiveDirectory module. Touches ONLY the four groups named in the plan file,
  and refuses to start unless every one of them is on the typed-in fake list (the same
  file fake_group_run.py reads). Neither file is committed; no names live in the repo.

  Plan file (JSON, typed in locally):
    {
      "groups": { "workstation": "...", "server": "...", "pre_q_workstation": "...", "pre_q_server": "..." },
      "computers": {
        "release":    "<computer that should be released: not vulnerable / not in Tenable>",
        "offline":    "<computer account that will not answer a ping>",
        "wrong_type": "<a SERVER account>",
        "both_tiers": "<any account>"
      }
    }

  Seeding puts:
    release     -> groups.workstation        (target is COMPLIANT, host is online: expect a verified REMOVE)
    offline     -> groups.workstation        (expect SKIP_OFFLINE, membership and approvals kept)
    wrong_type  -> groups.workstation        (a server filed in the workstation group: outcome depends on
                                              the code under test, see docs/fake_group_test_run.md)
    both_tiers  -> groups.workstation AND groups.server   (both groups of one tier: outcome depends on the code under
                                              test, see docs/fake_group_test_run.md)

.EXAMPLE
  .\seed_fake_groups.ps1 -Mode Report -Plan .\plan.json -FakeGroups .\fakes.toml -Source D:\armor -Out .\before.csv
  .\seed_fake_groups.ps1 -Mode Seed   -Plan .\plan.json -FakeGroups .\fakes.toml -Source D:\armor -WhatIf
  .\seed_fake_groups.ps1 -Mode Seed   -Plan .\plan.json -FakeGroups .\fakes.toml -Source D:\armor
  .\seed_fake_groups.ps1 -Mode Empty  -Plan .\plan.json -FakeGroups .\fakes.toml -Source D:\armor   # undo (-All: every member)
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidateSet('Seed', 'Report', 'Empty')][string]$Mode,
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][string]$FakeGroups,
    [Parameter(Mandatory)][string]$Source,   # the PRODUCTION install; the fake list must be disjoint from its groups
    [switch]$All,             # Empty: remove EVERY direct member of the four fake groups (default: only the plan's computers)
    [string]$Server,          # pin one DC for every call, as the pipeline does
    [string]$Out,             # Report: also write the roster to this CSV
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$allowedJson = & $Python (Join-Path $here 'fake_group_run.py') allowed $FakeGroups --source $Source
if ($LASTEXITCODE -ne 0) { throw 'The fake list could not be read; refusing.' }
$allowed = @($allowedJson | ConvertFrom-Json | ForEach-Object { $_.ToLowerInvariant() })

$plan = Get-Content -Raw -Path $Plan | ConvertFrom-Json
$keys = 'workstation', 'server', 'pre_q_workstation', 'pre_q_server'
$groupNames = [ordered]@{}
foreach ($k in $keys) {
    $n = [string]$plan.groups.$k
    if (-not $n) { throw "Plan: groups.$k is missing." }
    if ($allowed -notcontains $n.ToLowerInvariant()) { throw "Plan: groups.$k is not on the fake list. Refusing; nothing was changed." }
    $groupNames[$k] = $n
}

$adArgs = @{}
if ($Server) { $adArgs['Server'] = $Server }

function Esc([string]$v) { $v.Replace("'", "''") }

function Resolve-Group($key) {
    $n = Esc $groupNames[$key]
    $g = @(Get-ADGroup -Filter "Name -eq '$n' -or sAMAccountName -eq '$n'" -Properties MemberOf @adArgs)
    if ($g.Count -ne 1) { throw "Group for '$key' resolved to $($g.Count) objects; refusing." }
    if ($g[0].MemberOf.Count -gt 0) { throw "Group for '$key' is a member of another group (nesting would give these writes real effect); refusing." }
    $g[0]
}

function Get-Roster {
    foreach ($k in $keys) {
        $g = Resolve-Group $k
        Get-ADGroupMember -Identity $g @adArgs |   # direct members only (no -Recursive); NOTE the pipeline itself reads nested membership too
            ForEach-Object { [pscustomobject]@{ Group = $groupNames[$k]; GroupDN = $g.DistinguishedName; Key = $k; Member = $_.Name; DN = $_.distinguishedName } }
    }
}

function Add-Seed($key, $computer) {
    $c = @(Get-ADComputer -Filter "Name -eq '$(Esc $computer)'" @adArgs)
    if ($c.Count -ne 1) { throw "Computer '$computer' matched $($c.Count) AD objects; need exactly 1." }
    $g = Resolve-Group $key
    if ($PSCmdlet.ShouldProcess($groupNames[$key], "add $computer")) {
        Add-ADGroupMember -Identity $g -Members $c[0] @adArgs
        Write-Host "added $computer -> $($groupNames[$key])"
    }
}

switch ($Mode) {
    'Report' {
        $r = @(Get-Roster)
        $r | Format-Table -AutoSize
        if ($Out) { $r | Export-Csv -NoTypeInformation -Path $Out; Write-Host "wrote $Out" }
    }
    'Seed' {
        $c = $plan.computers
        foreach ($f in 'release', 'offline', 'wrong_type', 'both_tiers') { if (-not $c.$f) { throw "Plan: computers.$f is missing." } }
        Add-Seed 'workstation' $c.release
        Add-Seed 'workstation' $c.offline
        Add-Seed 'workstation' $c.wrong_type
        Add-Seed 'workstation' $c.both_tiers
        Add-Seed 'server'      $c.both_tiers
    }
    'Empty' {
        $mine = @($plan.computers.PSObject.Properties | ForEach-Object { $_.Value.ToString().ToLowerInvariant() })
        foreach ($m in @(Get-Roster)) {
            if (-not $All -and $mine -notcontains $m.Member.ToLowerInvariant()) { Write-Host "left $($m.Member) in $($m.Group) (use -All to remove everything)"; continue }
            if ($PSCmdlet.ShouldProcess($m.Group, "remove $($m.Member)")) {
                Remove-ADGroupMember -Identity $m.GroupDN -Members $m.DN -Confirm:$false @adArgs
                Write-Host "removed $($m.Member) <- $($m.Group)"
            }
        }
    }
}
