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
    wrong_type  -> groups.workstation        (a server filed in the workstation group: expect a REMOVE aimed
                                              at the group it is actually in)
    both_tiers  -> groups.workstation AND groups.server   (both groups of one tier: expect the
                                              'member of both groups of one tier' WARNING and two REMOVEs)

.EXAMPLE
  .\seed_fake_groups.ps1 -Mode Report -Plan .\plan.json -FakeGroups .\fakes.toml -Out .\before.csv
  .\seed_fake_groups.ps1 -Mode Seed   -Plan .\plan.json -FakeGroups .\fakes.toml -WhatIf
  .\seed_fake_groups.ps1 -Mode Seed   -Plan .\plan.json -FakeGroups .\fakes.toml
  .\seed_fake_groups.ps1 -Mode Empty  -Plan .\plan.json -FakeGroups .\fakes.toml   # undo
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidateSet('Seed', 'Report', 'Empty')][string]$Mode,
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][string]$FakeGroups,
    [string]$Server,          # pin one DC for every call, as the pipeline does
    [string]$Out,             # Report: also write the roster to this CSV
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$allowedJson = & $Python (Join-Path $here 'fake_group_run.py') allowed $FakeGroups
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

function Get-Roster {
    foreach ($k in $keys) {
        $g = Get-ADGroup -Identity $groupNames[$k] @adArgs
        Get-ADGroupMember -Identity $g @adArgs |   # direct members only (no -Recursive), as the pipeline reads them
            ForEach-Object { [pscustomobject]@{ Group = $groupNames[$k]; Key = $k; Member = $_.Name; DN = $_.distinguishedName } }
    }
}

function Add-Seed($key, $computer) {
    $c = Get-ADComputer -Filter "Name -eq '$computer'" @adArgs
    if (-not $c) { throw "Computer '$computer' not found in AD." }
    $g = Get-ADGroup -Identity $groupNames[$key] @adArgs
    if ($PSCmdlet.ShouldProcess($groupNames[$key], "add $computer")) {
        Add-ADGroupMember -Identity $g -Members $c @adArgs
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
        foreach ($m in @(Get-Roster)) {
            if ($PSCmdlet.ShouldProcess($m.Group, "remove $($m.Member)")) {
                Remove-ADGroupMember -Identity $m.Group -Members $m.DN -Confirm:$false @adArgs
                Write-Host "removed $($m.Member) <- $($m.Group)"
            }
        }
    }
}
