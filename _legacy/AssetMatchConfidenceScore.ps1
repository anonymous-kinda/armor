# File: .\modules\Core\Matching\AssetMatchConfidenceScore.ps1

<#
.SYNOPSIS
    Tracks scoring for weak identifier matches.
.DESCRIPTION
    Manages the scoring system for weak identifier matches, tracking:
    - Cumulative match score
    - Match reasons
    - Warning conditions
#>
class AssetMatchConfidenceScore {
    [AssetRecord]$Asset
    [int]$Score = 0
    [System.Collections.Generic.List[string]]$Reasons
    [System.Collections.Generic.List[string]]$Warnings

    AssetMatchConfidenceScore([AssetRecord]$asset) {
        $this.Asset = $asset
        $this.Reasons = [System.Collections.Generic.List[string]]::new()
        $this.Warnings = [System.Collections.Generic.List[string]]::new()
    }

    [void] AddScore([int]$points, [string]$reason) {
        if ($points -le 0) {
            throw "Points must be greater than zero"
        }
        if ([string]::IsNullOrWhiteSpace($reason)) {
            throw "Reason must be provided for score addition"
        }

        $this.Score += $points
        $this.Reasons.Add($reason)
    }

    [void] AddWarning([string]$warning) {
        if (-not [string]::IsNullOrWhiteSpace($warning)) {
            $this.Warnings.Add($warning)
        }
    }
}