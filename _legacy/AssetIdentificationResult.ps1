<#
.SYNOPSIS
    Tracks and validates system identifier matching operations.
.DESCRIPTION
    Provides structured tracking of match operations including:
    - Match success/failure status
    - Confidence level assessment
    - Match reasoning documentation
    - Warning condition tracking
.NOTES
    Primary class used by RiskExposureRepo for tracking all identifier matching operations.
#>
class AssetIdentificationResult {
    [bool]$IsMatch
    [AssetRecord]$MatchedAsset
    [MatchType]$MatchType
    [MatchConfidence]$Confidence
    [System.Collections.Generic.List[string]]$MatchReasons
    [System.Collections.Generic.List[string]]$Warnings

    # Constructor for no-match scenarios
    AssetIdentificationResult() {
        $this.IsMatch = $false
        $this.MatchType = [MatchType]::None
        $this.Confidence = [MatchConfidence]::None
        $this.MatchReasons = [System.Collections.Generic.List[string]]::new()
        $this.Warnings = [System.Collections.Generic.List[string]]::new()
    }

    # Constructor for match scenarios
    AssetIdentificationResult([AssetRecord]$asset, [MatchType]$type, [MatchConfidence]$confidence) {
        $this.IsMatch = $true
        $this.MatchedAsset = $asset
        $this.MatchType = $type
        $this.Confidence = $confidence
        $this.MatchReasons = [System.Collections.Generic.List[string]]::new()
        $this.Warnings = [System.Collections.Generic.List[string]]::new()
    }

    [void] AddReason([string]$reason) {
        if (-not [string]::IsNullOrWhiteSpace($reason)) {
            $this.MatchReasons.Add($reason)
        }
    }

    [void] AddWarning([string]$warning) {
        if (-not [string]::IsNullOrWhiteSpace($warning)) {
            $this.Warnings.Add($warning)
        }
    }

    [string] GetMatchSummary() {
        if (-not $this.IsMatch) {
            return "No match found"
        }

        $summary = "Match Type: $($this.MatchType) | Confidence: $($this.Confidence)`n"

        if ($this.MatchReasons.Count -gt 0) {
            $summary += "Reasons:`n"
            foreach ($reason in $this.MatchReasons) {
                $summary += "  - $reason`n"
            }
        }

        if ($this.Warnings.Count -gt 0) {
            $summary += "Warnings:`n"
            foreach ($warning in $this.Warnings) {
                $summary += "  ! $warning`n"
            }
        }

        return $summary
    }

    # Static factory methods - simplified but maintain functionality
    static [AssetIdentificationResult] CreateNoMatch() {
        return [AssetIdentificationResult]::new()
    }

    static [AssetIdentificationResult] CreatePrimaryMatch([AssetRecord]$asset, [string]$identifier) {
        $result = [AssetIdentificationResult]::new($asset, [MatchType]::Primary, [MatchConfidence]::VeryHigh)
        $result.AddReason("Primary identifier match: $identifier")
        return $result
    }

    static [AssetIdentificationResult] CreateMACMatch([AssetRecord]$asset) {
        $result = [AssetIdentificationResult]::new($asset, [MatchType]::MAC, [MatchConfidence]::High)
        $result.AddReason("MAC Address match: $($asset.MACAddress)")
        return $result
    }

    static [AssetIdentificationResult] CreateWeakMatch([AssetRecord]$asset, [bool]$multiMatch, [MatchConfidence]$confidence) {
        $type = if ($multiMatch) { [MatchType]::WeakMulti } else { [MatchType]::WeakSingle }
        $result = [AssetIdentificationResult]::new($asset, $type, $confidence)
        return $result
    }
}