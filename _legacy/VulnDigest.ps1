# File: .\modules\DataModels\Review\VulnDigest.ps1

<#
.SYNOPSIS
    Represents a system-vulnerability pair that has been reviewed for quarantine action.
.DESCRIPTION
    Captures the essential information about a vulnerability on a specific system
    at the time of management review. This serves as the basis for approved
    quarantine actions.
#>
class VulnDigest {
    # System identification
    [string]$SystemName

    # Vulnerability details
    [string]$PluginID
    [Severity]$Severity
    [DateTime]$FirstSeen
    [bool]$vulnIsQEligible
    [bool]$IsApprovedForQuarantine

    # Constructor for new VulnDigests
    VulnDigest([string]$systemName, [string]$pluginId, [Severity]$severity, [DateTime]$firstSeen) {
        if ([string]::IsNullOrWhiteSpace($systemName)) {
            throw "SystemName cannot be null or empty"
        }
        if ([string]::IsNullOrWhiteSpace($pluginId)) {
            throw "PluginID cannot be null or empty"
        }

        $this.SystemName = $systemName
        $this.PluginID = $pluginId
        $this.Severity = $severity
        $this.FirstSeen = $firstSeen
        $this.vulnIsQEligible = $false
        $this.IsApprovedForQuarantine = $false
    }

    # Constructor for deserialization
    VulnDigest() { }

    # Creates a VulnDigest from a VulnRecord
    static [VulnDigest] FromVulnRecord([VulnRecord]$vulnRecord, [string]$systemName) {
        $VulnDigest = [VulnDigest]::new(
            $systemName,
            $vulnRecord.PluginID,
            $vulnRecord.Severity,
            $vulnRecord.FirstSeen
        )
        $VulnDigest.vulnIsQEligible = $vulnRecord.vulnIsQEligible
        $VulnDigest.IsApprovedForQuarantine = $vulnRecord.IsApprovedForQuarantine
        return $VulnDigest
    }

    # Equality comparison for matching current vulnerabilities to reviewed ones
    [bool] Equals([object]$other) {
        if (-not ($other -is [VulnDigest])) { return $false }

        $other = [VulnDigest]$other
        return $this.SystemName -eq $other.SystemName -and
        $this.PluginID -eq $other.PluginID
    }

    # String representation for logging
    [string] ToString() {
        return "System: $($this.SystemName), Plugin: $($this.PluginID), Severity: $($this.Severity), Eligible: $($this.vulnIsQEligible), Approved: $($this.IsApprovedForQuarantine)"
    }
}