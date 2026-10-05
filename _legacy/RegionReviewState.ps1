# File: .\modules\DataModels\Review\RegionReviewState.ps1

<#
.SYNOPSIS
    Manages the review state for a specific region.
.DESCRIPTION
    Maintains the collection of reviewed open vulnerabilities and schedule state
    for a region. Handles review state transitions and provides validation of
    the current state against historical review decisions.
.NOTES
    Each region maintains independent review state and schedule tracking.
#>
class RegionReviewState {
    # Region identification
    [string]$Region
    [RegionSchedule]$Schedule

    # State tracking
    [DateTime]$LastReportGenerated
    [System.Collections.Generic.List[VulnDigest]]$Snapshot
    [hashtable]$VulnLookup

    # Statistics for logging/reporting
    [int]$_systemCount
    [int]$_pluginCount

    # Constructor for new region state
    RegionReviewState([string]$region, [RegionSchedule]$schedule) {
        if ([string]::IsNullOrWhiteSpace($region)) {
            throw "Region cannot be null or empty"
        }
        if ($null -eq $schedule) {
            throw "Schedule cannot be null"
        }
        if ($schedule.Region -ne $region) {
            throw "Schedule region mismatch: Expected $region, got $($schedule.Region)"
        }

        $this.Region = $region
        $this.Schedule = $schedule

        # Seed with current *local* time (Kind = Local).  RegionSchedule
        # expects a Local‑kind DateTime when it later calls
        # [TimeZoneInfo]::ConvertTime().  The serializer will convert this to
        # UTC when writing JSON.
        $this.LastReportGenerated = Get-Date
        
        $this.Snapshot = [System.Collections.Generic.List[VulnDigest]]::new()
        $this.VulnLookup = @{}
        $this._systemCount = 0
        $this._pluginCount = 0

        Write-Log -Message "Initialized review state for $region`n"
    }

    # Constructor for deserialization
    RegionReviewState() {
        $this.Snapshot = [System.Collections.Generic.List[VulnDigest]]::new()
    }

    # Checks if report generation is needed based on schedule
    [bool] IsReportGenerationNeeded([DateTime]$currentTime) {
        return $this.Schedule.IsReportDue($currentTime, $this.LastReportGenerated)
    }

    # Captures current vulnerable systems for review
    [void] CaptureReviewState([System.Collections.Generic.List[AssetRecord]]$systems) {
        try {
            Write-Log -Message "Beginning review state capture for $($this.Region)"

            # NEW: Preserve approval state before clearing existing snapshot
            $approvalMap = @{}
            foreach ($digest in $this.Snapshot) {
                if ($digest.IsApprovedForQuarantine) {
                    $key = "$($digest.SystemName):$($digest.PluginID)"
                    $approvalMap[$key] = $true
                }
            }
            Write-Log -Message "Preserved approval state for $($approvalMap.Count) previously approved vulnerabilities" -Level INFO

            # Clear existing Snapshot/VulnDigests/VulnLookup at START of new review cycle
            $this.Snapshot.Clear()
            $this.VulnLookup.Clear()
            $this._systemCount = 0
            $this._pluginCount = 0

            # Track unique systems and plugins for statistics
            $uniqueSystems = [System.Collections.Generic.HashSet[string]]::new()
            $uniquePlugins = [System.Collections.Generic.HashSet[string]]::new()

            foreach ($system in $systems) {
                $reviewableSnapshotVulnDigests = $this.GetReviewableSnapshotVulnDigests($system)
                if ($reviewableSnapshotVulnDigests.Count -gt 0) {
                    # NEW: Check and reapply approval status for matching vulnerabilities
                    foreach ($digest in $reviewableSnapshotVulnDigests) {
                        $key = "$($digest.SystemName):$($digest.PluginID)"
                        if ($approvalMap.ContainsKey($key)) {
                            $digest.IsApprovedForQuarantine = $true
                        }
                    }

                    $this.Snapshot.AddRange($reviewableSnapshotVulnDigests)
                    $uniqueSystems.Add($system.Name) | Out-Null

                    $system.InSnapshot = $true

                    foreach ($pair in $reviewableSnapshotVulnDigests) {
                        $uniquePlugins.Add($pair.PluginID) | Out-Null
                    }
                }
            }
            #foreach ($system in $this.Snapshot){
                #$system.InSnapshot = $true
            #}

            # Build the lookup table for quick access
            $this.BuildVulnLookup()

            # Update statistics
            $this._systemCount = $uniqueSystems.Count
            $this._pluginCount = $uniquePlugins.Count
            $this.LastReportGenerated = Get-Date

            # NEW: Include approval preservation stats in log message
            Write-Log -Message ("Review state captured for $($this.Region) - " +
                "Systems: $($this._systemCount), " +
                "Unique Plugins: $($this._pluginCount), " +
                "Total Snapshot/VulnDigests: $($this.Snapshot.Count), " +
                "Preserved Approvals: $($approvalMap.Count)")
        } catch {
            Write-Log -Message "Error capturing review state for $($this.Region): $($_.Exception.Message)"
            throw
        }
    }

    # Builds a lookup table for quick access to reviewed vulnerabilities
    # This is used to quickly check if a vulnerability has been approved for quarantine
    [void] BuildVulnLookup() {
        $this.VulnLookup.Clear()
        foreach ($digest in $this.Snapshot) {
            if ($digest.IsApprovedForQuarantine) {
                $key = "$($digest.SystemName):$($digest.PluginID)"
                $this.VulnLookup[$key] = $true
                #$digest.InSnapshot = $true
            }
        }
    }

    # Gets reviewable open vulnerabilities for a system
    hidden [System.Collections.Generic.List[VulnDigest]] GetReviewableSnapshotVulnDigests([AssetRecord]$system) {
        $SnapshotVulnDigests = [System.Collections.Generic.List[VulnDigest]]::new()

        # Skip systems that aren't quarantine eligible
        if (-not $system.assetIsQEligible) {
            return $SnapshotVulnDigests
        }

        foreach ($vuln in $system.Vulnerabilities) {
            # Skip vulnerabilities that shouldn't trigger quarantine
            if ($vuln.NeverQuarantine -or
                $null -eq $vuln.FirstSeen) {
                continue
            }

            $SnapshotVulnDigests.Add([VulnDigest]::FromVulnRecord($vuln, $system.Name))
            #$this.InSnapshot= $true
        }

        return $SnapshotVulnDigests
    }

    # Validates current vulnerability against review state
    # Returns true if the vulnerability is approved for quarantine
    [bool] IsVulnerabilityApproved([string]$systemName, [string]$pluginId) {
        if ([string]::IsNullOrEmpty($systemName) -or [string]::IsNullOrEmpty($pluginId)) {
            return $false
        }
        $key = "${systemName}:${pluginId}"
        return $this.VulnLookup.ContainsKey($key)
    }

    # Gets current review state statistics
    [hashtable] GetStatistics() {
        return @{
            Region          = $this.Region
            SystemCount     = $this._systemCount
            PluginCount     = $this._pluginCount
            VulnDigestCount = $this.Snapshot.Count
            LastGenerated   = $this.LastReportGenerated
            NextScheduled   = if ($this.LastReportGenerated) {
                $this.Schedule.GetNextScheduledTime($this.LastReportGenerated)
            } else { $null }
        }
    }

    # String representation for logging
    [string] ToString() {
        return ("$($this.Region) Review State - " +
            "Systems: $($this._systemCount), " +
            "Plugins: $($this._pluginCount), " +
            "SnapshotVulnDigests: $($this.Snapshot.Count), " +
            "Last Generated: $($this.LastReportGenerated)")
    }
}