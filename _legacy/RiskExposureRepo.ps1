# File: .\modules\Core\Repository\RiskExposureRepo.ps1

<#
.SYNOPSIS
    RiskExposureRepo (RER) implementation for ARMOR III Quarantine Management System
.DESCRIPTION
    Primary repository class managing:
    - Vulnerability data processing and tracking
    - Asset state management
    - Identifier matching and validation
    - System quarantine decisions
    - Data persistence

    This class serves as the core data management component integrating
    Tenable.sc vulnerability data with Active Directory quarantine operations.
.NOTES
    Dependencies:
    - QM4Enums.ps1: [Severity], [VulnLifecyclePhase], [MatchConfidence], [MatchType]
    - QM4HelperTypes.ps1: Match tracking classes
    - QM4CoreTypes.ps1: [VulnRecord], [AssetRecord]
#>

class RiskExposureRepo {
    # Core properties managing state
    [System.Collections.Generic.List[AssetRecord]]$Systems
    [DateTime]$LastUpdateTime
    [ConfigurationProvider]$ConfigProvider
    [hashtable]$RegionStates
    [string]$DataPath
    [string]$ExecutionTimestamp
    [string]$Zone

    # Tracking collections
    [System.Collections.Generic.List[object]]$WeakMatchTracking
    [System.Collections.Generic.List[object]]$AssetIdentifierHistoryTracking

    # Track exclusions for audit purposes
    [System.Collections.Generic.List[PSObject]]$VulnAuditLog

    # Constructor for RiskExposureRepo
    RiskExposureRepo([ConfigurationProvider]$configProvider, [string]$dataPath, [string]$executionTimestamp, [string]$scZone) { 
        try {
            if ($null -eq $configProvider) {
                Write-Log -Message "ConfigurationProvider cannot be null"
                throw "ConfigurationProvider cannot be null"
            }

            if ([string]::IsNullOrWhiteSpace($dataPath)) {
                Write-Log -Message "DataPath cannot be null or empty"
                throw "DataPath cannot be null or empty"
            }

            if (-not (Test-Path -Path $dataPath -PathType Container)) {
                Write-Log -Message "DataPath does not exist or is not accessible: $dataPath"
                throw "DataPath does not exist or is not accessible: $dataPath"
            }

            $this.Systems = [System.Collections.Generic.List[AssetRecord]]::new()
            $this.LastUpdateTime = Get-Date
            $this.ConfigProvider = $configProvider
            $this.DataPath = $dataPath
            $this.ExecutionTimestamp = $executionTimestamp
            $this.WeakMatchTracking = [System.Collections.Generic.List[object]]::new()
            $this.AssetIdentifierHistoryTracking = [System.Collections.Generic.List[object]]::new()
            $this.VulnAuditLog = [System.Collections.Generic.List[PSObject]]::new()
            $this.Zone = $scZone

            # Initialize review states
            $this.RegionStates = @{}
            Write-Log -Message "Loading regional review states..."

            # Create schedule and state for each region
            foreach ($region in @('EUR', 'CON', 'PAC')) {
                try {
                    $schedule = $this.CreateRegionSchedule($region)
                    $this.RegionStates[$region] = [RegionReviewState]::new($region, $schedule)
                } catch {
                    Write-Log -Message "Failed to initialize review state for ${region}: $($_.Exception.Message)"
                    throw
                }
            }

            Write-Log -Message "--- RiskExposureRepo initialized with configuration provider"
        } catch {
            $errorMessage = "Failed to initialize RiskExposureRepo: $($_.Exception.Message)"
            Write-Log -Message $errorMessage
            throw $errorMessage
        }
    }

    [RegionSchedule] CreateRegionSchedule([string]$region) {
        try {
            $scheduleConfig = $this.ConfigProvider.QParams.Quarantine.ReportSchedule[$region]

            # Parse day of week
            try {
                $day = [Enum]::Parse([DayOfWeek], $scheduleConfig.Day, $true)
            } catch {
                Write-Log -Message "Invalid day value '$($scheduleConfig.Day)' for region ${region}: $($_.Exception.Message)"
                throw
            }

            # Get hour and offset
            $hour = [int]$scheduleConfig.Hour
            $offset = [int]$scheduleConfig.TimeZoneOffset
            $schedule = [RegionSchedule]::new($region, $day, $hour, $offset)
            return $schedule
        } catch {
            $errorMessage = "Failed to create schedule for ${region}: $($_.Exception.Message)"
            Write-Log -Message $errorMessage
            throw $errorMessage
        }
    }

    # Process review state generation for target region
    [void] ProcessReviewState([string]$targetRegion) {
        if ([string]::IsNullOrEmpty($targetRegion)) {
            Write-Log -Message "Target region cannot be null or empty"
            throw "Target region cannot be null or empty"
        }

        Write-Log -Message "Beginning review state processing for region: $targetRegion"

        try {
            # Validate region exists in state tracking
            if (-not $this.RegionStates.ContainsKey($targetRegion)) {
                $errorMessage = "Invalid region specified: $targetRegion"
                Write-Log -Message $errorMessage
                throw $errorMessage
            }

            # Validate we have systems to process
            if ($null -eq $this.Systems -or $this.Systems.Count -eq 0) {
                Write-Log -Message "No systems available for review state processing"
                return
            }

            $regionState = $this.RegionStates[$targetRegion]
            $currentTime = Get-Date

            Write-Log -Message "Checking review generation criteria for $targetRegion at $($currentTime.ToString('yyyy-MM-dd HH:mm:ss'))"

            # Determine if report generation is needed
            ######################Adding a forced report generation ##Yoon
            $boolIfReportGenerationNeeded = $regionState.IsReportGenerationNeeded($currentTime)
            if ($this.ConfigProvider.AuthFlags.Regions.$targetRegion.ForceReportGeneration -eq "ConfirmResetReport") {
                
                Write-Log -Message "`n`nForced Report generation reset for region $targetRegion...`n" -Level INFO
                $boolIfReportGenerationNeeded = $true
            }
            
            #if ($regionState.IsReportGenerationNeeded($currentTime)) {
            if ($boolIfReportGenerationNeeded) {
                Write-Log -Message "Review state generation required for $targetRegion"

                # Log current state before capture
                if ($null -ne $regionState.LastReportGenerated) {
                    Write-Log -Message "Previous report generated: $($regionState.LastReportGenerated.ToString('yyyy-MM-dd HH:mm:ss'))"
                }

                # Capture current state for review
                $preCaptureCount = $regionState.Snapshot.Count
                $regionState.CaptureReviewState($this.Systems)
                $postCaptureCount = $regionState.Snapshot.Count

                # Validate capture occurred
                if ($postCaptureCount -eq 0) {
                    Write-Log -Message "No Snapshot/VulnDigests captured for $targetRegion - verify system eligibility criteria"
                } else {
                    Write-Log -Message "Successfully captured review state for $targetRegion`n"
                }

                # Log detailed capture statistics
                $stats = $regionState.GetStatistics()
                Write-Log -Message ("`n`nReview state details for ${targetRegion}:" +
                    "`n - Systems processed: $($stats.SystemCount)" +
                    "`n - Unique plugins identified: $($stats.PluginCount)" +
                    "`n - Total vulnerability count: $($stats.VulnDigestCount)" +
                    "`n - Capture time: $($stats.LastGenerated.ToString('yyyy-MM-dd HH:mm:ss'))`n")
            } else {
                Write-Log -Message "Review state generation not required for $targetRegion at this time`n"

                # Log next scheduled generation time
                $stats = $regionState.GetStatistics()
                if ($null -ne $stats.NextScheduled) {
                    Write-Log -Message "Next scheduled generation: $($stats.NextScheduled.ToString('yyyy-MM-dd HH:mm:ss'))"
                }
            }
        } catch {
            $errorMessage = "Error processing review state for ${targetRegion}: $($_.Exception.Message)"
            Write-Log -Message $errorMessage
            throw $errorMessage
        }
    }

    
        ## <-------------------------------Added for ETP Implementation
    [hashtable] LoadETPExemptions([string]$ETPcsvPath) {
        $exemptions = @{}
        $skippedInputs = 0
        $skippedDetails = [System.Collections.Generic.List[string]]::new()
        
        if (Test-Path $ETPcsvPath) {
            $csvData = Import-Csv $ETPcsvPath
            $lineNumber = 1
            $currentDate = Get-Date
            foreach ($row in $csvData) {
                $lineNumber++
                if ([string]::IsNullOrWhiteSpace($row.Hostname) -and [string]::IsNullOrWhiteSpace($row.PluginID)) {
                    Write-Log -Message "Line ${lineNumber}: Reached empty line. Ending CSV processing." -Level INFO
                    break  # Exit the loop
                }
                
                # Check for required fields
                if ([string]::IsNullOrWhiteSpace($row.Hostname) -or [string]::IsNullOrWhiteSpace($row.PluginID)) {
                    $skipReason = "Missing required field: "
                    if ([string]::IsNullOrWhiteSpace($row.Hostname)) { $skipReason += "Hostname " }
                    if ([string]::IsNullOrWhiteSpace($row.PluginID)) { $skipReason += "PluginID " }
                    
                    $skippedDetails.Add("Line ${lineNumber}: $skipReason")
                    Write-Log -Message "Line ${lineNumber}: Skipped exemption. $skipReason" -Level WARNING
                    $skippedInputs++
                    continue
                }
                
                $hostname = $row.Hostname.Trim()
                $rawPluginIDs = $row.PluginID.Trim()
                $pluginIDs = $rawPluginIDs.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }

                # Check if we have any valid plugin IDs after splitting and trimming
                if ($pluginIDs.Count -eq 0) {
                    $skipReason = "No valid plugin IDs found for host '$hostname'"
                    $skippedDetails.Add("Line ${lineNumber}: $skipReason")
                    Write-Log -Message "Line ${lineNumber}: Skipped exemption. $skipReason" -Level WARNING
                    $skippedInputs++
                    continue
                }

                # Check for required justification
                if ([string]::IsNullOrWhiteSpace($row.Justification)) {
                    $skipReason = "Missing required justification for host '$hostname' plugin '$rawPluginIDs'"
                    $skippedDetails.Add("Line ${lineNumber}: $skipReason")
                    Write-Log -Message "Line ${lineNumber}: Skipped exemption. $skipReason" -Level WARNING
                    $skippedInputs++
                    continue
                }
                
                # Check for required expiration date
                if ([string]::IsNullOrWhiteSpace($row.'Expiration Date')) {
                    $skipReason = "Missing required expiration date for host '$hostname' plugin '$rawPluginIDs'"
                    $skippedDetails.Add("Line ${lineNumber}: $skipReason")
                    Write-Log -Message "Line ${lineNumber}: Skipped exemption. $skipReason" -Level WARNING
                    $skippedInputs++
                    continue
                }
                
                $justification = $row.Justification.Trim()
                
                # Expiration Date validation
                $isValid = $true
                $dateStr = $row.'Expiration Date'.Trim()
                
                # Parse the date using invariant culture - if there's any issue, we'll consider it expired
                $expirationDate = $null
                try {
                    $expirationDate = [DateTime]::Parse(
                        $dateStr,
                        [System.Globalization.CultureInfo]::InvariantCulture
                    )
                    $expirationDate = $expirationDate.Date.AddDays(1).AddTicks(-1)
                } catch {
                    $skipReason = "Invalid expiration date format '$dateStr' for host '$hostname' plugin '$rawPluginIDs'. Will be treated as expired."
                    $skippedDetails.Add("Line ${lineNumber}: $skipReason")
                    Write-Log -Message "Line ${lineNumber}: $skipReason" -Level WARNING
                    $skippedInputs++
                    continue
                }
                
                # Check if the date is in the past
                if ($expirationDate -lt $currentDate) {
                    $skipReason = "Exemption for host '$hostname' plugin '$rawPluginIDs' has expired on $($expirationDate.ToString('MM/dd/yyyy'))"
                    $skippedDetails.Add("Line ${lineNumber}: $skipReason")
                    Write-Log -Message "Line ${lineNumber}: Skipped expired exemption. $skipReason" -Level INFO
                    $skippedInputs++
                    continue
                }
                
                # All validation passed, add the exemption
                if (-not $exemptions.ContainsKey($hostname)) {
                    $exemptions[$hostname] = [System.Collections.Generic.List[string]]::new()
                }
                # Add each plugin ID separately
                foreach ($pluginID in $pluginIDs) {
                    $exemptions[$hostname].Add($pluginID)
                    $exemptions[$hostname].Add($justification)
                    $exemptions[$hostname].Add($expirationDate.ToString('MM/dd/yyyy'))
                    Write-Log -Message "Added exemption: $hostname - Plugin: $pluginID - Justification: $justification - Expires: $($expirationDate.ToString('MM/dd/yyyy'))" -Level INFO
                }
            }
    
            if ($exemptions.Count -gt 0) {
                Write-Log -Message "Loaded $($exemptions.Count) host with exemptions from $ETPcsvPath" -Level INFO
                
                # For each host, show a summary of plugins exempted
                foreach ($hostname in $exemptions.Keys) {
                    $pluginCount = $exemptions[$hostname].Count / 3  # Each entry has 3 items (plugin, justification, expiration)
                    
                    # Extract just the plugin IDs (every 3rd item starting at index 0)
                    $plugins = @()
                    for ($i = 0; $i -lt $exemptions[$hostname].Count; $i += 3) {
                        $plugins += $exemptions[$hostname][$i]
                    }
                    
                    # Join the plugin IDs with commas
                    $pluginList = $plugins -join ", "
                    
                    Write-Log -Message "  $hostname : $pluginCount plugin exemptions - Plugins: $pluginList" -Level INFO
                }
            } else {
                Write-Log -Message "No exemptions loaded from $ETPcsvPath" -Level INFO
            }
            
            # More detailed reporting of skipped inputs
            if ($skippedInputs -gt 0) {
                Write-Log -Message "Skipped $skippedInputs inputs due to missing/invalid data:" -Level INFO
                foreach ($detail in $skippedDetails) {
                    Write-Log -Message "  $detail" -Level INFO
                }
            }
        } else {
            Write-Log -Message "Exemption CSV file not found at $ETPcsvPath" -Level INFO
        }
        return $exemptions                          
    }
    
        ##Added for ETP Implementation------------------->
        
    [void] EvaluateVulnerabilityEligibility() {
        ## <-------------------------------Added for ETP Implementation
        $ETPPath = "ETP PATH"                             
        $exemptions = $this.LoadETPExemptions($ETPPath)
        foreach ($asset in $this.Systems) {
            foreach ($vuln in $asset.Vulnerabilities) {
                try {
                    $vuln.EvaluateConfigurationFlags($this.ConfigProvider)

                    if ($exemptions.ContainsKey($asset.Name) -and 
                        ($exemptions[$asset.Name].ToUpper() -contains "QUARANTINE")) {
                        $vuln.vulnIsQEligible = $true
                        $vuln.IsApprovedForQuarantine = $true
                        $this.AddVulnerabilityAuditLog($vuln, "VULN", "VULN LEVEL ETP (QUARANTINE): $($exemptions[$asset.name][1])", "Inclusion")
                        Write-Log -Message "'Quarantine' ETP on asset '$($asset.Name)  is true" -Level INFO
                    }

                    if (-not ($vuln.LifecyclePhase -in @([VulnLifecyclePhase]::Quarantine, [VulnLifecyclePhase]::POAM))) {
                        $vuln.vulnIsQEligible = $false
                        $this.AddVulnerabilityAuditLog($vuln, "VULN", "INVALID LIFECYCLE PHASE", "Exclusion")
                        Write-Log -Message "PluginID $($vuln.PluginID): on asset '$($asset.Name) LifecyclePhase ($($vuln.LifecyclePhase)) not eligible" -Level DEBUG
                        continue
                    }

                    if ($vuln.NeverQuarantine) {
                        $vuln.vulnIsQEligible = $false
                        $asset.ExclusionResult.Add("PluginID $($vuln.PluginID) SET to NeverQ")
                        $this.AddVulnerabilityAuditLog($vuln, "VULN", "NEVER Q FLAG SET", "Exclusion")
                        Write-Log -Message "PluginID $($vuln.PluginID): on asset '$($asset.Name) NeverQuarantine is true" -Level DEBUG
                        continue
                    }

                    if ($vuln.AlwaysQuarantine) {
                        $vuln.vulnIsQEligible = $true
                        Write-Log -Message "PluginID $($vuln.PluginID): on asset '$($asset.Name) AlwaysQuarantine is true" -Level DEBUG
                        continue
                    }

                    if ($vuln.ExcludedByMaxPatchAge) {
                        $vuln.vulnIsQEligible = $false
                        $asset.ExclusionResult.Add("PLUGIN $($vuln.PluginID) EXCEEDS MAX PATCH AGE")
                        $this.AddVulnerabilityAuditLog($vuln, "VULN", "VULN $($vuln.PluginID) EXCEEDS MAX PATCH AGE", "Exclusion")
                        Write-Log -Message "PluginID $($vuln.PluginID): on asset '$($asset.Name) ExcludedByMaxPatchAge is true" -Level DEBUG
                        continue
                    }
                    if ($vuln.MaxSysQPerPluginID) {
                        $vuln.vulnIsQEligible = $false
                        $asset.ExclusionResult.Add("EXCEEDED MAX SYSTEMS PER PLUGIN")
                        $this.AddVulnerabilityAuditLog($vuln, "VULN", "EXCEEDED MAX SYSTEMS PER PLUGIN", "Exclusion")
                        Write-Log -Message "PluginID $($vuln.PluginID): on asset '$($asset.Name) MaxSysQPerPluginID is true" -Level DEBUG
                        continue
                    }
                    if ($exemptions.ContainsKey($asset.Name) -and 
                        $exemptions[$asset.Name] -contains $vuln.PluginID) {
                        $vuln.vulnIsQEligible = $false
                        $this.AddVulnerabilityAuditLog($vuln, "VULN", "VULN LEVEL ETP: $($exemptions[$asset.name][1])", "Exclusion")
                        $asset.ExclusionResult.Add("VULN LEVEL ETP: $($exemptions[$asset.name][1])")
                        Write-Log -Message "Plugin $($vuln.PluginID) exempted for host $($asset.Name) based on ETP" -Level INFO
                        continue
                    }
                    $vuln.vulnIsQEligible = $true
                    Write-Log -Message "PluginID $($vuln.PluginID): on asset '$($asset.Name) Passed all checks" -Level DEBUG
                } catch {
                    Write-Log -Message "Error evaluating vulnerability eligibility for PluginID '$($vuln.PluginID)' on asset '$($asset.Name)': $($_.Exception.Message)" -Level ERROR
                    throw
                }
            }
        }
    }
    [void] EvaluateMaxSysQPerPluginID() {
        try {
            Write-Log -Message "Evaluating MaxSysQPerPluginID exclusions..." -Level INFO

            $pluginCountMap = @{}
            foreach ($asset in $this.Systems) {
                foreach ($vuln in $asset.Vulnerabilities) {
                    $pluginId = $vuln.PluginID
                    if ([string]::IsNullOrEmpty($pluginId)) { continue }

                    if ($pluginCountMap.ContainsKey($pluginId)) {
                        $pluginCountMap[$pluginId]++
                    } else {
                        $pluginCountMap[$pluginId] = 1
                    }
                }
            }

            $singleVulnLimit = $this.ConfigProvider.GetMaxSysQPerPluginIDLimit()
            Write-Log -Message "Using MaxSysQPerPluginID limit = $singleVulnLimit" -Level INFO

            $excludedCount = 0
            foreach ($asset in $this.Systems) {
                foreach ($vuln in $asset.Vulnerabilities) {
                    if ([string]::IsNullOrEmpty($vuln.PluginID)) { continue }

                    if ($pluginCountMap[$vuln.PluginID] -gt $singleVulnLimit) {
                        $vuln.MaxSysQPerPluginID = $true
                        $excludedCount++
                    } else {
                        $vuln.MaxSysQPerPluginID = $false
                    }
                }
            }

        Write-Log -Message "Completed MaxSysQPerPluginID evaluation. Excluded $excludedCount systems. Excluded $($pluginCountMap.Keys.Count) Plugins" -Level INFO
         } catch {
            Write-Log -Message "Error evaluating MaxSysQPerPluginID: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    
    [void] EvaluateAssetEligibility() {
        try {
            $this.LogInfo("`n`nStarting asset eligibility evaluation for $($this.Systems.Count) system assets`n")
            $excludedByVIPCount = @()
            $excludedByAgeCount = @()
            $excludedByOUCount = @()
            $eligibleAssetCount = 0
            $ineligibleAssetCount = @()
            $errorCount = 0
            $exclusiontargets = $this.ConfigProvider.GetOUsToExclude()
            $ETPPath = "ETP PATH"                             
            $exemptions = $this.LoadETPExemptions($ETPPath)


            foreach ($asset in $this.Systems) {
                try {
                    $asset.assetIsQEligible = $false
                    if ($asset.NotInAD) {
                        $this.LogWarning("Asset '$($asset.Name)' is not in AD. Marking as ineligible for Quarantine. Skipping vulnerability evaluation.")
                        $asset.assetIsQEligible = $false
                        $ineligibleAssetCount += $asset.Name
                        $asset.ExclusionResult.Add("NOT IN AD")
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "NOT IN AD", "Exclusion")
                        continue
                    }

                    if (!($asset.ADOperatingSystem -like "*Windows*")) {
                        $this.LogWarning("Asset '$($asset.Name)' is not a Windows Operating System. Marking as ineligible for Quarantine. Skipping vulnerability evaluation.")
                        $asset.assetIsQEligible = $false
                        $ineligibleAssetCount += $asset.Name
                        $asset.ExclusionResult.Add("INVALID OS")
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "INVALID OS", "Exclusion")
                        continue
                    }
                    if ($null -eq $asset.Vulnerabilities) {
                        $this.LogWarning("Asset '$($asset.Name)' has null Vulnerabilities collection. Marking as ineligible for quarantine.")
                        $asset.assetIsQEligible = $false
                        $ineligibleAssetCount += $asset.Name
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "NULL VULNERABILITIES", "Exclusion")
                        continue
                    }
                    $eligibleVulnCount = ($asset.Vulnerabilities | Where-Object { $_.vulnIsQEligible -eq $true }).Count

                    if ($eligibleVulnCount -gt 0) {
                        $asset.assetIsQEligible = $true
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "Has Eligible Vulnerability", "Inclusion")
                        $eligibleAssetCount++
                        $this.LogDebug("Asset '$($asset.Name)' has $eligibleVulnCount eligible vulnerabilities. Marking as eligible for quarantine.")
                    } else {
                        $asset.assetIsQEligible = $false
                        $ineligibleAssetCount += "$($asset.Name), NO ELIGIBLE VULNERABILITIES"
                        $asset.ExclusionResult.Add("NO ELIGIBLE VULNS")
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "NO ELIGIBLE VULNS", "Exclusion")
                        $this.LogDebug("Asset '$($asset.Name)' has no eligible vulnerabilities. Marking as ineligible for quarantine.")
                    }
                    if ($exemptions.ContainsKey($asset.Name) -and 
                        ($exemptions[$asset.Name].ToUpper() -contains "EXEMPT")) {
                        $asset.assetIsQEligible = $false
                        $asset.IsExcluded = $true
                        $asset.ExclusionResult.Add("HOST-LEVEL ETP: $($exemptions[$asset.name][1])")
                        $ineligibleAssetCount += $asset.Name
                        Write-Log -Message "Host $($asset.Name) exempted from quarantine based on ETP" -Level INFO
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "HOST-LEVEL ETP: $($exemptions[$asset.name][1])", "Exclusion")
                    }
                    if ($asset.ADDistinguishedName -match  "OU=($($exclusiontargets -join "|"))") {
                         $asset.assetIsQEligible = $false
                         $asset.IsExcluded = $true
                         $excludedByOUCount += "$($asset.Name), NO ELIGIBLE OU"
                         $asset.ExclusionResult.Add("HOST IN EXCLUDED ORGANIZATIONAL UNIT")
                         $this.AddVulnerabilityAuditLog($asset, "ASSET", "INELIGIBLE OU", "Exclusion")
                         $this.LogDebug("Asset '$($asset.Name)' excluded by RESTRICTED | PROTECTED status. Marking as ineligible for quarantine.")
                        continue
                    }
                    if ($asset.IsExcludedAge -eq $true) {
                        $asset.assetIsQEligible = $false
                        $excludedByAgeCount += "$($asset.Name), UNDER MINIMUM HOST AGE"
                        $asset.IsExcluded = $true
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "UNDER MINIMUM HOST AGE", "Exclusion")
                        $this.LogDebug("Asset '$($asset.Name)' excluded by minimum age requirement. Marking as ineligible for quarantine.")
                        continue
                    }
                    if ($exemptions.ContainsKey($asset.Name) -and 
                    ($exemptions[$asset.Name].ToUpper() -contains "QUARANTINE")) {
                        $asset.assetIsQEligible = $true
                        $asset.IsApprovedForQuarantine = $true
                        $asset.InSnapshot = $true
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "ETP JUSTIFICATION: $($exemptions[$asset.name][1])", "Inclusion")
                        $eligibleAssetCount++
                        Write-Log -Message "Host $($asset.Name) flagged to be quarantined based on ETP" -Level INFO
                        continue
                    }
                    if ($asset.IsExcludedVIP -eq $true) {
                        $asset.assetIsQEligible = $false
                        $asset.IsExcluded = $true
                        $excludedByVIPCount += "$($asset.Name), VIP SYSTEM"
                        $this.AddVulnerabilityAuditLog($asset, "ASSET", "VIP SYSTEM", "Exclusion")
                        $this.LogDebug("Asset '$($asset.Name)' excluded by VIP status. Marking as ineligible for quarantine.")
                        continue
                    }

                } catch {
                    $errorCount++
                    $this.LogError("Error evaluating eligibility for asset '$($asset.Name)': $($_.Exception.Message)")
                    $asset.assetIsQEligible = $false
                }
            }
            $this.LogInfo("Asset eligibility evaluation complete:" +
                "`n`n - Total assets processed: $($this.Systems.Count)" +
                "`n - Assets eligible for quarantine: $eligibleAssetCount" +
                "`n - Assets ineligible (no eligible vulnerabilities): $($ineligibleAssetCount.count)" +
                "`n - Assets ineligible (no eligible vulnerabilities): $ineligibleAssetCount" +
                "`n - Assets excluded by VIP status: $($excludedByVIPCount.count)" +
                "`n - Assets excluded by VIP status: $excludedByVIPCount" +
                "`n - Assets excluded by age requirement: $($excludedByAgeCount.count)" +
                "`n - Assets excluded by age requirement: $excludedByAgeCount" +
                "`n - Assets excluded by OU requirement: $($excludedByOUCount.count)" +
                "`n - Assets excluded by OU requirement: $excludedByOUCount" +
                "`n - Assets with processing errors: $errorCount`n")

        } catch {
            $this.LogError("Critical error during asset eligibility evaluation: $($_.Exception.Message)`n")
            throw
        }
    }

    [string[]] GetApprovedQuarantineHosts() {
        $uniqueHosts = New-Object System.Collections.Generic.HashSet[string]
        foreach ($asset in $this.Systems) {
            if (-not $asset.assetIsQEligible) {continue}
            if ($asset.NotInAD) {continue}
            foreach ($vuln in $asset.vulnerabilities){
                if($vuln.IsApprovedForQuarantine){
                    $uniqueHosts.Add($asset.Name) | Out-Null
                    break
                }
            }
        }
        return [string[]]($uniqueHosts)
    }
    [string[]] GetApprovedPreQuarantineHosts() {
        $uniqueHosts = New-Object System.Collections.Generic.HashSet[string]
        foreach ($asset in $this.Systems) {
            if ($asset.IsExcluded -eq $true) {
                $uniqueHosts.Add($asset.Name) | Out-Null
                Write-Log -Message "$($asset.Name) added to approved for prequarantine list due to exclusion.`n" -Level INFO
                continue
            }
            foreach ($vuln in $asset.vulnerabilities){
                if($vuln.LifecyclePhase -eq [VulnLifecyclePhase]::PreQuarantine){
                    $uniqueHosts.Add($asset.Name) | Out-Null
                    Write-Log -Message "$($asset.Name) added to approved for prequarantine list due to LifeCyclePhase::PreQuarantine.`n" -Level DEBUG
                    break
                }
            }
        }
        return [string[]]($uniqueHosts)
    }

    [void] LogInfo([string]$message) {
        Write-Log -Message $message -Level INFO
    }

    [void] LogWarning([string]$message) {
        Write-Log -Message $message -Level WARNING
    }

    [void] LogError([string]$message) {
        Write-Log -Message $message -Level ERROR
    }

    [void] LogDebug ([string]$message) {
        Write-Log -Message $message -Level DEBUG
    }

    [void] AddVulnerabilityAuditLog([PSCustomObject]$entry,[string]$typeOfObject, [string]$exclusionReason, [string]$entryType) {
        try {
            switch($typeOfObject) {
                "VULN" { $this.VulnAuditLog.Add([PSCustomObject]@{
                        Timestamp = ""
                        EntryType = $entryType
                        ObjectType = $typeOfObject
                        AssetName = $entry.DNSName
                        AssetOS = $entry.OperatingSystem
                        VulnFirstSeen = $entry.FirstSeen
                        VulnPluginID = $entry.PluginID
                        ExclusionReason = $exclusionReason
                        VulnSeverity = $entry.Severity
                        VulnName = $entry.PluginName

                    })
                    }
                "ASSET" { $this.VulnAuditLog.Add([PSCustomObject]@{
                        Timestamp = ""
                        EntryType = $entryType
                        ObjectType = $typeOfObject
                        AssetName = $entry.DNSName
                        AssetOS = $entry.ADOperatingSystem
                        MACAddress = $entry.MACAddress
                        IsPreQuarantined = $entry.IsPreQuarantined
                        IsServer = $entry.IsServer
                        IsWorkstation = $entry.IsWorkstation
                        EligibleVulnList = ($entry.Vulnerabilities | Where-Object { $_.vulnIsQEligible -eq $true }).PluginID -join ', '
                        EligibleVulnCount = ($entry.Vulnerabilities | Where-Object { $_.vulnIsQEligible -eq $true }).Count
                        ExclusionReason = $exclusionReason
                        ADDistinguishedName = $entry.ADDistinguishedName

                    })
                }
        }
        } catch {
            $errorMessage = "Error adding vulnerability audit log: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            throw $errorMessage
        }
    }
    [void] ExportVulnerabilityAuditLogs([string]$outputPath) {
        if ($this.VulnAuditLog.Count -eq 0) {
            Write-Log -Message "No vulnerability audit logs to export." -Level INFO
            return
        }
    
        try {
            $currTime = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            
            $groupedVulnEntries = @{}
            $assetEntries = @()
            
            foreach ($entry in $this.VulnAuditLog) {
                if ($entry.ObjectType -eq "ASSET") {
                    $entry.Timestamp = $currTime
                    $assetEntries += $entry
                } else {
                    $dnsName = $entry.AssetName
                    if (-not $groupedVulnEntries.ContainsKey($dnsName)) {
                        $groupedVulnEntries[$dnsName] = [PSCustomObject]@{
                            Timestamp = $currTime
                            EntryType = $entry.EntryType
                            ObjectType = $entry.ObjectType
                            AssetName = $entry.AssetName
                            AssetOS = $entry.AssetOS
                            ExclusionReasons = @($entry.ExclusionReason)
                            VulnFirstSeenDates = @($entry.VulnFirstSeen)
                            VulnPluginIDs = @($entry.VulnPluginID)
                            VulnNames = @($entry.VulnName)
                            VulnSeverities = @($entry.VulnSeverity)
                        }
                    } else {
                        $grouped = $groupedVulnEntries[$dnsName]
                        
                        if (-not [string]::IsNullOrEmpty($entry.ExclusionReason) -and -not $grouped.ExclusionReasons.Contains($entry.ExclusionReason)) {
                            $grouped.ExclusionReasons += $entry.ExclusionReason
                        }
                        
                        if (-not [string]::IsNullOrEmpty($entry.VulnFirstSeen) -and -not $grouped.VulnFirstSeenDates.Contains($entry.VulnFirstSeen)) {
                            $grouped.VulnFirstSeenDates += $entry.VulnFirstSeen
                        }
                        
                        if (-not [string]::IsNullOrEmpty($entry.VulnPluginID) -and -not $grouped.VulnPluginIDs.Contains($entry.VulnPluginID)) {
                            $grouped.VulnPluginIDs += $entry.VulnPluginID
                        }
                        
                        if (-not [string]::IsNullOrEmpty($entry.VulnName) -and -not $grouped.VulnNames.Contains($entry.VulnName)) {
                            $grouped.VulnNames += $entry.VulnName
                        }
                        
                        if (-not [string]::IsNullOrEmpty($entry.VulnSeverity) -and -not $grouped.VulnSeverities.Contains($entry.VulnSeverity)) {
                            $grouped.VulnSeverities += $entry.VulnSeverity
                        }
                    }
                }
            }
                $assetLogEntries = $assetEntries | ForEach-Object {
                $entry = $_
                $keyValuePairs = $entry.PSObject.Properties | ForEach-Object {
                    "$($_.Name)=$($_.Value)"
                }
                $keyValuePairs -join " | "
            }
            
            $vulnLogEntries = $groupedVulnEntries.Values | ForEach-Object {
                $entry = $_
                $consolidatedEntry = [PSCustomObject]@{
                    Timestamp = $entry.Timestamp
                    EntryType = $entry.EntryType
                    ObjectType = $entry.ObjectType
                    AssetName = $entry.AssetName
                    AssetOS = $entry.AssetOS
                    ExclusionReason = ($entry.ExclusionReasons -join ", ")
                    VulnFirstSeen = ($entry.VulnFirstSeenDates -join ", ")
                    VulnPluginIDs = ($entry.VulnPluginIDs -join ", ")
                    VulnNames = ($entry.VulnNames -join ", ")
                    VulnSeverity = ($entry.VulnSeverities -join ", ")
                }
                
                $keyValuePairs = $consolidatedEntry.PSObject.Properties | ForEach-Object {
                    "$($_.Name)=$($_.Value)"
                }
                $keyValuePairs -join " | "
            }
            
            $allLogEntries = $assetLogEntries + $vulnLogEntries
            $allLogEntries | Out-File -FilePath $outputPath -Encoding UTF8 -Append
            
            Write-Log -Message "Exported $($assetLogEntries.Count) ASSET records and $($vulnLogEntries.Count) combined VULN records to $outputPath" -Level INFO
        } catch {
            $errorMessage = "Error exporting vulnerability audit logs: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            throw $errorMessage
        }
        return
    }
    [void] ImportVulnerabilities([array]$vulnerabilityData) {
        try {

            Write-Log -Message "Resetting SeenInCurrentData flags on all existing vulnerabilities to prepare for new data integration" -Level INFO
            $this.ResetAllAssetVulnSeenFlags()

            Write-Log -Message "`n`nStarting vulnerability import: $($vulnerabilityData.Count) raw records`n" -Level INFO
            $filterResults = $this.FilterVulnerabilities($vulnerabilityData)
            $filteredData = $filterResults.FilteredData

            $exceptionRecords = [System.Collections.Generic.List[VulnRecord]]::new()

            $this.ProcessVulnerabilities($filteredData, $exceptionRecords)

            $this.LastUpdateTime = Get-Date
            Write-Log -Message "Completed vulnerability import.`n" -Level INFO
        } catch {
            Write-Log -Message "Error in ImportVulnerabilities: $($_.Exception.Message)`n" -Level ERROR
            throw
        }
    }



    [void] ResetAllAssetVulnSeenFlags() {
        if (-not $this.Systems -or $this.Systems.Count -eq 0) {
            Write-Log -Message "No systems available to reset.`n" -Level Warning
            return
        }

        foreach ($asset in $this.Systems) {
            try {
                $asset.ResetVulnSeenFlags()
            } catch {
                Write-Log -Message "Error resetting asset flags for asset '$($asset.Name)': $($_.Exception.Message)" -Level Error
            }
        }
        Write-Log -Message "ResetAllAssetVulnSeenFlags completed.`n"
    }

    # Helper method for getting identifier summary - used in logging
    [string] GetSystemIdentifierSummary([VulnRecord]$vulnRecord) {
        $identifiers = @()
        if (-not [string]::IsNullOrEmpty($vulnRecord.UUID)) {
            $identifiers += "UUID:$($vulnRecord.UUID)"
        }
        if (-not [string]::IsNullOrEmpty($vulnRecord.HostUUID)) {
            $identifiers += "HostUUID:$($vulnRecord.HostUUID)"
        }
        if (-not [string]::IsNullOrEmpty($vulnRecord.MACAddress)) {
            $identifiers += "MAC:$($vulnRecord.MACAddress)"
        }
        if (-not [string]::IsNullOrEmpty($vulnRecord.DNSName)) {
            $identifiers += "DNS:$($vulnRecord.DNSName)"
        }
        if (-not [string]::IsNullOrEmpty($vulnRecord.NetBIOSName)) {
            $identifiers += "NetBIOS:$($vulnRecord.NetBIOSName)"
        }
        if (-not [string]::IsNullOrEmpty($vulnRecord.IPAddress)) {
            $identifiers += "IP:$($vulnRecord.IPAddress)"
        }
        if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem)) {
            $identifiers += "OS:$($vulnRecord.OperatingSystem)"
        }
        return $identifiers -join ' | '
    }

    [AssetIdentificationResult] MatchVulnerabilityToAsset([VulnRecord]$vulnRecord) {
        $strategies = @(
            { $this.TryMatchByPrimaryIdentifiers($vulnRecord) },
            { $this.TryMatchByMACAddress($vulnRecord) },
            { $this.TryMatchByWeakIdentifiers($vulnRecord) }
        )

        foreach ($strategy in $strategies) {
            $result = & $strategy
            if ($result.IsMatch) {
                if ($result.MatchedAsset.UUID -ne $vulnRecord.UUID -and
                    -not [string]::IsNullOrEmpty($result.MatchedAsset.UUID) -and
                    -not [string]::IsNullOrEmpty($vulnRecord.UUID)) {
                    $this.LogWarning("UUID reset detected - Old:$($result.MatchedAsset.UUID) New:$($vulnRecord.UUID)")
                }
                return $result
            }
        }
        return [AssetIdentificationResult]::CreateNoMatch()
    }

    # Helper method to check for weak identifiers
    [bool] HasWeakIdentifiers([VulnRecord]$vulnRecord) {
        return -not (
            [string]::IsNullOrEmpty($vulnRecord.DNSName) -and
            [string]::IsNullOrEmpty($vulnRecord.NetBIOSName) -and
            [string]::IsNullOrEmpty($vulnRecord.IPAddress)
        )
    }

    # Helper method to log identifier discrepancies
    [void] LogIdentifierDiscrepancies([VulnRecord]$vulnRecord, [AssetRecord]$asset) {
        $discrepancies = [System.Collections.Generic.List[string]]::new()

        # Check each identifier for mismatches
        if (-not [string]::IsNullOrEmpty($vulnRecord.UUID) -and
            -not [string]::IsNullOrEmpty($asset.UUID) -and
            $vulnRecord.UUID -ne $asset.UUID) {
            $discrepancies.Add("UUID mismatch - Asset:$($asset.UUID) Vuln:$($vulnRecord.UUID)")
        }

        if (-not [string]::IsNullOrEmpty($vulnRecord.HostUUID) -and
            -not [string]::IsNullOrEmpty($asset.HostUUID) -and
            $vulnRecord.HostUUID -ne $asset.HostUUID) {
            $discrepancies.Add("HostUUID mismatch - Asset:$($asset.HostUUID) Vuln:$($vulnRecord.HostUUID)")
        }

        if (-not [string]::IsNullOrEmpty($vulnRecord.MACAddress) -and
            -not [string]::IsNullOrEmpty($asset.MACAddress) -and
            $vulnRecord.MACAddress -ne $asset.MACAddress) {
            $discrepancies.Add("MAC mismatch - Asset:$($asset.MACAddress) Vuln:$($vulnRecord.MACAddress)")
        }

        if (-not [string]::IsNullOrEmpty($vulnRecord.DNSName) -and
            -not [string]::IsNullOrEmpty($asset.DNSName) -and
            $vulnRecord.DNSName -ne $asset.DNSName) {
            $discrepancies.Add("DNS name mismatch - Asset:$($asset.DNSName) Vuln:$($vulnRecord.DNSName)")
        }

        if (-not [string]::IsNullOrEmpty($vulnRecord.NetBIOSName) -and
            -not [string]::IsNullOrEmpty($asset.NetBIOSName) -and
            $vulnRecord.NetBIOSName -ne $asset.NetBIOSName) {
            $discrepancies.Add("NetBIOS name mismatch - Asset:$($asset.NetBIOSName) Vuln:$($vulnRecord.NetBIOSName)")
        }

        if (-not [string]::IsNullOrEmpty($vulnRecord.IPAddress) -and
            -not [string]::IsNullOrEmpty($asset.IPAddress) -and
            $vulnRecord.IPAddress -ne $asset.IPAddress) {
            $discrepancies.Add("IP address mismatch - Asset:$($asset.IPAddress) Vuln:$($vulnRecord.IPAddress)")
        }

        # Log any found discrepancies
        if ($discrepancies.Count -gt 0) {
            $this.LogWarning("Identifier discrepancies found for asset $($asset.Name):`n`t$($discrepancies -join "`n`t")")
        }
    }

    [string] CompareOperatingSystem([string]$ExistingOS, [string]$NewOS) {
        $existingMajor = $this.ExtractMajorVersion($ExistingOS)
        $newMajor = $this.ExtractMajorVersion($NewOS)
        $existingBuild = $this.ExtractBuildNumber($ExistingOS)
        $newBuild = $this.ExtractBuildNumber($NewOS)

        if ($existingMajor -ne $newMajor) { return "MajorChange" }
        if ($existingBuild -and $newBuild -and ($newBuild - $existingBuild -gt 1000)) { return "SignificantBuildChange" }
        return "MinorChange"
    }

    [int] ExtractMajorVersion([string]$OS) {
        $majorPattern = "Windows\s+(\d+)"
        if ($OS -match $majorPattern) { return [int]$Matches[1] }
        return 0
    }

    [int] ExtractBuildNumber([string]$OS) {
        $buildPattern = "Build\s+(\d+)"
        if ($OS -match $buildPattern) { return [int]$Matches[1] }
        return 0
    }

    [AssetIdentificationResult] TryMatchByPrimaryIdentifiers([VulnRecord]$vulnRecord) {
        try {
            $this.LogDebug("Starting primary identifier matching for system")
            if (-not [string]::IsNullOrEmpty($vulnRecord.UUID)) {
                $matchedAssets = $this.Systems.Where({
                        -not [string]::IsNullOrEmpty($_.UUID) -and
                        $_.UUID -eq $vulnRecord.UUID
                    })

                if ($matchedAssets.Count -eq 1) {
                    $matchedAsset = $matchedAssets[0]
                    $result = [AssetIdentificationResult]::CreatePrimaryMatch($matchedAsset, "UUID:$($vulnRecord.UUID)")
                    if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem) -and
                        -not [string]::IsNullOrEmpty($matchedAsset.OperatingSystem)) {
                        $osComparison = $this.CompareOperatingSystem($matchedAsset.OperatingSystem, $vulnRecord.OperatingSystem)
                        if ($osComparison -eq "MajorChange" -or $osComparison -eq "SignificantBuildChange") {
                            $result.AddWarning("Operating System mismatch - Asset:$($matchedAsset.OperatingSystem) Vulnerability:$($vulnRecord.OperatingSystem)")
                            $result.AddWarning("Possible system reimage or upgrade detected: $osComparison")
                        } else {
                            $result.AddReason("Operating System match: $($vulnRecord.OperatingSystem)")
                        }
                    }

                    $this.LogDebug("UUID match found - $($result.GetMatchSummary())")
                    return $result
                } elseif ($matchedAssets.Count -gt 1) {
                    $this.LogWarning("Multiple assets found with UUID:$($vulnRecord.UUID) - This should not occur and indicates potential data quality issues")

                    $result = [AssetIdentificationResult]::CreateNoMatch()
                    $result.AddWarning("Duplicate UUID detected: $($vulnRecord.UUID)")
                    $result.AddWarning("Affected assets: $($matchedAssets.Name -join ', ')")
                    return $result
                } else {
                    $this.LogDebug("No asset found with UUID:$($vulnRecord.UUID)")
                }
            }

            # Try HostUUID next
            if (-not [string]::IsNullOrEmpty($vulnRecord.HostUUID)) {
                $matchedAssets = $this.Systems.Where({
                        -not [string]::IsNullOrEmpty($_.HostUUID) -and
                        $_.HostUUID -eq $vulnRecord.HostUUID
                    })

                if ($matchedAssets.Count -eq 1) {
                    $matchedAsset = $matchedAssets[0]
                    $result = [AssetIdentificationResult]::CreatePrimaryMatch($matchedAsset, "HostUUID:$($vulnRecord.HostUUID)")

                    # Modified to use CompareOperatingSystem for enhanced OS verification (per ID 17)
                    if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem) -and
                        -not [string]::IsNullOrEmpty($matchedAsset.OperatingSystem)) {
                        $osComparison = $this.CompareOperatingSystem($matchedAsset.OperatingSystem, $vulnRecord.OperatingSystem)
                        if ($osComparison -eq "MajorChange" -or $osComparison -eq "SignificantBuildChange") {
                            $result.AddWarning("Operating System mismatch - Asset:$($matchedAsset.OperatingSystem) Vulnerability:$($vulnRecord.OperatingSystem)")
                            $result.AddWarning("Possible system reimage or upgrade detected: $osComparison")
                        } else {
                            $result.AddReason("Operating System match: $($vulnRecord.OperatingSystem)")
                        }
                    }
                    if (-not [string]::IsNullOrEmpty($vulnRecord.UUID) -and
                        -not [string]::IsNullOrEmpty($matchedAsset.UUID) -and
                        $vulnRecord.UUID -ne $matchedAsset.UUID) {
                        $result.AddWarning("UUID change detected - Possible system cloning or redeployment")
                        $result.AddWarning("Old UUID:$($matchedAsset.UUID) New UUID:$($vulnRecord.UUID)")
                    }
                    $this.LogDebug("HostUUID match found - $($result.GetMatchSummary())")
                    return $result
                } elseif ($matchedAssets.Count -gt 1) {
                    $this.LogWarning("Multiple assets found with HostUUID:$($vulnRecord.HostUUID)")

                    $result = [AssetIdentificationResult]::CreateNoMatch()
                    $result.AddWarning("Duplicate HostUUID detected: $($vulnRecord.HostUUID)")
                    $result.AddWarning("Affected assets: $($matchedAssets.Name -join ', ')")
                    return $result
                } else {
                    $this.LogDebug("No asset found with HostUUID:$($vulnRecord.HostUUID)")
                }
            }

            return [AssetIdentificationResult]::CreateNoMatch()
        } catch {
            $errorMessage = "Error in primary identifier matching: $($_.Exception.Message)"
            $this.LogError($errorMessage)
            return [AssetIdentificationResult]::CreateNoMatch()
        }
    }

    [AssetIdentificationResult] TryMatchByMACAddress([VulnRecord]$vulnRecord) {
        try {
            if ([string]::IsNullOrEmpty($vulnRecord.MACAddress)) {
                $this.LogDebug("No MAC address provided for matching")
                return [AssetIdentificationResult]::CreateNoMatch()
            }
            $this.LogDebug("Starting MAC address matching using MAC: $($vulnRecord.MACAddress)")
            $matchedAssets = $this.Systems.Where({
                    -not [string]::IsNullOrEmpty($_.MACAddress) -and
                    $_.MACAddress -eq $vulnRecord.MACAddress
                })
            if ($matchedAssets.Count -eq 0) {
                $this.LogDebug("No assets found with MAC: $($vulnRecord.MACAddress)")
                return [AssetIdentificationResult]::CreateNoMatch()
            }
            if ($vulnRecord.MACAddress -match "^00:50:56|^00-15-5D") {
                $result = [AssetIdentificationResult]::CreateNoMatch()
                $result.AddWarning("Virtual MAC detected (e.g., VMware/Hyper-V); possible cloning or reset risk")
                return $result
            }
            if ($matchedAssets.Count -eq 1) {
                $matchedAsset = $matchedAssets[0]
                $result = [AssetIdentificationResult]::CreateMACMatch($matchedAsset)
                if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem) -and
                    -not [string]::IsNullOrEmpty($matchedAsset.OperatingSystem)) {
                    $osComparison = $this.CompareOperatingSystem($matchedAsset.OperatingSystem, $vulnRecord.OperatingSystem)
                    if ($osComparison -eq "MajorChange" -or $osComparison -eq "SignificantBuildChange") {
                        $result.AddWarning("Operating System mismatch - Asset:$($matchedAsset.OperatingSystem) Vulnerability:$($vulnRecord.OperatingSystem)")
                        $result.AddWarning("Possible system reimage or upgrade detected: $osComparison")
                    } else {
                        $result.AddReason("Operating System match: $($vulnRecord.OperatingSystem)")
                    }
                }
                if (-not [string]::IsNullOrEmpty($vulnRecord.DNSName) -and
                    -not [string]::IsNullOrEmpty($matchedAsset.DNSName)) {
                    if ($vulnRecord.DNSName -eq $matchedAsset.DNSName) {
                        $result.AddReason("DNS name match: $($vulnRecord.DNSName)")
                    } else {
                        $result.AddWarning("DNS name change detected - Old:$($matchedAsset.DNSName) New:$($vulnRecord.DNSName)")
                    }
                }

                $this.LogDebug("Single MAC match found - $($result.GetMatchSummary())")
                return $result
            }
            $this.LogWarning("Multiple assets ($($matchedAssets.Count)) found with MAC: $($vulnRecord.MACAddress)")
            $result = [AssetIdentificationResult]::CreateMACMatch($null) 
            $result.IsMatch = $false  
            $result.AddWarning("Multiple systems found with MAC address: $($vulnRecord.MACAddress)")
            $result.AddWarning("Found systems: $($matchedAssets.Name -join ', ')")

            if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem)) {
                $osMatches = $matchedAssets.Where({
                        -not [string]::IsNullOrEmpty($_.OperatingSystem) -and
                        $_.OperatingSystem -eq $vulnRecord.OperatingSystem
                    })

                if ($osMatches.Count -eq 1) {
                    $result.MatchedAsset = $osMatches[0]
                    $result.IsMatch = $true
                    $result.AddReason("Resolved multiple MAC match using OS: $($vulnRecord.OperatingSystem)")
                    $this.LogDebug("Resolved multiple MAC match using OS - $($result.GetMatchSummary())")
                    return $result
                } elseif ($osMatches.Count -gt 1) {
                    $result.AddWarning("Multiple systems with matching OS found")
                } else {
                    $result.AddWarning("No systems match the current OS: $($vulnRecord.OperatingSystem)")
                }
            }
            $nameMatches = $matchedAssets.Where({
                ($vulnRecord.DNSName -and $_.DNSName -eq $vulnRecord.DNSName) -or
                ($vulnRecord.NetBIOSName -and $_.NetBIOSName -eq $vulnRecord.NetBIOSName)
                })

            if ($nameMatches.Count -eq 1) {
                $result.MatchedAsset = $nameMatches[0]
                $result.IsMatch = $true
                $result.AddReason("Resolved multiple MAC match using name match")
                if ($vulnRecord.DNSName -and $nameMatches[0].DNSName -eq $vulnRecord.DNSName) {
                    $result.AddReason("DNS name match: $($vulnRecord.DNSName)")
                }
                if ($vulnRecord.NetBIOSName -and $nameMatches[0].NetBIOSName -eq $vulnRecord.NetBIOSName) {
                    $result.AddReason("NetBIOS name match: $($vulnRecord.NetBIOSName)")
                }
                $this.LogDebug("Resolved multiple MAC match using name - $($result.GetMatchSummary())")
                return $result
            }
            $result.AddWarning("Unable to confidently resolve multiple MAC matches")
            $this.LogWarning("Could not resolve multiple MAC matches - $($result.GetMatchSummary())")
            return $result
        } catch {
            $errorMessage = "Error in MAC address matching: $($_.Exception.Message)"
            $this.LogError($errorMessage)
            return [AssetIdentificationResult]::CreateNoMatch()  
        }
    }
    [AssetIdentificationResult] TryMatchByWeakIdentifiers([VulnRecord]$vulnRecord) {
        try {
            $this.LogDebug("Starting weak identifier matching process")
            $matchScores = [System.Collections.Generic.List[AssetMatchConfidenceScore]]::new()
            foreach ($asset in $this.Systems) {
                $score = [AssetMatchConfidenceScore]::new($asset)
                $hasMatch = $false
                if (-not [string]::IsNullOrEmpty($vulnRecord.DNSName) -and
                    -not [string]::IsNullOrEmpty($asset.DNSName)) {
                    if ($vulnRecord.DNSName -eq $asset.DNSName) {
                        $score.AddScore(3, "DNS name match: $($vulnRecord.DNSName)")
                        $hasMatch = $true
                    }
                }
                if (-not [string]::IsNullOrEmpty($vulnRecord.NetBIOSName) -and
                    -not [string]::IsNullOrEmpty($asset.NetBIOSName)) {
                    if ($vulnRecord.NetBIOSName -eq $asset.NetBIOSName) {
                        $score.AddScore(2, "NetBIOS name match: $($vulnRecord.NetBIOSName)")
                        $hasMatch = $true
                    }
                }
                if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem) -and
                    -not [string]::IsNullOrEmpty($asset.OperatingSystem)) {
                    if ($vulnRecord.OperatingSystem -eq $asset.OperatingSystem) {
                        $score.AddScore(2, "Operating System match: $($vulnRecord.OperatingSystem)")
                    } else {
                        $score.AddWarning("OS mismatch - Asset:$($asset.OperatingSystem) Vuln:$($vulnRecord.OperatingSystem)")
                    }
                }
                if (-not [string]::IsNullOrEmpty($vulnRecord.IPAddress) -and
                    -not [string]::IsNullOrEmpty($asset.IPAddress)) {
                    if ($vulnRecord.IPAddress -eq $asset.IPAddress) {
                        $score.AddScore(1, "IP address match: $($vulnRecord.IPAddress)")
                        $hasMatch = $true
                    }
                }
                if ($hasMatch) {
                    if ($asset.ADLastUpdateDate) {
                        $daysSinceUpdate = (Get-Date) - $asset.ADLastUpdateDate
                        if ($daysSinceUpdate.TotalDays -gt 30) {
                            $score.AddWarning("Asset AD data is over 30 days old")
                        }
                    }
                    if ($null -ne $asset.ADEnabled) {
                        if (-not $asset.ADEnabled) {
                            $score.AddWarning("Asset is disabled in Active Directory")
                        }
                    }
                    $matchScores.Add($score)
                }
            }
            if ($matchScores.Count -eq 0) {
                $this.LogDebug("No weak identifier matches found")
                return [AssetIdentificationResult]::CreateNoMatch()
            }
            $sortedMatches = $matchScores | Sort-Object -Property Score -Descending
            $bestScore = $sortedMatches[0]
            $this.LogDebug("Best weak match score: $($bestScore.Score) for asset: $($bestScore.Asset.Name)")
            $equalTopScores = $sortedMatches | Where-Object { $_.Score -eq $bestScore.Score }
            if ($equalTopScores.Count -gt 1) {
                $this.LogWarning("Multiple assets with equal top score: $($bestScore.Score)")
                $result = [AssetIdentificationResult]::CreateNoMatch()
                $result.AddWarning("Multiple equal matches found:")
                foreach ($match in $equalTopScores) {
                    $result.AddWarning("  Asset: $($match.Asset.Name) | Reasons: $($match.Reasons -join ', ')")
                }
                return $result
            }
            $confidence = switch ($bestScore.Score) {
                { $_ -ge 7 } { [MatchConfidence]::Medium }
                { $_ -ge 5 } { [MatchConfidence]::Low }
                default { [MatchConfidence]::VeryLow }
            }
            if ($confidence -eq [MatchConfidence]::VeryLow) {
                $this.LogWarning("Match confidence too low (Score: $($bestScore.Score))")
                $result = [AssetIdentificationResult]::CreateNoMatch()
                $result.AddWarning("Insufficient confidence in weak identifier match")
                return $result
            }
            $result = [AssetIdentificationResult]::CreateWeakMatch($bestScore.Asset, $false, $confidence)
            foreach ($reason in $bestScore.Reasons) {
                $result.AddReason($reason)
            }
            foreach ($warning in $bestScore.Warnings) {
                $result.AddWarning($warning)
            }
            $result.AddWarning("Match based on weak identifiers only - verify accuracy")

            $this.LogDebug("Weak identifier match found - $($result.GetMatchSummary())")
            return $result
        } catch {
            $errorMessage = "Error in weak identifier matching: $($_.Exception.Message)"
            $this.LogError($errorMessage)
            return [AssetIdentificationResult]::CreateNoMatch()
        }
    }
    [void] TrackWeakMatch([VulnRecord]$vulnRecord, [AssetIdentificationResult]$match) {
        try {
            if (-not $this.WeakMatchTracking) {
                $this.WeakMatchTracking = [System.Collections.Generic.List[object]]::new()
            }
            $trackingInfo = @{
                Timestamp    = Get-Date
                VulnPluginID = $vulnRecord.PluginID
                AssetName    = $match.MatchedAsset.Name
                Confidence   = $match.Confidence
                MatchReasons = $match.MatchReasons
                Warnings     = $match.Warnings
            }
            $this.WeakMatchTracking.Add($trackingInfo)
            $this.LogDebug("Weak match tracked - Asset:$($match.MatchedAsset.Name) PluginID:$($vulnRecord.PluginID) Confidence:$($match.Confidence)")
        } catch {
            $this.LogWarning("Unable to track weak match: $($_.Exception.Message) - Continuing processing")
        }
    }
    [void] TrackAssetIdentifierHistory([AssetRecord]$asset, [string]$identifierType, [string]$oldValue, [string]$newValue, [string]$reason) {
        try {
            if (-not $this.AssetIdentifierHistoryTracking) {
                $this.AssetIdentifierHistoryTracking = [System.Collections.Generic.List[object]]::new()
            }
            $change = [AssetIdentifierHistory]::new($identifierType, $oldValue, $newValue)
            $change.ChangeReason = $reason
            switch ($identifierType) {
                "UUID" {
                    $change.IsSignificant = $true
                    $change.Implications.Add("Possible system replacement or redeployment")
                    $change.Implications.Add("Verify system identity in vulnerability management system")
                }
                "HostUUID" {
                    $change.IsSignificant = $true
                    $change.Implications.Add("Possible system redeployment")
                    $change.Implications.Add("Verify system identity in vulnerability management system")
                }
                "MACAddress" {
                    $change.IsSignificant = $true
                    $change.Implications.Add("Possible NIC replacement or system upgrade")
                    $change.Implications.Add("Verify hardware changes in system inventory")
                }
                "DNSName" {
                    $change.IsSignificant = $true
                    $change.Implications.Add("System rename or DNS record update")
                    $change.Implications.Add("Verify system identity if other identifiers changed")
                }
                "NetBIOSName" {
                    $change.IsSignificant = $true
                    $change.Implications.Add("System rename or domain change")
                    $change.Implications.Add("Verify system identity if other identifiers changed")
                }
                "IPAddress" {
                    $change.IsSignificant = $false
                    $change.Implications.Add("Normal DHCP update")
                }
            }
            $trackingInfo = @{
                Timestamp = Get-Date
                AssetName = $asset.Name
                Change    = $change
            }
            $this.AssetIdentifierHistoryTracking.Add($trackingInfo)
            if ($change.IsSignificant) {
                $this.LogWarning("Significant identifier change for $($asset.Name): $identifierType changed from '$oldValue' to '$newValue'")
                foreach ($implication in $change.Implications) {
                    $this.LogWarning("`tImplication: $implication")
                }
            } else {
                $this.LogInfo("Identifier change for $($asset.Name): $identifierType changed from '$oldValue' to '$newValue'")
            }
        } catch {
            $this.LogWarning("Unable to track identifier change: $($_.Exception.Message) - Continuing processing")
        }
    }


    # ---------------------------------------------------------------------------
    #  FilterVulnerabilities: Pre-filter raw vulnerability records
    #   - Excludes records with Severity 'Info'
    #   - Includes only records where OperatingSystem contains "Microsoft" or "Windows"
    #   - Validates the FirstSeen date and calculates the age in days
    #   - Checks the severity value against thresholds and that the age meets the PreMin value
    # ---------------------------------------------------------------------------

    # Update FilterVulnerabilities to use ConfigurationProvider
    [PSCustomObject[]] FilterVulnerabilities([PSCustomObject[]]$vulnerabilityData) {
        $filteredData = @()
        $vulnExclusions = [System.Collections.Generic.List[PSObject]]::new()

        foreach ($vuln in $vulnerabilityData) {

            if ($vuln.DNSName -match "....vw.*") {
                Write-Log -Message "Citrix Virtual host found, removing UUID $($vuln.UUID) from record $($vuln.DNSName) due to low confidence" -Level DEBUG           
                $vuln.UUID = "" 
                #$vuln.MACAddress = ""
              }
              
            if ([string]::IsNullOrEmpty($vuln.CVE)) {
                $vuln.CVE = "None"
            }

            # Exclude records with Severity 'Info'
            if ($vuln.Severity -eq 'Info') {
                Write-Log -Message "Skipping 'Info' severity (PluginID:$($vuln.PluginID))" -Level DEBUG
                continue
            }

            if ($vuln.PluginName -match 'noCCE.*') {
                Write-Log -Message "Skipping 'SCAP' Scan Result (PluginID:$($vuln.PluginID))" -Level DEBUG
                continue
            }

            # Include only records with OperatingSystem containing "Microsoft" or "Windows"
             if (-not ($vuln.OperatingSystem -like '*Microsoft*' -or $vuln.OperatingSystem -like '*Windows*' -or $null -eq $vuln.OperatingSystem -or $vuln.OperatingSystem -eq '')) {
                $this.AddVulnerabilityAuditLog($vuln, "VULN", "UNSUPPORTED OS", "Exclusion")
                $vulnExclusions.Add([PSCustomObject]@{
                    VulnName = $vuln.DNSName
                    VulnOS = $vuln.OperatingSystem
                    VulnFirstSeen = $vuln.FirstSeen
                    VulnPluginID = $vuln.PluginID
                    ExclusionReason = "UNSUPPORTED OS"
                })
                Write-Log -Message "Skipping unsupported OS: $($vuln.OperatingSystem) (DNSName:$($vuln.dnsName)) (PluginID:$($vuln.PluginID))" -Level DEBUG
                continue
            } 

            # Parse FirstSeen date; skip if invalid
            $firstSeenDate = $vuln.FirstSeen 
            if ($null -eq $firstSeenDate) {
                $this.AddVulnerabilityAuditLog($vuln, "VULN", "INVALID FIRSTSEEN", "Exclusion")
                $vulnExclusions.Add([PSCustomObject]@{
                    VulnName = $vuln.DNSName
                    VulnOS = $vuln.OperatingSystem
                    VulnFirstSeen = $vuln.FirstSeen
                    VulnPluginID = $vuln.PluginID
                    ExclusionReason = "INVALID FIRSTSEEN"
                })
                Write-Log -Message "Invalid FirstSeen date for PluginID:$($vuln.PluginID)" -Level INFO
                continue
            }
            
            $ageInDaysunix = ([int][double]::Parse((Get-Date).ToUniversalTime().Subtract((Get-Date "1970-01-01 00:00:00")).TotalSeconds)) - $vuln.firstSeen
            $ageInDays = [math]::Round([TimeSpan]::FromSeconds($ageInDaysunix).TotalDays)
           
            if ([string]::IsNullOrEmpty($ageInDays)) {
                Write-Log -Message "ageInDays is null or empty for $($vuln.dnsName).. Returning null." -Level INFO
                return $null
            } elseif ($ageInDays -eq '-1') {
                Write-Log -Message "ageInDays is '-1' (indicating no date provided) for$($vuln.dnsName).. . Returning null." -Level INFO
                return $null
            }

            $defaultSeverityValues = @{ "name" = "Unknown"; "level" = 0 }
            $severityHashTable = [VulnRecord]::ParseToHashtable($vuln.Severity, $defaultSeverityValues)
            $severityName = $severityHashTable['name']
            $preMinValue = $this.ConfigProvider.QParams.Quarantine.Severity[$severityName].PreMin

            if ($ageInDays -lt $preMinValue) {
                $this.AddVulnerabilityAuditLog($vuln, "VULN", "VULN AGE BELOW MIN AGE", "Exclusion")
                $vulnExclusions.Add([PSCustomObject]@{
                    VulnName = $vuln.DNSName
                    VulnOS = $vuln.OperatingSystem
                    VulnFirstSeen = $vuln.FirstSeen
                    VulnPluginID = $vuln.PluginID
                    ExclusionReason = "VULN AGE BELOW MIN AGE"
                })
                Write-Log -Message "Skipping vulnerability (PluginID:$($vuln.PluginID)), (UUID:$($vuln.UUID). (DNSName:$($vuln.dnsName) due to insufficient age ($ageInDays days < $preMinValue days)" -Level DEBUG
                continue
            }
            $filteredData += $vuln
        }
        Write-Log -Message "FilterVulnerabilities complete: $($filteredData.Count) records passed filters.`n" -Level INFO
        $result = [PSCustomObject]@{
            FilteredData = $filteredData
            Exclusions = $vulnExclusions
        }
        return $result
    }
    # ---------------------------------------------------------------------------
    #  ProcessVulnerabilities: Converts filtered records into VulnRecord objects,
    #   attempts asset matching, and handles unmatched vulnerabilities.
    # ---------------------------------------------------------------------------
    # Update ProcessVulnerabilities to use ConfigurationProvider
    [void] ProcessVulnerabilities([PSCustomObject[]]$filteredData, [System.Collections.Generic.List[VulnRecord]]$exceptionRecords) {
        foreach ($vuln in $filteredData) {
            $vulnRecord = $null
            try {
                # Create VulnRecord using the validated data and passing ConfigProvider
                $vulnRecord = [VulnRecord]::InitializeFromTenableData($vuln, $this.ConfigProvider)
                if ($null -eq $vulnRecord) {
                    Write-Log -Message "Failed to initialize VulnRecord for PluginID:$($vuln.PluginID)" -Level DEBUG
                    continue
                }
                $AssetIdentificationResult = $this.MatchVulnerabilityToAsset($vulnRecord)
                if ($AssetIdentificationResult.IsMatch) {
                    $matchBasis = "$($AssetIdentificationResult.MatchType)"
                    if ($AssetIdentificationResult.MatchReasons.Count -gt 0) {
                        $matchBasis += ": $($AssetIdentificationResult.MatchReasons[0])"
                    }
                    $AssetIdentificationResult.MatchedAsset.AddVulnerability($vulnRecord, $matchBasis)
                } else {
                    $newAsset = [AssetRecord]::InitializeFromVulnRecord($vulnRecord)
                    if ($null -ne $newAsset) {
                        $this.Systems.Add($newAsset)
                    } else {
                        $exceptionRecords.Add($vulnRecord)
                    }
                }
            } catch {
                Write-Log -Message "Error processing vulnerability (PluginID:$($vuln.PluginID)): $($_.Exception.Message)" -Level ERROR
                if ($null -ne $vulnRecord) {
                    $exceptionRecords.Add($vulnRecord)
                }
            }
        }
    }

    [void] RemoveUnseenVulnerabilities() {
        try {
            $removedCount = 0
            $this.LogInfo("Starting removal of unseen vulnerabilities")
            foreach ($asset in $this.Systems) {
                $toRemove = $asset.Vulnerabilities.Where({ -not $_.SeenInCurrentData })
                if ($toRemove.Count -gt 0) {
                    $vulnDetails = $toRemove | ForEach-Object {
                        "Plugin:$($_.PluginID) Name: $($_.Name), LastSeen:$($_.LastSeen) Eligible:$($_.vulnIsQEligible)"
                    }
                    $this.LogDebug("Removing $($toRemove.Count) unseen vulnerabilities from asset $($asset.Name):`n`t$($vulnDetails -join "`n`t")")
                    $asset.Vulnerabilities.RemoveAll({ param($vuln) -not $vuln.SeenInCurrentData })
                    $removedCount += $toRemove.Count
                }
            }
            $this.LogInfo("Completed vulnerability cleanup. Removed $removedCount total vulnerabilities")
        } catch {
            $this.LogError("Error removing unseen vulnerabilities: $($_.Exception.Message)")
        }
    }

    [void] RemoveEmptyAssets() {
        try {
            $initialCount = $this.Systems.Count
            $this.LogInfo("Starting removal of empty assets. Initial count: $initialCount")
            $emptyAssets = $this.Systems.Where({ $_.Vulnerabilities.Count -eq 0 })

            if ($emptyAssets.Count -gt 0) {
                foreach ($asset in $emptyAssets) {
                    $this.LogDebug("Removing empty asset: $($asset.Name) | Last AD Update: $($asset.ADLastUpdateDate) | Was Eligible: $($asset.assetIsQEligible)")
                }
                $this.Systems.RemoveAll({ param($asset) $asset.Vulnerabilities.Count -eq 0 })
                $finalCount = $this.Systems.Count
                $this.LogInfo("Completed empty asset removal. Removed $($initialCount - $finalCount) assets")
            } else {
                $this.LogInfo("No empty assets found to remove")
            }
        } catch {
            $this.LogError("Error removing empty assets: $($_.Exception.Message)")
        }
    }
    [void] ReapplyApprovalSnapshot([string]$scZone) {
        try {
            if (-not $this.RegionStates.ContainsKey($scZone)) {
                Write-Log -Message "Zone '$scZone' not found in RegionStates." -Level WARNING
                return
            }
            $regionState = $this.RegionStates[$scZone]

            if ($regionState.Snapshot.Count -eq 0) {
                Write-Log -Message "No Snapshot/VulnDigest entries found for zone '$scZone'." -Level INFO
                return
            }
            if ($regionState.VulnLookup.Count -eq 0 -and $regionState.Snapshot.Count -gt 0) {
                Write-Log -Message "Building lookup table for region $scZone" -Level DEBUG
                $regionState.BuildVulnLookup()
            }
            foreach ($asset in $this.Systems) {
                foreach ($vuln in $asset.Vulnerabilities) {
                    $vuln.IsApprovedForQuarantine = $false
                }
            }
            $approvedCount = 0
            foreach ($asset in $this.Systems) {
                $assetKeyPrefix = "$($asset.Name):"
                foreach ($vuln in $asset.Vulnerabilities) {
                    if ($vuln.SeenInCurrentData) {
                        $key = $assetKeyPrefix + $vuln.PluginID
                        if ($regionState.VulnLookup.ContainsKey($key)) {
                            $vuln.IsApprovedForQuarantine = $true
                            $asset.InSnapshot = $true
                            $approvedCount++
                        }
                    }
                }
            }
            Write-Log -Message "SNAPSHOT APPLICATION: $approvedCount vulnerability approval flags set on current vulnerabilities for zone '$scZone'" -Level INFO
        } catch {
            Write-Log -Message "Error reapplying Snapshot data for zone ${scZone}: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }
    [void] TestConnectionToAllSystems() {
        $maxThreads = [Math]::Min(20, $this.Systems.Count)
        $runspacePool = [runspacefactory]::CreateRunspacePool(1, $maxThreads)
        try {
            Write-Log -Message "Starting parallel connectivity testing for all systems" -Level INFO
            
            # Create a runspace pool for parallel processing
            $maxThreads = [Math]::Min(20, $this.Systems.Count) # Limit to 20 threads max
            $runspacePool = [runspacefactory]::CreateRunspacePool(1, $maxThreads)
            $runspacePool.Open()
            # Create a collection to track runspace jobs
            $jobs = New-Object System.Collections.ArrayList
            # Create a synchronized hashtable to store results
            $resultsHash = [System.Collections.Concurrent.ConcurrentDictionary[string,bool]]::new()
            # Start a timer to track execution time
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            # Create and invoke a runspace for each system
            foreach ($system in $this.Systems) {
                $hostName = $system.DNSName
                if ([string]::IsNullOrEmpty($hostName)) {
                    Write-Log -Message "System has no DNS name, skipping connectivity test" -Level DEBUG
                    $system.isOnline = $false
                    continue
                }
                # Create a PowerShell instance and assign it to our runspace pool
                $powershell = [powershell]::Create().AddScript({
                    param($hostName)
                    
                    try {
                        $pingResult = Test-Connection -ComputerName $hostName -Count 2 -Quiet -ErrorAction Stop
                        return @{ HostName = $hostName; IsOnline = $pingResult }
                    }
                    catch {
                        return @{ HostName = $hostName; IsOnline = $false }
                    }
                }).AddArgument($hostName)
                
                $powershell.RunspacePool = $runspacePool
                
                # Begin asynchronous execution and store job info
                $jobInfo = @{
                    PowerShell = $powershell
                    Handle = $powershell.BeginInvoke()
                    HostName = $hostName
                }
                
                [void]$jobs.Add($jobInfo)
            }
            
            # Process results as they complete
            $completed = 0
            $total = $jobs.Count
            $lastProgressUpdate = 0
            
            while ($jobs.Count -gt 0) {
                for ($i = 0; $i -lt $jobs.Count; $i++) {
                    $job = $jobs[$i]
                    if ($job.Handle.IsCompleted) {
                        # Get the result and update our hashtable
                        $result = $job.PowerShell.EndInvoke($job.Handle)
                        if ($result -and $result.HostName) {
                            $resultsHash[$result.HostName] = $result.IsOnline
                        }
                        
                        # Clean up resources for this job
                        $job.PowerShell.Dispose()
                        $jobs.RemoveAt($i)
                        $i--
                        $completed++
                        
                        # Update progress less frequently to reduce logging overhead
                        if (($completed - $lastProgressUpdate) -ge 50 -or $completed -eq $total) {
                            $percentComplete = [Math]::Round(($completed / $total * 100), 1)
                            $elapsedSeconds = $timer.Elapsed.TotalSeconds
                            Write-Log -Message "Connection testing progress: $completed / $total ($percentComplete%) - Elapsed: $elapsedSeconds seconds" -Level INFO
                            $lastProgressUpdate = $completed
                        }
                    }
                }
                
                if ($jobs.Count -gt 0) {
                    Start-Sleep -Milliseconds 100
                }
            }
            
            # Update each system with its online status
            $onlineCount = 0
            $offlineCount = 0
            
            foreach ($system in $this.Systems) {
                $hostName = $system.DNSName
                if ([string]::IsNullOrEmpty($hostName)) {
                    $system.isOnline = $false
                    $offlineCount++
                    continue
                }
                
                if ($resultsHash.ContainsKey($hostName)) {
                    $system.isOnline = $resultsHash[$hostName]
                    if ($system.isOnline) {
                        $onlineCount++
                    } else {
                        $offlineCount++
                    }
                } else {
                    $system.isOnline = $false
                    $offlineCount++
                }
            }
            
            # Close the runspace pool
            $runspacePool.Close()
            $runspacePool.Dispose()
            
            $timer.Stop()
            $totalTime = $timer.Elapsed.TotalSeconds
            
            Write-Log -Message "Connectivity testing completed in $totalTime seconds" -Level INFO
            Write-Log -Message "Results: $onlineCount systems online, $offlineCount systems offline" -Level INFO
        }
        catch {
            Write-Log -Message "Error during connectivity testing: $($_.Exception.Message)" -Level ERROR
            
            # Ensure all systems have a value even on error
            foreach ($system in $this.Systems) {
                if ($null -eq $system.isOnline) {
                    $system.isOnline = $false
                }
            }
            
            # Clean up resources on error
            if ($null -ne $runspacePool) {
                $runspacePool.Close()
                $runspacePool.Dispose()
            }
        }
    }
    # Process authorization for target region
    [void] ProcessAuthorization([string]$targetRegion) {
        if ([string]::IsNullOrEmpty($targetRegion)) {
            Write-Log -Message "Target region cannot be null or empty" -Level ERROR
            throw "Target region cannot be null or empty"
        }
        Write-Log -Message "Beginning authorization processing for region: $targetRegion" -Level INFO

        try {
            # Validate region exists in state tracking
            if (-not $this.RegionStates.ContainsKey($targetRegion)) {
                $errorMessage = "Invalid region specified: $targetRegion"
                Write-Log -Message $errorMessage
                throw $errorMessage
            }
            $regionState = $this.RegionStates[$targetRegion]

            # Verify review state exists
            if ($null -eq $regionState.Snapshot -or $regionState.Snapshot.Count -eq 0) {
                Write-Log -Message "No Snapshot/VulnDigests exist for $targetRegion - review state generation may be needed" -Level INFO
                return
            }

            # Check authorization status
            $isApproved = $this.ConfigProvider.AuthFlags.Regions.$targetRegion.ApprovedForQuarantine
            if (-not $isApproved) {
                Write-Log -Message "$targetRegion is not currently approved for quarantine" -Level INFO
                return
            }

            Write-Log -Message "Processing authorization for $targetRegion with $($regionState.Snapshot.Count) Snapshot/VulnDigests"

            # NEW CODE: Update all VulnDigest flags to approved when region is authorized
            foreach ($digest in $regionState.Snapshot) {
                $digest.IsApprovedForQuarantine = $true
            }

            # Rebuild the lookup table with now-approved VulnDigests
            $regionState.BuildVulnLookup()

            # Track for logging
            $approvedCount = 0

            # Clear quarantine approval flags before applying new approvals
            foreach ($system in $this.Systems) {
                $system.ClearQuarantineApprovalFlag()
            }

            # Match current vulnerabilities against Snapshot/VulnDigests
            foreach ($system in $this.Systems) {
                foreach ($vuln in $system.Vulnerabilities) {
                    # Only update approval if vulnerability is technically eligible
                    if ($vuln.vulnIsQEligible) {
                        $vuln.IsApprovedForQuarantine = $regionState.IsVulnerabilityApproved($system.Name, $vuln.PluginID)
                        if ($vuln.IsApprovedForQuarantine) {
                            $approvedCount++
                        }
                    }
                }
            }
            Write-Log -Message "Marked $approvedCount vulnerabilities as approved for quarantine processing"
        } catch {
            $errorMessage = "Error processing authorization for ${targetRegion}: $($_.Exception.Message)"
            Write-Log -Message $errorMessage
            throw $errorMessage
        }
    }

    [void] AddAssetIdentifiers([AssetRecord]$asset, [System.Collections.Generic.List[string]]$collection) {
        # Add DNS name if available
        if (-not [string]::IsNullOrEmpty($asset.DNSName)) {
            $collection.Add($asset.DNSName)
        }
        
        # Add IP address if available
        if (-not [string]::IsNullOrEmpty($asset.IPAddress)) {
            $collection.Add($asset.IPAddress)
        }
    }
    
    [void] CollectPluginIDs([AssetRecord]$asset, [System.Collections.Generic.HashSet[int]]$collection, [VulnLifecyclePhase]$phase) {
        foreach ($vuln in $asset.Vulnerabilities) {
            if ((-not [string]::IsNullOrEmpty($vuln.PluginID)) -and ($vuln.LifecyclePhase -eq $phase)) {
                [void]$collection.Add([int]$vuln.PluginID)
            }
        }
    }
    
    [void] ExportSquireJson([string]$mode, [string]$outputPath) {
        try {
            # Common variables
            $onlineAssets = [System.Collections.Generic.List[string]]::new()
            $uniquePluginIDs = [System.Collections.Generic.HashSet[int]]::new()
            $cutoffDate = (Get-Date).AddDays(-10) 
            
            if ($mode -eq "Quarantine") {
                # Get only online quarantined workstations
                $filteredSystems = $this.Systems | Where-Object {
                    $_.IsWorkstation -eq $true -and 
                    $_.IsOnline -eq $true -and
                    $_.IsQuarantined -eq $true
                }
                
                Write-Log -Message "Found $($filteredSystems.Count) online quarantined workstations to process" -Level INFO
                
                # Process each asset
                foreach ($asset in $filteredSystems) {
                    $this.AddAssetIdentifiers($asset, $onlineAssets)
                    $this.CollectPluginIDs($asset, $uniquePluginIDs, [VulnLifecyclePhase]::Quarantine)
                }
            } 
            elseif ($mode -eq "PreQuarantine") {
                # Get all online pre-quarantined workstations
                $filteredSystems = $this.Systems | Where-Object {
                    $_.IsWorkstation -eq $true -and 
                    $_.IsOnline -eq $true -and
                    $_.IsPreQuarantined -eq $true
                }
                
                Write-Log -Message "Found $($filteredSystems.Count) online pre-quarantined workstations to process" -Level INFO
                
                # This array will hold asset data for sorting
                $assetDatePairs = New-Object System.Collections.ArrayList
                
                # Single pass through filtered assets to find oldest vulnerability dates
                foreach ($asset in $filteredSystems) {
                    $oldestDate = [DateTime]::Now # Start with current date and time
                    $hasPreQVulns = $false
                    $hasRecentVulns = $false
                    
                    # Find oldest LastSeen date including time among PreQuarantine vulnerabilities
                    foreach ($vuln in $asset.Vulnerabilities) {
                        if ((-not [string]::IsNullOrEmpty($vuln.PluginID)) -and 
                            ($vuln.LifecyclePhase -eq [VulnLifecyclePhase]::PreQuarantine)) {
                            
                            $hasPreQVulns = $true
                            
                            # Check if LastSeen is more recent than the cutoff date
                            if (-not [string]::IsNullOrEmpty($vuln.LastSeen) -and $vuln.LastSeen -gt $cutoffDate) {
                                $hasRecentVulns = $true
                                
                                if ($vuln.LastSeen -lt $oldestDate) {
                                    $oldestDate = $vuln.LastSeen
                                }
                            }
                        }
                    }
                    
                    # Only track assets with valid PreQuarantine vulnerabilities AND recent scans
                    if ($hasPreQVulns -and $hasRecentVulns) {
                        [void]$assetDatePairs.Add([PSCustomObject]@{
                            Asset = $asset
                            OldestDate = $oldestDate
                        })
                    }
                }
                
                # Calculate dynamic asset processing based on total count
                $totalAssetCount = $assetDatePairs.Count
                Write-Log -Message "Found $totalAssetCount assets with recent PreQuarantine vulnerabilities (last 30 days)" -Level INFO
                
                # Calculate how many assets to process using logarithmic scale
                $assetsToProcess = [Math]::Min(100, [Math]::Max(10, [Math]::Ceiling($totalAssetCount / ([Math]::Log10($totalAssetCount + 10) * 1.5))))
                
                # For very small counts, just use all of them
                if ($totalAssetCount -lt 15) {
                    $assetsToProcess = $totalAssetCount
                }
                
                # Log the decision
                $percentageToProcess = if ($totalAssetCount -gt 0) { [Math]::Round(($assetsToProcess / $totalAssetCount) * 100, 1) } else { 0 }
                Write-Log -Message "Processing $assetsToProcess assets ($percentageToProcess% of total)" -Level INFO
                
                # Select the calculated number of assets
                $topAssets = $assetDatePairs | Sort-Object -Property OldestDate | Select-Object -First $assetsToProcess
                
                # Process top assets
                foreach ($pair in $topAssets) {
                    $this.AddAssetIdentifiers($pair.Asset, $onlineAssets)
                    $this.CollectPluginIDs($pair.Asset, $uniquePluginIDs, [VulnLifecyclePhase]::PreQuarantine)
                }
                
                # Log info about the top assets being processed
                $oldestDatesInfo = $topAssets | Select-Object -First 5 | ForEach-Object {
                    "$($_.Asset.Name): $($_.OldestDate.ToString('MM/dd/yyyy hh:mm:ss tt'))"
                }
                
                if ($oldestDatesInfo.Count -gt 0) {
                    Write-Log -Message "Top 5 assets with oldest vulnerabilities: $($oldestDatesInfo -join ', ')" -Level INFO
                }
            }
            else {
                Write-Log -Message "Invalid mode specified: $mode" -Level ERROR
                return
            }
            
            # Create and export JSON object
            $jsonObject = @{
                assets = @($onlineAssets)
                plugins = @($uniquePluginIDs)
            }
            
            $json = ConvertTo-Json -InputObject $jsonObject -Depth 4
            $json | Out-File -FilePath $outputPath -Force
            
            Write-Log -Message "$mode JSON exported to $outputPath with $($onlineAssets.Count) assets and $($uniquePluginIDs.Count) unique plugin IDs" -Level INFO
        }
        catch {
            $errorMessage = "Error exporting $mode SQUIRE JSON to $outputPath`: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            Write-Log -Message $_.Exception.StackTrace -Level ERROR
            
            # Create an empty JSON file as a fallback
            try {
                '{"assets":[],"plugins":[]}' | Out-File -FilePath $outputPath -Force
                Write-Log -Message "Created empty JSON file at $outputPath as fallback" -Level WARNING
            } catch {
                Write-Log -Message "Failed to create fallback JSON file" -Level WARNING
            }
        }
    }

    [void] ExportSquireServerJson([string]$outputPath) {
        try {
            # Common variables
            $onlineAssets = [System.Collections.Generic.List[string]]::new()
            $uniquePluginIDs = [System.Collections.Generic.HashSet[int]]::new()
            $cutoffDate = (Get-Date).AddDays(-10) # Define 30-day cutoff date
            
            # Get all online servers or unclassified systems that are either quarantined or pre-quarantined
            $filteredSystems = $this.Systems | Where-Object {
                # Include definite servers OR systems that aren't definitely workstations
                ($_.IsServer -eq $true -or $_.IsWorkstation -ne $true) -and
                $_.IsOnline -eq $true -and
                ($_.IsQuarantined -eq $true -or $_.IsPreQuarantined -eq $true)
            }
            
            Write-Log -Message "Found $($filteredSystems.Count) online servers to process" -Level INFO
            
            # This array will hold asset data for sorting
            $assetDatePairs = New-Object System.Collections.ArrayList
            
            # Single pass through filtered assets to find oldest vulnerability dates
            foreach ($asset in $filteredSystems) {
                $oldestDate = [DateTime]::Now # Start with current date and time
                $hasVulns = $false
                $hasRecentVulns = $false
                
                # Find oldest LastSeen date including time among Quarantine vulnerabilities
                foreach ($vuln in $asset.Vulnerabilities) {
                    if (-not [string]::IsNullOrEmpty($vuln.PluginID) -and 
                        ($vuln.LifecyclePhase -eq [VulnLifecyclePhase]::Quarantine -or 
                         $vuln.LifecyclePhase -eq [VulnLifecyclePhase]::PreQuarantine)) {
                        $hasVulns = $true
                        # Check if LastSeen is more recent than the cutoff date
                        if (-not [string]::IsNullOrEmpty($vuln.LastSeen) -and $vuln.LastSeen -gt $cutoffDate) {
                            $hasRecentVulns = $true
                            if ($vuln.LastSeen -lt $oldestDate) {
                                $oldestDate = $vuln.LastSeen
                            }
                        }
                    }
                }
                
                # Only track assets with valid vulnerabilities AND recent scans
                if ($hasVulns -and $hasRecentVulns) {
                    [void]$assetDatePairs.Add([PSCustomObject]@{
                        Asset = $asset
                        OldestDate = $oldestDate
                    })
                }
            }
            
            # Calculate dynamic asset processing based on total count
            $totalAssetCount = $assetDatePairs.Count
            Write-Log -Message "Found $totalAssetCount server assets with recent vulnerabilities" -Level INFO
            
            # Calculate how many assets to process using logarithmic scale
            $assetsToProcess = [Math]::Min(100, [Math]::Max(10, [Math]::Ceiling($totalAssetCount / ([Math]::Log10($totalAssetCount + 10) * 1.5))))
            
            # For very small counts, just use all of them
            if ($totalAssetCount -lt 15) {
                $assetsToProcess = $totalAssetCount
            }
            
            # Log the decision
            $percentageToProcess = if ($totalAssetCount -gt 0) { [Math]::Round(($assetsToProcess / $totalAssetCount) * 100, 1) } else { 0 }
            Write-Log -Message "Processing $assetsToProcess server assets ($percentageToProcess% of total)" -Level INFO
            
            # Select the calculated number of assets
            $topAssets = $assetDatePairs | Sort-Object -Property OldestDate | Select-Object -First $assetsToProcess
            
            # Process top assets
            foreach ($pair in $topAssets) {
                $this.AddAssetIdentifiers($pair.Asset, $onlineAssets)
                $this.CollectPluginIDs($pair.Asset, $uniquePluginIDs, [VulnLifecyclePhase]::Quarantine)
                $this.CollectPluginIDs($pair.Asset, $uniquePluginIDs, [VulnLifecyclePhase]::PreQuarantine)
            }
            
            # Log info about the top assets being processed
            $oldestDatesInfo = $topAssets | Select-Object -First 5 | ForEach-Object {
                "$($_.Asset.Name): $($_.OldestDate.ToString('MM/dd/yyyy hh:mm:ss tt'))"
            }
            if ($oldestDatesInfo.Count -gt 0) {
                Write-Log -Message "Top 5 server assets with oldest vulnerabilities: $($oldestDatesInfo -join ', ')" -Level INFO
            }
            
            # Create and export JSON object
            $jsonObject = @{
                assets = @($onlineAssets)
                plugins = @($uniquePluginIDs)
            }
            $json = ConvertTo-Json -InputObject $jsonObject -Depth 4
            $json | Out-File -FilePath $outputPath -Force
            Write-Log -Message "Server JSON exported to $outputPath with $($onlineAssets.Count) assets and $($uniquePluginIDs.Count) unique plugin IDs" -Level INFO
        }
        catch {
            $errorMessage = "Error exporting Server SQUIRE JSON to $outputPath`: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            Write-Log -Message $_.Exception.StackTrace -Level ERROR
            
            # Create an empty JSON file as a fallback
            try {
                '{"assets":[],"plugins":[]}' | Out-File -FilePath $outputPath -Force
                Write-Log -Message "Created empty JSON file at $outputPath as fallback" -Level WARNING
            } catch {
                Write-Log -Message "Failed to create fallback JSON file" -Level WARNING
            }
        }
    }

    [string] ToJson() {
        try {
            $jsonObject = @{
                SchemaVersion  = "1.0"
                Zone           = $this.Zone
                LastUpdateTime = $this.LastUpdateTime.ToString()
                Systems        = @{}
                RegionStates   = @{}
            }
            #$this.TestConnectionToAllSystems()
            # Iterate over the Systems list using an index
            for ($i = 0; $i -lt $this.Systems.Count; $i++) {
                $system = $this.Systems[$i]
                $jsonObject.Systems["$i"] = @{
                    Name                     = $system.Name
                    #ORG_Code                 = $system.ORG_Code
                    IPAddress                = $system.IPAddress
                    DNSName                  = $system.DNSName
                    NetBIOSName              = $system.NetBIOSName
                    MACAddress               = $system.MACAddress
                    UUID                     = $system.UUID
                    HostUUID                 = $system.HostUUID

                    # Properties from AD Data
                    ADDNSHostName            = $system.ADDNSHostName
                    ADSamAccountName         = $system.ADSamAccountName
                    ADDistinguishedName      = $system.ADDistinguishedName
                    ADEnabled                = $system.ADEnabled
                    ADOperatingSystem        = $system.ADOperatingSystem
                    ADOperatingSystemVersion = $system.ADOperatingSystemVersion
                    ADCreationDate           = if ($null -ne $system.ADCreationDate) { $system.ADCreationDate.ToString() } else { $null }
                    ADModifiedDate           = if ($null -ne $system.ADModifiedDate) { $system.ADModifiedDate.ToString() } else { $null }
                    ADLastLogonDate          = if ($null -ne $system.ADLastLogonDate) { $system.ADLastLogonDate.ToString() } else { $null }
                    ADMemberOf               = $system.ADMemberOf
                    ADLastUpdateDate         = if ($null -ne $system.ADLastUpdateDate) { $system.ADLastUpdateDate.ToString() } else { $null }

                    # Properties determined from AD Data
                    NotInAD                  = $system.NotInAD
                    IsServer                 = $system.IsServer
                    IsWorkstation            = $system.IsWorkstation
                    IsOnline                 = $system.isOnline

                    # Status Properties
                    InSnapshot               = $system.InSnapshot
                    IsQEligible              = $system.assetIsQEligible
                    IsQuarantined            = $system.IsQuarantined
                    IsReleased               = $system.IsReleased
                    IsPreQuarantined         = $system.IsPreQuarantined ## Added for pre-quarantine  
                    IsPreQReleased           = $system.IsPreQReleased ## Added for pre-quarantine  
                    LastQuarantineDate       = if ($null -ne $system.LastQuarantineDate) { $system.LastQuarantineDate.ToString() } else { $null }
                    LastReleaseDate          = if ($null -ne $system.LastReleaseDate) { $system.LastReleaseDate.ToString() } else { $null }
                    IsExcluded               = $system.IsExcluded
                    IsExcludedVIP            = $system.IsExcludedVIP
                    IsExcludedAge            = $system.IsExcludedAge
                    MinSystemAge             = $system.MinSystemAge
                    VIPMatchResult           = $system.VIPMatchResult
                    ExclusionResult          = $(if ($system.ExclusionResult.Count -eq 0) { "false" } else { $system.ExclusionResult -join "; " })

                    # Vulnerabilities Collection
                    Vulnerabilities          = @($system.Vulnerabilities | ForEach-Object {
                            @{
                                # System Identifiers
                                UUID                    = $_.UUID
                                HostUUID                = $_.HostUUID
                                MACAddress              = $_.MACAddress
                                IPAddress               = $_.IPAddress
                                DNSName                 = $_.DNSName
                                NetBIOSName             = $_.NetBIOSName
                                OperatingSystem         = $_.OperatingSystem
                                IPs                     = $_.IPs
                                HostUniqueness          = $_.HostUniqueness
                                VulnUniqueness          = $_.VulnUniqueness
                                VulnUUID                = $_.VulnUUID
                                Uniqueness              = $_.Uniqueness

                                # Plugin Information
                                PluginID                = $_.PluginID
                                PluginName              = $_.PluginName
                                PluginText              = $_.PluginText
                                PluginInfo              = $_.PluginInfo
                                Family                  = $_.Family
                                Repository              = $_.Repository
                                RepositoryID            = $_.RepositoryID
                                Version                 = $_.Version
                                CheckType               = $_.CheckType

                                # Vulnerability Details
                                Severity                = $_.Severity.ToString()
                                Port                    = $_.Port
                                Protocol                = $_.Protocol
                                Synopsis                = $_.Synopsis
                                Description             = $_.Description
                                Solution                = $_.Solution
                                SeeAlso                 = $_.SeeAlso
                                RiskFactor              = $_.RiskFactor
                                STIGSeverity            = $_.STIGSeverity
                                CPE                     = $_.CPE

                                # Dates
                                AgeInDays               = if ($null -ne $_.AgeInDays) { $_.AgeInDays.ToString() } else { $null }
                                FirstSeen               = if ($null -ne $_.FirstSeen) { $_.FirstSeen.ToString() } else { $null }
                                LastSeen                = if ($null -ne $_.LastSeen) { $_.LastSeen.ToString() } else { $null }
                                VulnPubDate             = if ($null -ne $_.VulnPubDate) { $_.VulnPubDate.ToString() } else { $null }
                                PatchPubDate            = if ($null -ne $_.PatchPubDate) { $_.PatchPubDate.ToString() } else { $null }
                                PluginPubDate           = if ($null -ne $_.PluginPubDate) { $_.PluginPubDate.ToString() } else { $null }
                                PluginModDate           = if ($null -ne $_.PluginModDate) { $_.PluginModDate.ToString() } else { $null }
                                SEOLDate                = if ($null -ne $_.SEOLDate) { $_.SEOLDate.ToString() } else { $null }

                                # Risk and Mitigation Status
                                HasBeenMitigated        = $_.HasBeenMitigated
                                AcceptRisk              = $_.AcceptRisk
                                RecastRisk              = $_.RecastRisk
                                RecastRiskRuleComment   = $_.RecastRiskRuleComment
                                AcceptRiskRuleComment   = $_.AcceptRiskRuleComment

                                # Scoring
                                VPRScore                = $_.VPRScore
                                VPRContext              = $_.VPRContext
                                BaseScore               = $_.BaseScore
                                TemporalScore           = $_.TemporalScore
                                CVSSVector              = $_.CVSSVector
                                CVSSV3BaseScore         = $_.CVSSV3BaseScore
                                CVSSV3TemporalScore     = $_.CVSSV3TemporalScore
                                CVSSV3Vector            = $_.CVSSV3Vector
                                ACRScore                = $_.ACRScore
                                AssetExposureScore      = $_.AssetExposureScore
                                KeyDrivers              = $_.KeyDrivers

                                # References
                                CVE                     = $_.CVE
                                BID                     = $_.BID
                                XREF                    = $_.XREF

                                # Exploit Information
                                ExploitAvailable        = $_.ExploitAvailable
                                ExploitEase             = $_.ExploitEase
                                ExploitFrameworks       = $_.ExploitFrameworks

                                # VulnRecord Logic Flags
                                IsApprovedForQuarantine = $_.IsApprovedForQuarantine
                                NoPatchFix              = $_.NoPatchFix
                                LifecyclePhase          = if ($null -ne $_.LifecyclePhase) { $_.LifecyclePhase.ToString() } else { $null }
                                AlwaysQuarantine        = $_.AlwaysQuarantine
                                NeverQuarantine         = $_.NeverQuarantine
                                MaxSysQPerPluginID      = $_.MaxSysQPerPluginID
                                ExcludedByMaxPatchAge   = $_.ExcludedByMaxPatchAge
                                vulnIsQEligible         = $_.vulnIsQEligible

                                # Processing Flags
                                SeenInCurrentData       = $_.SeenInCurrentData
                            }
                        })
                }
            }

            # Add RegionStates serialization
            foreach ($region in $this.RegionStates.Keys) {
                $state = $this.RegionStates[$region]
                $jsonObject.RegionStates[$region] = @{
                    Schedule            = @{
                        Day            = $state.Schedule.Day.ToString()
                        Hour           = $state.Schedule.Hour
                        TimeZoneOffset = $state.Schedule.TimeZoneOffset
                        Region         = $state.Schedule.Region
                    }
                    # Only persist *real* run‑times.  Treat both $null and
                    # [DateTime]::MinValue (first‑run sentinel) as “absent”.
                    LastReportGenerated = if (
                        ($null -ne $state.LastReportGenerated) -and
                        ($state.LastReportGenerated -ne [DateTime]::MinValue)
                    ) {
                        $state.LastReportGenerated.ToString("M/d/yyyy h:mm:ss tt")
                    } else {
                        $null
                    }
                    SystemCount         = $state._systemCount
                    PluginCount         = $state._pluginCount
                    Snapshot            = @(if ($null -ne $state.Snapshot) {
                            $state.Snapshot | ForEach-Object {
                                @{
                                    SystemName              = $_.SystemName
                                    PluginID                = $_.PluginID
                                    Severity                = if ($null -ne $_.Severity) { $_.Severity.ToString() } else { $null }
                                    FirstSeen               = if ($null -ne $_.FirstSeen) { $_.FirstSeen.ToString() } else { $null }
                                    vulnIsQEligible         = $_.vulnIsQEligible
                                    IsApprovedForQuarantine = $_.IsApprovedForQuarantine
                                    #AgeInDays               = $_.AgeInDays
                                }
                            }
                        } else {
                            @()
                        })
                }
            }

            return ConvertTo-Json -InputObject $jsonObject -Depth 10 -Compress
        } catch {
            $errorMessage = "Error in ToJson method: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            throw $errorMessage # Critical - data integrity
        }
    }

    # Add a public LoadFromJson method to load state into an existing repo instance
    [void] LoadFromJson([string]$jsonString) {
        try {
            if ([string]::IsNullOrEmpty($jsonString)) {
                throw "JSON string cannot be null or empty"
            }

            # Parse and validate JSON
            $jsonObject = ConvertFrom-Json -InputObject $jsonString -ErrorAction Stop

            # Validate schema version
            if (-not $jsonObject.SchemaVersion) {
                Write-Log -Message "Missing SchemaVersion in JSON data" -Level ERROR
                throw "Missing SchemaVersion in JSON data"
            }
            if ($jsonObject.SchemaVersion -ne "1.0") {
                Write-Log -Message "Unsupported SchemaVersion: $($jsonObject.SchemaVersion)" -Level ERROR
                throw "Unsupported SchemaVersion: $($jsonObject.SchemaVersion)"
            }

            Write-Log -Message "Loading persisted state from JSON" -Level INFO

            # Verify zone matches
            if ($jsonObject.Zone -ne $this.Zone) {
                Write-Log -Message "Warning: Zone mismatch in state file (Expected: $($this.Zone), Found: $($jsonObject.Zone))" -Level WARNING
                # Continue loading since we're explicitly loading into this instance
            }

            # Set last update time
            $this.LastUpdateTime = [DateTime]::Parse($jsonObject.LastUpdateTime)

            # Clear existing systems
            $this.Systems.Clear() # No data should exist in the repo at this point.  This ensures a clean load.

            # Process Systems
            Write-Log -Message "Loading system data" -Level INFO
            foreach ($systemKey in $jsonObject.Systems.PSObject.Properties.Name) {
                $jsonSystem = $jsonObject.Systems.$systemKey
                $system = [AssetRecord]::new()

                # Basic identifiers
                $system.Name = $jsonSystem.Name
                $system.IPAddress = $jsonSystem.IPAddress
                $system.DNSName = $jsonSystem.DNSName
                $system.NetBIOSName = $jsonSystem.NetBIOSName
                $system.MACAddress = $jsonSystem.MACAddress
                $system.UUID = $jsonSystem.UUID
                $system.HostUUID = $jsonSystem.HostUUID
                $system.OperatingSystem = $jsonSystem.OperatingSystem

                # AD Properties
                $system.ADDNSHostName = $jsonSystem.ADDNSHostName
                $system.ADSamAccountName = $jsonSystem.ADSamAccountName
                $system.ADDistinguishedName = $jsonSystem.ADDistinguishedName

                # Process system boolean fields
                foreach ($boolField in @(
                        'ADEnabled',
                        'NotInAD',
                        'IsServer',
                        'IsWorkstation',
                        'assetIsQEligible',
                        'IsQuarantined',
                        'IsReleased',
                        'IsPreQuarantined',
                        'IsPreQReleased',
                        'IsExcludedVIP',
                        'IsExcludedAge'
                    )) {
                    if ($null -ne $jsonSystem.$boolField) {
                        $system.$boolField = [System.Convert]::ToBoolean($jsonSystem.$boolField)
                    }
                }

                $system.ADOperatingSystem = $jsonSystem.ADOperatingSystem
                $system.ADOperatingSystemVersion = $jsonSystem.ADOperatingSystemVersion

                # AD Dates using standard DateTime parsing
                $system.ADCreationDate = if ($jsonSystem.ADCreationDate) {
                    [DateTime]::Parse($jsonSystem.ADCreationDate)
                } else { $null }

                $system.ADModifiedDate = if ($jsonSystem.ADModifiedDate) {
                    [DateTime]::Parse($jsonSystem.ADModifiedDate)
                } else { $null }

                $system.ADLastLogonDate = if ($jsonSystem.ADLastLogonDate) {
                    [DateTime]::Parse($jsonSystem.ADLastLogonDate)
                } else { $null }

                $system.ADLastUpdateDate = if ($jsonSystem.ADLastUpdateDate) {
                    [DateTime]::Parse($jsonSystem.ADLastUpdateDate)
                } else { $null }

                $system.ADMemberOf = $jsonSystem.ADMemberOf

                # Status Dates using standard DateTime parsing
                $system.LastQuarantineDate = if ($jsonSystem.LastQuarantineDate) {
                    [DateTime]::Parse($jsonSystem.LastQuarantineDate)
                } else { $null }

                $system.LastReleaseDate = if ($jsonSystem.LastReleaseDate) {
                    [DateTime]::Parse($jsonSystem.LastReleaseDate)
                } else { $null }

                $system.MinSystemAge = [int]$jsonSystem.MinSystemAge
                $system.VIPGroups = $jsonSystem.VIPGroups

                # Process each vulnerability
                foreach ($jsonVuln in $jsonSystem.Vulnerabilities) {
                    $vuln = [VulnRecord]::new()

                    # System Identifiers
                    $vuln.UUID = $jsonVuln.UUID
                    $vuln.HostUUID = $jsonVuln.HostUUID
                    $vuln.MACAddress = $jsonVuln.MACAddress
                    $vuln.IPAddress = $jsonVuln.IPAddress
                    $vuln.DNSName = $jsonVuln.DNSName
                    $vuln.NetBIOSName = $jsonVuln.NetBIOSName
                    $vuln.OperatingSystem = $jsonVuln.OperatingSystem
                    $vuln.IPs = $jsonVuln.IPs
                    $vuln.HostUniqueness = $jsonVuln.HostUniqueness
                    $vuln.VulnUniqueness = $jsonVuln.VulnUniqueness
                    $vuln.VulnUUID = $jsonVuln.VulnUUID
                    $vuln.Uniqueness = $jsonVuln.Uniqueness

                    # Plugin Information
                    $vuln.PluginID = $jsonVuln.PluginID
                    $vuln.PluginName = $jsonVuln.PluginName
                    $vuln.PluginText = $jsonVuln.PluginText
                    $vuln.PluginInfo = $jsonVuln.PluginInfo
                    $vuln.Family = $jsonVuln.Family
                    $vuln.Repository = $jsonVuln.Repository
                    $vuln.RepositoryID = $jsonVuln.RepositoryID
                    $vuln.Version = $jsonVuln.Version
                    $vuln.CheckType = $jsonVuln.CheckType

                    # Vulnerability Details
                    if (-not [string]::IsNullOrEmpty($jsonVuln.Severity)) {
                        $vuln.Severity = [Enum]::Parse([Severity], $jsonVuln.Severity, $true)
                    }
                    $vuln.Port = $jsonVuln.Port
                    $vuln.Protocol = $jsonVuln.Protocol
                    $vuln.Synopsis = $jsonVuln.Synopsis
                    $vuln.Description = $jsonVuln.Description
                    $vuln.Solution = $jsonVuln.Solution
                    $vuln.SeeAlso = $jsonVuln.SeeAlso
                    $vuln.RiskFactor = $jsonVuln.RiskFactor
                    $vuln.STIGSeverity = $jsonVuln.STIGSeverity
                    $vuln.CPE = $jsonVuln.CPE

                    # Vulnerability Dates using Convert-SpecializedDateTime
                    if ($jsonVuln.FirstSeen) {
                        try {
                            $vuln.FirstSeen = [DateTime]::Parse($jsonVuln.FirstSeen)
                        } catch {
                            Write-Log -Message "Error parsing FirstSeen date: $($jsonVuln.FirstSeen). Setting to null." -Level WARNING
                            $vuln.FirstSeen = $null
                        }
                    }

                    if ($jsonVuln.LastSeen) {
                        try {
                            $vuln.LastSeen = [DateTime]::Parse($jsonVuln.LastSeen)
                        } catch {
                            Write-Log -Message "Error parsing LastSeen date: $($jsonVuln.LastSeen). Setting to null." -Level WARNING
                            $vuln.LastSeen = $null
                        }
                    }

                    # Handle other dates similarly
                    foreach ($dateField in @('VulnPubDate', 'PatchPubDate', 'PluginPubDate', 'PluginModDate', 'SEOLDate')) {
                        if ($jsonVuln.$dateField) {
                            try {
                                $vuln.$dateField = [DateTime]::Parse($jsonVuln.$dateField)
                            } catch {
                                Write-Log -Message "Error parsing $dateField date: $($jsonVuln.$dateField). Setting to null." -Level WARNING
                                $vuln.$dateField = $null
                            }
                        }
                    }

                    # Risk and Mitigation Status (inline for strict booleans)
                    $vuln.HasBeenMitigated = [System.Convert]::ToBoolean($jsonVuln.HasBeenMitigated)
                    $vuln.AcceptRisk = [System.Convert]::ToBoolean($jsonVuln.AcceptRisk)
                    $vuln.RecastRisk = [System.Convert]::ToBoolean($jsonVuln.RecastRisk)
                    $vuln.RecastRiskRuleComment = $jsonVuln.RecastRiskRuleComment
                    $vuln.AcceptRiskRuleComment = $jsonVuln.AcceptRiskRuleComment

                    # Scoring
                    $vuln.VPRScore = $jsonVuln.VPRScore
                    $vuln.VPRContext = $jsonVuln.VPRContext
                    $vuln.BaseScore = $jsonVuln.BaseScore
                    $vuln.TemporalScore = $jsonVuln.TemporalScore
                    $vuln.CVSSVector = $jsonVuln.CVSSVector
                    $vuln.CVSSV3BaseScore = $jsonVuln.CVSSV3BaseScore
                    $vuln.CVSSV3TemporalScore = $jsonVuln.CVSSV3TemporalScore
                    $vuln.CVSSV3Vector = $jsonVuln.CVSSV3Vector
                    $vuln.ACRScore = $jsonVuln.ACRScore
                    $vuln.AssetExposureScore = $jsonVuln.AssetExposureScore
                    $vuln.InternetExposure = $jsonVuln.InternetExposure
                    $vuln.DeviceCapability = $jsonVuln.DeviceCapability
                    $vuln.DeviceType = $jsonVuln.DeviceType

                    # References
                    $vuln.CVE = $jsonVuln.CVE
                    $vuln.BID = $jsonVuln.BID
                    $vuln.XREF = $jsonVuln.XREF

                    # Exploit Information
                    $vuln.ExploitAvailable = $jsonVuln.ExploitAvailable
                    $vuln.ExploitEase = $jsonVuln.ExploitEase
                    $vuln.ExploitFrameworks = $jsonVuln.ExploitFrameworks

                    # Processing Flags
                    $vuln.IsApprovedForQuarantine = [System.Convert]::ToBoolean($jsonVuln.IsApprovedForQuarantine)
                    # Process vulnerability nullable boolean fields (5 fields)
                    foreach ($boolField in @(
                            'NoPatchFix',
                            'AlwaysQuarantine',
                            'NeverQuarantine',
                            'MaxSysQPerPluginID',
                            'ExcludedByMaxPatchAge'
                        )) {
                        if ($null -ne $jsonVuln.$boolField) {
                            $vuln.$boolField = [System.Convert]::ToBoolean($jsonVuln.$boolField)
                        }
                    }

                    # Processing Flags including new vulnIsQEligible
                    $vuln.vulnIsQEligible = [System.Convert]::ToBoolean($jsonVuln.vulnIsQEligible)
                    $vuln.IsApprovedForQuarantine = [System.Convert]::ToBoolean($jsonVuln.IsApprovedForQuarantine)
                    $vuln.SeenInCurrentData = [System.Convert]::ToBoolean($jsonVuln.SeenInCurrentData)

                    $system.Vulnerabilities.Add($vuln)
                }

                $this.Systems.Add($system)
            }

            # Process RegionStates - only load state data, not configuration
            Write-Log -Message "Loading region state data" -Level INFO

            foreach ($regionKey in $jsonObject.RegionStates.PSObject.Properties.Name) {
                # Only process regions that exist in current configuration
                if ($this.RegionStates.ContainsKey($regionKey)) {
                    $regionState = $this.RegionStates[$regionKey]

                    # Load data state properties only
                    if ($jsonObject.RegionStates.$regionKey.LastReportGenerated) {
                        $regionState.LastReportGenerated = [DateTime]::Parse($jsonObject.RegionStates.$regionKey.LastReportGenerated)
                    }

                    # Process Snapshots
                    $regionState.Snapshot.Clear() # No data should exist in Snapshot at this point.  This ensures a clean load.

                    if ($null -ne $jsonObject.RegionStates.$regionKey.Snapshot) {
                        foreach ($jsonPair in $jsonObject.RegionStates.$regionKey.Snapshot) {
                            try {
                                $pair = [VulnDigest]::new(
                                    $jsonPair.SystemName,
                                    $jsonPair.PluginID,
                                    [Enum]::Parse([Severity], $jsonPair.Severity, $true),
                                    [DateTime]::Parse($jsonPair.FirstSeen)
                                )

                                # Set additional properties
                                if ($null -ne $jsonPair.vulnIsQEligible) {
                                    $pair.vulnIsQEligible = [System.Convert]::ToBoolean($jsonPair.vulnIsQEligible)
                                }
                                if ($null -ne $jsonPair.IsApprovedForQuarantine) {
                                    $pair.IsApprovedForQuarantine = [System.Convert]::ToBoolean($jsonPair.IsApprovedForQuarantine)
                                }

                                $regionState.Snapshot.Add($pair)
                            } catch {
                                Write-Log -Message "Error parsing snapshot entry: $($_.Exception.Message)" -Level WARNING
                                continue
                            }
                        }
                    }

                    # Set statistic counters if they exist
                    if ($jsonObject.RegionStates.$regionKey.SystemCount) {
                        $regionState._systemCount = [int]$jsonObject.RegionStates.$regionKey.SystemCount
                    }
                    if ($jsonObject.RegionStates.$regionKey.PluginCount) {
                        $regionState._pluginCount = [int]$jsonObject.RegionStates.$regionKey.PluginCount
                    }
                } else {
                    Write-Log -Message "Region $regionKey found in JSON but not in current configuration" -Level WARNING
                }
            }

            Write-Log -Message "Successfully loaded state data with $($this.Systems.Count) systems" -Level INFO
        } catch {
            $errorMessage = "Error loading from JSON: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            throw $errorMessage
        }
    }

    # ---------------------------------------------------------------------------
    #  ExportExceptions: Converts exception VulnRecord objects to CSV.
    #   - Exports all fields originally defined
    # ---------------------------------------------------------------------------
    [void] ExportExceptions([System.Collections.Generic.List[VulnRecord]]$exceptionRecords) {
        if ($null -eq $exceptionRecords -or $exceptionRecords.Count -eq 0) {
            Write-Log -Message "No exception records available to export." -Level WARNING
            return
        }

        try {
            # Construct CSV file path using ExecutionTimestamp
            $tgtZone = $this.Zone
            $timestamp = $this.ExecutionTimestamp
            $csvPath = Join-Path -Path $this.DataPath -ChildPath "${tgtZone}_Asset_ID_Exceptions_$timestamp.csv"

            Write-Log -Message "Exporting $($exceptionRecords.Count) exception records to $csvPath." -Level INFO

            # Convert each VulnRecord to a PSCustomObject with all original fields preserved
            $exportData = $exceptionRecords | ForEach-Object {
                [PSCustomObject]@{
                    UUID                    = $_.UUID ?? "<null>"
                    HostUUID                = $_.HostUUID ?? "<null>"
                    MACAddress              = $_.MACAddress ?? "<null>"
                    IPAddress               = $_.IPAddress ?? "<null>"
                    DNSName                 = $_.DNSName ?? "<null>"
                    NetBIOSName             = $_.NetBIOSName ?? "<null>"
                    OperatingSystem         = $_.OperatingSystem ?? "<null>"
                    IPs                     = if ($_.IPs) { $_.IPs -join ", " } else { "<null>" }
                    HostUniqueness          = $_.HostUniqueness ?? "<null>"
                    VulnUniqueness          = $_.VulnUniqueness ?? "<null>"
                    VulnUUID                = $_.VulnUUID ?? "<null>"
                    Uniqueness              = $_.Uniqueness ?? "<null>"
                    PluginID                = $_.PluginID ?? "<null>"
                    PluginName              = $_.PluginName ?? "<null>"
                    PluginText              = $_.PluginText ?? "<null>"
                    PluginInfo              = $_.PluginInfo ?? "<null>"
                    Family                  = $_.Family ?? "<null>"
                    Repository              = $_.Repository ?? "<null>"
                    RepositoryID            = $_.RepositoryID ?? "<null>"
                    Version                 = $_.Version ?? "<null>"
                    CheckType               = $_.CheckType ?? "<null>"
                    Severity                = $_.Severity?.ToString() ?? "<null>"
                    Port                    = $_.Port ?? "<null>"
                    Protocol                = $_.Protocol ?? "<null>"
                    Synopsis                = $_.Synopsis ?? "<null>"
                    Description             = $_.Description ?? "<null>"
                    Solution                = $_.Solution ?? "<null>"
                    SeeAlso                 = $_.SeeAlso ?? "<null>"
                    RiskFactor              = $_.RiskFactor ?? "<null>"
                    STIGSeverity            = $_.STIGSeverity ?? "<null>"
                    CPE                     = $_.CPE ?? "<null>"
                    FirstSeen               = if ($_.FirstSeen) { $_.FirstSeen.ToString() } else { "<null>" }
                    LastSeen                = if ($_.LastSeen) { $_.LastSeen.ToString() } else { "<null>" }
                    VulnPubDate             = if ($_.VulnPubDate) { $_.VulnPubDate.ToString() } else { "<null>" }
                    PatchPubDate            = if ($_.PatchPubDate) { $_.PatchPubDate.ToString() } else { "<null>" }
                    PluginPubDate           = if ($_.PluginPubDate) { $_.PluginPubDate.ToString() } else { "<null>" }
                    PluginModDate           = if ($_.PluginModDate) { $_.PluginModDate.ToString() } else { "<null>" }
                    SEOLDate                = if ($_.SEOLDate) { $_.SEOLDate.ToString() } else { "<null>" }
                    HasBeenMitigated        = $_.HasBeenMitigated ?? "<null>"
                    AcceptRisk              = $_.AcceptRisk ?? "<null>"
                    RecastRisk              = $_.RecastRisk ?? "<null>"
                    RecastRiskRuleComment   = $_.RecastRiskRuleComment ?? "<null>"
                    AcceptRiskRuleComment   = $_.AcceptRiskRuleComment ?? "<null>"
                    VPRScore                = $_.VPRScore ?? "<null>"
                    VPRContext              = $_.VPRContext ?? "<null>"
                    BaseScore               = $_.BaseScore ?? "<null>"
                    TemporalScore           = $_.TemporalScore ?? "<null>"
                    CVSSVector              = $_.CVSSVector ?? "<null>"
                    CVSSV3BaseScore         = $_.CVSSV3BaseScore ?? "<null>"
                    CVSSV3TemporalScore     = $_.CVSSV3TemporalScore ?? "<null>"
                    CVSSV3Vector            = $_.CVSSV3Vector ?? "<null>"
                    ACRScore                = $_.ACRScore ?? "<null>"
                    AssetExposureScore      = $_.AssetExposureScore ?? "<null>"
                    InternetExposure        = $_.InternetExposure ?? "<null>"
                    DeviceCapability        = $_.DeviceCapability ?? "<null>"
                    DeviceType              = $_.DeviceType ?? "<null>"
                    CVE                     = $_.CVE ?? "<null>"
                    BID                     = $_.BID ?? "<null>"
                    XREF                    = $_.XREF ?? "<null>"
                    ExploitAvailable        = $_.ExploitAvailable ?? "<null>"
                    ExploitEase             = $_.ExploitEase ?? "<null>"
                    ExploitFrameworks       = $_.ExploitFrameworks ?? "<null>"
                    IsApprovedForQuarantine = $_.IsApprovedForQuarantine ?? "<null>"
                    NoPatchFix              = $_.NoPatchFix ?? "<null>"
                    LifecyclePhase          = if ($null -ne $_.LifecyclePhase) { $_.LifecyclePhase.ToString() } else { "<null>" }
                    AlwaysQuarantine        = $_.AlwaysQuarantine ?? "<null>"
                    NeverQuarantine         = $_.NeverQuarantine ?? "<null>"
                    MaxSysQPerPluginID      = $_.MaxSysQPerPluginID ?? "<null>"
                    ExcludedByMaxPatchAge   = $_.ExcludedByMaxPatchAge ?? "<null>"
                    SeenInCurrentData       = $_.SeenInCurrentData ?? "<null>"
                }
            }

            $exportData | Export-Csv -Path $csvPath -NoTypeInformation

            Write-Log -Message "Successfully exported $($exceptionRecords.Count) exception records to $csvPath." -Level INFO
        } catch {
            $errorMessage = "Failed to export exception records: $($_.Exception.Message)"
            Write-Log -Message $errorMessage -Level ERROR
            throw $errorMessage
        }
    }

}