# File: .\modules\DataModels\Vulnerability\VulnRecord.ps1

<#
.SYNOPSIS
    Represents a vulnerability record from Tenable.sc
.DESCRIPTION
    Provides a structured representation of vulnerability data including:
    - System identification information
    - Vulnerability details and scoring
    - Temporal information (dates, states)
    - Processing flags and states
.NOTES
    Uses Convert-SpecializedDateTime from QM4CoreTools for date handling
#>
class VulnRecord {
    # No changes to properties - these match Tenable.sc data structure
    # System Identifiers
    [string]$UUID
    [string]$HostUUID
    [string]$MACAddress
    [string]$IPAddress
    [string]$DNSName
    [string]$NetBIOSName
    [string]$OperatingSystem
    [string[]]$IPs
    [string]$HostUniqueness
    [string]$VulnUniqueness
    [string]$VulnUUID
    [string]$Uniqueness

    # Plugin Information
    [string]$PluginID
    [string]$PluginName
    [string]$PluginText
    [string]$PluginInfo
    [string]$Family
    [string]$Repository
    [string]$RepositoryID
    [string]$Version
    [string]$CheckType

    # Vulnerability Details
    [Severity]$Severity
    [string]$Port
    [string]$Protocol
    [string]$Synopsis
    [string]$Description
    [string]$Solution
    [string]$SeeAlso
    [string]$RiskFactor
    [string]$STIGSeverity
    [string]$CPE

    # Dates
    [Nullable[DateTime]]$FirstSeen
    [int]$AgeInDays
    [Nullable[DateTime]]$LastSeen
    [Nullable[DateTime]]$VulnPubDate
    [Nullable[DateTime]]$PatchPubDate
    [Nullable[DateTime]]$PluginPubDate
    [Nullable[DateTime]]$PluginModDate
    [Nullable[DateTime]]$SEOLDate

    # Risk and Mitigation Status
    [bool]$HasBeenMitigated
    [bool]$AcceptRisk
    [bool]$RecastRisk
    [string]$RecastRiskRuleComment
    [string]$AcceptRiskRuleComment

    # Scoring
    [double]$VPRScore
    [string]$VPRContext
    [double]$BaseScore
    [double]$TemporalScore
    [string]$CVSSVector
    [double]$CVSSV3BaseScore
    [double]$CVSSV3TemporalScore
    [string]$CVSSV3Vector
    [double]$ACRScore
    [double]$AssetExposureScore
    [string]$InternetExposure
    [string]$DeviceCapability
    [string]$DeviceType

    # References
    [string]$CVE
    [string]$BID
    [string]$XREF

    # Exploit Information
    [bool]$ExploitAvailable
    [string]$ExploitEase
    [string]$ExploitFrameworks

    # VulnRecord Logic Flags
    [Nullable[bool]]$NoPatchFix                     # Indicates if a patch is available
    [Nullable[VulnLifecyclePhase]]$LifecyclePhase   # Resolved, Quarantined, etc.
    [Nullable[bool]]$AlwaysQuarantine               # Indicates if this vulnerability should always be quarantined
    [Nullable[bool]]$NeverQuarantine                # Indicates if this vulnerability should never be quarantined
    [Nullable[bool]]$MaxSysQPerPluginID             # Indicates if this vulnerability is excluded by MaxSysQPerPluginID
    [Nullable[bool]]$ExcludedByMaxPatchAge          # Indicates if this vulnerability is excluded by MaxPatchAge

    # Processing Flags
    [bool]$SeenInCurrentData                        # Tracks if this vulnerability was seen in the current data import
    [bool]$vulnIsQEligible = $false                 # Tracks vulnerability quarantine eligibility; defaults to $false
    [bool]$IsApprovedForQuarantine = $false         # Tracks if this vulnerability is approved for quarantine

    # Kept identifier normalization methods - these provide consistent formatting
    static [string] NormalizeValue([object]$value) {
        if (-not [string]::IsNullOrEmpty($value) -and $value -is [string]) {
            return $value.Trim().ToLower()
        }
        return $null
    }

    static [string] ConvertNetBIOSNameSL([string]$value) {
        if (-not [string]::IsNullOrEmpty($value)) {
            $hostname = $value -split '\\' | Select-Object -Last 1
            return [VulnRecord]::NormalizeValue($hostname)
        }
        return $null
    }

    # Update the InitializeFromTenableData method to use ConfigurationProvider

    static [VulnRecord] InitializeFromTenableData([PSCustomObject]$tenableData, [ConfigurationProvider]$configProvider) {
        try {
            # Parse FirstSeen date and calculate the age in days
            $firstSeenDate = Convert-SpecializedDateTime -DateString $tenableData.firstSeen -Source "Tenable"
            if ($null -eq $firstSeenDate) {
                Write-Log -Message "Invalid FirstSeen date for Plugin $($tenableData.pluginID)"
                return $null
            }
            $ageInDaysunix = ([int][double]::Parse((Get-Date).ToUniversalTime().Subtract((Get-Date "1970-01-01 00:00:00")).TotalSeconds)) - $tenableData.firstSeen
            $Abs_age_in_days = [math]::Floor([TimeSpan]::FromSeconds($ageInDaysunix).TotalDays)
            if ($null -eq $Abs_age_in_days) {
                Write-Log -Message "Abs_age_in_days is null or empty for $($tenableData.dnsName). Returning null..." -Level INFO
                return $null
            } elseif ($Abs_age_in_days -eq '-1') {
                Write-Log -Message "Abs_age_in_days is '-1' (indicating no date provided) for $($tenableData.dnsName).. Returning null..." -Level IFNO
                return $null
            }
            #$ageInDays = (Get-Date) - $firstSeenDate
            #$ageInDays = [math]::Round($ageInDays.TotalDays)

            # Normalize severity
            $defaultSeverityValues = @{
                "name"  = "Unknown"
                "level" = 0
            }
            $severityHashTable = [VulnRecord]::ParseToHashtable($tenableData.severity, $defaultSeverityValues)
            $severityName = $severityHashTable['name']

            # Get PreMin threshold from configuration
            $preMinValue = $configProvider.QParams.Quarantine.Severity[$severityName].PreMin

            Write-Log -Message "Severity $severityName requires $preMinValue days. Plugin $($tenableData.pluginID) has age $Abs_age_in_days days." -Level DEBUG

            # Skip if vulnerability age is less than PreMin threshold
            if ($Abs_age_in_days -lt $preMinValue) {
                Write-Log -Message "Skipping vulnerability for Plugin $($tenableData.pluginID) due to insufficient age." -Level DEBUG
                return $null
            }

            # Parse keyDrivers if it is a JSON string
            # Define default values for keyDrivers
            $defaultKeyDrivers = @{
                "internet exposure" = ""
                "device capability" = ""
                "device type"       = ""
            }

            # Parse keyDrivers with defaults
            $keyDrivers = [VulnRecord]::ParseToHashtable($tenableData.keyDrivers, $defaultKeyDrivers)

            # Initialize and populate VulnRecord
            $vulnRecord = [VulnRecord]::new()

            # System Identifiers - normalized for consistency
            $vulnRecord.UUID = [VulnRecord]::NormalizeValue($tenableData.uuid)
            $vulnRecord.HostUUID = [VulnRecord]::NormalizeValue($tenableData.hostUUID)
            $vulnRecord.MACAddress = [VulnRecord]::NormalizeValue($tenableData.macAddress)
            $vulnRecord.IPAddress = [VulnRecord]::NormalizeValue($tenableData.ip)
            $vulnRecord.DNSName = [VulnRecord]::NormalizeValue($tenableData.dnsName)
            $vulnRecord.NetBIOSName = [VulnRecord]::ConvertNetBIOSNameSL($tenableData.netbiosName)
            $vulnRecord.OperatingSystem = $tenableData.operatingSystem
            $vulnRecord.IPs = $tenableData.ips
            $vulnRecord.HostUniqueness = $tenableData.hostUniqueness
            $vulnRecord.VulnUniqueness = $tenableData.vulnUniqueness
            $vulnRecord.VulnUUID = $tenableData.vulnUUID
            $vulnRecord.AgeInDays = $Abs_age_in_days
            $vulnRecord.Uniqueness = $tenableData.uniqueness

            # Direct property assignments - Tenable.sc provides validated data
            $vulnRecord.PluginID = $tenableData.pluginID
            $vulnRecord.PluginName = $tenableData.pluginName
            $vulnRecord.PluginText = $tenableData.pluginText
            $vulnRecord.PluginInfo = $tenableData.pluginInfo
            $vulnRecord.Family = $tenableData.family
            $vulnRecord.Repository = $tenableData.repository.name
            $vulnRecord.RepositoryID = $tenableData.repository.id
            $vulnRecord.Version = $tenableData.version
            $vulnRecord.CheckType = $tenableData.checkType

            # Parse severity - maintain enum validation
            $vulnRecord.Severity = [Enum]::Parse([Severity], $severityName, $true)
            $vulnRecord.Port = $tenableData.port
            $vulnRecord.Protocol = $tenableData.protocol
            $vulnRecord.Synopsis = $tenableData.synopsis
            $vulnRecord.Description = $tenableData.description
            $vulnRecord.Solution = $tenableData.solution
            $vulnRecord.SeeAlso = $tenableData.seeAlso
            $vulnRecord.RiskFactor = $tenableData.riskFactor
            $vulnRecord.STIGSeverity = $tenableData.stigSeverity
            $vulnRecord.CPE = $tenableData.cpe

            # Date handling through Convert-SpecializedDateTime
            $vulnRecord.FirstSeen = Convert-SpecializedDateTime -DateString $tenableData.firstSeen -Source "Tenable"
            $vulnRecord.LastSeen = Convert-SpecializedDateTime -DateString $tenableData.lastSeen -Source "Tenable"
            $vulnRecord.VulnPubDate = Convert-SpecializedDateTime -DateString $tenableData.vulnPubDate -Source "Tenable"
            $vulnRecord.PatchPubDate = Convert-SpecializedDateTime -DateString $tenableData.patchPubDate -Source "Tenable"
            $vulnRecord.PluginPubDate = Convert-SpecializedDateTime -DateString $tenableData.pluginPubDate -Source "Tenable"
            $vulnRecord.PluginModDate = Convert-SpecializedDateTime -DateString $tenableData.pluginModDate -Source "Tenable"
            $vulnRecord.SEOLDate = Convert-SpecializedDateTime -DateString $tenableData.seolDate -Source "Tenable"

            # Direct assignments for remaining properties
            $vulnRecord.HasBeenMitigated = $tenableData.hasBeenMitigated
            $vulnRecord.AcceptRisk = $tenableData.acceptRisk
            $vulnRecord.RecastRisk = $tenableData.recastRisk
            $vulnRecord.RecastRiskRuleComment = $tenableData.recastRiskRuleComment
            $vulnRecord.AcceptRiskRuleComment = $tenableData.acceptRiskRuleComment

            $vulnRecord.VPRScore = $tenableData.vprScore
            $vulnRecord.VPRContext = $tenableData.vprContext
            $vulnRecord.BaseScore = $tenableData.baseScore
            $vulnRecord.TemporalScore = $tenableData.temporalScore
            $vulnRecord.CVSSVector = $tenableData.cvssVector
            $vulnRecord.CVSSV3BaseScore = $tenableData.cvssV3BaseScore
            $vulnRecord.CVSSV3TemporalScore = $tenableData.cvssV3TemporalScore
            $vulnRecord.CVSSV3Vector = $tenableData.cvssV3Vector
            $vulnRecord.ACRScore = $tenableData.acrScore
            $vulnRecord.AssetExposureScore = $tenableData.assetExposureScore
            $vulnRecord.InternetExposure = $keyDrivers["internet exposure"]
            $vulnRecord.DeviceCapability = $keyDrivers["device capability"]
            $vulnRecord.DeviceType = $keyDrivers["device type"]

            $vulnRecord.CVE = $tenableData.cve
            $vulnRecord.BID = $tenableData.bid
            $vulnRecord.XREF = $tenableData.xref

            $vulnRecord.ExploitAvailable = $tenableData.exploitAvailable
            $vulnRecord.ExploitEase = $tenableData.exploitEase
            $vulnRecord.ExploitFrameworks = $tenableData.exploitFrameworks

            # Initialize processing flags
            $vulnRecord.SeenInCurrentData = $true
            $vulnRecord.IsApprovedForQuarantine = $false
            $vulnRecord.NoPatchFix = if ($null -eq $vulnRecord.PatchPubDate) { $true } else { $null }

            # Get the severity config values
            $quarantineThreshold = $configProvider.QParams.Quarantine.Severity[$severityName].Quarantine
            $poamThreshold = $configProvider.QParams.Quarantine.Severity[$severityName].Poam

            # PluginText exceeds length
            if ($vulnRecord.PluginText.length -gt 1000){
                $vulnRecord.PluginText = "PluginText exceeded maximum character limit"
            }


            # Determine and set LifecyclePhase based on age and thresholds
            if ($Abs_age_in_days -ge $poamThreshold) {
                $vulnRecord.LifecyclePhase = [VulnLifecyclePhase]::POAM
                Write-Log -Message "Setting LifecyclePhase to POAM for Plugin $($vulnRecord.PluginID) (age $Abs_age_in_days days -ge POAM threshold $poamThreshold days)" -Level DEBUG
            } elseif ($Abs_age_in_days -ge $quarantineThreshold) {
                $vulnRecord.LifecyclePhase = [VulnLifecyclePhase]::Quarantine
                Write-Log -Message "Setting LifecyclePhase to Quarantine for Plugin $($vulnRecord.PluginID) (age $Abs_age_in_days days -ge Quarantine threshold $quarantineThreshold days)" -Level DEBUG
            } elseif ($Abs_age_in_days -ge $preMinValue) {
                $vulnRecord.LifecyclePhase = [VulnLifecyclePhase]::PreQuarantine
                Write-Log -Message "Setting LifecyclePhase to PreQuarantine for Plugin $($vulnRecord.PluginID) (age $Abs_age_in_days days -ge PreMin threshold $preMinValue days)" -Level DEBUG
            } else {
                # This shouldn't happen because we already filtered by PreMin,
                # but set it to Error just to be safe
                $vulnRecord.LifecyclePhase = [VulnLifecyclePhase]::Error
                Write-Log -Message "Setting LifecyclePhase to Error for Plugin $($vulnRecord.PluginID) (unexpected age $Abs_age_in_days days)" -Level WARNING
            }

            Write-Log -Message "`n`nSuccessfully created VulnRecord from Tenable data for Plugin $($tenableData.pluginID)`n" -Level DEBUG
            return $vulnRecord
        } catch {
            Write-Log -Message "Error creating VulnRecord from Tenable data: $($_.Exception.Message)"
            throw # Maintain throw as this indicates a serious issue with Tenable data
        }
    }


    # In VulnRecord.ps1
    [void] EvaluateConfigurationFlags([ConfigurationProvider]$ConfigProvider) {
        try {
            # Evaluate NeverQuarantine plugins
            $this.NeverQuarantine = $false  # Default state
            if ($ConfigProvider.QParams.Quarantine.PluginIDs.NeverQ) {
                $neverPlugins = $ConfigProvider.QParams.Quarantine.PluginIDs.NeverQ -split '\s*,\s*'
                if ($neverPlugins -contains $this.PluginID) {
                    $this.NeverQuarantine = $true
                    Write-Log -Message "VulnRecord PluginID '$($this.PluginID)' marked as NeverQuarantine based on configuration." -Level DEBUG
                }
            }

            # Evaluate AlwaysQuarantine plugins
            $this.AlwaysQuarantine = $false  # Default state
            if ($ConfigProvider.QParams.Quarantine.PluginIDs.AlwaysQ) {
                $alwaysPlugins = $ConfigProvider.QParams.Quarantine.PluginIDs.AlwaysQ -split '\s*,\s*'
                if ($alwaysPlugins -contains $this.PluginID) {
                    $this.AlwaysQuarantine = $true
                    Write-Log -Message "VulnRecord PluginID '$($this.PluginID)' marked as AlwaysQuarantine based on configuration." -Level DEBUG
                }
            }

            # Evaluate maximum patch age: if a patch publication date exists,
            # and the age (in days) is greater than the maximum allowed.
            $maxPatchAge = 0
            if ($ConfigProvider.QParams.Quarantine.MaxPatchAge) {
                $maxPatchAge = [int]$ConfigProvider.QParams.Quarantine.MaxPatchAge
            }
            if ($this.PatchPubDate -and $maxPatchAge -gt 0) {
                $age = (New-TimeSpan -Start $this.PatchPubDate -End (Get-Date)).Days
                if ($age -gt $maxPatchAge) {
                    $this.ExcludedByMaxPatchAge = $true
                    Write-Log -Message "VulnRecord PluginID '$($this.PluginID)' excluded by MaxPatchAge ($age days > $maxPatchAge days)." -Level DEBUG
                } else {
                    $this.ExcludedByMaxPatchAge = $false
                }
            } else {
                $this.ExcludedByMaxPatchAge = $false
            }

            Write-Log -Message ("VulnRecord PluginID '$($this.PluginID)' configuration flags evaluated:" +
                " AlwaysQuarantine=$($this.AlwaysQuarantine), NeverQuarantine=$($this.NeverQuarantine)," +
                " ExcludedByMaxPatchAge=$($this.ExcludedByMaxPatchAge)") -Level DEBUG
        } catch {
            Write-Log -Message "Error evaluating configuration flags for PluginID '$($this.PluginID)': $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    # ---------------------------------------------------------------------
    # Convert a PSCustomObject (and nested PSCustomObjects) into a hashtable
    # ---------------------------------------------------------------------
    static [hashtable] ConvertPSCustomObjectToHashtable([PSCustomObject] $inputObject) {
        $h = @{}

        foreach ($thing in $inputObject.PSObject.Properties) {
            $h[$thing.Name] = $thing.Value

            # If the property value is another PSCustomObject, convert recursively
            if ($h[$thing.Name] -is [PSCustomObject]) {
                $h[$thing.Name] = [VulnRecord]::ConvertPSCustomObjectToHashtable($h[$thing.Name])
            }
            # If the property value is an array, and any element is a PSCustomObject,
            # convert each element that is a PSCustomObject
            elseif ($h[$thing.Name] -is [System.Object[]]) {
                $h[$thing.Name] = $h[$thing.Name] | ForEach-Object {
                    if ($_ -is [PSCustomObject]) {
                        [VulnRecord]::ConvertPSCustomObjectToHashtable($_)
                    } else {
                        $_
                    }
                }
            }
        }

        return $h
    }

    # ---------------------------------------------------------------------
    # Parse a variety of inputs (hashtable, PSCustomObject, JSON string,
    # or stringified hashtable) into a pure hashtable, with optional defaults
    # ---------------------------------------------------------------------
    static [hashtable] ParseToHashtable([object] $inputData, [hashtable] $defaultValues = @{}) {
        # We'll store the final hashtable in $result
        $result = @{}

        if ($inputData -is [hashtable]) {
            # Already a hashtable
            $result = $inputData
        } elseif ($inputData -is [PSCustomObject]) {
            # Convert PSCustomObject to a hashtable
            $result = [VulnRecord]::ConvertPSCustomObjectToHashtable($inputData)
        } elseif ($inputData -is [string]) {
            $trimmed = $inputData.Trim()

            # Check if this is JSON or stringified hashtable
            if ($trimmed.StartsWith('{') -and $trimmed.EndsWith('}')) {
                # Attempt JSON parse
                try {
                    $parsedJson = $trimmed | ConvertFrom-Json
                    # Convert the resulting PSCustomObjectto a hashtable
                    if ($parsedJson -is [PSCustomObject]) {
                        $result = [VulnRecord]::ConvertPSCustomObjectToHashtable($parsedJson)
                    } elseif ($parsedJson -is [System.Object[]]) {
                        # If the JSON root is an array, convert each item if needed
                        $arrayHash = New-Object System.Collections.ArrayList
                        foreach ($item in $parsedJson) {
                            if ($item -is [PSCustomObject]) {
                                $arrayHash.Add([VulnRecord]::ConvertPSCustomObjectToHashtable($item)) | Out-Null
                            } else {
                                $arrayHash.Add($item) | Out-Null
                            }
                        }
                        # You may decide how you want to handle an array root—often you might return $arrayHash
                        # or store it under a specific key. We'll just store it under "Items" here as an example:
                        $result = @{
                            "Items" = $arrayHash
                        }
                    } else {
                        # It's neither a PSCustomObject nor an array of PSCustomObjects
                        # If it's, say, a scalar or dictionary-like object, handle as needed
                        $result = $parsedJson
                    }
                } catch {
                    Write-Log -Message "Failed to parse JSON string: $inputData. Error: $($_.Exception.Message)"
                    return $defaultValues
                }
            } elseif ($trimmed.StartsWith('@{') -and $trimmed.EndsWith('}')) {
                # Attempt to parse as a stringified hashtable
                try {
                    $result = @{}
                    foreach ($match in [regex]::Matches($trimmed, '\s*(?<key>\w+)\s*=\s*(?<value>[^;}]*)[;}]')) {
                        $result[$match.Groups['key'].Value] = $match.Groups['value'].Value
                    }
                } catch {
                    Write-Log -Message "Failed to parse stringified hashtable: $inputData. Error: $($_.Exception.Message)"
                    return $defaultValues
                }
            } else {
                # Not recognized as JSON or stringified hashtable
                Write-Log -Message "Unrecognized string format for parsing: $inputData"
                return $defaultValues
            }
        } else {
            # Not a string, hashtable, or PSCustomObject
            Write-Log -Message "Unsupported input type for parsing: $($inputData.GetType())"
            return $defaultValues
        }

        # If $result is still a PSCustomObject or an array, convert it again as a final safeguard
        if ($result -is [PSCustomObject]) {
            $result = [VulnRecord]::ConvertPSCustomObjectToHashtable($result)
        }

        # If you expect an array result from JSON input, handle it carefully here.
        # For simplicity, we assume we want a hashtable, but arrays can exist from JSON.

        # Finally, apply default values
        foreach ($key in $defaultValues.Keys) {
            if (-not $result.ContainsKey($key) -or [string]::IsNullOrEmpty($result[$key])) {
                $result[$key] = $defaultValues[$key]
            }
        }

        return $result
    }


}