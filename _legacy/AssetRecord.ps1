# File: .\modules\DataModels\Asset\AssetRecord.ps1

<#
.SYNOPSIS
    Represents a system asset in the ARMOR III Quarantine Management System.
.DESCRIPTION
    Maintains system asset data including:
    - System identification information
    - Active Directory properties and state
    - Quarantine eligibility and status
    - Associated vulnerabilities
.NOTES
    Core class for tracking systems and their vulnerability states.
    Uses Convert-SpecializedDateTime from QM4CoreTools for date handling.
#>
class AssetRecord {
    # System Identifiers - matching VulnRecord property names for consistency
    [string]$Name           
    [string]$UUID
    [string]$HostUUID
    [string]$MACAddress
    [string]$IPAddress
    [string]$DNSName
    [string]$NetBIOSName
    [string]$OperatingSystem
    #[string]$ORG_Code       # Three-character organizational code 

    # Properties from AD Data
    [string]$ADDNSHostName
    [string]$ADSamAccountName
    [string]$ADDistinguishedName
    [Nullable[bool]]$ADEnabled
    [string]$ADOperatingSystem
    [string]$ADOperatingSystemVersion
    [Nullable[DateTime]]$ADCreationDate
    [Nullable[DateTime]]$ADModifiedDate
    [Nullable[DateTime]]$ADLastLogonDate
    [string[]]$ADMemberOf
    [Nullable[DateTime]]$ADLastUpdateDate

    # Properties determined from AD Data
    [Nullable[bool]]$NotInAD
    [Nullable[bool]]$IsServer
    [Nullable[bool]]$IsWorkstation
    [string]$VIPMatchResult
    [bool]$isOnline = $false


    # Quarantine Status Properties

    # Rename for clarity - Tracks if system is eligible for quarantine
    [bool]$assetIsQEligible = $false    # Tracks asset quarantine eligibility; renamed from IsQEligible
    [Nullable[bool]]$IsExcluded = $false
    [Nullable[bool]]$InSnapshot = $false
    [Nullable[bool]]$IsExcludedVIP
    [Nullable[bool]]$IsExcludedAge
    [Nullable[bool]]$IsQuarantined
    [Nullable[bool]]$IsPreQuarantined ##Added for PreQuarantine
    [Nullable[bool]]$IsPreQReleased ##Added for PreQuarantine
    [Nullable[bool]]$IsReleased
    [Nullable[DateTime]]$LastQuarantineDate
    [Nullable[DateTime]]$LastReleaseDate
    [int]$MinSystemAge
    # Groups that are considered VIP for exclusion purposes
    [string[]]$VIPGroups
    [System.Collections.Generic.HashSet[string]]$ExclusionResult

    # Associated vulnerabilities collection
    [System.Collections.Generic.List[VulnRecord]]$Vulnerabilities

    # Constructor - initializes collection
    AssetRecord() {
        $this.Vulnerabilities = [System.Collections.Generic.List[VulnRecord]]::new()
        $this.ExclusionResult = [System.Collections.Generic.HashSet[string]]::new()
    }

    # Maintained normalization helpers for consistency
    static [string] NormalizeValue([object]$value) {
        if (-not [string]::IsNullOrEmpty($value) -and $value -is [string]) {
            return $value.Trim().ToLower()
        }
        return $null
    }

    static [string] ConvertNetBIOSNameSL([string]$value) {
        if (-not [string]::IsNullOrEmpty($value)) {
            $hostname = $value -split '\\' | Select-Object -Last 1
            return [AssetRecord]::NormalizeValue($hostname)
        }
        return $null
    }

    static [string] ConvertDNSNameSL([string]$value) {
        if (-not [string]::IsNullOrEmpty($value)) {
            $hostname = $value -split '\.' | Select-Object -First 1
            return [AssetRecord]::NormalizeValue($hostname)
        }
        return $null
    }
<#
    static [string] ExtractOrgCode([string]$hostname) { ################ORG CODE METHOD
        if ($hostname -match '^[A-Z]{4}([A-Z0-9]{3})') {
            return $matches[1].ToUpper()  # Org codes are typically uppercase
        }
        return $null
    }
#>
    # Factory method - simplified but maintains critical initialization
    static [AssetRecord] InitializeFromVulnRecord([VulnRecord]$vulnRecord) {
        try {
            $assetRecord = [AssetRecord]::new()

            # System Identifiers - normalized for consistency
            $assetRecord.UUID = [AssetRecord]::NormalizeValue($vulnRecord.UUID)
            $assetRecord.HostUUID = [AssetRecord]::NormalizeValue($vulnRecord.HostUUID)
            $assetRecord.MACAddress = [AssetRecord]::NormalizeValue($vulnRecord.MACAddress)
            $assetRecord.IPAddress = [AssetRecord]::NormalizeValue($vulnRecord.IPAddress)
            $assetRecord.DNSName = [AssetRecord]::NormalizeValue($vulnRecord.DNSName)
            $assetRecord.NetBIOSName = [AssetRecord]::NormalizeValue($vulnRecord.NetBIOSName)
            $assetRecord.OperatingSystem = [AssetRecord]::NormalizeValue($vulnRecord.OperatingSystem)
            #$assetRecord.AgeInDays = [AssetRecord]::NormalizeValue($vulnRecord.AgeInDays)

            #  Name property with fallback logic
            if (-not [string]::IsNullOrEmpty($vulnRecord.DNSName)) {
                $assetRecord.Name = [AssetRecord]::ConvertDNSNameSL($vulnRecord.DNSName)
            } elseif (-not [string]::IsNullOrEmpty($vulnRecord.NetBIOSName)) {
                $assetRecord.Name = [AssetRecord]::ConvertNetBIOSNameSL($vulnRecord.NetBIOSName)
            }
            $assetRecord.InSnapshot = $False
<#
            if (-not [string]::IsNullOrEmpty($assetRecord.Name)) { ################ORG CODE METHOD
                $assetRecord.ORG_Code = [AssetRecord]::ExtractOrgCode($assetRecord.Name)

                if ([string]::IsNullOrEmpty($assetRecord.ORG_Code)) {
                    Write-Log -Message "Could not extract ORG_Code from hostname: $($assetRecord.Name)" -Level WARNING
                } else {
                    Write-Log -Message "Extracted ORG_Code: $($assetRecord.ORG_Code) from hostname: $($assetRecord.Name)" -Level DEBUG
                }
            }
#>
            # Validate that we have a valid system name - required for AD operations
            if ([string]::IsNullOrEmpty($assetRecord.Name)) {
                # Only include non-empty identifiers in the log
                $identifiers = @()
                if (-not [string]::IsNullOrEmpty($vulnRecord.IPAddress)) {
                    $identifiers += "IP: $($vulnRecord.IPAddress)"
                }
                if (-not [string]::IsNullOrEmpty($vulnRecord.OperatingSystem)) {
                    $identifiers += "OS: $($vulnRecord.OperatingSystem)"
                }
                if (-not [string]::IsNullOrEmpty($vulnRecord.PluginID)) {
                    $identifiers += "PluginID: $($vulnRecord.PluginID)"
                }

                Write-Log -Message "Cannot create AssetRecord: No valid system name available. $($identifiers -join ', ')" -Level WARNING

                # Return null instead of throwing
                return $null
            }

            # Initialize vulnerability collection and add the current vulnerability
            $assetRecord.Vulnerabilities.Add($vulnRecord)

            Write-Log -Message "Successfully created AssetRecord from VulnRecord. Name: $($assetRecord.Name)" -Level DEBUG
            return $assetRecord
        } catch {
            Write-Log -Message "Error creating AssetRecord from VulnRecord: $($_.Exception.Message)" -Level ERROR
            throw # Maintain throw for genuine errors
        }
    }

    # Add new vulnerability directly - no update logic needed
    [void] AddVulnerability([VulnRecord]$vulnRecord, [string]$matchBasis = "") {
        try {
            # Detect identifier discrepancies but do not update them
            $discrepancies = [System.Collections.Generic.List[string]]::new()

            if (-not [string]::IsNullOrEmpty($vulnRecord.DNSName) -and
                $vulnRecord.DNSName -ne $this.DNSName) {
                $discrepancies.Add("DNSName in asset: '$($this.DNSName)', in vulnerability: '$($vulnRecord.DNSName)'")
            }

            if (-not [string]::IsNullOrEmpty($vulnRecord.NetBIOSName) -and
                $vulnRecord.NetBIOSName -ne $this.NetBIOSName) {
                $discrepancies.Add("NetBIOSName in asset: '$($this.NetBIOSName)', in vulnerability: '$($vulnRecord.NetBIOSName)'")
            }

            if (-not [string]::IsNullOrEmpty($vulnRecord.IPAddress) -and
                $vulnRecord.IPAddress -ne $this.IPAddress) {
                $discrepancies.Add("IPAddress in asset: '$($this.IPAddress)', in vulnerability: '$($vulnRecord.IPAddress)'")
            }

            # Log identifier discrepancies if any detected, including match basis
            if ($discrepancies.Count -gt 0) {
                $matchInfo = ""
                if (-not [string]::IsNullOrEmpty(${matchBasis})) {
                    $matchInfo = " (Match basis: ${matchBasis})"
                }

                # Create a formatted message with each discrepancy on a new line
                $message = "Identifier discrepancies noted for asset $($this.Name):`n${matchInfo}`n"
                foreach ($discrepancy in $discrepancies) {
                    $message += "  - $discrepancy`n"
                }

                # Log with proper formatting
                Write-Log -Message $message -Level DEBUG
            }

            # Add the vulnerability without updating identifiers
            $this.Vulnerabilities.Add($vulnRecord)

            Write-Log -Message "Added vulnerability (Plugin:$($vulnRecord.PluginID)) to asset $($this.Name)`n" -Level DEBUG
        } catch {
            Write-Log -Message "Error adding vulnerability to asset $($this.Name): $($_.Exception.Message)`n" -Level ERROR
            throw
        }
    }


    [void] EnrichFromAD([psobject]$ADComputer, [ConfigurationProvider]$ConfigProvider) {
        try {
            Write-Log -Message "Enriching asset '$($this.Name)' using AD data from '$($ADComputer.Name)'." -Level DEBUG

            # Store MinSystemAge value once at the beginning of the method
            $this.MinSystemAge = $ConfigProvider.GetMinSystemAge()

            # Basic AD property mapping with null checks
            if ($ADComputer.DNSHostName) {
                $this.ADDNSHostName = $ADComputer.DNSHostName
            }
            if ($ADComputer.SamAccountName) {
                $this.ADSamAccountName = $ADComputer.SamAccountName
            }
            if ($ADComputer.DistinguishedName) {
                $this.ADDistinguishedName = $ADComputer.DistinguishedName
            }
            if ($null -ne $ADComputer.Enabled) {
                $this.ADEnabled = $ADComputer.Enabled
            }
            if ($ADComputer.OperatingSystem) {
                $this.ADOperatingSystem = $ADComputer.OperatingSystem
            }
            if ($ADComputer.OperatingSystemVersion) {
                $this.ADOperatingSystemVersion = $ADComputer.OperatingSystemVersion
            }

            # Critical Dates with null checks
            if ($ADComputer.Created) {
                $this.ADCreationDate = $ADComputer.Created
            }
            if ($ADComputer.Modified) {
                $this.ADModifiedDate = $ADComputer.Modified
            }
            if ($ADComputer.LastLogonDate) {
                $this.ADLastLogonDate = $ADComputer.LastLogonDate
            }

            # Process group memberships with null check
            if ($ADComputer.MemberOf) {
                $this.ADMemberOf = $ADComputer.MemberOf | ForEach-Object {
                ($_ -split ',')[0] -replace '^CN=', ''
                }


            # Check if any element in ADMemberOf matches either pattern
                $quarantineMatched = $false
                $prequarantineMatched = $false
                foreach ($group in $this.ADMemberOf) {
                    if ($group -like "???_Quarantined_*_Systems") {
                        $quarantineMatched = $true
                    }
                    if ($group -like "???_Pre_Quarantined_Systems") {
                        $prequarantineMatched = $true
                    }
                    if ($quarantineMatched -and $prequarantineMatched) {
                        break
                    }
                }

                $this.IsQuarantined = $quarantineMatched
                $this.IsPreQuarantined = $prequarantineMatched

            }
            
            $this.ADLastUpdateDate = Get-Date

            # Determine OS classification - CORRECTED to use -imatch for PowerShell best practice
            if ($this.ADOperatingSystem) {
                if ($this.ADOperatingSystem -imatch 'server|Red Hat') {
                    $this.IsServer = $true
                    $this.IsWorkstation = $false
                } else {
                    $this.IsWorkstation = $true
                    $this.IsServer = $false
                }
                Write-Log -Message "Asset '$($this.Name)' OS: '$($this.ADOperatingSystem)'; IsServer=$($this.IsServer), IsWorkstation=$($this.IsWorkstation)." -Level DEBUG
            } else {
                Write-Log -Message "Asset '$($this.Name)' lacks OS data; skipping classification." -Level WARNING
            }

            # Age exclusion: flag asset if AD creation date is younger than the threshold.
            if ($this.ADCreationDate) {
                $ageDays = (New-TimeSpan -Start $this.ADCreationDate -End (Get-Date)).Days
                # Use the stored MinSystemAge property instead of calling the method again
                if ($ageDays -lt $this.MinSystemAge) {
                    $this.IsExcludedAge = $true
                    $this.IsExcluded = $true
                    Write-Log -Message "Asset '$($this.Name)' excluded by age ($ageDays days < $($this.MinSystemAge) days)." -Level DEBUG
                } else {
                    $this.IsExcludedAge = $false
                    $this.IsExcluded = $false
                }
            } else {
                $this.IsExcludedAge = $false
                $this.IsExcluded = $false
                Write-Log -Message "Asset '$($this.Name)' lacks AD creation date; skipping age exclusion." -Level WARNING
            }

            Write-Log -Message "Completed AD enrichment for asset '$($this.Name)'." -Level DEBUG
        } catch {
            Write-Log -Message "Error enriching asset '$($this.Name)' from AD data: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    [void] EvaluateAssetFlags([ConfigurationProvider]$ConfigProvider) {
        try {
            Write-Log -Message "Evaluating asset flags for '$($this.Name)'." -Level DEBUG

            # VIP exclusion: asset is excluded if any ADMemberOf matches a VIP group.
            $this.IsExcludedVIP = $false
            $this.IsExcluded = $false
            $this.VIPGroups = $ConfigProvider.GetVIPGroups()   # FIX: assign to $this.VIPGroups instead of a local variable
            if ($this.VIPGroups.Count -gt 0 -and $this.ADMemberOf) {
                foreach ($vip in $this.VIPGroups) {
                    if ($this.ADMemberOf -contains $vip) {
                        $this.IsExcludedVIP = $true
                        $this.IsExcluded = $true
                        break
                    }
                }
            }

            # Age exclusion: compare AD creation date to minimum system age.
            if ($this.ADCreationDate) {
                $ageDays = (New-TimeSpan -Start $this.ADCreationDate -End (Get-Date)).Days
                if ($ageDays -lt $ConfigProvider.GetMinSystemAge()) {
                    $this.IsExcludedAge = $true
                    $this.IsExcluded = $true
                } else {
                    $this.IsExcludedAge = $false
                    $this.IsExcluded = $false
                }
            } else {
                $this.IsExcludedAge = $false
                $this.IsExcluded = $false
            }

            Write-Log -Message "Asset '$($this.Name)' evaluation complete: IsExcludedVIP=$($this.IsExcludedVIP), IsExcludedAge=$($this.IsExcludedAge)." -Level DEBUG
        } catch {
            Write-Log -Message "Error evaluating asset flags for '$($this.Name)': $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    [void] EvaluateVIPStatus([ConfigurationProvider]$configProvider, [ADService]$adService) {
        try {
            Write-Log -Message "Evaluating VIP status for asset '$($this.Name)'" -Level DEBUG

            $this.IsExcludedVIP = $false
            $this.IsExcluded = $false

            # Lazy initialization of VIP groups - only get them if not already set
            # This avoids repeatedly fetching the same configuration
            if ($null -eq $this.VIPGroups -or $this.VIPGroups.Count -eq 0) {
                $this.VIPGroups = $configProvider.GetVIPGroups()
            }

            # Method 1: Group Membership Check
            # First check if the asset is a member of any VIP groups
            if ($this.VIPGroups.Count -gt 0 -and $this.ADMemberOf) {
                foreach ($vipGroup in $this.VIPGroups) {
                    if ($this.ADMemberOf -contains $vipGroup) {
                        $this.IsExcludedVIP = $true
                        $this.IsExcluded = $true
                        Write-Log -Message "Asset '$($this.Name)' excluded by VIP group membership: $vipGroup" -Level INFO
                        $this.VIPMatchResult = "$vipGroup"
                        $this.ExclusionResult.Add("VIP GROUP: $vipGroup")
                    }
                }
            }

            # Method 2: VIP User Assignment Check
            # Then check if the asset is assigned to a VIP user using ADService
            if ($adService.IsVIPComputer($this.Name)) {
                $vipUser = $adService.GetVIPUser($this.Name)
                if ($vipUser) {
                    $approvedVIPTypes = $configProvider.GetApprovedVIPTypes()
                    if ($approvedVIPTypes -contains $vipUser.VIPType) {
                        $this.IsExcludedVIP = $true
                        $this.IsExcluded = $true
                        $this.ExclusionResult.Add("VIP USER: $($vipUser.DisplayName)")
                        Write-Log -Message "Asset '$($this.Name)' excluded by VIP user assignment: $($vipUser.DisplayName) - Type: $($vipUser.VIPType)" -Level INFO
                        $this.VIPMatchResult = "$($vipUser.DisplayName)"
                    }
                }
            }
        } catch {
            Write-Log -Message "Error evaluating VIP status for asset '$($this.Name)': $($_.Exception.Message)" -Level ERROR
            throw
        }
    }


    [void] ResetVulnSeenFlags() {
        foreach ($vuln in $this.Vulnerabilities) {
            $vuln.SeenInCurrentData = $false
        }
        Write-Log -Message "Marked existing vulnerabilities as not seen in current data cycle for asset '$($this.Name)'." -Level DEBUG
    }

    # Clears the quarantine approval flag for all vulnerabilities on this asset.
    [void] ClearQuarantineApprovalFlag() {
        foreach ($vuln in $this.Vulnerabilities) {
            $vuln.IsApprovedForQuarantine = $false
        }
        Write-Log -Message "Cleared IsApprovedForQuarantine flag for asset '$($this.Name)'." -Level DEBUG
    }

}