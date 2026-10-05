
if (-not (Get-Module -Name ActiveDirectory)) {
    $oldWarningPreference = $WarningPreference
    $WarningPreference = 'SilentlyContinue'
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
    } catch {
        throw "Critical dependency: ActiveDirectory module failed to load in ADService. Error: $($_.Exception.Message)"
    } finally {
        $WarningPreference = $oldWarningPreference
    }
}

class ADService {
    # Caching properties - use underscore prefix by convention for "private" properties
    [hashtable]$_computerCache = @{}
    [hashtable]$_userCache = @{}
    [hashtable]$_groupMembershipCache = @{}
    [hashtable]$_vipUserCache = @{}
    [hashtable]$_computerToVIPMap = @{}

    # Configuration
    [ConfigurationProvider]$_configProvider
    [DateTime]$_lastCacheRefresh
    [int]$_cacheExpirationMinutes = 60
    [int]$_batchSize = 100

    # Constructor
    ADService([ConfigurationProvider]$configProvider) {
        $this._configProvider = $configProvider
        $this._lastCacheRefresh = [DateTime]::MinValue
    }

    # VIP User Management
    [void] RefreshVIPCache() {
        try {
            Write-Log -Message "Starting VIP user data retrieval..." -Level INFO

            $properties = @(
                'DisplayName',
                'SamAccountName',
                'UserPrincipalName',
                'seeAlso',
                'ExtensionAttributeRedacted',
                'ExtensionAttributeRedacted'
            )

            # OPTIMIZED: Fix syntax and combine both filters in one AD query
            $filter = "ExtensionAttributeRedacted -like '*' -and seeAlso -like '*'"
            $retryCount = 0
            $maxRetries = 3
            $vipUsers = $null

            do {
                try {
                    $vipUsers = Get-ADUser -Filter $filter -Properties $properties
                    break
                } catch {
                    $retryCount++
                    $retryMessage = "Attempt $retryCount of $maxRetries to retrieve VIP users failed: $($_.Exception.Message)"

                    if ($retryCount -eq $maxRetries) {
                        Write-Log -Message "Final attempt to retrieve VIP users failed. Giving up." -Level ERROR
                        throw
                    }

                    Write-Log -Message $retryMessage -Level WARNING
                    Start-Sleep -Seconds ($retryCount * 2)
                }
            } while ($retryCount -lt $maxRetries)

            # Clear existing caches
            $this._vipUserCache.Clear()
            $this._computerToVIPMap.Clear()

            foreach ($adUser in $vipUsers) {
                try {
                    Write-Log -Message "Processing VIP user: $($adUser.SamAccountName), seeAlso type: $($adUser.seeAlso.GetType().Name), value: $($adUser.seeAlso)" -Level DEBUG

                    $vipUser = [VIPUserData]::new()
                    $vipUser.PopulateFromADUser($adUser)

                    Write-Log -Message "Populated VIP user data - Name: $($vipUser.DisplayName), Computer: $($vipUser.ComputerName), Type: $($vipUser.VIPType)" -Level DEBUG

                    if ($vipUser.ComputerName) {
                        if ($this._computerToVIPMap.ContainsKey($vipUser.ComputerName)) {
                            Write-Log -Message "Duplicate VIP computer name found: $($vipUser.ComputerName). Keeping first entry." -Level WARNING
                            continue
                        }

                        $this._vipUserCache[$adUser.SamAccountName] = $vipUser
                        $this._computerToVIPMap[$vipUser.ComputerName] = $vipUser
                    } else {
                        Write-Log -Message "Skipping VIP user $($adUser.SamAccountName) - No valid computer name extracted" -Level WARNING
                    }
                } catch {
                    Write-Log -Message "Error processing VIP user $($adUser.SamAccountName): $($_.Exception.Message)" -Level WARNING
                    continue
                }
            }

            $this._lastCacheRefresh = Get-Date
            Write-Log -Message "Loaded $($this._computerToVIPMap.Count) VIP mappings" -Level INFO
        } catch {
            Write-Log -Message "Error loading VIP users: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    [bool] IsVIPComputer([string]$computerName) {
        # Refresh cache if expired
        if (((Get-Date) - $this._lastCacheRefresh).TotalMinutes -gt $this._cacheExpirationMinutes) {
            $this.RefreshVIPCache()
        }

        return $this._computerToVIPMap.ContainsKey($computerName)
    }

    [VIPUserData] GetVIPUser([string]$computerName) {
        if ($this.IsVIPComputer($computerName)) {
            return $this._computerToVIPMap[$computerName]
        }
        return $null
    }

    # Computer Operations
    [hashtable] GetComputersBatch([string[]]$computerNames) {
        try {
            Write-Log -Message "Starting AD batch query for $($computerNames.Count) systems`n"

            $properties = @(
                'DNSHostName',
                'SamAccountName',
                'DistinguishedName',
                'Enabled',
                'OperatingSystem',
                'OperatingSystemVersion',
                'Created',
                'Modified',
                'LastLogonDate',
                'MemberOf'
            )

            $results = @{
                Found    = [System.Collections.Generic.Dictionary[string, Microsoft.ActiveDirectory.Management.ADComputer]]::new()
                NotFound = [System.Collections.Generic.List[string]]::new()
            }

            # Process in batches
            for ($i = 0; $i -lt $computerNames.Count; $i += $this._batchSize) {
                $batchComputers = $computerNames[$i..([Math]::Min($i + $this._batchSize - 1, $computerNames.Count - 1))]
                Write-Log -Message "Processing batch of $($batchComputers.Count) systems"
                Write-Log -Message "Computer names in this batch: $($batchComputers -join ', ')" -Level DEBUG

                # Build filter
                $filter = $batchComputers | ForEach-Object {
                    "Name -eq '$($_ -replace "'", "''")'"
                }
                $filter = $filter -join " -or "

                Write-Log -Message "Generated filter: $filter" -Level DEBUG

                try {
                    $batchResults = Get-ADComputer -Filter $filter -Properties $properties -ErrorAction Stop

                    Write-Log -Message "Found $($batchResults.Count) computers in this batch" -Level DEBUG

                    if ($batchResults) {
                        foreach ($computer in $batchResults) {
                            $results.Found[$computer.Name] = $computer

                            # Update cache
                            $this._computerCache[$computer.Name] = $computer
                        }

                        # Track systems not found in this batch
                        $foundNames = $batchResults | Select-Object -ExpandProperty Name
                        $notFound = $batchComputers | Where-Object { $_ -notin $foundNames }

                        Write-Log -Message "Found computers: $($foundNames -join ', ')" -Level DEBUG
                        Write-Log -Message "No match for computers: $($notFound -join ', ')" -Level DEBUG
                        if ($notFound) {
                            $results.NotFound.AddRange([string[]]($notFound))
                        }
                    } else {
                        # No systems found in this batch
                        $results.NotFound.AddRange([string[]]($batchComputers))
                    }
                } catch {
                    # Log more detailed context
                    Write-Log -Message "Error querying AD batch (indexes $i to $([Math]::Min($i + $this._batchSize - 1, $computerNames.Count - 1))): `n$($_.Exception.Message)" -Level WARNING

                    # Add error category and exception type for better diagnosis
                    Write-Log -Message "Error type: $($_.Exception.GetType().Name), Category: $($_.CategoryInfo.Category)" -Level WARNING

                    # Enhanced inner exception logging
                    if ($_.Exception.InnerException) {
                        Write-Log -Message "Inner exception: $($_.Exception.InnerException.Message)" -Level WARNING

                        # Additional details for authentication issues
                        if ($_.Exception.InnerException -is [System.Security.Authentication.AuthenticationException] -or
                            $_.Exception.InnerException.Message -like "*authentication*") {
                            Write-Log -Message "Authentication details: $($_.Exception.InnerException.GetType().FullName)" -Level WARNING

                            # Try to get credential info (without exposing promises)
                            try {
                                $credentialInfo = "Current user: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
                                Write-Log -Message "Credential context: $credentialInfo" -Level WARNING
                            } catch {
                                Write-Log -Message "Unable to retrieve credential context: $($_.Exception.Message)" -Level WARNING
                            }

                            # For nested inner exceptions in auth failures
                            if ($_.Exception.InnerException.InnerException) {
                                Write-Log -Message "Nested exception: $($_.Exception.InnerException.InnerException.Message)" -Level WARNING
                                Write-Log -Message "Nested exception type: $($_.Exception.InnerException.InnerException.GetType().FullName)" -Level WARNING
                            }
                        }
                    }

                    # For connection issues, provide hint
                    if ($_.Exception.Message -like "*Unable to find a default server*") {
                        Write-Log -Message "AD connection issue detected. Verify domain connectivity and AD Web Services.`n" -Level WARNING
                    }

                    # Add all computers from failed batch to NotFound
                    $results.NotFound.AddRange([string[]]($batchComputers))
                }
            }

            Write-Log -Message "AD query complete - Found: $($results.Found.Count), Not Found: $($results.NotFound.Count)"
            return $results
        } catch {
            Write-Log -Message "Critical error in GetComputersBatch: $($_.Exception.Message)" -Level ERROR
            Write-Log -Message "Error context: Processing $($computerNames.Count) computer records, Exception type: $($_.Exception.GetType().Name)" -Level ERROR

            # Optional: Include inner exception if available
            if ($_.Exception.InnerException) {
                Write-Log -Message "Inner exception: $($_.Exception.InnerException.Message)" -Level ERROR
            }

            throw
        }
    }

    # Group Membership
    [string[]] GetGroupMembers([string]$groupName) {
        try {
            # Check cache first
            if ($this._groupMembershipCache.ContainsKey($groupName)) {
                return $this._groupMembershipCache[$groupName]
            }

            Write-Log -Message "AD GROUP QUERY: Reading membership of '$groupName' security group"

            # Verify group exists
            $group = Get-ADGroup -Identity $groupName -ErrorAction Stop

            # Get recursive membership including nested groups
            $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction Stop |
            Where-Object { $_.objectClass -eq 'computer' } |
            Select-Object -ExpandProperty Name

            # Cache the results
            $this._groupMembershipCache[$groupName] = $members

            Write-Log -Message "AD GROUP RESULT: Found $($members.Count) computer accounts in '$groupName' group"
            return $members
        } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
            Write-Log -Message "AD group not found: $groupName" -Level WARNING
            return @()
        } catch {
            Write-Log -Message "Error retrieving AD group members for $groupName : $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    # Pre-Quarantine Operations
    [bool] AddSystemToPreQuarantine([string]$computerName, [string]$region, [bool]$whatIf = $false) {
        try {
            Write-Log -Message "Starting Pre-Quarantine process for system: $computerName in region $region"

            # Verify the computer exists in AD
            if (-not $this._computerCache.ContainsKey($computerName)) {
                # Try to retrieve it
                $PreQcomputerQuery = $this.GetComputersBatch(@($computerName))
                if (-not $PreQcomputerQuery.Found.ContainsKey($computerName)) {
                    Write-Log -Message "Computer not found in Active Directory: $computerName" -Level WARNING
                    return $false
                }
            }

            $adComputer = $this._computerCache[$computerName]

            # Determine if system is a server or workstation based on OS
            $isServer = $adComputer.OperatingSystem -imatch 'server|red hat'
            Write-Log -Message "System $computerName has OperatingSystem: $($adComputer.OperatingSystem) - IsServer: $isServer" -Level DEBUG

            # Get the appropriate Pre quarantine group name
            $PreQuarantineGroup = if ($isServer) {
                $this._configProvider.GetServerPreQuarantineGroup($region) #Added Pre-Quarantine Group
            } else {
                $this._configProvider.GetWorkstationPreQuarantineGroup($region) #Added Pre-Quarantine Group
            }

            Write-Log -Message "Selected Pre-Quarantine group for ${computerName}: $PreQuarantineGroup (IsServer: $isServer)"

            # Verify the group exists
            try {
                $group = Get-ADGroup -Identity $PreQuarantineGroup -ErrorAction Stop
            } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
                Write-Log -Message "Pre-Quarantine group not found in Active Directory: $PreQuarantineGroup" -Level ERROR
                throw "Pre-Quarantine group not found: $PreQuarantineGroup"
            }

            # Check if computer is already a member
            $PreQgroupMembers = $this.GetGroupMembers($PreQuarantineGroup)
            $PreQisMember = $PreQgroupMembers -contains $computerName

            if ($PreQisMember) {
                Write-Log -Message "System $computerName is already a member of Pre-Quarantine group $PreQuarantineGroup" -Level INFO
                return $true
            }

            # Add the computer to the Pre-Quarantine group
            if ($whatIf) {
                Write-Log -Message "WhatIf: Would add system $computerName to Pre-Quarantine group $PreQuarantineGroup" -Level WARNING
                return $true
            } else {
                try {
                    Add-ADGroupMember -Identity $PreQuarantineGroup -Members $adComputer -ErrorAction Stop

                    Write-Log -Message "Successfully added system $computerName to Pre-Quarantine group $PreQuarantineGroup" -Level INFO
                    return $true
                } catch {
                    Write-Log -Message "Failed to add system $computerName to Pre-Quarantine group $PreQuarantineGroup. Error: $($_.Exception.Message)" -Level ERROR
                    throw
                }
            }
        } catch {
            Write-Log -Message "Error in AddSystemToPreQuarantine for ${computerName}: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    
    [bool] RemoveSystemFromPreQuarantine([string]$computerName, [string]$region, [bool]$whatIf = $false) {
        try {
            Write-Log -Message "Starting Pre quarantine removal process for system: $computerName in region $region"

            # Verify the computer exists in AD
            if (-not $this._computerCache.ContainsKey($computerName)) {
                # Try to retrieve it
                $PreQcomputerQuery = $this.GetComputersBatch(@($computerName))
                if (-not $PreQcomputerQuery.Found.ContainsKey($computerName)) {
                    Write-Log -Message "Computer not found in Active Directory: $computerName" -Level WARNING
                    return $false
                }
            }

            $adComputer = $this._computerCache[$computerName]

            # Get both pre quarantine group names for the region
            try {
                $PreQWorkstationGroup = $this._configProvider.GetWorkstationPreQuarantineGroup($region)
                $PreQServerGroup = $this._configProvider.GetServerPreQuarantineGroup($region)
            } catch {
                Write-Log -Message "Error retrieving pre quarantine group names for region $region. Error: $($_.Exception.Message)" -Level ERROR
                throw
            }

            $PreQremovedFromGroup = $false
            $PreQgroupsToCheck = @($PreQWorkstationGroup, $PreQServerGroup)

            # Check and remove from each group
            foreach ($groupName in $PreQgroupsToCheck) {
                try {
                    # Check if the group exists
                    Get-ADGroup -Identity $groupName -ErrorAction Stop | Out-Null

                    # Check if computer is a member
                    $PreQgroupMembers = $this.GetGroupMembers($groupName)
                    $PreQisMember = $PreQgroupMembers -contains $computerName

                    if ($PreQisMember) {
                        if ($whatIf) {
                            Write-Log -Message "WhatIf: Would remove system $computerName from pre quarantine group $groupName" -Level WARNING
                            $PreQremovedFromGroup = $true
                        } else {
                            try {
                                Remove-ADGroupMember -Identity $groupName -Members $adComputer -Confirm:$false -ErrorAction Stop

                                Write-Log -Message "Successfully removed system $computerName from pre quarantine group $groupName" -Level INFO
                                $PreQremovedFromGroup = $true
                            } catch {
                                Write-Log -Message "Failed to remove system $computerName from pre quarantine group $groupName. Error: $($_.Exception.Message)" -Level ERROR
                                throw
                            }
                        }
                    }
                } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
                    Write-Log -Message "Pre Quarantine group not found in Active Directory: $groupName" -Level WARNING
                    continue
                } catch {
                    Write-Log -Message "Error processing pre quarantine group $groupName. Error: $($_.Exception.Message)" -Level ERROR
                    throw
                }
            }

            if ($PreQremovedFromGroup) {
                Write-Log -Message "System $computerName was removed from pre quarantine group"
                return $true
            } else {
                Write-Log -Message "System $computerName was not found in pre quarantine groups for region $region" -Level INFO
                return $false
            }
        } catch {
            Write-Log -Message "Error in RemoveSystemFromPreQuarantine for ${computerName}: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }


    # Quarantine Operations
    [bool] AddSystemToQuarantine([string]$computerName, [string]$region, [bool]$whatIf = $false) {
        try {
            Write-Log -Message "Starting quarantine process for system: $computerName in region $region"

            # Verify the computer exists in AD
            if (-not $this._computerCache.ContainsKey($computerName)) {
                # Try to retrieve it
                $computerQuery = $this.GetComputersBatch(@($computerName))
                if (-not $computerQuery.Found.ContainsKey($computerName)) {
                    Write-Log -Message "Computer not found in Active Directory: $computerName" -Level WARNING
                    return $false
                }
            }

            $adComputer = $this._computerCache[$computerName]

            # Determine if system is a server or workstation based on OS
            $isServer = $adComputer.OperatingSystem -match '(?i)server'
            Write-Log -Message "System $computerName has OperatingSystem: $($adComputer.OperatingSystem) - IsServer: $isServer" -Level DEBUG

            # Get the appropriate quarantine group name
            $quarantineGroup = if ($isServer) {
                $this._configProvider.GetServerQuarantineGroup($region)
            } else {
                $this._configProvider.GetWorkstationQuarantineGroup($region)
            }

            Write-Log -Message "Selected quarantine group for ${computerName}: $quarantineGroup (IsServer: $isServer)"

            # Verify the group exists
            try {
                $group = Get-ADGroup -Identity $quarantineGroup -ErrorAction Stop
            } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
                Write-Log -Message "Quarantine group not found in Active Directory: $quarantineGroup" -Level ERROR
                throw "Quarantine group not found: $quarantineGroup"
            }

            # Check if computer is already a member
            $groupMembers = $this.GetGroupMembers($quarantineGroup)
            $isMember = $groupMembers -contains $computerName

            if ($isMember) {
                Write-Log -Message "System $computerName is already a member of quarantine group $quarantineGroup" -Level INFO
                return $true
            }

            # Add the computer to the quarantine group
            if ($whatIf) {
                Write-Log -Message "WhatIf: Would add system $computerName to quarantine group $quarantineGroup" -Level WARNING
                return $true
            } else {
                try {
                    Add-ADGroupMember -Identity $quarantineGroup -Members $adComputer -ErrorAction Stop

                    Write-Log -Message "Successfully added system $computerName to quarantine group $quarantineGroup" -Level INFO
                    return $true
                } catch {
                    Write-Log -Message "Failed to add system $computerName to quarantine group $quarantineGroup. Error: $($_.Exception.Message)" -Level ERROR
                    throw
                }
            }
        } catch {
            Write-Log -Message "Error in AddSystemToQuarantine for ${computerName}: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    [bool] RemoveSystemFromQuarantine([string]$computerName, [bool]$checkonline, [string]$region, [bool]$whatIf = $false) {
        try {
            Write-Log -Message "Starting quarantine removal process for system: $computerName in region $region"


             # Test if the host is reachable
            #Write-Log -Message "Testing connection to $computerName..." -Level DEBUG
            #$pingResult = Test-Connection -ComputerName $computerName -Count 1 -Quiet
            if ($checkonline) {
                Write-Log -Message "Host $computerName is not responding to ping. Will not attempt to remove from Quarantine Group" -Level WARNING
                return $false
            } else {
                Write-Log -Message "Host $computerName is reachable." -Level DEBUG
            }

            # Verify the computer exists in AD
            if (-not $this._computerCache.ContainsKey($computerName)) {
                # Try to retrieve it
                $computerQuery = $this.GetComputersBatch(@($computerName))
                if (-not $computerQuery.Found.ContainsKey($computerName)) {
                    Write-Log -Message "Computer not found in Active Directory: $computerName" -Level WARNING
                    return $false
                }
            }

            $adComputer = $this._computerCache[$computerName]


            # Get both quarantine group names for the region
            try {
                $workstationGroup = $this._configProvider.GetWorkstationQuarantineGroup($region)
                $serverGroup = $this._configProvider.GetServerQuarantineGroup($region)
            } catch {
                Write-Log -Message "Error retrieving quarantine group names for region $region. Error: $($_.Exception.Message)" -Level ERROR
                throw
            }

            $removedFromGroup = $false
            $groupsToCheck = @($workstationGroup, $serverGroup)

            # Check and remove from each group
            foreach ($groupName in $groupsToCheck) {
                try {
                    # Check if the group exists
                    Get-ADGroup -Identity $groupName -ErrorAction Stop | Out-Null

                    # Check if computer is a member
                    $groupMembers = $this.GetGroupMembers($groupName)
                    $isMember = $groupMembers -contains $computerName

                    if ($isMember) {
                        if ($whatIf) {
                            Write-Log -Message "WhatIf: Would remove system $computerName from quarantine group $groupName" -Level WARNING
                            $removedFromGroup = $true
                        } else {
                            try {
                                Remove-ADGroupMember -Identity $groupName -Members $adComputer -Confirm:$false -ErrorAction Stop

                                Write-Log -Message "Successfully removed system $computerName from quarantine group $groupName" -Level INFO
                                $removedFromGroup = $true
                            } catch {
                                Write-Log -Message "Failed to remove system $computerName from quarantine group $groupName. Error: $($_.Exception.Message)" -Level ERROR
                                throw
                            }
                        }
                    }
                } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
                    Write-Log -Message "Quarantine group not found in Active Directory: $groupName" -Level WARNING
                    continue
                } catch {
                    Write-Log -Message "Error processing quarantine group $groupName. Error: $($_.Exception.Message)" -Level ERROR
                    throw
                }
            }

            if ($removedFromGroup) {
                Write-Log -Message "System $computerName was removed from at least one quarantine group"
                return $true
            } else {
                Write-Log -Message "System $computerName was not found in any quarantine groups for region $region" -Level INFO
                return $false
            }
        } catch {
            Write-Log -Message "Error in RemoveSystemFromQuarantine for ${computerName}: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }

    # Cache Management
    [void] ClearCache() {
        $this._computerCache.Clear()
        $this._userCache.Clear()
        $this._groupMembershipCache.Clear()
        $this._computerToVIPMap.Clear()
        $this._vipUserCache.Clear()
        $this._lastCacheRefresh = [DateTime]::MinValue
        Write-Log -Message "CLEANUP: Clearing AD service object cache and VIP user data" -Level INFO
    }
}

class VIPUserData {
    # Properties
    [string]$DisplayName
    [string]$SamAccountName
    [string]$UserPrincipalName
    [string]$ComputerDN
    [string]$VIPType
    [string]$Region
    [string]$ComputerName

    # Constructor
    VIPUserData() {
        # Initialize properties to avoid null reference issues
        $this.DisplayName = ""
        $this.SamAccountName = ""
        $this.UserPrincipalName = ""
        $this.ComputerDN = ""
        $this.VIPType = ""
        $this.Region = ""
        $this.ComputerName = ""
    }

    # Method to populate from AD User object
    [void] PopulateFromADUser([Microsoft.ActiveDirectory.Management.ADUser]$adUser) {
        if ($adUser.DisplayName) {
            $this.DisplayName = $adUser.DisplayName
        }
        if ($adUser.SamAccountName) {
            $this.SamAccountName = $adUser.SamAccountName
        }
        if ($adUser.UserPrincipalName) {
            $this.UserPrincipalName = $adUser.UserPrincipalName
        }
        if ($adUser.seeAlso) {
            # Handle seeAlso whether it's a string or array
            if ($adUser.seeAlso -is [array]) {
                # Take the first value if it's an array
                $this.ComputerDN = $adUser.seeAlso[0]
            } else {
                $this.ComputerDN = $adUser.seeAlso
            }
            # Extract computer name from DN
            $this.ComputerName = ($this.ComputerDN -split ',')[0] -replace 'CN=', ''
        }
        if ($adUser.ExtensionAttributeRedacted) {
            $this.VIPType = $adUser.ExtensionAttributeRedacted
        }
        if ($adUser.ExtensionAttributeRedacted) {
            $this.Region = $adUser.ExtensionAttributeRedacted
        }
    }

    # Method for logging state
    [string] ToString() {
        return "VIP User: $($this.DisplayName) ($($this.SamAccountName)) - Computer: $($this.ComputerName) - Type: $($this.VIPType)"
    }
}