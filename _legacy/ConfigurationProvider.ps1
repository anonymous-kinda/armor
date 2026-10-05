# Configuration provider implementation

class ConfigurationProvider {
    [PSCustomObject]$QParams
    [PSCustomObject]$AuthFlags

    ConfigurationProvider([PSCustomObject]$QParams, [PSCustomObject]$AuthFlags) {
        Write-Log -Message "Attempting to initialize ConfigurationProvider"
        if ($null -eq $QParams) {
            Write-Log -Message "QParams is null" -Level ERROR
            throw "QParams cannot be null"
        }
        if ($null -eq $AuthFlags) {
            Write-Log -Message "AuthFlags is null" -Level ERROR
            throw "AuthFlags cannot be null"
        }

        $this.QParams = $QParams
        $this.AuthFlags = $AuthFlags
        Write-Log -Message "ConfigurationProvider initialized successfully"
    }

    # Storage Paths
    [string]GetStoragePath([string]$pathName) {
        if (-not $this.QParams.Storage.Paths.ContainsKey($pathName)) {
            Write-Log -Message "Storage path not found: $pathName"
            throw "Storage path not found: $pathName"
        }
        $path = $this.QParams.Storage.Paths[$pathName]
        Write-Log -Message "Retrieved storage path '$pathName': $path"
        return $path
    }

    [hashtable]GetAllStoragePaths() {
        Write-Log -Message "Retrieved all storage paths: $($this.QParams.Storage.Paths.Keys -join ', ')"
        return $this.QParams.Storage.Paths
    }

    # Quarantine Days
    [string[]]GetQuarantineDays() {
        $days = @()
        foreach ($regionKey in $this.QParams.Quarantine.QReportSchedule.Keys) {
            $regionSchedule = $this.QParams.Quarantine.QReportSchedule[$regionKey]
            $day = $regionSchedule.Day
            if ($day -and $day -notin $days) {
                $days += $day
            }
        }
        if ($days.Count -eq 0) {
            Write-Log -Message "No quarantine days defined in configuration" -Level WARNING
        } else {
            Write-Log -Message "Retrieved quarantine days: $($days -join ', ')"
        }
        return $days
    }

    #  VIP Types
    [string[]] GetApprovedVIPTypes() {
        $rawTypes = $this.QParams.Quarantine.VIPTypes

        # Handle different possible types of the VIPTypes property
        $types = if ($rawTypes -is [array]) {
            $rawTypes  # Already an array, use as is
        } else {
            @($rawTypes -split '\s*,\s*' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }

        if ($null -eq $types -or $types.Count -eq 0) {
            Write-Log -Message "No VIP types defined in configuration" -Level WARNING
            return @()
        }

        Write-Log -Message "Retrieved approved VIP types: $($types -join ', ')"
        return $types
    }

    # VIP Groups
    [string[]]GetVIPGroups() {
        $groups = $this.QParams.Quarantine.VIPGroups
        if ($null -eq $groups -or $groups.Count -eq 0) {
            Write-Log -Message "No VIP groups defined in configuration" -Level WARNING
            return @()
        }
        Write-Log -Message "Retrieved VIP groups: $($groups -join ', ')" -Level DEBUG
        return $groups
    }
    
    # Plugin Management
    [string[]]GetNeverQuarantinePlugins() {
        $plugins = $this.QParams.Quarantine.PluginIDs.NeverQ
        if ($null -eq $plugins -or $plugins.Count -eq 0) {
            Write-Log -Message "No 'Never Quarantine' plugins defined in configuration" -Level WARNING
            return @()
        }
        Write-Log -Message "Retrieved never-quarantine plugins: $($plugins -join ', ')"
        return $plugins
    }

    [string[]]GetAlwaysQuarantinePlugins() {
        $plugins = $this.QParams.Quarantine.PluginIDs.AlwaysQ
        if ($null -eq $plugins -or $plugins.Count -eq 0) {
            Write-Log -Message "No 'Always Quarantine' plugins defined in configuration" -Level WARNING
            return @()
        }
        Write-Log -Message "Retrieved always-quarantine plugins: $($plugins -join ', ')"
        return $plugins
    }

    [string[]]GetOUsToExclude() {
        $excludeous = $this.QParams.Quarantine.OUsToExclude
        if ($null -eq $excludeous -or $excludeous.Count -eq 0) {
            Write-Log -Message "No OUs configured to skip" -Level WARNING
            return @()
        }
        Write-Log -Message "Retrieved OUs to skip: $($excludeous -join ', ')"
        return $excludeous
    }

    [string[]]GetSingleVulnLimitOverrides() {
        $plugins = $this.QParams.Quarantine.PluginIDs.SingleVulnLimitOverrides
        if ($null -eq $plugins -or $plugins.Count -eq 0) {
            Write-Log -Message "No 'Single Vulnerability Limit Override' plugins defined in configuration" -Level WARNING
            return @()
        }
        Write-Log -Message "Retrieved single vuln limit override plugins: $($plugins -join ', ')"
        return $plugins
    }

    # Thresholds
    [int]GetMaxSysQPerPluginIDLimit() {
        $limit = [int]$this.QParams.Quarantine.MaxSysQPerPluginID
        Write-Log -Message "Retrieved MaxSysQPerPluginID limit: $limit"
        return $limit
    }

    [int]GetMaxPatchAge() {
        $age = [int]$this.QParams.Quarantine.MaxPatchAge
        Write-Log -Message "Retrieved max patch age: $age days"
        return $age
    }

    [int]GetMinSystemAge() {
        $age = [int]$this.QParams.Quarantine.MinSystemAge
        Write-Log -Message "Retrieved min system age: $age days" -Level DEBUG
        return $age
    }

    # Severity Criteria
    [PSCustomObject]GetSeverityCriteria([string]$severity) {
        if (-not $this.QParams.Quarantine.Criteria.ContainsKey($severity)) {
            Write-Log -Message "Invalid severity level requested: $severity"
            throw "Invalid severity level: $severity"
        }
        $criteria = $this.QParams.Quarantine.Criteria[$severity]
        Write-Log -Message "Retrieved criteria for severity level: $severity"
        return [PSCustomObject]$criteria
    }

    # Authorization
    [bool]IsRegionApprovedForQuarantine([string]$region) {
        if (-not $this.AuthFlags.Regions.ContainsKey($region)) {
            Write-Log -Message "Region not found in config: $region"
            throw "Region not found: $region"
        }
        $approved = [bool]$this.AuthFlags.Regions[$region].ApprovedForQuarantine
        Write-Log -Message "AUTH RESULT: Region $region authorization flag is $approved"
        return $approved
    }

    # ForceReportGeneration
    [string]ForceReportGeneration([string]$region) {
        # Check if region exists
        if (-not $this.AuthFlags.Regions.ContainsKey($region)) {
            Write-Log -Message "Region not found in config: $region"
            throw "Region not found: $region"
        }
        # Get the force report value
        $forceReportValue = $this.AuthFlags.Regions.$region.ForceReportGeneration
        Write-Log -Message "AUTH RESULT: Region $region forced report generation value: '$forceReportValue'"
        return $forceReportValue
    }

    ##Can't have both Authorization = True AND ForceReportGeneration
    [bool] ValidateForceReportGeneration([string]$region, [string]$configPath) {
        if ($this.AuthFlags.Regions.$region.ForceReportGeneration -eq "ConfirmResetReport") {
            if ([bool]$this.AuthFlags.Regions[$region].ApprovedForQuarantine) {
                Write-Log -Message "ERROR: Cannot force report generation when ApprovedForQuarantine is true for region $region. Stopping execution." -Level ERROR
                throw "Execution stopped due to QM4Auth.xml file having set BOTH ApprovedForQuarantine and ForceReportGeneration."
            }
        }
        return $true
    }
    # Data Retention
    [int]GetDataRetentionDays() {
        $days = [int]$this.QParams.Purge.AfterDaysLastSeen
        Write-Log -Message "Retrieved data retention period: $days days"
        return $days
    }

    # Retrieve the configured Workstation QuarantineGroup for a specific region
    [string] GetWorkstationQuarantineGroup([string]$region) {
        if (-not $this.QParams.Quarantine.SecurityGroups.$region -or [string]::IsNullOrEmpty($this.QParams.Quarantine.SecurityGroups.$region.WorkstationGroup)) {
            Write-Log -Message "Configuration validation failure: WorkstationGroup element missing or empty for region '${region}' in QM4Conf.xml" -Level ERROR
            throw "Configuration error: WorkstationGroup must be specified for region '${region}' in QM4Conf.xml"
        }
        Write-Log -Message "Retrieved WorkstationGroup '$($this.QParams.Quarantine.SecurityGroups.$region.WorkstationGroup)' for region '${region}' from configuration" -Level DEBUG
        return $this.QParams.Quarantine.SecurityGroups.$region.WorkstationGroup
    }

    # Retrieve the configured Server QuarantineGroup for a specific region
    [string] GetServerQuarantineGroup([string]$region) {
        if (-not $this.QParams.Quarantine.SecurityGroups.$region -or [string]::IsNullOrEmpty($this.QParams.Quarantine.SecurityGroups.$region.ServerGroup)) {
            Write-Log -Message "Configuration validation failure: ServerGroup element missing or empty for region '${region}' in QM4Conf.xml" -Level ERROR
            throw "Configuration error: ServerGroup must be specified for region '${region}' in QM4Conf.xml"
        }
        Write-Log -Message "Retrieved ServerGroup '$($this.QParams.Quarantine.SecurityGroups.$region.ServerGroup)' for region '${region}' from configuration" -Level DEBUG
        return $this.QParams.Quarantine.SecurityGroups.$region.ServerGroup
    }
     
    # Retrieve the configured Workstation Pre-QuarantineGroup for a specific region
    [string] GetWorkstationPreQuarantineGroup([string]$region) {
        if (-not $this.QParams.Quarantine.SecurityGroups.$region -or [string]::IsNullOrEmpty($this.QParams.Quarantine.SecurityGroups.$region.PreQWorkstationGroup)) {
            Write-Log -Message "Configuration validation failure: PreQWorkstationGroup element missing or empty for region '${region}' in QM4Conf.xml" -Level ERROR
            throw "Configuration error: PreQWorkstationGroup must be specified for region '${region}' in QM4Conf.xml"
        }
        Write-Log -Message "Retrieved PreQWorkstationGroup '$($this.QParams.Quarantine.SecurityGroups.$region.PreQWorkstationGroup)' for region '${region}' from configuration" -Level DEBUG
        return $this.QParams.Quarantine.SecurityGroups.$region.PreQWorkstationGroup
    }

    # Retrieve the configured Server Pre-QuarantineGroup for a specific region
    [string] GetServerPreQuarantineGroup([string]$region) {
        if (-not $this.QParams.Quarantine.SecurityGroups.$region -or [string]::IsNullOrEmpty($this.QParams.Quarantine.SecurityGroups.$region.PreQServerGroup)) {
            Write-Log -Message "Configuration validation failure: PreQServerGroup element missing or empty for region '${region}' in QM4Conf.xml" -Level ERROR
            throw "Configuration error: PreQServerGroup must be specified for region '${region}' in QM4Conf.xml"
        }
        Write-Log -Message "Retrieved PreQServerGroup '$($this.QParams.Quarantine.SecurityGroups.$region.PreQServerGroup)' for region '${region}' from configuration" -Level DEBUG
        return $this.QParams.Quarantine.SecurityGroups.$region.PreQServerGroup
    }
}