# File: .\modules\Services\QM4CoreTools.psm1

function Convert-SpecializedDateTime {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$DateString,

        [Parameter(Mandatory = $false)]
        [string]$LogFile,

        [Parameter(Mandatory = $true)]
        [ValidateSet("Tenable", "AD")]
        [string]$Source
    )

    # Handle null, empty, or '-1' date string for Tenable.sc Unix time fields
    if ([string]::IsNullOrEmpty($DateString)) {
        Write-Log -Message "Date string is null or empty for $Source. Returning null." -Level DEBUG
        return $null
    } elseif ($DateString -eq '-1') {
        Write-Log -Message "Date string is '-1' (indicating no date provided) for $Source. Returning null." -Level DEBUG
        return $null
    }

    $provider = [System.Globalization.CultureInfo]::InvariantCulture

    switch ($Source) {
        "Tenable" {
            try {
                $unixTime = [long]$DateString
                $parsedDate = [System.DateTime]::UnixEpoch.AddSeconds($unixTime)
                return $parsedDate
            } catch {
                Write-Log -Message "Failed to parse Tenable Unix timestamp: $DateString" -Level WARNING
            }
        }

        "AD" {
            $format = "yyyyMMddHHmmss.0Z"
            $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal

            try {
                return [DateTime]::ParseExact($DateString, $format, $provider, $styles)
            } catch {
                Write-Log -Message "Failed to parse AD date string: $DateString" -Level WARNING
            }
        }
    }

    # If no parsing succeeds, log and return $null
    Write-Log -Message "Error parsing $Source date from string: $DateString. Returning null." -Level WARNING
    return $null
}

function Import-QM4Configuration {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [ValidateSet('QM4Conf', 'QM4Auth')]
        [string]$ConfigType
    )

    try {
        # Determine the XSD path based on the ConfigType
        $xsdPath = Switch ($ConfigType) {
            'QM4Conf' { Join-Path -Path (Split-Path $ConfigPath -Parent) -ChildPath "QM4Conf.xsd" }
            'QM4Auth' { Join-Path -Path (Split-Path $ConfigPath -Parent) -ChildPath "QM4Auth.xsd" }
        }

        # Validate XML against XSD
        $xmlReaderSettings = New-Object System.Xml.XmlReaderSettings
        $xmlReaderSettings.ValidationType = [System.Xml.ValidationType]::Schema
        $xmlReaderSettings.ValidationFlags = [System.Xml.Schema.XmlSchemaValidationFlags]::ProcessInlineSchema -bor [System.Xml.Schema.XmlSchemaValidationFlags]::ProcessSchemaLocation
        $xmlReaderSettings.Schemas.Add($null, $xsdPath)

        $validationErrors = @()
        $xmlReaderSettings.add_ValidationEventHandler({
                param($validationSource, $validationEventArgs)
                $validationErrors += $validationEventArgs.Message
            })

        $xmlReader = [System.Xml.XmlReader]::Create($ConfigPath, $xmlReaderSettings)
        while ($xmlReader.Read()) { }
        $xmlReader.Close()

        if ($validationErrors.Count -gt 0) {
            throw "XML validation errors: `n$($validationErrors -join "`n")"
        }

        # Load and parse XML
        [xml]$configXml = Get-Content -Path $ConfigPath -ErrorAction Stop

        # Parse XML based on ConfigType
        $config = Switch ($ConfigType) {
            'QM4Conf' {
                @{
                    StoragePaths = @{
                        Path = @{}
                    }
                    Quarantine   = @{
                        PluginIDs                = @{
                            NeverQ  = $configXml.QM4Conf.Quarantine.PluginIDs.NeverQ -split '\s*,\s*' | ForEach-Object { $_.Trim() }
                            AlwaysQ = $configXml.QM4Conf.Quarantine.PluginIDs.AlwaysQ -split '\s*,\s*' | ForEach-Object { $_.Trim() }
                        }
                        MaxSysQPerPluginID       = [int]$configXml.QM4Conf.Quarantine.MaxSysQPerPluginID
                        MaxSysQPluginIDOverrides = $configXml.QM4Conf.Quarantine.MaxSysQPluginIDOverrides -split '\s*,\s*' | ForEach-Object { $_.Trim() }
                        MaxPatchAge              = [int]$configXml.QM4Conf.Quarantine.MaxPatchAge
                        MinSystemAge             = [int]$configXml.QM4Conf.Quarantine.MinSystemAge
                        VIPTypes                 = $configXml.QM4Conf.Quarantine.VIPTypes
                        VIPGroups                = $configXml.QM4Conf.Quarantine.VIPGroups -split '\s*,\s*' | ForEach-Object { $_.Trim() }
                        OUsToExclude             = $configXml.QM4Conf.Quarantine.OUsToExclude -split '\s*,\s*' | ForEach-Object { $_.Trim() }
                        ReportSchedule           = @{}
                        Severity                 = @{}
                        SecurityGroups           = @{}  # Add this initialization
                    }
                }
            }
            'QM4Auth' {
                @{
                    Regions = @{}
                }
            }
        }

        if ($ConfigType -eq 'QM4Conf') {
            # Parse Storage Paths
            foreach ($path in $configXml.QM4Conf.Storage.Paths) {
                $config.StoragePaths.Path[$path.Name] = $path.'#text'
            }

            # Parse Quarantine Report Schedule
            foreach ($region in $configXml.QM4Conf.Quarantine.QReportSchedule.ChildNodes) {
                if ($region.NodeType -eq [System.Xml.XmlNodeType]::Element) {
                    $config.Quarantine.ReportSchedule[$region.Name] = @{
                        Day            = $region.Day
                        Hour           = [int]$region.Hour
                        TimeZoneOffset = [int]$region.TimeZoneOffset
                    }
                }
            }

            # Parse Severity Levels
            foreach ($level in $configXml.QM4Conf.Quarantine.Severity.Levels) {
                $config.Quarantine.Severity[$level.Name] = @{
                    PreMin     = [int]$level.PreMin
                    PreMax     = [int]$level.PreMax
                    Poam       = [int]$level.Poam
                    Quarantine = [int]$level.Quarantine
                }
            }


            # Parse Security Groups for each region
            foreach ($region in $configXml.QM4Conf.Quarantine.SecurityGroups.ChildNodes) {
                if ($region.NodeType -eq [System.Xml.XmlNodeType]::Element) {
                    $config.Quarantine.SecurityGroups[$region.Name] = @{
                        WorkstationGroup = $region.WorkstationGroup
                        ServerGroup      = $region.ServerGroup
                        PreQWorkstationGroup = $region.PreQWorkstationGroup ## Added for Pre-Quarantine
                        PreQServerGroup      = $region.PreQServerGroup ## Added for PreQuarantine
                    }
                    Write-Log -Message "Parsed security groups for region $($region.Name) - WorkstationGroup: $($region.WorkstationGroup), ServerGroup: $($region.ServerGroup)" -Level DEBUG
                    Write-Log -Message "Parsed security groups for region $($region.Name) - PreQWorkstationGroup: $($region.PreQWorkstationGroup), ServerGroup: $($region.PreQServerGroup)" -Level DEBUG ## Added for Pre-Quarantine
                }
            }

        } elseif ($ConfigType -eq 'QM4Auth') {
            # Parse Authorization Regions
            foreach ($region in $configXml.Authorization.Regions.ChildNodes) {
                if ($region.NodeType -eq [System.Xml.XmlNodeType]::Element) {
                    $config.Regions[$region.Name] = @{
                        ApprovedForQuarantine = [bool]::Parse($region.ApprovedForQuarantine)
                        ForceReportGeneration = $region.ForceReportGeneration  # Added this line
                    }
                }
            }
        }

        return [PSCustomObject]$config
    } catch {
        Write-Log -Message "Error loading QM4 configuration: $($_.Exception.Message)"
        throw
    }
}

function Export-QM4Configuration {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Config,

        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [ValidateSet('QM4Conf', 'QM4Auth')]
        [string]$ConfigType
    )

    try {
        # Determine the XSD path based on the ConfigType
        $xsdPath = Switch ($ConfigType) {
            'QM4Conf' { Join-Path -Path (Split-Path $ConfigPath -Parent) -ChildPath "QM4Conf.xsd" }
            'QM4Auth' { Join-Path -Path (Split-Path $ConfigPath -Parent) -ChildPath "QM4Auth.xsd" }
        }

        # Create the XML document
        $xmlDoc = New-Object System.Xml.XmlDocument
        $xmlDoc.PreserveWhitespace = $true
        $xmlDeclaration = $xmlDoc.CreateXmlDeclaration("1.0", "UTF-8", $null)
        $xmlDoc.AppendChild($xmlDeclaration) | Out-Null

        switch ($ConfigType) {
            'QM4Conf' {
                $rootElement = $xmlDoc.CreateElement("QM4Conf")

                # Add Purge element
                $purgeElement = $xmlDoc.CreateElement("Purge")
                $resolvedAfterDaysElement = $xmlDoc.CreateElement("ResolvedAfterDays")
                $resolvedAfterDaysElement.InnerText = $Config.Purge.ResolvedAfterDays.ToString()
                $purgeElement.AppendChild($resolvedAfterDaysElement) | Out-Null
                $rootElement.AppendChild($purgeElement) | Out-Null

                # Add Storage element
                $storageElement = $xmlDoc.CreateElement("Storage")
                foreach ($pathName in $Config.Storage.Paths.PSObject.Properties.Name) {
                    $pathElement = $xmlDoc.CreateElement("Path")
                    $pathElement.SetAttribute("Name", $pathName)
                    $pathElement.InnerText = $Config.Storage.Paths.$pathName
                    $storageElement.AppendChild($pathElement) | Out-Null
                }
                $rootElement.AppendChild($storageElement) | Out-Null

                # Add Quarantine element
                $quarantineElement = $xmlDoc.CreateElement("Quarantine")
                $quarantineElement.AppendChild($xmlDoc.CreateElement("QDay")).InnerText = $Config.Quarantine.QDay

                $pluginIDsElement = $xmlDoc.CreateElement("PluginIDs")
                $pluginIDsElement.AppendChild($xmlDoc.CreateElement("Never")).InnerText = $Config.Quarantine.PluginIDs.Never -join ','
                $pluginIDsElement.AppendChild($xmlDoc.CreateElement("Always")).InnerText = $Config.Quarantine.PluginIDs.Always -join ','
                $pluginIDsElement.AppendChild($xmlDoc.CreateElement("SingleVulnLimitOverrides")).InnerText = $Config.Quarantine.PluginIDs.SingleVulnLimitOverrides -join ','
                $quarantineElement.AppendChild($pluginIDsElement) | Out-Null

                $quarantineElement.AppendChild($xmlDoc.CreateElement("SingleVulnCountLimit")).InnerText = $Config.Quarantine.SingleVulnCountLimit.ToString()
                $quarantineElement.AppendChild($xmlDoc.CreateElement("MaxPatchAge")).InnerText = $Config.Quarantine.MaxPatchAge.ToString()
                $quarantineElement.AppendChild($xmlDoc.CreateElement("MinSystemAge")).InnerText = $Config.Quarantine.MinSystemAge.ToString()
                $quarantineElement.AppendChild($xmlDoc.CreateElement("VIPGroups")).InnerText = $Config.Quarantine.VIPGroups -join ','

                $criteriaElement = $xmlDoc.CreateElement("Criteria")
                foreach ($severity in $Config.Quarantine.Criteria.PSObject.Properties.Name) {
                    $severityConfig = $Config.Quarantine.Criteria.$severity
                    $severityElement = $xmlDoc.CreateElement("Severity")
                    $severityElement.SetAttribute("Name", $severity)
                    $severityElement.SetAttribute("PreMin", $severityConfig.PreMin.ToString())
                    $severityElement.SetAttribute("PreMax", $severityConfig.PreMax.ToString())
                    $severityElement.SetAttribute("Poam", $severityConfig.Poam.ToString())
                    $severityElement.SetAttribute("Quarantine", $severityConfig.Quarantine.ToString())
                    $criteriaElement.AppendChild($severityElement) | Out-Null
                }
                $quarantineElement.AppendChild($criteriaElement) | Out-Null

                $rootElement.AppendChild($quarantineElement) | Out-Null
            }
            'QM4Auth' {
                $rootElement = $xmlDoc.CreateElement("Authorization")
                $regionsElement = $xmlDoc.CreateElement("Regions")

                foreach ($region in $Config.Regions.PSObject.Properties.Name) {
                    $regionElement = $xmlDoc.CreateElement($region)
                    $approvedElement = $xmlDoc.CreateElement("ApprovedForQuarantine")
                    $approvedElement.InnerText = $Config.Regions.$region.ApprovedForQuarantine.ToString().ToLower()
                    $regionElement.AppendChild($approvedElement) | Out-Null
                    $regionsElement.AppendChild($regionElement) | Out-Null
                }

                $rootElement.AppendChild($regionsElement) | Out-Null
            }
        }

        $xmlDoc.AppendChild($rootElement) | Out-Null

        # Validate the XML against the XSD
        $xmlReaderSettings = New-Object System.Xml.XmlReaderSettings
        $xmlReaderSettings.ValidationType = [System.Xml.ValidationType]::Schema
        $xmlReaderSettings.ValidationFlags = [System.Xml.Schema.XmlSchemaValidationFlags]::ProcessInlineSchema -bor [System.Xml.Schema.XmlSchemaValidationFlags]::ProcessSchemaLocation
        $xmlReaderSettings.Schemas.Add($null, $xsdPath)

        $validationErrors = @()
        $xmlReaderSettings.add_ValidationEventHandler({
                param($evtSender, $evtArgs)
                $validationErrors += $evtArgs.Message
            })

        $stringWriter = New-Object System.IO.StringWriter
        $xmlWriter = [System.Xml.XmlWriter]::Create($stringWriter, $xmlDoc.CreateNavigator().Settings)
        $xmlDoc.WriteTo($xmlWriter)
        $xmlWriter.Flush()
        $xmlString = $stringWriter.ToString()

        $stringReader = New-Object System.IO.StringReader($xmlString)
        $xmlReader = [System.Xml.XmlReader]::Create($stringReader, $xmlReaderSettings)
        while ($xmlReader.Read()) { }

        if ($validationErrors.Count -gt 0) {
            throw "XML validation errors: `n$($validationErrors -join "`n")"
        }

        # Save the XML to file
        $xmlDoc.Save($ConfigPath)
        Write-Log -Message "Successfully exported $ConfigType configuration to $ConfigPath"
    } catch {
        $errorMessage = "Error exporting $ConfigType configuration: $($_.Exception.Message)"
        Write-Log -Message $errorMessage
        throw $errorMessage
    }
}

function Import-SecureConfigXML {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory = $true)]
        [String]$Path,

        [Parameter(Mandatory = $false)]
        [string]$LogFile
    )

    try {
        $connParams = Import-Clixml -Path $Path
        if ($null -eq $connParams) {
            Write-Log -Message "Configuration data is empty." -Level ERROR
            throw "Configuration data is empty."
        }
        return $connParams
    } catch {
        Write-Log -Message "Error importing configuration data from $($Path): $($_.Exception.Message)" -Level ERROR
        throw "Error importing configuration data: $($_.Exception.Message)"
    }
}

function Unprotect-SecureString {
    [CmdletBinding()]
    [OutputType([String])]
    param (
        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$SecureString,

        [Parameter(Mandatory = $true)]
        [ValidateSet('User', 'Machine')]
        [string]$EncryptionScope,

        [Parameter(Mandatory = $false)]
        [string]$LogFile
    )

    $BSTR = $null
    try {
        # Check if running as gMSA
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $isGMSA = $currentUser.Name -like '*$'
        
        if ($isGMSA) {
            Write-Log -Message "Running as gMSA account: $($currentUser.Name)" -Level DEBUG
            
            # Always use Machine scope for gMSA
            $EncryptionScope = 'Machine'
        }

        if ($EncryptionScope -eq 'User') {
            $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
            $plainText = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
        } else {
            try {
                $encryptedString = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto([System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString))
                $encryptedData = [Convert]::FromBase64String($encryptedString)
                
                Add-Type -AssemblyName System.Security
                $decryptedData = [System.Security.Cryptography.ProtectedData]::Unprotect(
                    $encryptedData,
                    $null,
                    [System.Security.Cryptography.DataProtectionScope]::LocalMachine
                )
                $plainText = [System.Text.Encoding]::Unicode.GetString($decryptedData)
            }
            catch {
                Write-Log -Message "Machine-level decryption failed: $($_.Exception.Message)" -Level ERROR
                throw
            }
        }
        
        if ([string]::IsNullOrEmpty($plainText)) {
            throw "Decryption resulted in empty string"
        }
        
        return $plainText
    } 
    catch {
        $errorMsg = "Error decrypting SecureString: $($_.Exception.Message)"
        Write-Log -Message $errorMsg -Level ERROR
        throw $errorMsg
    } 
    finally {
        if ($null -ne $BSTR) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
        }
    }
}

function Test-FolderPath {
    param (
        [Parameter(Mandatory = $true)]
        [string[]]$FolderPaths
    )

    foreach ($folderPath in $FolderPaths) {
        if (-not (Test-Path -Path $folderPath -PathType Container)) {
            try {
                New-Item -Path $folderPath -ItemType Directory -ErrorAction Stop | Out-Null
                Write-Log -Message "Created directory: $folderPath"
            } catch {
                Write-Log -Message "Error creating directory: $folderPath. Reason: $($_.Exception.Message)" -Level ERROR
                throw
            }
        } else {
            Write-Log -Message "Verified: $folderPath exists."
        }
    }
}

function Optimize-Directory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceDirectory,

        [Parameter(Mandatory = $false)]
        [string]$ArchiveDirectory,

        [Parameter(Mandatory = $false)]
        [string]$FileFilter = '*',

        [Parameter(Mandatory = $false)]
        [int]$MaxArchiveFiles = 10,

        [Parameter(Mandatory = $false)]
        [int]$MaxRetries = 3
    )

    Write-Log -Message "Starting directory optimization for: $SourceDirectory"

    # Ensure $script:ActiveLogFiles is initialized
    if (-not $script:ActiveLogFiles) {
        $script:ActiveLogFiles = @()
    }

    # Get full paths of active log files
    $activeLogFiles = $script:ActiveLogFiles


 }

Export-ModuleMember -Function 'Convert-SpecializedDateTime',
'Export-QM4Configuration',
'Import-QM4Configuration',
'Import-SecureConfigXML',
'Optimize-Directory',
'Test-FolderPath',
'Unprotect-SecureString'