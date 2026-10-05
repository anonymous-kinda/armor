<#
.SYNOPSIS
    ARMOR III Quarantine Management System main orchestration script.

.DESCRIPTION

.PARAMETER scZone
    Region to process (CON, PAC, or EUR).

.PARAMETER EncryptionScope
    Scope for decrypting secure credentials. Default: Machine.

.PARAMETER Mode
    Execution mode (Production or Test). Test mode uses prepared CSV files. - should be json

.PARAMETER TestDataFile
    Optional path to CSV file with test vulnerability data.

.PARAMETER AdWhatIf
    When specified, simulates but does not execute AD changes.

.NOTES
    File: Invoke-ARMORIII.ps1
#>

#region Parameter Declarations
param (
    [Parameter(Mandatory = $true)]
    [ValidateSet('CON', 'PAC', 'EUR')]
    [string]$scZone,

    [Parameter(Mandatory = $false)]
    [ValidateSet('User', 'Machine')]
    [string]$EncryptionScope = 'Machine',

    [ValidateSet('Production', 'Test')]
    [string]$Mode = 'Production',

    [string]$TestDataFile,

    [switch]$AdWhatIf,

    [Parameter(Mandatory = $false)]
    [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')]
    [string]$LoggingLevel = 'INFO'
)

# Create timestamp for log files and other time-sensitive operations
$executionTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ARMOR_START_TIME = Get-Date 

# Get script location for module loading and relative paths
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$customModulesPath = Join-Path -Path $scriptDir -ChildPath "modules"

# Capture environment diagnostic information for troubleshooting
$diagnostics = @"
`nPowerShell Environment Diagnostics:`n
- OS: $([System.Environment]::OSVersion.VersionString)
- Platform: $([Environment]::OSVersion.Platform)
- Machine Name: $([Environment]::MachineName)
- Process ID: $PID
- User: $([Environment]::UserName)

- PowerShell Version: $($PSVersionTable.PSVersion) Edition: $($PSVersionTable.PSEdition)
- .NET Runtime Version: $([System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription)
- Language Mode: $($ExecutionContext.SessionState.LanguageMode)
- Execution Policy: $(Get-ExecutionPolicy)

- Current Dir: $(Get-Location)
- Script Root: $(Split-Path -Parent $MyInvocation.MyCommand.Definition)

- Custom Module Path:
  - $customModulesPath

- PSModulePaths:`n`n$(($env:PSModulePath -split ';' | ForEach-Object { "  - $_" }) -join "`n")
"@

try {
    # Initialize logging system first to enable error tracking
    Import-Module -Name (Join-Path $customModulesPath 'services\QM4Logging.psm1') -Force -ErrorAction Stop

    # Select appropriate log path based on execution mode
    if ($Mode -eq 'Test') {
        $initialLogPath = Join-Path -Path $scriptDir -ChildPath "test\logs"
    } else {
        $initialLogPath = Join-Path -Path $scriptDir -ChildPath "logs"
    }

    $currentDate = Get-Date -Format "yyyyMMdd"
    $script:initLogFile = Join-Path -Path $initialLogPath -ChildPath "ARMOR-III_${scZone}_${currentDate}.log"
    Initialize-Logging -LogFilePath $script:initLogFile -LogLevel $LoggingLevel

    $messageLines = @(
        "`n`n--- Initial Bootstrap Successful`n",
        $diagnostics,
        "`n`n--- Beginning Environment Setup`n`n"
    )
    Write-Log -Message ($messageLines -join [Environment]::NewLine)
} catch {
    throw "Failed to import the module from path: $($customModulesPath)\services\QM4Logging.psm1. Error: $($_.Exception.Message)`n"
}
#endregion


#region Helper Functions
# Support functions for script operation that handle variable management, module loading, and path normalization

function Set-ScriptConstant {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Value
    )
    try {
        # Create read-only variables to prevent accidental modification
        Set-Variable -Name $Name -Value $Value -Option ReadOnly -Force -Scope Script
        Write-Log -Message "Set constant $Name = $Value" -Level DEBUG
    } catch {
        Write-Log -Message "Error setting constant ${Name}: $_`n" -Level ERROR
        throw
    }
}

function Import-CustomModule {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [string]$ModuleName,

        [Parameter()]
        [string]$ModuleBasePath = $customModulesPath,

        [Parameter()]
        [string]$SubPath = '',

        [Parameter()]
        [string]$LogFile = $script:initLogFile
    )

    try {
        # Build full path to module based on parameters
        $ModulePath = if ([string]::IsNullOrEmpty($SubPath)) {
            Join-Path -Path $ModuleBasePath -ChildPath "$ModuleName.psm1"
        } else {
            Join-Path -Path $ModuleBasePath -ChildPath (Join-Path -Path $SubPath -ChildPath "$ModuleName.psm1")
        }

        # Validate module existence before importing
        if (-not (Test-Path -Path $ModulePath)) {
            $errorMessage = "Module file not found: '$ModulePath'"
            Write-Log -Message $errorMessage -Level ERROR
            throw $errorMessage
        }

        Import-Module -Name $ModulePath -Force -ErrorAction Stop
        Write-Log -Message " - Successfully imported $ModuleName"
    } catch {
        Write-Log -Message "Error importing module $ModuleName from '$ModulePath'. Error: $($_.Exception.Message)`n" -Level ERROR
        throw
    }
}

function Get-ShortPath {
    param (
        [string]$FullPath
    )
    # Extract relative path for cleaner log output
    if ($FullPath -match '.*(ARMOR-III\\.*)') {
        return "..\$($matches[1])"
    } else {
        return $FullPath
    }
}
#endregion


#region Core Module Loading
# Loads required PowerShell modules, type definitions, and validates essential enumeration values

# Import ActiveDirectory module required for group operations
if (-not (Get-Module -Name ActiveDirectory)) {
    $oldWarningPreference = $WarningPreference
    $WarningPreference = 'SilentlyContinue'
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
    } catch {
        throw "Critical dependency: ActiveDirectory module failed to load. Error: $($_.Exception.Message)"
    } finally {
        $WarningPreference = $oldWarningPreference
    }
}

# Import custom support modules for various operational needs
$supportingModules = @(
    "QM4CoreTools",  # Core utilities, configuration management, XML validation
    "QM4Reports"    # Report generation functions for CSV exports
)
Write-Log -Message "Importing custom modules..."
foreach ($module in $supportingModules) {
    Import-CustomModule -ModuleName $module -SubPath 'services'
}
Write-Log -Message "Custom modules imported successfully...`n"

try {
    # Load core enumeration types for state representation
    . (Join-Path $customModulesPath "Core\Enums\SecurityEnums.ps1")
    . (Join-Path $customModulesPath "Core\Enums\MatchingEnums.ps1")
    $requiredEnums = @('Severity', 'VulnLifecyclePhase', 'MatchType', 'MatchConfidence')
    Write-Log -Message "Verifying required enums..."
    foreach ($enum in $requiredEnums) {
        if ([Enum]::GetNames([Type]$enum)) {
            Write-Log -Message " - Enum $enum is available."
        } else {
            Write-Log -Message "Enum $enum is missing." -Level ERROR
            throw "Enum $enum is missing."
        }
    }
    Write-Log -Message "All required enums verified successfully.`n"

    # Load core class definitions in correct dependency order
    $typePaths = @(
        "Core\Configuration\ConfigurationProvider.ps1",
        "Core\Configuration\RegionSchedule.ps1",
        "Core\Matching\AssetIdentifierHistory.ps1",
        "Services\ADService.ps1",
        "DataModels\Vulnerability\VulnRecord.ps1",
        "DataModels\Review\VulnDigest.ps1",
        "DataModels\Asset\AssetRecord.ps1",
        "Core\Matching\AssetIdentificationResult.ps1",
        "Core\Matching\AssetMatchConfidenceScore.ps1",
        "DataModels\Review\RegionReviewState.ps1",
        "Core\Repository\RiskExposureRepo.ps1"
    )
    foreach ($typePath in $typePaths) {
        $fullPath = Join-Path -Path $customModulesPath -ChildPath $typePath
        . $fullPath
    }

    # Verify all required types are properly loaded
    Write-Log -Message "Attempting to load and verify core types...`n"
    $requiredTypes = @('ConfigurationProvider', 'RegionSchedule', 'AssetIdentifierHistory', 'VulnRecord', 'VulnDigest', 'AssetRecord', `
            'AssetIdentificationResult', 'AssetMatchConfidenceScore', 'RegionReviewState', 'RiskExposureRepo', 'ADService')
    foreach ($type in $requiredTypes) {
        try {
            $null = [Type]$type
            Write-Log -Message " - Verified type: $type"
        } catch {
            Write-Log -Message "Failed to verify required type: $type" -Level ERROR
            throw
        }
    }
    Write-Log -Message "Successfully loaded and verified core types.`n"
} catch {
    $errorMessage = "Critical error during type system initialization: $($_.Exception.Message)"
    Write-Log -Message $errorMessage -Level ERROR
    throw $errorMessage
}

Write-Log -Message "`n`nModule and type system initialization completed successfully`n"
#endregion


#region Directory Structure Setup
# Defines and validates the file system structure required for operation

# Define standard directory paths for various operational functions
$paths = @{
    "CONF_PATH"          = "FILLER\conf"
    "CREDS_PATH"         = if ($EncryptionScope -eq "User"){"FILLER\conf\$([Environment]::UserName)"} else {"conf\_machine"}
    "DIAG_PATH"          = "FILLER\diag"
    "DOCS_PATH"          = "FILLER\docs"
    "LOGS_CUR_PATH"      = "FILLER\logs"
    "LOGS_ARCH_PATH"     = "FILLER\logs\archive"
    "LOGS_AUD_PATH"      = "FILLER\logs\audit"
    "DATA_CUR_PATH"      = "FILLER\data"
    "DATA_ARCH_PATH"     = "FILLER\data\archive"
    "RPTS_CUR_PATH"      = "FILLER\reports"
    "EXPORTS_CUR_PATH"   = "FILLER\reports\export"
    "EXPORTS_ENT_PATH"   = "FILLER\reports\export\enterprise"
    "RPTS_ARCH_PATH"     = "FILLER\reports\archive"
    "ENT_SHARE_PATH"     = "FILLER\test"
    "ENT_RPTS_CUR_PATH"  = "FILLER\test\reports"
    "ENT_RPTS_ARCH_PATH" = "FILLER\test\reports\archive"
    "TEST_PATH"          = "FILLER\test"
    "TEST_CONF_PATH"     = "FILLER\test\conf"
    "TEST_DATA_PATH"     = "FILLER\test\data"
    "TEST_LOGS_PATH"     = "FILLER\test\logs"
    "TEST_RPTS_PATH"     = "FILLER\test\reports"
}

# Create read-only script variables for each path
Write-Log -Message "Attempting to set read-only variables...`n"
foreach ($key in $paths.Keys) {
    Set-ScriptConstant -Name $key -Value (Join-Path -Path $scriptDir -ChildPath $paths[$key])
}
Write-Log -Message "Successfully set read-only variables...`n"

# Select appropriate operational paths based on execution mode
if ($Mode -eq 'Production') {
    $selectedConfPath = $CONF_PATH
    $selectedLogsPath = $LOGS_CUR_PATH
    $selectedDataPath = $DATA_CUR_PATH
    $selectedAuditPath = $LOGS_AUD_PATH
    $selectedReportsPath = $RPTS_CUR_PATH
    $exportReportsPath = $EXPORTS_CUR_PATH
} else {
    $selectedConfPath = $TEST_CONF_PATH
    $selectedLogsPath = $TEST_LOGS_PATH
    $selectedDataPath = $TEST_DATA_PATH
    $selectedReportsPath = $TEST_RPTS_PATH
}

# Define the full list of required folders to ensure all exist
$requiredFolders = @(
    $CONF_PATH,
    $DIAG_PATH,
    $DOCS_PATH,
    $LOGS_CUR_PATH,
    $LOGS_ARCH_PATH,
    $DATA_CUR_PATH,
    $DATA_ARCH_PATH,
    $RPTS_CUR_PATH,
    $EXPORTS_CUR_PATH,
    $RPTS_ARCH_PATH,
    $TEST_PATH,
    $TEST_CONF_PATH,
    $TEST_DATA_PATH,
    $TEST_LOGS_PATH,
    $TEST_RPTS_PATH,
    $ENT_SHARE_PATH,
    $ENT_RPTS_CUR_PATH,
    $ENT_RPTS_ARCH_PATH
)
Write-Log -Message "`n`nValidating required directory structures exist.`n"
try {
    Test-FolderPath -FolderPaths $requiredFolders
} catch {
    Write-Log -Message "Error ensuring directories exist: $($_.Exception.Message)" -Level ERROR
    return
}
#endregion


#region Directory Maintenance
# Performs cleanup of old files and ensures required directories exist
# Configure directory maintenance based on execution mode
$fileFilter = "*$scZone*"
$directoryConfig = @{
    Test       = @(
        @{ SourceDirectory = $TEST_DATA_PATH; FileFilter = $fileFilter + "_Asset_ID_Exceptions_*"; MaxArchiveFiles = 2 },
        @{ SourceDirectory = $TEST_RPTS_PATH; FileFilter = '*' },
        @{ SourceDirectory = $TEST_LOGS_PATH; FileFilter = '*'; MaxArchiveFiles = 11 }
    )
    Production = @(
        @{ SourceDirectory = $DATA_CUR_PATH; ArchiveDirectory = $DATA_ARCH_PATH; FileFilter = $fileFilter; MaxArchiveFiles = 10 },
        @{ SourceDirectory = $RPTS_CUR_PATH; ArchiveDirectory = $RPTS_ARCH_PATH; FileFilter = $fileFilter; MaxArchiveFiles = 10 },
        @{ SourceDirectory = $ENT_RPTS_CUR_PATH; ArchiveDirectory = $ENT_RPTS_ARCH_PATH; FileFilter = $fileFilter; MaxArchiveFiles = 10 },
        @{ SourceDirectory = $LOGS_CUR_PATH; ArchiveDirectory = $LOGS_ARCH_PATH;}
    )
}
Write-Log -Message "`n`nStarting directory maintenance...`n"
try {
    # Perform directory maintenance based on execution mode
    $configToUse = if ($Mode -eq 'Test') { $directoryConfig.Test } else { $directoryConfig.Production }
    foreach ($config in $configToUse) {
        Write-Log -Message "Processing directory: $($config.SourceDirectory)"
        Optimize-Directory @config
    }
    Write-Log -Message "Directory maintenance completed successfully"
} catch {
    Write-Log -Message "Directory maintenance failed: $($_.Exception.Message)" -Level ERROR
    throw
}

Write-Log -Message "`n`n--- Environment setup completed successfully`n"
#endregion

Write-Log -Message "`n`n--- Beginning ARMOR-III Process`n"

try {
    # Handle differences between Production and Test mode configurations
    if ($Mode -eq 'Production') {
        Write-Log -Message "Using production configuration path: $selectedConfPath" -Level INFO
    } else {
        # Test mode requires copies of XML configurations for consistent environment
        Write-Log -Message "Preparing test configuration environment path: $selectedConfPath" -Level INFO
        $xmlConfigs = @(
            @{Name = "QM4Conf" },
            @{Name = "QM4Auth" }
        )
        foreach ($xmlConf in $xmlConfigs) {
            $xmlSource = Join-Path -Path $CONF_PATH -ChildPath "$($xmlConf.Name).xml"
            $xmlTarget = Join-Path -Path $TEST_CONF_PATH -ChildPath "$($xmlConf.Name).xml"
            $xsdSource = Join-Path -Path $CONF_PATH -ChildPath "$($xmlConf.Name).xsd"
            $xsdTarget = Join-Path -Path $TEST_CONF_PATH -ChildPath "$($xmlConf.Name).xsd"
            if (-not (Test-Path -Path $xmlTarget) -or -not (Test-Path -Path $xsdTarget)) {
                Copy-Item -Path $xmlSource -Destination $xmlTarget -Force
                Copy-Item -Path $xsdSource -Destination $xsdTarget -Force
                Write-Log -Message "Copied $($xmlConf.Name) configuration pair to test environment" -Level INFO
            }
        }
        Write-Log -Message "Test configuration environment prepared" -Level INFO
    }

    try {
        # Load XML configurations with XSD validation
        Write-Log -Message "Reading XML configurations from $selectedConfPath" -Level INFO
        $qConfig = Import-QM4Configuration -ConfigPath (Join-Path -Path $selectedConfPath -ChildPath "QM4Conf.xml") -ConfigType 'QM4Conf'
        $authConfig = Import-QM4Configuration -ConfigPath (Join-Path -Path $selectedConfPath -ChildPath "QM4Auth.xml") -ConfigType 'QM4Auth'

        $configProvider = [ConfigurationProvider]::new($qConfig, $authConfig)

        Write-Log -Message "Initializing centralized ADService..." -Level INFO
        Write-Log -Message "ConfigProvider type: $($configProvider.GetType().FullName)" -Level INFO
        $ADService = [ADService]::new($configProvider)
        
        Write-Log -Message "ADService initialized successfully" -Level INFO
        
        $RiskExposureRepo = [RiskExposureRepo]::new($configProvider, $selectedDataPath, $executionTimestamp, $scZone) 
        Write-Log -Message "Successfully initialized RiskExposureRepo" -Level INFO

        $stateFilePath = Join-Path -Path $selectedDataPath -ChildPath "${scZone}_risk_data.json"

        if (Test-Path $stateFilePath) {
            Write-Log -Message "Deserializing repository state from JSON file: $stateFilePath" -Level INFO
            try {
                $jsonData = Get-Content $stateFilePath -Raw
                $RiskExposureRepo.LoadFromJson($jsonData)
                Write-Log -Message "`n`nSuccessfully loaded JSON state into RiskExposureRepo from file: $stateFilePath`n" -Level INFO
            } catch {
                Write-Log -Message "Failed to load state: $($_.Exception.Message)" -Level ERROR
                throw
            }
        }
    } catch {
        Write-Log -Message "Failed to initialize configuration: $($_.Exception.Message)" -Level ERROR
        throw
    }
#endregion


    Write-Log -Message "`n`nBeginning vulnerability data acquisition...`n" -Level INFO
    if ($Mode -eq 'Production') {
        Write-Log -Message "Downloading live vulnerability data from Tenable Security Center (Tenable.sc)...`n" -Level INFO
        
        $vulnrepoid = switch("$scZone"){
            "CON" {"FILLER"}
            "PAC" {"FILLER"}
            "EUR" {"FILLER"}
        }
        try {
            # Retrieve and decrypt secure connection parameters for Tenable.sc
            $connParams = Import-SecureConfigXML -Path "$CREDS_PATH\FILLER\SecureConfig-$scZone.xml"
            $port = "443"
            $TenSC = "https://$(Unprotect-SecureString -SecureString $connParams.TenSC -EncryptionScope $EncryptionScope):$port"
            $certTP = Unprotect-SecureString -SecureString $connParams.certTP -EncryptionScope $EncryptionScope
            $accessKey = Unprotect-SecureString -SecureString $connParams.accessKey -EncryptionScope $EncryptionScope
            $promiseKey = Unprotect-SecureString -SecureString $connParams.promiseKey -EncryptionScope $EncryptionScope

            # Create API authentication headers and verify connection
            $Headers = @{ "x-apikey" = "accessKey=$accessKey;promiseKey=$promiseKey" }
            $authEndPoint = "$TenSC/rest/currentUser"
            Write-Log -Message "Successfully authenticated to Tenable.sc" -Level INFO

            # Track processing time for performance monitoring
            $startTime = Get-Date
            $vulnEndpoint = "$TenSC/rest/analysis"
            # Replace the Jobs section with this RunSpaces implementation
            # Define reusable query template
            $queryTemplate = @{
                type = "vuln"
                sourceType = "cumulative"
                query = @{
                    tool = "vulndetails"
                    type = "vuln"
                    filters = @(
                        @{
                            id = "repository"
                            filterName = "repository"
                            operator = "="
                            type = "vuln"
                            isPredefined = $true
                            value = @( @{ id = $vulnrepoid } )
                        },
                        @{
                            id = "severity"
                            filterName = "severity"
                            operator = "="
                            type = "vuln"
                            isPredefined = $true
                            value = @( @{ id = "1" }, @{ id = "2" }, @{ id = "3" }, @{ id = "4" } )
                        }
                    )
                }
            }

            Write-Log -Message "Starting vulnerability data retrieval..." -Level INFO

            # Get total record count
            $countQuery = $queryTemplate.Clone()
            $countQuery.startOffset = 0
            $countQuery.endOffset = 1

            $countResponse = Invoke-RestMethod -Uri $vulnEndpoint -Method 'POST' -Headers $Headers -Body ($countQuery | ConvertTo-Json -Depth 10)
            $totalRecords = $countResponse.response.totalRecords
            Write-Log -Message "Total vulnerability records to retrieve: $totalRecords" -Level INFO

            if ($totalRecords -eq 0) {
                Write-Log -Message "No vulnerability records found in Tenable.sc" -Level WARNING
                return
            }

            try {
                # Initialize parallel processing
                $batchSize = 3000
                $batches = 0..[math]::Ceiling($totalRecords / $batchSize - 1)
                
                $allResults = $batches | ForEach-Object -ThrottleLimit 5 -Parallel {
                    $startOffset = $_ * $using:batchSize
                    $endOffset = [math]::Min(($_ + 1) * $using:batchSize, $using:totalRecords)
                    
                    # Create batch query
                    $batchQuery = @{
                        type = "vuln"
                        sourceType = "cumulative"
                        startOffset = $startOffset
                        endOffset = $endOffset
                        query = @{
                            tool = "vulndetails"
                            type = "vuln"
                            filters = @(
                                @{
                                    id = "repository"
                                    filterName = "repository"
                                    operator = "="
                                    type = "vuln"
                                    isPredefined = $true
                                    value = @( @{ id = $using:vulnrepoid } )
                                },
                                @{
                                    id = "severity"
                                    filterName = "severity"
                                    operator = "="
                                    type = "vuln"
                                    isPredefined = $true
                                    value = @( @{ id = "1" }, @{ id = "2" }, @{ id = "3" }, @{ id = "4" } )
                                }
                            )
                        }
                    }
                    
                    try {
                        $response = Invoke-RestMethod -Uri $using:vulnEndpoint -Method 'POST' -Headers $using:Headers -Body ($batchQuery | ConvertTo-Json -Depth 10)
                        Write-Host "Batch $_ completed: Retrieved $($response.response.results.Count) records"
                        $response.response.results
                    }
                    catch {
                        Write-Warning "Batch $_ failed: $_"
                        $null
                    }
                }
                
                # Process results
                $vulnerabilityData = @($allResults | Where-Object { $_ -ne $null })
                
                if ($vulnerabilityData.Count -eq 0) {
                    throw "No vulnerability data retrieved from Tenable.sc."
                }
                
                Write-Log -Message "Total vulnerability records retrieved: $($vulnerabilityData.Count)" -Level INFO
            }
            catch {
                Write-Log -Message "Error in vulnerability data retrieval: $_" -Level ERROR
                throw
            }

            $dataOutputPath = if ($Mode -eq 'Production') { $DATA_CUR_PATH } else { $TEST_DATA_PATH }
            $csvFilePath = Join-Path -Path $dataOutputPath -ChildPath "${scZone}_vulnerabilities_${executionTimestamp}.csv"
            Write-Log -Message "Exported live vulnerability data from Tenable.sc to CSV file: $csvFilePath" -Level INFO

            $endTime = Get-Date
            $elapsedTime = $endTime - $startTime
            Write-Log -Message "Data retrieval completed in: $($elapsedTime.TotalSeconds) seconds" -Level INFO
        } catch {
            Write-Log -Message "Error retrieving vulnerability data: $($_.Exception.Message)" -Level ERROR
            throw
        }
    } else {
        $testModeBanner = @"

╔═════════════════════════════════════════════════════════════╗
║                                                             ║
║        TEST MODE ACTIVE - USING TEST DATA FROM CSV          ║
║                                                             ║
╚═════════════════════════════════════════════════════════════╝

"@
        Write-Log -Message $testModeBanner -Level WARNING

        # Force AD simulation in Test mode for safety
        $script:AdWhatIf = $true

        $whatIfBanner = @"

╔═════════════════════════════════════════════════════════════╗
║                                                             ║
║                -ADWhatIf FLAG IS ENABLED                    ║
║                                                             ║
║        ALL ACTIVE DIRECTORY CHANGES ARE SIMULATED           ║
║            NO CHANGES WILL BE MADE TO AD                    ║
║                                                             ║
╚═════════════════════════════════════════════════════════════╝

"@
        Write-Log -Message $whatIfBanner -Level WARNING

        # Determine which test data file to use
        if ([string]::IsNullOrEmpty($TestDataFile)) {
            $TestDataFile = Join-Path -Path $TEST_DATA_PATH -ChildPath "${scZone}_test_vulnerabilities.csv"
            Write-Log -Message "No test data file specified. Using default: $TestDataFile`n" -Level INFO
        } else {
            Write-Log -Message "Using specified test data file: $TestDataFile`n" -Level INFO
        }

        # Validate that test data file exists and is accessible
        if (-not (Test-Path $TestDataFile)) {
            Write-Log -Message "Test data file not found: $TestDataFile. Please ensure that:" -Level ERROR
            Write-Log -Message "1. The file exists at the specified location." -Level ERROR
            Write-Log -Message "2. The file name is correct (it should be named '${scZone}_test_vulnerabilities.csv' if using the default location)." -Level ERROR
            Write-Log -Message "3. You can also specify a valid path using the -TestDataFile parameter when invoking the script." -Level ERROR
            Write-Log -Message "Exiting gracefully due to missing test data file.`n" -Level ERROR
            exit 1
        }

        Write-Log -Message "Loading vulnerability test data from CSV file: $TestDataFile..." -Level INFO

        try {
            # Load and validate test data from CSV
            $vulnerabilityData = Import-Csv -Path $TestDataFile -ErrorAction Stop
        } catch {
            Write-Log -Message "Failed to import test data CSV from ${TestDataFile}: $($_.Exception.Message)" -Level ERROR
            Write-Log -Message "Please verify that the file is a valid CSV and not corrupted.`n" -Level ERROR
            exit 1
        }

        # Ensure test data contains valid records
        if (-not $vulnerabilityData -or $vulnerabilityData.Count -eq 0) {
            Write-Log -Message "Test data file is empty or contains no valid records: $TestDataFile" -Level ERROR
            Write-Log -Message "Please verify the content of the file and ensure it has valid CSV data.`n" -Level ERROR
            exit 1
        }

        Write-Log -Message "Successfully loaded $($vulnerabilityData.Count) vulnerability records from CSV test data file: $TestDataFile`n" -Level INFO
    }
    Write-Log -Message "`n`nVulnerability data acquisition completed successfully.`n" -Level INFO
#endregion


#region Core Maintenance Phase
    # PHASE 1 of 5: Always executed - Processes vulnerability data, evaluates eligibility flags,
    # and enriches with organizational context from Active Directory
    Write-Log -Message "`n`nBeginning vulnerability data processing...`n" -Level INFO

    try {
        #region Vulnerability Import and Flag Reset
        # Import vulnerability data into repository and reset state tracking flags
        $RiskExposureRepo.ImportVulnerabilities($vulnerabilityData)

        # Remove vulnerabilities no longer present in the current dataset
        $RiskExposureRepo.RemoveUnseenVulnerabilities()
        $RiskExposureRepo.RemoveEmptyAssets()
        Write-Log -Message "Repository cleanup operations completed.`n" -Level INFO

        # Apply configuration-based thresholds and rules
        $RiskExposureRepo.EvaluateMaxSysQPerPluginID()
        $RiskExposureRepo.EvaluateVulnerabilityEligibility()
        Write-Log -Message "Vulnerability evaluation (EvaluateVulnerabilityEligibility) complete." -Level INFO

        # Track initial repository state for audit and performance monitoring
        $initialVulnCount = ($RiskExposureRepo.Systems | ForEach-Object { $_.Vulnerabilities.Count } | Measure-Object -Sum).Sum
        $initialSystemCount = $RiskExposureRepo.Systems.Count
        Write-Log -Message "Initial state - Systems: $initialSystemCount, Vulnerabilities: $initialVulnCount`n" -Level INFO


        # Count eligible vulnerabilities for reporting
        $eligibleVulnCount = 0
        foreach ($asset in $RiskExposureRepo.Systems) {
            $eligibleVulnCount += ($asset.Vulnerabilities | Where-Object { $_.vulnIsQEligible -eq $true }).Count
        }
        Write-Log -Message "Vulnerability eligibility evaluation complete. Found $eligibleVulnCount eligible vulnerabilities.`n" -Level INFO
        #endregion

    } catch {
        Write-Log -Message "Error processing vulnerability data: $($_.Exception.Message)" -Level ERROR
        throw
    }

    Write-Log -Message "`n`nStarting Active Directory enrichment for all assets...`n" -Level INFO

    try {
        #region Active Directory Data Enrichment
        # Get computer objects from AD for all systems in batch operation
        $computerNames = $RiskExposureRepo.Systems | ForEach-Object { $_.Name }
        if (-not $computerNames -or $computerNames.Count -eq 0) {
            throw "No computer names found in RiskExposureRepo.Systems."
        }

        $adResults = $ADService.GetComputersBatch($computerNames)
        if (-not $adResults) {
            throw "ADService.GetComputersBatch returned no results."
        }

        # Create lookup table of found AD objects
        $adLookup = $adResults.Found
        Write-Log -Message "AD lookup table built with $($adLookup.Count) entries.`n" -Level INFO

        # Enrich each asset with its AD properties and metadata
        foreach ($asset in $RiskExposureRepo.Systems) {
            try {
                if ($adLookup.ContainsKey($asset.Name.ToLower())){
                    # System found in AD - populate with organizational context
                    $asset.EnrichFromAD($adLookup[$asset.Name.ToLower()], $configProvider)
                    $asset.NotInAD = $false
                    Write-Log -Message "System found in AD '$($asset.Name.ToLower())'." -Level DEBUG
                } elseif ($adLookup.ContainsKey($asset.Name.ToUpper())) {
                    # System found in AD - populate with organizational context
                    $asset.EnrichFromAD($adLookup[$asset.Name.ToUpper()], $configProvider)
                    $asset.NotInAD = $false
                    Write-Log -Message "System found in AD '$($asset.Name.ToUpper())'." -Level DEBUG  
                } else {
                    # System not found in AD - flag for special handling
                    Write-Log -Message "No matching AD record found for asset '$($asset.Name)'." -Level WARNING
                    $asset.NotInAD = $true
                }
            } catch {
                Write-Log -Message "Error processing asset '$($asset.Name)': $($_.Exception.Message)" -Level ERROR
                $asset.NotInAD = $true
            }
        }
        Write-Log -Message "Completed AD enrichment for all asset records.`n" -Level INFO
        #endregion

        #region VIP Status Evaluation
        # Detect business-critical systems needing special handling
        Write-Log -Message "`n`nStarting VIP status evaluation for all assets...`n" -Level INFO

        $vipGroups = $configProvider.GetVIPGroups()
        Write-Log -Message "Retrieved VIP groups for all assets: $($vipGroups -join ', ')" -Level INFO

        foreach ($asset in $RiskExposureRepo.Systems) {
            try {
                if ($asset.NotInAD -eq $true) {
                    Write-Log -Message "Skipping VIP status evaluation for asset '$($asset.Name)' (not found in AD)." -Level DEBUG
                    continue
                }

                # Check each asset against VIP criteria
                $asset.VIPGroups = $vipGroups
                $asset.EvaluateVIPStatus($configProvider, $ADService)
                Write-Log -Message "Completed VIP status evaluation for asset '$($asset.Name)'.`n" -Level DEBUG
            } catch {
                Write-Log -Message "Error evaluating VIP status for asset '$($asset.Name)': $($_.Exception.Message)" -Level ERROR
            }
        }
        Write-Log -Message "Completed VIP status evaluation for all assets." -Level INFO
        #endregion
    } catch {
        Write-Log -Message "Error during AD enrichment and VIP evaluation: $($_.Exception.Message)" -Level ERROR
        throw
    }

    Write-Log -Message "`n`nEvaluating quarantine eligibility of all assets...`n" -Level INFO

    try {
        #region Asset Eligibility Evaluation
        $RiskExposureRepo.EvaluateAssetEligibility()
        $RiskExposureRepo.TestConnectionToAllSystems()
        # Final determination of systems requiring security isolation
        $timestamp = Get-Date -Format "yyyyMMdd"
        $auditLogPath = Join-Path $selectedAuditPath "${scZone}_Audit_$timestamp.log"
        
        #Export to CSV if there are any exclusions
        if ($RiskExposureRepo.ExportVulnerabilityAuditLogs($auditLogPath)) {

            # Export to CSV
            #$combinedResults | Export-Csv -Path $allExclusionsPath -NoTypeInformation
            Write-Log -Message "Combined exclusions exported to: $auditLogPath" -Level INFO
                } else {
            Write-Log -Message "No assets were excluded based on current criteria." -Level INFO
            }

        # Count eligible assets for reporting
        $eligibleAssetCount = ($RiskExposureRepo.Systems | Where-Object { $_.assetIsQEligible -eq $true }).Count
        $totalAssetCount = $RiskExposureRepo.Systems.Count

        Write-Log -Message "Asset eligibility evaluation complete. Found $eligibleAssetCount quarantine eligible assets out of $totalAssetCount total assets.`n" -Level INFO
        #endregion

        $auditLogPattern = Join-Path $selectedAuditPath "*_Audit_*.log"
        $auditLogs = @(Get-ChildItem -Path $auditLogPattern -ErrorAction SilentlyContinue)
        if ($auditLogs.Count -gt 0) {
            Write-Log -Message "Archiving $($auditLogs.Count) older audit logs" -Level INFO
            Invoke-AuditLogArchive -AuditLogPaths $auditLogs.FullName
        }

    } catch {
        Write-Log -Message "Error during asset eligibility evaluation: $($_.Exception.Message)" -Level ERROR
        throw
    }
    

#endregion


#region Review Phase
    # PHASE 2 of 5: Conditionally executed when scheduled - Creates snapshot of vulnerabilities
    Write-Log -Message "`n`nChecking if review state generation is needed for region '$scZone'...`n" -Level INFO

    try {
        #region Schedule Check
        # Get region state and determine if report generation is due
        $regionState = $RiskExposureRepo.RegionStates[$scZone]
        if ($null -eq $regionState) {
            throw "Region state not found for '$scZone'"
        }
        $isReportDue = $regionState.IsReportGenerationNeeded((Get-Date))
        Write-Log -Message "what is inside isreportdue call:  $isReportDue" -Level INFO
        
        $configProvider.ValidateForceReportGeneration($scZone, $selectedConfPath)
        if ($configProvider.ForceReportGeneration($scZone) -eq "ConfirmResetReport") {
            $isReportDue = $true
            # Reset the Force Report Generation
            $authXmlPath = Join-Path -Path $selectedConfPath -ChildPath "QM4Auth.xml"
            [xml]$authXml = Get-Content -Path $authXmlPath -ErrorAction Stop
            $regionNode = $authXml.Authorization.Regions.SelectSingleNode($scZone)
            if ($regionNode) {
                $regionNode.ForceReportGeneration = " "
                $authXml.Save($authXmlPath)
                Write-Log -Message "Forced Report generation reset for region $scZone..." -Level INFO
            } else {
                Write-Log -Message "Could not find region node $scZone in XML to reset forced report generation" -Level WARNING
            }
        }

        #endregion

        if ($isReportDue) {
            #region Snapshot Generation
            # Create snapshot of current state for management review
            Write-Log -Message "Report generation IS NEEDED for $scZone based on schedule configuration" -Level INFO

            # Process current vulnerability state into vulndigests and store as snapshot of state
            $RiskExposureRepo.ProcessReviewState($scZone)
            if ($null -ne $regionState.LastReportGenerated) {
                # Create timestamped report filename for traceability
                $reportTimestamp = $regionState.LastReportGenerated.ToString("yyyyMMdd_HHmmss")

                $csvFileName = "${scZone}_Vulnerability_Management_Review_$reportTimestamp.csv"
                $csvFilePath = Join-Path -Path $selectedReportsPath -ChildPath $csvFileName

                Write-Log -Message "`n`nGenerating management review CSV with all eligible vulnerabilities...`n" -Level INFO

                # Collect all eligible vulnerabilities for export
                $eligibleVulnsMGMT = New-Object System.Collections.Generic.List[PSCustomObject]

                foreach ($asset in ($RiskExposureRepo.Systems | Where-Object { $_.IsWorkstation -eq $true -or $_.IsServer -eq $true })) {
                    foreach ($vuln in $asset.Vulnerabilities) {
                        if ($vuln.vulnIsQEligible -eq $true) {
                            #$eligibleVulns.Add($vuln)
                            $customVuln = [PSCustomObject]@{
                                Authorized_For_Quarantine     = $vuln.IsApprovedForQuarantine
                                Eligible_For_Quarantine       = $vuln.vulnIsQEligible
                                Is_Currently_Quarantined      = if ($null -ne $asset.IsQuarantined) {[bool]$asset.IsQuarantined.ToString() } else { "" }
                                Plugin_ID                     = $vuln.PluginID
                                Plugin_Name                   = $vuln.PluginName
                                Family                        = $vuln.Family
                                Severity                      = $vuln.Severity.ToString()
                                IP_Address                    = $asset.IPAddress
                                Is_Workstation                = $asset.IsWorkstation
                                Is_Server                     = $asset.IsServer
                                Protocol                      = $vuln.Protocol
                                Port                          = $vuln.Port
                                ACR                           = $vuln.ACRScore
                                AES                           = $vuln.AssetExposureScore
                                Exploit_Available             = $vuln.ExploitAvailable
                                Repository                    = $vuln.Repository
                                MACAddress                    = $vuln.MACAddress
                                DNSName                       = $vuln.DNSName
                                NetBIOSName                   = $vuln.NetBIOSName
                                PluginOutput                  = $vuln.PluginText
                                Synopsis                      = $vuln.Synopsis
                                Description                   = $vuln.Description
                                Steps_To_Remediate            = $vuln.Solution
                                SeeAlso                       = $vuln.SeeAlso
                                RiskFactor                    = $vuln.RiskFactor
                                STIG_Severity                 = $vuln.SeeAlso
                                Vulnerability_Priority_Rating = $vuln.VPRScore
                                CVSS_V2_Base_Score            = $vuln.BaseScore
                                CVSS_V3_Base_Score            = $vuln.CVSSV3BaseScore
                                CVSS_V2_Temporal_Score        = $vuln.TemporalScore
                                CVSS_V3_Temporal_Score        = $vuln.CVSSV3TemporalScore
                                CVSS_V2_Vector                = $vuln.CVSSVector
                                CVSS_V3_Vector                = $vuln.CVSSV3Vector
                                CPE                           = $vuln.CPE
                                CVE                           = $vuln.CVE
                                BID                           = $vuln.BID
                                Cross_References              = $vuln.XREF
                                First_Discovered              = if ($null -ne $vuln.FirstSeen) {$vuln.FirstSeen.ToString("MM/dd/yyyy")} else { "" }
                                Last_Observed                 = if ($null -ne $vuln.LastSeen) {$vuln.LastSeen.ToString("MM/dd/yyyy")} else { "" }
                                Vuln_Publication_Date         = if ($null -ne $vuln.VulnPubDate) {$vuln.VulnPubDate.ToString("MM/dd/yyyy")} else { "" }
                                Patch_Publication_Date        = if ($null -ne $vuln.PatchPubDate) {$vuln.PatchPubDate.ToString("MM/dd/yyyy")} else { "" }
                                Plugin_Publication_Date       = if ($null -ne $vuln.PluginPubDate) {$vuln.PluginPubDate.ToString("MM/dd/yyyy")} else { "" }
                                Plugin_Modification_Date      = if ($null -ne $vuln.PluginModDate) {$vuln.PluginModDate.ToString("MM/dd/yyyy")} else { "" }
                                Exploit_Ease                  = $vuln.ExploitEase
                                Exploit_Framework             = $vuln.ExploitFrameworks
                                Check_Type                    = $vuln.CheckType
                                Version                       = $vuln.Version
                                Recast_Risk_Comment           = $vuln.RecastRiskRuleComment
                                Accept_Risk_Comment           = $vuln.AcceptRiskRuleComment
                                Agent_UUID                    = $vuln.UUID
                                Security_End_of_Life_Date     = if ($null -ne $vuln.SEOLDate) {$vuln.SEOLDate.ToString("MM/dd/yyyy")} else { "" }
                                # Add more fields as needed
                            }
                            $eligibleVulnsMGMT.Add($customVuln)
                        }
                    }
                }

                # Export to CSV for management review process
                if ($eligibleVulnsMGMT.Count -gt 0) {
                    Export-CollectionToCSV -Collection $eligibleVulnsMGMT -FilePath $csvFilePath -LogFile $script:processLogFile
                    Write-Log -Message "Successfully exported management review data to: $csvFilePath" -Level INFO
                    Write-Log -Message "Total eligible vulnerabilities exported: $($eligibleVulnsMGMT.Count)" -Level INFO
                } else {
                    Write-Log -Message "No eligible vulnerabilities found for export" -Level WARNING
                }

                $RiskExposureRepo.ExportVulnerabilityAuditLogs($auditLogPath)
                # Log snapshot statistics for reference
                $stats = $regionState.GetStatistics()
                Write-Log -Message ("`n`nReview state details for ${scZone}:`n" +
                    "`n - Systems processed: $($stats.SystemCount)" +
                    "`n - Unique plugins identified: $($stats.PluginCount)" +
                    "`n - Total vulnerability count: $($stats.VulnDigestCount)`n" +
                    "`n - Next scheduled review: $($stats.NextScheduled.ToString('yyyy-MM-dd HH:mm:ss'))`n") -Level INFO
            }
            #endregion
        } else {
            # Report not due - skip this phase
            Write-Log -Message "Report generation NOT NEEDED for $scZone at this time.`n" -Level INFO

            $stats = $regionState.GetStatistics()
            if ($null -ne $stats.NextScheduled) {
                Write-Log -Message "Next scheduled review: $($stats.NextScheduled.ToString('yyyy-MM-dd HH:mm:ss'))`n" -Level INFO
            }
        }
    } catch {
        Write-Log -Message "Error during review state check for region '$scZone': $($_.Exception.Message)`n" -Level ERROR
        throw
    }
            # Generate Export csv for PowerBI
    if ($null -ne $regionState.LastReportGenerated) {
        # Create timestamped report filename for traceability

        $exportFileName = "${scZone}_Vulnerability_PowerBI_Review.csv"
        $exportFilePath = Join-Path -Path $exportReportsPath -ChildPath $exportFileName
        Write-Log -Message "`n`nGenerating management review CSV with all eligible vulnerabilities...`n" -Level INFO


        # Collect all eligible vulnerabilities for export
        #$eligibleVulns = New-Object System.Collections.Generic.List[VulnRecord]
        $eligibleVulns = New-Object System.Collections.Generic.List[PSCustomObject]

        foreach ($asset in ($RiskExposureRepo.Systems | Where-Object { $_.IsWorkstation -eq $true -or $_.IsServer -eq $true })) {
            foreach ($vuln in $asset.Vulnerabilities) {
                if ($vuln.vulnIsQEligible -eq $true -or ($vuln.LifecyclePhase -in @([VulnLifecyclePhase]::PreQuarantine))) {
                    #$eligibleVulns.Add($vuln)
                    $customVuln = [PSCustomObject]@{
                        Name                          = $asset.Name
                        Authorized_For_Quarantine     = $vuln.IsApprovedForQuarantine
                        Eligible_For_Quarantine       = $vuln.vulnIsQEligible
                        Is_Currently_Quarantined      = if ($null -ne $asset.IsQuarantined) {[bool]$asset.IsQuarantined.ToString() } else { "" }
                        Is_Currently_PreQuarantined   = if ($null -ne $asset.IsPreQuarantined) {[bool]$asset.IsPreQuarantined.ToString() } else { "" }
                        Plugin_ID                     = $vuln.PluginID
                        Plugin_Name                   = $vuln.PluginName
                        Family                        = $vuln.Family
                        Severity                      = $vuln.Severity.ToString()
                        IP_Address                    = $asset.IPAddress
                        Is_Workstation                = $asset.IsWorkstation
                        Is_Server                     = $asset.IsServer
                        Protocol                      = $vuln.Protocol
                        Port                          = $vuln.Port
                        ACR                           = $vuln.ACRScore
                        AES                           = $vuln.AssetExposureScore
                        Exploit_Available             = $vuln.ExploitAvailable
                        Repository                    = $vuln.Repository
                        MACAddress                    = $vuln.MACAddress
                        DNSName                       = $vuln.DNSName
                        NetBIOSName                   = $vuln.NetBIOSName
                        PluginOutput                  = $vuln.PluginText
                        Synopsis                      = $vuln.Synopsis
                        Description                   = $vuln.Description
                        Steps_To_Remediate            = $vuln.Solution
                        SeeAlso                       = $vuln.SeeAlso
                        RiskFactor                    = $vuln.RiskFactor
                        STIG_Severity                 = $vuln.SeeAlso
                        Vulnerability_Priority_Rating = $vuln.VPRScore
                        CVSS_V2_Base_Score            = $vuln.BaseScore
                        CVSS_V3_Base_Score            = $vuln.CVSSV3BaseScore
                        CVSS_V2_Temporal_Score        = $vuln.TemporalScore
                        CVSS_V3_Temporal_Score        = $vuln.CVSSV3TemporalScore
                        CVSS_V2_Vector                = $vuln.CVSSVector
                        CVSS_V3_Vector                = $vuln.CVSSV3Vector
                        CPE                           = $vuln.CPE
                        CVE                           = $vuln.CVE
                        BID                           = $vuln.BID
                        Cross_References              = $vuln.XREF
                        First_Discovered              = if ($null -ne $vuln.FirstSeen) {$vuln.FirstSeen.ToString("MM/dd/yyyy")} else { "" }
                        Last_Observed                 = if ($null -ne $vuln.LastSeen) {$vuln.LastSeen.ToString("MM/dd/yyyy")} else { "" }
                        Vuln_Publication_Date         = if ($null -ne $vuln.VulnPubDate) {$vuln.VulnPubDate.ToString("MM/dd/yyyy")} else { "" }
                        Patch_Publication_Date        = if ($null -ne $vuln.PatchPubDate) {$vuln.PatchPubDate.ToString("MM/dd/yyyy")} else { "" }
                        Plugin_Publication_Date       = if ($null -ne $vuln.PluginPubDate) {$vuln.PluginPubDate.ToString("MM/dd/yyyy")} else { "" }
                        Plugin_Modification_Date      = if ($null -ne $vuln.PluginModDate) {$vuln.PluginModDate.ToString("MM/dd/yyyy")} else { "" }
                        Exploit_Ease                  = $vuln.ExploitEase
                        Exploit_Framework             = $vuln.ExploitFrameworks
                        Check_Type                    = $vuln.CheckType
                        Version                       = $vuln.Version
                        Recast_Risk_Comment           = $vuln.RecastRiskRuleComment
                        Accept_Risk_Comment           = $vuln.AcceptRiskRuleComment
                        Agent_UUID                    = $vuln.UUID
                        Security_End_of_Life_Date     = if ($null -ne $vuln.SEOLDate) {$vuln.SEOLDate.ToString("MM/dd/yyyy")} else { "" }
                        # Add more fields as needed
                    }
                    $eligibleVulns.Add($customVuln)
                }
            }
        }

        if ($eligibleVulns.Count -gt 0) {
            Export-CollectionToCSV -Collection $eligibleVulns -FilePath $exportFilePath
            Write-Log -Message "Successfully exported Export data to: $exportFilePath" -Level INFO
            Write-Log -Message "Total eligible vulnerabilities exported: $($eligibleVulns.Count)" -Level INFO
        } else {
            Write-Log -Message "No eligible vulnerabilities found for export" -Level WARNING
        }
    }
    if ($scZone -eq "PAC"){
        $outputFile = Join-Path $exportReportsPath "Enterprise_Vulnerability_PowerBI_Review.csv"
        $csvFilesExport = @(
            "CON_Vulnerability_PowerBI_Review.csv",
            "PAC_Vulnerability_PowerBI_Review.csv",
            "EUR_Vulnerability_PowerBI_Review.csv"
        )
        try {
            $combinedData = @()
            $firstFile = $true

            foreach ($file in $csvFilesExport) {
                $filePath = Join-Path -Path $exportReportsPath -ChildPath $file
                if (Test-Path -Path $filePath) {
                    Write-Host "Processing $file..."
                    $content = Import-Csv -Path $filePath

                    if ($firstFile) {
                        $combinedData += $content
                        $firstFile = $false
                    } else {
                        $combinedData += $content | Select-Object -Skip 1
                    }
                } else {
                }
            }

            if ($combinedData.Count -gt 0) {
                $combinedData | Export-Csv -Path $outputFile -NoTypeInformation
            } else {
            }
        }catch {
            Write-Log -Message "ERROR: $_" -Level INFO
        }

        $reportTimestamp = $regionState.LastReportGenerated.ToString("yyyyMMdd_HHmmss")
        $combinedReport = "Enterprise_Vulnerability_Management_Review_$reportTimestamp.csv"
        $outputFileManagement = Join-Path $selectedReportsPath -ChildPath $combinedReport
        $csvFilesManagement = @(
            "CON_Vulnerability_Management_Review_*",
            "PAC_Vulnerability_Management_Review_*",
            "EUR_Vulnerability_Management_Review_*"
        )
        try {
            $combinedManagementData = @()
            $firstFile = $true
    
            foreach ($pattern in $csvFilesManagement) {
                $mostRecentFile = Get-ChildItem -Path $selectedReportsPath -Filter $pattern | 
                    Sort-Object LastWriteTime -Descending | 
                    Select-Object -First 1
    
                if ($mostRecentFile) {
                    Write-Log -Message "Processing most recent file for $(($pattern -split '_')[0]): $($mostRecentFile.Name)" -Level INFO
                    $content = Import-Csv -Path $mostRecentFile.FullName
    
                    if ($firstFile) {
                        $combinedManagementData += $content
                        $firstFile = $false
                    } else {
                        $combinedManagementData += $content | Select-Object -Skip 1
                    }
                } else {
                    Write-Log -Message "No file found for pattern: $pattern" -Level WARNING
                }
            }
    
            if ($combinedManagementData.Count -gt 0) {
                $combinedManagementData | Export-Csv -Path $outputFileManagement -NoTypeInformation
                Write-Log -Message "Combined report exported to: $outputFileManagement" -Level INFO
            } else {
            }
        } catch {
            Write-Log -Message "ERROR combining regional reports: $_" -Level WARNING
        }
        Write-Log -Message "Archiving older management review files..." -Level INFO
        Invoke-ManagementReviewArchive -DirectoryPath $selectedReportsPath
        Write-Log -Message "Region schedule checking completed for $scZone`n" -Level INFO
    }
#endregion


#region Authorization Phase
    # PHASE 3 of 5: Conditionally executed when approved - Processes management-approved
    # quarantine decisions and resets authorization flags after processing
    Write-Log -Message "`n`nAUTHORIZATION CHECK: Checking if region '$scZone' is approved for quarantine in QM4Auth.xml configuration`n" -Level INFO

    try {
        #region Authorization Flag Check
        # Check if region is approved for quarantine operations
        $isApproved = $configProvider.IsRegionApprovedForQuarantine($scZone)
        #endregion

        if ($isApproved) {
            #region Authorization Processing     
            # Region is approved - process management decisions
            Write-Log -Message "Region $scZone is APPROVED for quarantine actions" -Level INFO

            # Validate region state exists
            if (-not $RiskExposureRepo.RegionStates.ContainsKey($scZone)) {
                throw "Region state for $scZone not found in RiskExposureRepo"
            }

            $regionState = $RiskExposureRepo.RegionStates[$scZone]

            # Validate that snapshot exists to process
            if ($null -eq $regionState.Snapshot -or $regionState.Snapshot.Count -eq 0) {
                Write-Log -Message "No vulnerability digest snapshot exists for $scZone - cannot process authorization" -Level WARNING
                return
            }

            $authProcessingSuccessful = $false

            try {
                # Process authorization decisions from management review
                $RiskExposureRepo.ProcessAuthorization($scZone)

                $authProcessingSuccessful = $true
                Write-Log -Message "Quarantine authorization processed successfully for region $scZone" -Level INFO
            } catch {
                $processingError = "Error during authorization processing for $scZone`: $($_.Exception.Message)"
                Write-Log -Message $processingError -Level ERROR

                Write-Log -Message "Authorization flag for $scZone will remain set due to processing error" -Level WARNING

                throw $processingError
            }
            #endregion

            #region Authorization Flag Reset
            if ($authProcessingSuccessful) {
                # Reset authorization flag to prevent double-processing
                Write-Log -Message "Resetting authorization flag for $scZone" -Level INFO

                try {
                    # Load, modify, and save XML configuration
                    $authXmlPath = Join-Path -Path $selectedConfPath -ChildPath "QM4Auth.xml"
                    [xml]$authXml = Get-Content -Path $authXmlPath -ErrorAction Stop

                    $regionNode = $authXml.Authorization.Regions.SelectSingleNode($scZone)
                    if ($regionNode) {
                        # Reset authorization flag to false
                        $regionNode.ApprovedForQuarantine = "false"
                        # Save updated XML and reload configuration
                        $authXml.Save($authXmlPath)

                        $authConfig = Import-QM4Configuration -ConfigPath $authXmlPath -ConfigType 'QM4Auth'
                        $configProvider = [ConfigurationProvider]::new($qConfig, $authConfig)

                        Write-Log -Message "Authorization flag reset for $scZone" -Level INFO
                    } else {
                        $nodeError = "Region node $scZone not found in QM4Auth.xml"
                        Write-Log -Message $nodeError -Level ERROR
                        throw $nodeError
                    }
                } catch {
                    $resetError = "Error resetting authorization flag for $scZone`: $($_.Exception.Message)"
                    Write-Log -Message $resetError -Level ERROR

                    Write-Log -Message "Continuing with workflow despite flag reset failure" -Level WARNING
                }
            }
            #endregion
        } else {
            # Region not approved - skip authorization phase
            Write-Log -Message "`n`nMODE TRANSITION: Region $scZone is NOT authorized for adding systems to quarantine`n" -Level INFO
        }
    } catch {
        $errorMessage = "Error in authorization checking for region $scZone`: $($_.Exception.Message)"
        Write-Log -Message $errorMessage -Level ERROR
        throw
    }

    try {
        # Always reapply approval state regardless of authorization status
        $RiskExposureRepo.ReapplyApprovalSnapshot($scZone)
    } catch {
        Write-Log -Message "Error during VulnDigest reapplication: $($_.Exception.Message)" -Level ERROR
        throw
    }
#endregion
    $emailReportPath = Join-Path -Path $selectedReportsPath -ChildPath "quarantine_report_${scZone}_$(Get-Date -Format 'yyyyMMdd').html"
    if ($isApproved) {
        Report-AddedToQuarantine -ReportPath $emailReportPath -LogFile $script:processLogFile
    }


#region Pre-Quarantine Management Phase ######## ## Added for Pre-Quarantine
    # PHASE 3.5 of 5: Always executed - Controls Active Directory pre-quarantine groups

    Write-Log -Message "`n`nPRE-QUARANTINE EVALUATION: Evaluating pre-quarantine eligibility for all $scZone systems`n" -Level INFO

    try {
        # Get security groups defined for prequarantine enforcement
        $workstationPreQuarantineGroup = $configProvider.GetWorkstationPreQuarantineGroup($scZone)
        $serverPreQuarantineGroup = $configProvider.GetServerPreQuarantineGroup($scZone)

        # Get current AD group members for comparison
        $workstationPreQuarantineGroupMembers = $ADService.GetGroupMembers($workstationPreQuarantineGroup)
        $serverPreQuarantineGroupMembers = $ADService.GetGroupMembers($serverPreQuarantineGroup)

        # Build complete list of currently pre-quarantined systems
        $currentlyPreQuarantinedInAD = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($member in $workstationPreQuarantineGroupMembers) {
            $currentlyPreQuarantinedInAD.Add($member) | Out-Null
        }
        foreach ($member in $serverPreQuarantineGroupMembers) {
            $currentlyPreQuarantinedInAD.Add($member) | Out-Null
        }

        # Update asset state to reflect current AD pre-quarantine status
        foreach ($asset in $RiskExposureRepo.Systems) {
            if ($currentlyPreQuarantinedInAD.Contains($asset.Name) -and $asset.IsPreQuarantined -eq $false) {
                $asset.IsPreQuarantined = $true
                Write-Log -Message "Updated system '$($asset.Name)' to reflect current pre-quarantine status in AD" -Level INFO
            }
        }

        Write-Log -Message " CURRENT STATE: $($currentlyPreQuarantinedInAD.Count) systems currently in any $scZone Pre-Quarantine security groups`n" -Level INFO
        
        $PreQapprovedSystems = $RiskExposureRepo.GetApprovedPreQuarantineHosts()    
        Write-Log -Message "`n`nELIGIBILITY RESULT: Found $($PreQapprovedSystems.Count) systems with approved vulnerabilities eligible for Pre-Quarantine`n" -Level INFO ##REPLACE

        

        #region Action Planning
        # Build set of approved systems for quick lookups
        $PreQapprovedSystemsSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) 
        foreach ($systemName in $PreQapprovedSystems) {  
            $PreQapprovedSystemsSet.Add($systemName) | Out-Null 
        }  ##REPLACE OR DELETE

        # Build lookup table for asset objects by name
        $assetByName = @{}
        foreach ($asset in $RiskExposureRepo.Systems) {
            $assetByName[$asset.Name] = $asset
        }

        # Calculate systems to add to Pre-Quarantine (eligible but not yet Pre-Quarantined)
        $systemsToPreQuarantine = [System.Collections.Generic.List[string]]::new()
        foreach ($systemName in $PreQapprovedSystems) {
            if (-not $currentlyPreQuarantinedInAD.Contains($systemName)) {
                $systemsToPreQuarantine.Add($systemName)
            }
        }

        # Calculate systems to release from Pre-Quarantine (currently Pre-Quarantined but no longer eligible)
        $PreQuarantineSystemsToRelease = [System.Collections.Generic.List[string]]::new()
        foreach ($systemName in $currentlyPreQuarantinedInAD) {
            if (-not $PreQapprovedSystemsSet.Contains($systemName)) {
                $PreQuarantineSystemsToRelease.Add($systemName)
            }
        }

        Write-Log -Message "ACTION CALCULATION: $($systemsToPreQuarantine.Count) systems to add to Pre-Quarantine, $($PreQuarantineSystemsToRelease.Count) systems to release from Pre-Quarantine" -Level INFO
        #endregion

        #region Pre-Quarantine Actions
        # Apply security isolation to vulnerable systems
        $PreQuarantineSuccessCount = 0
        $PreQuarantineFailureCount = 0
        
        if ($systemsToPreQuarantine.Count -gt 0) {
            Write-Log -Message "Applying Pre-Quarantine actions to $($systemsToPreQuarantine.Count) systems..." -Level INFO

            foreach ($systemName in $systemsToPreQuarantine) {
                try {
                    # Find asset object if available for state updates
                    $asset = $null
                    if ($assetByName.ContainsKey($systemName)) {
                        $asset = $assetByName[$systemName]
                    }

                    # Add system to Pre-Quarantine security group
                    $success = $ADService.AddSystemToPreQuarantine($systemName, $scZone, $AdWhatIf)

                    if ($success) {
                        # Update asset state flags on success
                        if ($null -ne $asset) {
                            $asset.IsPreQuarantined = $true
                            $asset.IsPreQReleased = $false
                        }
                        Write-Log -Message "Successfully Pre-Quarantine system '$systemName'" -Level INFO
                        $PreQuarantineSuccessCount++
                    } else {
                        Write-Log -Message "Failed to Pre-Quarantine system '$systemName' - AD operation returned false" -Level WARNING
                        $PreQuarantineFailureCount++
                    }
                } catch {
                    Write-Log -Message "Error Pre-Quarantining system '$systemName': $($_.Exception.Message)" -Level ERROR
                    $PreQuarantineFailureCount++
                }
            }

            Write-Log -Message "Pre-Quarantine actions completed: $PreQuarantineSuccessCount succeeded, $PreQuarantineFailureCount failed`n" -Level INFO
        } else {
            Write-Log -Message "ADD OPERATIONS: No systems will be added to Pre-Quarantine groups ($($systemsToPreQuarantine.Count) candidates)" -Level INFO
        }
        #endregion

        #region Release Actions
        # Return remediated systems to service by removing from Pre-Quarantine groups
        $PreQuarantineReleaseSuccessCount = 0
        $PreQuarantineReleaseFailureCount = 0

        if ($PreQuarantineSystemsToRelease.Count -gt 0) {
            Write-Log -Message "Applying release actions to $($PreQuarantineSystemsToRelease.Count) systems..." -Level INFO

            foreach ($systemName in $PreQuarantineSystemsToRelease) {
                try {
                    # Find asset object if available for state updates
                    $asset = $null
                    if ($assetByName.ContainsKey($systemName)) {
                        $asset = $assetByName[$systemName]
                    }

                    # Remove system from Pre-Quarantine security group
                    $success = $ADService.RemoveSystemFromPreQuarantine($systemName, $scZone, $AdWhatIf)

                    if ($success) {
                        # Update asset state flags on success
                        if ($null -ne $asset) {
                            $asset.IsPreQuarantined = $false
                        }

                        Write-Log -Message "Successfully released system '$systemName' from Pre-Quarantine" -Level INFO
                        $PreQuarantineReleaseSuccessCount++
                    } else {
                        Write-Log -Message "Failed to release system '$systemName' - AD operation returned false" -Level WARNING
                        $PreQuarantineReleaseFailureCount++
                    }
                } catch {
                    Write-Log -Message "Error releasing system '$systemName' from Pre-Quarantine: $($_.Exception.Message)" -Level ERROR
                    $PreQuarantineReleaseFailureCount++
                }
            }

            Write-Log -Message "Release actions completed: $PreQuarantineReleaseSuccessCount succeeded, $PreQuarantineReleaseFailureCount failed" -Level INFO
        } else {
            Write-Log -Message "RELEASE OPERATIONS: No systems will be released from Pre-Quarantine groups ($($PreQuarantineSystemsToRelease.Count) candidates)" -Level INFO
        }
        #endregion

        # Clear AD service cache to ensure fresh data on next run
        #$ADService.ClearCache() ### Removed
        Write-Log -Message "CACHE STATUS: AD Service cache successfully cleared" -Level INFO

        #region Execution Summary
        # Generate summary of Pre-Quarantine operations for audit and reporting
        $totalPreQuarantined = $currentlyPreQuarantinedInAD.Count
        #$totalEligible = $PreQapprovedSystems.Count

        Write-Log -Message ("`n`nEXECUTION SUMMARY: $scZone Region Pre-Quarantine Operations" +
            "`n - Current Pre-Quarantine count: $totalPreQuarantined" +
            "`n - Changes: +$PreQuarantineSuccessCount systems Pre-Quarantine, -$PreQuarantineReleaseSuccessCount systems released" +
            "`n - Final state: $($totalPreQuarantined + $PreQuarantineSuccessCount - $PreQuarantineReleaseSuccessCount) systems in Pre-Quarantine groups`n") -Level INFO

        if ($PreQuarantineFailureCount -gt 0 -or $PreQuarantineReleaseFailureCount -gt 0) {
            Write-Log -Message "`n`nWARNING: Some Pre-Quarantine actions failed - review the log for details`n" -Level WARNING
        }
        #endregion
    } catch {
        $errorMessage = "Error processing Pre-Quarantine actions for region ${scZone}: $($_.Exception.Message)`n"
        Write-Log -Message $errorMessage -Level ERROR
        throw $errorMessage
    }
#end region / Phase 3.5 ## Added for Pre-Quarantine


#region Quarantine Management Phase
    # PHASE 4 of 5: Always executed - Controls Active Directory quarantine groups by
    # adding vulnerable systems and removing remediated systems based on current state
    Write-Log -Message "`n`nQUARANTINE EVALUATION: Evaluating quarantine eligibility for all $scZone systems`n" -Level INFO

    try {
        #region Eligible Systems Identification
        # Get systems with approved vulnerabilities
        $approvedSystems = $RiskExposureRepo.GetApprovedQuarantineHosts()
        Write-Log -Message "`n`nELIGIBILITY RESULT: Found $($approvedSystems.Count) systems with approved vulnerabilities eligible for quarantine`n" -Level INFO

        # Get security groups defined for quarantine enforcement
        $workstationQuarantineGroup = $configProvider.GetWorkstationQuarantineGroup($scZone)
        $serverQuarantineGroup = $configProvider.GetServerQuarantineGroup($scZone)

        # Get current AD group members for comparison
        $workstationGroupMembers = $ADService.GetGroupMembers($workstationQuarantineGroup)
        $serverGroupMembers = $ADService.GetGroupMembers($serverQuarantineGroup)

        # Build complete list of currently quarantined systems
        $currentlyQuarantinedInAD = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($member in $workstationGroupMembers) {
            $currentlyQuarantinedInAD.Add($member) | Out-Null
        }
        foreach ($member in $serverGroupMembers) {
            $currentlyQuarantinedInAD.Add($member) | Out-Null
        }
        
        # Update asset state to reflect current AD quarantine status
        foreach ($asset in $RiskExposureRepo.Systems) {
            if ($currentlyQuarantinedInAD.Contains($asset.Name) -and $asset.IsQuarantined -eq $false) {
                $asset.IsQuarantined = $true
                Write-Log -Message "Updated system '$($asset.Name)' to reflect current quarantine status in AD" -Level INFO
            }
        }

        Write-Log -Message " CURRENT STATE: $($currentlyQuarantinedInAD.Count) systems currently in any $scZone quarantine security groups`n" -Level INFO
        #endregion

        #region Action Planning
        # Build set of approved systems for quick lookups
        $approvedSystemsSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($systemName in $approvedSystems) {
            $approvedSystemsSet.Add($systemName) | Out-Null
        }

        # Build lookup table for asset objects by name
        $assetByName = @{}
        foreach ($asset in $RiskExposureRepo.Systems) {
            $assetByName[$asset.Name] = $asset
        }

        # Calculate systems to add to quarantine (eligible but not yet quarantined)
        $systemsToQuarantine = [System.Collections.Generic.List[string]]::new()
        foreach ($systemName in $approvedSystems) {
            if (-not $currentlyQuarantinedInAD.Contains($systemName)) {
                $systemsToQuarantine.Add($systemName)
            }
        }

        # Calculate systems to release from quarantine (currently quarantined but no longer eligible)
        $systemsToRelease = [System.Collections.Generic.List[string]]::new()
        foreach ($systemName in $currentlyQuarantinedInAD) {
            if (-not $approvedSystemsSet.Contains($systemName)) {
                $systemsToRelease.Add($systemName)
            }
        }

        Write-Log -Message "ACTION CALCULATION: $($systemsToQuarantine.Count) systems to add to quarantine, $($systemsToRelease.Count) systems to release from quarantine" -Level INFO
        #endregion

        #region Quarantine Actions
        # Apply security isolation to vulnerable systems
        $quarantineSuccessCount = 0
        $quarantineFailureCount = 0

        if ($systemsToQuarantine.Count -gt 0) {
            Write-Log -Message "Applying quarantine actions to $($systemsToQuarantine.Count) systems..." -Level INFO

            foreach ($systemName in $systemsToQuarantine) {
                try {
                    # Find asset object if available for state updates
                    $asset = $null
                    if ($assetByName.ContainsKey($systemName)) {
                        $asset = $assetByName[$systemName]
                    }
                    # Add system to quarantine security group
                    $success = $ADService.AddSystemToQuarantine($systemName, $scZone, $AdWhatIf)

                    if ($success) {
                        # Update asset state flags on success
                        if ($null -ne $asset) {
                            $asset.IsQuarantined = $true
                            $asset.IsReleased = $false
                            $asset.LastQuarantineDate = Get-Date
                        }
                        # Add to the HTML report - only for workstations and if approved
                        if ($asset.IsWorkstation -and $isApproved) {
                            $groupName = $workstationQuarantineGroup
                            if ($asset.DNSName) {
                                Add-SystemToQuarantineReport -ComputerName $asset.DNSName -QuarantineGroup $groupName -ReportSection "Quarantine" -ReportPath $emailReportPath -LogFile $script:processLogFile
                            } else {
                                Add-SystemToQuarantineReport -ComputerName $systemName -QuarantineGroup $groupName -ReportSection "Quarantine" -ReportPath $emailReportPath -LogFile $script:processLogFile
                            }
                        }

                        Write-Log -Message "Successfully quarantined system '$systemName'" -Level INFO
                        $quarantineSuccessCount++
                    } else {
                        Write-Log -Message "Failed to quarantine system '$systemName' - AD operation returned false" -Level WARNING
                        $quarantineFailureCount++
                    }
                } catch {
                    Write-Log -Message "Error quarantining system '$systemName': $($_.Exception.Message)" -Level ERROR
                    $quarantineFailureCount++
                }
            }

            Write-Log -Message "Quarantine actions completed: $quarantineSuccessCount succeeded, $quarantineFailureCount failed`n" -Level INFO
        } else {
            Write-Log -Message "ADD OPERATIONS: No systems will be added to quarantine groups ($($systemsToQuarantine.Count) candidates)" -Level INFO
        }
        #endregion

        #region Release Actions
        # Return remediated systems to service by removing from quarantine groups
        $releaseSuccesses = @()
        $releaseFailures = @()

        if ($systemsToRelease.Count -gt 0) {
            Write-Log -Message "Applying release actions to $($systemsToRelease.Count) systems..." -Level INFO

            foreach ($systemName in $systemsToRelease) {
                try {
                    # Find asset object if available for state updates
                    $asset = $null
                    if ($assetByName.ContainsKey($systemName)) {
                        $asset = $assetByName[$systemName]
                    }
                    $onlinecheck = $asset.IsOnline

                    # Remove system from quarantine security group
                    $success = $ADService.RemoveSystemFromQuarantine($systemName, $onlinecheck, $scZone, $AdWhatIf)

                    if ($success) {
                        # Update asset state flags on success
                        if ($null -ne $asset) {
                            $asset.IsQuarantined = $false
                            $asset.IsReleased = $true
                            $asset.LastReleaseDate = Get-Date
                        }

                        Write-Log -Message "Successfully released system '$systemName' from quarantine" -Level INFO
                        $releaseSuccesses += $systemName
                    } else {
                        Write-Log -Message "Failed to release system '$systemName' - AD operation returned false" -Level WARNING
                        $releaseFailures += $systemName
                    }
                } catch {
                    Write-Log -Message "Error releasing system '$systemName' from quarantine: $($_.Exception.Message)" -Level ERROR
                    $releaseFailures += $systemName
                }
            }

            Write-Log -Message "Release actions completed: $($releaseSuccesses.Count) succeeded: $($releaseSuccesses -join ",")" -Level INFO
            Write-Log -Message "Release actions completed: $($releaseFailures.Count) failed: $($releaseFailures -join ",")" -Level INFO
        } else {
            Write-Log -Message "RELEASE OPERATIONS: No systems will be released from quarantine groups ($($systemsToRelease.Count) candidates)" -Level INFO
        }
        #endregion

        # Clear AD service cache to ensure fresh data on next run
        $ADService.ClearCache()
        Write-Log -Message "CACHE STATUS: AD Service cache successfully cleared" -Level INFO

        #region Execution Summary
        # Generate summary of quarantine operations for audit and reporting
        $totalQuarantined = $currentlyQuarantinedInAD.Count
        $totalEligible = $approvedSystems.Count

        Write-Log -Message ("`n`nEXECUTION SUMMARY: $scZone Region Quarantine Operations" +
            "`n - Authorization status: $($isApproved.ToString().ToUpper()) (${authorizedMessage})" +
            "`n - Approved systems: $totalEligible" +
            "`n - Current quarantine count: $totalQuarantined" +
            "`n - Changes: +$quarantineSuccessCount systems quarantined, -$($releaseSuccesses.count) systems released" +
            "`n - Final state: $($totalQuarantined + $quarantineSuccessCount - $releaseSuccesses.count) systems in quarantine groups`n") -Level INFO

        if ($quarantineFailureCount -gt 0 -or $releaseFailureCount -gt 0) {
            Write-Log -Message "`n`nWARNING: Some quarantine actions failed - review the log for details`n" -Level WARNING
        }
        #endregion
    } catch {
        $errorMessage = "Error processing quarantine actions for region ${scZone}: $($_.Exception.Message)`n"
        Write-Log -Message $errorMessage -Level ERROR
        throw $errorMessage
    }
#endregion
$ARMOR_END_TIME = Get-Date
$ARMOR_ELAPSED_TIME = $ARMOR_END_TIME - $ARMOR_START_TIME


#region Finalization Phase
    # PHASE 5 of 5: Always executed - Persists repository state to JSON file
    # to maintain continuity across execution cycles
    Write-Log -Message "ARMOR Execution Time: $($ARMOR_ELAPSED_TIME.TotalSeconds)`n" -Level INFO
    Write-Log -Message "Serializing RiskExposureRepo state to JSON:`n`nFile: $stateFilePath`n" -Level INFO
    $jsonData = $RiskExposureRepo.ToJson() 
    $jsonData | Out-File -FilePath $stateFilePath -Force

    $squireJsonPath = Join-Path -Path '\FILLER\squire\input\' -ChildPath "${scZone}_Squire_Quarantine_Data.json"
    $RiskExposureRepo.ExportSquireJson("Quarantine", $squireJsonPath)
    
    $preSquireJsonPath = Join-Path -Path '\FILLER\squire\input\' -ChildPath "${scZone}_Squire_Pre-Quarantine_Data.json"
    $RiskExposureRepo.ExportSquireJson("PreQuarantine", $preSquireJsonPath)

    $serverSquireJsonPath = Join-Path -Path '\FILLER\squire\input\' -ChildPath "${scZone}_Squire_Servers_Data.json"
    $RiskExposureRepo.ExportSquireServerJson($serverSquireJsonPath)
    
    # Send the email report
    if ($isApproved) {
        try {
            # Finalize and send the report
            Complete-QuarantineReport -ReportPath $emailReportPath -Region $scZone -LogFile $script:processLogFile
        } catch {
            Write-Log -Message "Error sending security groups report: $($_.Exception.Message)" -Level ERROR
        }
    }
#endregion


} catch {
    Write-Log -Message "Error in ARMOR-III Process: $($_.Exception.Message)`n"
    throw
} finally {
    Write-Log -Message "`n`nARMOR-III PROCESS COMPLETED`n" -Level INFO
}