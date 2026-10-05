# File: .\modules\Services\QM4Logging.psm1
<#
.SYNOPSIS
    Enhanced logging module with environment diagnostics for PowerShell scripts.

.DESCRIPTION
    This module provides advanced logging capabilities for PowerShell scripts,
    including environment diagnostics, flexible log levels, and improved error handling.
    It allows for easy integration into existing scripts and provides a consistent
    logging interface across multiple projects.


#>

# Global configuration
$script:LogConfig = @{
    LogFile       = $null
    LogLevel      = "INFO"
    ConsoleOutput = $true
}

<#
.SYNOPSIS
    Initializes the logging session and captures environment diagnostics.

.DESCRIPTION
    This function sets up the logging environment, creates the log file if it doesn't exist,
    and captures detailed diagnostics about the PowerShell environment.

.PARAMETER LogFilePath
    The full path to the log file. If the directory doesn't exist, it will be created.

.PARAMETER LogLevel
    The minimum level of messages to log. Default is "INFO".
    Valid values are "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL".

.PARAMETER DisableConsoleOutput
    If set, log messages will not be displayed in the console.

.EXAMPLE

    Initializes logging with DEBUG level and outputs to both a file and the console.

.EXAMPLE


    Initializes logging with ERROR level and outputs only to a file, not to the console.
#>
function Initialize-Logging {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$LogFilePath,

        [Parameter(Mandatory = $false)]
        [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')]
        [string]$LogLevel = 'INFO',

        [Parameter(Mandatory = $false)]
        [switch]$DisableConsoleOutput
    )

    $script:LogConfig.LogFile = $LogFilePath
    $script:LogConfig.LogLevel = $LogLevel
    $script:LogConfig.ConsoleOutput = -not $DisableConsoleOutput

    # Ensure log directory exists
    $logDir = Split-Path -Parent $LogFilePath
    if (-not (Test-Path $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
    
    $today = Get-Date
    $currentDayOfWeek = [int]$today.DayOfWeek
    $daysUntilMonday = if ($currentDayOfWeek -eq 0) { 6 } else { $currentDayOfWeek - 1 }
    $startOfCurrentWeek = $today.AddDays(-$daysUntilMonday).Date


    # Process existing logs for archiving
    $archiveBaseDir = Join-Path $logDir "archive"
    if (-not (Test-Path $archiveBaseDir)) {
        New-Item -ItemType Directory -Path $archiveBaseDir -Force | Out-Null
    }
    # Get all log files except the current one
    $currentLogFileName = Split-Path $LogFilePath -Leaf
    $logFiles = Get-ChildItem -Path $logDir -File | 
                Where-Object { $_.Name -match '^ARMOR-III_\w+_\d{8}\.log$' -and $_.Name -ne $currentLogFileName }
    foreach ($logFile in $logFiles) {
        # Extract date from filename
        if ($logFile.Name -match '^ARMOR-III_\w+_(\d{8})\.log$') {
            $dateString = $matches[1]
            $logFileDate = [DateTime]::ParseExact($dateString, "yyyyMMdd", $null)

            # Calculate week start
            $logFileDayOfWeek = [int]$logFileDate.DayOfWeek
            $logFileDaysUntilMonday = if ($logFileDayOfWeek -eq 0) { 6 } else { $logFileDayOfWeek - 1 }
            $logFileWeekStart = $logFileDate.AddDays(-$logFileDaysUntilMonday).Date

            # If log is from previous week, archive it
            if ($logFileWeekStart -lt $startOfCurrentWeek) {
                $archiveMonthYear = $logFileDate.ToString("MMM_yyyy")
                $archivePath = Join-Path $archiveBaseDir $archiveMonthYear

                # Create archive directory if needed
                if (-not (Test-Path $archivePath)) {
                    New-Item -ItemType Directory -Path $archivePath -Force | Out-Null
                }

                # Move file to archive
                Move-Item -Path $logFile.FullName -Destination $archivePath
            }
        }
    }

    # Handle the current log file
    $appendToExisting = Test-Path $LogFilePath
    if (Test-Path $LogFilePath) {
        $appendToExisting = $true
    }

    # Start logging session
    if ($appendToExisting) {
        $sessionStart = "`n`n--- New logging session started at $(Get-Date) ---`n"
    } else {
        $sessionStart = "--- Logging session started at $(Get-Date) ---`n"
    }
    Write-Log $sessionStart -NoConsole:(-not $script:LogConfig.ConsoleOutput)

}


<#
.SYNOPSIS
    Writes a log message to the log file and optionally to the console.

.DESCRIPTION
    This function writes a formatted log message to the log file and, unless specified
    otherwise, to the console. It supports different log levels and can include detailed
    error information when provided.

.PARAMETER Message
    The message to be logged.

.PARAMETER Level
    The level of the log message. Default is "INFO".
    Valid values are "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL".

.PARAMETER ErrorRecord
    An optional ErrorRecord object to be included with the log message.

.PARAMETER NoConsole
    If set, the message will not be displayed in the console even if console output is enabled.

.EXAMPLE
    Write-Log "Operation completed successfully" -Level ERROR

#>
function Write-Log {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [object]$Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")]
        [string]$Level = "INFO",

        [Parameter(Mandatory = $false)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord,

        [Parameter(Mandatory = $false)]
        [switch]$NoConsole,

        [Parameter(Mandatory = $false)]
        [string]$LogFile = $script:LogConfig.LogFile
    )

    $logLevels = @{
        "DEBUG"    = 0
        "INFO"     = 1
        "WARNING"  = 2
        "ERROR"    = 3
        "CRITICAL" = 4
    }

    # Determine which log file to use
    $targetLogFile = if ($LogFile) { $LogFile } else { $script:LogConfig.LogFile }

    if (-not $targetLogFile) {
        Write-Error "No log file specified. Either initialize logging first or provide a log file path."
        return
    }

    if ($logLevels[$Level] -ge $logLevels[$script:LogConfig.LogLevel]) {
        # Convert non-string messages to strings
        if (-not ($Message -is [string])) {
            $Message = $Message.ToString()
        }

        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

        # Get caller information
        $callerInfo = (Get-PSCallStack)[1]
        if ($callerInfo.ScriptName) {
            $scriptPath = $callerInfo.ScriptName
            $scriptName = Split-Path -Path $scriptPath -Leaf
            $caller = "$scriptName (Line $($callerInfo.ScriptLineNumber))"
        } else {
            $caller = "$($callerInfo.FunctionName) (Line $($callerInfo.ScriptLineNumber))"
        }

        $logEntry = "[$timestamp] [$Level] [$caller] $Message"

        if ($Level -eq "ERROR") {
            if ($ErrorRecord) {
                $logEntry += "`nError Details:`n$($ErrorRecord | Format-List * -Force | Out-String)"
            } else {
                $latestError = $Global:Error[0]
                if ($latestError) {
                    $logEntry += "`nError Details:`n$($latestError | Format-List * -Force | Out-String)"
                }
            }
        }

        try {
            Add-Content -Path $targetLogFile -Value $logEntry -ErrorAction Stop
        } catch {
            Write-Host "Failed to write to the log file at '$targetLogFile'. Error: $_" -ForegroundColor Red
        }

        if ($script:LogConfig.ConsoleOutput -and -not $NoConsole) {
            switch ($Level) {
                "DEBUG" { Write-Host $logEntry -ForegroundColor Gray }
                "INFO" { Write-Host $logEntry }
                "WARNING" { Write-Host $logEntry -ForegroundColor Yellow }
                "ERROR" { Write-Host $logEntry -ForegroundColor Red }
                "CRITICAL" { Write-Host $logEntry -ForegroundColor Red -BackgroundColor White }
            }
        }
    }
}
function Invoke-AuditLogArchive {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string[]]$AuditLogPaths,

        [Parameter(Mandatory = $false)]
        [string]$ArchiveBaseDir = ""
    )

    $today = Get-Date
    
    # Calculate current week start (Monday of this week)
    $currentDayOfWeek = [int]$today.DayOfWeek
    $daysUntilMonday = if ($currentDayOfWeek -eq 0) { 6 } else { $currentDayOfWeek - 1 }
    $startOfCurrentWeek = $today.AddDays(-$daysUntilMonday).Date
    
    Write-Log -Message "Starting audit log archive process. Current week starts: $startOfCurrentWeek" -Level INFO
    
    foreach ($logPath in $AuditLogPaths) {
        try {
            # Skip non-existent files
            if (-not (Test-Path $logPath)) {
                Write-Log "Audit log file not found: $logPath" -Level WARNING
                continue
            }
            
            $logFile = Get-Item $logPath
            $logDir = $logFile.DirectoryName
            
            # If no archive directory specified, use default
            if ([string]::IsNullOrEmpty($ArchiveBaseDir)) {
                $ArchiveBaseDir = Join-Path $logDir "archive"
            }
            
            if (-not (Test-Path $ArchiveBaseDir)) {
                New-Item -ItemType Directory -Path $ArchiveBaseDir -Force | Out-Null
                Write-Log -Message "Created archive directory: $ArchiveBaseDir" -Level INFO
            }
            
            # Extract date from filename
            if ($logFile.Name -match '^(\w+)_Audit_(\d{8})\.log$') {
                $region = $matches[1]      # PAC, EUR, CON
                $dateString = $matches[2]  # 20250710
                
                try {
                    $logFileDate = [DateTime]::ParseExact($dateString, "yyyyMMdd", $null)
                    Write-Log -Message "Log file date: $($logFileDate.ToString('yyyy-MM-dd'))" -Level DEBUG
                    
                    # Calculate week start for this log file
                    $logFileDayOfWeek = [int]$logFileDate.DayOfWeek
                    $logFileDaysUntilMonday = if ($logFileDayOfWeek -eq 0) { 6 } else { $logFileDayOfWeek - 1 }
                    $logFileWeekStart = $logFileDate.AddDays(-$logFileDaysUntilMonday).Date
                    
                    Write-Log -Message "Log file week starts: $logFileWeekStart, Current week starts: $startOfCurrentWeek" -Level DEBUG
                    
                    # If log is from previous week, archive it
                    if ($logFileWeekStart -lt $startOfCurrentWeek) {
                        $archiveMonthYear = $logFileDate.ToString("MMM_yyyy")
                        $archivePath = Join-Path $ArchiveBaseDir $archiveMonthYear
                        
                        # Create archive directory if needed
                        if (-not (Test-Path $archivePath)) {
                            New-Item -ItemType Directory -Path $archivePath -Force | Out-Null
                            Write-Log -Message "Created monthly archive directory: $archivePath" -Level INFO
                        }
                        
                        # Move file to archive
                        $targetPath = Join-Path $archivePath $logFile.Name
                        
                        # Handle file already existing in archive
                        if (Test-Path $targetPath) {
                            # Generate unique name by appending counter
                            $counter = 1
                            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($logFile.Name)
                            $extension = $logFile.Extension
                            while (Test-Path (Join-Path $archivePath "$baseName`_$counter$extension")) {
                                $counter++
                            }
                            $targetPath = Join-Path $archivePath "$baseName`_$counter$extension"
                        }
                        
                        Write-Log -Message "Moving file from previous week ($logFileWeekStart < $startOfCurrentWeek): $($logFile.FullName) -> $targetPath" -Level INFO
                        Move-Item -Path $logFile.FullName -Destination $targetPath -Force
                    } else {
                        Write-Log -Message "Log file is from current week, not archiving: $($logFile.Name)" -Level INFO
                    }
                }
                catch {
                    Write-Log -Message "Error processing date for log file '$($logFile.Name)': $($_.Exception.Message)" -Level ERROR
                }
            } else {
                Write-Log -Message "Log file name doesn't match expected pattern: $($logFile.Name)" -Level WARNING
            }
        }
        catch {
            Write-Log -Message "Error processing log '$logPath': $($_.Exception.Message)" -Level ERROR
        }
    }
    
    Write-Log -Message "Audit log archive process completed" -Level INFO
}
function Invoke-ManagementReviewArchive {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$DirectoryPath,
        
        [Parameter(Mandatory = $false)]
        [string]$ArchiveBaseDir = ""
    )
    
    Write-Log -Message "Starting management review files archiving process" -Level INFO
    
    # If no archive directory specified, use default
    if ([string]::IsNullOrEmpty($ArchiveBaseDir)) {
        $ArchiveBaseDir = Join-Path $DirectoryPath "archive"
    }
    
    # Ensure archive directory exists
    if (-not (Test-Path $ArchiveBaseDir)) {
        New-Item -ItemType Directory -Path $ArchiveBaseDir -Force | Out-Null
        Write-Log -Message "Created archive directory: $ArchiveBaseDir" -Level INFO
    }
    
    # Pattern to match management review files
    $patterns = @(
        '*_Vulnerability_Management_Review_*.csv',
        'Enterprise_Vulnerability_Management_Review_*.csv'
    )
    
    # Create a dictionary to hold the latest file for each region
    $latestFiles = @{}
    
    # First pass: identify all files and find the latest one per region
    foreach ($pattern in $patterns) {
        $files = Get-ChildItem -Path $DirectoryPath -Filter $pattern | Where-Object { !$_.PSIsContainer }
        
        foreach ($file in $files) {
            # Extract region and timestamp
            if ($file.Name -match '^(.*?)_Vulnerability_Management_Review_(\d{8}_\d{6})\.csv$') {
                $region = $matches[1]  # CON, PAC, EUR, Enterprise
                $timestamp = $matches[2]  # YYYYMMDD_HHMMSS
                
                # Convert timestamp to DateTime
                try {
                    $dateTime = [DateTime]::ParseExact($timestamp, "yyyyMMdd_HHmmss", $null)
                    
                    # Check if we already have a file for this region
                    if (-not $latestFiles.ContainsKey($region) -or 
                        $dateTime -gt $latestFiles[$region].DateTime) {
                            
                        # Store the file and its datetime
                        $latestFiles[$region] = @{
                            File = $file
                            DateTime = $dateTime
                        }
                        Write-Log -Message "Found candidate file for $region : $($file.Name) ($dateTime)" -Level INFO
                    }
                }
                catch {
                    Write-Log -Message "Error parsing timestamp for file $($file.Name): $($_.Exception.Message)" -Level ERROR
                }
            }
        }
    }
    
    Write-Log -Message "Found latest files for $($latestFiles.Keys.Count) regions" -Level INFO
    foreach ($region in $latestFiles.Keys) {
        Write-Log -Message "Latest $region file: $($latestFiles[$region].File.Name)" -Level INFO
    }
    
    # Second pass: archive older files
    foreach ($pattern in $patterns) {
        $files = Get-ChildItem -Path $DirectoryPath -Filter $pattern | Where-Object { !$_.PSIsContainer }
        
        foreach ($file in $files) {
            # Extract region and timestamp
            if ($file.Name -match '^(.*?)_Vulnerability_Management_Review_(\d{8}_\d{6})\.csv$') {
                $region = $matches[1]
                $timestamp = $matches[2]
                
                # If this is not the latest file for this region, archive it
                if ($latestFiles.ContainsKey($region) -and 
                    $file.FullName -ne $latestFiles[$region].File.FullName) {
                    
                    try {
                        # Parse the date from the timestamp
                        $fileDate = [DateTime]::ParseExact($timestamp.Substring(0, 8), "yyyyMMdd", $null)
                        $archiveMonthYear = $fileDate.ToString("MMM_yyyy")
                        $archivePath = Join-Path $ArchiveBaseDir $archiveMonthYear
                        
                        # Create month-year archive directory if needed
                        if (-not (Test-Path $archivePath)) {
                            New-Item -ItemType Directory -Path $archivePath -Force | Out-Null
                            Write-Log -Message "Created monthly archive directory: $archivePath" -Level INFO
                        }
                        
                        # Move file to archive
                        $targetPath = Join-Path $archivePath $file.Name
                        
                        # Handle file already existing in archive
                        if (Test-Path $targetPath) {
                            # Generate unique name by appending counter
                            $counter = 1
                            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
                            $extension = $file.Extension
                            while (Test-Path (Join-Path $archivePath "$baseName`_$counter$extension")) {
                                $counter++
                            }
                            $targetPath = Join-Path $archivePath "$baseName`_$counter$extension"
                        }
                        
                        Write-Log -Message "Archiving older $region file: $($file.Name) -> $targetPath" -Level INFO
                        Move-Item -Path $file.FullName -Destination $targetPath -Force
                    }
                    catch {
                        Write-Log -Message "Error archiving file $($file.Name): $($_.Exception.Message)" -Level ERROR
                    }
                }
                else {
                    Write-Log -Message "Keeping latest $region file: $($file.Name)" -Level DEBUG
                }
            }
            else {
                Write-Log -Message "File doesn't match expected pattern: $($file.Name)" -Level WARNING
            }
        }
    }
    
    Write-Log -Message "Management review files archiving process completed" -Level INFO
}
<#
.SYNOPSIS
    Retrieves the content of the current log file.

.DESCRIPTION
    This function returns the entire content of the current log file as an array of strings.

.EXAMPLE
    $logContent = Get-LogContent
    $logContent | Select-String -Pattern "ERROR"

    Retrieves the log content and searches for lines containing "ERROR".
#>
function Get-LogContent {
    [CmdletBinding()]
    param()

    if (-not $script:LogConfig.LogFile) {
        Write-Error "No log file specified. Initialize logging first."
        return
    }
    Get-Content -Path $script:LogConfig.LogFile
}

<#
.SYNOPSIS
    Sets the current log level for the logging session.

.DESCRIPTION
    This function changes the current log level. Messages below this level will not be logged.

.PARAMETER Level
    The new log level to set.
    Valid values are "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL".

.EXAMPLE
    Set-LogLevel -Level DEBUG

    Sets the log level to DEBUG, allowing all log messages to be recorded.
#>
function Set-LogLevel {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")]
        [string]$Level
    )

    $script:LogConfig.LogLevel = $Level
    Write-Log "Log level set to $Level"
}

Export-ModuleMember -Function 'Initialize-Logging',
'Write-Log',
'Get-LogContent',
'Invoke-AuditLogArchive',
'Invoke-ManagementReviewArchive',
'Set-LogLevel'