<#
.SYNOPSIS
    ARMOR-III Configuration GUI - User-friendly interface for configuring the ARMOR-III Quarantine Management System...

.DESCRIPTION
    This Graphical User Interface (GUI) tool helps non-technical users configure the ARMOR-III system
    by generating properly formatted QM4Auth.xml and QM4Conf.xml configuration files.
    
    The tool provides:
    - Guided configuration with helpful explanations
    - Input validation to prevent errors
    - Audit logging of all configuration changes
    - Security measures to prevent unauthorized access
    
.NOTES
    File Name      : ARMOR-III_User_GUI.ps1
    Prerequisite   : PowerShell 5.1 or later
    
.EXAMPLE
    .\ARMOR-III_User_GUI.ps1
    Launches the interactive GUI tool to configure ARMOR-III
#>

#region Script Setup and Security

# Strict mode helps catch common scripting mistakes
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Add required assemblies for GUI
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing


# Script constants with clear, descriptive names
$SCRIPT_VERSION = "1.0.0"

# SharePoint configuration

$SHAREPOINT_URL = "FILLER"
$CONFIG_DIR = "$SHAREPOINT_URL/FILLER"
$LOG_DIR = "FILLER"
$LOG_FILE = "$LOG_DIR/FILLER"
$ETP_File = "$CONFIG_DIR/FILLER"
# Source files (files we read FROM)
$EXISTING_AUTH_FILE = "$CONFIG_DIR/QM4Auth.xml"
$EXISTING_CONF_FILE = "$CONFIG_DIR/QM4Conf.xml"

# Output files (files we write TO)
$OUTPUT_AUTH_FILE = "$CONFIG_DIR/QM4Auth.xml"
$OUTPUT_CONF_FILE = "$CONFIG_DIR/QM4Conf.xml"

# For logging only - we need a local buffer before uploading
$global:TEMP_LOG_BUFFER = @()

# Global variables to store XML data
$global:loadedAuthXml = $null
$global:loadedConfXml = $null

# Global form elements
$global:statusLabel = $null
$global:mainForm = $null

# Global scaling factor based on DPI
$global:scaleFactor = 1.0

# Add a function to scale font based on form dimensions
function New-StyledControl {
    param (
        [Parameter(Mandatory=$true)]
        [string]$ControlType,
        
        [Parameter(Mandatory=$false)]
        [string]$Text = "",
        
        [Parameter(Mandatory=$false)]
        [System.Drawing.Point]$Location = (New-Object System.Drawing.Point(0, 0)),
        
        [Parameter(Mandatory=$false)]
        [System.Drawing.Size]$Size = (New-Object System.Drawing.Size(100, 23)),
        
        [Parameter(Mandatory=$false)]
        [string]$FontFamily = "Segoe UI",
        
        [Parameter(Mandatory=$false)]
        [int]$FontSize = 9,
        
        [Parameter(Mandatory=$false)]
        [System.Drawing.FontStyle]$FontStyle = [System.Drawing.FontStyle]::Regular,
        
        [Parameter(Mandatory=$false)]
        [System.Windows.Forms.AnchorStyles]$Anchor = [System.Windows.Forms.AnchorStyles]::None,
        
        [Parameter(Mandatory=$false)]
        [hashtable]$AdditionalProperties = @{},
        
        [Parameter(Mandatory=$false)]
        [scriptblock]$OnClick = $null
    )
    
    # Create the control object
    $control = New-Object "System.Windows.Forms.$ControlType"
    
    # Set basic properties
    $control.Text = $Text
    $control.Location = $Location
    $control.Size = $Size
    $control.Font = Scale-Font -FontFamily $FontFamily -Size $FontSize -Style $FontStyle
    
    # Set anchor if specified
    if ($Anchor -ne [System.Windows.Forms.AnchorStyles]::None) {
        $control.Anchor = $Anchor
    }
    
    # Set event handler if provided
    if ($OnClick -ne $null) {
        $control.Add_Click($OnClick)
    }
    
    # Set additional properties from hashtable
    foreach ($key in $AdditionalProperties.Keys) {
        $control.$key = $AdditionalProperties[$key]
    }
    
    return $control
}
function Scale-FontToContainer {
    param (
        [Parameter(Mandatory=$true)]
        [System.Windows.Forms.Control]$Container,
        
        [Parameter(Mandatory=$true)]
        [string]$FontFamily,
        
        [Parameter(Mandatory=$true)]
        [int]$BaseSize,
        
        [Parameter(Mandatory=$false)]
        [System.Drawing.FontStyle]$Style = [System.Drawing.FontStyle]::Regular
    )
    
    # Get container width as primary scaling factor
    $containerWidth = $Container.Width
    
    # Define a base reference width (e.g., 1000 pixels)
    $baseWidth = 1000
    
    # Calculate scaling ratio
    $scaleFactor = [Math]::Max(0.8, [Math]::Min(1.5, $containerWidth / $baseWidth))
    
    # Apply scaling
    $scaledSize = [single]($BaseSize * $scaleFactor)
    
    return New-Object System.Drawing.Font($FontFamily, $scaledSize, $Style)
}

function Load-ETPExceptions {
    $global:statusLabel.Text = "Loading ETP exceptions data..."
    [System.Windows.Forms.Application]::DoEvents()
    
    # Clear the listview
    $lvETP.Items.Clear()
    $lvETP.Columns.Clear()
    
    try {
        # Create WebClient for operations
        $webClient = New-Object System.Net.WebClient
        $webClient.UseDefaultCredentials = $true
        $webClient.Headers.Add("X-FORMS_BASED_AUTH_ACCEPTED", "f")
        
        # File path
        
        Write-Log -Message "Loading ETP exceptions from $ETP_File" -Level INFO
        
        # Download the CSV content
        $csvContent = $webClient.DownloadString($ETP_File)
        
        # Convert from CSV
        $csvData = $csvContent | ConvertFrom-Csv
        
        if ($csvData.Count -gt 0) {
            # Get the headers from the first row
            $headers = $csvData[0].PSObject.Properties.Name
            
            # Add columns based on headers
            foreach ($header in $headers) {
                $column = New-Object System.Windows.Forms.ColumnHeader
                $column.Text = $header
                $column.Width = [int](200 * $global:scaleFactor)
                $lvETP.Columns.Add($column) | Out-Null
            }
            
            # Add the data rows
            foreach ($row in $csvData) {
                $listItem = New-Object System.Windows.Forms.ListViewItem
                $listItem.Text = $row.($headers[0]) # First column
                
                # Add remaining columns
                for ($i = 1; $i -lt $headers.Count; $i++) {
                    $listItem.SubItems.Add($row.($headers[$i]))
                }
                
                $lvETP.Items.Add($listItem) | Out-Null
            }
            
            Write-Log -Message "Loaded $($csvData.Count) ETP exception records" -Level INFO
        }
        else {
            Write-Log -Message "No ETP exception data found in the CSV file" -Level WARNING
            
            # Add a message in the listview
            $lvETP.Columns.Add("Message", [int](800 * $global:scaleFactor)) | Out-Null
            $item = $lvETP.Items.Add("No exception data found.")
        }
        
        $global:statusLabel.Text = "ETP exceptions data loaded successfully."
    }
    catch {
        Write-Log -Message "Error loading ETP exceptions: $($_.Exception.Message)" -Level ERROR
        
        # Clear and add error message in listview
        $lvETP.Items.Clear()
        $lvETP.Columns.Clear()
        $lvETP.Columns.Add("Error", [int](800 * $global:scaleFactor)) | Out-Null
        $item = $lvETP.Items.Add("Error loading ETP exceptions data. See log for details.")
        
        $global:statusLabel.Text = "Error loading ETP exceptions data."
    }
    
    [System.Windows.Forms.Application]::DoEvents()
}

# Add a resize handler function that updates font sizes

function Update-UIScaling {
    # Skip if minimized
    if ($mainForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        return
    }
    
    # Get current dimensions
    $width = [int]($mainForm.ClientSize.Width)
    $height = [int]($mainForm.ClientSize.Height)
    
    # 1. Update fonts based on form width
    $fontSize = if ($width -gt 1200) { 14 } 
                elseif ($width -gt 1000) { 13 }
                elseif ($width -gt 800) { 12 }
                else { 11 }
    
    # Apply font to display elements
    $txtAuthXml.Font = Scale-Font -FontFamily "Segoe UI" -Size $fontSize
    $txtConfXml.Font = Scale-Font -FontFamily "Segoe UI" -Size $fontSize
    $txtAuthXml.WordWrap = $true
    $txtConfXml.WordWrap = $true
    
    # 2. Update tab sizes (previously in Update-TabSizes)
    $tabCount = $tabControl.TabCount
    if ($tabCount -gt 0) {
        # Calculate width allowing for padding
        $maxTabWidth = [Math]::Max(200, ($width - 50) / $tabCount)
        $tabWidth = [Math]::Min($maxTabWidth, 400)
        $tabControl.ItemSize = Scale-Size -Width $tabWidth -Height 40
    }
    
    # 3. Position buttons at bottom right
    $margin = [int](20 * $global:scaleFactor)
    
    # Position buttons based on which tab is active
    $activeTab = $tabControl.SelectedTab
    if ($activeTab -eq $tabView) {
        $btnRefresh.Visible = $true
        $btnSaveAuth.Visible = $false
        $btnSaveConf.Visible = $false
        $btnRefreshETP.Visible = $false
        
        $btnX = $width - [int]($btnRefresh.Width) - $margin
        $btnY = $height - [int]($btnRefresh.Height) - $margin
        $btnRefresh.Location = New-Object System.Drawing.Point($btnX, $btnY)
    }
    elseif ($activeTab -eq $tabAuth) {
        $btnRefresh.Visible = $false
        $btnSaveAuth.Visible = $true
        $btnSaveConf.Visible = $false
        $btnRefreshETP.Visible = $false
        
        $btnX = $width - [int]($btnSaveAuth.Width) - $margin
        $btnY = $height - [int]($btnSaveAuth.Height) - $margin
        $btnSaveAuth.Location = New-Object System.Drawing.Point($btnX, $btnY)
    }
    elseif ($activeTab -eq $tabConf) {
        $btnRefresh.Visible = $false
        $btnSaveAuth.Visible = $false
        $btnSaveConf.Visible = $true
        $btnRefreshETP.Visible = $false
        
        $btnX = $width - [int]($btnSaveConf.Width) - $margin
        $btnY = $height - [int]($btnSaveConf.Height) - $margin
        $btnSaveConf.Location = New-Object System.Drawing.Point($btnX, $btnY)
    }
    elseif ($activeTab -eq $tabETP) {
        $btnRefresh.Visible = $false
        $btnSaveAuth.Visible = $false
        $btnSaveConf.Visible = $false
        $btnRefreshETP.Visible = $true
        
        $btnX = $width - [int]($btnRefreshETP.Width) - $margin
        $btnY = $height - [int]($btnRefreshETP.Height) - $margin
        $btnRefreshETP.Location = New-Object System.Drawing.Point($btnX, $btnY)
    }
}

function Update-TabSizes {
    # Calculate a reasonable tab width based on form width
    $tabCount = $tabControl.TabCount
    if ($tabCount -gt 0) {
        # Calculate width allowing for some padding
        $maxTabWidth = [Math]::Max(200, ($mainForm.ClientSize.Width - 50) / $tabCount)
        # Cap the maximum width
        $tabWidth = [Math]::Min($maxTabWidth, 400)
        $tabControl.ItemSize = Scale-Size -Width $tabWidth -Height 40
    }
}

# Function to calculate scale factor based on current DPI
function Get-ScaleFactor {
    $graphics = [System.Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
    $dpiX = $graphics.DpiX
    $dpiY = $graphics.DpiY
    $graphics.Dispose()
    
    # Base DPI is 96, calculate scaling factor
    $global:scaleFactor = $dpiX / 96.0
    
    Write-Log -Message "DPI detected: $dpiX x $dpiY, Scale Factor: $global:scaleFactor" -Level DEBUG
    return $global:scaleFactor
}

# Function to scale a size by the global scale factor
function Scale-Size {
    param (
        [Parameter(Mandatory=$true)]
        [int]$Width,
        
        [Parameter(Mandatory=$true)]
        [int]$Height
    )
    
    $scaledWidth = [int]($Width * $global:scaleFactor)
    $scaledHeight = [int]($Height * $global:scaleFactor)
    
    return New-Object System.Drawing.Size($scaledWidth, $scaledHeight)
}

# Function to scale a point by the global scale factor
function Scale-Point {
    param (
        [Parameter(Mandatory=$true)]
        [int]$X,
        
        [Parameter(Mandatory=$true)]
        [int]$Y
    )
    
    $scaledX = [int]($X * $global:scaleFactor)
    $scaledY = [int]($Y * $global:scaleFactor)
    
    return New-Object System.Drawing.Point($scaledX, $scaledY)
}

# Function to scale a font by the global scale factor
function Scale-Font {
    param (
        [Parameter(Mandatory=$true)]
        [string]$FontFamily,
        
        [Parameter(Mandatory=$true)]
        [int]$Size,
        
        [Parameter(Mandatory=$false)]
        [System.Drawing.FontStyle]$Style = [System.Drawing.FontStyle]::Regular
    )
    
    $scaledSize = [single]($Size * $global:scaleFactor)
    
    return New-Object System.Drawing.Font($FontFamily, $scaledSize, $Style)
}

# Initialize logging
function Initialize-Logger {
    # Initialize an empty log buffer
    $global:TEMP_LOG_BUFFER = @()
    
    # Add a separator line to distinguish between different script runs on the same day
    $separator = "`n------------------------------------------------------------"
    $separator += "`nARMOR-III Configuration Tool v$SCRIPT_VERSION started at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $separator += "`nUser: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)`n"
    
    $global:TEMP_LOG_BUFFER += $separator
    
    Write-Log -Message "ARMOR-III Configuration Tool v$SCRIPT_VERSION started" -Level INFO
    Write-Log -Message "User: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" -Level INFO
}

# Log function with severity levels
function Write-Log {
    param (
        [Parameter(Mandatory=$true, Position=0)]
        [string]$Message,
        
        [Parameter(Mandatory=$false, Position=1)]
        [ValidateSet("INFO", "WARNING", "ERROR", "DEBUG", "SECURITY", "CRITICAL")]
        [string]$Level = "INFO"
    )
    
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"
    
    # Add to log buffer
    $global:TEMP_LOG_BUFFER += $logMessage
    
    # Update status bar in GUI if available
    if ($null -ne $global:statusLabel) {
        $global:statusLabel.Text = "$Level : $Message"
        [System.Windows.Forms.Application]::DoEvents()
    }
}

function Upload-LogsToShare {
    try {
        # Make sure the log directory exists
        if (-not (Test-Path -Path $LOG_DIR)) {
            # Try to create the directory
            New-Item -Path $LOG_DIR -ItemType Directory -Force | Out-Null
            Write-Log -Message "Created log directory: $LOG_DIR" -Level INFO
        }

        # If the log file doesn't exist, create it
        if (-not (Test-Path -Path $LOG_FILE)) {
            # Create the file with our buffer
            $logContent = $global:TEMP_LOG_BUFFER -join "`n"
            Set-Content -Path $LOG_FILE -Value $logContent
        } else {
            # Append to the existing log file
            $logContent = $global:TEMP_LOG_BUFFER -join "`n"
            Add-Content -Path $LOG_FILE -Value "`n$logContent"
        }
        
        return $true
    }
    catch {
        # Attempt to save locally as fallback
        $localLogFile = ".\ARMOR-III_GUI_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
        try {
            $logContent = $global:TEMP_LOG_BUFFER -join "`n"
            Set-Content -Path $localLogFile -Value $logContent
        }
        catch {
            # Handle failure to write logs locally
        }
        
        return $false
    }
}

#endregion

#region Configuration Functions

# Get existing configurations
function Get-ExistingConfigurations {
    $result = @{
        AuthXml = $null
        ConfXml = $null
        Config = @{
            MaxSysQPerPluginID = 300
            MaxSysQPluginIDOverrides = ""
            OUsToExclude = "FILLER, FILLER, FILLER"
            MinSystemAge = 3
        }
        AuthSettings = @{
            EUR = @{ ApprovedForQuarantine = "false"; ForceReportGeneration = "" }
            CON = @{ ApprovedForQuarantine = "false"; ForceReportGeneration = "" }
            PAC = @{ ApprovedForQuarantine = "false"; ForceReportGeneration = "" }
        }
    }
    
    if ($null -ne $global:statusLabel) {
        $global:statusLabel.Text = "Loading configuration files..."
        [System.Windows.Forms.Application]::DoEvents()
    }
    
    # Create WebClient for operations
    $webClient = New-Object System.Net.WebClient
    $webClient.UseDefaultCredentials = $true
    $webClient.Headers.Add("X-FORMS_BASED_AUTH_ACCEPTED", "f")
    
    # Try to load existing Auth XML directly from SharePoint
    try {
        Write-Log -Message "Loading existing authorization configuration from $EXISTING_AUTH_FILE" -Level INFO
        $xmlContent = $webClient.DownloadString($EXISTING_AUTH_FILE)
        $global:loadedAuthXml = [xml]$xmlContent
        $result.AuthXml = $global:loadedAuthXml
        
        # Extract existing settings
        foreach ($region in @("EUR", "CON", "PAC")) {
            $regionNode = $result.AuthXml.Authorization.Regions.SelectSingleNode($region)
            if ($null -ne $regionNode) {
                $result.AuthSettings[$region].ApprovedForQuarantine = $regionNode.ApprovedForQuarantine
                $result.AuthSettings[$region].ForceReportGeneration = $regionNode.ForceReportGeneration
            }
        }
    }
    catch {
        Write-Log -Message "Error loading existing authorization configuration: $($_.Exception.Message)" -Level WARNING
    }
    
    # Try to load existing Conf XML directly from SharePoint
    try {
        Write-Log -Message "Loading existing system configuration from $EXISTING_CONF_FILE" -Level INFO
        $xmlContent = $webClient.DownloadString($EXISTING_CONF_FILE)
        $global:loadedConfXml = [xml]$xmlContent
        $result.ConfXml = $global:loadedConfXml
        
        # Extract existing settings
        $qNode = $result.ConfXml.QM4Conf.Quarantine
        if ($null -ne $qNode) {
            if ($qNode.MaxSysQPerPluginID) {
                $result.Config.MaxSysQPerPluginID = $qNode.MaxSysQPerPluginID
            }
            
            if ($qNode.MaxSysQPluginIDOverrides) {
                $result.Config.MaxSysQPluginIDOverrides = $qNode.MaxSysQPluginIDOverrides
            }
            
            if ($qNode.OUsToExclude) {
                $result.Config.OUsToExclude = $qNode.OUsToExclude
            }
            
            if ($qNode.MinSystemAge) {
                $result.Config.MinSystemAge = $qNode.MinSystemAge
            }
        }
    }
    catch {
        Write-Log -Message "Error loading existing system configuration: $($_.Exception.Message)" -Level WARNING
    }
    
    if ($null -ne $global:statusLabel) {
        $global:statusLabel.Text = "Configuration files loaded successfully."
        [System.Windows.Forms.Application]::DoEvents()
    }
    
    return $result
}

# Create authorization configuration XML
function New-AuthorizationConfig {
    param (
        [hashtable]$ExistingSettings
    )

    # Create the XML document framework
    $authXml = [xml]@"
<?xml version="1.0" encoding="UTF-8"?>
<!--
    File: QM4Auth.xml
    Created on: $(Get-Date -Format "yyyy-MM-dd")
    Last Modified: $(Get-Date -Format "yyyy-MM-dd")

    Description:
    This file controls the authorization status for processing vulnerability data and
    initiating quarantine actions across different regions. It serves as a crucial
    control point in the vulnerability management workflow.

    Purpose and Workflow:
    1. Initial State: All ApprovedForQuarantine flags are set to 'false' by default.
       When false, newly downloaded vulnerability report data is marked as 'pending'
       and can only be used for reporting purposes.

    2. Leadership Review: After leadership reviews the pending vulnerability data and
       approves actions, the corresponding ApprovedForQuarantine flag is set to 'true'.

    3. Data Processing: When the flag is 'true', the system removes the 'pending' status
       from the vulnerability data. This data is then incorporated into the existing
       dataset for making quarantine decisions.

    4. Automatic Reset: Once the approved data is processed and quarantine decisions are
       made, the system automatically resets the ApprovedForQuarantine flag to 'false'.

    5. Cycle Repetition: This cycle repeats for each new set of vulnerability data,
       ensuring that all quarantine actions are explicitly authorized.

    Security Note:
    This file is critical for maintaining control over quarantine actions. Any changes
    to the ApprovedForQuarantine flags should be logged and audited. Only authorized
    personnel should have permission to manually modify these settings.

    Change Log:
    $(Get-Date -Format "yyyy-MM-dd"): File created automatically by ARMOR-III Configuration Tool v$SCRIPT_VERSION
-->
<Authorization>
  <!-- Regional Authorization Settings -->
  <!-- For each region, set ApprovedForQuarantine to 'true' to authorize processing of pending vulnerabilities and potential quarantine actions -->
  <!-- For each region, User can set ForceReportGeneration by explicitly typing "ConfirmResetReport" -->
  <Regions>
    <EUR>
      <ApprovedForQuarantine>false</ApprovedForQuarantine>
      <ForceReportGeneration></ForceReportGeneration>
    </EUR>
    <CON>
      <ApprovedForQuarantine>false</ApprovedForQuarantine>
      <ForceReportGeneration></ForceReportGeneration>
    </CON>
    <PAC>
      <ApprovedForQuarantine>false</ApprovedForQuarantine>
      <ForceReportGeneration></ForceReportGeneration>
    </PAC>
  </Regions>
</Authorization>
"@

    # Update the XML with values from the GUI
    foreach ($region in @("EUR", "CON", "PAC")) {
        $regionNode = $authXml.Authorization.Regions.SelectSingleNode($region)
        
        # Get values from the form controls using dynamic variable names
        $checkboxName = "chk${region}Quarantine"
        $textboxName = "txt${region}Force"
        
        $approvedForQuarantine = if ((Get-Variable -Name $checkboxName -ValueOnly).Checked) { "true" } else { "false" }
        $forceReportGeneration = (Get-Variable -Name $textboxName -ValueOnly).Text
        
        $regionNode.ApprovedForQuarantine = $approvedForQuarantine
        
        # Handle ForceReportGeneration differently to avoid line breaks
        if ([string]::IsNullOrWhiteSpace($forceReportGeneration)) {
            # Set directly as an empty string with no whitespace
            $regionNode.ForceReportGeneration = ""
        }
        else {
            $regionNode.ForceReportGeneration = $forceReportGeneration
        }
        
        Write-Log -Message "Set $region ApprovedForQuarantine to: $approvedForQuarantine" -Level INFO
        Write-Log -Message "Set $region ForceReportGeneration to: $forceReportGeneration" -Level INFO
    }
    
    return $authXml
}

# Create system configuration XML
function New-SystemConfiguration {
    # Get values from the form controls
    $maxSysQPerPluginID = $txtMaxSysQ.Text
    $maxSysQPluginIDOverrides = $txtPluginOverrides.Text
    $ousToExclude = $txtOUsExclude.Text
    $minSystemAge = $txtMinSystemAge.Text
    $neverQuarantine = $txtNeverQuarantine.Text
    $alwaysQuarantine = $txtAlwaysQuarantine.Text
    # Validate inputs
    if ([string]::IsNullOrWhiteSpace($maxSysQPerPluginID) -or -not [int]::TryParse($maxSysQPerPluginID, [ref]$null)) {
        $maxSysQPerPluginID = 300  # Default value
    }
    
    if ([string]::IsNullOrWhiteSpace($minSystemAge) -or -not [int]::TryParse($minSystemAge, [ref]$null)) {
        $minSystemAge = 3  # Default value
    }
    
    Write-Log -Message "Set MaxSysQPerPluginID to: $maxSysQPerPluginID" -Level INFO
    Write-Log -Message "Set MaxSysQPluginIDOverrides to: $maxSysQPluginIDOverrides" -Level INFO
    Write-Log -Message "Set OUs to exclude: $ousToExclude" -Level INFO
    Write-Log -Message "Set MinSystemAge to: $minSystemAge" -Level INFO
    Write-Log -Message "Set NeverQuarantine to: $neverQuarantine" -Level INFO
    Write-Log -Message "Set AlwaysQuarantine to: $alwaysQuarantine" -Level INFO
    
    # Generate the XML to exactly match QM4Conf.xml format
    $confXml = [xml]@"
<?xml version="1.0" encoding="UTF-8"?>
<!--
    File: QM4Conf.xml
    Description: Configuration file for ARMOR III Quarantine Management System

    Regional Report Schedule Configuration
    Each region operates independently with its own:
    - Schedule configuration
    - Report generation
    - Authorization process
    - Data files

    TimeZoneOffset represents hours from script execution timezone to target region.


    To run script in different timezone:
    1. Determine new script execution timezone
    2. Recalculate offsets from that timezone to each target region
    3. Update TimeZoneOffset values accordingly

    Alternative: Set all TimeZoneOffset=0 to use script's local time
    as reference for all regions. Document schedule times accordingly.
-->
<QM4Conf>
    <!-- Storage Path Configuration: Defines paths for various system operations -->
    <Storage>
        <!-- Enterprise share path for reports and data exchange -->
        <Paths Name="ENT_SHARE_PATH">FILLER</Paths>
        <!-- Add more paths as needed -->
    </Storage>

    <!-- Quarantine Configuration: Defines the logic and criteria for system quarantine -->
    <Quarantine>
        <!-- Report Generation Schedule -->
        <QReportSchedule>
            <!-- European Region Schedule -->
            <EUR>
                <Day>Monday</Day>
                <Hour>09</Hour>
                <TimeZoneOffset>0</TimeZoneOffset>
            </EUR>
            <!-- Continental US Region Schedule -->
            <CON>
                <Day>Monday</Day>
                <Hour>09</Hour>
                <TimeZoneOffset>0</TimeZoneOffset>
            </CON>
            <!-- Pacific Region Schedule -->
            <PAC>
                <Day>Monday</Day>
                <Hour>09</Hour>
                <TimeZoneOffset>0</TimeZoneOffset>
            </PAC>
        </QReportSchedule>

        <!-- Plugin ID lists for special handling -->
        <PluginIDs>
            <!-- List of Plugin IDs that will never cause a system to be quarantined -->
            <NeverQ>$neverQuarantine</NeverQ>
            <!-- List of Plugin IDs that will always cause a system to be quarantined -->
            <AlwaysQ>$alwaysQuarantine</AlwaysQ>
        </PluginIDs>

        <!-- Maximum number of systems that can be quarantined based on a single plugin -->
        <MaxSysQPerPluginID>$maxSysQPerPluginID</MaxSysQPerPluginID>

        <!-- List of Plugin IDs that override the MaxSysQPerPluginID setting -->
        <MaxSysQPluginIDOverrides>$maxSysQPluginIDOverrides</MaxSysQPluginIDOverrides>

        <!-- Comma separated list of OUs to exclude from eligibility -->
        <OUsToExclude>$ousToExclude</OUsToExclude>

        <!-- Maximum age (in days) of patches for which a system can be quarantined -->
        <MaxPatchAge>9999</MaxPatchAge>

        <!-- Minimum age (in days) of a system before it can be considered for quarantine -->
        <MinSystemAge>$minSystemAge</MinSystemAge>

        <!-- List of VIP by types and groups that are exempt from quarantine -->
        <VIPTypes>FILLER</VIPTypes>
        <VIPGroups>FILLER</VIPGroups>

        <!-- Criteria for quarantine based on vulnerability severity -->
        <Severity>
            <!-- Each Severity element defines thresholds for a specific severity level -->
            <!-- PreMin/PreMax: Range of days for pre-quarantine status -->
            <!-- Quarantine: Days after which a system should be quarantined -->
            <!-- Poam: Days before a Plan of Action and Milestones should be written -->
            <Levels Name="Critical" PreMin="0" PreMax="0" Quarantine="0" Poam="0"/>
            <Levels Name="High" PreMin="0" PreMax="0" Quarantine="0" Poam="0"/>
            <Levels Name="Medium" PreMin="0" PreMax="0" Quarantine="0" Poam="0"/>
            <Levels Name="Low" PreMin="0" PreMax="0" Quarantine="0" Poam="0"/>
        </Severity>

        <!-- Regional security groups for quarantine policy application -->
        <SecurityGroups>
            <!-- European Region Groups -->
            <EUR>
                <WorkstationGroup>FILLER</WorkstationGroup>
                <ServerGroup>FILLER</ServerGroup>
                <!-- Pre-Quarantine -->
                <PreQWorkstationGroup>FILLER</PreQWorkstationGroup>
                <PreQServerGroup>FILLER</PreQServerGroup>
            </EUR>
            <!-- Continental US Region Groups -->
            <CON>
                <WorkstationGroup>FILLER</WorkstationGroup>
                <ServerGroup>FILLER</ServerGroup>
                <!-- Pre-Quarantine -->
                <PreQWorkstationGroup>FILLER</PreQWorkstationGroup>
                <PreQServerGroup>FILLER</PreQServerGroup>
            </CON>
            <!-- Pacific Region Groups -->
            <PAC>
                <WorkstationGroup>FILLER</WorkstationGroup>
                <ServerGroup>FILLER</ServerGroup>
                <!-- Pre-Quarantine -->
                <PreQWorkstationGroup>FILLER</PreQWorkstationGroup>
                <PreQServerGroup>FILLER</PreQServerGroup>
            </PAC>
        </SecurityGroups>
    </Quarantine>
</QM4Conf>
"@

    return $confXml
}

# Function to update display with current auth settings
function Update-AuthorizationDisplay {
    if ($null -eq $global:loadedAuthXml) {
        $txtAuthXml.Text = "No authorization configuration loaded."
        return
    }
    
    $authXml = $global:loadedAuthXml
    
    # Add extra spacing by adding padding to the content
    $displayText += "Authorization Configuration Summary:`r`n`r`n"
    
    foreach ($region in @("EUR", "CON", "PAC")) {
        $regionNode = $authXml.Authorization.Regions.SelectSingleNode($region)
        if ($null -ne $regionNode) {
            $approvedStatus = $regionNode.ApprovedForQuarantine
            $reportGen = $regionNode.ForceReportGeneration
            
            $displayText += "    $region Region:`r`n"
            $displayText += "        Approved For Quarantine: $approvedStatus`r`n`r`n"
            $displayText += "        Force Report Generation: $reportGen`r`n`r`n`r`n"
            
            # Update form controls
            $checkboxName = "chk${region}Quarantine"
            $textboxName = "txt${region}Force"
            
            (Get-Variable -Name $checkboxName -ValueOnly).Checked = ($approvedStatus -eq "true")
            (Get-Variable -Name $textboxName -ValueOnly).Text = $reportGen
        }
    }
    
    # Add extra blank lines at the end for bottom padding
    $displayText += "`r`n`r`n"
    
    # Update text without changing formatting properties
    $txtAuthXml.Text = $displayText
    
    # Re-apply formatting after setting content
    $txtAuthXml.Font = Scale-Font -FontFamily "Segoe UI" -Size 11
    $txtAuthXml.WordWrap = $true
}

# Function to update display with current configuration settings
function Update-ConfigurationDisplay {
    if ($null -eq $global:loadedConfXml) {
        $txtConfXml.Text = "No system configuration loaded."
        return
    }
    
    $confXml = $global:loadedConfXml
    
    # Get the quarantine section
    $qNode = $confXml.QM4Conf.Quarantine
    
    # Create the display text with extra padding
    $displayText += "System Configuration Summary:`r`n"
    
    # Display the key configuration values
    $displayText += "Quarantine Settings:`r`n"
    
    # Add plugin ID lists for special handling
    $displayText += "    Plugin IDs: Never Quarantine: $($qNode.PluginIDs.NeverQ)`r`n"
    $displayText += "    Plugin IDs: Always Quarantine IDs: $($qNode.PluginIDs.AlwaysQ)`r`n"
    
    # Add configuration details with enhanced formatting and spacing
    $displayText += "    MaxSysQPerPluginID: $($qNode.MaxSysQPerPluginID)`r`n"
    $displayText += "    MaxSysQPluginIDOverrides: $($qNode.MaxSysQPluginIDOverrides)`r`n"
    $displayText += "    OUsToExclude: $($qNode.OUsToExclude)`r`n"
    $displayText += "    MaxPatchAge: $($qNode.MaxPatchAge)`r`n"
    $displayText += "    MinSystemAge: $($qNode.MinSystemAge)`r`n"
    
    # Display VIP information
    $displayText += "    VIP Settings:`r`n"
    $displayText += "           VIP Types: $($qNode.VIPTypes)`r`n"
    $displayText += "           VIP Groups: $($qNode.VIPGroups)`r`n"
    
    # Display severity levels
    $displayText += "    Severity Thresholds:`r`n"
    foreach ($level in $qNode.Severity.Levels) {
        $displayText += "        $($level.Name): PreMin=$($level.PreMin) PreMax=$($level.PreMax) Quarantine=$($level.Quarantine) Poam=$($level.Poam)`r`n"
    }
    
    # Display security groups
    $displayText += "    Security Groups:`r`n"
    foreach ($region in @("EUR", "CON", "PAC")) {
        $regionNode = $qNode.SecurityGroups.SelectSingleNode($region)
        if ($null -ne $regionNode) {
            $displayText += "        $region Region:`r`n"
            $displayText += "            Workstation Group: $($regionNode.WorkstationGroup)`r`n"
            $displayText += "            Pre-Quarantine Workstation Group: $($regionNode.PreQWorkstationGroup)`r`n"
        }
    }

    # Add bottom padding
    $displayText += "`r`n`r`n"
    
    # Update text without changing formatting properties
    $txtConfXml.Text = $displayText
    
    # Re-apply formatting after setting content
    $txtConfXml.Font = Scale-Font -FontFamily "Segoe UI" -Size 11
    $txtConfXml.WordWrap = $true
    
    # Update form controls
    $txtMaxSysQ.Text = $qNode.MaxSysQPerPluginID
    $txtPluginOverrides.Text = $qNode.MaxSysQPluginIDOverrides
    $txtOUsExclude.Text = $qNode.OUsToExclude
    $txtMinSystemAge.Text = $qNode.MinSystemAge
    $txtNeverQuarantine.Text = $qNode.PluginIDs.NeverQ
    $txtAlwaysQuarantine.Text = $qNode.PluginIDs.AlwaysQ
}

# Function to save authorization configuration
function Save-AuthorizationConfig {
    $global:statusLabel.Text = "Saving Authorization Configuration..."
    [System.Windows.Forms.Application]::DoEvents()

    # Validate that no region has both options selected
    $hasInvalidCombination = $false
    $invalidRegions = @()
    
    foreach ($region in @("EUR", "CON", "PAC")) {
        $checkboxName = "chk${region}Quarantine"
        $textboxName = "txt${region}Force"
        
        $isApproved = (Get-Variable -Name $checkboxName -ValueOnly).Checked
        $forceRegen = (Get-Variable -Name $textboxName -ValueOnly).Text
        
        if ($isApproved -and $forceRegen -eq "ConfirmResetReport") {
            $hasInvalidCombination = $true
            $invalidRegions += $region
        }
    }
    
    if ($hasInvalidCombination) {
        $message = "Invalid configuration for region: $($invalidRegions -join ", ")`n`n" +
                   "A region cannot have both 'Approved for Quarantine' checked AND 'ConfirmResetReport' set at the same time.`n`n" +
                   "Please correct this and try again."
        
        [System.Windows.Forms.MessageBox]::Show(
            $message,
            "Validation Error",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        
        $global:statusLabel.Text = "Configuration not saved - validation error"
        return
    }
    try {
        # Generate the XML
        $authXml = New-AuthorizationConfig
        
        # Upload to SharePoint
        $memStream = New-Object System.IO.MemoryStream
        $settings = New-Object System.Xml.XmlWriterSettings
        $settings.Indent = $true
        $settings.Encoding = [System.Text.Encoding]::UTF8
        $xmlWriter = [System.Xml.XmlWriter]::Create($memStream, $settings)
        $authXml.Save($xmlWriter)
        $xmlWriter.Flush()
        $memStream.Position = 0
        
        $webClient = New-Object System.Net.WebClient
        $webClient.UseDefaultCredentials = $true
        $webClient.Headers.Add("X-FORMS_BASED_AUTH_ACCEPTED", "f")
        $webClient.UploadData($OUTPUT_AUTH_FILE, "PUT", $memStream.ToArray())
        
        # Clean up
        $xmlWriter.Close()
        $memStream.Close()
        
        Write-Log -Message "Saved new authorization configuration to SharePoint at $OUTPUT_AUTH_FILE" -Level SECURITY
        
        [System.Windows.Forms.MessageBox]::Show(
            "Authorization configuration saved successfully to SharePoint.",
            "Save Successful",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        )
    }
    catch {
        Write-Log -Message "Failed to save authorization configuration to SharePoint: $($_.Exception.Message)" -Level ERROR
        
        [System.Windows.Forms.MessageBox]::Show(
            "Failed to save authorization configuration: $($_.Exception.Message)",
            "Save Failed",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        )
    }
    
    $global:statusLabel.Text = "Ready"
}

# Function to save system configuration
function Save-SystemConfiguration {
    $global:statusLabel.Text = "Saving System Configuration..."
    [System.Windows.Forms.Application]::DoEvents()
    
    try {
        # Generate the XML
        $confXml = New-SystemConfiguration
        
        # Upload to SharePoint
        $memStream = New-Object System.IO.MemoryStream
        $settings = New-Object System.Xml.XmlWriterSettings
        $settings.Indent = $true
        $settings.Encoding = [System.Text.Encoding]::UTF8
        $xmlWriter = [System.Xml.XmlWriter]::Create($memStream, $settings)
        $confXml.Save($xmlWriter)
        $xmlWriter.Flush()
        $memStream.Position = 0
        
        $webClient = New-Object System.Net.WebClient
        $webClient.UseDefaultCredentials = $true
        $webClient.Headers.Add("X-FORMS_BASED_AUTH_ACCEPTED", "f")
        $webClient.UploadData($OUTPUT_CONF_FILE, "PUT", $memStream.ToArray())
        
        # Clean up
        $xmlWriter.Close()
        $memStream.Close()
        
        Write-Log -Message "Saved new system configuration to SharePoint at $OUTPUT_CONF_FILE" -Level INFO
        
        [System.Windows.Forms.MessageBox]::Show(
            "System configuration saved successfully to SharePoint.",
            "Save Successful",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        )
    }
    catch {
        Write-Log -Message "Failed to save system configuration to SharePoint: $($_.Exception.Message)" -Level ERROR
        
        [System.Windows.Forms.MessageBox]::Show(
            "Failed to save system configuration: $($_.Exception.Message)",
            "Save Failed",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        )
    }
    
    $global:statusLabel.Text = "Ready"
}

# Function to refresh configuration data
function Refresh-ConfigurationData {
    $global:statusLabel.Text = "Refreshing configuration data..."
    [System.Windows.Forms.Application]::DoEvents()
    
    # Load the existing configurations
    $existingConfigurations = Get-ExistingConfigurations
    
    # Update the UI
    Update-AuthorizationDisplay
    Update-ConfigurationDisplay
    
    $global:statusLabel.Text = "Configuration data refreshed successfully."
}

#endregion

#region GUI Creation

# Get the DPI scaling factor 
Get-ScaleFactor

# Create the main form with auto scaling
$mainForm = New-StyledControl -ControlType "Form" `
    -Text "ARMOR-III Configuration Tool v$SCRIPT_VERSION" `
    -Size (Scale-Size -Width 1200 -Height 900) `
    -AdditionalProperties @{
        MinimumSize = (Scale-Size -Width 800 -Height 600)
        StartPosition = "CenterScreen"
        FormBorderStyle = "Sizable"
        MaximizeBox = $true
        Icon = [System.Drawing.SystemIcons]::Shield
    }
$global:mainForm = $mainForm

# Create tab control with auto scaling and larger font
$tabControl = New-Object System.Windows.Forms.TabControl
$tabControl.Size = Scale-Size -Width 1160 -Height 780
$tabControl.Location = Scale-Point -X 15 -Y 15
$tabControl.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom

# Use a larger font size for the tabs
$tabControl.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)

# Set properties to make tabs larger
$tabControl.ItemSize = Scale-Size -Width 200 -Height 40
$tabControl.SizeMode = [System.Windows.Forms.TabSizeMode]::Fixed
$tabControl.Padding = New-Object System.Drawing.Point(10, 10)
$tabControl.Appearance = [System.Windows.Forms.TabAppearance]::Normal

# Create tabs with the same larger font
$tabView = New-Object System.Windows.Forms.TabPage
$tabView.Text = "View Authorization/Configuration"
$tabView.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)

$tabAuth = New-Object System.Windows.Forms.TabPage
$tabAuth.Text = "Configure Authorization File"
$tabAuth.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)

$tabConf = New-Object System.Windows.Forms.TabPage
$tabConf.Text = "Configure Configuration File"
$tabConf.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)

$tabETP = New-Object System.Windows.Forms.TabPage
$tabETP.Text = "View Exceptions (ETP)"
$tabETP.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)

# Status strip at the bottom (auto scales with form)
$statusStrip = New-Object System.Windows.Forms.StatusStrip
$global:statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
$global:statusLabel.Text = "Ready"
$global:statusLabel.Font = Scale-Font -FontFamily "Segoe UI" -Size 9
$statusStrip.Items.Add($global:statusLabel)


# Create split container for viewing both configs
$splitContainer = New-Object System.Windows.Forms.SplitContainer
$splitContainer.Dock = [System.Windows.Forms.DockStyle]::Fill
$splitContainer.Orientation = [System.Windows.Forms.Orientation]::Vertical
$splitContainer.SplitterDistance = [int]($splitContainer.Height * 0.5)
$splitContainer.SplitterWidth = 8
$splitContainer.SplitterIncrement = 10
$splitContainer.FixedPanel = [System.Windows.Forms.FixedPanel]::None
$splitContainer.BorderStyle = [System.Windows.Forms.BorderStyle]::Fixed3D

$tabView.Controls.Add($splitContainer)

###################################################### ETP ################################################################
# Panel to hold the listview (ETP)
$panelETP = New-Object System.Windows.Forms.Panel
$panelETP.Dock = [System.Windows.Forms.DockStyle]::Fill
$panelETP.AutoScroll = $true
$tabETP.Controls.Add($panelETP)

# For ETP header
$lblETP = New-Object System.Windows.Forms.Label
$lblETP.Text = "Exception To Policy (ETP.csv)"
$lblETP.Location = Scale-Point -X 10 -Y 10
$lblETP.Font = Scale-Font -FontFamily "Segoe UI" -Size 9 -Style ([System.Drawing.FontStyle]::Italic)
$lblETP.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblETP.Dock = [System.Windows.Forms.DockStyle]::Top
$lblETP.Height = [int](25 * $global:scaleFactor) 
$lblETP.ForeColor = [System.Drawing.Color]::DarkSlateGray
$panelETP.Controls.Add($lblETP)

# Add separator line below ETP header
$separatorETP = New-Object System.Windows.Forms.Panel
$separatorETP.Height = 2
$separatorETP.Dock = [System.Windows.Forms.DockStyle]::Top
$separatorETP.BackColor = [System.Drawing.Color]::LightSkyBlue
$panelETP.Controls.Add($separatorETP)
$separatorETP.BringToFront()

# Create listview for displaying CSV data
$lvETP = New-Object System.Windows.Forms.ListView
$lvETP.Location = Scale-Point -X 10 -Y 50
$lvETP.Size = Scale-Size -Width 1100 -Height 650
$lvETP.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
$lvETP.View = [System.Windows.Forms.View]::Details
$lvETP.FullRowSelect = $true
$lvETP.GridLines = $true
$lvETP.Font = Scale-Font -FontFamily "Segoe UI" -Size 11
$panelETP.Controls.Add($lvETP)

# Add refresh button for ETP tab
$btnRefreshETP = New-StyledControl -ControlType "Button" `
    -Text "Refresh ETP Data" `
    -Size (Scale-Size -Width 200 -Height 30) `
    -Location (Scale-Point -X 900 -Y 730) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -OnClick { Load-ETPExceptions }
$tabETP.Controls.Add($btnRefreshETP)
$mainForm.Controls.Add($btnRefreshETP)

##############################################################################################################################################

# Top panel - Authorization XML
$panelAuth = New-Object System.Windows.Forms.Panel
$panelAuth.Dock = [System.Windows.Forms.DockStyle]::Fill
$panelAuth.AutoScroll = $true
$splitContainer.Panel1.Controls.Add($panelAuth)

# For Authorization Configuration header
$lblAuthXml = New-Object System.Windows.Forms.Label
$lblAuthXml.Text = "Authorization Configuration"
$lblAuthXml.Location = Scale-Point -X 10 -Y 10
$lblAuthXml.Font = Scale-Font -FontFamily "Segoe UI" -Size 9 -Style ([System.Drawing.FontStyle]::Italic)
$lblAuthXml.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblAuthXml.Dock = [System.Windows.Forms.DockStyle]::Top
$lblAuthXml.Height = [int](25 * $global:scaleFactor) 
$lblAuthXml.ForeColor = [System.Drawing.Color]::DarkSlateGray
$panelAuth.Controls.Add($lblAuthXml)

# Add separator line below Auth header
$separatorAuth = New-Object System.Windows.Forms.Panel
$separatorAuth.Height = 2
$separatorAuth.Dock = [System.Windows.Forms.DockStyle]::Top
$separatorAuth.BackColor = [System.Drawing.Color]::LightSteelBlue
$panelAuth.Controls.Add($separatorAuth)
$separatorAuth.BringToFront()

# Top panel - Authorization XML
$txtAuthXml = New-Object System.Windows.Forms.RichTextBox
$txtAuthXml.Location = Scale-Point -X 10 -Y 30
$txtAuthXml.Size = Scale-Size -Width 820 -Height 230
$txtAuthXml.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
$txtAuthXml.ReadOnly = $true
$txtAuthXml.BackColor = [System.Drawing.Color]::White
# Set properties directly at creation time
$txtAuthXml.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$txtAuthXml.WordWrap = $true
$txtAuthXml.ScrollBars = [System.Windows.Forms.RichTextBoxScrollBars]::Vertical
$txtAuthXml.Text = "No authorization configuration loaded."
$panelAuth.Controls.Add($txtAuthXml)

# Bottom panel - Configuration XML
$panelConf = New-Object System.Windows.Forms.Panel
$panelConf.Dock = [System.Windows.Forms.DockStyle]::Fill
$panelConf.AutoScroll = $true
$splitContainer.Panel2.Controls.Add($panelConf)

# For System Configuration header
$lblConfXml = New-Object System.Windows.Forms.Label
$lblConfXml.Text = "System Configuration"
$lblConfXml.Location = Scale-Point -X 10 -Y 10
$lblConfXml.Font = Scale-Font -FontFamily "Segoe UI" -Size 9 -Style ([System.Drawing.FontStyle]::Italic)
$lblConfXml.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblConfXml.Dock = [System.Windows.Forms.DockStyle]::Top
$lblConfXml.Height = [int](25 * $global:scaleFactor)
$lblConfXml.ForeColor = [System.Drawing.Color]::DarkSlateGray
$panelConf.Controls.Add($lblConfXml)

# Add separator line below Config header
$separatorConf = New-Object System.Windows.Forms.Panel
$separatorConf.Height = 2
$separatorConf.Dock = [System.Windows.Forms.DockStyle]::Top
$separatorConf.BackColor = [System.Drawing.Color]::LightGreen
$panelConf.Controls.Add($separatorConf)
$separatorConf.BringToFront()

# Bottom panel - Configuration XML
$txtConfXml = New-Object System.Windows.Forms.RichTextBox
$txtConfXml.Location = Scale-Point -X 10 -Y 30
$txtConfXml.Size = Scale-Size -Width 820 -Height 230
$txtConfXml.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
$txtConfXml.ReadOnly = $true
$txtConfXml.BackColor = [System.Drawing.Color]::White
# Set properties directly at creation time
$txtConfXml.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$txtConfXml.WordWrap = $true
$txtConfXml.ScrollBars = [System.Windows.Forms.RichTextBoxScrollBars]::Vertical
$txtConfXml.Text = "No system configuration loaded."
$panelConf.Controls.Add($txtConfXml)

# Refresh button
$btnRefresh = New-StyledControl -ControlType "Button" `
    -Text "Refresh Configuration Data" `
    -Size (Scale-Size -Width 200 -Height 30) `
    -Location (Scale-Point -X 900 -Y 800) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -OnClick {Refresh-ConfigurationData}
$mainForm.Controls.Add($btnRefresh)
#endregion

#region Auth Tab

# Create group box for EUR region with consistent formatting
$grpEUR = New-StyledControl -ControlType "GroupBox" `
    -Text "EUR Region" `
    -Location (Scale-Point -X 20 -Y 20) `
    -Size (Scale-Size -Width 800 -Height 120) `
    -FontSize 12 -FontStyle ([System.Drawing.FontStyle]::Bold) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -AdditionalProperties @{ 
        Padding = New-Object System.Windows.Forms.Padding(15) 
    }
$tabAuth.Controls.Add($grpEUR)

$grpCON = New-StyledControl -ControlType "GroupBox" `
    -Text "CON Region" `
    -Location (Scale-Point -X 20 -Y 150) `
    -Size (Scale-Size -Width 800 -Height 120) `
    -FontSize 12 -FontStyle ([System.Drawing.FontStyle]::Bold) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -AdditionalProperties @{ 
        Padding = New-Object System.Windows.Forms.Padding(15) 
    }
$tabAuth.Controls.Add($grpCON)

# Create group box for PAC region with consistent formatting
$grpPAC = New-StyledControl -ControlType "GroupBox" `
    -Text "PAC Region" `
    -Location (Scale-Point -X 20 -Y 280) `
    -Size (Scale-Size -Width 800 -Height 120) `
    -FontSize 12 -FontStyle ([System.Drawing.FontStyle]::Bold) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -AdditionalProperties @{ 
        Padding = New-Object System.Windows.Forms.Padding(15) 
    }
$tabAuth.Controls.Add($grpPAC)


# EUR Region controls with consistent font sizes
$chkEURQuarantine = New-StyledControl -ControlType "CheckBox" `
    -Text "Approved for Quarantine" `
    -Location (Scale-Point -X 30 -Y 40) `
    -Size (Scale-Size -Width 300 -Height 30) `
    -FontSize 12 `
    -AdditionalProperties @{
        AutoSize = $true
    }
$grpEUR.Controls.Add($chkEURQuarantine)

# CON Region controls 
$chkCONQuarantine = New-StyledControl -ControlType "CheckBox" `
    -Text "Approved for Quarantine" `
    -Location (Scale-Point -X 30 -Y 40) `
    -Size (Scale-Size -Width 300 -Height 30) `
    -FontSize 12 `
    -AdditionalProperties @{
        AutoSize = $true
    }
$grpCON.Controls.Add($chkCONQuarantine)

# PAC Region controls 
$chkPACQuarantine = New-StyledControl -ControlType "CheckBox" `
    -Text "Approved for Quarantine" `
    -Location (Scale-Point -X 30 -Y 40) `
    -Size (Scale-Size -Width 300 -Height 30) `
    -FontSize 12 `
    -AdditionalProperties @{
        AutoSize = $true
    }
$grpPAC.Controls.Add($chkPACQuarantine)


$lblEURForce = New-Object System.Windows.Forms.Label
$lblEURForce.Text = "Force Report Generation:"
$lblEURForce.Location = Scale-Point -X 30 -Y 75  # More vertical spacing
$lblEURForce.Size = Scale-Size -Width 200 -Height 30
$lblEURForce.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$lblEURForce.AutoSize = $true  # Let the text determine width
$grpEUR.Controls.Add($lblEURForce)
$txtEURForce = New-Object System.Windows.Forms.TextBox
$txtEURForce.Location = Scale-Point -X 320 -Y 75
$txtEURForce.Size = Scale-Size -Width 180 -Height 30  # Larger text field
$txtEURForce.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$txtEURForce.WordWrap = $true
$grpEUR.Controls.Add($txtEURForce)
# Help text with consistent formatting
$lblEURHelp = New-Object System.Windows.Forms.Label
$lblEURHelp.Text = "(Enter 'ConfirmResetReport' to force report generation, or leave blank)"
$lblEURHelp.Location = Scale-Point -X 500 -Y 75
$lblEURHelp.AutoSize = $true
$lblEURHelp.ForeColor = [System.Drawing.Color]::DarkGray
$lblEURHelp.Font = Scale-Font -FontFamily "Segoe UI" -Size 10  # Slightly smaller but still readable
$grpEUR.Controls.Add($lblEURHelp)


# CON Region controls with consistent font sizes

$lblCONForce = New-Object System.Windows.Forms.Label
$lblCONForce.Text = "Force Report Generation:"
$lblCONForce.Location = Scale-Point -X 30 -Y 75  # More vertical spacing
$lblCONForce.Size = Scale-Size -Width 200 -Height 30
$lblCONForce.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$lblCONForce.AutoSize = $true  # Let the text determine width
$grpCON.Controls.Add($lblCONForce)
$txtCONForce = New-Object System.Windows.Forms.TextBox
$txtCONForce.Location = Scale-Point -X 320 -Y 75
$txtCONForce.Size = Scale-Size -Width 180 -Height 30  # Larger text field
$txtCONForce.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$txtCONForce.WordWrap = $true
$grpCON.Controls.Add($txtCONForce)
# Help text with consistent formatting
$lblCONHelp = New-Object System.Windows.Forms.Label
$lblCONHelp.Text = "(Enter 'ConfirmResetReport' to force report generation, or leave blank)"
$lblCONHelp.Location = Scale-Point -X 500 -Y 75
$lblCONHelp.AutoSize = $true
$lblCONHelp.ForeColor = [System.Drawing.Color]::DarkGray
$lblCONHelp.Font = Scale-Font -FontFamily "Segoe UI" -Size 10  # Slightly smaller but still readable
$grpCON.Controls.Add($lblCONHelp)


$lblPACForce = New-Object System.Windows.Forms.Label
$lblPACForce.Text = "Force Report Generation:"
$lblPACForce.Location = Scale-Point -X 30 -Y 75  # More vertical spacing
$lblPACForce.Size = Scale-Size -Width 200 -Height 30
$lblPACForce.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$lblPACForce.AutoSize = $true  # Let the text determine width
$grpPAC.Controls.Add($lblPACForce)
$txtPACForce = New-Object System.Windows.Forms.TextBox
$txtPACForce.Location = Scale-Point -X 320 -Y 75
$txtPACForce.Size = Scale-Size -Width 180 -Height 30  # Larger text field
$txtPACForce.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$txtPACForce.WordWrap = $true
$grpPAC.Controls.Add($txtPACForce)
# Help text with consistent formatting
$lblPACHelp = New-Object System.Windows.Forms.Label
$lblPACHelp.Text = "(Enter 'ConfirmResetReport' to force report generation, or leave blank)"
$lblPACHelp.Location = Scale-Point -X 500 -Y 75
$lblPACHelp.AutoSize = $true
$lblPACHelp.ForeColor = [System.Drawing.Color]::DarkGray
$lblPACHelp.Font = Scale-Font -FontFamily "Segoe UI" -Size 10  # Slightly smaller but still readable
$grpPAC.Controls.Add($lblPACHelp)

# Help/Info panel with consistent formatting - position below all groups
$pnlAuthInfo = New-Object System.Windows.Forms.Panel
$pnlAuthInfo.Location = Scale-Point -X 20 -Y 410  # Position below PAC (280 + 120 + 10 spacing)
$pnlAuthInfo.Size = Scale-Size -Width 1000 -Height 300  # Taller for larger text
$pnlAuthInfo.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
$tabAuth.Controls.Add($pnlAuthInfo)

# Add the modern style header label for the info panel
$lblAuthInfoHeader = New-Object System.Windows.Forms.Label
$lblAuthInfoHeader.Text = "Authorization Configuration Help"
$lblAuthInfoHeader.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)
$lblAuthInfoHeader.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblAuthInfoHeader.Dock = [System.Windows.Forms.DockStyle]::Top
$lblAuthInfoHeader.Height = [int](30 * $global:scaleFactor)
$lblAuthInfoHeader.ForeColor = [System.Drawing.Color]::DarkSlateGray
$pnlAuthInfo.Controls.Add($lblAuthInfoHeader)

$separatorAuthInfo = New-Object System.Windows.Forms.Panel
$separatorAuthInfo.Height = 2
$separatorAuthInfo.Dock = [System.Windows.Forms.DockStyle]::Top
$separatorAuthInfo.BackColor = [System.Drawing.Color]::LightSteelBlue
$pnlAuthInfo.Controls.Add($separatorAuthInfo)
$separatorAuthInfo.BringToFront()

$rtfAuthInfo = New-Object System.Windows.Forms.RichTextBox
$rtfAuthInfo.Location = Scale-Point -X 20 -Y 50  # Adjusted for header
$rtfAuthInfo.Size = Scale-Size -Width 1000 -Height 300
$rtfAuthInfo.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$rtfAuthInfo.BackColor = $pnlAuthInfo.BackColor  # Match the panel background
$rtfAuthInfo.BorderStyle = [System.Windows.Forms.BorderStyle]::Fixed3D
$rtfAuthInfo.ReadOnly = $true
$rtfAuthInfo.ScrollBars = [System.Windows.Forms.RichTextBoxScrollBars]::Vertical
$rtfAuthInfo.WordWrap = $true  # Enable text wrapping
$rtfAuthInfo.Text = @"
Authorization Configuration Settings:

1. Approved for Quarantine:
   This authorization will allow ARMOR-III to mark all machines in "Snapshot" as approved for quarantine. All machines in ARMOR-III's "Snapshot" are the quarantine eligible machines found in the Management Report. When region is given approval for quarantine, ARMOR-III will flag machines in "Snapshot" as approved for quarantine.

2. Force Report Generation:
   ARMOR-III's "Snapshot" and Weekly management reports are generated once a week on Mondays at 0600. When "Force Report Generation" is set to 'ConfirmResetReport', the system will generate a new vulnerability management report and ARMOR-III will recapture "Snapshot" for the region regardless of the normal schedule.

IMPORTANT: After ARMOR-III processes data with 'Approved for Quarantine' set to true, quarantine eligible machines will be quarantined.
"@
$pnlAuthInfo.Controls.Add($rtfAuthInfo)


$btnSaveAuth = New-StyledControl -ControlType "Button" `
    -Text "Save Authorization" `
    -Size (Scale-Size -Width 200 -Height 30) `
    -Location (Scale-Point -X 900 -Y 800) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -OnClick { Save-AuthorizationConfig }
$mainForm.Controls.Add($btnSaveAuth)


#endregion

#region Conf Tab

# Create group boxes for configuration settings with auto scaling
$grpQuarantine = New-Object System.Windows.Forms.Panel
$grpQuarantine.Location = Scale-Point -X 20 -Y 20
$grpQuarantine.Size = Scale-Size -Width 1000 -Height 300  # Increased height to fit all controls
$grpQuarantine.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
$tabConf.Controls.Add($grpQuarantine)

# Add the modern style header label
$lblQuarantineHeader = New-Object System.Windows.Forms.Label
$lblQuarantineHeader.Text = "Quarantine Settings `r`n"
$lblQuarantineHeader.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)
$lblQuarantineHeader.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblQuarantineHeader.Dock = [System.Windows.Forms.DockStyle]::Top
$lblQuarantineHeader.Height = [int](30 * $global:scaleFactor)
$lblQuarantineHeader.ForeColor = [System.Drawing.Color]::DarkSlateGray
$grpQuarantine.Controls.Add($lblQuarantineHeader)

# Add separator line below header
$separatorQuarantine = New-Object System.Windows.Forms.Panel
$separatorQuarantine.Height = 2
$separatorQuarantine.Dock = [System.Windows.Forms.DockStyle]::Top
$separatorQuarantine.BackColor = [System.Drawing.Color]::LightSteelBlue
$grpQuarantine.Controls.Add($separatorQuarantine)
$separatorQuarantine.BringToFront()

# PluginIDs Never Quarantine
$lblNeverQuarantine = New-Object System.Windows.Forms.Label
$lblNeverQuarantine.Text = "Plugin IDs to Never Quarantine (comma-separated):"
$lblNeverQuarantine.Location = Scale-Point -X 20 -Y 50
$lblNeverQuarantine.Size = Scale-Size -Width 500 -Height 30
$lblNeverQuarantine.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblNeverQuarantine)

$txtNeverQuarantine = New-Object System.Windows.Forms.TextBox
$txtNeverQuarantine.Location = Scale-Point -X 530 -Y 50
$txtNeverQuarantine.Size = Scale-Size -Width 250 -Height 30
$txtNeverQuarantine.Text = ""
$txtNeverQuarantine.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtNeverQuarantine)

# PluginIDs Always Quarantine
$lblAlwaysQuarantine = New-Object System.Windows.Forms.Label
$lblAlwaysQuarantine.Text = "Plugin IDs to Always Quarantine (comma-separated):"
$lblAlwaysQuarantine.Location = Scale-Point -X 20 -Y 90
$lblAlwaysQuarantine.Size = Scale-Size -Width 500 -Height 30
$lblAlwaysQuarantine.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblAlwaysQuarantine)

$txtAlwaysQuarantine = New-Object System.Windows.Forms.TextBox
$txtAlwaysQuarantine.Location = Scale-Point -X 530 -Y 90
$txtAlwaysQuarantine.Size = Scale-Size -Width 250 -Height 30
$txtAlwaysQuarantine.Text = ""
$txtAlwaysQuarantine.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtAlwaysQuarantine)

# MaxSysQPerPluginID
$lblMaxSysQ = New-Object System.Windows.Forms.Label
$lblMaxSysQ.Text = "Max. Systems Quarantine-able by Plugin:"
$lblMaxSysQ.Location = Scale-Point -X 20 -Y 130
$lblMaxSysQ.Size = Scale-Size -Width 500 -Height 30
$lblMaxSysQ.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblMaxSysQ)

$txtMaxSysQ = New-Object System.Windows.Forms.TextBox
$txtMaxSysQ.Location = Scale-Point -X 530 -Y 130
$txtMaxSysQ.Size = Scale-Size -Width 250 -Height 30
$txtMaxSysQ.Text = "300"
$txtMaxSysQ.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtMaxSysQ)

# MaxSysQPerPluginID  overrides
$lblPluginOverrides = New-Object System.Windows.Forms.Label
$lblPluginOverrides.Text = "MaxSysQPerPluginID overrides (comma-separated):"
$lblPluginOverrides.Location = Scale-Point -X 20 -Y 170
$lblPluginOverrides.Size = Scale-Size -Width 500 -Height 30
$lblPluginOverrides.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblPluginOverrides)

$txtPluginOverrides = New-Object System.Windows.Forms.TextBox
$txtPluginOverrides.Location = Scale-Point -X 530 -Y 170
$txtPluginOverrides.Size = Scale-Size -Width 250 -Height 30
$txtPluginOverrides.Text = ""
$txtPluginOverrides.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtPluginOverrides)

# OUs to exclude
$lblOUsExclude = New-Object System.Windows.Forms.Label
$lblOUsExclude.Text = "OUs to exclude (comma-separated):"
$lblOUsExclude.Location = Scale-Point -X 20 -Y 210
$lblOUsExclude.Size = Scale-Size -Width 500 -Height 30
$lblOUsExclude.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblOUsExclude)

$txtOUsExclude = New-Object System.Windows.Forms.TextBox
$txtOUsExclude.Location = Scale-Point -X 530 -Y 210
$txtOUsExclude.Size = Scale-Size -Width 250 -Height 30
$txtOUsExclude.Text = "FILLER, FILLER, FILLER"
$txtOUsExclude.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtOUsExclude)

# Minimum system age
$lblMinSystemAge = New-Object System.Windows.Forms.Label
$lblMinSystemAge.Text = "Minimum system age (in days):"
$lblMinSystemAge.Location = Scale-Point -X 20 -Y 250
$lblMinSystemAge.Size = Scale-Size -Width 500 -Height 30
$lblMinSystemAge.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblMinSystemAge)

$txtMinSystemAge = New-Object System.Windows.Forms.TextBox
$txtMinSystemAge.Location = Scale-Point -X 530 -Y 250
$txtMinSystemAge.Size = Scale-Size -Width 250 -Height 30
$txtMinSystemAge.Text = "3"
$txtMinSystemAge.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtMinSystemAge)

<# # VIP Types
$lblVIPTypes = New-Object System.Windows.Forms.Label
$lblVIPTypes.Text = "VIP Types to exclude (comma-separated):"
$lblVIPTypes.Location = Scale-Point -X 20 -Y 270
$lblVIPTypes.Size = Scale-Size -Width 500 -Height 30
$lblVIPTypes.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblVIPTypes)

$txtVIPTypes = New-Object System.Windows.Forms.TextBox
$txtVIPTypes.Location = Scale-Point -X 530 -Y 270
$txtVIPTypes.Size = Scale-Size -Width 250 -Height 30
$txtVIPTypes.Text = "Executive"
$txtVIPTypes.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtVIPTypes)

# VIP Groups
$lblVIPGroups = New-Object System.Windows.Forms.Label
$lblVIPGroups.Text = "VIP Groups to exclude (comma-separated):"
$lblVIPGroups.Location = Scale-Point -X 20 -Y 310
$lblVIPGroups.Size = Scale-Size -Width 500 -Height 30
$lblVIPGroups.Font = Scale-Font -FontFamily "Segoe UI" -Size 10
$grpQuarantine.Controls.Add($lblVIPGroups)

$txtVIPGroups = New-Object System.Windows.Forms.TextBox
$txtVIPGroups.Location = Scale-Point -X 530 -Y 310
$txtVIPGroups.Size = Scale-Size -Width 250 -Height 30
$txtVIPGroups.Text = "ENT_VIP_Workstations_AutomatedList"
$txtVIPGroups.Font = Scale-Font -FontFamily "Segoe UI" -Size 12
$grpQuarantine.Controls.Add($txtVIPGroups) #>

# Help/Info panel with auto scaling
$pnlConfInfo = New-Object System.Windows.Forms.Panel
$pnlConfInfo.Location = Scale-Point -X 20 -Y 320  # Adjusted for the larger quarantine panel
$pnlConfInfo.Size = Scale-Size -Width 800 -Height 320  # Adjusted height
$pnlConfInfo.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Bottom
$tabConf.Controls.Add($pnlConfInfo)

$lblConfInfoHeader = New-Object System.Windows.Forms.Label
$lblConfInfoHeader.Text = "System Configuration Settings"
$lblConfInfoHeader.Font = Scale-Font -FontFamily "Segoe UI" -Size 12 -Style ([System.Drawing.FontStyle]::Bold)
$lblConfInfoHeader.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblConfInfoHeader.Dock = [System.Windows.Forms.DockStyle]::Top
$lblConfInfoHeader.Height = [int](30 * $global:scaleFactor)
$lblConfInfoHeader.ForeColor = [System.Drawing.Color]::DarkSlateGray
$pnlConfInfo.Controls.Add($lblConfInfoHeader)

$separatorConfInfo = New-Object System.Windows.Forms.Panel
$separatorConfInfo.Height = 2
$separatorConfInfo.Dock = [System.Windows.Forms.DockStyle]::Top
$separatorConfInfo.BackColor = [System.Drawing.Color]::LightGreen  # Using a different color to distinguish
$pnlConfInfo.Controls.Add($separatorConfInfo)
$separatorConfInfo.BringToFront()

$rtfConfInfo = New-Object System.Windows.Forms.RichTextBox
$rtfConfInfo.Location = Scale-Point -X 20 -Y 50  # Adjusted to account for header
$rtfConfInfo.Size = Scale-Size -Width 1000 -Height 350
$rtfConfInfo.Font = Scale-Font -FontFamily "Segoe UI" -Size 11
$rtfConfInfo.BackColor = $pnlConfInfo.BackColor  # Match the panel background
$rtfConfInfo.BorderStyle = [System.Windows.Forms.BorderStyle]::Fixed3D
$rtfConfInfo.ReadOnly = $true
$rtfConfInfo.ScrollBars = [System.Windows.Forms.RichTextBoxScrollBars]::Vertical
$rtfConfInfo.WordWrap = $true  # Enable text wrapping
$rtfConfInfo.Text = @"
System Configuration Settings:

1. PluginIDs to Never Quarantine:
   PluginIDs entered will never quarantine a machine based solely on this PluginID. All machines that would be quarantine eligible by said PluginID will be exempted. However, machine will still be quarantined if it has other eligible PluginIDs and is authorized for quarantine.

2. PluginIDs to Always Quarantine:
   PluginIDs entered will set the plugin to be eligible for quarantine, regardless of plugin severity and age. All machines that has said plugin will be eligible for quarantine. With authorization, said machine will be quarantined unless exempted by other settings.

3. MaxSysQPerPlugin: Maximum systems quarantine-able per plugin:
   ARMOR-III checks how many systems are affected by each plugin. If any single plugin exceeds the threshold set by "MaxSysQPerPlugin" ARMOR-III will not quarantine systems affected by said plugin. This is a safety threshold that prevents too many systems from being quarantined based on a single plugin ID. 

4. MaxSysQPerPlugin Over-Ride:
   PluginID entered will be exempted from the "MaxSysQPerPlugin" threshold. This would bypass the safety threshold set by "MaxSysQPerPlugin" without having to change the threshold itself.

5. OUs To Exclude:
   Organization Units listed will be checked against the OU of every machine evaluated in ARMOR-III. Machines with said OU will be exempt from quarantine actions. 

6. Minimum system age:
   Machines with System Age lower than this number of days will not be quarantined. This allows new systems time to receive their initial patches and configurations.

Note: The system also applies other criteria based on vulnerability severity levels, which are configured in the underlying XML but not editable through this interface.
"@
$pnlConfInfo.Controls.Add($rtfConfInfo)

# Save button for System Configuration with auto scaling
# $btnSaveConf = New-Object System.Windows.Forms.Button
# $btnSaveConf.Text = "Save System Configuration"
# $btnSaveConf.Location = Scale-Point -X 280 -Y 625
# $btnSaveConf.Size = Scale-Size -Width 250 -Height 30
# $btnSaveConf.Font = Scale-Font -FontFamily "Segoe UI" -Size 9
# $btnSaveConf.Add_Click({ Save-SystemConfiguration })
# $mainForm.Controls.Add($btnSaveConf)

$btnSaveConf = New-StyledControl -ControlType "Button" `
    -Text "Save Configuration" `
    -Size (Scale-Size -Width 200 -Height 30) `
    -Location (Scale-Point -X 900 -Y 800) `
    -Anchor ([System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right) `
    -OnClick {Save-SystemConfiguration}
$mainForm.Controls.Add($btnSaveConf)

#endregion

#region Final Form Setup

# Add tabs to control
$tabControl.Controls.Add($tabView)
$tabControl.Controls.Add($tabETP)
$tabControl.Controls.Add($tabAuth)
$tabControl.Controls.Add($tabConf)

# Add control to form
$mainForm.Controls.Add($tabControl)
$mainForm.Controls.Add($statusStrip)

# Initialize logging
Initialize-Logger

# Set tab index behavior
$tabControl.Add_SelectedIndexChanged({
    # Check which tab is selected
    $selectedTab = $tabControl.SelectedTab
    
    # Hide/show buttons based on selected tab
    if ($selectedTab -eq $tabView) {
        $btnRefresh.Visible = $true
        $btnSaveAuth.Visible = $false
        $btnSaveConf.Visible = $false
        $btnRefreshETP.Visible = $false
    }
    elseif ($selectedTab -eq $tabETP) {
        $btnRefresh.Visible = $false
        $btnSaveAuth.Visible = $false
        $btnSaveConf.Visible = $false
        $btnRefreshETP.Visible = $true
        
        # Load ETP data when the tab is first selected
        if ($lvETP.Items.Count -eq 0) {
            Load-ETPExceptions
        }
    }
    elseif ($selectedTab -eq $tabAuth) {
        $btnRefresh.Visible = $false
        $btnSaveAuth.Visible = $true
        $btnSaveConf.Visible = $false
        $btnRefreshETP.Visible = $false
    }
    elseif ($selectedTab -eq $tabConf) {
        $btnRefresh.Visible = $false
        $btnSaveAuth.Visible = $false
        $btnSaveConf.Visible = $true
        $btnRefreshETP.Visible = $false
    }
})

# Form closing event - upload logs
$mainForm.Add_FormClosing({
    param($sender, $e)
    
    Write-Log -Message "ARMOR-III Configuration Tool closed" -Level INFO
    
    # Upload logs to network share
    #Upload-LogsToShare
})

# Reset scaling on DPI change
$mainForm.Add_DpiChanged({
    param($sender, $e)
    
    # Re-calculate the scale factor
    Get-ScaleFactor
    
    # Inform the user that a restart is needed
    [System.Windows.Forms.MessageBox]::Show(
        "DPI settings have changed. Please restart the application for proper scaling.",
        "DPI Changed",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information
    )
})

# Form resize event to handle scaling of components
$mainForm.Add_Resize({
    # Skip processing if the window is minimized
    if ($mainForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        return
    }
    
    # Update tab control and other UI elements
    Update-TabSizes
    
    # Ensure changes are applied
    $mainForm.Update()
    [System.Windows.Forms.Application]::DoEvents()
})

# Load the existing configurations when the form loads
$mainForm.Add_Shown({

    # Default to view tab - set button visibility
    $btnRefresh.Visible = $true
    $btnSaveAuth.Visible = $false
    $btnSaveConf.Visible = $false
    $btnRefreshETP.Visible = $false
        # Update tab sizes
    Update-TabSizes
    
    # Load the existing configurations immediately
    $existingConfigurations = Get-ExistingConfigurations
    
    # Update the UI with the loaded configurations
    Update-AuthorizationDisplay
    Update-ConfigurationDisplay
    
    # Log that initial configuration load is complete
    Write-Log -Message "Initial configuration loaded" -Level INFO
})

# Register for auto scaling help
[System.Windows.Forms.Application]::EnableVisualStyles()

# Log the UI creation
Write-Log -Message "UI created with scaling factor: $global:scaleFactor" -Level INFO

# Show the form
$mainForm.ShowDialog()

#endregion