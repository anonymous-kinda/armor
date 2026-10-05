# File: .\modules\Services\QM4Reports.psm1

function Export-CollectionToCSV {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Collection,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [string]$LogFile
    )
    try {
        $parentFolder = Split-Path -Path $FilePath -Parent
        if (-not (Test-Path -Path $parentFolder)) {
            New-Item -ItemType Directory -Path $parentFolder -Force | Out-Null
        }

        Write-Log -Message "Exporting collection to $FilePath. Collection count: $($Collection.Count)"
        $Collection | Export-Csv -Path $FilePath -NoTypeInformation -Force
        Write-Log -Message "Successfully exported collection to $FilePath`n"
    } catch {
        Write-Log -Message "Error exporting collection to $FilePath : $($_.Exception.Message)`n" -Level ERROR
    }
}

# Add a script-level variable to track which sections have been added
$script:reportSections = @{}

function Report-AddedToQuarantine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ReportPath,

        [Parameter(Mandatory = $false)]
        [string]$LogFile
    )

    try {
        # Reset the tracking hash table for sections
        $script:reportSections = @{}
        # Create the report file with header
        $htmlHeader = @"
<!DOCTYPE html>
<html>
<head>
<style>
    body { font-family: Arial, sans-serif; margin: 20px; }
    h1 { color: #003366; border-bottom: 1px solid #003366; padding-bottom: 10px; }
    h2 { color: #003366; margin-top: 20px; }
    table { border-collapse: collapse; width: 100%; margin-top: 20px; margin-bottom: 30px; }
    th { background-color: #003366; color: white; padding: 10px; text-align: left; }
    td { border: 1px solid #ddd; padding: 8px; }
    tr:nth-child(even) { background-color: #f2f2f2; }
    .footer { margin-top: 30px; font-size: 12px; color: #777; border-top: 1px solid #ddd; padding-top: 10px; }
</style>
</head>
<body>
<h1>ARMOR-III Security Groups Report</h1>
<h2> Report generated at date: $(Get-Date -Format "MM/dd/yyyy HH:mm")</h2>
"@
        $htmlHeader | Out-File -FilePath $ReportPath -Encoding UTF8
        
        Write-Log -Message "Created quarantine report file at $ReportPath" -Level DEBUG

        return $true
    } catch {
        Write-Log -Message "Error creating quarantine report: $($_.Exception.Message)" -Level ERROR
        return $false
    }
}

function Add-SystemToQuarantineReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ComputerName,

        [Parameter(Mandatory = $true)]
        [string]$QuarantineGroup,
        
        [Parameter(Mandatory = $true)]
        [string]$ReportSection, # Either "Quarantine" or "PreQuarantine"

        [Parameter(Mandatory = $false)]
        [string]$ReportPath,

        [Parameter(Mandatory = $false)]
        [string]$LogFile
    )

    try {
        # Check if the report file exists and create if needed
        if (-not (Test-Path -Path $ReportPath)) {
            Report-AddedToQuarantine -ReportPath $ReportPath
        }
        
        # Initialize tracking collection if not exists
        if ($null -eq $script:reportSections) {
            $script:reportSections = @{}
        }
        # Create the section key for tracking
        $sectionKey = "${ReportPath}:$ReportSection"
        $sectionTitle = if ($ReportSection -eq "Quarantine") {
            "REDACTED"
        } else {
            "REDACTED"
        }
        
        # Check if we need to add a new section
        if (-not $script:reportSections.ContainsKey($sectionKey)) {
            Write-Log -Message "Adding new section '$ReportSection' to report" -Level DEBUG
            
            # Read the entire file content
            if (Test-Path -Path $ReportPath) {
                $content = Get-Content -Path $ReportPath -Raw
                
                # Check if there's a table open (by counting table tags)
                $openTables = ([regex]::Matches($content, "<table")).Count
                $closedTables = ([regex]::Matches($content, "</table>")).Count
                
                # If more open tags than close tags, we need to close a table
                if ($openTables -gt $closedTables) {
                    Write-Log -Message "Detected unclosed table in report, closing it before adding new section" -Level DEBUG
                    Add-Content -Path $ReportPath -Value "</table>" -Encoding UTF8
                }
            }
            
            # Now add the new section header
            $sectionHeader = @"

<h2>$sectionTitle</h2>
<table>
    <tr>
        <th>Computer Name</th>
        <th>Security Group</th>
    </tr>
"@
            Add-Content -Path $ReportPath -Value $sectionHeader -Encoding UTF8
            $script:reportSections[$sectionKey] = $true
        }
        
        # Add the row to the appropriate section
        $htmlRow = @"
    <tr>
        <td>$ComputerName</td>
        <td>$QuarantineGroup</td>
    </tr>
"@
        Add-Content -Path $ReportPath -Value $htmlRow -Encoding UTF8
        
        Write-Log -Message "Added $ReportSection record to report for computer '$ComputerName'" -Level DEBUG

        return $true
    } catch {
        Write-Log -Message "Error adding to $ReportSection report for computer '$ComputerName': $($_.Exception.Message)" -Level ERROR
        return $false
    }
}
function Complete-QuarantineReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ReportPath,
        
        [Parameter(Mandatory = $false)]
        [string]$Region,

        [Parameter(Mandatory = $false)]
        [string]$SmtpServer = "REDACTED",

        [Parameter(Mandatory = $false)]
        [string]$From = "REDACTED",

        [Parameter(Mandatory = $false)]
        [string[]]$To = @("REDACTED"),

        [Parameter(Mandatory = $false)]
        [string[]]$CC = @("REDACTED"),

        [Parameter(Mandatory = $false)]
        [string]$LogFile
    )

    try {
        # Check if report exists and has content
        if (-not (Test-Path -Path $ReportPath)) {
            Write-Log -Message "No quarantine report found at $ReportPath" -Level INFO
            return $false
        }
        
        # Get the content to check if there are any rows
        $content = Get-Content -Path $ReportPath -Raw
        
        # Count open and close table tags
        $openTables = ([regex]::Matches($content, "<table")).Count
        $closedTables = ([regex]::Matches($content, "</table>")).Count
        
        # Create a new content variable to build the final HTML
        $newContent = $content
        
        # If more open tags than close tags, we need to close tables
        if ($openTables -gt $closedTables) {
            $tablesToClose = $openTables - $closedTables
            Write-Log -Message "Found $tablesToClose unclosed tables in report, closing them before adding footer" -Level DEBUG
            
            # Close the needed tables
            $tableClosings = "</table>" * $tablesToClose
            $newContent = $content + $tableClosings
        }
        
        # Add the footer
        $htmlFooter = @"
<div class="footer">
    <p>This is an automated message from the "REDACTED".</p>
    <p>If you have questions or concerns, please contact the "REDACTED"</p> 
    <p>For urgent matters, please contact "REDACTED".</p>
</div>
</body>
</html>
"@
        
        # Write the complete HTML back to the file
        $finalContent = $newContent + $htmlFooter
        Set-Content -Path $ReportPath -Value $finalContent -Encoding UTF8
        
        # Check if there are any actual data rows in the tables
        $hasActualData = $content -match "<tr>\s*<td>"
        
        # Create mail message regardless of data content
        $mailMessage = New-Object System.Net.Mail.MailMessage
        $mailMessage.From = New-Object System.Net.Mail.MailAddress($from)
        foreach ($recipient in $To) {
            $mailMessage.To.Add($recipient)
        }
        foreach ($recipient in $CC) {
            $mailMessage.CC.Add($recipient)
        }

        # Adjust subject based on content
        if ($hasActualData) {
            $mailMessage.Subject = "REDACTEDAuth: 'TRUE' - Security Groups Updated - $Region - $(Get-Date -Format 'MM/dd/yyyy')"
        } else {
            $mailMessage.Subject = "REDACTEDAuth: 'TRUE' - No Security Groups Updated - $Region - $(Get-Date -Format 'MM/dd/yyyy')"
        }
            
        $mailMessage.IsBodyHtml = $true
        $mailMessage.Body = Get-Content -Path $ReportPath -Raw

        # Create SMTP client and send the message
        $smtpClient = New-Object System.Net.Mail.SmtpClient
        $smtpClient.Host = $SmtpServer
        $smtpClient.Timeout = 60000

        # Send the email
        $smtpClient.Send($mailMessage)
            
        if ($hasActualData) {
            Write-Log -Message "Email quarantine report sent successfully to $($To -join ', ')" -Level INFO
        } else {
            Write-Log -Message "Email with no quarantined systems sent successfully to $($To -join ', ')" -Level INFO
        }
            
        return $true

    } catch {
        Write-Log -Message "Error finalizing quarantine report: $($_.Exception.Message)" -Level ERROR
        return $false
    }
}

Export-ModuleMember -Function 'Export-CollectionToCSV',
'New-QuarantineActionReport',
'New-QuarantineExclusionReport',
'New-PatchManagementReport',
'New-VulnerabilitySummaryReport',
'Report-AddedToQuarantine',
'Add-SystemToQuarantineReport',
'Complete-QuarantineReport'