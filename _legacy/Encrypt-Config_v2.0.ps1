
<#
    .SYNOPSIS
        Encrypt-Config_v2.0.ps1 - Encrypts sensitive data for both development and production environments.

    .DESCRIPTION
        This script prompts the user for sensitive data and encrypts it using either user-specific or machine-wide
        encryption via the Windows Data Protection API (DPAPI). It supports both interactive development scenarios
        and automated production deployments using Group Managed Service Accounts (gMSA).

    .PARAMETER EncryptionScope
        Specifies the encryption scope. Must be either 'User' for development or 'Machine' for production use.

    .NOTES

        Security Considerations:
        - User mode: The encryption is user-specific; only the user who runs this script can decrypt the secure strings.
        - Machine mode: The encryption is machine-specific, allowing gMSA to decrypt for automated tasks.
        - Encryption is machine-specific; decryption must occur on the same machine where the encryption happened.
        - Ensure that the configuration file (.xml) generated is secured using file system permissions to restrict unauthorized access.

        Caveats for Encryption and Decryption:
        - The secure strings are encrypted in memory and remain encrypted when stored in the CLIxml file.
        - DPAPI does not provide an option to add an additional passphrase for encryption/decryption.
        - User mode encryption is bound to the user and machine, making it non-portable.
        - Machine mode encryption allows for use with gMSA and scheduled tasks.

    .EXAMPLE
        .\Encrypt-Config.ps1 -EncryptionScope User

    .EXAMPLE
        .\Encrypt-Config.ps1 -EncryptionScope Machine
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory=$true)]
    [ValidateSet("User", "Machine")]
    [string]$EncryptionScope
)

# Import required modules
$modulePath = Join-Path -Path "FILLER" -ChildPath "modules"
Import-Module "$modulePath\Services\QM4Logging.psm1" -Force -DisableNameChecking

# Initialize logging
$logFile = Join-Path -Path $PSScriptRoot -ChildPath "..\logs\FILLER.log"
Initialize-Logging -LogFilePath $logFile -LogLevel "INFO"

function Protect-String {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$PlainText,

        [Parameter(Mandatory = $true)]
        [ValidateSet('User', 'Machine')]
        [string]$Scope
    )

    try {
        if ($Scope -eq 'User') {
            return ConvertTo-SecureString -String $PlainText -AsPlainText -Force
        } else {
            Add-Type -AssemblyName System.Security
            $encryptedData = [System.Security.Cryptography.ProtectedData]::Protect(
                [System.Text.Encoding]::Unicode.GetBytes($PlainText),
                $null,
                [System.Security.Cryptography.DataProtectionScope]::LocalMachine
            )
            $encryptedString = [Convert]::ToBase64String($encryptedData)
            return ConvertTo-SecureString -String $encryptedString -AsPlainText -Force
        }
    }
    catch {
        Write-Error "Failed to encrypt string: $($_.Exception.Message)"
        throw
    }
}

$validRegions = @("CON", "PAC", "EUR")
$region = "EUR"

while ($null -eq $region) {
    $inputRegion = Read-Host "Enter the Region Code (CON, PAC, or EUR)"
    if ($validRegions -contains $inputRegion) {
        $region = $inputRegion
    } else {
        Write-Host "Invalid Region Code. Please enter a valid region: CON, PAC, or EUR."
    }
}

$region = $region.ToUpper()

$TenSC = "TENABLE link"
$certTP = "Not Required"
$accessKey = ""
$promiseKey = ""

$configData = [PSCustomObject]@{
    Region    = $region
    TenSC     = Protect-String -PlainText $TenSC -Scope $EncryptionScope
    CertTP    = Protect-String -PlainText $certTP -Scope $EncryptionScope
    AccessKey = Protect-String -PlainText $accessKey -Scope $EncryptionScope
    PromiseKey = Protect-String -PlainText $promiseKey -Scope $EncryptionScope
    Scope     = $EncryptionScope
}

if ($EncryptionScope -eq "User") {
    $confPath = Join-Path -Path $PSScriptRoot -ChildPath "..\conf\$($env:USERNAME)"
} else {
    $confPath = Join-Path -Path $PSScriptRoot -ChildPath "..\conf\_machine"
}

if (-not (Test-Path -Path $confPath)) {
    New-Item -Path $confPath -ItemType Directory -Force | Out-Null
    Write-Log -Message "Created directory: $confPath" -Level INFO -LogFile $logFile
}

$outputFilePath = Join-Path -Path $confPath -ChildPath "SecureConfig-${region}.xml"

$configData | Export-Clixml -Path $outputFilePath

Write-Host "`n`nThe sensitive information has been securely stored in the following file: $outputFilePath`n"
Write-Log -Message "Configuration file created: $outputFilePath`n" -Level INFO -LogFile $logFile