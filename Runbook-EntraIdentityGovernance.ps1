<#
.SYNOPSIS
    Azure Automation runbook wrapper for Invoke-EntraIdentityGovernance.ps1.

.DESCRIPTION
    Designed to run on a schedule inside Azure Automation using a Managed
    Identity. Pulls config from Automation variables, runs the governance
    script, and writes reports to an Azure Storage blob container so they
    persist outside the sandbox.

    Setup (one-time):
      1. Create an Automation Account, enable a System-Assigned Managed Identity.
      2. Grant the Managed Identity these Microsoft Graph application
         permissions (admin consent required): User.Read.All,
         Application.Read.All, AuditLog.Read.All, Directory.Read.All
         (+ User.ReadWrite.All only if remediation is enabled).
      3. Grant the Managed Identity "Storage Blob Data Contributor" on the
         target storage account/container for report uploads.
      4. Import modules into the Automation Account:
         Microsoft.Graph.Authentication, Microsoft.Graph.Users,
         Microsoft.Graph.Applications, Microsoft.Graph.Reports, Az.Storage
      5. Create Automation Variables:
         - InactiveDaysThreshold (Int)
         - CredentialAgeThreshold (Int)
         - StorageAccountName (String)
         - ContainerName (String)
         - DisableStaleUsers (Bool)
      6. Publish this runbook and attach a schedule (e.g. daily, 06:00 UTC).
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

Write-Output "Starting Entra Identity Governance runbook..."

# --- Connect with the Automation Account's managed identity ---
try {
    Connect-AzAccount -Identity | Out-Null
    Connect-MgGraph -Identity
}
catch {
    Write-Error "Failed to authenticate with managed identity: $_"
    throw
}

# --- Pull config from Automation variables (with safe defaults) ---
$inactiveDaysThreshold  = [int](Get-AutomationVariable -Name "InactiveDaysThreshold" -ErrorAction SilentlyContinue -DefaultValue 90)
$credentialAgeThreshold = [int](Get-AutomationVariable -Name "CredentialAgeThreshold" -ErrorAction SilentlyContinue -DefaultValue 180)
$storageAccountName     = Get-AutomationVariable -Name "StorageAccountName"
$containerName          = Get-AutomationVariable -Name "ContainerName"
$disableStaleUsers      = [bool](Get-AutomationVariable -Name "DisableStaleUsers" -ErrorAction SilentlyContinue -DefaultValue $false)

$workingDir = Join-Path $env:TEMP "entra-governance"
New-Item -ItemType Directory -Path $workingDir -Force | Out-Null

# --- Run the core script. The .ps1 must be uploaded alongside this runbook
#     or pulled from source control via Automation's runbook publishing. ---
$scriptPath = Join-Path $PSScriptRoot "Invoke-EntraIdentityGovernance.ps1"

$params = @{
    InactiveDaysThreshold  = $inactiveDaysThreshold
    CredentialAgeThreshold = $credentialAgeThreshold
    OutputPath             = $workingDir
}
if ($disableStaleUsers) { $params["DisableStaleUsers"] = $true }

& $scriptPath @params

# --- Upload reports + log to blob storage so they survive the sandbox ---
$storageContext = New-AzStorageContext -StorageAccountName $storageAccountName -UseConnectedAccount

Get-ChildItem -Path $workingDir -File | ForEach-Object {
    Write-Output "Uploading $($_.Name) to container '$containerName'..."
    Set-AzStorageBlobContent -File $_.FullName -Container $containerName -Blob $_.Name -Context $storageContext -Force | Out-Null
}

Write-Output "Runbook complete. Reports uploaded to storage account '$storageAccountName', container '$containerName'."
