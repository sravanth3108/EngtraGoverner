<#
.SYNOPSIS
    Audits Microsoft Entra ID for stale identities: inactive users, unused app
    registrations / service principals, and aging credentials (passwords,
    certificates, client secrets).

.DESCRIPTION
    Cloud counterpart to the on-prem AD stale-account scripts (Automation
    Journey Episodes 1-3). Same philosophy: scheduled, low-friction, no
    enterprise IAM platform required.

    Checks performed:
      1. Users with no interactive/non-interactive sign-in within
         -InactiveDaysThreshold days (uses Entra sign-in activity, requires
         AuditLog.Read.All).
      2. App registrations / service principals with no recent sign-in
         activity.
      3. Application/service-principal credentials (secrets + certificates)
         older than -CredentialAgeThreshold days, or already expired.
      4. Optional "allow list" cross-reference (CSV) so known break-glass /
         service accounts aren't flagged as noise.

    Modes:
      - Default: read-only audit, produces CSV + JSON report and structured
        log. No changes are made to any object.
      - -DisableStaleUsers: additionally disables (does NOT delete) accounts
        that match the inactivity threshold and are not on the allow list.
        Disabling is reversible; deletion is intentionally out of scope.

.PARAMETER InactiveDaysThreshold
    Number of days of sign-in inactivity before a user is flagged. Default 90.

.PARAMETER CredentialAgeThreshold
    Number of days before an app/SP credential is flagged as aging. Default 180.

.PARAMETER AllowListPath
    Optional path to a CSV with a single column "Identifier" containing
    UserPrincipalNames or Application (client) IDs to exclude from flagging
    (break-glass accounts, known long-lived service principals, etc).

.PARAMETER OutputPath
    Folder where reports and logs are written. Default ".\reports".

.PARAMETER DisableStaleUsers
    Switch. If set, flagged stale user accounts are disabled in Entra ID.
    Default behavior without this switch is audit-only (dry run).

.PARAMETER WhatIf
    Standard PowerShell ShouldProcess support. Combine with -DisableStaleUsers
    to preview exactly which accounts would be disabled without changing
    anything.

.NOTES
    Author: Sravanth Kumar Reddy Pullamgari
    Requires: Microsoft.Graph PowerShell SDK
    Required Graph scopes (delegated or app-only, least privilege):
        User.Read.All
        Application.Read.All
        AuditLog.Read.All
        Directory.Read.All
        User.ReadWrite.All   (only if -DisableStaleUsers is used)

.EXAMPLE
    .\Invoke-EntraIdentityGovernance.ps1 -InactiveDaysThreshold 90 -OutputPath .\reports

    Audit-only run. Produces a report of stale users, stale service
    principals, and aging credentials. No changes made.

.EXAMPLE
    .\Invoke-EntraIdentityGovernance.ps1 -DisableStaleUsers -WhatIf

    Shows exactly which accounts WOULD be disabled, without disabling them.

.EXAMPLE
    .\Invoke-EntraIdentityGovernance.ps1 -DisableStaleUsers -AllowListPath .\allowlist.csv

    Live run. Disables stale accounts, skipping anything in allowlist.csv.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [int]    $InactiveDaysThreshold   = 90,
    [int]    $CredentialAgeThreshold  = 180,
    [string] $AllowListPath           = $null,
    [string] $OutputPath              = ".\reports",
    [switch] $DisableStaleUsers
)

#region Setup ------------------------------------------------------------

$ErrorActionPreference = "Stop"
$runTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"

if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$logPath = Join-Path $OutputPath "governance_log_$runTimestamp.log"

function Write-Log {
    param(
        [Parameter(Mandatory)] [string] $Message,
        [ValidateSet("INFO","WARN","ERROR","ACTION")] [string] $Level = "INFO"
    )
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level, $Message
    Add-Content -Path $logPath -Value $line
    switch ($Level) {
        "ERROR"  { Write-Host $line -ForegroundColor Red }
        "WARN"   { Write-Host $line -ForegroundColor Yellow }
        "ACTION" { Write-Host $line -ForegroundColor Cyan }
        default  { Write-Host $line }
    }
}

Write-Log "=== Entra Identity Governance run started ==="
Write-Log "InactiveDaysThreshold=$InactiveDaysThreshold CredentialAgeThreshold=$CredentialAgeThreshold DisableStaleUsers=$($DisableStaleUsers.IsPresent) DryRun(WhatIf)=$($WhatIfPreference)"

#endregion

#region Connect ------------------------------------------------------------

$requiredScopes = @(
    "User.Read.All",
    "Application.Read.All",
    "AuditLog.Read.All",
    "Directory.Read.All"
)
if ($DisableStaleUsers) { $requiredScopes += "User.ReadWrite.All" }

try {
    if (-not (Get-MgContext)) {
        Write-Log "Connecting to Microsoft Graph with scopes: $($requiredScopes -join ', ')"
        Connect-MgGraph -Scopes $requiredScopes -NoWelcome
    }
    else {
        Write-Log "Reusing existing Microsoft Graph session ($((Get-MgContext).Account))"
    }
}
catch {
    Write-Log "Failed to connect to Microsoft Graph: $_" -Level ERROR
    throw
}

#endregion

#region Allow list ------------------------------------------------------------

$allowList = @{}
if ($AllowListPath -and (Test-Path $AllowListPath)) {
    Import-Csv -Path $AllowListPath | ForEach-Object {
        if ($_.Identifier) { $allowList[$_.Identifier.Trim().ToLower()] = $true }
    }
    Write-Log "Loaded $($allowList.Count) entries from allow list: $AllowListPath"
}
elseif ($AllowListPath) {
    Write-Log "Allow list path specified but not found: $AllowListPath" -Level WARN
}

function Test-AllowListed {
    param([string]$Identifier)
    if (-not $Identifier) { return $false }
    return $allowList.ContainsKey($Identifier.Trim().ToLower())
}

#endregion

#region 1. Stale users ------------------------------------------------------------

Write-Log "Scanning users for sign-in inactivity..."

$cutoffDate = (Get-Date).AddDays(-$InactiveDaysThreshold)
$staleUsers = @()

# signInActivity requires AuditLog.Read.All and is returned via $select on /users
$users = Get-MgUser -All -Property "Id,DisplayName,UserPrincipalName,AccountEnabled,CreatedDateTime,SignInActivity" `
            -ErrorAction SilentlyContinue

foreach ($user in $users) {
    if (-not $user.AccountEnabled) { continue }  # already disabled, nothing to do
    if (Test-AllowListed $user.UserPrincipalName) {
        Write-Log "Skipping allow-listed user: $($user.UserPrincipalName)"
        continue
    }

    $lastSignIn = $user.SignInActivity.LastSignInDateTime
    $lastNonInteractive = $user.SignInActivity.LastNonInteractiveSignInDateTime

    $mostRecent = $null
    foreach ($candidate in @($lastSignIn, $lastNonInteractive)) {
        if ($candidate -and (-not $mostRecent -or $candidate -gt $mostRecent)) {
            $mostRecent = $candidate
        }
    }

    $isStale = $false
    if (-not $mostRecent) {
        # Never signed in. Only flag if the account is old enough that
        # "never signed in" is actually meaningful, not just newly created.
        if ($user.CreatedDateTime -lt $cutoffDate) { $isStale = $true }
    }
    elseif ($mostRecent -lt $cutoffDate) {
        $isStale = $true
    }

    if ($isStale) {
        $staleUsers += [PSCustomObject]@{
            Id                = $user.Id
            DisplayName       = $user.DisplayName
            UserPrincipalName = $user.UserPrincipalName
            CreatedDateTime   = $user.CreatedDateTime
            LastSignIn        = $mostRecent
            DaysInactive      = if ($mostRecent) { [math]::Round(((Get-Date) - $mostRecent).TotalDays) } else { "Never" }
        }
    }
}

Write-Log "Found $($staleUsers.Count) stale user account(s)."

#endregion

#region 2. Stale service principals ------------------------------------------------------------

Write-Log "Scanning service principals for inactivity..."

$staleServicePrincipals = @()
$servicePrincipals = Get-MgServicePrincipal -All -Property "Id,DisplayName,AppId,AppOwnerOrganizationId,AccountEnabled"

foreach ($sp in $servicePrincipals) {
    if (Test-AllowListed $sp.AppId) {
        Write-Log "Skipping allow-listed service principal: $($sp.DisplayName) ($($sp.AppId))"
        continue
    }

    # Sign-in activity for SPs comes from audit logs filtered by appId.
    try {
        $signIns = Get-MgAuditLogSignIn -Filter "appId eq '$($sp.AppId)'" -Top 1 -ErrorAction SilentlyContinue
    } catch {
        $signIns = $null
    }

    $lastActivity = if ($signIns) { $signIns[0].CreatedDateTime } else { $null }

    if (-not $lastActivity -or $lastActivity -lt $cutoffDate) {
        $staleServicePrincipals += [PSCustomObject]@{
            Id            = $sp.Id
            DisplayName   = $sp.DisplayName
            AppId         = $sp.AppId
            LastSignIn    = $lastActivity
            DaysInactive  = if ($lastActivity) { [math]::Round(((Get-Date) - $lastActivity).TotalDays) } else { "No sign-in data" }
        }
    }
}

Write-Log "Found $($staleServicePrincipals.Count) inactive service principal(s)."

#endregion

#region 3. Aging / expired credentials ------------------------------------------------------------

Write-Log "Scanning app registrations for aging or expired credentials..."

$credentialFindings = @()
$credCutoff = (Get-Date).AddDays(-$CredentialAgeThreshold)
$apps = Get-MgApplication -All -Property "Id,DisplayName,AppId,PasswordCredentials,KeyCredentials"

foreach ($app in $apps) {
    if (Test-AllowListed $app.AppId) { continue }

    foreach ($secret in $app.PasswordCredentials) {
        $status = if ($secret.EndDateTime -lt (Get-Date)) { "Expired" }
                   elseif ($secret.StartDateTime -lt $credCutoff) { "Aging" }
                   else { $null }
        if ($status) {
            $credentialFindings += [PSCustomObject]@{
                AppDisplayName = $app.DisplayName
                AppId          = $app.AppId
                CredentialType = "ClientSecret"
                KeyId          = $secret.KeyId
                CreatedOn      = $secret.StartDateTime
                ExpiresOn      = $secret.EndDateTime
                Status         = $status
            }
        }
    }

    foreach ($cert in $app.KeyCredentials) {
        $status = if ($cert.EndDateTime -lt (Get-Date)) { "Expired" }
                   elseif ($cert.StartDateTime -lt $credCutoff) { "Aging" }
                   else { $null }
        if ($status) {
            $credentialFindings += [PSCustomObject]@{
                AppDisplayName = $app.DisplayName
                AppId          = $app.AppId
                CredentialType = "Certificate"
                KeyId          = $cert.KeyId
                CreatedOn      = $cert.StartDateTime
                ExpiresOn      = $cert.EndDateTime
                Status         = $status
            }
        }
    }
}

Write-Log "Found $($credentialFindings.Count) aging/expired credential(s) across app registrations."

#endregion

#region Reporting ------------------------------------------------------------

$staleUsersReport = Join-Path $OutputPath "stale_users_$runTimestamp.csv"
$staleSpReport    = Join-Path $OutputPath "stale_service_principals_$runTimestamp.csv"
$credReport       = Join-Path $OutputPath "aging_credentials_$runTimestamp.csv"
$summaryReport    = Join-Path $OutputPath "summary_$runTimestamp.json"

$staleUsers              | Export-Csv -Path $staleUsersReport -NoTypeInformation
$staleServicePrincipals  | Export-Csv -Path $staleSpReport -NoTypeInformation
$credentialFindings      | Export-Csv -Path $credReport -NoTypeInformation

$summary = [PSCustomObject]@{
    RunTimestamp              = $runTimestamp
    InactiveDaysThreshold      = $InactiveDaysThreshold
    CredentialAgeThreshold     = $CredentialAgeThreshold
    StaleUserCount             = $staleUsers.Count
    StaleServicePrincipalCount = $staleServicePrincipals.Count
    AgingCredentialCount       = $credentialFindings.Count
    DryRun                     = -not $DisableStaleUsers.IsPresent
}
$summary | ConvertTo-Json | Out-File -FilePath $summaryReport

Write-Log "Reports written to $OutputPath"

#endregion

#region 4. Optional remediation: disable stale users ------------------------------------------------------------

if ($DisableStaleUsers) {
    Write-Log "DisableStaleUsers switch is set. Evaluating $($staleUsers.Count) account(s) for disable action." -Level ACTION

    foreach ($u in $staleUsers) {
        $target = "$($u.UserPrincipalName) (last sign-in: $($u.LastSignIn))"

        if ($PSCmdlet.ShouldProcess($target, "Disable Entra ID account")) {
            try {
                Update-MgUser -UserId $u.Id -AccountEnabled:$false
                Write-Log "Disabled account: $target" -Level ACTION
            }
            catch {
                Write-Log "Failed to disable $target : $_" -Level ERROR
            }
        }
    }
}
else {
    Write-Log "Audit-only mode (default). No accounts were modified. Pass -DisableStaleUsers to enable remediation, ideally first with -WhatIf."
}

#endregion

Write-Log "=== Entra Identity Governance run complete ==="
Write-Host "`nSummary:" -ForegroundColor Green
$summary | Format-List
