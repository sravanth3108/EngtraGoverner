# Entra Identity Governance

Cloud counterpart to the on-prem Active Directory identity-hygiene scripts
from Automation Journey Episodes 1–3. Same idea, different identity store:
unused identities accumulate unless something checks on a schedule, without
being asked.

This audits **Microsoft Entra ID** (Azure AD) for:

1. **Stale users** — no interactive or non-interactive sign-in within a
   configurable window (default 90 days).
2. **Stale service principals / app registrations** — no recent sign-in
   activity against that `appId`.
3. **Aging or expired credentials** — client secrets and certificates on app
   registrations that are expired, or older than a configurable threshold
   (default 180 days).

It's audit-only by default. Nothing is changed unless you explicitly opt in
to remediation.

## Why

The same pattern from the on-prem scripts holds in the cloud: most "risky"
identities aren't sophisticated attacks, they're forgotten service
principals, stale contractor accounts, and secrets nobody rotated after a
project shipped. Identity hygiene and security noise reduction are the same
problem — the more forgotten identities you carry, the harder it is to spot
the one that actually matters.

## Requirements

- PowerShell 7+
- [Microsoft Graph PowerShell SDK](https://learn.microsoft.com/powershell/microsoftgraph/installation)
  ```powershell
  Install-Module Microsoft.Graph -Scope CurrentUser
  ```
- Permissions (delegated or app-only — grant the minimum your scenario needs):
  - `User.Read.All`
  - `Application.Read.All`
  - `AuditLog.Read.All`
  - `Directory.Read.All`
  - `User.ReadWrite.All` — **only** if you use `-DisableStaleUsers`

## Usage

### Audit only (default, safe to run anytime)

```powershell
.\Invoke-EntraIdentityGovernance.ps1 -InactiveDaysThreshold 90 -CredentialAgeThreshold 180 -OutputPath .\reports
```

Produces in `.\reports`:
- `stale_users_<timestamp>.csv`
- `stale_service_principals_<timestamp>.csv`
- `aging_credentials_<timestamp>.csv`
- `summary_<timestamp>.json`
- `governance_log_<timestamp>.log`

### Preview remediation without changing anything

```powershell
.\Invoke-EntraIdentityGovernance.ps1 -DisableStaleUsers -WhatIf
```

### Disable stale accounts (with an allow list for break-glass / service accounts)

```powershell
.\Invoke-EntraIdentityGovernance.ps1 -DisableStaleUsers -AllowListPath .\allowlist.csv
```

> Accounts are **disabled**, never deleted. Deletion is intentionally out of
> scope — this is a detection and containment tool, not a deprovisioning
> pipeline. Pair it with your existing offboarding process for anything that
> should actually be removed.

The allow list (`allowlist.sample.csv`) is a single-column CSV of
UserPrincipalNames or Application (client) IDs to exclude from flagging —
break-glass admin accounts, known long-lived service principals, etc.

## Running on a schedule (Azure Automation)

`Runbook-EntraIdentityGovernance.ps1` is a thin wrapper for Azure Automation:

1. Create an Automation Account with a **system-assigned managed identity**.
2. Grant the managed identity the Graph application permissions listed above
   (admin consent required), plus **Storage Blob Data Contributor** on a
   storage account/container for report uploads.
3. Import these modules into the Automation Account: `Microsoft.Graph.Authentication`,
   `Microsoft.Graph.Users`, `Microsoft.Graph.Applications`, `Microsoft.Graph.Reports`, `Az.Storage`.
4. Create Automation variables: `InactiveDaysThreshold`, `CredentialAgeThreshold`,
   `StorageAccountName`, `ContainerName`, `DisableStaleUsers`.
5. Upload both `.ps1` files to the runbook, publish, attach a daily schedule.

Reports and logs land in blob storage instead of disappearing with the
sandbox, so you get a durable audit trail.

## Design notes

- **No deletion, ever.** Disabling is reversible; this script doesn't make
  irreversible calls.
- **Allow list first.** Anything that's a known exception should be excluded
  before remediation runs, not discovered after the fact.
- **Dry-run by default.** `-DisableStaleUsers` is opt-in, and `-WhatIf`
  composes with it for a true no-op preview.
- **Structured everything.** CSV/JSON output so this slots into whatever
  reporting or ticketing pipeline you already have — no scraping log text.

## Roadmap / ideas

- AWS equivalent: IAM users/roles + access key age via CloudTrail / IAM
  credential report.
- Slack/Teams webhook notification on run completion with summary counts.
- Optional integration with a ticketing system to auto-create review tickets
  for flagged accounts instead of (or in addition to) disabling them.

## License

MIT — see `LICENSE`.
