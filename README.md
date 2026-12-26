# ops-toolkit

Hardened operations and security administration scripts for Active Directory, Azure, IIS, Microsoft 365, Windows hardening, IT operations, and reporting. Every state-changing script supports `-WhatIf` and writes plan/state/rollback reports, parameters are validated explicitly, and no customer data, tenant IDs, subscription IDs, or storage keys are hard-coded.

**Author:** Jon Bowker
**Linting:** PSScriptAnalyzer (settings in `PSScriptAnalyzerSettings.psd1`)
**Board:** `C:\Code_data\ops-toolkit\WORK_BOARD.md` (this is a public repo; the board is not committed here)

## Contents

<!-- BEGIN CONTENTS (auto-generated, do not edit by hand) -->

- [archive/](archive/README.md): Retired scripts and supporting files kept for historical reference inside the ops-toolkit repo.
- [data/](data/README.md): Non-secret, version-controlled input files used by ops-toolkit scripts as reference data.
- [docs/](docs/README.md): Reference material, lab guides, diagrams, and review notes for the ops-toolkit.
- [modules/](modules/README.md): Shared PowerShell modules imported by ops-toolkit scripts by relative path.
- [scripts/](scripts/README.md): Runnable automation lives under this folder, grouped by platform or operational domain.
- [tests/](tests/README.md): Pester specs covering the ops-toolkit scripts, in two layers: unit specs over the decision logic, and integration specs that run whole scripts end to end against stubbed back ends.
- [CHANGELOG.md](CHANGELOG.md): Notable changes to the ops-toolkit.
- [FUTURE_FEATURES.md](FUTURE_FEATURES.md): Backlog for the ops-toolkit.
- [Invoke-RepoValidation.ps1](Invoke-RepoValidation.ps1): Run the ops-toolkit repository validation suite: parser, analyzer, help, shell syntax, and stale references.
- [PSScriptAnalyzerSettings.psd1](PSScriptAnalyzerSettings.psd1)
- [THEORY.md](THEORY.md): What a session needs to believe before it changes this repo's scripts or tests.
- [USER_STORIES.md](USER_STORIES.md): User-value master for the ops-toolkit scripts.

<!-- END CONTENTS -->

## What Changed

This repo was reviewed and reorganized in place. Files remain inside the ops-toolkit repo; retired material is kept under `archive\` with a documented reason instead of being deleted.

The review answers five maintenance questions:

1. What is no longer relevant and should be retired: see [docs/retirement-review.md](docs/retirement-review.md) and [docs/legacy-script-inventory.md](docs/legacy-script-inventory.md).
2. What we are keeping and how it is organized: see [Layout](#layout) and [Contents](#contents).
3. Which scripts needed updates: see [Updated Scripts](#updated-scripts).
4. What instructions belong at the top of kept scripts: see [Script Header Standard](#script-header-standard).
5. How future readers should work in this repo: see [Script Standards](#script-standards).

## Layout

```text
ops-toolkit\
├── archive\                 Retired legacy scripts and supporting files
├── data\                    Package lists and non-secret script input data
├── docs\                    Labs, diagrams, review notes, and reference material
├── modules\                 Shared PowerShell modules imported by relative path
├── reports\                 Generated script output, ignored by git
├── scripts\                 Runnable automation grouped by platform/domain
├── .editorconfig
├── .gitignore
├── Invoke-RepoValidation.ps1  Repository validation suite
├── PSScriptAnalyzerSettings.psd1
└── README.md
```

## Retired

The current retire-now items are:

| Path                                                 | Why retired                                                                                   |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `archive\windows-hardening\Bloat-Remove-Replace.ps1` | Historical bloat-removal script superseded by the active Windows hardening script.            |
| `archive\windows-hardening\Bloat-Server-Removal.ps1` | Historical bloat-removal script superseded by the active Windows hardening script.            |
| Deleted Cortana enable/disable archive scripts       | Cortana in Windows standalone app is deprecated/retired.                                      |
| Deleted old bloatware CSV archives                   | Superseded by `data\windows-hardening\` package lists.                                        |
| Old AzureRM-style NSG export snippets                | Replaced with `scripts\azure\Export-AzNetworkInventory.ps1` using the supported `Az` modules. |

See [docs/retirement-review.md](docs/retirement-review.md) for the full keep/retire rationale and sources.

## Script and Data Inventory

| Path                                          | Purpose                                                                                                                                                      |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `scripts\active-directory\`                   | AD reports, exports, and password notification scripts                                                                                                       |
| `scripts\azure\`                              | Azure PowerShell and Azure CLI automation                                                                                                                    |
| `scripts\entra\`                              | Entra ID identity reporting through Microsoft Graph                                                                                                          |
| `scripts\iis\`                                | IIS setup and HTTP security header configuration                                                                                                             |
| `scripts\it-operations\performance\`          | Workstation performance posture (power plan, exclusions)                                                                                                     |
| `scripts\it-operations\printers\`             | Windows printer connection helpers                                                                                                                           |
| `scripts\it-operations\utilities\`            | General endpoint and admin utilities                                                                                                                         |
| `scripts\it-operations\windows-file-cleanup\` | File, temp-folder, and cache reclaim helpers                                                                                                                 |
| `scripts\it-operations\lifecycle\`            | OS support lifecycle, upgrade readiness, and update health                                                                                                   |
| `scripts\it-operations\windows-hardening\`    | Windows 11 hardening (TLS, privacy, Defender, credentials, protocols, logging, firewall, WDAC audit, BitLocker), workstation posture, and a compliance check |
| `scripts\certificates\`                       | Certificate expiry across stores, IIS bindings, and TLS endpoints                                                                                            |
| `scripts\logging\`                            | Security logging posture: what is being recorded and for how long                                                                                            |
| `scripts\email\thunderbird\`                  | Thunderbird MBOX extraction and Parquet export pipeline                                                                                                      |
| `scripts\microsoft-365\`                      | Exchange Online and Microsoft 365 administration                                                                                                             |
| `scripts\pentesting\`                         | AutoRecon workstation/lab setup helper                                                                                                                       |
| `scripts\reporting\`                          | Evidence packs assembled from the read-only collectors                                                                                                       |
| `data\it-operations\printers\`                | Example non-secret printer input files                                                                                                                       |
| `data\windows-hardening\`                     | Bloatware allow/remove package lists                                                                                                                         |
| `docs\labs\`                                  | Azure and ELK lab materials                                                                                                                                  |
| `docs\iis\`                                   | IIS header notes                                                                                                                                             |
| `modules\OpsToolkit.Reporting\`               | Shared report-writing helpers imported by scripts                                                                                                            |
| `archive\`                                    | Retired material retained inside the ops-toolkit repo                                                                                                        |

## Examples

Preview disabling and moving stale AD computer accounts:

```powershell
pwsh -File .\scripts\active-directory\Disable-AdStaleComputerAccountsAndMoveToOu.ps1 -InactiveDays 90 -SearchBase "OU=Workstations,DC=example,DC=com" -TargetOu "OU=DisabledComputers,DC=example,DC=com" -WhatIf
```

Audit AD for privilege and delegation misconfigurations (read-only, no changes):

```powershell
pwsh -File .\scripts\active-directory\Export-AdPrivilegedAccessAudit.ps1 -Server dc01.example.com
```

Report who can take over a privileged object or replicate the directory:

```powershell
pwsh -File .\scripts\active-directory\Export-AdAclRiskReport.ps1 -Server dc01.example.com
```

Find clients that still bind without LDAP signing before enforcement breaks them:

```powershell
pwsh -File .\scripts\active-directory\Test-LdapSigningReadiness.ps1 -ComputerName dc01,dc02 -LookbackDays 14
```

Generate an AD security report without sending email:

```powershell
pwsh -File .\scripts\active-directory\Send-AdSecurityEmailReport.ps1 -ReportType PrivilegedGroupMembership -GroupName "Domain Admins"
```

Export AD user inventory reports:

```powershell
pwsh -File .\scripts\active-directory\Export-AdUserInventory.ps1 -ReportType All -OutputDirectory .\reports\active-directory
```

Initialize an Az PowerShell session and write a session report:

```powershell
pwsh -File .\scripts\azure\Initialize-AzPowerShellSession.ps1 -TenantId "<tenant-id>" -SubscriptionId "<subscription-id>" -UseDeviceAuthentication
```

Export Azure network inventory reports:

```powershell
pwsh -File .\scripts\azure\Export-AzNetworkInventory.ps1 -SubscriptionId "<subscription-id>" -IncludeVirtualMachines
```

Preview creating or reusing a Key Vault service principal:

```powershell
pwsh -File .\scripts\azure\New-AzKeyVaultServicePrincipal.ps1 -EnvironmentName prod -ApplicationShortName app -KeyVaultName kv-prod-app -WhatIf
```

Preview mapping an Azure Files share to a Windows drive:

```powershell
pwsh -File .\scripts\azure\New-AzFileShareMappedDrive.ps1 -DriveLetter Z -StorageAccountName examplestorage -ShareName data -StorageAccountKey "<key>" -WhatIf
```

Preview importing an Azure VPN Client XML profile on Windows 11:

```powershell
pwsh -File .\scripts\azure\Import-AzureVpnClientXmlProfile.ps1 -ProfileXmlPath .\azurevpnconfig.xml -WhatIf
```

Preview applying a hardened Application Gateway TLS policy:

```powershell
pwsh -File .\scripts\azure\Set-AzAppGatewayTlsPolicy.ps1 -ResourceGroupName rg-network -ApplicationGatewayName appgw-prod -PolicyMode CustomHardened -WhatIf
```

Assemble a dated evidence pack answering the control questions insurers and assessors ask:

```powershell
pwsh -File .\scripts\reporting\Export-SecurityControlEvidencePack.ps1 -Organization "Example Ltd" -IncludeEntra -IncludeActiveDirectory
pwsh -File .\scripts\reporting\Export-SecurityControlEvidencePack.ps1 -DefenderDeviceInventoryPath .\devices.csv -CoverageManifestPath .\authorities.json
$scopeExclusions = @(@{ Target = 'pc02'; Reason = 'Retired asset awaiting inventory removal' })
& .\scripts\reporting\Export-SecurityControlEvidencePack.ps1 -ComputerName pc01,pc02 -ScopeExclusion $scopeExclusions
```

The pack is a point-in-time technical evidence snapshot, not a NIST maturity rating,
ISO conformity decision, audit, or certification report. Each control records its
intended, attempted, observed, failed, and explicitly excluded population; limitations;
exact evidence paths; observation time; and SHA-256 hashes. `run-context.json` records
the toolkit revision and redacted collection context, while `evidence-manifest.csv`
and `.json` inventory the generated artifacts. An unread required source remains
`NotAssessed`; it is never scored or presented as a pass.

The evidence pack requires PowerShell 7. When management-plane reconciliation is used,
it snapshots sanitized copies of the manifest and each authority CSV under `inputs\`,
hashes them, removes explicit scope exclusions before grading, and requires at least
two readable required authorities including the supplied Defender inventory before it
can report clean estate endpoint coverage.

Find out whether the logging a hunt would need is switched on, and how many days of it
actually survive:

```powershell
pwsh -File .\scripts\logging\Export-EndpointTelemetryPosture.ps1
pwsh -File .\scripts\logging\Export-EndpointTelemetryPosture.ps1 -ComputerName srv01,srv02 -MinimumRetentionDays 90
```

Run it elevated. Audit policy and the Security log cannot be read without elevation,
and both are reported Undetermined rather than compliant when the read fails. Retention
is measured from the oldest record still in each channel rather than from the configured
maximum size, because a 4 GB Security log on a busy machine can hold hours.

Export the Defender for Endpoint device list, with the coverage gaps and the agents
that have gone quiet:

```powershell
pwsh -File .\scripts\logging\Export-DefenderEndpointDeviceInventory.ps1 -AccessToken $token
pwsh -File .\scripts\logging\Export-DefenderEndpointDeviceInventory.ps1 -TenantId "<tenant-id>" -ClientId "<app-id>" -ClientSecret $secret -SilenceThresholdDays 3
```

Needs an Entra application with `Machine.Read.All` on WindowsDefenderATP and admin
consent granted. The secret and the token are held as `SecureString` and never written
to a report. A device the API returns with no last-contact time is reported Unmeasured,
never as reporting, because a silenced agent otherwise stays inside the managed device
count indefinitely.

Reconcile the systems that should each know about the same machine, and see what only
some of them know about:

```powershell
pwsh -File .\scripts\reporting\Export-CoverageReconciliation.ps1 -ManifestPath .\authorities.json
pwsh -File .\scripts\reporting\Export-CoverageReconciliation.ps1 -Authority @{Name='ActiveDirectory';Path='.\ad-computers.csv';KeyColumn='Name'},@{Name='Defender';Path='.\devices.csv';KeyColumn='ComputerDnsName'}
```

Each authority is a CSV plus the column holding the machine identity, so any console
that can export a device list can be reconciled without a per-product integration. The
manifest form is the same thing saved to a file:

```json
[
  { "Name": "ActiveDirectory", "Path": "C:\\exports\\ad-computers.csv", "KeyColumn": "Name", "Required": true },
  { "Name": "Defender", "Path": "C:\\exports\\devices.csv", "KeyColumn": "ComputerDnsName", "Required": true },
  { "Name": "SubnetScan", "Path": "C:\\exports\\scan.csv", "KeyColumn": "Address", "Required": false }
]
```

An authority whose file is missing, or whose key column is not in the CSV, is reported
`NotRead` and every machine reads `NotAssessed` against it. It is never graded as an
authority that returned nothing, because an unread source and an empty one produce
opposite reports from identical-looking input. Mark a partial source such as a subnet
scan `Required: false` so it is reported without inventing a gap for every machine it
does not contain.

Compare the two most recent runs of a collector and see what changed since last time:

```powershell
pwsh -File .\scripts\reporting\Compare-OpsToolkitRun.ps1 -Path .\reports\active-directory
pwsh -File .\scripts\reporting\Compare-OpsToolkitRun.ps1 -Path .\reports\entra -FailOnNewFinding
```

Run the same pack across an estate from a machine list:

```powershell
pwsh -File .\scripts\reporting\Export-SecurityControlEvidencePack.ps1 -TargetListPath .\machines.txt
```

Find users who still depend on SMS or voice before Microsoft stops delivering them:

```powershell
pwsh -File .\scripts\entra\Export-EntraAuthMethodReadiness.ps1 -Connect
```

Export Conditional Access policies and compare them against a saved baseline:

```powershell
pwsh -File .\scripts\entra\Export-EntraConditionalAccessBaseline.ps1 -Connect -BaselinePath .\ca-baseline.json
```

Report Entra ID app registration secrets and certificates that have expired or expire soon:

```powershell
pwsh -File .\scripts\entra\Export-EntraAppCredentialExpiry.ps1 -Connect -ExpiringWithinDays 90
```

Include service principals and check which credentials are still authenticating:

```powershell
pwsh -File .\scripts\entra\Export-EntraAppCredentialExpiry.ps1 -Connect -IncludeServicePrincipals -IncludeSignInUsage -IncludeOwners
```

Grade whether the tenant could support an incident investigation today, including
two subscriptions' Activity Log export and break-glass FIDO2 coverage:

```powershell
pwsh -File .\scripts\entra\Export-CloudIncidentReadiness.ps1 -Connect -ConnectAzure -SubscriptionId <sub-guid-1>,<sub-guid-2> -BreakGlassUpn breakglass1@contoso.com,breakglass2@contoso.com
```

Contain a suspected-compromised account: export its inbox rules and forwarding first, then revoke sessions and disable it, previewing with `-WhatIf` before running (run it in one PowerShell session so the Exchange Online and Graph sessions carry over; the password reset is opt-in and shown once, so do not run it under `Start-Transcript`):

```powershell
Connect-ExchangeOnline
.\scripts\entra\Invoke-EntraUserContainment.ps1 -Connect -UserPrincipalName jdoe@contoso.com -ReportDirectory C:\Code_data\ops-toolkit\containment -WhatIf
.\scripts\entra\Invoke-EntraUserContainment.ps1 -UserPrincipalName jdoe@contoso.com -ReportDirectory C:\Code_data\ops-toolkit\containment -ResetPassword
.\scripts\entra\Invoke-EntraUserContainment.ps1 -Rollback -ReportDirectory C:\Code_data\ops-toolkit\containment
```

Report mailbox forwarding, legacy protocol exposure, and EWS use before the 2026 cutoffs:

```powershell
pwsh -File .\scripts\microsoft-365\Export-M365MailboxSecurityPosture.ps1 -Connect -IncludeInboxRules
```

Find Azure resources that are billing and attached to nothing:

```powershell
pwsh -File .\scripts\azure\Export-AzOrphanedResource.ps1 -MinimumAgeDays 30
```

Export Microsoft 365 distribution group usage from message traces:

```powershell
pwsh -File .\scripts\microsoft-365\Export-M365DistributionGroupMessageTraceUsage.ps1 -Connect -Organization "<tenant-domain>"
```

Scan a script share for retired or soon-to-be-retired Microsoft APIs, nearest deadline first:

```powershell
pwsh -File .\scripts\it-operations\utilities\Find-LegacyApiUsage.ps1 -Path C:\Scripts
```

Limit the scan to things that have already stopped working:

```powershell
pwsh -File .\scripts\it-operations\utilities\Find-LegacyApiUsage.ps1 -Path C:\Scripts -Severity Broken
```

Join application inventory rows to endpoint site data:

```powershell
pwsh -File .\scripts\it-operations\utilities\Join-ApplicationsWithEndpointSites.ps1 -ApplicationsPath .\applications.csv -EndpointsPath .\endpoints.csv -IncludeUnmatchedApplications
```

Preview installing AutoRecon dependencies on a lab workstation:

```bash
./scripts/pentesting/Install-AutoReconDependencies.sh --dry-run
```

Preview AD user UPN suffix updates:

```powershell
pwsh -File .\scripts\active-directory\Set-AdUserUpnSuffix.ps1 -SearchBase "OU=Users,DC=example,DC=com" -OldSuffix old.example.com -NewSuffix example.com -WhatIf
```

Add printer connections from a text file after previewing the action:

```powershell
pwsh -File .\scripts\it-operations\printers\Set-WindowsPrinterConnections.ps1 -Action Add -PrinterListPath .\data\it-operations\printers\printers.example.txt -WhatIf
```

Preview recursive file cleanup:

```powershell
pwsh -File .\scripts\it-operations\windows-file-cleanup\Invoke-WindowsFileCleanup.ps1 -Mode OlderThan -Path C:\Logs -OlderThanDays 30 -WhatIf
```

Preview adding a custom IIS response header:

```powershell
pwsh -File .\scripts\iis\Set-IisSiteCustomHeader.ps1 -SiteName "Default Web Site" -HeaderName "X-Content-Type-Options" -HeaderValue "nosniff" -WhatIf
```

Preview adding IIS site-default custom logging fields:

```powershell
pwsh -File .\scripts\iis\Set-IisSiteDefaultCustomLogFields.ps1 -WhatIf
```

Preview deleting IIS W3C, FTP and HTTPERR logs last written more than 90 days ago (deletion cannot be undone):

```powershell
pwsh -File .\scripts\iis\Invoke-IisLogRetention.ps1 -RetentionDays 90 -WhatIf
```

Preview replacing IIS custom headers with the recommended preset and write a before/after review CSV:

```powershell
pwsh -File .\scripts\iis\Set-IisRecommendedSecurityHeaders.ps1 -SiteName "Default Web Site" -RemoveExisting -WhatIf
```

Verify applied hardening is still in place, and prove the TLS client policy with real handshakes:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1 -ProbeEndpoint 'www.example.com:443'
pwsh -File .\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1 -ComputerName srv01,srv02 -FailOnDrift
pwsh -NoProfile -Command "& '.\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1' -Target Defender,CredentialProtection,NetworkProtocol,ExploitMitigation,AuditLogging,RemoteAccess,LocalAccount,Firewall,WdacAudit,BitLocker -FailOnDrift"
```

The default checks `SchannelTls` and `Privacy`; the hardening-script targets (physical or VDI, standalone or joined) are named with
`-Target`. An item that cannot be read, often because the shell is not elevated, is reported
`Unread` and keeps `Passed` false; run elevated for a complete verification.

Preview Windows Schannel/TLS hardening and write plan reports:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsSchannelTlsHardening.ps1 -WhatIf
```

Preview Windows 11 privacy hardening and write plan reports:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-Windows11PrivacyHardening.ps1 -WhatIf
```

Preview rolling back Windows 11 privacy hardening:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-Windows11PrivacyHardening.ps1 -Rollback -WhatIf
```

Preview Windows 11 AppX bloatware removal and write inventory/plan/state reports:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Remove-WindowsProvisionedBloatwareApps.ps1 -RemoveProvisionedPackages -InstalledPackageScope AllUsers -WhatIf
```

Preview reclaiming developer and Windows caches. The default set is the pip cache, the Docker build cache and dangling images, the Recycle Bin, and the WinSxS component store; npm, torch, pre-commit, Codex runtimes, NVIDIA shaders, Playwright browsers, Hugging Face, stopped containers, unused volumes, superseded image tags, the Windows Update cache, and Docker virtual-disk compaction are reachable by name and never run unless asked for:

```powershell
pwsh -File .\scripts\it-operations\windows-file-cleanup\Invoke-DiskSpaceReclaim.ps1 -ReportDirectory <dir> -WhatIf
```

Preview setting the workstation performance posture, then roll it back:

```powershell
pwsh -File .\scripts\it-operations\performance\Set-WorkstationPerformance.ps1 -DefenderPathExclusion <path> -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\performance\Set-WorkstationPerformance.ps1 -DefenderPathExclusion <path> -ReportDirectory <dir> -Rollback -WhatIf
```

Preview the workstation idle-lock and sleep posture (10-minute screensaver lock, never sleep on AC):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir> -WhatIf
```

Apply the lock posture and roll it back:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir>
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir> -Rollback -WhatIf
```

The above (no elevation) sets AC sleep to Never, enables a 10-minute password-protected screensaver,
and records a rollback JSON. Two optional belt-and-suspenders controls require an elevated shell:

- `-EnableConsoleLock` sets the power-scheme "require password on wake" flag (AC + DC) via `powercfg`.
- `-EnableMachineWideLock` writes `InactivityTimeoutSecs` to `HKLM:\...\Policies\System`, enforcing
  the lock machine-wide via Group Policy registry regardless of per-user screensaver settings.

Apply both elevated controls and the Defender exclusion from an elevated shell:

```powershell
# Elevated shell — right-click > Run as Administrator
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir> -EnableConsoleLock -EnableMachineWideLock
pwsh -File .\scripts\it-operations\performance\Set-WorkstationPerformance.ps1 -DefenderPathExclusion <path> -ReportDirectory <dir>
```

Harden the browser credential-theft surface an information stealer harvests in one pass (block
authenticator browser extensions in Chrome and Edge, and pin Chrome Application-Bound Encryption
on). Preview first, then apply from an elevated shell and roll back:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-BrowserCredentialPosture.ps1 -ReportDirectory <dir> -WhatIf
# Elevated shell — every enforced setting is an HKLM machine policy
pwsh -File .\scripts\it-operations\windows-hardening\Set-BrowserCredentialPosture.ps1 -ReportDirectory <dir>
pwsh -File .\scripts\it-operations\windows-hardening\Set-BrowserCredentialPosture.ps1 -ReportDirectory <dir> -Rollback -WhatIf
```

By default the script blocks only the well-known authenticator extensions; add
`-IncludePasswordManagerExtensions` to also block the password-manager extensions (Bitwarden,
1Password, LastPass, Dashlane). That set is opt-in, not a default, because blocking a password-manager
extension can push a user back to browser-saved passwords. The blocked IDs are a documented starting
set; verify them and extend `-ExtensionBlockId` for your environment. The
script reports, without changing, the talk defenses that are not a single machine-policy value:
Edge cookie protection, Device-Bound Session Credentials, SmartScreen state, and local administrator
rights (deferring the full membership and LAPS view to `Export-LocalAdminAndLapsPosture.ps1`).

Harden a Windows 11 machine, physical or VDI, standalone or joined, past the privacy and TLS baseline. Each
script below takes a required `-ReportDirectory`, writes a plan and a state file, applies only from
an elevated shell, and records a rollback JSON that `-Rollback` replays. Run each with `-WhatIf`
first, read the plan, then apply one at a time:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsDefenderHardening.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsCredentialProtection.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsNetworkProtocolHardening.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsExploitMitigation.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsAuditLogging.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsRemoteAccessPosture.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsLocalAccountPolicy.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsFirewallBaseline.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WdacAuditPolicy.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Enable-BitLockerOsVolume.ps1 -ReportDirectory <dir> -RecoveryKeyDirectory <folder off the system drive> -WhatIf
# Without -RecoveryKeyDirectory the key destination comes from the organisation settings (BitLockerKeyBackup: Folder, EntraId or ActiveDirectory); with neither, the run refuses before any change.
pwsh -File .\scripts\it-operations\windows-hardening\Enable-BitLockerOsVolume.ps1 -ReportDirectory <dir> -WhatIf
```

The defaults lean safe, and the disruptive half of each control is a switch you add:

- Defender: attack surface reduction rules, Controlled Folder Access and network protection start in
  audit mode. `-AsrMode Block`, `-ControlledFolderAccess Enabled` and `-NetworkProtection Enabled`
  turn them on once the audit events look clean. The script plans 18 ASR rules; the copied or
  impersonated system tools rule reaches Block only when named in `-AsrRuleId`.
- Credential protection: LSA protection without a UEFI lock, WDigest caching off, NTLMv2 only and no
  LM hash. Credential Guard, memory integrity, the UEFI lock and DMA protection are opt-in switches,
  and they take effect after a restart. Credential Guard is planned only on Enterprise and Education
  editions, and the platform-security requirement only when Secure Boot reads on. Every apply run,
  `-WhatIf` included, first writes a `credential-protection-lsa-preflight-<timestamp>` CSV and JSON
  listing the LSA packages and Winsock name-space providers that are not Microsoft-signed (Bonjour's
  `mdnsNSP.dll` is one): those modules stop loading once LSA protection is on. A module that cannot be
  found or checked is listed as Unread, never as safe. It is a report and does not block the change.
- Network protocols: SMBv1 and PowerShell 2.0 removed, SMB signing required, LLMNR and NetBIOS over
  TCP/IP off. `-DisableMulticastDns` and `-DisableWpad` are opt-in. On a proxied network, set a
  manual WinHTTP proxy before `-DisableWpad`, and turn off automatic proxy detection in Settings too.
- Exploit mitigation: system-wide DEP, bottom-up and high-entropy ASLR, SEHOP and CFG, effective
  after a restart. Mandatory ASLR (`-ForceRelocateImages`) and the Office internet-macro block
  (`-OfficeMacroPolicy`) are opt-in.
- Audit logging: script-block and module logging (Windows PowerShell 5.1 policy keys),
  process-creation command lines, the advanced audit subcategories, and larger Security and
  PowerShell logs.
- Remote access: Remote Desktop keeps Network Level Authentication and TLS, Remote Assistance goes
  off. `-DisableRemoteDesktop` and `-DisableWinRM` are opt-in. The first is refused from inside a
  Remote Desktop session or when that cannot be told, the second from inside a PowerShell
  remoting session.
- Local accounts: lockout after 10 bad passwords, Guest off, UAC prompting on the secure desktop.
  Disabling or renaming the built-in Administrator is opt-in.
- Firewall: all three profiles on, inbound blocked and outbound allowed by default, listener
  prompts off, dropped packets logged. Blocking all inbound on Public and disabling stale program
  rules are opt-in.
- WDAC: an audit-only base policy built from a Microsoft example policy. It logs what would have
  been blocked and blocks nothing; there is no enforce switch. Read the events with
  `Export-WdacAuditEvent.ps1`, then `Set-WdacEnforcedPolicy.ps1 -Mode BuildAllowRules` writes a
  supplemental allow-rules file for review and `-Mode Enforce` deploys the reviewed file and
  enforces the base, with its own `-Rollback`. Roll the enforce script back before the audit one.
  The enforce path is tested against fakes only; try it on a disposable VM or VDI test host first.
- BitLocker: TPM protector, XTS-AES 256, used space only. The recovery password is written to
  `-RecoveryKeyDirectory`, which must be off the system drive, and read back before encryption
  starts; it never appears in a report. Run it last, and move the key file off the machine.
  `-UseTpmAndPin` with a SecureString `-StartupPin` (6 to 20 digits) adds a pre-boot PIN on a
  physical machine and is refused on a virtual one; the summary reports `UseTpmAndPin`. A volume
  that is mid-decryption stops the run with no changes.

Rollback in these eleven scripts follows one contract:

- `-Rollback` reads the newest unconsumed `<prefix>-rollback-<timestamp>.json` in the report
  directory, newest by name.
- Before any plan is written or anything changes, also under `-WhatIf`, every entry is checked
  against the controls that script changes (registry path and value name, rule id, feature,
  subcategory, account by well-known SID) and against that control's range. One entry outside
  them refuses the whole file with an error naming the file and the entry. Move a refused file
  out of the report directory to roll back an older run.
- After an executing rollback in which every item was reverted or needed no change, the file is
  renamed `<prefix>-rollback-<timestamp>.consumed-<timestamp>.json`, so the next `-Rollback`
  undoes the run before it. Under `-WhatIf`, or when any item failed or was skipped, the file
  stays in place and the summary's `RollbackNote` says why.
- WDAC rollback removes only the policy this script deployed, and refuses the removal when the
  active policy list cannot be read. BitLocker rollback turns off the OS volume only when this
  script turned it on, and its rollback file carries no key path.

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Export-WdacAuditEvent.ps1 -Days 14
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsDefenderHardening.ps1 -ReportDirectory <dir> -Rollback -WhatIf
```

> **Folder note:** `scripts\it-operations\windows-hardening\` mixes two run cadences. System-level
> hardening (TLS cipher policy, Windows 11 privacy/telemetry, AppX bloatware removal, and the
> hardening scripts above) is typically run once at build or provisioning time. Operator posture scripts (idle-lock, sleep, browser
> credential hardening) are run and rolled back as workload needs change.

Report OS support lifecycle and how long each machine has left:

```powershell
pwsh -File .\scripts\it-operations\lifecycle\Export-WindowsLifecycleInventory.ps1 -WarnWithinDays 365
```

Check Windows 11 hardware eligibility and name the blocker on each machine:

```powershell
pwsh -File .\scripts\it-operations\lifecycle\Test-Windows11UpgradeReadiness.ps1
```

Find out why a machine is not patching (services, pending reboot, policy, history):

```powershell
pwsh -File .\scripts\it-operations\lifecycle\Export-WindowsUpdateHealth.ps1
```

Report BitLocker protection and whether the recovery key is escrowed anywhere:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Export-BitLockerEscrowStatus.ps1 -VerifyAdEscrow
```

Report local administrator membership and whether LAPS manages the password:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Export-LocalAdminAndLapsPosture.ps1
```

Report every service's logon account and recovery actions, named accounts only, across two servers:

```powershell
pwsh -NoProfile -Command "& '.\scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' -NamedAccountOnly -ComputerName SRV01,SRV02"
```

Inventory certificate expiry across machine stores, IIS bindings, and live endpoints:

```powershell
pwsh -File .\scripts\certificates\Export-CertificateExpiryInventory.ps1 -IncludeIisBindings -Endpoint 'www.example.com:443'
pwsh -File .\scripts\certificates\Export-CertificateExpiryInventory.ps1 -ComputerName srv01,srv02 -IncludeIisBindings
```

Run all disk maintenance steps on drive D (chkdsk, cipher wipe, defrag, benchmark):

```powershell
pwsh -File .\scripts\it-operations\utilities\Invoke-DiskMaintenance.ps1 -Drive D
```

Run disk maintenance skipping the cipher wipe (which can take hours on large drives):

```powershell
pwsh -File .\scripts\it-operations\utilities\Invoke-DiskMaintenance.ps1 -Drive C -SkipCipherWipe
```

Compare two folder trees by BLAKE3 content hash with optional SHA-256 verification:

```powershell
python .\scripts\it-operations\utilities\compare_folders.py --folder-a D:\Source --folder-b E:\Backup --label-a source --label-b backup --sha256
```

Split a single Thunderbird MBOX file into numbered .eml chunk folders:

```powershell
python .\scripts\email\thunderbird\extract_mbox_chunks.py --mbox "$env:APPDATA\Thunderbird\Profiles\<profile>\Mail\Local Folders\Inbox" --output-dir "C:\Code_data\ops-toolkit\thunderbird-extract\Inbox"
```

Batch-extract every MBOX in a Thunderbird profile directory:

```powershell
python .\scripts\email\thunderbird\extract_all_mboxes.py --source-dir "$env:APPDATA\Thunderbird\Profiles\<profile>\Mail\Local Folders" --output-root "C:\Code_data\ops-toolkit\thunderbird-extract"
```

Parse .eml files from a thunderbird-extract directory and write structured Parquet files:

```powershell
python .\scripts\email\thunderbird\export_emails_to_parquet.py --source-dir "C:\Code_data\ops-toolkit\thunderbird-extract" --output-dir "C:\Code_data\ops-toolkit\thunderbird-extract\parquet"
```

## Updated Scripts

| Script                                                                               | Update                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scripts\azure\Export-AzNetworkInventory.ps1`                                        | Expanded reporting-only Azure network inventory for NSGs, rules, VNets, subnets, NICs, public IPs, optional VMs, CSV/JSON exports, and run summaries.                                                                                                                                                                                                                                                                                                                                                                                                       |
| `scripts\azure\Initialize-AzPowerShellSession.ps1`                                   | Hardened Az session bootstrap with explicit tenant/subscription/environment options, optional module install, context selection, and session reports.                                                                                                                                                                                                                                                                                                                                                                                                       |
| `scripts\azure\Import-AzureVpnClientXmlProfile.ps1`                                  | Hardened Windows 11 Azure VPN Client XML import with XML validation, optional profile backup, `-WhatIf`, and plan/state reports.                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `scripts\azure\New-AzFileShareMappedDrive.ps1`                                       | Hardened Azure Files mapped-drive workflow with map/remove modes, credential cleanup, `-WhatIf`, plan/state reports, and no storage-key report writes.                                                                                                                                                                                                                                                                                                                                                                                                      |
| `scripts\azure\New-AzKeyVaultServicePrincipal.ps1`                                   | Rebuilt Key Vault service-principal creation with Az cmdlets, reuse mode, `-WhatIf`, plan/state reports, rollback guidance, and no secret writes to reports.                                                                                                                                                                                                                                                                                                                                                                                                |
| `scripts\azure\Set-AzAppGatewayTlsPolicy.ps1`                                        | Combined hardened and predefined Application Gateway TLS policy updates with mode selection, `-WhatIf`, plan/state reports, and rollback guidance.                                                                                                                                                                                                                                                                                                                                                                                                          |
| `scripts\active-directory\Disable-AdStaleComputerAccountsAndMoveToOu.ps1`            | Rebuilt stale-computer disable/move workflow with explicit action modes, plan/state/rollback reports, scoped AD filters, optional email, and `-WhatIf`.                                                                                                                                                                                                                                                                                                                                                                                                     |
| `scripts\active-directory\Send-AdSecurityEmailReport.ps1`                            | Combined privileged-group and password-never-expires AD security reports with HTML/CSV/JSON output and optional email.                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `scripts\active-directory\Send-AdPasswordExpiryReminderEmails.ps1`                   | Rebuilt password-expiry reminders with HTML/CSV/JSON output, email plan/state reports, `-WhatIf`, and explicit send switches.                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `scripts\active-directory\Export-AdUserInventory.ps1`                                | Combined AD user attribute and distinguished-name exports into one report-driven inventory command.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `scripts\active-directory\Set-AdUserUpnSuffix.ps1`                                   | Combined mailbox-enabled and OU-scoped AD user UPN suffix updates with `-WhatIf`, plan/state reports, and explicit scope controls.                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `scripts\iis\Set-IisSiteCustomHeader.ps1`                                            | Renamed and hardened single-site IIS custom header updates with safer preview and summary output.                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `scripts\iis\Set-IisSiteCustomHeaderForAllSites.ps1`                                 | Renamed and hardened all-site IIS custom header updates with safer preview and summary output.                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `scripts\iis\Set-IisSiteDefaultCustomLogFields.ps1`                                  | Renamed and hardened IIS site-default custom log field updates with duplicate detection and summaries.                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `scripts\iis\Invoke-IisLogRetention.ps1`                                             | New: deletes IIS W3C, FTP and HTTPERR `*.log` files past a validated `-RetentionDays`, log directories read from IIS configuration, system and reparse-point targets refused, `-WhatIf`, plan/state reports, no rollback.                                                                                                                                                                                                                                                                                                                                        |
| `scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1`        | New: read-only audit of every service's logon account type, start mode, state, executable and recovery actions; flags named accounts; NotRun for unreadable hosts.                                                                                                                                                                                                                                                                                                                                                                                          |
| `scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1`       | New state-changing Windows Server service baseline: disables the system services Microsoft lists as safe to disable on Windows Server 2016 with Desktop Experience, Server only (ProductType read), Print Spooler kept on print servers and domain controllers, audio kept on RDS and AVD session hosts, unread facts keep the service, dependents and `-ExcludeService` skip, delayed start recorded from the registry, `-Rollback` restores startup types; not verified on a real server |
| `scripts\iis\Set-IisRecommendedSecurityHeaders.ps1`                                  | Hardened the IIS security header preset with validation, replacement review reports, and summary output.                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `scripts\microsoft-365\Export-M365DistributionGroupMessageTraceUsage.ps1`            | Hardened Exchange Online distribution group usage reporting with `Get-MessageTraceV2`, 10-day query windows, continuation keys, CSV/JSON outputs, and summaries.                                                                                                                                                                                                                                                                                                                                                                                            |
| `scripts\it-operations\utilities\Join-ApplicationsWithEndpointSites.ps1`             | Rebuilt CSV join utility with configurable join columns, case handling, matched/unmatched reports, duplicate-key summaries, and output paths under reports.                                                                                                                                                                                                                                                                                                                                                                                                 |
| `scripts\it-operations\printers\Set-WindowsPrinterConnections.ps1`                   | Combined Windows printer add/remove helpers into one report-first command with data-file input and `-WhatIf`.                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `scripts\it-operations\utilities\Get-CurrentUserContext.ps1`                         | Rebuilt current-user context reporting with optional group expansion and JSON/CSV outputs.                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `scripts\it-operations\windows-file-cleanup\Invoke-WindowsFileCleanup.ps1`           | Combined temp cleanup and stale-file cleanup with guarded paths, plan/state reports, and `-WhatIf`.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `scripts\pentesting\Install-AutoReconDependencies.sh`                                | Rebuilt AutoRecon lab installer with `--dry-run`, package-group switches, Debian-family guardrails, pipx install flow, and safer shell behavior.                                                                                                                                                                                                                                                                                                                                                                                                            |
| `scripts\it-operations\windows-hardening\Set-WindowsSchannelTlsHardening.ps1`        | Renamed and rebuilt Schannel TLS hardening with `-WhatIf`, plan reports, registry backups, and summaries.                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `scripts\it-operations\windows-hardening\Set-Windows11PrivacyHardening.ps1`          | Renamed and rebuilt Windows 11 privacy/AI hardening with `-WhatIf`, rollback, plan/state reports, registry backups, and summaries.                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `scripts\it-operations\windows-hardening\Remove-WindowsProvisionedBloatwareApps.ps1` | Rebuilt Windows 11 AppX bloatware removal with clean data lists, `-WhatIf`, rollback guidance, inventory/plan/state reports, and protected package enforcement.                                                                                                                                                                                                                                                                                                                                                                                             |
| `scripts\it-operations\utilities\Invoke-DiskMaintenance.ps1`                         | New script consolidating chkdsk, cipher free-space wipe, defrag/optimize, and a 10 MB write/read benchmark into one parameterised command with individual skip switches.                                                                                                                                                                                                                                                                                                                                                                                    |
| `scripts\it-operations\windows-file-cleanup\Invoke-DiskSpaceReclaim.ps1`             | New script reclaiming pip cache, Docker build cache and dangling images, Recycle Bin, and WinSxS component store by default, with npm, torch, pre-commit, Codex runtime, NVIDIA shader, Playwright, Hugging Face, stopped-container, unused-volume, superseded image-tag, Windows Update cache, and Docker virtual-disk compaction targets available by name, plus `-WhatIf`, target selection, admin gating, and plan/state reports.                                                                                                                       |
| `scripts\it-operations\performance\Set-WorkstationPerformance.ps1`                   | New script setting workstation performance posture (Ultimate/High Performance power plan plus opt-in Defender path/process exclusions) with `-WhatIf`, `-Rollback`, admin gating, and plan/state/rollback reports.                                                                                                                                                                                                                                                                                                                                          |
| `scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1`             | New script setting workstation idle-lock and sleep posture (never sleep/hibernate on AC, screensaver lock) with `-WhatIf`, `-Rollback`, optional elevated ConsoleLock and machine-wide inactivity lock.                                                                                                                                                                                                                                                                                                                                                     |
| `scripts\it-operations\windows-hardening\Set-WindowsDefenderHardening.ps1`           | New state-changing Defender hardening for a physical or VDI, standalone or joined machine: attack surface reduction rules, Controlled Folder Access and network protection in audit mode by default (block or enable by switch), PUA and cloud protection, with `-WhatIf`, `-Rollback` and plan/state/rollback reports.                                                                                                                                                                                                                                     |
| `scripts\it-operations\windows-hardening\Set-WindowsCredentialProtection.ps1`        | New state-changing credential protection: LSA protection without a UEFI lock, WDigest caching off, NTLMv2 only and no LM hash, with Credential Guard, memory integrity, the UEFI lock and DMA protection opt-in, plus `-WhatIf` and `-Rollback`.                                                                                                                                                                                                                                                                                                            |
| `scripts\it-operations\windows-hardening\Set-WindowsNetworkProtocolHardening.ps1`    | New state-changing removal of SMBv1 and PowerShell 2.0, required SMB signing, and LLMNR and NetBIOS over TCP/IP off, with opt-in mDNS off, `-WhatIf` and `-Rollback` that re-enables only what it disabled.                                                                                                                                                                                                                                                                                                                                                 |
| `scripts\it-operations\windows-hardening\Set-WindowsExploitMitigation.ps1`           | New state-changing system-wide exploit mitigations (DEP, bottom-up and high-entropy ASLR, SEHOP, CFG) with an exported prior configuration, opt-in mandatory ASLR and Office internet-macro blocking, `-WhatIf` and `-Rollback`.                                                                                                                                                                                                                                                                                                                            |
| `scripts\it-operations\windows-hardening\Set-WindowsAuditLogging.ps1`                | New state-changing audit logging: PowerShell script-block and module logging, process-creation command lines, advanced audit subcategories by GUID, and larger event logs, with an auditpol backup, `-WhatIf` and `-Rollback`. A WEF destination in the organisation settings also sets the SubscriptionManager policy value and adds NETWORK SERVICE to Event Log Readers (both rolled back); an Azure Monitor Agent or share destination, an unconfigured or invalid one, and a WinRM service not confirmed running are reported and keep `Passed` false. |
| `scripts\it-operations\windows-hardening\Set-WindowsRemoteAccessPosture.ps1`         | New state-changing Remote Desktop, Remote Assistance and WinRM posture: NLA and TLS kept on, Remote Assistance off, opt-in Remote Desktop and WinRM disable (refused from inside a remote session), `-WhatIf` and `-Rollback`.                                                                                                                                                                                                                                                                                                                              |
| `scripts\it-operations\windows-hardening\Set-WindowsLocalAccountPolicy.ps1`          | New state-changing local account lockout, Guest disable, and UAC secure-desktop prompting, with opt-in disable or rename of the built-in Administrator (refused when it is the only enabled administrator), `-WhatIf` and `-Rollback`.                                                                                                                                                                                                                                                                                                                      |
| `scripts\it-operations\windows-hardening\Set-WindowsFirewallBaseline.ps1`            | New state-changing firewall baseline pinning all three profiles (on, inbound blocked, prompts off, dropped packets logged) after a netsh export, with opt-in inbound rule cleanup, `-WhatIf` and `-Rollback`.                                                                                                                                                                                                                                                                                                                                               |
| `scripts\it-operations\windows-hardening\Set-WdacAuditPolicy.ps1`                    | New state-changing Windows Defender Application Control policy in audit mode only, built from a Microsoft example policy and deployed with CiTool. There is no enforce switch; `-Rollback` removes the policy it recorded.                                                                                                                                                                                                                                                                                                                                  |
| `scripts\it-operations\windows-hardening\Export-WdacAuditEvent.ps1`                  | New read-only report of WDAC audit events (Code Integrity 3076, 3077, 3089) grouped by file and publisher, for judging a policy before it is enforced.                                                                                                                                                                                                                                                                                                                                                                                                      |
| `scripts\it-operations\windows-hardening\Enable-BitLockerOsVolume.ps1`               | New state-changing BitLocker enable for the OS volume (TPM, XTS-AES 256, used space only) that sends the recovery password to an operator-named folder off the system drive (read back before encryption starts) or, from the organisation settings, to Entra ID or Active Directory; encryption never starts unless this run's key backup succeeded, a run with no destination refuses before any change, and no key value reaches a report, with `-WhatIf` and `-Rollback`.                                                                                                                                                                                                                                                                               |
| `scripts\entra\Export-EntraAppCredentialExpiry.ps1`                                  | New report-only Entra ID credential expiry export covering app registration and service principal secrets and certificates, with optional owner lookup and a sign-in match that says whether an expiring credential is still in use.                                                                                                                                                                                                                                                                                                                        |
| `scripts\entra\Export-CloudIncidentReadiness.ps1`                                    | New read-only collector grading whether this tenant's logging, roles, and identity controls could support an incident investigation today across nine checks (audit log ingestion, Entra and subscription log export, workspace retention, Graph activity logs, responder role eligibility, break-glass FIDO2 coverage, user consent, Conditional Access coverage of the device code flow). Feeds control IR-02 in the evidence pack.                                                                                                                       |
| `scripts\entra\Invoke-EntraUserContainment.ps1`                                      | New state-changing Entra ID incident containment for a list of users: exports inbox rules and forwarding through Exchange Online first, then revokes sign-in sessions and disables the account, with an opt-in generated one-time password reset, `-WhatIf`, `-ExportOnly` and `-Rollback`. Synced users are reported as needing Active Directory. Unverified against a live tenant.                                                                                                                                                                        |
| `scripts\logging\Export-EndpointTelemetryPosture.ps1`                                | New read-only collector reporting whether PowerShell script-block logging, command-line process auditing, the required audit subcategories, Sysmon, and event forwarding are switched on, plus the measured retention of each security channel taken from its oldest surviving record. Feeds controls LOG-01 and LOG-02 in the evidence pack.                                                                                                                                                                                                               |
| `scripts\logging\Export-DefenderEndpointDeviceInventory.ps1`                         | New read-only Defender for Endpoint device inventory covering onboarding coverage and how long each agent has been silent, paged in full and refusing to write a truncated list. Unverified against a live tenant.                                                                                                                                                                                                                                                                                                                                          |
| `scripts\reporting\Export-CoverageReconciliation.ps1`                                | New read-only reconciliation across any number of exported inventories, reporting which machines only some authorities know about. An authority that could not be read is NotRead, never an authority that returned nothing.                                                                                                                                                                                                                                                                                                                                |
| `scripts\reporting\Export-SecurityControlEvidencePack.ps1`                           | Assembles technical control evidence with per-control scope, population counts, exclusions with reasons, provenance, freshness, limitations, and artifact hashes. Can combine Defender management-plane inventory with coverage reconciliation for estate endpoint-protection evidence while preserving NotAssessed for unread required sources.                                                                                                                                                                                                            |
| `scripts\it-operations\utilities\Find-LegacyApiUsage.ps1`                            | New read-only scanner for retired and soon-to-be-retired Microsoft APIs (MSOnline, AzureAD, AzureRM, ADAL, EWS, Exchange Online `-Credential`, Application Impersonation, Get-MessageTrace, Send-MailMessage), reporting deadline, replacement, and whether the hit is in a comment.                                                                                                                                                                                                                                                                        |
| `scripts\active-directory\Export-AdPrivilegedAccessAudit.ps1`                        | New read-only AD audit covering AS-REP roastable and Kerberoastable accounts, all four delegation types, PASSWD_NOTREQD, reversible encryption, orphaned adminCount, krbtgt password age, and nested tier-0 membership resolved by well-known SID.                                                                                                                                                                                                                                                                                                          |
| `scripts\it-operations\utilities\compare_folders.py`                                 | New bidirectional BLAKE3 folder comparison with multiprocessing, four CSV/text output sets, and an optional SHA-256 verification pass.                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `scripts\email\thunderbird\extract_mbox_chunks.py`                                   | New Stage 1 of the Thunderbird pipeline: splits a single MBOX into numbered .eml chunk folders with per-run progress and error logs.                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `scripts\email\thunderbird\extract_all_mboxes.py`                                    | New Stage 2 of the Thunderbird pipeline: batch wrapper that walks a Thunderbird profile directory and calls the Stage 1 chunker on every MBOX found.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `scripts\email\thunderbird\export_emails_to_parquet.py`                              | New Stage 3 of the Thunderbird pipeline: parses .eml files with multiprocessing and streams structured data to batched Parquet files.                                                                                                                                                                                                                                                                                                                                                                                                                       |

## Modernized Legacy Scripts

The remaining VBScript/CMD entry points were replaced with PowerShell equivalents and the originals were moved to `archive\legacy-scripts\retired-2026-05-04\`.

| Replacement                                                                | Replaces                                     |
| -------------------------------------------------------------------------- | -------------------------------------------- |
| `scripts\active-directory\Export-AdUserInventory.ps1`                      | `Export-AdUserAttributesToExcel.vbs`         |
| `scripts\active-directory\Export-AdUserInventory.ps1`                      | `Export-AdUserDistinguishedNamesToExcel.vbs` |
| `scripts\it-operations\printers\Set-WindowsPrinterConnections.ps1`         | `Add-LegacyPrinterConnections.vbs`           |
| `scripts\it-operations\printers\Set-WindowsPrinterConnections.ps1`         | `Remove-LegacyPrinterConnection.vbs`         |
| `scripts\it-operations\utilities\Get-CurrentUserContext.ps1`               | `Show-CurrentUser.vbs`                       |
| `scripts\it-operations\windows-file-cleanup\Invoke-WindowsFileCleanup.ps1` | `Clear-UserAndDriveTempFolders.vbs`          |
| `scripts\it-operations\windows-file-cleanup\Invoke-WindowsFileCleanup.ps1` | `Remove-OldFilesRecursively.vbs`             |

## Script Header Standard

Every kept script should start with instructions in the native comment format for its language:

- PowerShell: comment-based help using only keywords PowerShell recognizes, so
  `Get-Help <script> -Full` works. Use `.SYNOPSIS`, then `.DESCRIPTION` carrying the
  `Instructions:`, `Purpose:`, and `Required syntax:` sections as plain labelled
  text, then `.OUTPUTS`, then `.NOTES` carrying `Status:`.
- Bash: shebang first, then an `# Instructions` block.
- Batch/CMD: `REM Instructions` block.
- VBScript: `' Instructions` block.

The header should tell the operator to read this README, review parameters or variables, run with admin rights only when needed, use `-WhatIf` when supported, and note whether the script is active, lab-only, or legacy keep.

Do not invent new dotted keywords. PowerShell accepts only a fixed set, and a single unrecognized keyword such as `.INSTRUCTIONS` silently invalidates the entire help block, leaving `Get-Help` with nothing but auto-generated syntax. Custom sections belong inside `.DESCRIPTION` or `.NOTES` as labelled text. Verify with:

```powershell
Get-ChildItem .\scripts -Filter *.ps1 -Recurse | ForEach-Object { (Get-Help $_.FullName).Synopsis }
```

Any script whose synopsis comes back as its own filename followed by a parameter list has a broken help block.

## Script Standards

- Prefer PowerShell 7.4+ and current modules for new work; keep Windows PowerShell 5.1 compatibility only where the target platform requires it.
- Use `Az` cmdlets for Azure PowerShell. Do not add new `AzureRM` automation.
- New or updated PowerShell scripts should use `[CmdletBinding()]`, named parameters, explicit output paths, and `Set-StrictMode -Version 3.0` where compatible.
- State-changing scripts should support `-WhatIf` and `-Confirm` through `SupportsShouldProcess`.
- Do not use interactive menus or mandatory prompts for automation. If required arguments are missing, print usage and exit with code `2`.
- Avoid hard-coded customer domains, email addresses, tenant IDs, subscription IDs, storage keys, and local output paths. Pass them as parameters.
- Use `PSScriptAnalyzerSettings.psd1` when linting PowerShell scripts.
- Treat VBScript/CMD as archived reference only. Active automation should be PowerShell unless a target system requires another shell.
- Put generated reports under `reports\`; do not commit generated output.
- Write reports through `modules\OpsToolkit.Reporting` rather than with a local copy
  of the same helpers. Every script writes to a timestamped run directory named
  `<prefix>-yyyyMMdd_HHmmss` (with `_2`, `_3` and so on appended when a run of the same
  prefix already started in that second, so a folder is never reused), containing one
  CSV and one JSON per report plus a `summary.json`. That layout is what `Compare-OpsToolkitRun.ps1` needs in order to
  diff one run against the previous one; a script writing loose timestamped files
  cannot be compared at all.

## Validation

Run the suite before every commit that touches a script, and before any push:

```powershell
pwsh -File .\Invoke-RepoValidation.ps1
pwsh -File .\Invoke-RepoValidation.ps1 -Strict -OutputDirectory .\reports\validation
```

It runs seven gates:

- Parser check across every `.ps1` and `.psm1`.
- Full PSScriptAnalyzer rule pass against `PSScriptAnalyzerSettings.psd1`.
- Comment-based help check, because a non-standard keyword silently disables
  `Get-Help` and nothing else catches it.
- Bash syntax check for the lab and pentesting shell scripts.
- Stale-reference search: every script path named in a Markdown file must exist.
- Module manifest check: every manifest loads and exports what it declares.
- Pester tests under `tests\`, run in a child process so the Pester version cannot
  collide with whatever the caller already has loaded. Requires Pester 5 or later;
  the Pester 3.4 that ships with Windows cannot run these specs, and its absence is
  reported as a missing tool rather than as a pass. The suite has two layers: unit
  specs over the decision logic, and integration specs that run whole scripts end to
  end against stubbed back ends, including the Graph, Exchange and Active Directory
  scripts that cannot reach a live system from a build workstation. See
  [tests/README.md](tests/README.md). Live-machine integrations run in bounded child
  process trees; a timeout is reported as `NotRun`, never as a pass or a failed
  assertion.

Exit code 0 means the gates passed, 1 means a gate failed, 2 means a required tool
is missing. Analyzer warnings do not fail the run unless `-Strict` is used.
