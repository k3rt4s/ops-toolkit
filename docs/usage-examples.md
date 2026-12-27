# Usage Examples

Copy-paste command examples for every ops-toolkit script, with notes on what each one reads, writes, and refuses.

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
pwsh -NoProfile -Command "& '.\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1' -Target Defender,CredentialProtection,NetworkProtocol,ExploitMitigation,AuditLogging,RemoteAccess,LocalAccount,Firewall,WdacAudit,BitLocker,ServerServiceBaseline -FailOnDrift"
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
