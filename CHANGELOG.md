# Changelog

Notable changes to the ops-toolkit. Newest first.

This file starts on 2026-08-15. Earlier history is in the git log; the reorganization
that produced the current layout is described in the README under "What Changed".

## 2026-12-26

### Added: hardening checker target ServerServiceBaseline

- `Test-WindowsHardeningState.ps1 -Target ServerServiceBaseline` grades the baseline's apply-state JSON: a catalog
  service that is not installed is Compliant; one the baseline keeps on purpose (Print-Server or RDS-RD-Server role,
  domain controller, AVD session host, `-ExcludeService`, a dependent that stays enabled) is ReportOnly; one kept
  because a fact could not be read, and any skip text the checker does not recognise, is Unread. A workstation is a
  Precondition row (not applicable); an unread ProductType is Unread. The default `-Target` is unchanged.
- The evidence pack passes the new target, so CFG-01 grades 13 hardening targets.
- Fixed in `Set-WindowsServerServiceBaseline.ps1`: an unreadable dependent-service list read as "no dependents",
  because PowerShell swallows exceptions thrown by property getters even under strict mode, so a service other
  services need could be disabled. It now calls `get_DependentServices()`, whose failure surfaces, and skips the
  service as unread.
- Review: the model review called one critical, that `get_DependentServices()` returns a nested array. Disproved
  on a real service (LanmanWorkstation returns `ServiceController[]`, two iterations, matching `DependentServices`);
  pushed over it on Jon's decision with the override recorded. Its other findings were fixed.

### Added: Windows Server service baseline

- `scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1` disables, on Windows Server only, the
  system services Microsoft's "Guidance on disabling system services on Windows Server 2016 with Desktop Experience"
  lists as safe to disable (27 always, plus Print Spooler and Printer Extensions kept on print servers, Spooler also
  kept on domain controllers, and Windows Audio kept on RDS and AVD session hosts). Touch Keyboard is not in the
  catalog (the guidance says not to disable it with Desktop Experience) and per-user service templates are out of
  scope. ProductType 1 or unread refuses the run before any change; an unread role list or session host answer
  keeps the gated services. A service with a dependent that stays enabled, or one named by `-ExcludeService`, is
  skipped. The prior startup type is recorded with delayed start read from the `DelayedAutostart` registry value,
  because `Get-Service` reports delayed start as Automatic; `-Rollback` restores it and starts only services that
  were running. Same plan, state and rollback contract as the other hardening scripts.
- `modules\OpsToolkit.Hardening` gained `Get-OpsServerProductType` and `Get-OpsServerRole`, fixture-backed like the
  other host probes; existing function output is unchanged.
- Not verified: no Windows Server host was available. Run sheet section 10 lists what to confirm.

## 2026-12-24

### Added: four IT operations templates

- `docs\templates\outage-and-incident-log.md`, `certificate-tracker.md`, `end-user-change-notice.md` and
  `hardware-refresh-tracker.md` add a running outage log with severity scale and monthly review, a certificate
  inventory layout with alert thresholds and a no-secrets rule, an end-user change notice with reminder and day-of
  emails, and a hardware refresh program with policy, forecast and data wipe record. Placeholders only. Listed in
  `docs\templates\README.md`.

### Added: service logon account audit

- `scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1` reports every Win32 service with its
  logon account classified as LocalSystem, LocalService, NetworkService, VirtualAccount, ManagedServiceAccount,
  DomainAccount, LocalAccount or Unknown, flags domain and local accounts as named, and parses recovery actions from
  the `FailureActions` registry value. Only the executable is reported, never its arguments. `-NamedAccountOnly` and
  `-ComputerName`; a host that cannot be read or returns no services is NotRun. Read-only.
- Verified: a local unelevated run read 333 services, matching `Win32_Service`. Not verified: a real remote host.
  The optional gMSA-candidate flag from the backlog text is not built.

### Added: IIS log retention

- `scripts\iis\Invoke-IisLogRetention.ps1` deletes IIS W3C, FTP and HTTPERR `.log` files last written before a
  required `-RetentionDays` (1 to 3650), locally or on `-ComputerName`. Site log directories come from IIS
  configuration (site, then siteDefaults, then the stock path); `-LogDirectory` covers hosts whose configuration
  cannot be read. Drive roots, system directories and reparse points are refused, every file is rechecked at
  deletion, and nothing recurses or removes a directory. A host where no `-LogDirectory` value resolves is NotRun. `-WhatIf` and one confirmation per log directory; plan,
  state, directories, hosts and reclaimed-by-site reports. Deletion cannot be undone and there is no rollback.
- Not verified: no real IIS host was available. Discovery ran only against `FakeWebAdministration` (which gained
  log directory and site id reads), and the HTTPERR folder is derived as `<ErrorLoggingDir>\HTTPERR`.

### Changed: ComputerName split-contract count

- The evidence-pack test that pins the number of scripts declaring `[string[]]$ComputerName` moves from 10 to 12.

## 2026-12-23

- New `docs/templates/`: change cutover runbook (doubles as the change request), incident postmortem, unplanned interruption notice, and server build standard, written fresh as generic IT operations templates and indexed in `docs/README.md`.

## 2026-11-18

### Changed: thunderbird dependency bump

- `pandas` 3.0.6 to 3.1.1 and `pyarrow` 25.0.1 to 26.0.1 in `scripts\email\thunderbird\requirements.txt` (Dependabot
  PR #2, merge `620ee5c`). The only pandas or pyarrow call is `DataFrame.to_parquet` in `export_emails_to_parquet.py`.
  Verified before merge: an export of 65 synthetic .eml files (sparse and non-ASCII headers, attachments, a bad date,
  empty and garbage files, a three-part batch split) gave byte-identical Parquet content and schema on both pin sets.
  Release notes read after merge (pandas 3.1.0 and 3.1.1, Arrow 26.0.0): no change touches `to_parquet` on a frame of
  str, bool and int64 columns. The new floors are Python 3.11 (pyarrow), NumPy 2.0.2 (pandas) and NumPy 2.0 (pyarrow);
  the venv has Python 3.13.5 and NumPy 2.5.3. pandas 3.1.0 also fixes `to_parquet` opening a local path twice, which
  could truncate output to 0 bytes on some filesystems (GH 65810).

## 2026-11-17

### Added: Windows startup-load and freeze evaluation runbook

`docs/windows-startup-freeze-runbook.md` is a paste-ready run prompt for an AI coding session on a Windows 11 laptop that
freezes or crawls after startup. It carries the method (event-log freeze history, every startup surface, power settings,
driver ages, external-drive roles, the developer's own scheduled tasks), the trim decisions already taken on the first
run on 2026-11-16, the PowerShell 5.1 and registry pitfalls that run hit, the shape of the user-scope and elevated fix
scripts with per-value backups, and the post-reboot verification commands.

## 2026-11-09

### Changed: dependency bump and backlog trim

- `blake3` 1.0.9 to 1.0.11 in `scripts\it-operations\utilities\requirements.txt` (Dependabot PR #1). Verified before
  merge on a venv rebuilt from both pinned files: the BLAKE3 test vector for `abc` matched, and `compare_folders.py`
  and `export_emails_to_parquet.py` ran clean on synthetic input.
- Five debt items scored 0.1 to 0.2 moved from FUTURE_FEATURES.md to `BOARD_DEFERRED_2026.md` beside the board:
  split-list-outputs, file-comma-validateset, validation-outputdir-empty-message, hard-read-followups and
  hard-nested-shouldprocess. The seven security items stay in the scored index.

## 2026-11-06

### Added: the VDI run sheet

`scripts\it-operations\windows-hardening\VDI_RUN_SHEET.md` lists every behaviour the suite verified only against
the fake system modules, section by section, with the command that confirms each one on a VDI or test machine and an
empty result column. It covers cmdlet output shapes, registry value types, SID handling, the BitLocker escrow failure
path, the per-change prompt and the unelevated `-WhatIf` preview. It has not been run on a real host yet.

### Changed: a live hardening run prompts per change, and an unelevated -WhatIf previews what it could read

Every `Invoke-PlanItem` in the fourteen plan-based scripts (thirteen hardening scripts and
`Set-WorkstationPerformance.ps1`) now declares its script's `ConfirmImpact = 'High'`. Before, it took the default,
Medium, so its `ShouldProcess` never prompted. A live run now asks once per change unless `-Confirm:$false` is passed;
`-WhatIf` is unchanged. Under `-WhatIf` only, an unelevated item that needs admin goes through `ShouldProcess` and
returns `Previewed` when its current value was read, or `Skipped: requires elevation (not read)` when it was not. A
live unelevated run still returns `Skipped: requires elevation` and changes nothing. `Test-WindowsHardeningState.ps1`
already maps `Previewed` to Drifted and any other `Skipped:` to Unread, so no verdict changed. Unelevated
`Get-MpPreference` hides exclusions, so `Set-WorkstationPerformance.ps1` now reports them as unknown, where it
previously reported none. New tests: `HardeningPlanItem.Contract` (AST: each `Invoke-PlanItem` matches its script),
`HardeningConfirmPrompt` (a `-NonInteractive` live run without `-Confirm:$false` changes nothing) and
`HardeningUnelevatedWhatIf` (three scripts).

### Added: organisation settings, off-host event forwarding and BitLocker key escrow

`Get-OpsOrgSettings` (`modules\OpsToolkit.Hardening`) reads `%ProgramData%\OpsToolkit\settings.json`. It never throws:
a missing file is NotConfigured, and a bad file or section is Invalid with a reason. With a WEF destination,
`Set-WindowsAuditLogging.ps1` plans the EventForwarding SubscriptionManager value and NETWORK SERVICE membership of
Event Log Readers, both with rollback. It reports an Azure Monitor Agent or Share destination and WinRM state but does
not build them. `Enable-BitLockerOsVolume.ps1` takes its key destination from `-RecoveryKeyDirectory`, then the
settings Folder, Entra ID or Active Directory. It refuses before any change when none is usable, and it escrows every
new recovery password protector before `Enable-BitLocker`. A failed escrow removes the protector and stops with
BitLocker not enabled.

### Fixed: the test fakes follow the cmdlets they stand in for

Every mutating fake declares `SupportsShouldProcess` only where the real cmdlet does and records only inside
`ShouldProcess`; every recorder writes with `-WhatIf:$false`. Read fakes honour their filters (`-Name`, `-Group`,
`-SID`, wildcards). `FakeSystemModules.Contract.Tests.ps1` checks the recorder rule across every fake module.

## 2026-11-04

### Added: host context for VDI and joined machines, session-host safety gates and NTLM auditing

New module `modules\OpsToolkit.Hardening`: `Get-OpsHostContext` returns the join type, AVD session host, MDM and VM
facts from `dsregcmd /status`, the RD agent key and service, the Enrollments key and `Win32_ComputerSystem`. A failed
probe leaves its field null and listed in Unread. On a session host, or when that answer is unread, the scripts skip
anything that would cut off other users: Remote Desktop stays on, the inbound firewall rule controls are skipped, and
Administrator Protection and outgoing NTLM denial are not written. NTLM auditing is on by default, with denial of
outgoing NTLM behind `-RestrictOutgoingNtlm`. A domain, hybrid or MDM host gets a note that policy may override local
writes.

## 2026-11-03

### Added: an LSA protection preflight in Set-WindowsCredentialProtection.ps1

Before LSA protection is planned, the script lists every LSA authentication, security and notification package and
Winsock name-space provider DLL that is not validly signed by Microsoft (ThirdParty, Unsigned, InvalidSignature), or
whose file or signature cannot be read (Unread, never safe). It writes `credential-protection-lsa-preflight-*.csv`
and `.json`. The preflight is a report only and does not block the change.

### Added: a reviewed WDAC enforce path, a BitLocker startup PIN, four ASR rules and opt-in WPAD off

`Set-WdacEnforcedPolicy.ps1` is a separate, reviewed path from the audit-only WDAC policy to an enforced one.
`-Mode BuildAllowRules` builds a supplemental allow-rules XML from the Code Integrity audit events into the report
directory and deploys nothing. `-Mode Enforce` takes the operator-reviewed XML. It refuses unless the toolkit audit
base is active, not already enforced, and carries options 9, 10 and 17. It deploys the supplemental, then redeploys
the base with option 3 removed under the same ID. `-Rollback` restores audit mode and removes that supplemental. It
validates the whole rollback file first and consumes it only after a clean run. `Set-WdacAuditPolicy.ps1` now carries
options 9, 10 and 17 and still has no enforce switch. The enforce path is tested against fakes only and has never run
on a real machine. A wrong enforced policy can stop a machine starting normally, so test it in a disposable VM first.

`Enable-BitLockerOsVolume.ps1` gains an opt-in TPM plus startup PIN protector: `-UseTpmAndPin` with a SecureString
`-StartupPin`, numeric, 6 to 20 digits. The PIN is never logged or written to any report, plan, state or rollback
file. The FVE startup-authentication policy values are planned as rows, and their prior values go into the rollback
file. They are undone if the enable fails and restored on rollback. The PIN is refused on a virtual machine, or where
the model cannot be read, because nobody can type a pre-boot PIN on a VDI guest. A volume in DecryptionInProgress or
DecryptionPaused now stops the run with no changes. The FVE value codes come from the Learn reference and are
unverified on a live machine.

`Set-WindowsDefenderHardening.ps1` plans 18 ASR rules, up from 14. The new four are Adobe Reader child processes,
Win32 API calls from Office macros, rebooting in Safe Mode, and copied or impersonated system tools. The last reaches
Block only when named in `-AsrRuleId`, because Microsoft documents heuristic false positives. The Exchange-only
Webshell rule stays out. `Set-WindowsNetworkProtocolHardening.ps1` gains an opt-in, rollback-aware `-DisableWpad`,
which turns off WinHTTP WPAD discovery only. `Set-WindowsLocalAccountPolicy.ps1` help names the documented
Administrator Protection route, the Policy CSP or GPO, and the cases where Microsoft says not to enable it, including
Azure Virtual Desktop session hosts. Its registry value is undocumented, so no script writes it.

### Fixed: unclassifiable checker rows count as unread, and the evidence pack grades every hardening target

`Test-WindowsHardeningState.ps1` counts a local legacy-plan row it cannot classify (Skipped, a service, Missing, an
unknown action) as Unread instead of folding it into a pass, and compares scheduled-task rows. `-Target` splits a
comma-joined value. `Export-SecurityControlEvidencePack.ps1` grades CFG-01 from the checker's `UnreadCount` and `Passed`
through `Get-OpsHardeningControlStatus`, and passes all twelve targets. New tests prove `Set-WindowsDefenderHardening.ps1`
and `Set-WdacAuditPolicy.ps1` restore `$WhatIfPreference` after loading their modules. Two of them run unelevated and
fail without the restore.

## 2026-11-02

### Fixed: privacy hardening carries on past a refused setting, and exploit mitigation no longer reports unstored values as applied

`Set-Windows11PrivacyHardening.ps1` used to stop at the first registry value Windows refused to write, leaving the
rest of the plan unrun and no state file. Each item now runs on its own: a refused item is recorded as Failed with
the error message, the remaining items still run, the state list is always written, and the summary reports a
FailedCount and lists the failed items separately. Refused items are not reported as disabled or restored.

`Set-WindowsExploitMitigation.ps1` trusted `Set-ProcessMitigation` to have stored what it was given, but on some
machines it returns without error for system DEP and SEHOP and they still read NOTSET. The script now reads each
mitigation back after setting it and reports Applied only if it holds the desired state; otherwise the item is
Failed ("not stored by Set-ProcessMitigation") and is left out of the rollback record. The help notes that system
DEP can depend on the boot configuration nx setting, which the script does not change.

### Fixed: Set-WindowsCredentialProtection no longer applies Credential Guard on unlicensed editions or requires Secure Boot where it is off

`-EnableCredentialGuard` now reads the Windows edition and applies the Credential Guard items only on Enterprise and
Education editions (including their N and LTSC variants). On any other edition, Windows 11 Pro included, the items
end Skipped with a reason naming the edition and the licensing requirement, and an edition that cannot be read ends
Failed rather than passing; the summary lists each reason. Previously the setting was written anyway and Credential
Guard failed to start after the restart. `RequirePlatformSecurityFeatures`, written by `-EnableCredentialGuard` and
`-EnableMemoryIntegrity`, is now written only when Secure Boot is confirmed on; where it is off, unsupported or
unreadable that single item is Skipped with the reason, because requiring Secure Boot there would likely stop
virtualization-based security and memory integrity at the next boot, and the other VBS and memory integrity items
plan as before.

### Fixed: Defender hardening preview read nothing, and the state checker over-reported BitLocker and Credential Guard

`Set-WindowsDefenderHardening.ps1` now loads the Defender module with the -WhatIf preference cleared for the load,
before its first read. Previously a -WhatIf run auto-loaded the module with its alias creation suppressed, every
Defender value read as unknown, and nothing was planned, which also left `Test-WindowsHardeningState.ps1` (which
runs the script with -WhatIf) with no verdict for the Defender target. A module that cannot be imported is now named
in the report-only row.

`Test-WindowsHardeningState.ps1` scores the OS volume Compliant only when it is fully encrypted and protection is
On. A volume with protection suspended, or still encrypting or decrypting, is Drifted with a reason naming what is
missing, and a status it cannot read stays Unread. The CredentialProtection target now also reads
Win32_DeviceGuard: Credential Guard that is configured but not running is Drifted rather than passing, running is
Compliant, and an unreadable source is Unread. A machine with Credential Guard neither configured nor running is
reported but not counted as drift, since it is opt-in and not required by the baseline. The new
`-DeviceGuardSnapshotPath` parameter reads those lists from a JSON file for tests and offline review.

### Fixed: network protocol hardening works under PowerShell 7, and the Schannel baseline keeps TLS 1.3

`Set-WindowsNetworkProtocolHardening.ps1` now works under PowerShell 7. It reads and changes optional features
through dism.exe, with timeouts that stop a hung call, instead of the DISM cmdlets, which fail there. A feature
missing from the Windows build counts as compliant, and output it cannot read is reported as unread rather than
guessed. New `-DismPath`, `-DismTimeoutSeconds`, `-DismChangeTimeoutSeconds` and `-FeatureProvider` (Auto, Dism or
Cmdlet) parameters control the route.

`Set-WindowsSchannelTlsHardening.ps1` no longer turns TLS 1.3 off. The TLS 1.3 cipher suites lead the list, WinHTTP
and user default protocols are TLS 1.2 plus 1.3, and a disabled TLS 1.3 setting is planned back to enabled. The
baseline is now named "TLS 1.2 minimum"; the old Tls12Only name still works.

### Added: Remove-WindowsProvisionedBloatwareApps.ps1 -ExcludePackage

`-ExcludePackage` keeps named packages (wildcards allowed), reported as Skipped with the reason "excluded by
operator" and counted in the summary. Provisioned packages are now listed and removed through dism.exe with
timeouts.

### Fixed: automatically encrypted OS volume had no recovery key backup, and the WDAC preview always failed its ConfigCI check

`Enable-BitLockerOsVolume.ps1` treated a volume that Windows automatic device encryption had already encrypted as
plain NoChange, so its recovery password stayed only on the machine. When the volume is FullyEncrypted,
EncryptionInProgress or EncryptionPaused and has a recovery password protector, the script now plans a
BackupRecoveryProtector row for each one and, on a live elevated run, saves it to the operator's key directory
under the same rules as the key it writes on an enable (off the OS volume, write probe, read-back, never in a report
or log). It adds no second protector, and a live run that is not elevated fails instead of exiting 0 with the
password still unsaved. A protected volume with no recovery password protector gets a report-only note instead of a
silent no-change. The summary reports the volume and protection status, and the help notes that Secure Boot can
read False in Setup Mode with no Platform Key.

`Set-WdacAuditPolicy.ps1` tested for the ConfigCI cmdlets without importing the module, and the Windows PowerShell
compatibility layer's automatic load fails under -WhatIf, so every preview reported ConfigCI missing. The script now
imports it explicitly with the preference cleared at script scope, because a function-local copy does not reach the
module. Its failure text and help now name PowerShell 7.4 or later with the compatibility layer instead of Windows
PowerShell 5.1. It also takes a `-CiToolPath`, so its tests run against a stand-in CiTool and never touch the
machine's code integrity policies.

### Fixed: WDAC audit policy apply failed with "The property 'CipPath' cannot be found"

`Set-WdacAuditPolicy.ps1` built the `.cip` but never deployed it. The real
`Set-CIPolicyIdInfo -ResetPolicyID` writes `PolicyID = {guid}` to the pipeline, and
`Initialize-AuditPolicyArtifact` returned that string along with the artifact, so the artifact
became an array and every `.CipPath` read failed under strict mode. The script now discards the
output of `Set-CIPolicyIdInfo` and both `Set-RuleOption` calls. The test fake for
`Set-CIPolicyIdInfo` now emits the same string as the real cmdlet, and
`tests\Integration.StateChanging.HardeningBitLockerWdac.Tests.ps1` checks that both the preview
and the executing run return one policy artifact.

## 2026-11-01

### Changed: Store app background access and device sync are opt-in in the privacy hardening

`Set-Windows11PrivacyHardening.ps1` no longer force-denies `LetAppsRunInBackground` and
`LetAppsSyncWithDevices` under `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy` by
default. Denying every Store app background access and device sync can stop syncing Store apps,
such as iCloud for Windows, from finishing setup. Pass `-DenyStoreAppBackgroundAccess` to plan
both as before. `-Rollback` still plans the removal of both, with or without the switch, so a
machine hardened by an earlier version gets them back to not configured.
`tests\Set-Windows11PrivacyHardening.Tests.ps1` covers the default, the switch and the rollback.

### Removed: workstation setup scripts

`scripts\it-operations\workstation-setup\` (`Install-WorkstationBootstrap.ps1`,
`Export-ICloudDiagnostic.ps1` and its README) and `tests\Install-WorkstationBootstrap.Tests.ps1`
left this repo on the developer's decision to keep the workstation bootstrap private. They were
also removed from every earlier commit, so commit IDs from 2026-10-20 onward changed; a clone
made before 2026-11-01 needs `git fetch` and `git reset --hard origin/master` instead of a pull.
The hardening scripts are unchanged and still run on their own.

### Changed: hardening rollback validates its file and walks back one run at a time

The eight remaining state-changing scripts in `scripts\it-operations\windows-hardening\`
(Defender, network protocols, exploit mitigation, audit logging, remote access, local accounts,
WDAC and BitLocker) now follow the rollback contract the credential and firewall scripts
piloted:

- `-Rollback` refuses the whole rollback file, before any plan or change and also under
  `-WhatIf`, when an entry names a control the script does not change or a value outside that
  control's range. The bounds come from the same tables the forward plan uses.
- The newest file is chosen by name, not by `LastWriteTime`.
- After an executing rollback where every item was reverted or needed no change, the file is
  renamed `.consumed-<timestamp>.json`, so the next `-Rollback` undoes the run before it.
  Summaries gain `RollbackSourcePath`, `RollbackConsumedPath` and `RollbackNote`.
- Exploit mitigation: a `NOTSET` prior is left as it is and no longer blocks consuming the file.
- Audit logging: the file is validated before the auditpol backup is taken, and the backup it
  names must sit beside it, match the expected name, and be at most 1 MB of subcategory rows and
  the four audit option rows auditpol writes. A transcript directory restored from the file must
  be `absent` or a local drive path, never a UNC share.
- WDAC: when the active policy list cannot be read, the removal is refused and the file is kept.
- BitLocker: the rollback file no longer records the recovery key path, and rollback turns off
  only the OS volume this script turned on.

The elevated halves of these tests still have not run on a real machine.

### Fixed: workstation-setup README phase table

The phase table in `scripts\it-operations\workstation-setup\README.md` now matches
`Install-WorkstationBootstrap.ps1`: there is no developer-mode step, environment variables are
set in phase 5, and phase 7 is the WSL update for the AiContainers group.

## 2026-10-31

### Fixed: two runs in the same second shared one run directory

`Resolve-OpsRunDirectory` in `modules\OpsToolkit.Reporting` named a run folder to the second
and created it with `New-Item -Force`, which returns an existing folder instead of failing.
Two runs of the same script and prefix that started in the same second wrote into one folder,
the later run's plan, state and summary overwriting the earlier one's. It now never reuses a
folder: a later same-second run gets `<prefix>-yyyyMMdd_HHmmss_2`, then `_3`, and so on.
`Get-OpsRunDirectory`, which `Compare-OpsToolkitRun.ps1` uses to find the current and previous
runs, parses the suffix into a new `Sequence` property and sorts on the timestamp and then the
sequence. Found when `tests\Integration.StateChanging.Entra.Tests.ps1` failed on master
(three containment runs with one report name, started within a second); two new tests in
`tests\OpsToolkit.Reporting.Tests.ps1` fail without the fix.

## 2026-10-29

### Added: standalone Windows 11 hardening scripts

Eleven new scripts under `scripts\it-operations\windows-hardening\` harden a Windows 11 machine
that is not joined to a domain: ten change state and one, `Export-WdacAuditEvent.ps1`, only
reads. Every state-changing one takes a required `-ReportDirectory`,
writes a plan and a state file, applies only from an elevated shell, records each prior value
in a rollback JSON that `-Rollback` replays, and reports a setting it cannot read as skipped,
never as compliant. None of them has been run elevated against a real machine yet; the
elevated halves of their tests are skipped on an unelevated runner.

- `Set-WindowsDefenderHardening.ps1`: fourteen attack surface reduction rules, Controlled
  Folder Access and network protection, all in audit mode by default; PUA, cloud protection
  and sample submission. A forward run never lowers a stronger setting, and exclusions are
  never touched. Allowed applications are added before the Controlled Folder Access mode
  changes, so an interrupted run never leaves block mode on without them.
- `Set-WindowsCredentialProtection.ps1`: LSA protection without a UEFI lock, WDigest caching
  off, NTLMv2 only and no LM hash. Credential Guard, memory integrity, the UEFI lock and DMA
  protection are opt-in.
- `Set-WindowsNetworkProtocolHardening.ps1`: SMBv1 and PowerShell 2.0 off, SMB signing
  required, LLMNR and NetBIOS over TCP/IP off, opt-in mDNS off.
- `Set-WindowsExploitMitigation.ps1`: system-wide DEP, ASLR, SEHOP and CFG after exporting the
  current configuration; opt-in mandatory ASLR and Office internet-macro blocking.
- `Set-WindowsAuditLogging.ps1`: script-block and module logging, process command lines,
  fourteen advanced audit subcategories by GUID, and larger logs, after an auditpol backup.
- `Set-WindowsRemoteAccessPosture.ps1` and `Set-WindowsLocalAccountPolicy.ps1`: Remote Desktop
  NLA and TLS, Remote Assistance off, lockout, Guest off and UAC on the secure desktop, with
  the disruptive changes opt-in and refused when they would lock the operator out.
- `Set-WindowsFirewallBaseline.ps1`: all three profiles pinned on with inbound blocked and
  dropped packets logged, after a netsh export, with opt-in inbound rule cleanup.
- `Set-WdacAuditPolicy.ps1` and `Export-WdacAuditEvent.ps1`: an audit-only WDAC base policy
  from a Microsoft example, with no enforce switch, and a report of what it would have blocked.
  The audit and unsigned-policy rule options (3 and 6) are forced on, since the policy is
  deployed unsigned.
- `Enable-BitLockerOsVolume.ps1`: TPM, XTS-AES 256, used space only. The recovery password
  goes to an operator-named folder off the system drive and is read back before encryption
  starts; it never appears in a report or log. A substituted or mapped drive is followed to
  its target, a UNC path back to this computer is refused, and a drive it cannot look up is
  refused rather than passed; a UNC path to this machine's own LAN address or a DNS alias is
  not yet detected. A live run from an unelevated shell fails and exits non-zero instead of
  skipping.

`Install-WorkstationBootstrap.ps1` phase 8 previews all fifteen state-changing hardening scripts, the five that
were already there and the ten new ones, with `-WhatIf` and prints their apply commands. The BitLocker preview needs the new
`-BitLockerRecoveryKeyDirectory`; without it BitLocker is `Skipped` and its apply command
carries a placeholder. A phase 8 test checks every listed script exists and the skip.

`Test-WindowsHardeningState.ps1` verifies the ten new targets by name (`-Target Defender,
Firewall,BitLocker` and so on). It runs each new script with `-WhatIf` and maps its apply-state
results; BitLocker is read with `Get-BitLockerVolume` and never touches a key protector. An
item it cannot read is `Unread`, and an unread or remotely unchecked item now keeps `Passed`
false, so `-FailOnDrift` exits 1 on it; this also applies to the services and scheduled tasks a
remote `Privacy` run cannot read, which used to pass. Neither counts toward `ItemsChecked`. The default is still `SchannelTls` and
`Privacy`, because the evidence pack runs the checker with no `-Target` and does not yet read
`UnreadCount`. A run of the new targets leaves the scripts' own restore points (exploit
protection XML, auditpol CSV, firewall export) in its run folder.

### Fixed: test recorders passed under -WhatIf whether or not a script was gated

- Stub recorders injected into a script's runspace inherited the caller's `-WhatIf`, so the
  `Add-Content` behind each recorder was itself skipped and a "no mutation under -WhatIf"
  assertion could not fail. The recorders now pass `-WhatIf:$false`, and
  `tests\TestHelpers.MutationRecorder.Tests.ps1` proves an ungated write is caught. The live
  recorder exposed one stub that recorded a read (`pip cache dir`), now answered unrecorded.
- `Set-WorkstationLockPosture.ps1`, `Set-BrowserCredentialPosture.ps1` and
  `Set-WorkstationPerformance.ps1` picked the newest `<prefix>-rollback-*.json`, which after a
  `-Rollback` preview was the rollback plan file itself, so the next rollback failed. Each now
  matches only the exact `<prefix>-rollback-<yyyyMMdd_HHmmss>.json` name.

## 2026-10-22

### Fixed: privacy and Schannel hardening wiped existing registry keys

- `Set-Windows11PrivacyHardening.ps1` and `Set-WindowsSchannelTlsHardening.ps1` called
  `New-Item -Force` before every registry write. On a key that already exists, that deletes
  and recreates it, so each write wiped every other value and subkey in the key, and a later
  write to the same key wiped the earlier one. A live privacy rollback emptied
  `ContentDeliveryManager` (55 subkeys) and `Search`, and a TLS apply would have done the same
  to `Internet Settings`, `WinHttp` and the .NET Framework version keys. Both now create the
  key only when it is missing, as `Set-BrowserCredentialPosture.ps1` and
  `Set-WorkstationLockPosture.ps1` already did. Anyone who ran either script for real before
  this fix should restore the affected keys from the run's `*-registry-backup-*` folder where
  a `.reg` file exists for them. Keys whose names hold a space, and every key of a run whose
  report directory held a space, were never backed up (next entry), and the scripts applied
  their changes anyway.

### Fixed: child processes and registry backups failed on paths with spaces

- `Start-Process -ArgumentList` joins its elements with bare spaces on Windows PowerShell 5.1
  and PowerShell 7 alike, so an unquoted element holding a space splits in two. Fixed in:
  - `Set-Windows11PrivacyHardening.ps1` and `Set-WindowsSchannelTlsHardening.ps1`, whose
    `reg.exe export` backups failed for a key name with a space (`Windows Search`, `Windows
    Feeds`, `Internet Settings`) and for every key when the report directory held one.
  - `Test-WindowsHardeningState.ps1`, which built no plans when its output directory held a
    space.
  - `Export-SecurityControlEvidencePack.ps1`, where every collector failed or misparsed its
    arguments under an output directory with a space; it now quotes any argument holding
    whitespace, including those its callers pass through.
  - `Export-WindowsUpdateHealth.ps1`, whose history probe reported zero records, with no
    error, when the temp folder held a space (a profile name with a space).

## 2026-10-21

### Added: Export-ICloudDiagnostic.ps1

- `Export-ICloudDiagnostic.ps1` (removed 2026-11-01) gathers, read-only, the
  iCloud package and its runtimes, Apple services, the Cloud Files filter driver, Store-app
  policies, Schannel and .NET TLS settings, clock, Apple endpoint reachability, event log errors
  and the newest iCloud log lines into one text report, saved to Proton Drive when found.

### Fixed: workstation bootstrap first-run failures

- Phase 5 no longer throws under strict mode on an empty settings object; winget hash
  mismatches add a manual step; the NuGet provider install runs only on Windows PowerShell
  and never fails the phase; phase 6 adopts a non-empty workspace folder instead of skipping
  it and explains the gh device code; `Set-WorkstationLockPosture.ps1` previews without
  throwing on absent registry values.

## 2026-10-20

### Added: Install-WorkstationBootstrap.ps1

- `Install-WorkstationBootstrap.ps1` (removed 2026-11-01) builds a fresh
  Windows 11 workstation from Windows PowerShell and winget alone: packages in three groups
  (Core, Comms, AiContainers), Git identity, VS Code extensions and a non-overwriting settings
  merge, PowerShell modules, profile block, user environment variables, and gh-based workspace
  clones. Nine resumable phases, idempotent, `-WhatIf` throughout, Windows PowerShell 5.1
  compatible, no secrets or private repo names (the workspace repo is a parameter).
- Phase 8 runs the `windows-hardening` scripts in `-WhatIf` preview only and prints the
  apply commands; the bootstrap never applies hardening.
- `tests/Install-WorkstationBootstrap.Tests.ps1` pins parse, ASCII, unique package IDs and a
  no-change `-WhatIf` run.

## 2026-10-07

### Fixed: cloud incident-readiness grading (ir-ual-session, ir-responder-pim, ir-consent-rsc)

- `scripts/entra/Export-CloudIncidentReadiness.ps1` grades UAL ingestion `NotAssessed`
  when `Get-AdminAuditLogConfig` is served by a Security & Compliance or on-prem
  Exchange session instead of Exchange Online, so an IPPS-only operator no longer gets
  a false `NotMet`. The endpoint is read from the implicit-remoting session (legacy
  remote PowerShell, on-prem Exchange) or, for ExchangeOnlineManagement 3.x REST
  connections, from `Get-ConnectionInformation` (`ModuleName`, `IsEopSession`); the REST
  path was added at the 2026-10-30 landing review. The responder-role check now counts
  only permanent tenant-scope assignments as standing access (a PIM activation window
  and an administrative-unit scoped assignment do not count) and only
  `directoryScopeId` `/` eligibility toward tenant coverage. User consent is graded from
  `ManagePermissionGrantsForSelf.*` entries only, so Teams resource-specific consent
  entries stop turning Met into Partial. Fourteen Pester tests cover the three paths.
  Still unverified against a live tenant or a live Exchange connection.

### Fixed: laps-typo

- `Export-LocalAdminAndLapsPosture.ps1` reads `$postureProbe` at its declaration and
  both uses (was `$posturePropbe`).

Both were written on branch `feature/ops-toolkit-bugfixes` by the 2026-10-07 workspace
bug sweep, then rebased onto master and landed on 2026-10-30.

## 2026-10-02

### Added: Invoke-EntraUserContainment.ps1

- `scripts/entra/Invoke-EntraUserContainment.ps1` contains compromised Entra ID users.
  It exports inbox rules and forwarding through Exchange Online first (also under
  `-WhatIf`), then revokes sign-in sessions and disables the account, recording the
  prior state. An account that is already disabled is not touched; a synced user gets
  `RequiresOnPremises` with a pointer to Active Directory while sessions are still
  revoked. A missing user is `NotFound`, an unreadable one `NotAssessed`, and neither
  is written to.
- `-ResetPassword` is opt-in: the password is generated with RandomNumberGenerator,
  shown once on the console and kept out of every file, object and error message.
  `-ExportOnly` makes no write; `-Rollback` re-enables only accounts the recorded run
  disabled. Needs `User.Read.All`, `User.RevokeSessions.All` and
  `User.EnableDisableAccount.All`, plus `User-PasswordProfile.ReadWrite.All` only with
  `-ResetPassword`. Unverified against a live tenant.
- `tests/Integration.StateChanging.Entra.Tests.ps1` runs the WhatIf and execute pair
  against a stubbed Graph and a staged fake Exchange Online module.

### Changed: backlog scored

- Scored the backlog with `ai_development/docs/board-scoring.md`. `FUTURE_FEATURES.md`'s
  Scored index now carries five more open follow-ups beside `entra-contain`: `ir-consent-rsc`,
  `ir-responder-pim`, `ir-ual-session`, `split-list-outputs` and `laps-typo`. The review
  is in the data root as `board_review_2026-10-02.md`.

### Changed: Python requirements pinned, Dependabot added with a 7-day cooldown

- The two `requirements.txt` files now pin exact versions (ai_development secure-coding
  SC8): `scripts/email/thunderbird` takes `pandas==3.0.6`, `pyarrow==25.0.1`,
  `tqdm==4.70.1`; `scripts/it-operations/utilities` takes `blake3==1.0.9`,
  `tqdm==4.70.1`. Each is the newest release at least seven days old on 2026-10-02, so
  blake3 stays on 1.0.9 (1.0.10 shipped 2026-09-29). The 2026-10-01 dependency audit
  listed these five lines as unpinned and had no vulnerability findings for this repo.
- `export_emails_to_parquet.py` and `compare_folders.py` were smoke-run on synthetic
  input in a fresh `venvs\ops-toolkit` built from the pins. pandas 3 writes the text
  columns as its string dtype; the Parquet files read back with the same rows.
- `.github/dependabot.yml` runs weekly pip version updates for both folders, grouped
  into one pull request, with `cooldown: default-days: 7`. There is no github-actions
  entry because the repository has no workflows.

### Changed: IIS header preset gaps closed, posture sweep checks three more headers

- The preset Content-Security-Policy adds `form-action 'self'`; `form-action` does not
  fall back to `default-src`, so without it a page's forms could post anywhere.
- New switches on `Set-IisRecommendedSecurityHeaders.ps1`: `-CspReportUri` (an https://
  URL; adds `report-uri`, `report-to csp-endpoint` and a `Reporting-Endpoints` header),
  `-CoopAllowPopups` (`same-origin-allow-popups` for OAuth and payment popups), and
  `-RedirectHttpToHttps` (native HSTS redirect, requires `-UseNativeHsts`). All three
  conflict with `-Headers`. The `removeServerHeader` support note now says 1709, per
  Microsoft, and the help documents that a custom HSTS header is also sent on plain
  HTTP, where browsers ignore it (RFC 6797 8.1).
- `Test-ExternalSecurityPosture.ps1` adds three Low findings: X-XSS-Protection present
  and not `0`, Referrer-Policy missing or `unsafe-url`, and Permissions-Policy not set,
  with `XXssProtection`, `ReferrerPolicy` and `PermissionsPolicy` evidence columns. The
  X-Frame-Options finding is no longer raised when CSP `frame-ancestors` is `'none'` or
  `'self'` without a wildcard. The rules live in `Get-OpsWebHeaderHygieneFinding` in
  `OpsWebCommon.ps1` so they can be tested offline; `New-SecurityFindingsRiskContext.ps1`
  gains context for the three new findings.
- `docs/iis/security-headers.md` rewritten for a general audience: plain-language
  purpose and breakage per header, a safe rollout order, the web.config deployment
  caveat, what the headers do not cover, and links to OWASP, MDN, web.dev, Microsoft and
  RFC 6797.
- Tests: the IIS spec grows to 75 (14 fail against the previous scripts);
  `WebSecurityReview.Tests.ps1` grows to 40 (21 fail against the previous scripts).

## 2026-10-01

### Changed: IIS security header preset brought up to current OWASP guidance

- `scripts/iis/Set-IisRecommendedSecurityHeaders.ps1` preset now sends
  Content-Security-Policy (`default-src 'self'; object-src 'none'; base-uri 'self';
  frame-ancestors 'self'`), X-Content-Type-Options, X-Frame-Options `SAMEORIGIN`,
  Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy `same-origin`,
  Cross-Origin-Resource-Policy `same-site`, X-Permitted-Cross-Domain-Policies `none`,
  and Strict-Transport-Security `max-age=31536000` without `includeSubDomains`.
  `Pragma` and the site-wide `Cache-Control: no-cache, no-store` are gone from the default.
- New switches: `-CspReportOnly` (sends the policy as
  `Content-Security-Policy-Report-Only`), `-HstsIncludeSubDomains`, `-HstsMaxAgeSeconds`,
  `-UseNativeHsts` (the site `<hsts>` element on IIS 10 1709+, which sends HSTS on HTTPS
  only, and removes a custom STS header so it is not sent twice), `-IncludeNoStore`, and
  `-KeepServerHeader`. Conflicting combinations with `-Headers` throw before any read.
- Every run now removes the `Server` header through `requestFiltering`
  `removeServerHeader` (Windows Server or Windows 10 1709+); an older server is reported `NotRun` per site.
- All three header scripts reject a header name containing a single quote and a value
  containing control characters (CR/LF header injection), before importing
  WebAdministration.
- `docs/iis/security-headers.md` rewritten: what each header does and can break, the
  options, and the headers to stop sending (X-XSS-Protection, Feature-Policy, Pragma,
  Expect-CT, Public-Key-Pins). `scripts/web/README.md` updated to match.
- The fake WebAdministration module models `removeServerHeader` and the per-site `hsts`
  element; the IIS integration spec grows to 62 tests, 42 of which fail against the
  previous scripts.

## 2026-09-29

### Fixed: evidence-pack estate fan-out reached only the first target

- `Invoke-Collector` in `scripts/reporting/Export-SecurityControlEvidencePack.ps1`
  launched each collector with `Start-Process pwsh -File` and passed `-ComputerName`
  followed by one argument per target. Under `-File` every argument is a literal
  string, so the second target bound positionally to the collector's first parameter
  and a third failed the launch with "A positional parameter cannot be found". An
  estate-scoped pack covered one machine and reported the rest as failed collectors.
  It now passes one comma-joined value.
- `ConvertTo-OpsSplitList` is exported from `modules/OpsToolkit.Reporting`: it splits
  each value on commas, trims, and drops empties. It is behaviourally identical to the
  script-local copy in `scripts/entra/Export-CloudIncidentReadiness.ps1`, which stays
  where it is because `tests/Export-SecurityControlEvidencePack.Tests.ps1` lifts that
  function from the script's AST.
- All nine remote-capable collectors, plus the pack itself, split `-ComputerName`
  through that function immediately after importing `OpsToolkit.Reporting`, guarded on
  `$PSBoundParameters.ContainsKey('ComputerName')` so an unbound parameter keeps its
  own default. Nine rather than the seven the pack calls, because a scheduled task or
  any other `-File` launch hits the same bug.
- The pack's `-TargetListPath` lines go through the same splitter, so the scope the
  pack reports and the scope the collectors query cannot diverge. A list line holding
  a comma previously counted as one machine while two were collected, and
  `-ScopeExclusion` then refused to exclude the second. Blank-line and comment tests
  stay on the whole line, so a comment holding a comma is still a comment.
- Tests launch a real collector param block through `pwsh -File` with one, two and
  three targets and assert the bound count before the values; a failure-path probe
  asserts that a value splitting to nothing exits non-zero naming the parameter rather
  than falling back to a local-only run; and a guard test requires every script
  declaring `[string[]]$ComputerName` to carry the split after its import.

## 2026-09-25

### Added: cloud incident readiness collector and evidence-pack control IR-02

- `scripts/entra/Export-CloudIncidentReadiness.ps1` grades whether this tenant's
  logging, roles, and identity controls could support an incident investigation
  today: Unified Audit Log ingestion, Entra sign-in and audit log export, each named
  subscription's Activity Log export, destination workspace retention against
  target-days parameters, Microsoft Graph activity logs, responder role PIM
  eligibility versus standing access, break-glass account FIDO2 coverage, the
  user-consent setting and existing delegated OAuth grants, and Conditional Access
  coverage of the device code flow. Legacy authentication is already graded by
  `Export-EntraConditionalAccessBaseline.ps1` (IAM-01) and is not repeated. Azure
  reads use ARM REST through `Az.Accounts` with pinned api-versions. A check that
  could not be read is always NotAssessed, never folded into a pass, and an Azure
  session in a different tenant than the Graph session counts as no Azure session.
- `Export-SecurityControlEvidencePack.ps1` reports it as control IR-02, scoped to
  the Entra tenant, when `-IncludeEntra` is set. New optional `-AzureSubscriptionId`
  and `-BreakGlassUpn` pass through to the collector; `-AzureSubscriptionId` also
  passes `-ConnectAzure`. Without them the subscription and break-glass checks stay
  NotAssessed and existing `-IncludeEntra` runs are unchanged.
- List parameters reach the collector as one comma-joined value, which the collector
  splits. `pwsh -File` passes every argument as a literal string, so a second bare
  value after a list parameter would bind positionally to `-TenantId`.
- Stub-only verification: never run against a live tenant. See "Residual risk, not a
  backlog item" in `FUTURE_FEATURES.md`.

## 2026-09-24

### Changed: README names the board's location

- Added a `Board:` line naming `C:\Code_data\ops-toolkit\WORK_BOARD.md` as the
  board's location, per the workspace's project-board-location rule (public repo,
  board not committed). The board was already at the right location; only the
  README pointer was missing.

### Changed: THEORY.md unwrapped under the DOC-03 line ceiling

- THEORY.md was 63 lines against the 60-line R10 ceiling (already well under on
  characters). Unwrapped its hard-wrapped bullets onto single lines with no wording
  changed; now 27 lines, 4,010 chars. Review, evidence, and the whitespace-comparison
  no-invariant-lost check: `C:\Code_data\ops-toolkit\THEORY_PRUNE_REVIEW.md`.

## 2026-09-23

### Changed: web security review scripts

- `scripts/web` reworked around a shared `OpsWebCommon.ps1`, with the findings review,
  risk context, clickjacking, external posture and HSTS scripts updated to use it.
  `tests\WebSecurityReview.Tests.ps1` covers the set. `#Requires` now follows each
  script's help block so `Get-Help` parses it, and a false Windows PowerShell 5.1
  compatibility claim was removed from `New-SecurityFindingsRiskContext.ps1`.

### Fixed: evidence pack never ran the hardening collector

- `Export-SecurityControlEvidencePack.ps1` still pointed at
  `windows-hardening\Test-WindowsHardeningState.ps1` after that script moved under
  `it-operations`, so the collector always reported Missing and its script hash was
  empty. The path is corrected; every collector path now resolves.

### Fixed: upgrade readiness emitted an undocumented verdict

- `Test-Windows11UpgradeReadiness.ps1` reported low system-drive free space as `Warn`,
  outside its documented Pass/Fail/Review/Undetermined set. It now reports `Review`.
  The overall verdict is unchanged.

### Fixed: validator Test gate crashed and then reported a pass

- Failing tests' messages carried ANSI escapes from the pwsh processes they launch,
  which crashed Pester's NUnit XML export. The Test gate now sets `NO_COLOR` and plain
  output rendering for the Pester child, and treats a run with no readable results
  as a failure instead of a pass with zero tests checked.

### Changed: elevation-only assertions skip when unelevated

- The execute-mode assertions for `Invoke-DiskMaintenance`, Schannel TLS hardening,
  Windows 11 privacy hardening, browser credential posture, workstation performance
  and provisioned-app removal now report Skipped from an unelevated session instead
  of failing. Elevated runs assert exactly as before.

## 2026-09-08

### Changed: backlog cut to repo-fit work

- Removed `net-hygiene` and `mcp-tool-ladder` from the live scored index in
  `FUTURE_FEATURES.md` after review. The network hygiene item needs a time-series
  network event stream outside OpsToolkit's point-in-time reporting scope, and the
  MCP tool-ladder note belongs to framework or internal tooling material rather than
  this PowerShell operations toolkit.

### Fixed: drive inventory source-tree guard portability

- `Analyze-C.py` now derives the repository root from its own file location instead
  of hard-coding `C:\Code` when refusing to write generated inventory under the
  source tree, passes string paths to the optional not-indexed helper, and reports
  helper failures instead of swallowing them. If the repository root cannot be
  identified, the script refuses to run rather than risk writing under source. The
  required not-indexed helper must now be a trusted, existing `.ps1` file and its
  resolved path is printed before execution. `tests\RequiredPathParameters.Tests.ps1`
  covers the absence of this workstation-specific path in that script body.
- `Export-SecurityControlEvidencePack.ps1` now normalizes newlines in input-source
  table cells and escapes literal pipes before writing `summary.md`, so a source-read
  note cannot split a Markdown row without losing the pipe character.
- Management-plane-only scope exclusions now stay relaxed only when no explicit
  endpoint scope was supplied; an explicitly supplied but empty target list still
  rejects exclusions as out of scope. The reconciliation-gap test now reads its
  gap count through a local regex match instead of `$Matches`.
- The top-level README examples now include the required path arguments for the
  scripts whose workstation-specific defaults were removed.

## 2026-09-07

### Added: end-to-end ungraded reconciliation-gap coverage

- `tests\Integration.LocalCollectors.Tests.ps1` now covers an evidence pack whose
  coverage manifest finds a reconciliation gap while the Defender inventory is not
  one of the required reconciliation authorities, asserting that `EDR-01` remains
  `NotAssessed` while still showing the ungraded gap count and limitation.

### Changed: evidence-pack input hash explanation

- `Export-SecurityControlEvidencePack.ps1` now explains the one legitimate
  `SourceSHA256` versus `SHA256` difference for the coverage manifest input: the
  pack copy rewrites authority paths to pack-relative form after hashing the
  source so the manifest can be re-run from the pack root. The note is written
  to `input-sources.csv` and repeated in the new `summary.md` input sources
  table without changing either hash calculation.

### Fixed: scope exclusion on a management-plane-only evidence pack

- `Export-SecurityControlEvidencePack.ps1` no longer throws when a
  `-ScopeExclusion` names a target that is not in `-ComputerName` or
  `-TargetListPath`, provided the requested target list is empty and either
  `-DefenderDeviceInventoryPath` or `-CoverageManifestPath` was supplied. The
  exclusion is carried into the excluded-key set exactly as an endpoint
  exclusion is today, so the named machine is subtracted from the Defender and
  reconciled populations and still appears in `summary.md` under "Excluded
  endpoints" and in every endpoint control's scope fields. The throw remains
  for the case where no management-plane input was supplied at all, because
  there an exclusion really would invent scope.

### Fixed: test harness null ExitCode and missing return

- Cached the process handle immediately after `Start-Process` so `ExitCode` reads back
  after process exit, preventing spurious `Failed` status on runs that actually succeeded.
  Without caching, .NET can return null for ExitCode, and null is graded as Failed rather
  than Completed.
- Added missing `return` statement after `Set-ItResult -Skipped` in `Confirm-LiveScriptRun`,
  preventing execution from falling through to the Failed check below.
- Both changes in `tests/TestHelpers.psm1`. The harness verifies every integration test
  in the suite, so these fixes prevent false negatives that would mask real issues.
- Strict validation passes all eight gates with unchanged test count (465 tests).

### Fixed: bounded Windows Update health history reads

- `Export-WindowsUpdateHealth.ps1` now bounds the live `Get-HotFix` and Windows
  Update Agent COM history read in a child `pwsh` probe with
  `-HistoryTimeoutSeconds`, returning a degraded report with `Unmeasured`
  history signals instead of hanging forever when the update stack is busy.

## 2026-09-06

### Changed: hard-coded absolute path defaults replaced with required parameters

- Removed every hard-coded absolute-path default from the five state-changing scripts
  that carried one: `Set-WorkstationPerformance.ps1` (`-DefenderPathExclusion`,
  `-ReportDirectory`), `Set-BrowserCredentialPosture.ps1` (`-ReportDirectory`),
  `Set-WorkstationLockPosture.ps1` (`-ReportDirectory`), `Invoke-DiskSpaceReclaim.ps1`
  (`-ReportDirectory`), `Analyze-C.py` (`--output-dir`, plus a new required
  `--notindexed-script`), and `compare_folders.py` (`--output-dir`). Each is now a
  required parameter with no default: `[Parameter(Mandatory = $true)]` in PowerShell,
  `required=True` in argparse. This is a public MIT repository, so an unattended run
  with no arguments now refuses before changing anything, instead of writing into a
  data tree that does not exist on the operator's machine or, for
  `Set-WorkstationPerformance.ps1`, silently adding a Defender path exclusion nobody
  asked for.
- Updated the `Required syntax` header block in each of the five scripts and
  `scripts/it-operations/README.md`'s command examples to show the new mandatory
  arguments; `scripts/it-operations/README.md` no longer names an absolute workstation
  path.
- Added `tests/RequiredPathParameters.Tests.ps1`, asserting via `Get-Command` parameter
  metadata (never by running the script) that each named parameter is mandatory, and
  that a no-argument run through the existing `Invoke-ScriptUnderTest` harness
  (`-NonInteractive`, so a missing mandatory parameter fails immediately instead of
  prompting) makes no mutation.

### Changed: board and backlog scored

- Scored every live item on the work board and every unshipped feature in
  `FUTURE_FEATURES.md` under `ai_development/docs/board-scoring.md`, added a `Scored index`
  to the top of `FUTURE_FEATURES.md`, and saved the ranked review to
  `C:\Code_data\ops-toolkit\board_review_2026-09-06.md`. No code changed.

## 2026-09-01

### Added: browser credential-theft surface hardening

- Added `Set-BrowserCredentialPosture.ps1` under `it-operations\windows-hardening`, which
  reduces the surface an information stealer harvests from a browser in a single pass.
- Enforces, with a rollback record, the two browser policies that a local machine policy
  can pin: blocking the configured authenticator browser extensions in Chrome and Edge by
  default (via `ExtensionSettings`, merged into any existing policy), and pinning Chrome
  Application-Bound Encryption on (`ApplicationBoundEncryptionEnabled`).
- Blocks the well-known password-manager browser extensions only when the operator opts in
  with `-IncludePasswordManagerExtensions`; they are not a default because blocking one can
  push a user back to browser-saved passwords, a net loss on its own. `-ExtensionBlockId`
  still supplies any custom set on top of the default.
- Reports, without changing, the talk defenses that are not a single machine-policy value:
  Edge cookie protection, Device-Bound Session Credentials, SmartScreen state, and local
  administrator rights (deferring the full membership and LAPS view to the companion
  `Export-LocalAdminAndLapsPosture.ps1` rather than duplicating it).
- Mirrors the plan/apply/rollback and `ShouldProcess` structure of
  `Set-WorkstationLockPosture.ps1`: `-WhatIf` writes the plan and previews without
  touching the registry, and `-Rollback` restores every value a prior run changed.
- Made the registry read helper robust under `Set-StrictMode 3.0` for the common case of a
  browser policy key that exists with only some values set, which a bare property access
  would have thrown on.
- Added a paired `-WhatIf`/executing Pester block asserting the preview writes nothing and
  the executing run blocks the extensions and pins ABE; the state-changing Windows suite is
  now eleven scripts.

## 2026-08-31

### Fixed: bounded live-integration validation

- Moved every live-machine integration setup into a bounded child process and stopped
  the whole descendant tree when its limit expires, preventing blocked WMI or WUA
  calls from hanging the repository validation run indefinitely.
- Added an explicit `NotRun` result for timed-out setups. Pester assertions fed by an
  unavailable setup are skipped, and the validator reports their count separately
  from both executed checks and failures.
- Added regression coverage for completed child runs, timeout classification,
  descendant cleanup, and Pester XML failure-versus-NotRun parsing.
- Recorded the separate collector-level Windows Update hang as backlog work; no
  collector script was changed.

## 2026-08-30

### Added: evidence scope and traceability

- Extended `Export-SecurityControlEvidencePack.ps1` with per-control intended,
  attempted, observed, failed, and explicitly excluded populations; evidence-language
  conclusions; limitations; exact artifact paths; observation times; freshness; and
  SHA-256 hashes.
- Added an evidence manifest, operator-input inventory, and redacted run context with
  the assembly script hash and toolkit revision.
- Added optional Defender management-plane inventory and coverage-manifest inputs so
  estate endpoint protection is based on reconciled evidence instead of one local
  Defender reading. Unread required sources remain `NotAssessed`.
- Added synthetic decision tests and end-to-end bundle assertions for exclusions,
  provenance, artifact integrity, reconciliation, and non-conformity report language.
- Corrected the independent-review findings before closeout: population failures no
  longer mix endpoints with unread authorities, excluded endpoints are removed before
  EDR grading, freshness uses the oldest supporting artifact, and local-only evidence
  cannot produce an estate-wide `Met`.
- The pack now requires PowerShell 7, snapshots and hashes sanitized authority inputs,
  requires two readable required authorities including Defender for a clean EDR result,
  records input-driven collector scope accurately, and includes `summary.md` plus every
  nested collector summary in the evidence manifest.

## 2026-08-29

### Added: evidence-pack feasibility review

- Investigated the Certified Information Security assessment platform using anonymous
  synthetic NIST CSF 2.0 and ISO 27001 sessions and public documentation only.
- Recorded independent evidence gaps, candidate controls, report-language improvements,
  rejected directions, and a proposed evidence scope and traceability user story in
  `docs\certified-information-security-assessment-value-check.md`.
- No proprietary methodology, mapping, scoring model, question set, UI, or report
  format was copied or adapted.

## 2026-08-20

Ten new reclaim targets covering the developer caches and Docker layers that a manual
cleanup session actually recovered space from, an opt-in switch for the one temp folder
the cleanup script never reached, and the test stubs that let any of it be tested.

### Added: developer cache and Docker targets in `Invoke-DiskSpaceReclaim.ps1`

- **Seven cache targets.** `NpmCache`, `TorchCache`, `PreCommitCache`,
  `CodexRuntimeCache`, `NvidiaShaderCache`, `PlaywrightBrowsers`, and the existing
  `HuggingFaceCache` are now all reachable by name. Each honours the tool's own override
  variable (`npm_config_cache`, `TORCH_HOME`, `PRE_COMMIT_HOME`,
  `PLAYWRIGHT_BROWSERS_PATH`, `HF_HOME`) before falling back to the platform default, so
  a redirected cache is cleaned where it actually lives rather than reported as absent.
- **Three Docker targets.** `DockerStoppedContainers`, `DockerUnusedVolumes`, and
  `DockerOldImageTags`. The last keeps the newest `-KeepTagsPerRepository` tags per
  repository, default two: two keeps the shipped tag and the one before it, which is
  what a rollback needs, and one leaves nothing to roll back to.
- **Tag retention sorts on a parsed date, not on the printed string.** Docker prints
  `CreatedAt` as `2026-06-01 10:00:00 +0000 UTC`, which `[datetime]::TryParse` rejects
  outright over the trailing zone name, so a fallback to string order is chronological
  only while every row carries the same offset. The cost of being wrong is deleting the
  tag still in production rather than the one before it. A tag docker refuses to remove
  because a container still references it is now reported as `Partial` with a count,
  rather than counted as a removal.
- **`DockerVhdxCompact`, opt-in and elevated.** Pruning inside Docker frees space within
  the virtual disk without shrinking the file, so the host volume sees nothing back
  until the disk is compacted; on the machine this was built from, that was 4.76 GB the
  prunes alone did not return. It is never in the default target set, it runs last
  whatever order it was asked in so it compacts a disk the other targets have already
  emptied, and it proves the file is released with an exclusive open before handing it
  to `diskpart`, because `diskpart` reports success on a no-op.
- **Partial is counted apart from Reclaimed.** A path cache that still has bytes in it
  afterwards reports `Partial:` with the residue, and the summary carries its own
  `PartialTargets` count. A locked cache silently counted as cleared is how a disk that
  is still full gets signed off as cleaned.
- **The default target set is unchanged.** All ten are selected explicitly, so every
  existing caller and scheduled task does exactly what it did before.
- **`Get-CommandPath` no longer reports a resolved command as missing.** It returned
  `.Source`, which is empty for anything that is not an external file, so a command
  resolved as a function or an alias read as not installed.

### Added: `-IncludeWindowsTemp` in `Invoke-WindowsFileCleanup.ps1`

- `C:\Windows\Temp` is now reachable, opt-in and requiring elevation. It stays out of
  the default temp set because it is machine-wide and services write to it, and a
  default that quietly grew to include it would make every already-scheduled call of
  this script a different command than the reviewed one.

### Added: test stubs for the tool CLIs

- `pip`, `npm`, `docker`, `wsl`, `diskpart.exe`, and `Dism.exe` are stubbed in the
  shared Windows mutation stub set. Unstubbed, a test run purges this machine's real
  package caches, stops every WSL distro, and attaches a virtual disk. `docker` is not
  a pure recorder: the tag-retention logic decides what to remove from what `image ls`
  answers, so it replays a fixture, and a stub answering nothing would have made that
  logic look correct by removing nothing.
- `Get-Process`, `Start-Process`, and `Stop-Process` are deliberately not in the shared
  set, because other scripts use them legitimately; the one test that needs them stubs
  them itself.
- The new coverage runs every cache target against a redirected `USERPROFILE` and
  `LOCALAPPDATA` sandbox, and asserts no removal ever reached a real cache path. Every
  other assertion in that block would pass just as well while the run deleted the real
  caches on the machine.

### Changed: documentation caught up with the new targets

- The root README capability table, the README example, and the it-operations README
  all described the original five-target script. They now name the default set and the
  opt-in targets separately, because the distinction is the whole safety property here:
  a reader who believes the new targets are in the default set will schedule this
  script expecting it to compact a virtual disk unattended.
- The shipped user story for this script now carries acceptance criteria for tag
  retention, partial results, and the elevated compaction path, and lists
  `DockerVhdxCompact` among the targets that need elevation.

## 2026-08-17

Full script coverage, a validation gate that catches the suite changing the machine,
`-WhatIf` on the last two scripts that lacked it, and a new collector answering whether
the logging a hunt would need is switched on at all.

### Added: endpoint telemetry posture

- **`scripts\logging\Export-EndpointTelemetryPosture.ps1`.** Reports whether PowerShell
  script-block, module, and transcription logging are on, whether process creation
  events include the command line, which of nine audit subcategories are auditing,
  whether Sysmon is running and under which config, whether an event-forwarding
  subscription manager is configured, and the state of eleven security-relevant event
  channels.
- **Retention is measured, not inferred.** Each channel's retention comes from the
  oldest record still in it, not from its configured maximum size. On the development
  workstation that distinction is the whole finding: the Security log is capped at
  20 MB, sits at 100% of it, and holds six hours. A report reading configured size
  would have called that 20 MB of coverage.
- A channel below the required window is Insufficient only when it is full. One that is
  simply younger than the window is Building, so a machine built last week is not
  reported as misconfigured. Unknown fullness is treated as full, because assuming the
  generous case is how a rolling log gets reported as fine.
- Audit subcategories are matched by GUID rather than by display name. The names are
  localized, so a name match on a non-English Windows silently finds nothing and every
  subcategory reads as absent.
- Sysmon is found by service image path rather than by service name, because the name
  is chosen at install time.
- Sysmon and event forwarding are Conditional by default, so an estate that runs
  neither is not reported as having holes where they would be. `-RequireSysmon` and
  `-RequireEventForwarding` make their absence a finding.

### Added: two evidence pack controls

- **LOG-01 and LOG-02** in `Export-SecurityControlEvidencePack.ps1`, covering whether
  security-relevant activity is logged and whether it is retained long enough to
  investigate an incident found late. They are asked separately because they fail
  separately: a machine can be generating everything and keeping six hours of it. Any
  setting the collector could not read takes LOG-01 to NotAssessed outright rather
  than to a verdict drawn from the settings that were read.

### Added: Defender for Endpoint device inventory

- **`scripts\logging\Export-DefenderEndpointDeviceInventory.ps1`.** The device list with
  onboarding coverage and how long each agent has been silent. Separates a Silent agent
  from an Inactive machine, because ten days quiet is an agent that stopped talking on a
  machine that still exists and sixty days is a machine that has gone, and those need
  different actions.
- **A device with no last-contact time is Unmeasured, never Protected.** An unread
  contact time and a recent one are opposite facts that look identical in a count, which
  is how a silenced agent stays inside the managed device count for as long as anyone
  cares to look.
- **Every page is followed, or the run fails.** A collector that reads page one and
  stops writes a short inventory that reads as a complete one, and the reconciliation
  below would then report every machine on page two as a coverage gap. A page error and
  the page cap both throw before anything is written.
- The token and client secret are held as `SecureString`, exist in plain text on one
  line, and are asserted absent from every written report. A failed token request
  surfaces only its status line, because some error shapes echo the secret back.

### Added: coverage reconciliation

- **`scripts\reporting\Export-CoverageReconciliation.ps1`.** Reconciles any number of
  exported inventories against each other and reports which machines only some of them
  know about. Each authority is a CSV plus a key column, so any console that can export
  a device list is covered without a per-product integration.
- **An authority that could not be read is NotRead, not an authority that returned
  nothing.** Graded as Absent, every machine becomes a gap; skipped, every machine
  becomes covered. Both are confident and wrong and the input looks identical, so an
  unread authority instead sets every machine to NotAssessed against it and takes the
  run verdict to Undetermined.
- A gap found against the authorities that were read is still reported while another is
  unread, because it is true regardless of what the unread source would have said.
- Names are normalised before matching, so PC01 and pc01.contoso.com are one machine
  rather than two false gaps. An authority marked not required, such as a subnet scan,
  is reported without inventing a gap for every machine it does not contain.
- Fewer than two readable authorities fails the run. One source can only agree with
  itself, and the report it would write says every machine is covered.

### Fixed: a column check that read the wrong object

- The reconciliation script's key-column validation used
  `@($rows | Select-Object -First 1).PSObject.Properties.Name`, which reads the wrapping
  array's own members. Every column check failed, reporting `Length, Rank, SyncRoot` as
  the columns found in the CSV. This is the trap already recorded in `THEORY.md`, caught
  here by the tests before it shipped rather than after.

### Changed: test helper

- `Invoke-ScriptUnderTest` gained `-RawArgument`, whose values are emitted into the
  splat verbatim as expressions rather than quoted. A `SecureString` parameter has no
  literal form and could not otherwise be passed to a script under test.

### Coverage note on the telemetry collector

- The paths where a reading is null, meaning audit policy or the Security log could not
  be read, occur only in an unelevated session, and the validation suite is normally
  run elevated. They are therefore covered by unit specs over the grading functions
  rather than by the live run. If those paths were wrong the script would report a
  clean posture for a machine it never read, and no elevated run here would show it.

### Fixed: Sysmon detection matched too loosely

- `Export-EndpointTelemetryPosture.ps1` found the Sysmon service by matching `Sysmon`
  anywhere in the service image path, which also matches a service that merely lives in
  a directory with Sysmon in its name, such as a log viewer, and would report Sysmon as
  running on a machine where it is not installed. It now matches the executable,
  `Sysmon.exe` or `Sysmon64.exe`. Raised by `pre_push_review.py`.

### Added: the machine-state gate

- **`Invoke-RepoValidation.ps1` gained a `MachineState` gate.** It snapshots Defender
  exclusions, the scheduled tasks this repository's scripts name, printers, and drives
  before and after the test run, and fails on any difference. This exists because the
  suite once changed all of that while every test reported green, so noticing is no
  longer left to whoever remembers to look.
- The gate's own comparison is unit-tested against a synthetic added exclusion, a
  changed task state, several probes at once, and a probe that stops reporting. A drift
  detector never shown to detect drift is a green light nobody has checked.

### Added: full coverage

- **Coverage reached 48 of 48 scripts**, and the suite 381 tests. The last seven were
  the two below plus five read-only utilities, four of which are now run for real
  against the machine and asserted on invariants rather than on this machine's values.

### Fixed: the last two scripts with no dry run

- **`Send-AdSecurityEmailReport.ps1` sent mail with no way to rehearse it.** It now
  supports `-WhatIf`, still writes its reports on a preview run, and returns an
  `EmailResult` of NotRequested, Previewed, or Sent. `EmailSent` stays a boolean for
  anything already reading it and is true only when a message really went out.
- **`Invoke-DiskMaintenance.ps1` ran chkdsk, a cipher free-space wipe, a defrag, and a
  benchmark write with no dry run.** Every step is now behind `ShouldProcess` and named
  on a preview. The free-space wipe alone can run for hours.

### Fixed: fixture honesty

- The fake `Get-ADComputer` returned every computer for any filter it did not
  understand, so a script asking the directory for something entirely different would
  still have passed. It now interprets `*` and `Enabled -eq $true` and throws on
  anything else.
- The fake `WebAdministration` module kept its `IIS:` drive root in its own temp
  directory, which nothing removed. It now lives inside the staged module directory the
  caller already deletes.
- `tests/README.md` documents the eight `OPSTOOLKIT_TEST_*` variables the fixtures read.

Both fixture faults were raised by `pre_push_review.py`, run retroactively over the
2026-08-16 batch.

## 2026-08-16

Coverage for all 22 state-changing scripts, which had none, and an incident during that
work that changed the machine the tests were written on.

### Added: state-changing coverage

- **Every script that modifies Active Directory, Azure, IIS, or Windows is now tested.**
  Coverage went from 17 of 48 scripts to 41 of 48; the suite went from 257 tests to 345.
  Each state-changing script runs twice against one fixture: with `-WhatIf`, where the
  mutation log must stay empty, and executing, where it must fill with exactly the
  changes the plan described. The paired run is the point, because "`-WhatIf` attempted
  nothing" is unfalsifiable on its own: a script that has quietly stopped working
  satisfies it perfectly, which is a failure this repository has shipped before.
- Fixtures for `WebAdministration`, `ScheduledTasks`, `Defender`, and `PrintManagement`,
  joining the existing `ActiveDirectory` one. The IIS scripts could not previously be run
  here at all, stopping at `Import-Module WebAdministration -ErrorAction Stop`.
- Secret-handling assertions on the two Azure scripts that produce credentials. The
  storage account key and the generated client secret must not appear in any report
  file; the check reads every file in the report directory rather than the paths the
  summary names.

### Fixed: rehearsal and fixture faults

- **`Send-AdPasswordExpiryReminderEmails.ps1` could not be rehearsed.** `New-Item`
  honours `ShouldProcess`, so under `-WhatIf` the output directory was never created and
  the `Resolve-Path` after it threw. The one thing its header tells you to do first
  failed unless the directory already existed. Its report writes had the same problem.
  Both now pass `-WhatIf:$false`, matching every sibling script.
- `Use-FakeActiveDirectory` hard-coded `FunctionsToExport`, so a cmdlet added to the
  fixture was never exported: the script called a command that did not exist, its own
  try/catch recorded a failed action, and the run still exited 0 with a plausible
  report. The fixture's own `Export-ModuleMember` now decides.

### Incident

Writing these tests disabled four real scheduled tasks and added three real Defender
path exclusions on the development machine. The exclusions have been removed; the tasks
were left as they were found, on the developer's decision, since they are telemetry
tasks this repository's own hardening script disables by design.

The cause was an assumption that a same-named function in the caller's scope shadows any
command. It shadows the `Microsoft.PowerShell.Management` cmdlets, so registry, service,
and file writes were correctly intercepted, and it does not shadow the commands exported
by `ScheduledTasks`, `Defender`, or `PrintManagement`. The printer connection reached the
real cmdlet too and failed only because the spooler happened to be unreachable, which is
luck rather than isolation.

Isolation is now by staged module for those subsystems: the real module is never loaded,
so there is nothing left to shadow. The verification that matters is the machine's own
state afterwards, not the test result, and that is now checked.

### Known and not fixed

- **Nine hard-coded absolute paths** across four scripts, in a repository whose standing
  rules say parameters only: `C:\Code_data` defaults in `Invoke-DiskSpaceReclaim`,
  `Set-WorkstationLockPosture`, and `Set-WorkstationPerformance`, which also defaults a
  Defender exclusion to `C:\Code_data`; and `C:\Temp`, `D:\Temp`, `E:\Temp`, `I:\Temp`,
  `C:\Code` inside `Invoke-WindowsFileCleanup`. Changing a default changes behaviour for
  anyone already running these, so it is recorded rather than done.

## 2026-08-15

Twenty new scripts, a shared module, a validation suite with seven gates, and a
257-test Pester suite. `Invoke-RepoValidation.ps1 -Strict` passes, which it never did
before: no analyzer findings, no help exemptions.

### Added

- **Identity.** `Export-EntraAppCredentialExpiry.ps1` reports app registration and
  service principal secrets and certificates by days to expiry, and matches each
  credential against service principal sign-ins so an expiry alert says whether the
  credential is still authenticating. `Export-EntraAuthMethodReadiness.ps1` finds
  users whose only registered method is SMS or voice.
  `Export-EntraConditionalAccessBaseline.ps1` exports policies, gap-analyses them,
  and diffs against a saved baseline.
- **Active Directory.** `Export-AdPrivilegedAccessAudit.ps1` covers AS-REP roastable
  and Kerberoastable accounts, all four delegation types, PASSWD_NOTREQD, reversible
  encryption, orphaned adminCount, krbtgt age, and nested tier-0 membership.
  `Export-AdAclRiskReport.ps1` reports who can take over a privileged object or
  replicate the directory. `Test-LdapSigningReadiness.ps1` lists clients that LDAP
  signing enforcement will break.
- **Endpoint.** OS support lifecycle, Windows 11 upgrade readiness, update health,
  BitLocker escrow, and local administrator and LAPS posture.
- **Certificates.** `Export-CertificateExpiryInventory.ps1` across machine stores,
  IIS bindings, and live TLS endpoints.
- **Microsoft 365.** `Export-M365MailboxSecurityPosture.ps1` for mailbox and inbox
  rule forwarding, legacy protocol exposure, and EWS use.
- **Azure.** `Export-AzOrphanedResource.ps1` for resources that bill and are attached
  to nothing. Deletes nothing; tags only, with `-WhatIf`.
- **Reporting.** `Export-SecurityControlEvidencePack.ps1` assembles a dated bundle
  answering the control questions insurers and assessors ask, and
  `Compare-OpsToolkitRun.ps1` diffs a collector run against the previous one.
- **Hardening verification.** `Test-WindowsHardeningState.ps1` checks applied
  hardening against the Set- scripts' own plans and proves the TLS client policy with
  real handshakes.
- **Utilities.** `Find-LegacyApiUsage.ps1` scans for retired and expiring Microsoft
  APIs with deadlines and replacements.
- **Plumbing.** `modules\OpsToolkit.Reporting`, `Invoke-RepoValidation.ps1`, and a
  Pester suite with unit specs over the decision logic and integration specs that run
  whole scripts end to end against stubbed back ends. A fake `ActiveDirectory` module
  staged on `PSModulePath` lets the directory scripts run on a machine with no RSAT.
- `THEORY.md`, `FUTURE_FEATURES.md`, and this changelog.

### Fixed

- **Comment-based help did not parse in 30 of 31 scripts.** The documented header
  standard used keywords PowerShell does not accept, and one unrecognised keyword
  invalidates the entire block. Headers folded into standard keywords; content
  preserved verbatim.
- **`Invoke-DiskMaintenance.ps1` would have silently done nothing as a scheduled
  task.** It contained non-ASCII characters with no BOM, which Windows PowerShell 5.1
  cannot parse, and the task would still have reported success. BOM added and the
  parser gate now enforces it.
- **`Export-M365MailboxSecurityPosture.ps1` never read accepted domains and reported
  every mail forward as leaving the organisation.** An unbound `[string[]]` parameter
  is `$null` and `@($null)` has `Count` 1, so the `Count -eq 0` guard that triggers
  the tenant lookup could never fire. `InternalDomainsKnown` reported true while
  nothing was known. Found only by running the script end to end. The same pattern
  caused `EndpointsProbed = 1` on a certificate run that probed none, and a `[null]`
  entry in the Azure summary. The codebase was swept; the remaining instances are
  guarded.
- **Two Graph fields that exist only in beta were read from v1.0 responses**, where
  they return null rather than erroring: the sign-in credential key id, which made
  every live credential report as unused, and `defaultMfaMethod`, which left a column
  empty on every row.
- **The OS lifecycle staleness warning measured the data file's `LastWriteTime`**,
  which git resets on checkout, so a fresh clone of stale support dates reported them
  as verified today. Rows now carry `VerifiedOn` and `Source`.
- **`Compare-OpsRecordSet` disabled change detection globally** as soon as any key was
  duplicated anywhere. Duplicates are now handled per key.
- 27 `Write-Host` calls became `Write-Information`, clearing the last analyzer
  findings.
- **Both Azure collectors scanned nothing at all unless given `-ResourceGroupName`,
  and reported success.** The unfiltered case was built as
  `$filter = if ($ResourceGroupName) { ... } else { @($null) }`, but an `if` emits its
  result down the pipeline, which unrolls the one-element array back to a bare `$null`,
  and `foreach` over `$null` iterates zero times. Every collection loop was skipped.
  `Export-AzNetworkInventory.ps1` wrote six empty reports and exited 0, and
  `Export-AzOrphanedResource.ps1` reported no orphaned resources, so an unscanned
  subscription was indistinguishable from a clean one. Both now build the filter list
  explicitly. Predates the module retrofit; found by the new end-to-end coverage.
- **`Export-AzNetworkInventory.ps1` crashed on ordinary Azure shapes.** Under
  `Set-StrictMode -Version 3.0`, member enumeration over an empty collection throws
  while a populated one succeeds, so an NSG attached to no network interface killed the
  run; and reading a property through a null throws, so a subnet with no route table, a
  NIC on no VM, or a public IP associated with nothing did the same. The last of those
  is precisely what an orphan review is looking for. Optional nested reads now go
  through `Get-OpsPropertyValue` and collections through `ForEach-Object`.

### Changed

- Four scripts moved from loose timestamped files to run directories:
  `Export-AdUserInventory`, `Export-AzNetworkInventory`,
  `Export-M365DistributionGroupMessageTraceUsage`, and
  `Join-ApplicationsWithEndpointSites`. Anything consuming their old output paths
  needs updating. The layout is what `Compare-OpsToolkitRun.ps1` requires.
- Every script now writes reports through `OpsToolkit.Reporting` rather than a local
  copy of the same helpers.
- `Page-File-Bleed.ps1` gained a header and is no longer exempt from the help gate.
- Three pwsh-7-only scripts carry `#requires -Version 7`, turning a parse error under
  5.1 into a plain version message.

### Verification status

257 tests pass and `Invoke-RepoValidation.ps1 -Strict` exits 0 across all seven gates.

Every script runs end to end in the test suite, including the six that cannot reach a
live system from the build workstation: their back ends are stubbed and their reports
asserted against planted faults and planted non-faults. Fixtures now deliberately plant
the null shapes a real service returns, which is what surfaced the two Azure defects
above; a fixture with every optional field populated proves only the happy path.

Eight scripts were additionally run for real against this workstation and their output
checked against its actual state: the five Windows collectors, the certificate
inventory, the hardening verifier, and the evidence pack, which drove all six
collectors to completion and reported eight controls as NotAssessed rather than folding
them into a pass. `Integration.LocalCollectors.Tests.ps1` keeps the evidence pack and
the hardening verifier under real-system coverage, asserting the arithmetic rather than
machine-specific values.

What remains unproven is that a real Microsoft Graph endpoint, domain controller, or
Exchange Online tenant returns the shapes the stubs return. That risk is narrowed by
checking each field against the installed SDK model types, which is how the two
beta-only fields above were caught, but it is not eliminated. No live tenant or
domain run has been performed.
