# IT Operations Scripts

Active endpoint and general IT operations scripts for the ops-toolkit repo.

## Contents

| Path                        | Purpose                                                                                                                                                                                                                        |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `networking\`               | Network adapter MAC address helpers.                                                                                                                                                                                           |
| `performance\`              | Workstation performance posture helpers.                                                                                                                                                                                       |
| `printers\`                 | Windows printer connection helpers.                                                                                                                                                                                            |
| `utilities\`                | General endpoint and admin utilities, CSV joins, folder comparison, and the retired-API scanner.                                                                                                                               |
| `windows-file-cleanup\`     | File, temp-folder, and cache reclaim helpers.                                                                                                                                                                                  |
| `windows-hardening\`        | Windows 11 hardening for a physical or VDI machine, standalone or joined (TLS, privacy, bloatware, Defender, credentials, protocols, logging, firewall, WDAC audit, BitLocker), a Windows Server service baseline, workstation posture, and its compliance check. |
| `..\..\data\it-operations\` | Example non-secret input data.                                                                                                                                                                                                 |

Before trusting the hardening scripts on a real host, work through
[windows-hardening/VDI_RUN_SHEET.md](windows-hardening/VDI_RUN_SHEET.md): it lists every behaviour the
tests could only check against fakes, with the command to confirm each one on a VDI or test machine.

## Examples

Preview randomizing the MAC address of every physical adapter:

```powershell
pwsh -File .\scripts\it-operations\networking\Set-NetworkAdapterRandomMac.ps1 -WhatIf
```

Restore the hardware MAC on a single adapter:

```powershell
pwsh -File .\scripts\it-operations\networking\Set-NetworkAdapterRandomMac.ps1 -Name "Wi-Fi" -Rollback
```

Preview adding printer connections from a text file:

```powershell
pwsh -File .\scripts\it-operations\printers\Set-WindowsPrinterConnections.ps1 -Action Add -PrinterListPath .\data\it-operations\printers\printers.example.txt -WhatIf
```

Preview removing all Windows connection printers:

```powershell
pwsh -File .\scripts\it-operations\printers\Set-WindowsPrinterConnections.ps1 -Action Remove -AllConnectionPrinters -WhatIf
```

Preview recursive file cleanup:

```powershell
pwsh -File .\scripts\it-operations\windows-file-cleanup\Invoke-WindowsFileCleanup.ps1 -Mode OlderThan -Path C:\Logs -OlderThanDays 30 -WhatIf
```

Preview temp folder cleanup:

```powershell
pwsh -File .\scripts\it-operations\windows-file-cleanup\Invoke-WindowsFileCleanup.ps1 -Mode Temp -Path $env:TEMP -WhatIf
```

Show current Windows user and network context:

```powershell
pwsh -File .\scripts\it-operations\utilities\Get-CurrentUserContext.ps1 -OutputDirectory .\reports\it-operations\user-context
```

Preview reclaiming developer and Windows caches. The default set is pip, Docker build
cache and dangling images, Recycle Bin, and WinSxS:

```powershell
pwsh -File .\scripts\it-operations\windows-file-cleanup\Invoke-DiskSpaceReclaim.ps1 -ReportDirectory <dir> -WhatIf
```

Other caches are reachable by name and none of them is in the default set: npm, torch,
pre-commit, Codex runtimes, NVIDIA shaders, Playwright browsers, Hugging Face, stopped
containers, unused volumes, superseded image tags, and the Windows Update cache. Pruning
inside Docker frees space within its virtual disk without shrinking the file, so
`DockerVhdxCompact` is what returns that space to the host volume. It needs an elevated
shell and stops Docker Desktop and every WSL distro for several minutes:

```powershell
pwsh -File .\scripts\it-operations\windows-file-cleanup\Invoke-DiskSpaceReclaim.ps1 -ReportDirectory <dir> -Target DockerVhdxCompact -WhatIf
```

## Inventory a Windows drive

Writes a junction-safe, detailed path inventory. The report contains sensitive full
paths, so `--root` is required, and `--output-dir` and `--notindexed-script` are
required too: this is a public repository, so no workstation path is assumed. Point
`--notindexed-script` only at a trusted local `.ps1` helper, because the inventory
script executes it after the report is written.

```powershell
python .\scripts\it-operations\windows-file-cleanup\Analyze-C.py --root C:\ --output-dir <dir> --notindexed-script <path>
```

## Temporarily cycle page-file configuration

This is a high-impact administrator operation. It is dry-run-only unless
`-Execute` is supplied, supports `-WhatIf`/`-Confirm`, snapshots every page-file
setting, restores them in `finally`, and validates the restored names and sizes.
Run from an elevated PowerShell session. Windows may require a reboot before
page-file configuration changes fully take effect.

```powershell
pwsh -File .\scripts\it-operations\utilities\Page-File-Bleed.ps1
pwsh -File .\scripts\it-operations\utilities\Page-File-Bleed.ps1 -Execute -WhatIf
```

Preview setting the workstation performance posture (power plan plus Defender exclusions):

```powershell
pwsh -File .\scripts\it-operations\performance\Set-WorkstationPerformance.ps1 -DefenderPathExclusion <path> -ReportDirectory <dir> -WhatIf
```

Roll back the performance posture (restore previous power plan and remove added exclusions):

```powershell
pwsh -File .\scripts\it-operations\performance\Set-WorkstationPerformance.ps1 -DefenderPathExclusion <path> -ReportDirectory <dir> -Rollback -WhatIf
```

Preview applying the workstation idle-lock and sleep posture (10-minute screensaver lock, never sleep on AC):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir> -WhatIf
```

Apply the lock posture with the optional power-scheme password-on-wake flag (elevated):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir> -EnableConsoleLock
```

Roll back the lock posture:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WorkstationLockPosture.ps1 -ReportDirectory <dir> -Rollback -WhatIf
```

Preview hardening the browser credential-theft surface (block authenticator browser extensions in
Chrome and Edge by default, add `-IncludePasswordManagerExtensions` to also block password-manager
extensions, pin Chrome Application-Bound Encryption on):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-BrowserCredentialPosture.ps1 -ReportDirectory <dir> -WhatIf
```

Apply the browser credential posture (elevated; every enforced setting is an HKLM machine policy):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-BrowserCredentialPosture.ps1 -ReportDirectory <dir>
```

Roll back the browser credential posture:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-BrowserCredentialPosture.ps1 -ReportDirectory <dir> -Rollback -WhatIf
```

Apply the TLS 1.2 minimum Schannel baseline (keeps TLS 1.3; elevated; live run, then preview only):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsSchannelTlsHardening.ps1
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsSchannelTlsHardening.ps1 -WhatIf
```

Preview Windows 11 privacy/telemetry hardening, then apply and roll back:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Set-Windows11PrivacyHardening.ps1 -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-Windows11PrivacyHardening.ps1
pwsh -File .\scripts\it-operations\windows-hardening\Set-Windows11PrivacyHardening.ps1 -Rollback -WhatIf
```

Preview removing provisioned AppX bloatware, then apply and roll back from a saved state file:

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Remove-WindowsProvisionedBloatwareApps.ps1 -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Remove-WindowsProvisionedBloatwareApps.ps1 -RemoveProvisionedPackages -InstalledPackageScope AllUsers -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Remove-WindowsProvisionedBloatwareApps.ps1 -Rollback -RollbackStatePath .\reports\windows-hardening\windows11-appx-removal-state-YYYYMMDD_HHMMSS.csv -WhatIf
```

Preview the Windows hardening scripts (physical or VDI, standalone or joined). Each state-changing one needs `-ReportDirectory`, applies only elevated, and rolls back with `-Rollback`. A live run (no `-WhatIf`) prompts for each change unless `-Confirm:$false` is passed. Unelevated, a live run changes nothing and marks each admin item 'Skipped: requires elevation'; unelevated `-WhatIf` previews the items whose current value could be read and marks the rest 'Skipped: requires elevation (not read)'; `Export-WdacAuditEvent.ps1` only reads. The repository README lists what each one changes by default and what is opt-in:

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
pwsh -File .\scripts\it-operations\windows-hardening\Export-WdacAuditEvent.ps1 -Days 14
pwsh -File .\scripts\it-operations\windows-hardening\Set-WdacEnforcedPolicy.ps1 -Mode BuildAllowRules -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Enable-BitLockerOsVolume.ps1 -ReportDirectory <dir> -RecoveryKeyDirectory <folder off the system drive> -WhatIf
# Without -RecoveryKeyDirectory the key destination comes from the organisation settings (BitLockerKeyBackup: Folder, EntraId or ActiveDirectory); with neither, the run refuses before any change.
pwsh -File .\scripts\it-operations\windows-hardening\Enable-BitLockerOsVolume.ps1 -ReportDirectory <dir> -WhatIf
```

Check compliance against the hardening baselines above (registry state plus a live TLS handshake probe):

```powershell
pwsh -File .\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1
pwsh -File .\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1 -Target SchannelTls -ProbeEndpoint 'www.microsoft.com:443'
pwsh -File .\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1 -Target Privacy -FailOnDrift
pwsh -NoProfile -Command "& '.\scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1' -Target Defender,Firewall,BitLocker -FailOnDrift"
```

The default checks `SchannelTls` and `Privacy` only. Name the hardening-script targets
(Defender, CredentialProtection, NetworkProtocol, ExploitMitigation, AuditLogging,
RemoteAccess, LocalAccount, Firewall, WdacAudit, BitLocker, ServerServiceBaseline) with `-Target`. An unread item
keeps `Passed` false. ServerServiceBaseline grades a service that is not installed as Compliant and one the
baseline keeps on purpose (role, domain controller, session host, `-ExcludeService`, a live dependent) as
ReportOnly; a workstation is not applicable.

Join an applications CSV to an endpoints CSV on agent/endpoint name:

```powershell
pwsh -File .\scripts\it-operations\utilities\Join-ApplicationsWithEndpointSites.ps1 -ApplicationsPath .\applications.csv -EndpointsPath .\endpoints.csv
pwsh -File .\scripts\it-operations\utilities\Join-ApplicationsWithEndpointSites.ps1 -ApplicationsPath .\applications.csv -EndpointsPath .\endpoints.csv -IncludeUnmatchedApplications
```

Scan a folder tree for retired or soon-to-be-retired Microsoft APIs:

```powershell
pwsh -File .\scripts\it-operations\utilities\Find-LegacyApiUsage.ps1 -Path C:\Scripts
pwsh -File .\scripts\it-operations\utilities\Find-LegacyApiUsage.ps1 -Path C:\Scripts,D:\Share -Severity Broken
```

Compare two folder trees by BLAKE3 content hash with optional SHA-256 verification:

```powershell
python .\scripts\it-operations\utilities\compare_folders.py --folder-a D:\Source --folder-b E:\Backup --label-a source --label-b backup --sha256
```
