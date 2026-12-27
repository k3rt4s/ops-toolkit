<#
.SYNOPSIS
Plan, apply, and roll back disabling the system services a Windows Server does not need, on the local machine and on Windows Server only.

.DESCRIPTION
- A live run (no -WhatIf) prompts before each change unless -Confirm:$false is passed; answer Yes to All
  to accept the rest. Unelevated, a live run changes nothing and marks each admin item 'Skipped: requires
  elevation'. Unelevated -WhatIf previews each item whose current state could be read and marks the
  rest 'Skipped: requires elevation (not read)'.
Instructions:
- Run with -WhatIf first and review the generated plan CSV/JSON.
- Run elevated to apply: every change is a service-manager change.
- The service list follows Microsoft's
  "Guidance on disabling system services on Windows Server 2016 with Desktop Experience".
  Only the services in that list are ever touched, and per-user service templates are out of scope. The list is the control table at the top of the script (Always, PrintServer and
  SessionHost groups); the rollback validator reads the same table.
- Windows Server only. The operating system ProductType is read from Win32_OperatingSystem: 1 (workstation)
  or a value that could not be read refuses the whole run before any change. The plan then holds one
  'Precondition' item saying why, the summary carries Refused and RefusalReason, and nothing is applied.
  ProductType 2 (domain controller) and 3 (server) proceed.
- Per service: not installed is 'Missing' (no change); already Disabled is 'NoChange'; a service a gate
  keeps, a service named by -ExcludeService, and a service with a dependent service that is not Disabled
  are 'Skipped' with the reason. A dependent that this same run disables does not block its dependency.
  Otherwise the prior startup type (AutomaticDelayedStart is told apart from Automatic by the service's
  DelayedAutostart registry value, because Get-Service reports both as Automatic; an unreadable value
  leaves the service unchanged) and the prior status are recorded, the service is stopped, and its startup type is set to Disabled. When the stop
  fails the service is still disabled, the item is marked as needing a reboot, and the summary notes it.
- Gates fail closed: a fact that could not be read keeps the service.
  PrintServer keeps PrintNotify when the Print-Server role is installed, and Spooler when it is installed
  or the host is a domain controller (ProductType 2). Both are kept when the role list could not be read.
  SessionHost keeps Audiosrv and AudioEndpointBuilder when the RDS-RD-Server role is installed, when
  the host is an Azure Virtual Desktop session host, and when the role list or the session host check
  could not be read. A missing ServerManager module means the role list could not be read, never that
  no role is installed.
- A service list that is empty or cannot be read marks every item 'Skipped', never 'Missing'.
- What breaks: anything on this server that uses a service listed in the control table, for example
  Windows Audio for a session host that is not recognised, or printing from a print server whose role
  list could not be read. -ExcludeService keeps a named service from being changed.
- Use -Rollback to restore the exact startup types this script changed from the newest unconsumed rollback
  file in the report directory; a service is started again only when it was Running before. Each
  executing -Rollback that restores everything marks its file consumed, so running -Rollback again
  undoes the run before it, newest first.
- -ReportDirectory is mandatory: this is a public repository and a path that defaulted to one
  developer's workstation must never be applied to someone else's machine. Generated reports
  belong under a data root outside the repo.

Purpose:
Reduces the attack surface of a Windows Server by turning off services it does not need, using the
local service manager only. No Group Policy or Active Directory mechanism is used. A Group Policy that
manages the same service startup type will overwrite the local value.

Every change is recorded in a rollback JSON so the baseline can be reversed with -Rollback. A service
whose stop failed stops at the next reboot.

Rollback: -Rollback reads the newest server-service-baseline-rollback-<timestamp>.json in the report
directory (newest by name). Before any plan is written or any change made, every recorded entry is
checked and the whole file is refused, also under -WhatIf, with an error naming the file and the
first bad entry when the JSON does not parse, ChangedSettings is not an array, or an entry names a
service not in the control table, a startup type the table does not allow, a status that is not a
service status, or the same service twice (the same control table the forward plan uses). An entry is
also refused when its Category is not ServiceBaseline or its Kind not Service, when it carries a
registry Path or Name, when its PriorStatus differs from the status in PriorValue, or when its
AppliedValue is anything but Disabled. Move a
refused file aside to roll back an older run. After an executing -Rollback in which every item was
reverted or needed no change, the file is renamed
server-service-baseline-rollback-<timestamp>.consumed-<timestamp>.json and is no longer picked; under
-WhatIf, or when any item failed or was skipped, it is left in place and the summary says so.
-Rollback does not check the operating system type: restoring a startup type is always safe.

Required syntax:
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1 -ReportDirectory <dir>                         # elevated
pwsh -NoProfile -Command "& '.\scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1' -ReportDirectory <dir> -ExcludeService Spooler,WpnService"
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1 -ReportDirectory <dir> -Rollback -WhatIf

.PARAMETER ExcludeService
Names of catalog services to leave alone. Each is reported as 'Skipped: excluded'. A name that is not in the catalog is warned about and ignored.

.PARAMETER ReportDirectory
Folder that receives the plan and state reports and the rollback file. Required; created when missing.

.PARAMETER Rollback
Restore the startup types recorded by the newest unconsumed rollback file instead of applying the baseline.

.OUTPUTS
Writes plan and state CSV/JSON under the report directory, plus a rollback JSON capturing the
prior startup type and status of every service changed so a later -Rollback can revert precisely. Emits
a summary object with the report paths, result counts, RebootRequired, Refused, Notes, and the per-item
results.

.NOTES
Status:
Active script in the ops-toolkit repo. Part of the Windows Server hardening baseline. Not verified on a
real server (hard-elevated-run). Host detection comes from modules\OpsToolkit.Hardening
(Get-OpsHostContext, Get-OpsServerProductType, Get-OpsServerRole).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
    [string[]]$ExcludeService,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ReportDirectory,

    [Parameter()]
    [switch]$Rollback
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot '..\..\..\modules\OpsToolkit.Hardening') -Force
Import-Module (Join-Path $PSScriptRoot '..\..\..\modules\OpsToolkit.Reporting') -Force

$script:ReportPrefix = 'server-service-baseline'
$script:ServiceCategory = 'ServiceBaseline'
# Startup types a rollback may restore. Disabled is never a prior value that is recorded, so it is not listed.
$script:RestorableStartupTypes = @('Automatic', 'AutomaticDelayedStart', 'Manual')
$script:ServiceStatuses = @('Running', 'Stopped', 'Paused', 'StartPending', 'StopPending', 'ContinuePending', 'PausePending')

# Every service the forward plan can change, with the gate that may keep it and the startup types a rollback may
# restore. Get-ForwardPlan reads this table and the rollback validator accepts exactly these services, so they
# cannot drift. Gate is None (always disabled), PrintServer (kept for the Print-Server role), PrintServerOrDc
# (kept for the Print-Server role and on a domain controller) or SessionHost (kept for the RDS-RD-Server role
# and on an AVD session host).
function Get-ServiceControl {
    param([string]$ServiceName, [string]$Label, [string]$Gate = 'None')
    [pscustomobject]@{ ServiceName = $ServiceName; Label = $Label; Gate = $Gate; StartupTypes = $script:RestorableStartupTypes }
}
$script:ServiceControls = @(
    Get-ServiceControl 'AxInstSV' 'ActiveX Installer'
    Get-ServiceControl 'bthserv' 'Bluetooth Support Service'
    Get-ServiceControl 'dmwappushservice' 'Device Management Wireless Application Protocol (WAP) Push message Routing Service'
    Get-ServiceControl 'MapsBroker' 'Downloaded Maps Manager'
    Get-ServiceControl 'lfsvc' 'Geolocation Service'
    Get-ServiceControl 'SharedAccess' 'Internet Connection Sharing (ICS)'
    Get-ServiceControl 'lltdsvc' 'Link-Layer Topology Discovery Mapper'
    Get-ServiceControl 'wlidsvc' 'Microsoft Account Sign-in Assistant'
    Get-ServiceControl 'PhoneSvc' 'Phone Service'
    Get-ServiceControl 'PcaSvc' 'Program Compatibility Assistant Service'
    Get-ServiceControl 'QWAVE' 'Quality Windows Audio Video Experience'
    Get-ServiceControl 'RmSvc' 'Radio Management Service'
    Get-ServiceControl 'SensorDataService' 'Sensor Data Service'
    Get-ServiceControl 'SensrSvc' 'Sensor Monitoring Service'
    Get-ServiceControl 'SensorService' 'Sensor Service'
    Get-ServiceControl 'ShellHWDetection' 'Shell Hardware Detection'
    Get-ServiceControl 'SSDPSRV' 'SSDP Discovery'
    Get-ServiceControl 'upnphost' 'UPnP Device Host'
    Get-ServiceControl 'WiaRpc' 'Still Image Acquisition Events'
    Get-ServiceControl 'stisvc' 'Windows Image Acquisition (WIA)'
    Get-ServiceControl 'WalletService' 'WalletService'
    Get-ServiceControl 'FrameServer' 'Windows Camera Frame Server'
    Get-ServiceControl 'wisvc' 'Windows Insider Service'
    Get-ServiceControl 'icssvc' 'Windows Mobile Hotspot Service'
    Get-ServiceControl 'WpnService' 'Windows Push Notifications System Service'
    Get-ServiceControl 'XblAuthManager' 'Xbox Live Auth Manager'
    Get-ServiceControl 'XblGameSave' 'Xbox Live Game Save'
    Get-ServiceControl 'Spooler' 'Print Spooler' 'PrintServerOrDc'
    Get-ServiceControl 'PrintNotify' 'Printer Extensions and Notifications' 'PrintServer'
    Get-ServiceControl 'Audiosrv' 'Windows Audio' 'SessionHost'
    Get-ServiceControl 'AudioEndpointBuilder' 'Windows Audio Endpoint Builder' 'SessionHost'
)
$script:PrintServerRole = 'Print-Server'
$script:SessionHostRole = 'RDS-RD-Server'

$script:RollbackSourceFile = $null
$script:ChangedSettings = [System.Collections.Generic.List[pscustomobject]]::new()
$script:Notes = [System.Collections.Generic.List[string]]::new()

# Defined only when the caller has not already supplied one, so a test can stand in for the elevation answer.
if (-not (Get-Command -Name 'Test-IsAdministrator' -CommandType Function -ErrorAction SilentlyContinue)) {
    function Test-IsAdministrator {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}

function Get-PlanEntry {
    param(
        [string]$Category, [string]$Setting, [string]$Kind, [string]$Path = '', [string]$Name = '',
        [string]$ValueType = '', $CurrentValue, $DesiredValue, [bool]$RequiresAdmin = $true,
        [bool]$RequiresReboot = $false, [string]$PriorStatus = '', [string]$Action
    )
    [pscustomobject]@{
        Category = $Category; Setting = $Setting; Kind = $Kind; Path = $Path; Name = $Name
        ValueType = $ValueType; RequiresAdmin = $RequiresAdmin; RequiresReboot = $RequiresReboot
        PriorStatus = $PriorStatus; CurrentValue = $CurrentValue; DesiredValue = $DesiredValue
        Action = $Action
    }
}

# Returns '' when no gate keeps the service, otherwise the reason it is kept. Every fact that could not be read
# keeps the service: it is never read as "role absent". $Facts carries ProductType, RolesRead, Roles and the
# AVD session host answer ($true, $false or $null).
function Get-GateKeepReason {
    param([Parameter(Mandatory = $true)][string]$Gate, [Parameter(Mandatory = $true)]$Facts)
    switch ($Gate) {
        'None' { return '' }
        { $_ -in @('PrintServer', 'PrintServerOrDc') } {
            if (-not $Facts.RolesRead) { return 'kept: the installed role list could not be read, so a Print-Server role cannot be ruled out' }
            if ($script:PrintServerRole -in @($Facts.Roles)) { return "kept: the $($script:PrintServerRole) role is installed" }
            if ($Gate -eq 'PrintServerOrDc' -and $Facts.ProductType -eq 2) { return 'kept: this host is a domain controller' }
            return ''
        }
        'SessionHost' {
            if (-not $Facts.RolesRead) { return 'kept: the installed role list could not be read, so a session host cannot be ruled out' }
            if ($script:SessionHostRole -in @($Facts.Roles)) { return "kept: the $($script:SessionHostRole) role is installed" }
            if ($Facts.IsAvdSessionHost -eq $true) { return 'kept: this host is an Azure Virtual Desktop session host' }
            if ($null -eq $Facts.IsAvdSessionHost) { return 'kept: it could not be determined whether this is an Azure Virtual Desktop session host' }
            return ''
        }
        default { return "kept: unknown gate '$Gate'" }
    }
}

# Normalises a StartType to the names Set-Service accepts, so 'Automatic (Delayed Start)' reads as AutomaticDelayedStart.
function ConvertTo-StartupTypeName {
    param($Value)
    $text = "$Value" -replace '[^A-Za-z]', ''
    $text
}

# Get-Service reports a delayed-start service as plain Automatic (ServiceStartMode has no delayed member), so the
# delayed flag comes from the service's own registry key. Returns $true, $false, or $null when the key could not be
# read; a key without a DelayedAutostart value is an ordinary Automatic service.
function Get-ServiceDelayedAutoStart {
    param([Parameter(Mandatory = $true)][string]$Name)
    try {
        $key = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction Stop
        $value = Get-OpsPropertyValue -InputObject $key -Name 'DelayedAutostart'
        return ($null -ne $value -and [int]$value -eq 1)
    } catch {
        return $null
    }
}

# Reads what the plan needs from one service object. Never throws: a field that cannot be read is $null.
function Get-ServiceFact {
    param($Service)
    $start = $null
    $status = $null
    try { $start = ConvertTo-StartupTypeName -Value (Get-OpsPropertyValue -InputObject $Service -Name 'StartType') } catch { $start = $null }
    try { $status = "$(Get-OpsPropertyValue -InputObject $Service -Name 'Status')" } catch { $status = $null }
    if ([string]::IsNullOrEmpty($start)) { $start = $null }
    if ($start -eq 'Automatic') {
        # An unreadable delayed flag leaves the start type unread, so the service is never changed: a rollback that
        # restored plain Automatic for a delayed-start service would not put it back as it was.
        $delayed = Get-ServiceDelayedAutoStart -Name "$(Get-OpsPropertyValue -InputObject $Service -Name 'Name')"
        if ($null -eq $delayed) { $start = $null } elseif ($delayed) { $start = 'AutomaticDelayedStart' }
    }
    if ([string]::IsNullOrEmpty($status)) { $status = $null }
    # Each dependent is Name plus StartType ($null when unreadable); DependentsRead is $false when the list could not be read.
    $dependents = [System.Collections.Generic.List[pscustomobject]]::new()
    $dependentsRead = $true
    try {
        # PowerShell swallows an exception thrown by a property getter, even under strict mode, and returns $null,
        # which would read an unreadable dependent list as "no dependents" and disable a service other services
        # need. Calling the getter method (ServiceController has get_DependentServices) lets the failure surface.
        $getter = $Service.PSObject.Methods['get_DependentServices']
        if ($null -ne $getter) {
            $dependentList = $getter.Invoke()
        } else {
            $dependentProperty = $Service.PSObject.Properties['DependentServices']
            if ($null -eq $dependentProperty) { throw 'the service object carries no DependentServices' }
            $dependentList = $dependentProperty.Value
            # A getter that threw reads as $null here; a readable list is an array, possibly empty.
            if ($null -eq $dependentList) { throw 'the DependentServices list could not be read' }
        }
        foreach ($dependent in @($dependentList)) {
            if ($null -eq $dependent) { continue }
            $depName = "$(Get-OpsPropertyValue -InputObject $dependent -Name 'Name')"
            $depStart = $null
            try { $depStart = ConvertTo-StartupTypeName -Value (Get-OpsPropertyValue -InputObject $dependent -Name 'StartType') } catch { $depStart = $null }
            if ([string]::IsNullOrEmpty($depStart)) { $depStart = $null }
            $dependents.Add([pscustomobject]@{ Name = $depName; StartType = $depStart })
        }
    } catch {
        $dependentsRead = $false
    }
    [pscustomobject]@{ StartType = $start; Status = $status; Dependents = @($dependents); DependentsRead = $dependentsRead }
}

function Get-ForwardPlan {
    param([Parameter(Mandatory = $true)]$Facts, [string[]]$Excluded = @())

    $items = [System.Collections.Generic.List[pscustomobject]]::new()

    $services = @{}
    $listProblem = ''
    try {
        $all = @(Get-Service -ErrorAction Stop)
        foreach ($service in $all) {
            $serviceName = "$(Get-OpsPropertyValue -InputObject $service -Name 'Name')"
            if ($serviceName) { $services[$serviceName] = $service }
        }
        if ($services.Count -eq 0) { $listProblem = 'the service list was empty, so no service can be confirmed missing' }
    } catch {
        $listProblem = "the service list could not be read ($($_.Exception.Message))"
    }

    # First pass: what each catalog service is, before the dependent check.
    $kind = @{}
    $fact = @{}
    $reason = @{}
    foreach ($control in $script:ServiceControls) {
        $name = $control.ServiceName
        if ($listProblem) { $kind[$name] = 'ListUnread'; continue }
        if (-not $services.ContainsKey($name)) { $kind[$name] = 'Missing'; continue }
        $f = Get-ServiceFact -Service $services[$name]
        $fact[$name] = $f
        if ($null -eq $f.StartType -or $null -eq $f.Status -or $f.Status -notin $script:ServiceStatuses) { $kind[$name] = 'Unread'; continue }
        if ($f.StartType -eq 'Disabled') { $kind[$name] = 'Disabled'; continue }
        if ($f.StartType -notin $script:RestorableStartupTypes) { $kind[$name] = 'OddStart'; continue }
        $gateReason = Get-GateKeepReason -Gate $control.Gate -Facts $Facts
        if ($gateReason) { $kind[$name] = 'Gate'; $reason[$name] = $gateReason; continue }
        if ($name -in @($Excluded)) { $kind[$name] = 'Excluded'; continue }
        $kind[$name] = 'Candidate'
    }

    # Dependent check. A dependent that this run also disables does not block its dependency; a candidate blocked by a
    # dependent that stays enabled drops out, which can in turn block the services it depends on, so repeat until stable.
    $disableSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in @($kind.Keys)) { if ($kind[$name] -eq 'Candidate') { [void]$disableSet.Add($name) } }
    $blockers = @{}
    do {
        $changed = $false
        foreach ($name in @($disableSet)) {
            $f = $fact[$name]
            if (-not $f.DependentsRead) {
                $blockers[$name] = @('(the dependent services could not be read)')
                [void]$disableSet.Remove($name); $changed = $true; continue
            }
            $live = @($f.Dependents | Where-Object { $_.StartType -ne 'Disabled' -and -not $disableSet.Contains($_.Name) } | ForEach-Object { $_.Name })
            if ($live.Count -gt 0) {
                $blockers[$name] = $live
                [void]$disableSet.Remove($name); $changed = $true
            }
        }
    } while ($changed)

    foreach ($control in $script:ServiceControls) {
        $name = $control.ServiceName
        $label = $control.Label
        $f = if ($fact.ContainsKey($name)) { $fact[$name] } else { $null }
        $current = if ($null -ne $f -and $null -ne $f.StartType -and $null -ne $f.Status) { "$($f.StartType)/$($f.Status)" } else { 'unknown' }
        $priorStatus = if ($null -ne $f -and $null -ne $f.Status) { $f.Status } else { '' }
        $planKind = $kind[$name]
        if ($planKind -eq 'Candidate' -and -not $disableSet.Contains($name)) { $planKind = 'Dependents' }
        $action = switch ($planKind) {
            'ListUnread' { "Skipped: $listProblem" }
            'Missing' { "Missing: service $name ($label) is not installed (no change)" }
            'Unread' { "Unreadable: startup type or status of $name ($label) could not be read, so it is not changed" }
            'Disabled' { "No change (service $name already Disabled)" }
            'OddStart' { "Skipped: startup type $($f.StartType) of $name cannot be restored by -Rollback" }
            'Gate' { "Skipped: $name ($label) $($reason[$name])" }
            'Excluded' { "Skipped: $name ($label) excluded by -ExcludeService" }
            'Dependents' { "Skipped: $name ($label) has dependent services that are not Disabled: $(@($blockers[$name]) -join ', ')" }
            default { "Disable service $name ($label)" }
        }
        $currentValue = switch ($planKind) { 'ListUnread' { 'unknown' } 'Unread' { 'unknown' } 'Missing' { 'absent' } default { $current } }
        $items.Add((Get-PlanEntry -Category $script:ServiceCategory -Setting $name -Kind 'Service' -CurrentValue $currentValue `
                    -DesiredValue 'Disabled' -PriorStatus $priorStatus -Action $action))
    }
    $items
}

function Get-LatestRollbackFile {
    if (-not (Test-Path -LiteralPath $ReportDirectory)) { return $null }
    # The timestamp pattern keeps this from matching the 'server-service-baseline-rollback-plan-*' and '-state-*' reports.
    Get-ChildItem -LiteralPath $ReportDirectory -Filter "$($script:ReportPrefix)-rollback-*.json" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "^$([regex]::Escape($script:ReportPrefix))-rollback-\d{8}_\d{6}\.json$" } |
        Sort-Object Name -Descending | Select-Object -First 1
}

# Returns $null when the entry is acceptable, otherwise a short text saying what is wrong with it. An entry must
# name a service in the control table with that control's category, no registry path or name, and a prior value of
# <StartType>/<Status> where the start type is one the control allows and the status is a real service status.
# Pure: it reads nothing but its arguments.
function Get-RollbackEntryProblem {
    param($Entry, [Parameter(Mandatory = $true)]$ServiceControls, [Parameter(Mandatory = $true)][string]$Category, [Parameter(Mandatory = $true)]$Statuses)
    if ($null -eq $Entry -or $Entry -isnot [pscustomobject]) { return 'the entry is not an object' }
    foreach ($field in 'Category', 'Setting', 'Kind', 'Path', 'Name', 'PriorValue') {
        if (-not $Entry.PSObject.Properties[$field]) { return "the entry has no $field" }
    }
    foreach ($field in 'Category', 'Setting', 'Kind') {
        if ($Entry.$field -isnot [string]) { return "$field is not a string" }
    }
    foreach ($field in 'Path', 'Name') {
        if ($null -ne $Entry.$field -and $Entry.$field -isnot [string]) { return "$field is not a string" }
    }
    foreach ($field in 'ValueType', 'PriorStatus', 'AppliedValue') {
        if ($Entry.PSObject.Properties[$field]) {
            $v = $Entry.PSObject.Properties[$field].Value
            if ($null -ne $v -and $v -isnot [string] -and $v -isnot [int] -and $v -isnot [long]) { return "$field is not a single value" }
        }
    }
    if ($Entry.Category -cne $Category) { return "Category '$($Entry.Category)' is not one this script records" }
    if ($Entry.Kind -cne 'Service') { return "Kind '$($Entry.Kind)' is not Service for category $($Entry.Category)" }
    $control = @($ServiceControls | Where-Object { $_.ServiceName -ceq $Entry.Setting })
    if ($control.Count -ne 1) { return "Setting '$($Entry.Setting)' is not a service this script changes" }
    $control = $control[0]
    if (-not [string]::IsNullOrEmpty($Entry.Path) -or -not [string]::IsNullOrEmpty($Entry.Name)) { return 'a service entry must not carry a registry Path or Name' }
    $prior = $Entry.PriorValue
    if ($prior -isnot [string] -or $prior -notmatch '^([A-Za-z]+)/([A-Za-z]+)$') { return "PriorValue '$prior' is not <StartType>/<Status>" }
    $startType = $Matches[1]
    $status = $Matches[2]
    if ($startType -cnotin @($control.StartupTypes)) { return "PriorValue start type '$startType' is not one the restore can set for $($control.ServiceName)" }
    if ($status -cnotin @($Statuses)) { return "PriorValue status '$status' is not a service status" }
    $priorStatus = if ($Entry.PSObject.Properties['PriorStatus']) { $Entry.PriorStatus } else { $null }
    if ($priorStatus -isnot [string] -or $priorStatus -cne $status) { return "PriorStatus '$priorStatus' does not match the status in PriorValue" }
    if ($Entry.PSObject.Properties['AppliedValue'] -and $null -ne $Entry.AppliedValue -and $Entry.AppliedValue -cne 'Disabled') { return "AppliedValue '$($Entry.AppliedValue)' is not Disabled" }
    $null
}

# True only for an executing rollback in which nothing failed, was skipped or was merely previewed.
# Only then is the rollback file spent; anything less leaves it for a retry.
function Test-RollbackFileConsumable {
    param($State, [bool]$Preview)
    if ($Preview) { return $false }
    if ($null -eq $State) { return $true }
    foreach ($item in @($State)) {
        if ($null -eq $item) { return $false }
        if ("$($item.Result)" -notin @('Reverted', 'NoChange')) { return $false }
    }
    $true
}

function Get-RollbackPlan {
    $file = Get-LatestRollbackFile
    if (-not $file) { throw "No $($script:ReportPrefix)-rollback-*.json found in $ReportDirectory. Nothing to roll back." }
    $advice = 'Nothing was changed. Move this file aside (out of the report directory) to roll back an older run.'
    try {
        $data = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Rollback file '$($file.FullName)' refused: it could not be read as JSON ($($_.Exception.Message)). $advice"
    }
    if ($null -eq $data -or $data -isnot [pscustomobject] -or -not $data.PSObject.Properties['ChangedSettings']) {
        throw "Rollback file '$($file.FullName)' refused: it has no ChangedSettings array. $advice"
    }
    $changed = $data.ChangedSettings
    if ($changed -isnot [array]) {
        throw "Rollback file '$($file.FullName)' refused: ChangedSettings is not an array. $advice"
    }
    $entries = @($changed)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    for ($i = 0; $i -lt $entries.Count; $i++) {
        $problem = Get-RollbackEntryProblem -Entry $entries[$i] -ServiceControls $script:ServiceControls -Category $script:ServiceCategory -Statuses $script:ServiceStatuses
        if (-not $problem -and -not $seen.Add([string]$entries[$i].Setting)) { $problem = "service '$($entries[$i].Setting)' appears twice" }
        if ($problem) {
            throw "Rollback file '$($file.FullName)' refused at ChangedSettings entry $i (zero-based): $problem. $advice"
        }
    }
    $script:RollbackSourceFile = $file

    $items = [System.Collections.Generic.List[pscustomobject]]::new()
    foreach ($entry in $entries) {
        $items.Add((Get-PlanEntry -Category $entry.Category -Setting $entry.Setting -Kind $entry.Kind `
                    -RequiresAdmin $true -PriorStatus ([string]$entry.PriorStatus) `
                    -CurrentValue (Get-OpsPropertyValue -InputObject $entry -Name 'AppliedValue') -DesiredValue $entry.PriorValue `
                    -Action "Restore $($entry.Category) '$($entry.Setting)' to '$($entry.PriorValue)'"))
    }
    $items
}

# True when the plan could not read the item's current value, the same test Test-WindowsHardeningState.ps1
# uses to count an item Unread: an Action that starts Unreadable, Cannot assess or Skipped, or a current value of
# unknown or unreadable (alone or after = or ;).
function Test-PlanItemUnread {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)][pscustomobject]$Item)

    if ("$($Item.Action)" -match '^(Unreadable|Cannot assess|Skipped)') { return $true }
    if ("$($Item.CurrentValue)" -match '(^|[=;])\s*(unknown|unreadable)\b') { return $true }
    $false
}

function Invoke-PlanItem {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][pscustomobject]$Item)

    if ($Item.Action -like 'No change*') { return 'NoChange' }
    if ($Item.Action -like 'Missing:*') { return 'Missing' }
    if ($Item.Action -like 'Skipped:*') { return $Item.Action }
    if ($Item.RequiresAdmin -and -not (Test-IsAdministrator)) {
        # A live run changes nothing and says so. Under -WhatIf only, an item whose current value was read goes on
        # to ShouldProcess so its "What if:" line prints; one whose value was not read stays a skip.
        if (-not $WhatIfPreference) { return 'Skipped: requires elevation' }
        if (Test-PlanItemUnread -Item $Item) { return 'Skipped: requires elevation (not read)' }
    }
    # A service whose startup type or status could not be read has no prior value to record, so it is never changed.
    if (-not $Rollback -and (Test-PlanItemUnread -Item $Item)) { return 'Skipped: current startup type or status of the service could not be read' }
    if (-not $PSCmdlet.ShouldProcess($Item.Setting, $Item.Action)) { return 'Previewed' }

    try {
        if ($Rollback) {
            $startup = "$($Item.DesiredValue)".Split('/')[0]
            Set-Service -Name $Item.Setting -StartupType $startup -ErrorAction Stop
            if ($Item.PriorStatus -eq 'Running') { Start-Service -Name $Item.Setting -ErrorAction Stop }
        } else {
            # Stop first, then disable. A stop that fails (a service that will not stop, a dependent that holds it)
            # does not keep the service enabled: it is disabled anyway and stops at the next reboot.
            if ($Item.PriorStatus -ne 'Stopped') {
                try {
                    Stop-Service -Name $Item.Setting -Force -ErrorAction Stop
                } catch {
                    $Item.RequiresReboot = $true
                    [void]$script:Notes.Add("Service $($Item.Setting) could not be stopped ($($_.Exception.Message)); it is disabled and stops at the next reboot.")
                }
            }
            Set-Service -Name $Item.Setting -StartupType Disabled -ErrorAction Stop
        }
    } catch {
        return "Failed: $($_.Exception.Message)"
    }

    [void]$script:ChangedSettings.Add([pscustomobject]@{
            Category = $Item.Category; Setting = $Item.Setting; Kind = $Item.Kind; Path = $Item.Path; Name = $Item.Name
            ValueType = $Item.ValueType; PriorStatus = $Item.PriorStatus
            PriorValue = $Item.CurrentValue; AppliedValue = $Item.DesiredValue
        })
    if ($Rollback) { 'Reverted' } else { 'Applied' }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
New-Item -ItemType Directory -Path $ReportDirectory -Force -WhatIf:$false | Out-Null
$resolvedReportDirectory = (Resolve-Path -LiteralPath $ReportDirectory).Path

$mode = if ($Rollback) { 'rollback' } else { 'apply' }
$script:HostContext = Get-OpsHostContext
$hostNote = Get-OpsPolicyOverrideNote -HostContext $script:HostContext

$refusal = $null
$plan = @()
if ($Rollback) {
    $plan = @(Get-RollbackPlan)
} else {
    $productType = Get-OpsServerProductType
    $roleFact = Get-OpsServerRole
    if (-not $productType.Read) {
        $refusal = "Windows ProductType could not be read ($($productType.Reason)), so this host cannot be confirmed as a server. Nothing was changed."
    } elseif ($productType.ProductType -eq 1) {
        $refusal = 'this is a workstation (ProductType 1); this script disables services on Windows Server only. Nothing was changed.'
    }
    if ($refusal) {
        Write-Warning "Refused: $refusal"
        $plan = @(Get-PlanEntry -Category 'Precondition' -Setting 'WindowsServerOnly' -Kind 'Precondition' -RequiresAdmin $false `
                -CurrentValue $(if ($productType.Read) { "ProductType $($productType.ProductType)" } else { 'unknown' }) -DesiredValue 'ProductType 2 or 3' `
                -Action "Skipped: $refusal")
    } else {
        $facts = [pscustomobject]@{
            ProductType = $productType.ProductType
            RolesRead = $roleFact.Read
            Roles = @($roleFact.Roles)
            IsAvdSessionHost = $script:HostContext.IsAvdSessionHost
        }
        $known = @($script:ServiceControls | ForEach-Object { $_.ServiceName })
        foreach ($excluded in @($ExcludeService)) {
            if ($excluded -and $excluded -notin $known) { Write-Warning "-ExcludeService '$excluded' is not a service this script changes and is ignored." }
        }
        $plan = @(Get-ForwardPlan -Facts $facts -Excluded @($ExcludeService | Where-Object { $_ }))
    }
}

$planPath = Join-Path $resolvedReportDirectory "$($script:ReportPrefix)-$mode-plan-$timestamp.csv"
$planJsonPath = Join-Path $resolvedReportDirectory "$($script:ReportPrefix)-$mode-plan-$timestamp.json"
$statePath = Join-Path $resolvedReportDirectory "$($script:ReportPrefix)-$mode-state-$timestamp.csv"
$stateJsonPath = Join-Path $resolvedReportDirectory "$($script:ReportPrefix)-$mode-state-$timestamp.json"

$plan | Export-Csv -Path $planPath -NoTypeInformation -Encoding utf8 -WhatIf:$false
$planJson = if (@($plan).Count) { ConvertTo-Json -InputObject @($plan) -Depth 4 } else { '[]' }
Set-Content -LiteralPath $planJsonPath -Value $planJson -Encoding utf8 -WhatIf:$false

$state = @(foreach ($item in $plan) {
        $result = Invoke-PlanItem -Item $item -WhatIf:$WhatIfPreference
        $item | Add-Member -NotePropertyName Result -NotePropertyValue $result -Force
        $item
    })

$state | Export-Csv -Path $statePath -NoTypeInformation -Encoding utf8 -WhatIf:$false
$stateJson = if (@($state).Count) { ConvertTo-Json -InputObject @($state) -Depth 4 } else { '[]' }
Set-Content -LiteralPath $stateJsonPath -Value $stateJson -Encoding utf8 -WhatIf:$false

$rollbackSourcePath = $null
$rollbackConsumedPath = $null
$rollbackNote = $null
if ($Rollback -and $script:RollbackSourceFile) {
    $rollbackSourcePath = $script:RollbackSourceFile.FullName
    if (Test-RollbackFileConsumable -State $state -Preview ([bool]$WhatIfPreference)) {
        # Bookkeeping after a real change, not a previewed one: -WhatIf:$false on purpose.
        $consumedName = $script:RollbackSourceFile.Name -replace '\.json$', ".consumed-$timestamp.json"
        try {
            Rename-Item -LiteralPath $rollbackSourcePath -NewName $consumedName -WhatIf:$false -ErrorAction Stop
            $rollbackConsumedPath = Join-Path (Split-Path -Parent $rollbackSourcePath) $consumedName
            $rollbackNote = 'Rollback file consumed; the next -Rollback undoes the previous run.'
        } catch {
            $rollbackNote = "Rollback file could not be marked consumed ($($_.Exception.Message)); move it aside before the next -Rollback or it is replayed."
            Write-Warning $rollbackNote
        }
    } elseif ($WhatIfPreference) {
        $rollbackNote = 'Rollback file left unconsumed: -WhatIf changes nothing.'
    } else {
        $rollbackNote = 'Rollback file left unconsumed: at least one item failed or was skipped, so -Rollback can be run again.'
    }
}

$rollbackPath = $null
if (-not $Rollback -and -not $WhatIfPreference -and $script:ChangedSettings.Count -gt 0) {
    $rollbackPath = Join-Path $resolvedReportDirectory "$($script:ReportPrefix)-rollback-$timestamp.json"
    [pscustomobject]@{
        Timestamp = $timestamp
        ChangedSettings = @($script:ChangedSettings)
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $rollbackPath -Encoding utf8 -WhatIf:$false
}

[pscustomobject]@{
    Operation = "WindowsServerServiceBaseline ($mode)"
    IsElevated = (Test-IsAdministrator)
    HostContext = $script:HostContext
    HostNote = $hostNote
    Refused = [bool]$refusal
    RefusalReason = $refusal
    PlanCsvPath = (Resolve-Path -LiteralPath $planPath).Path
    PlanJsonPath = (Resolve-Path -LiteralPath $planJsonPath).Path
    StateCsvPath = (Resolve-Path -LiteralPath $statePath).Path
    StateJsonPath = (Resolve-Path -LiteralPath $stateJsonPath).Path
    RollbackJsonPath = $rollbackPath
    RollbackSourcePath = $rollbackSourcePath
    RollbackConsumedPath = $rollbackConsumedPath
    RollbackNote = $rollbackNote
    AppliedCount = @($state | Where-Object { $_.Result -in @('Applied', 'Reverted') }).Count
    NoChangeCount = @($state | Where-Object Result -eq 'NoChange').Count
    MissingCount = @($state | Where-Object Result -eq 'Missing').Count
    SkippedCount = @($state | Where-Object { $_.Result -like 'Skipped:*' }).Count
    FailedCount = @($state | Where-Object { $_.Result -like 'Failed:*' }).Count
    RebootRequired = [bool](@($state | Where-Object { $_.RequiresReboot -and $_.Result -in @('Applied', 'Reverted') }).Count -gt 0)
    Notes = @($script:Notes)
    Items = @($state)
}
