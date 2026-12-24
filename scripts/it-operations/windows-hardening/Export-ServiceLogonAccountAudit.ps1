<#
.SYNOPSIS
Report every Windows service with its logon account, account type, start mode, state, executable and recovery actions.

.DESCRIPTION
Instructions:
- Read the root README.md before running this script.
- Read-only. It reads the Win32_Service CIM class and each service's FailureActions
  registry value, and writes reports. It starts, stops, reconfigures and re-credentials
  no service, and it never reads a service password (Windows does not expose one).
- Run elevated for complete results. Unelevated, most services still list but some
  FailureActions values may not read; those services report recovery as not configured
  with a note rather than being dropped.
- Each service gets an account type: LocalSystem, LocalService, NetworkService,
  VirtualAccount (NT SERVICE\name), ManagedServiceAccount (a domain account whose name
  ends in $, the shape of a gMSA or sMSA), DomainAccount (DOMAIN\user or user@domain),
  LocalAccount (.\user, MACHINE\user or a bare name) or Unknown (empty or unrecognised).
  NamedAccount is true for DomainAccount and LocalAccount: an ordinary account whose
  password someone set and nobody rotates.
- Only the executable of the service path is reported, never its arguments.
- Recovery actions come from the FailureActions registry value under
  HKLM\SYSTEM\CurrentControlSet\Services\<name>, parsed from its documented binary
  layout, because the registry reads the same way locally and through -ComputerName
  and needs no text parsing of a localised sc.exe qfailure listing.
- -NamedAccountOnly limits the services report to named-account services.
- -ComputerName needs WinRM and local administrator rights on each target. A host that
  cannot be read, or returns no services at all, is reported NotRun with the reason in
  the hosts report. It is never counted as a host with no findings.
- Generated reports are written under reports\it-operations by default.

Purpose:
A service that runs as a named account has a password that never rotates, often a
Kerberoastable SPN, and breaks the moment the account is disabled or expires. Nothing
else in this repository reads them. This lists them per machine, beside the services
using built-in or managed accounts for contrast, and shows whether each one restarts
itself after a crash.

Required syntax:
pwsh -File .\scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1
pwsh -File .\scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1 -NamedAccountOnly
pwsh -File .\scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1 -ComputerName srv01,srv02

.OUTPUTS
Writes the services report, the named-account subset, a per-host status report and a
run summary as CSV and JSON under reports\it-operations by default. Returns a summary
object.

.NOTES
Status:
Active script kept in the reorganized ops-toolkit repo.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [Parameter()]
    [switch]$NamedAccountOnly,

    [Parameter()]
    [ValidateRange(5, 3600)]
    [int]$RemoteTimeoutSeconds = 120,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\..\..\reports\it-operations'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPrefix = 'service-logon-account-audit'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot '..\..\..\modules\OpsToolkit.Reporting') -Force

# pwsh -File hands every argument as a literal string, so an estate-scoped caller
# that joins targets into one comma-separated value needs them split back into a
# real array here. An unbound -ComputerName is left alone.
if ($PSBoundParameters.ContainsKey('ComputerName')) {
    $ComputerName = ConvertTo-OpsSplitList -Value $ComputerName
}

$accountTypeNames = @('LocalSystem', 'LocalService', 'NetworkService', 'VirtualAccount', 'ManagedServiceAccount', 'DomainAccount', 'LocalAccount', 'Unknown')

function Get-ServiceAccountType {
    <#
    .SYNOPSIS
    Classify a service logon name into one account type.

    .DESCRIPTION
    Pure function of the logon name and the machine it was read from. Matching is
    case-insensitive. An empty or null name is Unknown, never a built-in account:
    an unread account is not a safe one.

    .PARAMETER StartName
    The service's StartName, such as LocalSystem, NT SERVICE\Spooler or DOMAIN\user.

    .PARAMETER LocalMachineName
    The machine the service was read from, so MACHINE\user is recognised as local.

    .OUTPUTS
    String, one of LocalSystem, LocalService, NetworkService, VirtualAccount,
    ManagedServiceAccount, DomainAccount, LocalAccount, Unknown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$StartName,

        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$LocalMachineName
    )

    $name = if ($null -eq $StartName) { '' } else { $StartName.Trim() }
    if (-not $name) { return 'Unknown' }

    if ($name -ieq 'LocalSystem' -or $name -ieq 'NT AUTHORITY\SYSTEM') { return 'LocalSystem' }
    if ($name -ieq 'NT AUTHORITY\LocalService' -or $name -ieq 'NT AUTHORITY\Local Service') { return 'LocalService' }
    if ($name -ieq 'NT AUTHORITY\NetworkService' -or $name -ieq 'NT AUTHORITY\Network Service') { return 'NetworkService' }
    if ($name -imatch '^NT SERVICE\\.+') { return 'VirtualAccount' }
    # Other NT AUTHORITY or well-known identities are not named accounts and not
    # one of the three built-ins; do not guess.
    if ($name -imatch '^(NT AUTHORITY|NT VIRTUAL MACHINE|Window Manager|Font Driver Host)\\') { return 'Unknown' }

    $domainPart = $null
    $userPart = $name
    if ($name.Contains('\')) {
        $split = $name.Split('\', 2)
        $domainPart = $split[0]
        $userPart = $split[1]
    } elseif ($name.Contains('@')) {
        $split = $name.Split('@', 2)
        $userPart = $split[0]
        $domainPart = $split[1]
    }

    if (-not $userPart) { return 'Unknown' }

    $isLocal = ($null -eq $domainPart) -or ($domainPart -eq '.') -or ($LocalMachineName -and $domainPart -ieq $LocalMachineName)
    if ($isLocal) { return 'LocalAccount' }
    if ($userPart.EndsWith('$')) { return 'ManagedServiceAccount' }
    return 'DomainAccount'
}

function Get-ServiceExecutablePath {
    <#
    .SYNOPSIS
    Extract the executable from a service PathName, dropping its arguments.

    .DESCRIPTION
    Arguments are discarded on purpose: they are the part of a service path most
    likely to carry a secret. A quoted path ends at the closing quote; an unquoted one
    ends at the first known executable extension, else at the first space.

    .PARAMETER PathName
    The Win32_Service PathName value. May be null.

    .OUTPUTS
    String. Empty when no path was supplied.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$PathName
    )

    $text = if ($null -eq $PathName) { '' } else { $PathName.Trim() }
    if (-not $text) { return '' }

    if ($text.StartsWith('"')) {
        $close = $text.IndexOf('"', 1)
        if ($close -gt 1) { return $text.Substring(1, $close - 1) }
        return $text.Trim('"')
    }

    $match = [regex]::Match($text, '^(.+?\.(exe|com|bat|cmd|dll|sys))(\s|$)', 'IgnoreCase')
    if ($match.Success) { return $match.Groups[1].Value }
    return ($text -split '\s+', 2)[0]
}

function ConvertFrom-ServiceFailureAction {
    <#
    .SYNOPSIS
    Parse the binary FailureActions registry value into recovery actions.

    .DESCRIPTION
    Layout (SERVICE_FAILURE_ACTIONS as stored): DWORD reset period in seconds, DWORD
    reboot message offset, DWORD command offset, DWORD action count, DWORD offset of
    the action array (normally 20), then count pairs of DWORD action type (0 none,
    1 restart service, 2 reboot, 3 run command) and DWORD delay in milliseconds. Null,
    empty, truncated or inconsistent data is reported as not configured with a note,
    never thrown, because one odd service must not stop an estate read.

    .PARAMETER Bytes
    The raw registry value. May be null.

    .OUTPUTS
    PSCustomObject with Configured, ResetPeriodSeconds, Actions (list of Type and
    DelaySeconds), First, Second, Subsequent, Summary and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]]$Bytes
    )

    $result = [pscustomobject]@{
        Configured = $false
        ResetPeriodSeconds = $null
        Actions = @()
        First = ''
        Second = ''
        Subsequent = ''
        Summary = 'NotConfigured'
        Note = ''
    }

    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return $result }
    if ($Bytes.Length -lt 20) {
        $result.Note = 'FailureActions value is too short to parse.'
        return $result
    }

    $reset = [BitConverter]::ToUInt32($Bytes, 0)
    $count = [BitConverter]::ToUInt32($Bytes, 12)
    $offset = [BitConverter]::ToUInt32($Bytes, 16)
    if ($count -gt 64 -or ($count -gt 0 -and $offset -lt 20) -or ([uint64]$offset + 8 * [uint64]$count) -gt [uint64]$Bytes.Length) {
        $result.Note = 'FailureActions value is inconsistent and was not parsed.'
        return $result
    }

    $typeNames = @{ 0 = 'None'; 1 = 'Restart'; 2 = 'Reboot'; 3 = 'RunCommand' }
    $actions = [System.Collections.Generic.List[object]]::new()
    for ($index = 0; $index -lt [int]$count; $index++) {
        $position = [int]$offset + 8 * $index
        $type = [int][BitConverter]::ToUInt32($Bytes, $position)
        $delayMs = [uint32][BitConverter]::ToUInt32($Bytes, $position + 4)
        $typeName = if ($typeNames.ContainsKey($type)) { $typeNames[$type] } else { "Unknown($type)" }
        $actions.Add([pscustomobject]@{ Type = $typeName; DelaySeconds = [math]::Round($delayMs / 1000, 0) })
    }

    $text = {
        param($Action)
        if ($Action.Type -eq 'None') { 'None' } else { "$($Action.Type) after $($Action.DelaySeconds)s" }
    }

    $result.Configured = $true
    $result.ResetPeriodSeconds = $reset
    $result.Actions = @($actions)
    if ($actions.Count -ge 1) { $result.First = & $text $actions[0] }
    if ($actions.Count -ge 2) { $result.Second = & $text $actions[1] }
    if ($actions.Count -ge 3) { $result.Subsequent = & $text $actions[2] }
    $result.Summary = if ($actions.Count -eq 0) { 'None' } else { (@($actions | ForEach-Object { & $text $_ }) -join '; ') }
    $result
}

# Service state is read on the machine that owns it and returned as plain data, so
# the same block runs locally and through Invoke-Command and the two cannot drift.
# The raw FailureActions bytes travel as base64 so they survive remoting unchanged.
$serviceProbe = {
    $services = [System.Collections.Generic.List[object]]::new()
    foreach ($service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
        $failure = $null
        $failureNote = ''
        try {
            $registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + [string]$service.Name
            $property = Get-ItemProperty -LiteralPath $registryPath -Name 'FailureActions' -ErrorAction Stop
            $member = $property.PSObject.Properties['FailureActions']
            if ($member -and $null -ne $member.Value) {
                $failure = [Convert]::ToBase64String([byte[]]$member.Value)
            }
        } catch {
            # Absent is the ordinary case (the service has no recovery configured).
            # Only a real read failure is worth a note.
            if ($_.Exception.Message -notmatch 'does not exist|Cannot find|not found') {
                $failureNote = "FailureActions not read: $($_.Exception.Message)"
            }
        }

        $services.Add([pscustomobject]@{
                Name = [string]$service.Name
                DisplayName = [string]$service.DisplayName
                StartName = $service.StartName
                StartMode = [string]$service.StartMode
                State = [string]$service.State
                PathName = $service.PathName
                FailureActionsBase64 = $failure
                FailureNote = $failureNote
            })
    }

    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Services = @($services)
    }
}

$asOf = Get-Date
$targets = if ($ComputerName) { $ComputerName } else { @($env:COMPUTERNAME) }
$serviceRecords = [System.Collections.Generic.List[object]]::new()
$hostRecords = [System.Collections.Generic.List[object]]::new()

foreach ($target in $targets) {
    $probe = $null
    try {
        if ($target -ieq $env:COMPUTERNAME -or $target -eq 'localhost' -or $target -eq '.') {
            $probe = & $serviceProbe
        } else {
            # Without an operation timeout a wedged WinRM call holds the whole run
            # open, so one unresponsive machine would stop the estate report.
            $sessionOption = New-PSSessionOption -OperationTimeout ($RemoteTimeoutSeconds * 1000) -OpenTimeout ($RemoteTimeoutSeconds * 1000)
            $probe = Invoke-Command -ComputerName $target -ScriptBlock $serviceProbe -SessionOption $sessionOption -ErrorAction Stop
        }

        $probeServices = @(Get-OpsPropertyValue -InputObject $probe -Name 'Services' | Where-Object { $null -ne $_ })
        if ($probeServices.Count -eq 0) {
            # A Windows host always has services. An empty read means the read failed
            # quietly, and an empty list must not be taken for a clean host.
            throw 'The host returned no services, so nothing was audited.'
        }
    } catch {
        Write-Warning "Could not read services on $target : $($_.Exception.Message)"
        $hostRecords.Add([pscustomobject]@{
                ComputerName = $target
                Status = 'NotRun'
                ServiceCount = 0
                NamedAccountCount = 0
                Note = $_.Exception.Message
            })
        continue
    }

    $machineName = [string](Get-OpsPropertyValue -InputObject $probe -Name 'ComputerName')
    if (-not $machineName) { $machineName = $target }

    $namedCount = 0
    foreach ($service in $probeServices) {
        $startName = Get-OpsPropertyValue -InputObject $service -Name 'StartName'
        $accountType = Get-ServiceAccountType -StartName $startName -LocalMachineName $machineName
        $named = $accountType -in @('DomainAccount', 'LocalAccount')
        if ($named) { $namedCount++ }

        $bytes = $null
        $encoded = Get-OpsPropertyValue -InputObject $service -Name 'FailureActionsBase64'
        $noteParts = [System.Collections.Generic.List[string]]::new()
        if ($encoded) {
            try {
                $bytes = [Convert]::FromBase64String([string]$encoded)
            } catch {
                $noteParts.Add('FailureActions value was not valid data.')
            }
        }
        $recovery = ConvertFrom-ServiceFailureAction -Bytes $bytes
        if ($recovery.Note) { $noteParts.Add($recovery.Note) }
        $readNote = [string](Get-OpsPropertyValue -InputObject $service -Name 'FailureNote')
        if ($readNote) { $noteParts.Add($readNote) }

        $serviceRecords.Add([pscustomobject]@{
                ComputerName = $machineName
                ServiceName = Join-OpsValue (Get-OpsPropertyValue -InputObject $service -Name 'Name')
                DisplayName = Join-OpsValue (Get-OpsPropertyValue -InputObject $service -Name 'DisplayName')
                StartName = Join-OpsValue $startName
                AccountType = $accountType
                NamedAccount = $named
                StartMode = Join-OpsValue (Get-OpsPropertyValue -InputObject $service -Name 'StartMode')
                State = Join-OpsValue (Get-OpsPropertyValue -InputObject $service -Name 'State')
                PathExecutable = Get-ServiceExecutablePath -PathName ([string](Get-OpsPropertyValue -InputObject $service -Name 'PathName'))
                RecoveryConfigured = [bool]$recovery.Configured
                FirstFailure = $recovery.First
                SecondFailure = $recovery.Second
                SubsequentFailures = $recovery.Subsequent
                RecoveryResetSeconds = $recovery.ResetPeriodSeconds
                RecoveryActions = $recovery.Summary
                Note = ($noteParts -join ' ')
            })
    }

    $hostRecords.Add([pscustomobject]@{
            ComputerName = $machineName
            Status = 'Read'
            ServiceCount = $probeServices.Count
            NamedAccountCount = $namedCount
            Note = ''
        })
}

$allServices = @($serviceRecords)
$namedServices = @($allServices | Where-Object { $_.NamedAccount })
$reportedServices = if ($NamedAccountOnly) { $namedServices } else { $allServices }

$runDirectory = Resolve-OpsRunDirectory -OutputDirectory $OutputDirectory -Prefix $OutputPrefix
$exports = @(
    Export-OpsReport -Name 'services' -Record $reportedServices -Directory $runDirectory
    Export-OpsReport -Name 'named-account-services' -Record $namedServices -Directory $runDirectory
    Export-OpsReport -Name 'hosts' -Record @($hostRecords) -Directory $runDirectory
)

$typeCounts = [ordered]@{}
foreach ($typeName in $accountTypeNames) {
    $typeCounts[$typeName] = @($allServices | Where-Object { $_.AccountType -eq $typeName }).Count
}

$notRunHosts = @($hostRecords | Where-Object { $_.Status -eq 'NotRun' })

$summary = [pscustomobject]@{
    GeneratedAt = $asOf
    OutputDirectory = $runDirectory
    ComputersQueried = @($targets).Count
    HostsRead = @($hostRecords | Where-Object { $_.Status -eq 'Read' }).Count
    HostsNotRun = $notRunHosts.Count
    NotRunComputers = @($notRunHosts | ForEach-Object { $_.ComputerName })
    NamedAccountOnly = $NamedAccountOnly.IsPresent
    ServicesRead = $allServices.Count
    NamedAccountServices = $namedServices.Count
    NamedAccountRunningServices = @($namedServices | Where-Object { $_.State -eq 'Running' }).Count
    AccountTypeCounts = [pscustomobject]$typeCounts
    Exports = @($exports)
}

Export-OpsSummary -Summary $summary -Directory $runDirectory
