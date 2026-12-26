<#
.SYNOPSIS
Shared host-context detection (join state, VDI session host, MDM management) and org settings file reader for the windows-hardening scripts.

.DESCRIPTION
Instructions:
- Import with a path relative to the calling script, not by module name, because this module is
  not installed to a PSModulePath:
  Import-Module (Join-Path $PSScriptRoot '..\..\..\modules\OpsToolkit.Hardening') -Force
- Every probe here is read-only. A probe that fails leaves its field at $null (or 'Unknown') and
  adds a reason to Notes and the field to Unread. An undetermined fact is never folded into a
  guess: a script that gates on a fact must treat $null as "cannot prove it is safe".
- Test hooks, read only when the matching parameter is not bound, and named OPSTOOLKIT_TEST_* so
  they are never set in production:
  OPSTOOLKIT_TEST_DSREGCMD_PATH  path of a stand-in for dsregcmd.exe (the way -DismPath works in
                                 Set-WindowsNetworkProtocolHardening.ps1).
  OPSTOOLKIT_TEST_HOSTFACTS      JSON text that replaces the registry, service and CIM probes. A
                                 stub function defined in a test runner is not visible from inside
                                 a module, so a child-process integration test cannot shadow those
                                 cmdlets; this hook is the substitute. Properties, each optional:
                                 RdInfraAgentKey, RdAgentService ('present', 'absent' or 'error'),
                                 Enrollments (array of ProviderID strings, 'absent' or 'error'),
                                 Manufacturer and Model (strings) or ComputerSystem ('error'),
                                 ProductType (1, 2 or 3, or 'error') and InstalledRoles (array of
                                 role names, possibly empty, or 'error') for the server probes.
                                 A property left out falls through to the real probe.
  OPSTOOLKIT_TEST_ORGSETTINGS_PATH  path of a stand-in for %ProgramData%\OpsToolkit\settings.json,
                                 read by Get-OpsOrgSettings when -Path is not bound. A test never
                                 reads the real ProgramData file.

Purpose:
Twenty scripts need the same answers to the same questions: how is this host joined, is it a
VDI session host, is it MDM managed. Separate copies drift, so the detection lives here once and
each script imports it. The org settings reader sits here for the same reason: the off-host
destinations (event forwarding, BitLocker key backup) are named once in one file, never per script.

Detection facts NOT verified on a real host (the module is tested only with stand-ins; copy this
list into the VDI run sheet and tick each one on a real session host):
1. dsregcmd.exe /status prints the lines 'AzureAdJoined : YES|NO', 'DomainJoined : YES|NO' and
   'WorkplaceJoined : YES|NO' with those English key names on every supported build and language.
2. AzureAdJoined YES with DomainJoined NO is an Entra-only device, YES with YES is hybrid; a
   device that is only workplace-registered reads as Workgroup here.
3. HKLM:\SOFTWARE\Microsoft\RDInfraAgent exists on an Azure Virtual Desktop session host and does
   not exist on a physical or non-AVD machine. It is also expected on Windows 365 Cloud PCs,
   which are reported as session hosts too.
4. The RDAgentBootLoader service exists on an Azure Virtual Desktop session host and nowhere else.
5. A device enrolled in Intune has a subkey of HKLM:\SOFTWARE\Microsoft\Enrollments whose
   ProviderID is 'MS DM Server', and a stale enrollment left behind after unenrolling keeps the
   subkey, so IsMdmManaged can read $true for a device that is no longer managed.
6. Win32_ComputerSystem Manufacturer and Model name the common hypervisors with the strings
   matched in Get-OpsVmProbe ('Virtual Machine', VMware, VirtualBox, KVM, QEMU, HVM domU,
   Parallels); an unlisted hypervisor reads as not a virtual machine.
7. dsregcmd.exe /status returns promptly and exits 0 on a healthy host; no timeout guards it.

.NOTES
Status:
Active module. Not yet exercised on a real machine (hard-elevated-run).
#>

Set-StrictMode -Version 3.0

# Reads the OPSTOOLKIT_TEST_HOSTFACTS fixture, or $null when the hook is not set. A fixture that
# is not valid JSON is a test mistake and throws rather than silently falling through to real probes.
function Get-OpsHostFactFixture {
    $text = [string][System.Environment]::GetEnvironmentVariable('OPSTOOLKIT_TEST_HOSTFACTS')
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $text | ConvertFrom-Json -ErrorAction Stop
}

function Get-OpsFixtureValue {
    param($Fixture, [Parameter(Mandatory = $true)][string]$Name)
    if ($null -ne $Fixture -and $Fixture.PSObject.Properties[$Name]) { return , $Fixture.PSObject.Properties[$Name].Value }
    return $null
}

# Returns @{ State = 'present'|'absent'|'error'; Reason = <text> } for one registry key.
function Get-OpsRegistryKeyProbe {
    param([Parameter(Mandatory = $true)][string]$Path, [string]$FixtureName, $Fixture)
    $fixed = if ($FixtureName) { Get-OpsFixtureValue -Fixture $Fixture -Name $FixtureName } else { $null }
    if ($null -ne $fixed) {
        $state = [string]@($fixed)[0]
        return @{ State = $state; Reason = "fixture value '$state'" }
    }
    try {
        $null = Get-Item -LiteralPath $Path -ErrorAction Stop
        @{ State = 'present'; Reason = '' }
    } catch [System.Management.Automation.ItemNotFoundException] {
        @{ State = 'absent'; Reason = '' }
    } catch {
        @{ State = 'error'; Reason = "could not read ${Path}: $($_.Exception.Message)" }
    }
}

# Returns @{ State = 'present'|'absent'|'error'; Reason = <text> } for one service name.
function Get-OpsServiceProbe {
    param([Parameter(Mandatory = $true)][string]$Name, [string]$FixtureName, $Fixture)
    $fixed = if ($FixtureName) { Get-OpsFixtureValue -Fixture $Fixture -Name $FixtureName } else { $null }
    if ($null -ne $fixed) {
        $state = [string]@($fixed)[0]
        return @{ State = $state; Reason = "fixture value '$state'" }
    }
    try {
        $hit = @(Get-Service -ErrorAction Stop | Where-Object { $_.Name -eq $Name })
        if ($hit.Count -gt 0) { @{ State = 'present'; Reason = '' } } else { @{ State = 'absent'; Reason = '' } }
    } catch {
        @{ State = 'error'; Reason = "could not list services: $($_.Exception.Message)" }
    }
}

# Returns @{ State = 'present'|'absent'|'error'; Reason; Providers = string[] } for the MDM
# enrollment subkeys. 'present' means at least one subkey names a ProviderID; Providers lists them.
function Get-OpsEnrollmentProbe {
    param($Fixture)
    $fixed = Get-OpsFixtureValue -Fixture $Fixture -Name 'Enrollments'
    if ($null -ne $fixed) {
        $values = @($fixed)
        if ($values.Count -eq 1 -and "$($values[0])" -in @('absent', 'error')) {
            return @{ State = "$($values[0])"; Reason = "fixture value '$($values[0])'"; Providers = @() }
        }
        return @{ State = 'present'; Reason = ''; Providers = @($values | ForEach-Object { "$_" }) }
    }
    $root = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
    try {
        $keys = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)
    } catch [System.Management.Automation.ItemNotFoundException] {
        return @{ State = 'absent'; Reason = ''; Providers = @() }
    } catch {
        return @{ State = 'error'; Reason = "could not list ${root}: $($_.Exception.Message)"; Providers = @() }
    }
    $providers = [System.Collections.Generic.List[string]]::new()
    $failed = [System.Collections.Generic.List[string]]::new()
    foreach ($key in $keys) {
        try {
            $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
            if ($null -ne $props -and $props.PSObject.Properties['ProviderID']) {
                $providers.Add("$($props.PSObject.Properties['ProviderID'].Value)")
            }
        } catch {
            $failed.Add("$($key.PSChildName): $($_.Exception.Message)")
        }
    }
    # A subkey that could not be read might have been the MDM one, so any failure makes the state
    # 'error'; the caller still reports $true when a readable subkey already named the MDM provider.
    $state = if ($failed.Count -gt 0) { 'error' } elseif ($providers.Count -gt 0) { 'present' } else { 'absent' }
    $reason = if ($failed.Count -gt 0) { "could not read enrollment subkey(s): $($failed -join '; ')" } else { '' }
    @{ State = $state; Reason = $reason; Providers = @($providers) }
}

# Returns @{ State = 'present'|'error'; Reason; Text = '<manufacturer> <model>' } from Win32_ComputerSystem.
function Get-OpsComputerSystemProbe {
    param($Fixture)
    $fixedState = Get-OpsFixtureValue -Fixture $Fixture -Name 'ComputerSystem'
    if ($null -ne $fixedState -and "$(@($fixedState)[0])" -eq 'error') {
        return @{ State = 'error'; Reason = "fixture value 'error'"; Text = '' }
    }
    $maker = Get-OpsFixtureValue -Fixture $Fixture -Name 'Manufacturer'
    $model = Get-OpsFixtureValue -Fixture $Fixture -Name 'Model'
    if ($null -ne $maker -or $null -ne $model) {
        return @{ State = 'present'; Reason = ''; Text = "$(@($maker)[0]) $(@($model)[0])".Trim() }
    }
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $text = ''
        if ($null -ne $cs) {
            $parts = foreach ($field in 'Manufacturer', 'Model') {
                if ($cs.PSObject.Properties[$field]) { "$($cs.PSObject.Properties[$field].Value)" }
            }
            $text = ($parts -join ' ').Trim()
        }
        if ([string]::IsNullOrWhiteSpace($text)) { return @{ State = 'error'; Reason = 'Win32_ComputerSystem returned no Manufacturer or Model'; Text = '' } }
        @{ State = 'present'; Reason = ''; Text = $text }
    } catch {
        @{ State = 'error'; Reason = "could not read Win32_ComputerSystem: $($_.Exception.Message)"; Text = '' }
    }
}

# True when the Manufacturer/Model text names a common hypervisor. Pure.
function Get-OpsVmProbe {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $Text -match 'Virtual Machine|VMware|VirtualBox|KVM|QEMU|HVM domU|Parallels'
}

# Runs dsregcmd /status and returns @{ Ran = bool; Text = string; Reason = string }. Never throws.
function Invoke-OpsDsregcmd {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $global:LASTEXITCODE = 0
        $lines = @(& $Path /status 2>&1 | ForEach-Object { "$_" })
        $code = $global:LASTEXITCODE
        if ($code -ne 0) { return @{ Ran = $false; Text = ''; Reason = "dsregcmd exited with code $code" } }
        @{ Ran = $true; Text = ($lines -join "`n"); Reason = '' }
    } catch {
        @{ Ran = $false; Text = ''; Reason = "dsregcmd could not be run: $($_.Exception.Message)" }
    }
}

# Returns $true for YES, $false for NO, $null when the line is missing or says anything else. Pure.
function ConvertFrom-OpsDsregFlag {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string]$Name)
    $m = [regex]::Match($Text, "(?im)^\s*$([regex]::Escape($Name))\s*:\s*(?<v>YES|NO)\s*$")
    if (-not $m.Success) { return $null }
    $m.Groups['v'].Value.ToUpperInvariant() -eq 'YES'
}

function Get-OpsHostContext {
    <#
    .SYNOPSIS
    Return one object describing how this host is joined, whether it is a VDI session host, and whether MDM manages it.

    .DESCRIPTION
    Reads dsregcmd /status, the RDInfraAgent registry key, the RDAgentBootLoader service, the MDM
    enrollment keys and Win32_ComputerSystem, read-only. Any probe that cannot answer leaves its
    field $null (JoinType and Platform say 'Unknown'), adds a reason to Notes and the field name to
    Unread. Nothing is guessed: a caller that gates on IsAvdSessionHost must treat $null as
    "could not prove this is not a session host".

    IsAvdSessionHost is $true when the RDInfraAgent key or the RDAgentBootLoader service exists,
    even if the other probe failed; $false only when both probes ran and found nothing; otherwise
    $null.

    Platform is 'VDI' for an AVD session host, 'Physical' for a host that is not one and is not a
    virtual machine, 'VirtualMachine' for a virtual machine that is not one, and 'Unknown' when
    either answer is missing.

    .PARAMETER DsregcmdPath
    Path of dsregcmd.exe. Defaults to dsregcmd.exe on the PATH, or the
    OPSTOOLKIT_TEST_DSREGCMD_PATH environment variable when set. Tests pass a stand-in; the real
    one is never needed to test this function.

    .OUTPUTS
    PSCustomObject with JoinType (EntraJoined, HybridJoined, DomainJoined, Workgroup, Unknown),
    AzureAdJoined, DomainJoined, WorkplaceJoined, IsAvdSessionHost, IsMdmManaged, IsVirtualMachine
    (each $true, $false or $null), Platform (Physical, VirtualMachine, VDI, Unknown), Notes
    (string[], one reason per failed probe) and Unread (string[], the fields left undetermined).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$DsregcmdPath
    )

    $notes = [System.Collections.Generic.List[string]]::new()
    $unread = [System.Collections.Generic.List[string]]::new()
    $fixture = Get-OpsHostFactFixture

    if (-not $PSBoundParameters.ContainsKey('DsregcmdPath')) {
        $fromEnv = [string][System.Environment]::GetEnvironmentVariable('OPSTOOLKIT_TEST_DSREGCMD_PATH')
        $DsregcmdPath = if ($fromEnv) { $fromEnv } else { 'dsregcmd.exe' }
    }

    # Join state.
    $dsreg = Invoke-OpsDsregcmd -Path $DsregcmdPath
    $flags = @{ AzureAdJoined = $null; DomainJoined = $null; WorkplaceJoined = $null }
    if ($dsreg.Ran) {
        foreach ($name in @($flags.Keys)) {
            $flags[$name] = ConvertFrom-OpsDsregFlag -Text $dsreg.Text -Name $name
            if ($null -eq $flags[$name]) {
                $notes.Add("${name}: no 'YES' or 'NO' line in dsregcmd /status output")
                $unread.Add($name)
            }
        }
    } else {
        foreach ($name in @($flags.Keys)) {
            $notes.Add("${name}: $($dsreg.Reason)")
            $unread.Add($name)
        }
    }
    $joinType = 'Unknown'
    if ($null -ne $flags.AzureAdJoined -and $null -ne $flags.DomainJoined) {
        $joinType = if ($flags.AzureAdJoined -and $flags.DomainJoined) { 'HybridJoined' }
        elseif ($flags.AzureAdJoined) { 'EntraJoined' }
        elseif ($flags.DomainJoined) { 'DomainJoined' }
        else { 'Workgroup' }
    } else {
        $unread.Add('JoinType')
    }

    # AVD session host: either marker proves it; both absent proves it is not; anything else is unknown.
    $key = Get-OpsRegistryKeyProbe -Path 'HKLM:\SOFTWARE\Microsoft\RDInfraAgent' -FixtureName 'RdInfraAgentKey' -Fixture $fixture
    $svc = Get-OpsServiceProbe -Name 'RDAgentBootLoader' -FixtureName 'RdAgentService' -Fixture $fixture
    $isAvd = $null
    if ($key.State -eq 'present' -or $svc.State -eq 'present') {
        $isAvd = $true
    } elseif ($key.State -eq 'absent' -and $svc.State -eq 'absent') {
        $isAvd = $false
    } else {
        foreach ($probe in @($key, $svc)) {
            if ($probe.State -eq 'error') { $notes.Add("IsAvdSessionHost: $($probe.Reason)") }
        }
        $unread.Add('IsAvdSessionHost')
    }

    # MDM management.
    $enroll = Get-OpsEnrollmentProbe -Fixture $fixture
    $isMdm = $null
    if (@($enroll.Providers | Where-Object { $_ -eq 'MS DM Server' }).Count -gt 0) {
        $isMdm = $true
    } elseif ($enroll.State -in @('absent', 'present')) {
        $isMdm = $false
    } else {
        $notes.Add("IsMdmManaged: $($enroll.Reason)")
        $unread.Add('IsMdmManaged')
    }
    # An unreadable subkey does not change a $true answer, but it is still recorded.
    if ($null -ne $isMdm -and $enroll.Reason) { $notes.Add("IsMdmManaged: $($enroll.Reason)") }

    # Virtual machine.
    $cs = Get-OpsComputerSystemProbe -Fixture $fixture
    $isVm = $null
    if ($cs.State -eq 'present') {
        $isVm = [bool](Get-OpsVmProbe -Text $cs.Text)
    } else {
        $notes.Add("IsVirtualMachine: $($cs.Reason)")
        $unread.Add('IsVirtualMachine')
    }

    $platform = if ($isAvd -eq $true) { 'VDI' }
    elseif ($null -eq $isAvd -or $null -eq $isVm) { 'Unknown' }
    elseif ($isVm) { 'VirtualMachine' }
    else { 'Physical' }
    if ($platform -eq 'Unknown') { $unread.Add('Platform') }

    [pscustomobject]@{
        JoinType = $joinType
        AzureAdJoined = $flags.AzureAdJoined
        DomainJoined = $flags.DomainJoined
        WorkplaceJoined = $flags.WorkplaceJoined
        IsAvdSessionHost = $isAvd
        IsMdmManaged = $isMdm
        IsVirtualMachine = $isVm
        Platform = $platform
        Notes = @($notes)
        Unread = @($unread | Select-Object -Unique)
    }
}

# Returns @{ State = 'present'|'error'; Reason; ProductType = <1, 2 or 3> or $null } from Win32_OperatingSystem.
# 1 is a workstation, 2 a domain controller, 3 a server. Anything else, or a failed read, is 'error'.
function Get-OpsServerProductTypeProbe {
    param($Fixture)
    $fixed = Get-OpsFixtureValue -Fixture $Fixture -Name 'ProductType'
    $raw = $null
    if ($null -ne $fixed) {
        $raw = @($fixed)[0]
        if ("$raw" -eq 'error') { return @{ State = 'error'; Reason = "fixture value 'error'"; ProductType = $null } }
    } else {
        try {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            if ($null -ne $os -and $os.PSObject.Properties['ProductType']) { $raw = $os.PSObject.Properties['ProductType'].Value }
        } catch {
            return @{ State = 'error'; Reason = "could not read Win32_OperatingSystem: $($_.Exception.Message)"; ProductType = $null }
        }
    }
    $number = 0
    if ($null -eq $raw -or -not [int]::TryParse("$raw", [ref]$number) -or $number -lt 1 -or $number -gt 3) {
        return @{ State = 'error'; Reason = "Win32_OperatingSystem ProductType '$raw' is not 1, 2 or 3"; ProductType = $null }
    }
    @{ State = 'present'; Reason = ''; ProductType = $number }
}

# Returns @{ State = 'present'|'error'; Reason; Roles = string[] } for the installed Windows Server roles and features
# (Get-WindowsFeature, ServerManager module). 'present' with an empty Roles list means the list was read and
# nothing is installed; 'error' means it could not be read, including a missing ServerManager module, and a caller
# must never treat that as "not installed".
function Get-OpsServerRoleProbe {
    param($Fixture)
    $fixed = Get-OpsFixtureValue -Fixture $Fixture -Name 'InstalledRoles'
    if ($null -ne $fixed) {
        $values = @($fixed)
        if ($values.Count -eq 1 -and "$($values[0])" -eq 'error') { return @{ State = 'error'; Reason = "fixture value 'error'"; Roles = @() } }
        return @{ State = 'present'; Reason = ''; Roles = @($values | ForEach-Object { "$_" }) }
    }
    try {
        if (-not (Get-Module -ListAvailable -Name ServerManager)) {
            return @{ State = 'error'; Reason = 'the ServerManager module is not available'; Roles = @() }
        }
        Import-Module ServerManager -ErrorAction Stop
        $features = @(Get-WindowsFeature -ErrorAction Stop)
        if ($features.Count -eq 0) { return @{ State = 'error'; Reason = 'Get-WindowsFeature returned no features'; Roles = @() } }
        $roles = [System.Collections.Generic.List[string]]::new()
        foreach ($feature in $features) {
            $installed = $feature.PSObject.Properties['Installed']
            $name = $feature.PSObject.Properties['Name']
            if ($null -eq $installed -or $null -eq $name) { return @{ State = 'error'; Reason = 'Get-WindowsFeature output has no Name or Installed'; Roles = @() } }
            if ($installed.Value -eq $true) { $roles.Add("$($name.Value)") }
        }
        @{ State = 'present'; Reason = ''; Roles = @($roles) }
    } catch {
        @{ State = 'error'; Reason = "could not read installed roles: $($_.Exception.Message)"; Roles = @() }
    }
}

function Get-OpsServerProductType {
    <#
    .SYNOPSIS
    Return the operating system ProductType (1 workstation, 2 domain controller, 3 server), or $null when it could not be read.

    .DESCRIPTION
    Reads Win32_OperatingSystem, or the ProductType property of the OPSTOOLKIT_TEST_HOSTFACTS fixture
    (a number, or 'error'). A failed or out-of-range read leaves ProductType $null and says why in Reason.
    A caller must treat $null as "cannot prove this is a server".

    .OUTPUTS
    PSCustomObject with ProductType (int or $null), Read (bool) and Reason (string).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $probe = Get-OpsServerProductTypeProbe -Fixture (Get-OpsHostFactFixture)
    [pscustomobject]@{ ProductType = $probe.ProductType; Read = ($probe.State -eq 'present'); Reason = [string]$probe.Reason }
}

function Get-OpsServerRole {
    <#
    .SYNOPSIS
    Return the installed Windows Server role and feature names, and whether the list could be read.

    .DESCRIPTION
    Reads Get-WindowsFeature (ServerManager module), or the InstalledRoles property of the
    OPSTOOLKIT_TEST_HOSTFACTS fixture (an array of names, or 'error'). Read is $false when the module is
    missing or the call fails; Roles is then empty, which does not mean nothing is installed. A caller
    must check Read before treating a missing role as absent.

    .OUTPUTS
    PSCustomObject with Roles (string[]), Read (bool) and Reason (string).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $probe = Get-OpsServerRoleProbe -Fixture (Get-OpsHostFactFixture)
    [pscustomobject]@{ Roles = @($probe.Roles); Read = ($probe.State -eq 'present'); Reason = [string]$probe.Reason }
}

# One section of the org settings result. Carries only the type's own field, so a stray property
# in the file (a secret typed in the wrong place) is never copied into a report.
function New-OpsOrgSection {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Configured', 'NotConfigured', 'Invalid')][string]$Status,
        [string]$Type, [string]$Reason, [hashtable]$Field = @{}, [Parameter(Mandatory = $true)][string[]]$FieldName
    )
    $o = [ordered]@{ Status = $Status; Type = if ($Type) { $Type } else { $null } }
    foreach ($name in $FieldName) { $o[$name] = if ($Field.ContainsKey($name)) { $Field[$name] } else { $null } }
    $o['Reason'] = $Reason
    [pscustomobject]$o
}

# Returns the section object for one section of the parsed settings file. Never throws and never
# echoes a value from the file: a reason names the field, not what it held.
function ConvertTo-OpsOrgSection {
    param($Root, [Parameter(Mandatory = $true)][string]$Section, [Parameter(Mandatory = $true)][string[]]$FieldName)

    if (-not $Root.PSObject.Properties[$Section] -or $null -eq $Root.PSObject.Properties[$Section].Value) {
        return New-OpsOrgSection -Status NotConfigured -Reason "not configured: $Section section is missing" -FieldName $FieldName
    }
    $node = $Root.PSObject.Properties[$Section].Value
    if ($node -isnot [pscustomobject]) {
        return New-OpsOrgSection -Status Invalid -Reason "$Section is not a JSON object" -FieldName $FieldName
    }
    $typeProp = $node.PSObject.Properties['Type']
    if (-not $typeProp -or $null -eq $typeProp.Value) {
        return New-OpsOrgSection -Status Invalid -Reason "$Section has no Type" -FieldName $FieldName
    }
    $type = $typeProp.Value
    $valid = if ($Section -eq 'EventDestination') { @('WEF', 'AzureMonitorAgent', 'Share') } else { @('EntraId', 'ActiveDirectory', 'Folder') }
    # Exact, case-sensitive match: a near-miss spelling is never guessed into a real type.
    if ($type -isnot [string] -or $type -cnotin $valid) {
        return New-OpsOrgSection -Status Invalid -Reason "$Section Type is not one of $($valid -join ', ')" -FieldName $FieldName
    }

    # The one extra field a type needs, and the rule it must meet.
    $need = switch ($type) {
        'WEF' { @{ Name = 'SubscriptionManager'; Pattern = '^Server=https?://[^\s,]+(,[^\s,]+)*$'; Rule = 'a Server=http(s)://... subscription manager string' } }
        'Share' { @{ Name = 'SharePath'; Pattern = '^\\\\[^\\\s]+\\[^\\\s]+'; Rule = 'a UNC path such as \\server\share' } }
        'Folder' { @{ Name = 'FolderPath'; Pattern = $null; Rule = 'a rooted path' } }
        default { $null }
    }
    if ($null -eq $need) {
        return New-OpsOrgSection -Status Configured -Type $type -Reason '' -FieldName $FieldName
    }
    $prop = $node.PSObject.Properties[$need.Name]
    $text = if ($prop) { $prop.Value } else { $null }
    if ($text -isnot [string] -or [string]::IsNullOrWhiteSpace($text)) {
        return New-OpsOrgSection -Status Invalid -Type $type -Reason "$Section Type $type needs a non-empty $($need.Name)" -FieldName $FieldName
    }
    if ($text.Length -gt 1024 -or $text -match '[\x00-\x1F]') {
        return New-OpsOrgSection -Status Invalid -Type $type -Reason "$($need.Name) is too long or holds control characters" -FieldName $FieldName
    }
    $ok = if ($need.Pattern) { $text -match $need.Pattern } else { [System.IO.Path]::IsPathRooted($text) }
    if (-not $ok) {
        return New-OpsOrgSection -Status Invalid -Type $type -Reason "$($need.Name) is not $($need.Rule)" -FieldName $FieldName
    }
    New-OpsOrgSection -Status Configured -Type $type -Reason '' -Field @{ $need.Name = $text } -FieldName $FieldName
}

function Get-OpsOrgSettings {
    <#
    .SYNOPSIS
    Read the org settings file that names the off-host destinations for event forwarding and BitLocker recovery key backup.

    .DESCRIPTION
    Reads %ProgramData%\OpsToolkit\settings.json, a file pushed once by Intune or Group Policy so
    every operator's run uses the same destinations. Read-only and never throws for a bad file, and
    never guesses: a missing file or section is NotConfigured, and malformed JSON, a wrong
    SchemaVersion, an unknown Type or a missing field for the Type is Invalid with a reason. A reason
    names the field and never repeats a value from the file. The file holds no secrets, and only the
    fields below are copied out, so a stray property is never echoed.

    Schema (SchemaVersion 1):
    {
      "SchemaVersion": 1,
      "EventDestination": { "Type": "WEF" | "AzureMonitorAgent" | "Share",
                            "SubscriptionManager": "Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60",
                            "SharePath": "\\server.example.com\logs" },
      "BitLockerKeyBackup": { "Type": "EntraId" | "ActiveDirectory" | "Folder",
                              "FolderPath": "\\server.example.com\keys" }
    }
    SubscriptionManager is required for WEF, SharePath for Share and FolderPath for Folder (written
    with doubled backslashes in the JSON). AzureMonitorAgent, EntraId and ActiveDirectory need no
    field on the host.

    .PARAMETER Path
    Settings file to read. Defaults to the OPSTOOLKIT_TEST_ORGSETTINGS_PATH environment variable
    when set (a test hook, never set in production), otherwise %ProgramData%\OpsToolkit\settings.json.

    .OUTPUTS
    PSCustomObject with Path, FileState (Present, Missing, Unreadable, Invalid), EventDestination
    (Status, Type, SubscriptionManager, SharePath, Reason) and BitLockerKeyBackup (Status, Type,
    FolderPath, Reason). Status is Configured, NotConfigured or Invalid.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    if (-not $PSBoundParameters.ContainsKey('Path')) {
        $fromEnv = [string][System.Environment]::GetEnvironmentVariable('OPSTOOLKIT_TEST_ORGSETTINGS_PATH')
        if ($fromEnv) {
            $Path = $fromEnv
        } else {
            $base = [string][System.Environment]::GetEnvironmentVariable('ProgramData')
            if (-not $base) { $base = [System.Environment]::GetFolderPath('CommonApplicationData') }
            $Path = Join-Path $base 'OpsToolkit\settings.json'
        }
    }
    $eventFields = @('SubscriptionManager', 'SharePath')
    $keyFields = @('FolderPath')
    $whole = {
        param([string]$State, [string]$Status, [string]$Reason)
        [pscustomobject]@{
            Path = $Path
            FileState = $State
            EventDestination = New-OpsOrgSection -Status $Status -Reason $Reason -FieldName $eventFields
            BitLockerKeyBackup = New-OpsOrgSection -Status $Status -Reason $Reason -FieldName $keyFields
        }
    }

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return (& $whole 'Missing' 'NotConfigured' 'not configured: the org settings file does not exist')
    }
    try {
        $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    } catch {
        return (& $whole 'Unreadable' 'NotConfigured' 'not configured: the org settings file could not be read')
    }
    if ([string]::IsNullOrWhiteSpace($text)) {
        return (& $whole 'Invalid' 'Invalid' 'the org settings file is empty')
    }
    try {
        $root = $text | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return (& $whole 'Invalid' 'Invalid' 'the org settings file is not valid JSON')
    }
    if ($root -isnot [pscustomobject]) {
        return (& $whole 'Invalid' 'Invalid' 'the org settings file is not a JSON object')
    }
    $version = if ($root.PSObject.Properties['SchemaVersion']) { $root.PSObject.Properties['SchemaVersion'].Value } else { $null }
    if (($version -isnot [int] -and $version -isnot [long]) -or $version -ne 1) {
        return (& $whole 'Invalid' 'Invalid' 'SchemaVersion is missing or is not 1')
    }

    [pscustomobject]@{
        Path = $Path
        FileState = 'Present'
        EventDestination = ConvertTo-OpsOrgSection -Root $root -Section 'EventDestination' -FieldName $eventFields
        BitLockerKeyBackup = ConvertTo-OpsOrgSection -Root $root -Section 'BitLockerKeyBackup' -FieldName $keyFields
    }
}

function Get-OpsPolicyOverrideNote {
    <#
    .SYNOPSIS
    Return the one-sentence warning that policy may override local writes, or $null when no policy source applies.

    .DESCRIPTION
    A domain or hybrid joined host may take Group Policy, and an MDM managed host takes Intune
    policy; either can overwrite a value a local script wrote, now or at the next refresh. When the
    join type or MDM state could not be read, the note says so instead of implying that no policy
    applies. An Entra-joined or standalone host that was read cleanly and is not MDM managed has no
    policy source and gets $null. The note does not detect which settings conflict.

    .PARAMETER HostContext
    The object returned by Get-OpsHostContext.

    .OUTPUTS
    String, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [pscustomobject]$HostContext
    )

    $joinType = [string]$HostContext.JoinType
    $mdm = $HostContext.IsMdmManaged
    $sources = [System.Collections.Generic.List[string]]::new()
    if ($joinType -in @('DomainJoined', 'HybridJoined')) { $sources.Add("Group Policy ($joinType)") }
    if ($mdm -eq $true) { $sources.Add('MDM policy (enrolled)') }
    if ($sources.Count -gt 0) {
        return "This host is managed by $($sources -join ' and '): policy may override the local values this script writes, and a later policy refresh can revert them. Conflicting settings are not detected; check the policy owner."
    }
    if ($joinType -eq 'Unknown' -or $null -eq $mdm) {
        return 'Could not determine whether Group Policy or MDM manages this host (see HostContext Unread); if one does, it may override the local values this script writes.'
    }
    $null
}

Export-ModuleMember -Function @(
    'Get-OpsHostContext'
    'Get-OpsOrgSettings'
    'Get-OpsPolicyOverrideNote'
    'Get-OpsServerProductType'
    'Get-OpsServerRole'
)
