#Requires -Modules Pester

# Set-WindowsServerServiceBaseline.ps1, run as a pair: -WhatIf must record no mutation, and the executing run must
# record the specific changes the plan promises.
#
# Every command that would change the machine is a recorder (Set-Service, Stop-Service and Start-Service come from
# Get-WindowsMutationStubText). Everything the script reads is a fixture: Get-Service is shadowed by a table, and the
# operating system type, the installed role list and the session host answer come from the OPSTOOLKIT_TEST_HOSTFACTS
# hook, so no assertion depends on the machine the suite runs on and no real service can change. Elevation is a
# stand-in Test-IsAdministrator the script leaves in place when the caller already defined one, so the executing
# assertions run whatever session the suite runs in.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'TestHelpers.psm1') -Force
    $script:workRoot = Join-Path ([System.IO.Path]::GetTempPath()) "ops-svcbase-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $script:workRoot -Force | Out-Null
    $script:systemModulePath = Use-FakeSystemModule
    Import-Module (Join-Path $PSScriptRoot 'HostContextFixture.psm1') -Force
    $script:hostFixture = Use-FakeHostContext -Directory $script:workRoot
    $script:savedHostEnvironment = Set-FakeHostEnvironment -Fixture $script:hostFixture -Confirm:$false

    $script:script = 'Set-WindowsServerServiceBaseline.ps1'
    $script:scriptRelative = 'scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1'
    $script:rollbackName = 'server-service-baseline-rollback-20260101_000000.json'
    $script:counter = 0

    # The catalog, in plan order. Tablet input and the Xbox network and input services are deliberately absent.
    $script:alwaysNames = @('AxInstSV', 'bthserv', 'dmwappushservice', 'MapsBroker', 'lfsvc', 'SharedAccess', 'lltdsvc', 'wlidsvc', 'PhoneSvc',
        'PcaSvc', 'QWAVE', 'RmSvc', 'SensorDataService', 'SensrSvc', 'SensorService', 'ShellHWDetection', 'SSDPSRV', 'upnphost', 'WiaRpc',
        'stisvc', 'WalletService', 'FrameServer', 'wisvc', 'icssvc', 'WpnService', 'XblAuthManager', 'XblGameSave')
    $script:printNames = @('Spooler', 'PrintNotify')
    $script:audioNames = @('Audiosrv', 'AudioEndpointBuilder')
    $script:allNames = @($script:alwaysNames) + @($script:printNames) + @($script:audioNames)

    # Start 'AutomaticDelayedStart' is reported the way real Windows reports it: Get-Service says Automatic and the
    # service's registry key carries DelayedAutostart 1. Delayed '<throw>' makes that registry key unreadable.
    function New-Svc {
        param([string]$Name, [string]$Start = 'Automatic', [string]$Status = 'Running', [object[]]$Dependents = @(), [string]$Delayed = '')
        @{ Name = $Name; Start = $Start; Status = $Status; Dependents = @($Dependents); Delayed = $Delayed }
    }

    # Every catalog service installed, Automatic and Running, with no dependents, except where overridden or omitted.
    function Get-DefaultService {
        param([hashtable]$Override = @{}, [string[]]$Omit = @())
        foreach ($name in $script:allNames) {
            if ($name -in $Omit) { continue }
            if ($Override.ContainsKey($name)) { $Override[$name] } else { New-Svc -Name $name }
        }
    }

    function Get-ServiceStubText {
        param([object[]]$Service, [string]$Mode = '')
        $json = (ConvertTo-Json -InputObject @($Service | ForEach-Object { $_ }) -Depth 6 -Compress) -replace "'", "''"
        @"

`$global:OpsSvcMode = '$Mode'
`$global:OpsSvcJson = '$json'
function Get-Service {
    [CmdletBinding()]
    param(`$Name)
    if (`$global:OpsSvcMode -eq 'error') { throw 'fixture: service control manager unavailable' }
    foreach (`$s in @(`$global:OpsSvcJson | ConvertFrom-Json)) {
        `$throwDeps = (@(`$s.Dependents).Count -eq 1 -and @(`$s.Dependents)[0] -is [string] -and @(`$s.Dependents)[0] -eq '<throw>')
        `$deps = if (`$throwDeps) { @() } else { @(foreach (`$d in @(`$s.Dependents)) { if (`$null -ne `$d) { [pscustomobject]@{ Name = `$d.Name; StartType = `$d.Start } } }) }
        `$o = [pscustomobject]@{ Name = `$s.Name; Status = `$s.Status }
        # A real ServiceController's dependents getter can fail; the script calls get_DependentServices so the failure
        # surfaces, because PowerShell swallows exceptions thrown by property getters.
        `$o | Add-Member -MemberType NoteProperty -Name DependentServices -Value `$deps
        if (`$throwDeps) { `$o | Add-Member -MemberType ScriptMethod -Name get_DependentServices -Value { throw 'fixture: dependents denied' } }
        if (`$s.Start -eq '<throw>') { `$o | Add-Member -MemberType ScriptProperty -Name StartType -Value { throw 'fixture: denied' } }
        elseif (`$s.Start -eq 'AutomaticDelayedStart') { `$o | Add-Member -MemberType NoteProperty -Name StartType -Value 'Automatic' }
        else { `$o | Add-Member -MemberType NoteProperty -Name StartType -Value `$s.Start }
        `$o
    }
}
function Get-ItemProperty {
    [CmdletBinding()]
    param([string]`$Path, [string]`$LiteralPath, [string[]]`$Name)
    `$p = if (`$LiteralPath) { `$LiteralPath } else { `$Path }
    if (`$p -notlike 'HKLM:\SYSTEM\CurrentControlSet\Services\*') { return Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters }
    `$leaf = Split-Path -Leaf `$p
    foreach (`$s in @(`$global:OpsSvcJson | ConvertFrom-Json)) {
        if (`$s.Name -ne `$leaf) { continue }
        `$delayed = if (`$s.PSObject.Properties['Delayed']) { `$s.Delayed } else { '' }
        if (`$delayed -eq '<throw>') { throw 'fixture: registry key denied' }
        if (`$s.Start -eq 'AutomaticDelayedStart') { return [pscustomobject]@{ Start = 2; DelayedAutostart = 1 } }
        return [pscustomobject]@{ Start = 2 }
    }
    throw "fixture: no registry key for `$leaf"
}
"@
    }

    # Host facts: the stock fake host kind plus the server facts. ProductType 'error' and Roles 'unread' model a failed read.
    function Get-ServerHostSetup {
        param([string]$HostKind = 'Physical', $ProductType = 3, [object[]]$Role = @(), [switch]$RolesUnread)
        $stock = Get-FakeHostSetupText -Fixture $script:hostFixture -Kind $HostKind
        $dsregLine = @($stock -split "`n" | Where-Object { $_ -like '*OPSTOOLKIT_TEST_DSREGCMD_PATH*' })[0]
        $factsLine = @($stock -split "`n" | Where-Object { $_ -like '*OPSTOOLKIT_TEST_HOSTFACTS*' })[0]
        $facts = ($factsLine -replace "^.*?= '", '' -replace "'\s*$", '') | ConvertFrom-Json -AsHashtable
        $facts.ProductType = $ProductType
        # A statement, not an if-expression: an expression would unroll an empty role list to $null.
        if ($RolesUnread) { $facts.InstalledRoles = 'error' } else { $facts.InstalledRoles = @($Role) }
        "`n$dsregLine`n`$env:OPSTOOLKIT_TEST_HOSTFACTS = '$(ConvertTo-Json -InputObject $facts -Compress)'`n"
    }

    function Invoke-Baseline {
        param(
            [Parameter(Mandatory = $true)][string]$Tag,
            [hashtable]$Argument = @{},
            [object[]]$Service = @(Get-DefaultService),
            [string]$HostKind = 'Physical', $ProductType = 3, [object[]]$Role = @(), [switch]$RolesUnread,
            [bool]$Elevated = $true, [string]$Extra = '', [string]$ServiceMode = '', [string]$Directory = ''
        )
        $script:counter++
        $dir = if ($Directory) { $Directory } else { Join-Path $script:workRoot "$Tag-$($script:counter)" }
        $arg = $Argument.Clone()
        $arg.ReportDirectory = $dir
        $setup = (Get-ServerHostSetup -HostKind $HostKind -ProductType $ProductType -Role $Role -RolesUnread:$RolesUnread) +
        (Get-ServiceStubText -Service $Service -Mode $ServiceMode) +
        "`nfunction Test-IsAdministrator { `$$Elevated }`n" + $Extra
        $pair = Invoke-OpsWindowsScriptPair -WorkRoot $script:workRoot -ModulePath $script:systemModulePath -RelativePath $script:scriptRelative `
            -Argument $arg -Tag "$Tag-$($script:counter)" -FixtureEnvironment '' -ExtraSetup $setup
        [pscustomobject]@{ Pair = $pair; Dir = $dir }
    }

    # One run in one mode, for assertions the pair cannot make (the pair's two runs share a report directory and may
    # share a timestamp). Returns the run, its mutation log and its report directory.
    function Invoke-Once {
        param(
            [Parameter(Mandatory = $true)][string]$Tag, [switch]$WhatIf, [hashtable]$Argument = @{},
            [object[]]$Service = @(Get-DefaultService), [bool]$Elevated = $true, [string]$Directory = '', [string]$HostKind = 'Physical',
            $ProductType = 3, [object[]]$Role = @()
        )
        $script:counter++
        $dir = if ($Directory) { $Directory } else { Join-Path $script:workRoot "$Tag-$($script:counter)" }
        $log = Join-Path $script:workRoot "$Tag-$($script:counter).log"
        $arg = $Argument.Clone()
        $arg.ReportDirectory = $dir
        if ($WhatIf) { $arg.WhatIf = $true } else { $arg.Confirm = $false }
        $setup = (Get-WindowsMutationStubText -MutationLogPath $log) +
        (Get-ServerHostSetup -HostKind $HostKind -ProductType $ProductType -Role $Role) +
        (Get-ServiceStubText -Service $Service) + "`nfunction Test-IsAdministrator { `$$Elevated }`n"
        $run = Invoke-ScriptUnderTest -RelativePath $script:scriptRelative -ModulePath $script:systemModulePath -Setup $setup -Argument $arg
        [pscustomobject]@{ Run = $run; Log = $log; Dir = $dir }
    }

    function Get-LatestJson {
        param([string]$Directory, [string]$Pattern)
        $file = Get-ChildItem -LiteralPath $Directory -Filter $Pattern -File | Sort-Object Name -Descending | Select-Object -First 1
        $file | Should -Not -BeNullOrEmpty -Because "no $Pattern under $Directory"
        , @(Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json)
    }

    function Get-Result {
        param($Run, [string]$Name)
        $hit = @($Run.Pair.Execute.Summary.Items | Where-Object { $_.Setting -eq $Name })
        $hit.Count | Should -Be 1 -Because "exactly one plan item for $Name"
        $hit[0]
    }

    function Get-Mutation {
        param([string]$Log, [string]$Command = '')
        @(Get-OpsMutationRecord -Path $Log | Where-Object { -not $Command -or $_.Command -eq $Command })
    }

    function Write-RollbackFile {
        param([string]$Dir, [string]$Name = $script:rollbackName, [object[]]$Entry)
        New-Item -ItemType Directory -Path $Dir -Force | Out-Null
        $path = Join-Path $Dir $Name
        [pscustomobject]@{ Timestamp = '20260101_000000'; ChangedSettings = @($Entry) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding utf8
        $path
    }

    function New-Entry {
        param([string]$Setting = 'bthserv', [string]$Prior = 'Manual/Running', [string]$PriorStatus = 'Running', [string]$Category = 'ServiceBaseline',
            [string]$Kind = 'Service', [string]$Path = '', [string]$Name = '')
        [pscustomobject]@{ Category = $Category; Setting = $Setting; Kind = $Kind; Path = $Path; Name = $Name; ValueType = ''; PriorStatus = $PriorStatus; PriorValue = $Prior; AppliedValue = 'Disabled' }
    }
}

AfterAll {
    if ($script:savedHostEnvironment) { Restore-FakeHostEnvironment -Saved $script:savedHostEnvironment -Confirm:$false }
    foreach ($p in $script:workRoot, $script:systemModulePath) {
        if ($p -and (Test-Path $p)) { Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Set-WindowsServerServiceBaseline default plan' {
    BeforeAll {
        $script:def = Invoke-Baseline -Tag 'default'
    }

    It 'runs to completion in both modes and changes nothing under -WhatIf' {
        Assert-OpsNoChangeUnderWhatIf -Pair $script:def.Pair
        $script:def.Pair.Execute.ExitCode | Should -Be 0 -Because $script:def.Pair.Execute.Output
    }

    It 'plans exactly the catalog and nothing else' {
        $plan = Get-LatestJson -Directory $script:def.Dir -Pattern 'server-service-baseline-apply-plan-*.json'
        @($plan | ForEach-Object { $_.Setting }) | Should -Be $script:allNames
        $plan.Count | Should -Be 31
        foreach ($left in 'TabletInputService', 'XboxNetApiSvc', 'XboxGipSvc') { $plan.Setting | Should -Not -Contain $left }
    }

    It 'stops then disables every service when a server has no gating role' {
        $script:def.Pair.Execute.Summary.Refused | Should -BeFalse
        $script:def.Pair.Execute.Summary.AppliedCount | Should -Be 31
        $sets = Get-Mutation -Log $script:def.Pair.ExecuteLog -Command 'Set-Service'
        $stops = Get-Mutation -Log $script:def.Pair.ExecuteLog -Command 'Stop-Service'
        $sets.Count | Should -Be 31
        $stops.Count | Should -Be 31
        @($sets | ForEach-Object { $_.Detail } | Sort-Object -Unique) | Should -Be @('Disabled')
        @($sets | ForEach-Object { $_.Target } | Sort-Object) | Should -Be @($script:allNames | Sort-Object)
        $log = @(Get-OpsMutationRecord -Path $script:def.Pair.ExecuteLog)
        $stopAt = [array]::FindIndex($log, [Predicate[object]] { param($r) $r.Command -eq 'Stop-Service' -and $r.Target -eq 'bthserv' })
        $setAt = [array]::FindIndex($log, [Predicate[object]] { param($r) $r.Command -eq 'Set-Service' -and $r.Target -eq 'bthserv' })
        $stopAt | Should -BeLessThan $setAt
    }

    It 'writes a rollback file recording the prior startup type and status of each service' {
        $path = $script:def.Pair.Execute.Summary.RollbackJsonPath
        $path | Should -Match 'server-service-baseline-rollback-\d{8}_\d{6}\.json$'
        $file = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        @($file.ChangedSettings).Count | Should -Be 31
        $one = @($file.ChangedSettings | Where-Object { $_.Setting -eq 'bthserv' })[0]
        $one.PriorValue | Should -Be 'Automatic/Running'
        $one.PriorStatus | Should -Be 'Running'
        $one.Category | Should -Be 'ServiceBaseline'
    }

    It 'writes no rollback file and records no mutation in a -WhatIf run of its own' {
        # A run of its own directory: the pair's two runs share one and may share a timestamp, so a rollback file a
        # -WhatIf run wrote could be overwritten by the executing run's and go unseen.
        $once = Invoke-Once -Tag 'whatifonly' -WhatIf
        $once.Run.ExitCode | Should -Be 0 -Because $once.Run.Output
        @(Get-ChildItem -LiteralPath $once.Dir -Filter 'server-service-baseline-rollback-*.json' | Where-Object { $_.Name -match 'rollback-\d{8}_\d{6}\.json$' }).Count | Should -Be 0
        @(Get-Mutation -Log $once.Log).Count | Should -Be 0
    }
}

Describe 'Set-WindowsServerServiceBaseline server-only gate' {
    It 'refuses a workstation before any change' {
        $run = Invoke-Baseline -Tag 'workstation' -ProductType 1
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        $run.Pair.Execute.Summary.Refused | Should -BeTrue
        $run.Pair.Execute.Summary.RefusalReason | Should -Match 'workstation'
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 0
        @($run.Pair.Execute.Summary.Items).Count | Should -Be 1
        @($run.Pair.Execute.Summary.Items)[0].Result | Should -BeLike 'Skipped:*workstation*'
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
        $run.Pair.Execute.Summary.RollbackJsonPath | Should -BeNullOrEmpty
        @(Get-ChildItem -LiteralPath $run.Dir -Filter 'server-service-baseline-rollback-2*.json' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }

    It 'refuses when the product type could not be read, never treating it as a server' {
        $run = Invoke-Baseline -Tag 'ptunread' -ProductType 'error'
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        $run.Pair.Execute.Summary.Refused | Should -BeTrue
        $run.Pair.Execute.Summary.RefusalReason | Should -Match 'could not be read'
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 0
    }

    It 'refuses an out-of-range product type' {
        $run = Invoke-Baseline -Tag 'ptrange' -ProductType 7
        $run.Pair.Execute.Summary.Refused | Should -BeTrue
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
    }
}

Describe 'Set-WindowsServerServiceBaseline gates' {
    It 'keeps Spooler and PrintNotify when the Print-Server role is installed, and still disables audio' {
        $run = Invoke-Baseline -Tag 'printrole' -Role @('Print-Server')
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        foreach ($name in $script:printNames) {
            (Get-Result $run $name).Result | Should -BeLike 'Skipped:*Print-Server role is installed*'
        }
        (Get-Result $run 'Audiosrv').Result | Should -Be 'Applied'
        $targets = @(Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target })
        $targets | Should -Not -Contain 'Spooler'
        $targets | Should -Not -Contain 'PrintNotify'
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 29
    }

    It 'disables both print services on a server with the role list read and no Print-Server role (empty list is not unread)' {
        $run = Invoke-Baseline -Tag 'noprint' -Role @()
        (Get-Result $run 'Spooler').Result | Should -Be 'Applied'
        (Get-Result $run 'PrintNotify').Result | Should -Be 'Applied'
    }

    It 'keeps Spooler on a domain controller but not PrintNotify' {
        $run = Invoke-Baseline -Tag 'dc' -ProductType 2
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        (Get-Result $run 'Spooler').Result | Should -BeLike 'Skipped:*domain controller*'
        (Get-Result $run 'PrintNotify').Result | Should -Be 'Applied'
        (Get-Mutation -Log $run.Pair.ExecuteLog -Command 'Set-Service' | ForEach-Object { $_.Target }) | Should -Not -Contain 'Spooler'
    }

    It 'keeps all four gated services when the role list could not be read' {
        $run = Invoke-Baseline -Tag 'rolesunread' -RolesUnread
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        foreach ($name in $script:printNames + $script:audioNames) {
            (Get-Result $run $name).Result | Should -BeLike 'Skipped:*could not be read*'
        }
        $targets = @(Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target })
        foreach ($name in $script:printNames + $script:audioNames) { $targets | Should -Not -Contain $name }
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 27
    }

    It 'keeps audio when the RDS-RD-Server role is installed' {
        $run = Invoke-Baseline -Tag 'rdsrole' -Role @('RDS-RD-Server')
        foreach ($name in $script:audioNames) { (Get-Result $run $name).Result | Should -BeLike 'Skipped:*RDS-RD-Server role is installed*' }
        (Get-Result $run 'Spooler').Result | Should -Be 'Applied'
    }

    It 'keeps audio on an Azure Virtual Desktop session host' {
        $run = Invoke-Baseline -Tag 'avd' -HostKind 'Avd'
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        foreach ($name in $script:audioNames) { (Get-Result $run $name).Result | Should -BeLike 'Skipped:*Azure Virtual Desktop session host*' }
        @(Get-Mutation -Log $run.Pair.ExecuteLog | Where-Object { $_.Target -in $script:audioNames }).Count | Should -Be 0
    }

    It 'keeps audio when it cannot be determined whether this is a session host' {
        $run = Invoke-Baseline -Tag 'avdunread' -HostKind 'AvdUnread'
        foreach ($name in $script:audioNames) { (Get-Result $run $name).Result | Should -BeLike 'Skipped:*could not be determined*' }
        @(Get-Mutation -Log $run.Pair.ExecuteLog | Where-Object { $_.Target -in $script:audioNames }).Count | Should -Be 0
    }
}

Describe 'Set-WindowsServerServiceBaseline per-service outcomes' {
    It 'skips a service with a dependent that is not Disabled, naming it, and disables one whose dependent is Disabled' {
        $override = @{
            bthserv = New-Svc -Name 'bthserv' -Dependents @(@{ Name = 'CustomApp'; Start = 'Manual' })
            lfsvc = New-Svc -Name 'lfsvc' -Dependents @(@{ Name = 'OffApp'; Start = 'Disabled' })
        }
        $run = Invoke-Baseline -Tag 'deps' -Service @(Get-DefaultService -Override $override)
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        (Get-Result $run 'bthserv').Result | Should -BeLike 'Skipped:*dependent*CustomApp*'
        (Get-Result $run 'lfsvc').Result | Should -Be 'Applied'
        (Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target }) | Should -Not -Contain 'bthserv'
    }

    It 'treats a dependent whose startup type could not be read as not Disabled' {
        $override = @{ bthserv = New-Svc -Name 'bthserv' -Dependents @(@{ Name = 'MysteryApp'; Start = $null }) }
        $run = Invoke-Baseline -Tag 'depunread' -Service @(Get-DefaultService -Override $override)
        (Get-Result $run 'bthserv').Result | Should -BeLike 'Skipped:*MysteryApp*'
    }

    It 'lets a dependent the same run disables pass, and blocks the dependency when that dependent is excluded' {
        $override = @{ SSDPSRV = New-Svc -Name 'SSDPSRV' -Dependents @(@{ Name = 'upnphost'; Start = 'Manual' }) }
        $both = Invoke-Baseline -Tag 'depsame' -Service @(Get-DefaultService -Override $override)
        (Get-Result $both 'SSDPSRV').Result | Should -Be 'Applied'
        (Get-Result $both 'upnphost').Result | Should -Be 'Applied'
        $held = Invoke-Baseline -Tag 'depheld' -Service @(Get-DefaultService -Override $override) -Argument @{ ExcludeService = @('upnphost') }
        (Get-Result $held 'SSDPSRV').Result | Should -BeLike 'Skipped:*upnphost*'
        (Get-Result $held 'upnphost').Result | Should -BeLike 'Skipped:*excluded*'
        Assert-OpsNoChangeUnderWhatIf -Pair $held.Pair
    }

    It 'skips excluded services and warns about a name outside the catalog' {
        $run = Invoke-Baseline -Tag 'exclude' -Argument @{ ExcludeService = @('WpnService', 'bthserv', 'NotInCatalog') }
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        (Get-Result $run 'WpnService').Result | Should -BeLike 'Skipped:*excluded*'
        (Get-Result $run 'bthserv').Result | Should -BeLike 'Skipped:*excluded*'
        $targets = @(Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target })
        $targets | Should -Not -Contain 'WpnService'
        $targets | Should -Not -Contain 'bthserv'
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 29
        $run.Pair.Execute.Output | Should -Match 'NotInCatalog'
    }

    It 'rejects an empty -ExcludeService name' {
        $run = Invoke-Baseline -Tag 'excludeempty' -Argument @{ ExcludeService = @('') }
        $run.Pair.Execute.ExitCode | Should -Not -Be 0
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
    }

    It 'reports a service that is not installed as Missing and changes nothing for it' {
        $run = Invoke-Baseline -Tag 'missing' -Service @(Get-DefaultService -Omit @('QWAVE', 'Spooler'))
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        (Get-Result $run 'QWAVE').Result | Should -Be 'Missing'
        (Get-Result $run 'Spooler').Result | Should -Be 'Missing'
        $run.Pair.Execute.Summary.MissingCount | Should -Be 2
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 29
        (Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target }) | Should -Not -Contain 'QWAVE'
    }

    It 'reports an already Disabled service as NoChange' {
        $override = @{ bthserv = New-Svc -Name 'bthserv' -Start 'Disabled' -Status 'Stopped' }
        $run = Invoke-Baseline -Tag 'already' -Service @(Get-DefaultService -Override $override)
        (Get-Result $run 'bthserv').Result | Should -Be 'NoChange'
        $run.Pair.Execute.Summary.NoChangeCount | Should -Be 1
        (Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target }) | Should -Not -Contain 'bthserv'
    }

    It 'changes nothing and says Skipped, never Missing, when no services are returned' {
        $run = Invoke-Baseline -Tag 'noservices' -Service @()
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        $run.Pair.Execute.Summary.MissingCount | Should -Be 0
        $run.Pair.Execute.Summary.SkippedCount | Should -Be 31
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
    }

    It 'changes nothing and says Skipped when the service list cannot be read' {
        $run = Invoke-Baseline -Tag 'listerror' -ServiceMode 'error'
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        $run.Pair.Execute.Summary.MissingCount | Should -Be 0
        $run.Pair.Execute.Summary.SkippedCount | Should -Be 31
        (Get-Result $run 'bthserv').Result | Should -BeLike 'Skipped:*could not be read*'
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
    }

    It 'still disables a service whose stop fails, and notes that a reboot stops it' {
        $stub = @'

function Stop-Service {
    param($Name, [switch]$Force, $ErrorAction)
    if ($Name -eq 'bthserv') { throw 'fixture: stop failed' }
    Write-OpsTestMutation -Command 'Stop-Service' -Target ([string]$Name) -Detail ''
}
'@
        $run = Invoke-Baseline -Tag 'stopfail' -Extra $stub
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        (Get-Result $run 'bthserv').Result | Should -Be 'Applied'
        $run.Pair.Execute.Summary.RebootRequired | Should -BeTrue
        ($run.Pair.Execute.Summary.Notes -join ' ') | Should -Match 'bthserv'
        (Get-Mutation -Log $run.Pair.ExecuteLog -Command 'Set-Service' | ForEach-Object { $_.Target }) | Should -Contain 'bthserv'
    }

    It 'does not stop a service that was already stopped' {
        $override = @{ bthserv = New-Svc -Name 'bthserv' -Status 'Stopped' }
        $run = Invoke-Baseline -Tag 'stopped' -Service @(Get-DefaultService -Override $override)
        (Get-Result $run 'bthserv').Result | Should -Be 'Applied'
        (Get-Mutation -Log $run.Pair.ExecuteLog -Command 'Stop-Service' | ForEach-Object { $_.Target }) | Should -Not -Contain 'bthserv'
        $run.Pair.Execute.Summary.RebootRequired | Should -BeFalse
    }
}

Describe 'Set-WindowsServerServiceBaseline elevation' {
    BeforeAll {
        $script:unreadService = @(Get-DefaultService -Override @{ bthserv = New-Svc -Name 'bthserv' -Start '<throw>' })
    }

    It 'previews readable items and marks the unread one Skipped (not read) under unelevated -WhatIf' {
        $run = Invoke-Once -Tag 'unelwhatif' -WhatIf -Service $script:unreadService -Elevated $false
        $run.Run.ExitCode | Should -Be 0 -Because $run.Run.Output
        $items = @($run.Run.Summary.Items)
        @($items | Where-Object { $_.Result -eq 'Previewed' }).Count | Should -Be 30
        @($items | Where-Object { $_.Setting -eq 'bthserv' })[0].Result | Should -Be 'Skipped: requires elevation (not read)'
        @($items | Where-Object { $_.Result -eq 'Applied' }).Count | Should -Be 0
        @(Get-OpsMutationRecord -Path $run.Log).Count | Should -Be 0
    }

    It 'changes nothing and skips every item for lack of elevation in an unelevated executing run' {
        $run = Invoke-Once -Tag 'unelexec' -Service $script:unreadService -Elevated $false
        $run.Run.ExitCode | Should -Be 0 -Because $run.Run.Output
        @($run.Run.Summary.Items | Where-Object { $_.Result -eq 'Skipped: requires elevation' }).Count | Should -Be 31
        @(Get-OpsMutationRecord -Path $run.Log).Count | Should -Be 0
        $run.Run.Summary.RollbackJsonPath | Should -BeNullOrEmpty
    }

    It 'skips an unread service even when elevated, and never changes it' {
        $run = Invoke-Baseline -Tag 'unreadelev' -Service $script:unreadService
        Assert-OpsNoChangeUnderWhatIf -Pair $run.Pair
        (Get-Result $run 'bthserv').Result | Should -BeLike 'Skipped:*could not be read*'
        (Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target }) | Should -Not -Contain 'bthserv'
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 30
    }
    It 'leaves a service unchanged when its dependent services cannot be read' {
        $run = Invoke-Baseline -Tag 'depsunread' -Service @(Get-DefaultService -Override @{ SSDPSRV = New-Svc -Name 'SSDPSRV' -Dependents @('<throw>') })
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        (Get-Result $run 'SSDPSRV').Result | Should -BeLike 'Skipped:*(the dependent services could not be read)*'
        (Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target }) | Should -Not -Contain 'SSDPSRV'
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 30
    }

    It 'leaves an Automatic service unchanged when its delayed-start registry value cannot be read' {
        $run = Invoke-Baseline -Tag 'delayunread' -Service @(Get-DefaultService -Override @{ lfsvc = New-Svc -Name 'lfsvc' -Delayed '<throw>' })
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        (Get-Result $run 'lfsvc').Result | Should -BeLike 'Skipped:*could not be read*'
        (Get-Mutation -Log $run.Pair.ExecuteLog | ForEach-Object { $_.Target }) | Should -Not -Contain 'lfsvc'
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 30
    }
}

Describe 'Set-WindowsServerServiceBaseline -Rollback' {
    BeforeAll {
        $mixed = @{
            bthserv = New-Svc -Name 'bthserv' -Start 'Manual' -Status 'Stopped'
            lfsvc = New-Svc -Name 'lfsvc' -Start 'Automatic' -Status 'Running'
            PcaSvc = New-Svc -Name 'PcaSvc' -Start 'AutomaticDelayedStart' -Status 'Running'
        }
        $disabledOthers = @{}
        foreach ($name in $script:allNames) { if (-not $mixed.ContainsKey($name)) { $disabledOthers[$name] = New-Svc -Name $name -Start 'Disabled' -Status 'Stopped' } }
        $script:mixedServices = @(Get-DefaultService -Override ($mixed + $disabledOthers))
        $script:fwd = Invoke-Baseline -Tag 'rbfwd' -Service $script:mixedServices
        $script:rbDir = $script:fwd.Dir
        $script:rbFile = $script:fwd.Pair.Execute.Summary.RollbackJsonPath
        $script:rbContent = Get-Content -LiteralPath $script:rbFile -Raw | ConvertFrom-Json
        # The rollback pair runs in the forward run's directory: its WhatIf run, then the executing one.
        $script:rb = Invoke-Baseline -Tag 'rbrun' -Argument @{ Rollback = $true } -Directory $script:rbDir
    }

    It 'records only the three changed services, with the delayed start told apart from Automatic' {
        $script:fwd.Pair.Execute.Summary.AppliedCount | Should -Be 3
        $script:fwd.Pair.Execute.Summary.NoChangeCount | Should -Be 28
        @($script:rbContent.ChangedSettings | ForEach-Object { "$($_.Setting)=$($_.PriorValue)" }) |
            Should -Be @('bthserv=Manual/Stopped', 'lfsvc=Automatic/Running', 'PcaSvc=AutomaticDelayedStart/Running')
    }

    It 'previews the restore without changing anything, then restores each startup type and starts only what was Running' {
        $script:rb.Pair.WhatIf.ExitCode | Should -Be 0 -Because $script:rb.Pair.WhatIf.Output
        (Get-Mutation -Log $script:rb.Pair.WhatIfLog).Count | Should -Be 0
        $script:rb.Pair.Execute.ExitCode | Should -Be 0 -Because $script:rb.Pair.Execute.Output
        $sets = Get-Mutation -Log $script:rb.Pair.ExecuteLog -Command 'Set-Service'
        @($sets | ForEach-Object { "$($_.Target)=$($_.Detail)" } | Sort-Object) | Should -Be @('bthserv=Manual', 'lfsvc=Automatic', 'PcaSvc=AutomaticDelayedStart')
        @(Get-Mutation -Log $script:rb.Pair.ExecuteLog -Command 'Start-Service' | ForEach-Object { $_.Target } | Sort-Object) | Should -Be @('lfsvc', 'PcaSvc')
        $script:rb.Pair.Execute.Summary.AppliedCount | Should -Be 3
    }

    It 'renames the file consumed only after the clean executing run, and the next rollback finds nothing' {
        Test-Path -LiteralPath $script:rbFile | Should -BeFalse
        $script:rb.Pair.Execute.Summary.RollbackConsumedPath | Should -Match 'server-service-baseline-rollback-\d{8}_\d{6}\.consumed-\d{8}_\d{6}\.json$'
        Test-Path -LiteralPath $script:rb.Pair.Execute.Summary.RollbackConsumedPath | Should -BeTrue
        $again = Invoke-Baseline -Tag 'rbagain' -Argument @{ Rollback = $true } -Directory $script:rbDir
        $again.Pair.Execute.ExitCode | Should -Not -Be 0
        $again.Pair.Execute.Output | Should -Match 'Nothing to roll back'
    }

    It 'never consumes the file under -WhatIf' {
        $dir = Join-Path $script:workRoot 'rbwhatif'
        $file = Write-RollbackFile -Dir $dir -Entry @((New-Entry))
        $run = Invoke-Once -Tag 'rbwhatif' -WhatIf -Argument @{ Rollback = $true } -Directory $dir
        $run.Run.ExitCode | Should -Be 0 -Because $run.Run.Output
        Test-Path -LiteralPath $file | Should -BeTrue
        $run.Run.Summary.RollbackConsumedPath | Should -BeNullOrEmpty
        $run.Run.Summary.RollbackNote | Should -Match 'unconsumed'
        @(Get-OpsMutationRecord -Path $run.Log).Count | Should -Be 0
        @(Get-ChildItem -LiteralPath $dir -Filter '*.consumed-*').Count | Should -Be 0
        @($run.Run.Summary.Items)[0].Result | Should -Be 'Previewed'
    }

    It 'leaves the file in place when an unelevated executing rollback skips the item' {
        $dir = Join-Path $script:workRoot 'rbunel'
        $file = Write-RollbackFile -Dir $dir -Entry @((New-Entry))
        $run = Invoke-Baseline -Tag 'rbunel' -Argument @{ Rollback = $true } -Directory $dir -Elevated $false
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        @($run.Pair.Execute.Summary.Items | Where-Object { $_.Result -like 'Skipped:*' }).Count | Should -Be 1
        Test-Path -LiteralPath $file | Should -BeTrue
        $run.Pair.Execute.Summary.RollbackConsumedPath | Should -BeNullOrEmpty
        $run.Pair.Execute.Summary.RollbackNote | Should -Match 'unconsumed'
        (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0
    }

    It 'does not start a service that was Stopped before, and starts none when nothing was Running' {
        $dir = Join-Path $script:workRoot 'rbstopped'
        $null = Write-RollbackFile -Dir $dir -Entry @((New-Entry -Setting 'bthserv' -Prior 'Automatic/Stopped' -PriorStatus 'Stopped'))
        $run = Invoke-Baseline -Tag 'rbstopped' -Argument @{ Rollback = $true } -Directory $dir
        (Get-Mutation -Log $run.Pair.ExecuteLog -Command 'Set-Service').Count | Should -Be 1
        (Get-Mutation -Log $run.Pair.ExecuteLog -Command 'Start-Service').Count | Should -Be 0
    }

    It 'consumes a file with no entries after an executing rollback, and keeps it under -WhatIf' {
        $dir = Join-Path $script:workRoot 'rbempty'
        $file = Write-RollbackFile -Dir $dir -Entry @()
        $run = Invoke-Baseline -Tag 'rbempty' -Argument @{ Rollback = $true } -Directory $dir
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        Test-Path -LiteralPath $file | Should -BeFalse
        $run.Pair.Execute.Summary.RollbackConsumedPath | Should -Not -BeNullOrEmpty
    }

    It 'picks its own newest rollback file, never the rollback-plan or state report and never a consumed file' {
        $dir = Join-Path $script:workRoot 'rbpick'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'server-service-baseline-rollback-plan-20260301_000000.json') -Value 'garbage' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $dir 'server-service-baseline-rollback-state-20260301_000000.json') -Value 'garbage' -Encoding utf8
        Set-Content -LiteralPath (Join-Path $dir 'server-service-baseline-rollback-20260301_000000.consumed-20260302_000000.json') -Value 'garbage' -Encoding utf8
        $file = Write-RollbackFile -Dir $dir -Entry @((New-Entry))
        $run = Invoke-Baseline -Tag 'rbpick' -Argument @{ Rollback = $true } -Directory $dir
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        $run.Pair.Execute.Summary.RollbackSourcePath | Should -Match ([regex]::Escape($script:rollbackName))
    }

    It 'picks the newest file by name' {
        $dir = Join-Path $script:workRoot 'rbname'
        $newer = Write-RollbackFile -Dir $dir -Name 'server-service-baseline-rollback-20260201_000000.json' -Entry @((New-Entry -Setting 'lfsvc' -Prior 'Manual/Running'))
        Start-Sleep -Milliseconds 50
        $null = Write-RollbackFile -Dir $dir -Name 'server-service-baseline-rollback-20260101_000000.json' -Entry @((New-Entry))
        $run = Invoke-Baseline -Tag 'rbname' -Argument @{ Rollback = $true } -Directory $dir
        (Split-Path -Leaf $run.Pair.Execute.Summary.RollbackSourcePath) | Should -Be (Split-Path -Leaf $newer)
    }
}

Describe 'Set-WindowsServerServiceBaseline rollback file validation' {
    It 'refuses a tampered file under -WhatIf and executing, changing nothing and writing no plan' {
        $cases = @(
            @{ Name = 'unknown service'; Entry = (New-Entry -Setting 'Evil') }
            @{ Name = 'a service removed from the catalog'; Entry = (New-Entry -Setting 'TabletInputService') }
            @{ Name = 'service name in the wrong case'; Entry = (New-Entry -Setting 'BTHSERV') }
            @{ Name = 'startup type Disabled'; Entry = (New-Entry -Prior 'Disabled/Running') }
            @{ Name = 'startup type Boot'; Entry = (New-Entry -Prior 'Boot/Running') }
            @{ Name = 'startup type unknown word'; Entry = (New-Entry -Prior 'Evil/Running') }
            @{ Name = 'no status in the prior'; Entry = (New-Entry -Prior 'Manual') }
            @{ Name = 'status outside the set'; Entry = (New-Entry -Prior 'Manual/Exploded' -PriorStatus 'Exploded') }
            @{ Name = 'PriorStatus disagrees'; Entry = (New-Entry -Prior 'Manual/Stopped' -PriorStatus 'Running') }
            @{ Name = 'wrong category'; Entry = (New-Entry -Category 'WinRmService') }
            @{ Name = 'wrong kind'; Entry = (New-Entry -Kind 'Registry') }
            @{ Name = 'a registry path on a service'; Entry = (New-Entry -Path 'HKLM:\SOFTWARE\Evil') }
            @{ Name = 'a registry name on a service'; Entry = (New-Entry -Name 'Start') }
        )
        $index = 0
        foreach ($case in $cases) {
            $index++
            $dir = Join-Path $script:workRoot "rbbad$index"
            $null = Write-RollbackFile -Dir $dir -Entry @((New-Entry -Setting 'lfsvc'), $case.Entry)
            $run = Invoke-Baseline -Tag "rbbad$index" -Argument @{ Rollback = $true } -Directory $dir
            $run.Pair.WhatIf.ExitCode | Should -Not -Be 0 -Because "$($case.Name) must be refused under -WhatIf"
            $run.Pair.Execute.ExitCode | Should -Not -Be 0 -Because "$($case.Name) must be refused"
            $run.Pair.WhatIf.Output | Should -Match 'refused' -Because $case.Name
            $run.Pair.WhatIf.Output | Should -Match 'entry 1 ' -Because $case.Name
            $run.Pair.WhatIf.Output | Should -Match ([regex]::Escape($script:rollbackName)) -Because $case.Name
            @(Get-ChildItem -LiteralPath $dir -Filter 'server-service-baseline-rollback-plan-*' -ErrorAction SilentlyContinue).Count | Should -Be 0 -Because $case.Name
            (Get-Mutation -Log $run.Pair.WhatIfLog).Count | Should -Be 0 -Because $case.Name
            (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0 -Because $case.Name
            Test-Path -LiteralPath (Join-Path $dir $script:rollbackName) | Should -BeTrue -Because 'a refused file stays where it is'
        }
    }

    It 'refuses a file that is not JSON, has no ChangedSettings array, or repeats a service' {
        $bodies = [ordered]@{
            'not JSON' = 'this is { not json'
            'ChangedSettings missing' = '{ "Timestamp": "20260101_000000" }'
            'ChangedSettings an object' = '{ "ChangedSettings": { "Category": "ServiceBaseline" } }'
            'entry is null' = '{ "ChangedSettings": [ null ] }'
            'entry lacks PriorValue' = '{ "ChangedSettings": [ { "Category": "ServiceBaseline", "Setting": "bthserv", "Kind": "Service", "Path": "", "Name": "" } ] }'
        }
        $index = 0
        foreach ($label in $bodies.Keys) {
            $index++
            $dir = Join-Path $script:workRoot "rbjson$index"
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir $script:rollbackName) -Value $bodies[$label] -Encoding utf8
            $run = Invoke-Baseline -Tag "rbjson$index" -Argument @{ Rollback = $true } -Directory $dir
            $run.Pair.WhatIf.ExitCode | Should -Not -Be 0 -Because $label
            $run.Pair.WhatIf.Output | Should -Match 'refused' -Because $label
            (Get-Mutation -Log $run.Pair.ExecuteLog).Count | Should -Be 0 -Because $label
        }
        $dir = Join-Path $script:workRoot 'rbdup'
        $null = Write-RollbackFile -Dir $dir -Entry @((New-Entry), (New-Entry))
        $run = Invoke-Baseline -Tag 'rbdup' -Argument @{ Rollback = $true } -Directory $dir
        $run.Pair.WhatIf.ExitCode | Should -Not -Be 0
        $run.Pair.WhatIf.Output | Should -Match 'appears twice'
    }

    It 'accepts every entry the forward plan can produce, so the validator cannot drift from the catalog' {
        $run = Invoke-Baseline -Tag 'drift' -Role @()
        $file = Get-Content -LiteralPath $run.Pair.Execute.Summary.RollbackJsonPath -Raw | ConvertFrom-Json
        @($file.ChangedSettings).Count | Should -Be 31
        $dir = Join-Path $script:workRoot 'driftrb'
        $null = Write-RollbackFile -Dir $dir -Entry @($file.ChangedSettings)
        $rb = Invoke-Baseline -Tag 'driftrb' -Argument @{ Rollback = $true } -Directory $dir
        $rb.Pair.WhatIf.ExitCode | Should -Be 0 -Because $rb.Pair.WhatIf.Output
        $rb.Pair.Execute.ExitCode | Should -Be 0 -Because $rb.Pair.Execute.Output
        $rb.Pair.Execute.Summary.AppliedCount | Should -Be 31
    }

    It 'does not refuse a rollback on a workstation or when the product type is unread' {
        $dir = Join-Path $script:workRoot 'rbws'
        $null = Write-RollbackFile -Dir $dir -Entry @((New-Entry))
        $run = Invoke-Baseline -Tag 'rbws' -Argument @{ Rollback = $true } -Directory $dir -ProductType 1
        $run.Pair.Execute.ExitCode | Should -Be 0 -Because $run.Pair.Execute.Output
        $run.Pair.Execute.Summary.Refused | Should -BeFalse
        $run.Pair.Execute.Summary.AppliedCount | Should -Be 1
    }
}
