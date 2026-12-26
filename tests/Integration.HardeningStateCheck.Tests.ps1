#Requires -Modules Pester

# Test-WindowsHardeningState.ps1: how it turns each hardening script's result into a state, and
# that an item it could not read is never counted as compliant.
#
# Three layers. The mapping functions are extracted from the script by AST and called directly.
# The whole script then runs in a child process from a temporary copy of the repository tree whose
# Set- scripts are small fakes that write a state file chosen by the test, so every Result string
# the real scripts can produce is exercised without touching the machine. Last, the real script
# reads a fixture BitLocker volume through the staged fake BitLocker module.
#
# What this proves: the mapping, the counting, the exit code, and that no key protector reaches a
# report. It does not prove what the real Set- scripts return on a real machine; that is covered by
# their own tests and by running the checker.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'TestHelpers.psm1') -Force
    Import-ReportingModule
    Import-ScriptFunction -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1' `
        -FunctionName 'Get-HardeningStateVerdict', 'Get-WdacDeployVerdict', 'Get-LegacyRowState', 'Get-ServerServiceBaselineVerdict'

    $script:workRoot = Join-Path ([System.IO.Path]::GetTempPath()) "ops-hstate-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $script:workRoot -Force | Out-Null
    $script:systemModulePath = Use-FakeSystemModule
    $script:pwshPath = (Get-Process -Id $PID).Path
    $script:runCounter = 0

    # A temporary copy of the tree the script resolves its modules and Set- scripts against, with a
    # fake in place of each Set- script. The fake writes whatever state file the test points it at.
    $script:fakeRoot = Join-Path $script:workRoot 'tree'
    $script:fakeFolder = Join-Path $script:fakeRoot 'scripts\it-operations\windows-hardening'
    New-Item -ItemType Directory -Path $script:fakeFolder -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $script:fakeRoot 'modules') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path (Get-RepositoryRoot) 'modules\OpsToolkit.Reporting') `
        -Destination (Join-Path $script:fakeRoot 'modules') -Recurse -Force
    # The checker imports OpsToolkit.Hardening for the organisation settings reader.
    Copy-Item -LiteralPath (Join-Path (Get-RepositoryRoot) 'modules\OpsToolkit.Hardening') `
        -Destination (Join-Path $script:fakeRoot 'modules') -Recurse -Force
    # No checker run reads the real organisation settings file: the hook names a file that does not exist
    # unless a test sets it. Invoke-Checker restores the variable it replaces.
    $script:noSettingsPath = Join-Path $script:workRoot 'no-such-settings.json'
    Copy-Item -LiteralPath (Get-RepositoryScriptPath -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1') `
        -Destination $script:fakeFolder -Force
    $script:fakeChecker = Join-Path $script:fakeFolder 'Test-WindowsHardeningState.ps1'

    $stateTemplate = @'
[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory = $true)][string]$ReportDirectory)
$ErrorActionPreference = 'Stop'
if ($env:OPSTOOLKIT_TEST_FAKE_EXIT) { exit ([int]$env:OPSTOOLKIT_TEST_FAKE_EXIT) }
if ($env:OPSTOOLKIT_TEST_FAKE_MODULEPATH_FILE) { Set-Content -LiteralPath $env:OPSTOOLKIT_TEST_FAKE_MODULEPATH_FILE -Value $env:PSModulePath -WhatIf:$false }
New-Item -ItemType Directory -Path $ReportDirectory -Force -WhatIf:$false | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
Copy-Item -LiteralPath $env:OPSTOOLKIT_TEST_FAKE_STATE_FILE -Destination (Join-Path $ReportDirectory "__PREFIX__-apply-state-$stamp.json") -WhatIf:$false
'@
    $script:fakePrefix = [ordered]@{
        'Set-WindowsDefenderHardening.ps1' = 'defender-hardening'
        'Set-WindowsCredentialProtection.ps1' = 'credential-protection'
        'Set-WindowsFirewallBaseline.ps1' = 'firewall-baseline'
        'Set-WdacAuditPolicy.ps1' = 'wdac-audit'
        'Set-WindowsServerServiceBaseline.ps1' = 'server-service-baseline'
    }
    foreach ($file in $script:fakePrefix.Keys) {
        Set-Content -LiteralPath (Join-Path $script:fakeFolder $file) -Value $stateTemplate.Replace('__PREFIX__', $script:fakePrefix[$file]) -Encoding ascii
    }

    # An older-schema fake. It must be given -SkipRegistryBackup, as the real one is.
    Set-Content -LiteralPath (Join-Path $script:fakeFolder 'Set-Windows11PrivacyHardening.ps1') -Encoding ascii -Value @'
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$ReportDirectory,
    [Parameter(Mandatory = $true)][switch]$SkipRegistryBackup
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $ReportDirectory -Force -WhatIf:$false | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
if ($env:OPSTOOLKIT_TEST_FAKE_LEGACY_CSV) {
    Copy-Item -LiteralPath $env:OPSTOOLKIT_TEST_FAKE_LEGACY_CSV -Destination (Join-Path $ReportDirectory "fake-privacy-plan-$stamp.csv") -WhatIf:$false
    return
}
@(
    [pscustomobject]@{ Action = 'NoChange'; Category = 'Telemetry'; ItemType = 'Registry'; Target = 'HKLM\A\One'; CurrentValue = '0'; DesiredValue = '0'; DesiredState = 'off'; Reason = 'already' }
    [pscustomobject]@{ Action = 'SetValue'; Category = 'Telemetry'; ItemType = 'Registry'; Target = 'HKLM\A\Two'; CurrentValue = '1'; DesiredValue = '0'; DesiredState = 'off'; Reason = 'wrong' }
    [pscustomobject]@{ Action = 'CreateValue'; Category = 'Telemetry'; ItemType = 'Registry'; Target = 'HKLM\A\Three'; CurrentValue = ''; DesiredValue = '0'; DesiredState = 'off'; Reason = 'missing' }
    [pscustomobject]@{ Action = 'Skipped'; Category = 'Telemetry'; ItemType = 'Service'; Target = 'svc'; CurrentValue = ''; DesiredValue = ''; DesiredState = ''; Reason = 'n/a' }
) | Export-Csv -LiteralPath (Join-Path $ReportDirectory "fake-privacy-plan-$stamp.csv") -NoTypeInformation -Encoding utf8 -WhatIf:$false
'@

    function New-StateItem {
        param(
            [string]$Category = 'Setting', [string]$Setting = 'S', [string]$Result, [string]$Action = 'Set it',
            [string]$CurrentValue = '0', [string]$DesiredValue = '1'
        )
        [pscustomobject]@{
            Category = $Category; Setting = $Setting; RequiresAdmin = $true; CurrentValue = $CurrentValue
            DesiredValue = $DesiredValue; Action = $Action; Result = $Result
        }
    }

    # Runs the checker in a child process, with the given environment variables set for the child and
    # restored afterwards. Returns the exit code and what the run wrote.
    function Invoke-Checker {
        param(
            [string]$Script = $script:fakeChecker, [string[]]$Target, [hashtable]$Environment = @{},
            [string[]]$ComputerName, [switch]$FailOnDrift, [string[]]$ExtraArgument = @()
        )
        $script:runCounter++
        $out = Join-Path $script:workRoot "out-$script:runCounter"
        $log = Join-Path $script:workRoot "run-$script:runCounter.log"
        $arguments = @('-NoProfile', '-NonInteractive', '-File', "`"$Script`"", '-Target', ($Target -join ','), '-OutputDirectory', "`"$out`"")
        if ($ComputerName) { $arguments += @('-ComputerName', ($ComputerName -join ',')) }
        if ($FailOnDrift) { $arguments += '-FailOnDrift' }
        if ($ExtraArgument.Count) { $arguments += $ExtraArgument }

        if (-not $Environment.ContainsKey('OPSTOOLKIT_TEST_ORGSETTINGS_PATH')) {
            $Environment = $Environment.Clone()
            $Environment['OPSTOOLKIT_TEST_ORGSETTINGS_PATH'] = $script:noSettingsPath
        }
        $saved = @{}
        foreach ($key in $Environment.Keys) {
            $saved[$key] = [Environment]::GetEnvironmentVariable($key)
            [Environment]::SetEnvironmentVariable($key, $Environment[$key])
        }
        try {
            $process = Start-Process -FilePath $script:pwshPath -ArgumentList $arguments -NoNewWindow -Wait -PassThru `
                -RedirectStandardOutput $log -RedirectStandardError "$log.err"
        } finally {
            foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
        }

        $runDirectory = Get-ChildItem -LiteralPath $out -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
        $summaryPath = if ($runDirectory) { Join-Path $runDirectory.FullName 'summary.json' } else { '' }
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            OutputDirectory = $out
            RunDirectory = if ($runDirectory) { $runDirectory.FullName } else { '' }
            Summary = if ($summaryPath -and (Test-Path -LiteralPath $summaryPath)) { Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json } else { $null }
            Records = if ($runDirectory -and (Test-Path -LiteralPath (Join-Path $runDirectory.FullName 'hardening-compliance.csv'))) { @(Import-Csv -LiteralPath (Join-Path $runDirectory.FullName 'hardening-compliance.csv')) } else { @() }
            Results = if ($runDirectory -and (Test-Path -LiteralPath (Join-Path $runDirectory.FullName 'script-results.csv'))) { @(Import-Csv -LiteralPath (Join-Path $runDirectory.FullName 'script-results.csv')) } else { @() }
            Log = $log
        }
    }

    function Invoke-FakeChecker {
        param([string]$Target, [object[]]$Item, [hashtable]$Environment = @{}, [string[]]$ComputerName, [switch]$FailOnDrift)
        $stateFile = Join-Path $script:workRoot "state-$($script:runCounter + 1).json"
        ConvertTo-Json -InputObject @($Item) -Depth 4 | Set-Content -LiteralPath $stateFile -Encoding utf8
        $env = @{ OPSTOOLKIT_TEST_FAKE_STATE_FILE = $stateFile }
        foreach ($key in $Environment.Keys) { $env[$key] = $Environment[$key] }
        Invoke-Checker -Target $Target -Environment $env -ComputerName $ComputerName -FailOnDrift:$FailOnDrift
    }
}

AfterAll {
    foreach ($p in $script:workRoot, $script:systemModulePath) {
        if ($p -and (Test-Path $p)) { Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Get-HardeningStateVerdict' {
    It 'maps result <Result> (category <Category>, action <Action>, current <Current>) to <State>' -ForEach @(
        @{ Result = 'NoChange'; Category = 'Setting'; Action = 'No change'; Current = '1'; State = 'Compliant' }
        @{ Result = 'Previewed'; Category = 'Setting'; Action = 'Set it'; Current = '0'; State = 'Drifted' }
        @{ Result = 'Skipped: requires elevation'; Category = 'Setting'; Action = 'Set it'; Current = '0'; State = 'Drifted' }
        @{ Result = 'Skipped: requires elevation'; Category = 'Feature'; Action = 'Unreadable: feature state'; Current = 'unknown'; State = 'Unread' }
        @{ Result = 'Skipped: requires elevation'; Category = 'Setting'; Action = 'Set it'; Current = 'unknown'; State = 'Unread' }
        @{ Result = 'Skipped: current value unreadable'; Category = 'Setting'; Action = 'Cannot assess x'; Current = 'unknown'; State = 'Unread' }
        @{ Result = 'Skipped: requires elevation (not read)'; Category = 'Setting'; Action = 'Set it'; Current = ''; State = 'Unread' }
        @{ Result = 'Skipped: prior state unreadable'; Category = 'Setting'; Action = 'Set it'; Current = 'unknown'; State = 'Unread' }
        @{ Result = 'Skipped: current session is remote'; Category = 'Setting'; Action = 'Skipped: current session is remote'; Current = ''; State = 'Unread' }
        @{ Result = 'Failed: access denied'; Category = 'Setting'; Action = 'Set it'; Current = '0'; State = 'Failed' }
        @{ Result = 'ReportOnly'; Category = 'Report'; Action = 'Report only: x'; Current = 'On'; State = 'ReportOnly' }
        @{ Result = 'NoChange'; Category = 'Report'; Action = 'No change (report only: x)'; Current = 'Off'; State = 'ReportOnly' }
        @{ Result = 'Met'; Category = 'Setting'; Action = 'x'; Current = 'True'; State = 'Precondition' }
        @{ Result = 'Failed: not available'; Category = 'Precondition'; Action = 'Precondition: x'; Current = 'False'; State = 'Precondition' }
        @{ Result = ''; Category = 'Setting'; Action = 'Set it'; Current = '0'; State = 'Unread' }
        @{ Result = 'SomethingNew'; Category = 'Setting'; Action = 'Set it'; Current = '0'; State = 'Unread' }
    ) {
        $item = New-StateItem -Category $Category -Result $Result -Action $Action -CurrentValue $Current
        (Get-HardeningStateVerdict -Item $item).State | Should -Be $State
    }

    It 'reads an off-host report row as Unread, except WinRM confirmed running, which is ReportOnly' {
        $running = New-StateItem -Category 'OffHostReport' -Setting 'WinRM service' -Result 'ReportOnly' -Action 'ReportOnly: WinRM' -CurrentValue 'Running'
        (Get-HardeningStateVerdict -Item $running).State | Should -Be 'ReportOnly'
        foreach ($item in @(
                (New-StateItem -Category 'OffHostReport' -Setting 'WinRM service' -Result 'ReportOnly' -CurrentValue 'Stopped')
                (New-StateItem -Category 'OffHostReport' -Setting 'WinRM service' -Result 'ReportOnly' -CurrentValue 'unknown')
                (New-StateItem -Category 'OffHostReport' -Setting 'Azure Monitor Agent' -Result 'ReportOnly' -CurrentValue 'Running')
                (New-StateItem -Category 'OffHostReport' -Setting 'Share destination' -Result 'ReportOnly' -CurrentValue 'configured')
                (New-StateItem -Category 'OffHostReport' -Setting 'Event destination' -Result 'ReportOnly' -CurrentValue 'NotConfigured')
                (New-StateItem -Category 'OffHostReport' -Setting 'Event destination' -Result 'ReportOnly' -CurrentValue 'Invalid')
            )) {
            $v = Get-HardeningStateVerdict -Item $item
            $v.State | Should -Be 'Unread' -Because "$($item.Setting) / $($item.CurrentValue) does not establish that logs leave the host"
        }
    }

    It 'never calls a skipped or undetermined result compliant' {
        foreach ($result in @(
                'Skipped: current value unreadable', 'Skipped: requires elevation (not read)', 'Skipped: current state unreadable',
                'Skipped: prior state unreadable', 'Skipped: could not be read', 'Skipped: precondition failed (x)', '', 'Unknown')) {
            $item = New-StateItem -Result $result
            (Get-HardeningStateVerdict -Item $item).State | Should -Not -Be 'Compliant' -Because "result '$result' was never read as the desired value"
            (Get-HardeningStateVerdict -Item $item).State | Should -Be 'Unread' -Because "result '$result' is undetermined"
        }
    }
}

Describe 'Get-WdacDeployVerdict' {
    BeforeAll {
        function New-WdacPrecondition {
            param([string]$Active = 'Met', [string]$ConfigCI = 'Met', [string]$BasePolicyFile = 'Met', [string]$CiTool = 'Met')
            @{ NoActiveAuditPolicy = $Active; ConfigCI = $ConfigCI; BasePolicyFile = $BasePolicyFile; CiTool = $CiTool; Elevated = 'Skipped: requires elevation' }
        }
        $script:wdacActive = "Failed: a policy named 'ops-toolkit WDAC audit' is already active (policy ID {abc}); run this script with -Rollback first"
        $script:wdacDeploy = New-StateItem -Category 'DeployAuditPolicy' -Setting 'ops-toolkit WDAC audit' -Result 'Skipped: requires elevation' -CurrentValue 'not deployed'
    }

    It 'is compliant when the toolkit audit policy is already active' {
        $generic = Get-HardeningStateVerdict -Item $script:wdacDeploy
        (Get-WdacDeployVerdict -Generic $generic -PreconditionResult (New-WdacPrecondition -Active $script:wdacActive)).State | Should -Be 'Compliant'
    }

    It 'is drifted when the list was read and the policy is not active' {
        $generic = Get-HardeningStateVerdict -Item $script:wdacDeploy
        (Get-WdacDeployVerdict -Generic $generic -PreconditionResult (New-WdacPrecondition -Active 'Met')).State | Should -Be 'Drifted'
    }

    It 'is unread when the active policy list could not be read' {
        $generic = Get-HardeningStateVerdict -Item $script:wdacDeploy
        foreach ($active in 'Skipped: requires elevation', 'Failed: active policies could not be read: x') {
            (Get-WdacDeployVerdict -Generic $generic -PreconditionResult (New-WdacPrecondition -Active $active)).State | Should -Be 'Unread'
        }
    }

    It 'is unread, never compliant, when the policy could not be built' {
        $generic = Get-HardeningStateVerdict -Item $script:wdacDeploy
        foreach ($condition in @(
                (New-WdacPrecondition -Active 'Met' -ConfigCI 'Failed: ConfigCI missing'),
                (New-WdacPrecondition -Active 'Met' -BasePolicyFile 'Failed: building the audit policy failed: x'),
                (New-WdacPrecondition -Active $script:wdacActive -BasePolicyFile 'Failed: example policy missing'))) {
            (Get-WdacDeployVerdict -Generic $generic -PreconditionResult $condition).State | Should -Be 'Unread'
        }
    }
}

Describe 'Test-WindowsHardeningState run against fake hardening scripts' {
    Context 'a mixed result set' {
        BeforeAll {
            $script:mixedModulePathFile = Join-Path $script:workRoot 'modulepath.txt'
            $items = @(
                New-StateItem -Setting 'ok' -Result 'NoChange' -Action 'No change'
                New-StateItem -Setting 'wrong' -Result 'Previewed'
                New-StateItem -Setting 'wrongNoAdmin' -Result 'Skipped: requires elevation'
                New-StateItem -Setting 'unreadable' -Result 'Skipped: current value unreadable' -Action 'Cannot assess unreadable' -CurrentValue 'unknown'
                New-StateItem -Setting 'failed' -Result 'Failed: boom'
                New-StateItem -Category 'Report' -Setting 'info' -Result 'ReportOnly' -Action 'Report only: info'
                New-StateItem -Category 'Precondition' -Setting 'Elevated' -Result 'Skipped: requires elevation' -Action 'Precondition: session is elevated'
            )
            $script:mixed = Invoke-FakeChecker -Target 'Defender' -Item $items -Environment @{
                PSModulePath = "$script:systemModulePath;$env:PSModulePath"
                OPSTOOLKIT_TEST_FAKE_MODULEPATH_FILE = $script:mixedModulePathFile
            }
        }

        It 'finishes and reports the target as checked' {
            $script:mixed.ExitCode | Should -Be 0 -Because (Get-Content -LiteralPath "$($script:mixed.Log).err" -Raw -ErrorAction SilentlyContinue)
            $script:mixed.Results[0].Status | Should -Be 'Checked'
        }

        It 'passes fixture environment variables and PSModulePath to the child process' {
            Test-Path -LiteralPath $script:mixedModulePathFile | Should -BeTrue
            (Get-Content -LiteralPath $script:mixedModulePathFile -Raw) | Should -Match ([regex]::Escape($script:systemModulePath))
            @($script:mixed.Records).Count | Should -Be 7 -Because 'the child read OPSTOOLKIT_TEST_FAKE_STATE_FILE from the inherited environment'
        }

        It 'gives each row its state' {
            $byItem = @{}
            foreach ($r in $script:mixed.Records) { $byItem[$r.Item] = $r.State }
            $byItem['ok'] | Should -Be 'Compliant'
            $byItem['wrong'] | Should -Be 'Drifted'
            $byItem['wrongNoAdmin'] | Should -Be 'Drifted'
            $byItem['unreadable'] | Should -Be 'Unread'
            $byItem['failed'] | Should -Be 'Failed'
            $byItem['info'] | Should -Be 'ReportOnly'
            $byItem['Elevated'] | Should -Be 'Precondition'
        }

        It 'never counts an unreadable row as compliant' {
            $script:mixed.Summary.CompliantCount | Should -Be 1
            @($script:mixed.Records | Where-Object { $_.State -eq 'Compliant' } | ForEach-Object { $_.Item }) | Should -Be @('ok')
        }

        It 'counts Failed toward the target drift count and the summary drift total' {
            $script:mixed.Results[0].DriftCount | Should -Be 3 -Because 'two Drifted rows and one Failed row'
            $script:mixed.Results[0].FailedCount | Should -Be 1
            $script:mixed.Summary.TotalDrift | Should -Be 3
        }

        It 'reports unread rows in the target row and the summary, apart from drift' {
            $script:mixed.Results[0].UnreadCount | Should -Be 1
            $script:mixed.Summary.UnreadCount | Should -Be 1
            @($script:mixed.Summary.UnreadTargets) | Should -Contain 'Defender:1'
            $script:mixed.Summary.Passed | Should -BeFalse
        }

        It 'leaves report-only and precondition rows out of the items checked' {
            $script:mixed.Summary.ItemsChecked | Should -Be 4 -Because 'Compliant, two Drifted and Failed'
            $script:mixed.Summary.ReportOnlyCount | Should -Be 1
        }

        It 'keeps the summary fields the evidence pack reads' {
            foreach ($name in 'TotalDrift', 'ItemsChecked', 'CompliantCount', 'Passed', 'UncheckedTargets', 'DriftedCount', 'NotConfiguredCount') {
                $script:mixed.Summary.PSObject.Properties.Name | Should -Contain $name
            }
        }
    }

    Context 'the older schema' {
        BeforeAll {
            $script:legacy = Invoke-Checker -Target 'Privacy'
        }

        It 'still maps the plan Action column and passes -SkipRegistryBackup' {
            $script:legacy.ExitCode | Should -Be 0
            $byItem = @{}
            foreach ($r in $script:legacy.Records) { $byItem[$r.Item] = $r.State }
            $byItem['HKLM\A\One'] | Should -Be 'Compliant'
            $byItem['HKLM\A\Two'] | Should -Be 'Drifted'
            $byItem['HKLM\A\Three'] | Should -Be 'NotConfigured'
            $byItem['svc'] | Should -Be 'Unread' -Because 'a Skipped legacy row is undetermined, not a state of its own'
        }

        It 'keeps the older drift count: Drifted plus NotConfigured' {
            $script:legacy.Results[0].DriftCount | Should -Be 2
            $script:legacy.Summary.TotalDrift | Should -Be 2
        }

        It 'counts the unclassified legacy row as unread and not as drift' {
            $script:legacy.Summary.UnreadCount | Should -Be 1
            $script:legacy.Summary.TotalDrift | Should -Be 2
            @($script:legacy.Summary.UnreadTargets) | Should -Contain 'Privacy:1'
            $script:legacy.Summary.ItemsChecked | Should -Be 3 -Because 'the unread row is outside the items checked'
        }
    }

    Context 'an older-schema plan with no drift and one row the checker cannot classify' {
        BeforeAll {
            $csv = Join-Path $script:workRoot 'legacy-undetermined.csv'
            @(
                [pscustomobject]@{ Action = 'NoChange'; Category = 'Telemetry'; ItemType = 'Registry'; Target = 'HKLM\A\One'; CurrentValue = '0'; DesiredValue = '0'; DesiredState = 'off'; Reason = 'already' }
                [pscustomobject]@{ Action = 'DisableService'; Category = 'Service'; ItemType = 'Service'; Target = 'DiagTrack'; CurrentValue = 'Running; startup type evaluated during apply'; DesiredValue = 'Stopped; Disabled'; DesiredState = 'Disabled'; Reason = 'telemetry' }
                [pscustomobject]@{ Action = 'DisableScheduledTask'; Category = 'ScheduledTask'; ItemType = 'ScheduledTask'; Target = '\T\Off'; CurrentValue = 'Disabled'; DesiredValue = 'Disabled'; DesiredState = 'Disabled'; Reason = 'telemetry' }
            ) | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding utf8
            $script:legacyUndetermined = Invoke-Checker -Target 'Privacy' -Environment @{ OPSTOOLKIT_TEST_FAKE_LEGACY_CSV = $csv } -FailOnDrift
        }

        It 'never passes: the unclassified row is Unread, so Passed stays false and -FailOnDrift exits 1' {
            $run = $script:legacyUndetermined
            $run.Summary.TotalDrift | Should -Be 0
            $run.Summary.UnreadCount | Should -Be 1
            $run.Summary.Passed | Should -BeFalse
            $run.ExitCode | Should -Be 1
        }

        It 'classifies the scheduled-task row that carries enough to compare, and counts only the other as unread' {
            $byItem = @{}
            foreach ($r in $script:legacyUndetermined.Records) { $byItem[$r.Item] = $r.State }
            $byItem['DiagTrack'] | Should -Be 'Unread'
            $byItem['\T\Off'] | Should -Be 'Compliant'
            $script:legacyUndetermined.Summary.CompliantCount | Should -Be 2
        }
    }

    Context '-Target as one comma-joined value, the form the evidence pack sends' {
        It 'accepts several newer targets in one value and checks each' {
            $run = Invoke-FakeChecker -Target 'Defender,Firewall' -Item @(New-StateItem -Result 'NoChange')
            $run.ExitCode | Should -Be 0
            @($run.Results | ForEach-Object { $_.Target } | Sort-Object -Unique) | Should -Be @('Defender', 'Firewall')
            $run.Summary.UnreadCount | Should -Be 0
            $run.Summary.Passed | Should -BeTrue
        }

        It 'still rejects a name that is not a target' {
            $run = Invoke-Checker -Target 'Defender,NotATarget'
            $run.ExitCode | Should -Not -Be 0
            $run.Summary | Should -BeNullOrEmpty
        }
    }

    Context 'a child script that fails' {
        It 'reports PlanFailed and never compliant when the new-schema script exits non-zero' {
            $run = Invoke-FakeChecker -Target 'CredentialProtection' -Item @(New-StateItem -Result 'NoChange') -Environment @{ OPSTOOLKIT_TEST_FAKE_EXIT = '3' }
            $run.Results[0].Status | Should -Be 'PlanFailed'
            $run.Summary.CompliantCount | Should -Be 0
            @($run.Records).Count | Should -Be 0
            @($run.Summary.UncheckedTargets) | Should -Contain 'CredentialProtection:PlanFailed'
            $run.Summary.Passed | Should -BeFalse
        }

        It 'exits 1 with -FailOnDrift when a target could not be checked' {
            $run = Invoke-FakeChecker -Target 'CredentialProtection' -Item @(New-StateItem -Result 'NoChange') -Environment @{ OPSTOOLKIT_TEST_FAKE_EXIT = '3' } -FailOnDrift
            $run.ExitCode | Should -Be 1
        }

        It 'reports a target whose script is missing instead of omitting it' {
            $run = Invoke-Checker -Target 'AuditLogging'
            $run.Results[0].Status | Should -Be 'ScriptMissing'
            @($run.Summary.UncheckedTargets) | Should -Contain 'AuditLogging:ScriptMissing'
        }
    }

    Context '-FailOnDrift' {
        It 'exits 1 when a new-schema target has a drifted row' {
            $run = Invoke-FakeChecker -Target 'Firewall' -FailOnDrift -Item @(
                New-StateItem -Setting 'a' -Result 'NoChange'
                New-StateItem -Setting 'b' -Result 'Previewed')
            $run.ExitCode | Should -Be 1
            $run.Summary.Passed | Should -BeFalse
        }

        It 'exits 1 when a new-schema target has a failed row' {
            $run = Invoke-FakeChecker -Target 'Firewall' -FailOnDrift -Item @(
                New-StateItem -Setting 'a' -Result 'NoChange'
                New-StateItem -Setting 'b' -Result 'Failed: x')
            $run.ExitCode | Should -Be 1
        }

        It 'exits 0 with only compliant and report-only rows' {
            $run = Invoke-FakeChecker -Target 'Firewall' -FailOnDrift -Item @(
                New-StateItem -Setting 'a' -Result 'NoChange'
                New-StateItem -Category 'Report' -Setting 'r' -Result 'ReportOnly' -Action 'Report only: r')
            $run.ExitCode | Should -Be 0
            $run.Summary.Passed | Should -BeTrue
        }

        It 'exits 1 when the only other row is unread, because undetermined is never a pass' {
            $run = Invoke-FakeChecker -Target 'Firewall' -FailOnDrift -Item @(
                New-StateItem -Setting 'a' -Result 'NoChange'
                New-StateItem -Category 'Report' -Setting 'r' -Result 'ReportOnly' -Action 'Report only: r'
                New-StateItem -Setting 'u' -Result 'Skipped: prior state unreadable' -CurrentValue 'unknown')
            $run.ExitCode | Should -Be 1
            $run.Summary.TotalDrift | Should -Be 0
            $run.Summary.UnreadCount | Should -Be 1
            $run.Summary.Passed | Should -BeFalse
            (Get-Content -LiteralPath $run.Log -Raw) | Should -Match 'could not be read and are NOT counted as compliant'
        }
    }

    Context 'WdacAudit end to end' {
        It 'is compliant when the audit policy is active' {
            $run = Invoke-FakeChecker -Target 'WdacAudit' -Item @(
                New-StateItem -Category 'Precondition' -Setting 'ConfigCI' -Result 'Met'
                New-StateItem -Category 'Precondition' -Setting 'NoActiveAuditPolicy' -Result "Failed: a policy named 'ops-toolkit WDAC audit' is already active (policy ID {x}); run this script with -Rollback first"
                New-StateItem -Category 'DeployAuditPolicy' -Setting 'ops-toolkit WDAC audit' -Result 'Skipped: requires elevation' -CurrentValue 'not deployed')
            $deploy = $run.Records | Where-Object { $_.Category -eq 'DeployAuditPolicy' }
            $deploy.State | Should -Be 'Compliant'
        }

        It 'is unread when the policy list could not be read and the base policy failed' {
            $run = Invoke-FakeChecker -Target 'WdacAudit' -Item @(
                New-StateItem -Category 'Precondition' -Setting 'ConfigCI' -Result 'Failed: the ConfigCI cmdlets are not available'
                New-StateItem -Category 'Precondition' -Setting 'NoActiveAuditPolicy' -Result 'Skipped: requires elevation'
                New-StateItem -Category 'DeployAuditPolicy' -Setting 'ops-toolkit WDAC audit' -Result 'Skipped: requires elevation' -CurrentValue 'not deployed')
            ($run.Records | Where-Object { $_.Category -eq 'DeployAuditPolicy' }).State | Should -Be 'Unread'
            $run.Summary.CompliantCount | Should -Be 0
        }
    }

    Context 'AuditLogging off-host rows end to end' {
        BeforeAll {
            # The fake tree has no audit script, which an earlier test relies on, so this context adds one and removes it.
            $script:alFake = Join-Path $script:fakeFolder 'Set-WindowsAuditLogging.ps1'
            Set-Content -LiteralPath $script:alFake -Value $stateTemplate.Replace('__PREFIX__', 'audit-logging') -Encoding ascii
            function New-AlWef {
                param([string]$Result = 'NoChange', [string]$Winrm = 'Running')
                @(
                    (New-StateItem -Category 'EventForwarding' -Setting '1' -Result $Result -Action 'Set EventForwarding' -CurrentValue 'absent')
                    (New-StateItem -Category 'EventLogReadersMember' -Setting 'S-1-5-20' -Result 'NoChange' -Action 'No change (member)' -CurrentValue 'Member')
                    (New-StateItem -Category 'OffHostReport' -Setting 'WinRM service' -Result 'ReportOnly' -Action 'ReportOnly: WinRM' -CurrentValue $Winrm)
                )
            }
        }
        AfterAll { Remove-Item -LiteralPath $script:alFake -Force -ErrorAction SilentlyContinue }

        It 'is compliant with the WinRM report listed, not counted, and Passed true, when the value and membership hold' {
            $run = Invoke-FakeChecker -Target 'AuditLogging' -Item (New-AlWef)
            $run.ExitCode | Should -Be 0 -Because (Get-Content -LiteralPath "$($run.Log).err" -Raw -ErrorAction SilentlyContinue)
            ($run.Records | Where-Object Category -eq 'OffHostReport').State | Should -Be 'ReportOnly'
            $run.Summary.CompliantCount | Should -Be 2
            $run.Summary.ItemsChecked | Should -Be 2
            $run.Summary.ReportOnlyCount | Should -Be 1
            $run.Summary.Passed | Should -BeTrue
        }

        It 'is Drifted, not passed, when the value is still to be set' {
            $run = Invoke-FakeChecker -Target 'AuditLogging' -FailOnDrift -Item (New-AlWef -Result 'Previewed')
            ($run.Records | Where-Object Category -eq 'EventForwarding').State | Should -Be 'Drifted'
            $run.Summary.Passed | Should -BeFalse
            $run.ExitCode | Should -Be 1
        }

        It 'is Unread, and fails the gate, when WinRM is not confirmed running' {
            $run = Invoke-FakeChecker -Target 'AuditLogging' -FailOnDrift -Item (New-AlWef -Winrm 'Stopped')
            ($run.Records | Where-Object Category -eq 'OffHostReport').State | Should -Be 'Unread'
            $run.Summary.UnreadCount | Should -Be 1
            $run.Summary.Passed | Should -BeFalse
            $run.ExitCode | Should -Be 1
        }

        It 'is Unread, never a pass, for every destination the audit script only reports' {
            foreach ($setting in 'Event destination', 'Azure Monitor Agent', 'Share destination') {
                $run = Invoke-FakeChecker -Target 'AuditLogging' -FailOnDrift -Item @(
                    (New-StateItem -Category 'OffHostReport' -Setting $setting -Result 'ReportOnly' -Action 'ReportOnly: x' -CurrentValue 'NotConfigured')
                    (New-StateItem -Category 'ScriptBlockLogging' -Setting 'EnableScriptBlockLogging' -Result 'NoChange' -Action 'No change' -CurrentValue '1'))
                ($run.Records | Where-Object Category -eq 'OffHostReport').State | Should -Be 'Unread' -Because $setting
                $run.Summary.Passed | Should -BeFalse -Because $setting
                $run.ExitCode | Should -Be 1 -Because $setting
            }
        }
    }

    Context 'a remote machine' {
        It 'does not read new-schema items remotely and says so' {
            $run = Invoke-FakeChecker -Target 'Defender' -ComputerName 'REMOTE-HOST-NOT-HERE' -Item @(New-StateItem -Result 'NoChange')
            $run.ExitCode | Should -Be 0
            @($run.Records)[0].State | Should -Be 'NotCheckedRemotely'
            @($run.Records)[0].CurrentValue | Should -BeNullOrEmpty
            $run.Summary.CompliantCount | Should -Be 0
            $run.Summary.NotCheckedRemotelyCount | Should -Be 1
            $run.Summary.ItemsChecked | Should -Be 0 -Because 'an item that was not checked is not an item checked'
            $run.Summary.Passed | Should -BeFalse
        }

        It 'does not read BitLocker remotely and says so' {
            $run = Invoke-Checker -Script (Get-RepositoryScriptPath -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1') `
                -Target 'BitLocker' -ComputerName 'REMOTE-HOST-NOT-HERE'
            @($run.Records)[0].State | Should -Be 'NotCheckedRemotely'
        }
    }
}

Describe 'Test-WindowsHardeningState BitLocker target' {
    BeforeAll {
        $script:realChecker = Get-RepositoryScriptPath -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1'
        $script:protectorId = '{DEADBEEF-1111-4222-8333-ABCDEF012345}'
        $script:recoveryId = '{FEEDFACE-9999-4888-8777-0123456789AB}'

        function Invoke-BitLockerChecker {
            param([string]$VolumeJson, [switch]$ReadError, [switch]$FailOnDrift, [string]$Settings = $script:noSettingsPath)
            $environment = @{
                PSModulePath = "$script:systemModulePath;$env:PSModulePath"
                SystemDrive = 'Q:'
                OPSTOOLKIT_TEST_BL_VOLUMES_JSON = $VolumeJson
                OPSTOOLKIT_TEST_BL_READERROR = $(if ($ReadError) { '1' } else { $null })
                OPSTOOLKIT_TEST_ORGSETTINGS_PATH = $Settings
            }
            Invoke-Checker -Script $script:realChecker -Target 'BitLocker' -Environment $environment -FailOnDrift:$FailOnDrift
        }

        function Get-RunText {
            param($Run)
            $files = @(Get-ChildItem -LiteralPath $Run.OutputDirectory -Recurse -File) + @(Get-Item -LiteralPath $Run.Log, "$($Run.Log).err")
            ($files | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
        }

        $protected = '[{"MountPoint":"Q:","VolumeType":"OperatingSystem","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On","EncryptionMethod":"XtsAes256","KeyProtector":[{"KeyProtectorType":"Tpm","KeyProtectorId":"' + $script:protectorId + '"},{"KeyProtectorType":"RecoveryPassword","KeyProtectorId":"' + $script:recoveryId + '"}]}]'
        $decrypted = '[{"MountPoint":"Q:","VolumeType":"OperatingSystem","VolumeStatus":"FullyDecrypted","ProtectionStatus":"Off","EncryptionMethod":"None","KeyProtector":[]}]'
        $inProgress = '[{"MountPoint":"Q:","VolumeType":"OperatingSystem","VolumeStatus":"EncryptionInProgress","ProtectionStatus":"Off","EncryptionMethod":"XtsAes256","KeyProtector":[]}]'

        function New-VolumeJson {
            param([string]$Status, [string]$Protection)
            '[{"MountPoint":"Q:","VolumeType":"OperatingSystem","VolumeStatus":"' + $Status + '","ProtectionStatus":"' + $Protection + '","EncryptionMethod":"XtsAes256","KeyProtector":[]}]'
        }
        $script:blProtected = Invoke-BitLockerChecker -VolumeJson $protected
        $script:blDecrypted = Invoke-BitLockerChecker -VolumeJson $decrypted
        $script:blDecryptedGate = Invoke-BitLockerChecker -VolumeJson $decrypted -FailOnDrift
        $script:blInProgress = Invoke-BitLockerChecker -VolumeJson $inProgress
        $script:blReadError = Invoke-BitLockerChecker -VolumeJson $protected -ReadError
        $script:blReadErrorGate = Invoke-BitLockerChecker -VolumeJson $protected -ReadError -FailOnDrift
        $script:blNoVolume = Invoke-BitLockerChecker -VolumeJson ''
    }

    It 'is compliant for a protected OS volume' {
        $script:blProtected.ExitCode | Should -Be 0 -Because (Get-Content -LiteralPath "$($script:blProtected.Log).err" -Raw -ErrorAction SilentlyContinue)
        @($script:blProtected.Records)[0].State | Should -Be 'Compliant'
        @($script:blProtected.Records)[0].Item | Should -Be 'Q:'
        $script:blProtected.Summary.CompliantCount | Should -Be 1
    }

    It 'is drifted, with the missing half named, for <Status> with protection <Protection>' -ForEach @(
        @{ Status = 'FullyEncrypted'; Protection = 'Off'; Reason = 'protection is Off' }
        @{ Status = 'EncryptionInProgress'; Protection = 'On'; Reason = 'not fully encrypted' }
        @{ Status = 'EncryptionInProgress'; Protection = 'Off'; Reason = 'protection is Off' }
        @{ Status = 'DecryptionInProgress'; Protection = 'On'; Reason = 'not fully encrypted' }
    ) {
        $run = Invoke-BitLockerChecker -VolumeJson (New-VolumeJson -Status $Status -Protection $Protection) -FailOnDrift
        @($run.Records | Where-Object Category -eq 'OsVolume').Count | Should -Be 1
        @($run.Records)[0].State | Should -Be 'Drifted'
        @($run.Records)[0].Reason | Should -Match $Reason
        $run.Summary.CompliantCount | Should -Be 0
        $run.Summary.TotalDrift | Should -Be 1
        $run.ExitCode | Should -Be 1
    }

    It 'is unread, never compliant, when the protection status is not On or Off' -ForEach @('Unknown', '') {
        $run = Invoke-BitLockerChecker -VolumeJson (New-VolumeJson -Status 'FullyEncrypted' -Protection $_)
        @($run.Records | Where-Object Category -eq 'OsVolume').Count | Should -Be 1
        @($run.Records)[0].State | Should -Be 'Unread'
        $run.Summary.CompliantCount | Should -Be 0
    }

    It 'is only compliant for FullyEncrypted with protection On' {
        @($script:blProtected.Records)[0].State | Should -Be 'Compliant'
        $script:blProtected.Summary.CompliantCount | Should -Be 1
    }

    It 'is drifted, not compliant, while encryption is in progress with protection off' {
        @($script:blInProgress.Records)[0].State | Should -Be 'Drifted'
    }

    It 'is not configured for a decrypted OS volume, and that fails -FailOnDrift' {
        @($script:blDecrypted.Records)[0].State | Should -Be 'NotConfigured'
        $script:blDecrypted.Summary.CompliantCount | Should -Be 0
        $script:blDecryptedGate.ExitCode | Should -Be 1
    }

    It 'is unread, not compliant, when the volume read throws' {
        @($script:blReadError.Records)[0].State | Should -Be 'Unread'
        @($script:blReadError.Records)[0].Reason | Should -Match 'Get-BitLockerVolume failed'
        $script:blReadError.Summary.CompliantCount | Should -Be 0
        $script:blReadError.Summary.UnreadCount | Should -Be 1
        $script:blReadError.Summary.ItemsChecked | Should -Be 0
    }

    It 'is unread when the read returns no volume' {
        @($script:blNoVolume.Records)[0].State | Should -Be 'Unread'
        $script:blNoVolume.Summary.CompliantCount | Should -Be 0
    }

    It 'fails -FailOnDrift for an unread volume rather than passing it' {
        $script:blReadErrorGate.ExitCode | Should -Be 1
        $script:blReadErrorGate.Summary.Passed | Should -BeFalse
    }

    It 'adds a ReportOnly key backup row naming the configured destination, outside the checked items and the verdict' {
        $path = Join-Path $script:workRoot 'bl-settings-folder.json'
        $folder = Join-Path $script:workRoot 'escrow'
        [ordered]@{ SchemaVersion = 1; BitLockerKeyBackup = @{ Type = 'Folder'; FolderPath = $folder } } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $path -Encoding utf8
        $run = Invoke-BitLockerChecker -VolumeJson $protected -Settings $path -FailOnDrift
        $row = @($run.Records | Where-Object Category -eq 'KeyBackup')
        $row.Count | Should -Be 1
        $row[0].State | Should -Be 'ReportOnly'
        $row[0].Item | Should -Be 'BitLockerKeyBackup'
        $row[0].CurrentValue | Should -Be 'Status=Configured;Type=Folder'
        $row[0].Reason | Should -Match 'Whether a key reached it is not checked'
        $run.Summary.ItemsChecked | Should -Be 1 -Because 'a ReportOnly row is not an item with a verdict'
        $run.Summary.CompliantCount | Should -Be 1
        $run.Summary.Passed | Should -BeTrue
        $run.ExitCode | Should -Be 0
    }

    It 'reports a missing, malformed or invalid settings file as a ReportOnly row, never as configured, and never fails the run' {
        $bad = Join-Path $script:workRoot 'bl-settings-bad.json'
        Set-Content -LiteralPath $bad -Value 'this is { not json' -Encoding utf8
        $badType = Join-Path $script:workRoot 'bl-settings-badtype.json'
        [ordered]@{ SchemaVersion = 1; BitLockerKeyBackup = @{ Type = 'Dropbox' } } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $badType -Encoding utf8
        foreach ($case in @(
                @{ Name = 'missing'; Path = $script:noSettingsPath; Status = 'NotConfigured' }
                @{ Name = 'malformed'; Path = $bad; Status = 'NotConfigured' }
                @{ Name = 'invalid type'; Path = $badType; Status = 'Invalid' }
            )) {
            $run = Invoke-BitLockerChecker -VolumeJson $protected -Settings $case.Path -FailOnDrift
            $row = @($run.Records | Where-Object Category -eq 'KeyBackup')
            $row.Count | Should -Be 1 -Because $case.Name
            $row[0].State | Should -Be 'ReportOnly' -Because $case.Name
            $row[0].CurrentValue | Should -Not -Match 'Status=Configured' -Because $case.Name
            $row[0].CurrentValue | Should -Match 'Status=' -Because $case.Name
            $run.ExitCode | Should -Be 0 -Because "$($case.Name): the run itself is not failed by an absent destination"
        }
    }

    It 'still reports the key backup row when the volume read fails' {
        @($script:blReadError.Records | Where-Object Category -eq 'KeyBackup').Count | Should -Be 1 -Because 'the settings are read independently of the volume'
    }

    It 'writes no key protector id into any report or log' {
        $text = Get-RunText -Run $script:blProtected
        $text | Should -Not -Match ([regex]::Escape('DEADBEEF-1111-4222-8333-ABCDEF012345'))
        $text | Should -Not -Match ([regex]::Escape('FEEDFACE-9999-4888-8777-0123456789AB'))
        $text | Should -Not -Match 'RecoveryPassword'
        $text | Should -Match 'FullyEncrypted' -Because 'the report must still carry the status it was built from'
    }
}

Describe 'Test-WindowsHardeningState Defender target against the real script' {
    # The checker runs Set-WindowsDefenderHardening.ps1 -WhatIf in a child pwsh. Under -WhatIf the
    # Defender module's own Set-Alias calls were suppressed, every value read unknown, and the target
    # came back with no verdict. The fake Defender module fails at import the same way.
    BeforeAll {
        $script:realChecker = Get-RepositoryScriptPath -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1'
        $script:defRun = Invoke-Checker -Script $script:realChecker -Target 'Defender' -Environment @{
            PSModulePath = "$script:systemModulePath;$env:PSModulePath"
            OPSTOOLKIT_TEST_MP_EXCLUSIONPATH = ''
            OPSTOOLKIT_TEST_MP_EXCLUSIONPROCESS = ''
            OPSTOOLKIT_TEST_MP_PUA = '1'
            OPSTOOLKIT_TEST_MP_MAPS = '0'
        }
    }

    It 'checks the target and reads Defender settings' {
        $script:defRun.ExitCode | Should -Be 0 -Because (Get-Content -LiteralPath "$($script:defRun.Log).err" -Raw -ErrorAction SilentlyContinue)
        @($script:defRun.Results).Count | Should -Be 1
        @($script:defRun.Results)[0].Status | Should -Be 'Checked'
        @($script:defRun.Records).Count | Should -BeGreaterThan 14
        @($script:defRun.Records | Where-Object Category -eq 'DefenderPreference').Count | Should -Be 0
    }

    It 'carries the current values the fixture planted, not unknown' {
        $pua = @($script:defRun.Records | Where-Object Item -eq 'PUAProtection')
        $pua.Count | Should -Be 1
        $pua[0].CurrentValue | Should -Be '1'
        $pua[0].State | Should -Be 'Compliant'
        $maps = @($script:defRun.Records | Where-Object Item -eq 'MAPSReporting')
        $maps.Count | Should -Be 1
        $maps[0].CurrentValue | Should -Be '0'
        $maps[0].State | Should -Be 'Drifted'
    }

    It 'plans all 18 ASR rules as drifted on a machine with none configured' {
        $asr = @($script:defRun.Records | Where-Object Category -eq 'AsrRule')
        $asr.Count | Should -Be 18
        @($asr | Where-Object State -ne 'Drifted').Count | Should -Be 0
    }
}

Describe 'Test-WindowsHardeningState Credential Guard' {
    BeforeAll {
        $script:realChecker = Get-RepositoryScriptPath -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1'
        function Invoke-CredentialGuardChecker {
            param([string]$SnapshotJson, [switch]$FailOnDrift)
            $snapshot = ''
            if ($SnapshotJson) {
                $snapshot = Join-Path $script:workRoot "dg-$([guid]::NewGuid().ToString('N')).json"
                Set-Content -LiteralPath $snapshot -Value $SnapshotJson -Encoding utf8
            } else {
                $snapshot = Join-Path $script:workRoot 'dg-missing.json'
            }
            Invoke-Checker -Script $script:realChecker -Target 'CredentialProtection' -FailOnDrift:$FailOnDrift `
                -ExtraArgument @('-DeviceGuardSnapshotPath', "`"$snapshot`"") `
                -Environment @{ PSModulePath = "$script:systemModulePath;$env:PSModulePath" }
        }
        function Get-GuardRecord { param($Run) @($Run.Records | Where-Object Category -eq 'CredentialGuard') }

        $script:cgConfiguredNotRunning = Invoke-CredentialGuardChecker -SnapshotJson '{"SecurityServicesConfigured":[1],"SecurityServicesRunning":[]}' -FailOnDrift
        $script:cgRunning = Invoke-CredentialGuardChecker -SnapshotJson '{"SecurityServicesConfigured":[1,2],"SecurityServicesRunning":[1,2]}' -FailOnDrift
        $script:cgNone = Invoke-CredentialGuardChecker -SnapshotJson '{"SecurityServicesConfigured":[],"SecurityServicesRunning":[]}' -FailOnDrift
        $script:cgOnlyHvci = Invoke-CredentialGuardChecker -SnapshotJson '{"SecurityServicesConfigured":[1,2],"SecurityServicesRunning":[2]}'
        $script:cgNoProps = Invoke-CredentialGuardChecker -SnapshotJson '{"Other":1}'
        $script:cgUnreadable = Invoke-CredentialGuardChecker -SnapshotJson ''
    }

    It 'reports configured but not running as drifted, never compliant, and fails -FailOnDrift' {
        $record = Get-GuardRecord -Run $script:cgConfiguredNotRunning
        $record.Count | Should -Be 1
        $record[0].State | Should -Be 'Drifted'
        $record[0].Reason | Should -Match 'configured but not running'
        $record[0].CurrentValue | Should -Be 'SecurityServicesConfigured=1;SecurityServicesRunning='
        # Drift attributable to this record, not to whatever else the machine's LSA settings show.
        @($script:cgConfiguredNotRunning.Records | Where-Object { $_.Category -eq 'CredentialGuard' -and $_.State -eq 'Drifted' }).Count | Should -Be 1
        $script:cgConfiguredNotRunning.Summary.TotalDrift | Should -Be ($script:cgRunning.Summary.TotalDrift + 1)
        $script:cgConfiguredNotRunning.Summary.Passed | Should -BeFalse
    }

    It 'treats configured with only memory integrity running as drifted too' {
        (Get-GuardRecord -Run $script:cgOnlyHvci)[0].State | Should -Be 'Drifted'
    }

    It 'is compliant only when Credential Guard is running' {
        $record = Get-GuardRecord -Run $script:cgRunning
        $record.Count | Should -Be 1
        $record[0].State | Should -Be 'Compliant'
    }

    It 'reports neither configured nor running as ReportOnly and counts no drift for it' {
        $record = Get-GuardRecord -Run $script:cgNone
        $record.Count | Should -Be 1
        $record[0].State | Should -Be 'ReportOnly'
        $record[0].Reason | Should -Match 'opt-in'
        # Same drift, same verdict and same exit as the run where Credential Guard is running, whatever
        # else this machine's own settings contribute: the record adds nothing to the drift total.
        $script:cgNone.Summary.TotalDrift | Should -Be $script:cgRunning.Summary.TotalDrift
        $script:cgNone.Summary.NotConfiguredCount | Should -Be $script:cgRunning.Summary.NotConfiguredCount
        $script:cgNone.Summary.Passed | Should -Be $script:cgRunning.Summary.Passed
        $script:cgNone.ExitCode | Should -Be $script:cgRunning.ExitCode
        $script:cgNone.Summary.ReportOnlyCount | Should -Be ($script:cgRunning.Summary.ReportOnlyCount + 1)
    }

    It 'is unread, not compliant, when the lists are missing or the source cannot be read' {
        foreach ($run in $script:cgNoProps, $script:cgUnreadable) {
            $record = Get-GuardRecord -Run $run
            $record.Count | Should -Be 1
            $record[0].State | Should -Be 'Unread'
        }
    }
}

Describe 'Get-LegacyRowState' {
    # A local row of the older plan the checker cannot classify is Unread: not drift (it is not known to be
    # wrong) and never a pass. A row that carries enough to compare is classified instead.
    BeforeAll {
        function New-LegacyRow { param([string]$Action, [string]$Current = '', [string]$Desired = '')
            [pscustomobject]@{ Action = $Action; CurrentValue = $Current; DesiredValue = $Desired } }
    }

    It 'maps the registry actions as before' {
        (Get-LegacyRowState -Item (New-LegacyRow 'NoChange')).State | Should -Be 'Compliant'
        (Get-LegacyRowState -Item (New-LegacyRow 'CreateValue')).State | Should -Be 'NotConfigured'
        (Get-LegacyRowState -Item (New-LegacyRow 'SetValue')).State | Should -Be 'Drifted'
        (Get-LegacyRowState -Item (New-LegacyRow 'DeleteValue')).State | Should -Be 'Drifted'
    }

    It 'maps a Skipped row, a service row, a Missing row, an unknown action and no action to Unread' {
        foreach ($action in 'Skipped', 'DisableService', 'EnableService', 'Missing', 'SomethingNew', '') {
            $state = (Get-LegacyRowState -Item (New-LegacyRow $action 'Running; startup type evaluated during apply' 'Stopped; Disabled')).State
            $state | Should -Be 'Unread' -Because "action '$action' cannot be classified"
        }
    }

    It 'compares a scheduled-task row against its desired state' {
        (Get-LegacyRowState -Item (New-LegacyRow 'DisableScheduledTask' 'Ready' 'Disabled')).State | Should -Be 'Drifted'
        (Get-LegacyRowState -Item (New-LegacyRow 'DisableScheduledTask' 'Disabled' 'Disabled')).State | Should -Be 'Compliant'
        (Get-LegacyRowState -Item (New-LegacyRow 'EnableScheduledTask' 'Disabled' 'Enabled')).State | Should -Be 'Drifted'
        (Get-LegacyRowState -Item (New-LegacyRow 'EnableScheduledTask' 'Ready' 'Enabled')).State | Should -Be 'Compliant'
    }

    It 'keeps a scheduled-task row whose state could not be compared Unread' {
        (Get-LegacyRowState -Item (New-LegacyRow 'DisableScheduledTask' 'Unknown' 'Disabled')).State | Should -Be 'Unread'
        (Get-LegacyRowState -Item (New-LegacyRow 'DisableScheduledTask' '' 'Disabled')).State | Should -Be 'Unread'
        (Get-LegacyRowState -Item (New-LegacyRow 'EnableScheduledTask' 'Ready' '')).State | Should -Be 'Unread'
    }
}

Describe 'ServerServiceBaseline target' {
    # The state rows come from a real run of Set-WindowsServerServiceBaseline.ps1 under -WhatIf (Get-Service, the
    # installed roles, the ProductType and the session host answer are fixtures), then go through the checker as the
    # state file a child run writes. So the exact Action and Result text the checker matches on is the script's own:
    # a reworded kept-service or missing-service message turns a ReportOnly or Compliant assertion here red instead
    # of silently becoming Unread.
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot 'HostContextFixture.psm1') -Force
        $script:svcHostFixture = Use-FakeHostContext -Directory $script:workRoot
        $script:svcScriptRelative = 'scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1'
        $script:svcCounter = 0

        function New-Svc {
            param([string]$Name, [string]$Start = 'Manual', [string]$Status = 'Running', $Dependent = @())
            @{ Name = $Name; Start = $Start; Status = $Status; Deps = $Dependent }
        }

        # Every service the scenario does not name is absent, which the script reads as Missing. The one Disabled
        # filler keeps the service list non-empty, so a read list is never mistaken for an unread one.
        function Get-FillerService { @(New-Svc -Name 'bthserv' -Start 'Disabled' -Status 'Stopped') }

        # Runs the real script under -WhatIf, elevated, and returns its state rows (what its state JSON holds).
        function Get-BaselineItem {
            param(
                [object[]]$Service = @(Get-FillerService), $ProductType = 3, [object[]]$Role = @(), [switch]$RolesUnread,
                [string]$HostKind = 'Physical', [string[]]$Exclude = @(), [string]$ServiceMode = ''
            )
            $script:svcCounter++
            $stock = Get-FakeHostSetupText -Fixture $script:svcHostFixture -Kind $HostKind
            $dsregLine = @($stock -split "`n" | Where-Object { $_ -like '*OPSTOOLKIT_TEST_DSREGCMD_PATH*' })[0]
            $factsLine = @($stock -split "`n" | Where-Object { $_ -like '*OPSTOOLKIT_TEST_HOSTFACTS*' })[0]
            $facts = ($factsLine -replace "^.*?= '", '' -replace "'\s*$", '') | ConvertFrom-Json -AsHashtable
            $facts.ProductType = $ProductType
            if ($RolesUnread) { $facts.InstalledRoles = 'error' } else { $facts.InstalledRoles = @($Role) }
            $hostSetup = "`n$dsregLine`n`$env:OPSTOOLKIT_TEST_HOSTFACTS = '$(ConvertTo-Json -InputObject $facts -Compress)'`n"

            $json = (ConvertTo-Json -InputObject @($Service | ForEach-Object { $_ }) -Depth 6 -Compress) -replace "'", "''"
            $serviceSetup = @'

$global:OpsSvcMode = '__MODE__'
$global:OpsSvcJson = '__JSON__'
function Get-Service {
    [CmdletBinding()]
    param($Name)
    if ($global:OpsSvcMode -eq 'error') { throw 'fixture: service control manager unavailable' }
    foreach ($s in @($global:OpsSvcJson | ConvertFrom-Json)) {
        $o = [pscustomobject]@{ Name = $s.Name; Status = $s.Status }
        if ($s.Start -eq '<throw>') { $o | Add-Member -MemberType ScriptProperty -Name StartType -Value { throw 'fixture: denied' } }
        else { $o | Add-Member -MemberType NoteProperty -Name StartType -Value $s.Start }
        $deps = @(foreach ($d in @($s.Deps)) { if ($null -ne $d) { [pscustomobject]@{ Name = $d.Name; StartType = $d.Start } } })
        $o | Add-Member -MemberType NoteProperty -Name DependentServices -Value $deps
        $o
    }
}
'@
            $serviceSetup = $serviceSetup.Replace('__MODE__', $ServiceMode).Replace('__JSON__', $json)

            $argument = @{ ReportDirectory = (Join-Path $script:workRoot "svc-plan-$($script:svcCounter)"); WhatIf = $true }
            if ($Exclude.Count) { $argument.ExcludeService = $Exclude }
            $setup = (Get-WindowsMutationStubText -MutationLogPath (Join-Path $script:workRoot "svc-mutations-$($script:svcCounter).log")) +
            $hostSetup + $serviceSetup + "`nfunction Test-IsAdministrator { `$true }`n"
            $run = Invoke-ScriptUnderTest -RelativePath $script:svcScriptRelative -ModulePath $script:systemModulePath -Setup $setup -Argument $argument
            if ($run.ExitCode -ne 0 -or -not $run.Summary) { throw "The service baseline fixture run failed: $($run.Output)" }
            , @($run.Summary.Items)
        }

        function Invoke-ServiceChecker {
            param([object[]]$Item, [switch]$FailOnDrift, [string[]]$ComputerName)
            Invoke-FakeChecker -Target 'ServerServiceBaseline' -Item $Item -FailOnDrift:$FailOnDrift -ComputerName $ComputerName
        }
        function Get-Row { param($Run, [string]$Setting) @($Run.Records | Where-Object { $_.Item -eq $Setting })[0] }
    }

    Context 'rows the baseline leaves alone because a fact it read says so' {
        It 'is Compliant, "not installed", for a catalog service that is absent, and the run passes' {
            $run = Invoke-ServiceChecker -FailOnDrift -Item (Get-BaselineItem)
            $run.ExitCode | Should -Be 0 -Because (Get-Content -LiteralPath "$($run.Log).err" -Raw -ErrorAction SilentlyContinue)
            $missing = Get-Row -Run $run -Setting 'lfsvc'
            $missing.State | Should -Be 'Compliant'
            $missing.Reason | Should -Match 'not installed, so it cannot run'
            (Get-Row -Run $run -Setting 'bthserv').State | Should -Be 'Compliant' -Because 'already Disabled'
            @($run.Records | Where-Object State -ne 'Compliant').Count | Should -Be 0
            $run.Summary.Passed | Should -BeTrue
        }

        It 'is ReportOnly for Spooler kept by the Print-Server role, and the run still passes' {
            $items = Get-BaselineItem -Role @('Print-Server') -Service (@(Get-FillerService) + @(New-Svc -Name 'Spooler'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            $row = Get-Row -Run $run -Setting 'Spooler'
            $row.State | Should -Be 'ReportOnly'
            $row.PlannedAction | Should -Match 'kept: the Print-Server role is installed'
            $row.Reason | Should -Match 'kept by a role'
            $run.Summary.ReportOnlyCount | Should -Be 1
            $run.Summary.Passed | Should -BeTrue
            $run.ExitCode | Should -Be 0
        }

        It 'is ReportOnly for Spooler kept on a domain controller' {
            $items = Get-BaselineItem -ProductType 2 -Service (@(Get-FillerService) + @(New-Svc -Name 'Spooler'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'Spooler').State | Should -Be 'ReportOnly'
            (Get-Row -Run $run -Setting 'Spooler').PlannedAction | Should -Match 'domain controller'
            $run.Summary.Passed | Should -BeTrue
        }

        It 'is ReportOnly for audio kept on an Azure Virtual Desktop session host and by the RDS-RD-Server role' {
            foreach ($case in @(@{ Kind = 'Avd'; Role = @() }, @{ Kind = 'Physical'; Role = @('RDS-RD-Server') })) {
                $items = Get-BaselineItem -HostKind $case.Kind -Role $case.Role -Service (@(Get-FillerService) + @(New-Svc -Name 'Audiosrv') + @(New-Svc -Name 'AudioEndpointBuilder'))
                $run = Invoke-ServiceChecker -FailOnDrift -Item $items
                (Get-Row -Run $run -Setting 'Audiosrv').State | Should -Be 'ReportOnly' -Because $case.Kind
                (Get-Row -Run $run -Setting 'AudioEndpointBuilder').State | Should -Be 'ReportOnly' -Because $case.Kind
                $run.Summary.Passed | Should -BeTrue -Because $case.Kind
            }
        }

        It 'is ReportOnly for a service named by -ExcludeService' {
            $items = Get-BaselineItem -Exclude @('lfsvc') -Service (@(Get-FillerService) + @(New-Svc -Name 'lfsvc'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'lfsvc').State | Should -Be 'ReportOnly'
            (Get-Row -Run $run -Setting 'lfsvc').Reason | Should -Match 'excluded'
            $run.Summary.Passed | Should -BeTrue
        }

        It 'is ReportOnly for a service skipped because a live dependent is not Disabled, and Disabled dependents do not block' {
            $live = New-Svc -Name 'lfsvc' -Dependent @(@{ Name = 'SomeLiveDependent'; Start = 'Manual' })
            $run = Invoke-ServiceChecker -FailOnDrift -Item (Get-BaselineItem -Service (@(Get-FillerService) + @($live)))
            (Get-Row -Run $run -Setting 'lfsvc').State | Should -Be 'ReportOnly'
            (Get-Row -Run $run -Setting 'lfsvc').PlannedAction | Should -Match 'SomeLiveDependent'
            $run.Summary.Passed | Should -BeTrue
        }
    }

    Context 'a fact the baseline could not read keeps the row Unread' {
        It 'is Unread, and fails the gate, for Spooler kept because the role list could not be read' {
            $items = Get-BaselineItem -RolesUnread -Service (@(Get-FillerService) + @(New-Svc -Name 'Spooler'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'Spooler').State | Should -Be 'Unread'
            (Get-Row -Run $run -Setting 'Spooler').PlannedAction | Should -Match 'could not be read'
            $run.Summary.UnreadCount | Should -Be 1
            $run.Summary.Passed | Should -BeFalse
            $run.ExitCode | Should -Be 1
        }

        It 'is Unread for audio kept because the session host answer was undetermined' {
            $items = Get-BaselineItem -HostKind 'AvdUnread' -Service (@(Get-FillerService) + @(New-Svc -Name 'Audiosrv'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'Audiosrv').PlannedAction | Should -Match 'could not be determined'
            (Get-Row -Run $run -Setting 'Audiosrv').State | Should -Be 'Unread'
            $run.Summary.Passed | Should -BeFalse
        }

        # Not reproducible from a real run: the script reads DependentServices through Get-OpsPropertyValue, which
        # returns $null for a getter that throws, so its '(the dependent services could not be read)' branch never
        # fires on a fixture. The literal is pinned in the fail-closed unit test below instead.

        It 'is Unread when the startup type could not be read' {
            $items = Get-BaselineItem -Service (@(Get-FillerService) + @(New-Svc -Name 'lfsvc' -Start '<throw>'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'lfsvc').PlannedAction | Should -Match '^Unreadable'
            (Get-Row -Run $run -Setting 'lfsvc').State | Should -Be 'Unread'
            $run.Summary.Passed | Should -BeFalse
        }

        It 'is Unread for a startup type a rollback cannot restore' {
            $items = Get-BaselineItem -Service (@(Get-FillerService) + @(New-Svc -Name 'lfsvc' -Start 'System'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'lfsvc').PlannedAction | Should -Match 'cannot be restored'
            (Get-Row -Run $run -Setting 'lfsvc').State | Should -Be 'Unread'
            $run.Summary.Passed | Should -BeFalse
        }

        It 'is Unread for every row, never Compliant, when the service list could not be read or was empty' {
            foreach ($case in @(@{ Mode = 'error'; Service = (Get-FillerService) }, @{ Mode = ''; Service = @() })) {
                $items = Get-BaselineItem -ServiceMode $case.Mode -Service $case.Service
                $run = Invoke-ServiceChecker -FailOnDrift -Item $items
                @($run.Records).Count | Should -BeGreaterThan 20
                @($run.Records | Where-Object State -ne 'Unread').Count | Should -Be 0 -Because "mode '$($case.Mode)'"
                $run.Summary.CompliantCount | Should -Be 0
                $run.Summary.Passed | Should -BeFalse
            }
        }
    }

    Context 'a service the baseline would still change, and the host gates' {
        It 'is Drifted for a service the plan would disable, and fails the gate' {
            $items = Get-BaselineItem -Service (@(Get-FillerService) + @(New-Svc -Name 'lfsvc'))
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            (Get-Row -Run $run -Setting 'lfsvc').State | Should -Be 'Drifted'
            $run.Summary.Passed | Should -BeFalse
            $run.ExitCode | Should -Be 1
        }

        It 'is a Precondition that contributes no items for a workstation, and is not an unchecked target' {
            $items = Get-BaselineItem -ProductType 1
            @($items).Count | Should -Be 1
            $run = Invoke-ServiceChecker -FailOnDrift -Item $items
            $run.Records[0].State | Should -Be 'Precondition'
            $run.Summary.ItemsChecked | Should -Be 0
            @($run.Summary.UncheckedTargets).Count | Should -Be 0
            $run.Results[0].Status | Should -Be 'Checked'
            $run.Summary.UnreadCount | Should -Be 0
            $run.ExitCode | Should -Be 0
        }

        It 'is Unread, and fails the gate, when the ProductType could not be read or was out of range' {
            foreach ($productType in 'error', 7) {
                $items = Get-BaselineItem -ProductType $productType
                $run = Invoke-ServiceChecker -FailOnDrift -Item $items
                $run.Records[0].State | Should -Be 'Unread' -Because "ProductType $productType"
                $run.Summary.Passed | Should -BeFalse
                $run.ExitCode | Should -Be 1
            }
        }

        It 'does not read the rows remotely and says so' {
            $run = Invoke-ServiceChecker -Item (Get-BaselineItem) -ComputerName 'REMOTE-HOST-NOT-HERE'
            @($run.Records | Where-Object State -ne 'NotCheckedRemotely').Count | Should -Be 0
            $run.Summary.NotCheckedRemotelyCount | Should -BeGreaterThan 20
            $run.Summary.ItemsChecked | Should -Be 0
            $run.Summary.Passed | Should -BeFalse
        }
    }
}

Describe 'Get-ServerServiceBaselineVerdict fails closed' {
    BeforeAll {
        function New-SvcRow {
            param([string]$Action, [string]$Result = $Action, [string]$Kind = 'Service', [string]$Category = 'ServiceBaseline', [string]$Current = 'Manual/Running')
            [pscustomobject]@{ Category = $Category; Setting = 'Spooler'; Kind = $Kind; CurrentValue = $Current; DesiredValue = 'Disabled'; Action = $Action; Result = $Result }
        }
        function Get-SvcState {
            param($Row)
            (Get-ServerServiceBaselineVerdict -Generic (Get-HardeningStateVerdict -Item $Row) -Item $Row).State
        }
    }

    It 'leaves a reworded kept message Unread, not ReportOnly' {
        foreach ($action in @(
                'Skipped: Spooler (Print Spooler) kept: the Print-Server role is present'
                'Skipped: Spooler (Print Spooler) kept: the installed role list could not be read, so a Print-Server role cannot be ruled out'
                'Skipped: Spooler (Print Spooler) kept: it could not be determined whether this is an Azure Virtual Desktop session host'
                'Skipped: Spooler (Print Spooler) has dependent services that are not Disabled: (the dependent services could not be read)'
                'Skipped: Spooler (Print Spooler) has dependent services that are not Disabled: A, (the dependent services could not be read)'
                'Skipped: Spooler (Print Spooler) kept: unknown gate ''X'''
                'Skipped: the service list could not be read (x)'
            )) {
            Get-SvcState -Row (New-SvcRow -Action $action) | Should -Be 'Unread' -Because $action
        }
    }

    It 'does not report a kept row when the Result is not the Action text' {
        Get-SvcState -Row (New-SvcRow -Action 'Skipped: Spooler (Print Spooler) kept: the Print-Server role is installed' -Result 'Skipped: requires elevation (not read)') | Should -Be 'Unread'
    }

    It 'does not call a Missing action compliant without the Missing result or a service row' {
        Get-SvcState -Row (New-SvcRow -Action 'Missing: service Spooler (Print Spooler) is not installed (no change)' -Result 'Missing') | Should -Be 'Compliant'
        Get-SvcState -Row (New-SvcRow -Action 'Missing: service Spooler (Print Spooler) is not installed (no change)' -Result 'Skipped: requires elevation (not read)') | Should -Be 'Unread'
        Get-SvcState -Row (New-SvcRow -Action 'x' -Result 'Missing' -Kind 'Registry') | Should -Not -Be 'Compliant'
    }

    It 'treats a precondition row as not applicable only for ProductType 1' {
        Get-SvcState -Row (New-SvcRow -Category 'Precondition' -Kind 'Precondition' -Action 'Skipped: this is a workstation' -Current 'ProductType 1') | Should -Be 'Precondition'
        Get-SvcState -Row (New-SvcRow -Category 'Precondition' -Kind 'Precondition' -Action 'Skipped: x' -Current 'unknown') | Should -Be 'Unread'
        Get-SvcState -Row (New-SvcRow -Category 'Precondition' -Kind 'Precondition' -Action 'Skipped: x' -Current 'ProductType 3') | Should -Be 'Unread'
    }

    It 'leaves every other result to the generic verdict' {
        Get-SvcState -Row (New-SvcRow -Action 'No change (service Spooler already Disabled)' -Result 'NoChange') | Should -Be 'Compliant'
        Get-SvcState -Row (New-SvcRow -Action 'Disable service Spooler (Print Spooler)' -Result 'Previewed') | Should -Be 'Drifted'
        Get-SvcState -Row (New-SvcRow -Action 'Disable service Spooler (Print Spooler)' -Result 'Failed: x') | Should -Be 'Failed'
        Get-SvcState -Row (New-SvcRow -Action 'Disable service Spooler (Print Spooler)' -Result 'Skipped: requires elevation (not read)') | Should -Be 'Unread'
    }
}

Describe 'Test-WindowsHardeningState default targets' {
    # The checker's own default stays SchannelTls and Privacy so a bare run keeps its old scope. The
    # evidence pack names every target itself and reads UnreadCount and Passed, so the newer targets are
    # opt-in here but no longer invisible to CFG-01.
    It 'defaults to SchannelTls and Privacy only' {
        $path = Get-RepositoryScriptPath -RelativePath 'scripts\it-operations\windows-hardening\Test-WindowsHardeningState.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $param = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Target' }
        $default = @($param.DefaultValue.SafeGetValue())
        $default | Should -Be @('SchannelTls', 'Privacy')
    }
}
