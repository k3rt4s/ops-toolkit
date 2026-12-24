#Requires -Modules Pester

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'TestHelpers.psm1') -Force
    Import-ReportingModule
    Import-ScriptFunction -RelativePath 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' `
        -FunctionName @('Get-ServiceAccountType', 'Get-ServiceExecutablePath', 'ConvertFrom-ServiceFailureAction')

    # Build a FailureActions value the way Windows stores it: reset period, reboot
    # message offset, command offset, action count, action array offset (20), then
    # type and delay-in-milliseconds pairs.
    function Get-FailureActionBlob {
        param([uint32]$Reset = 86400, [object[]]$Action = @())
        $list = [System.Collections.Generic.List[byte]]::new()
        foreach ($value in @($Reset, 0, 0, [uint32]@($Action).Count, 20)) {
            $list.AddRange([BitConverter]::GetBytes([uint32]$value))
        }
        foreach ($pair in @($Action)) {
            $list.AddRange([BitConverter]::GetBytes([uint32]$pair[0]))
            $list.AddRange([BitConverter]::GetBytes([uint32]$pair[1]))
        }
        , $list.ToArray()
    }

    $script:workRoot = Join-Path ([System.IO.Path]::GetTempPath()) "ops-svcaudit-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $script:workRoot -Force | Out-Null
}

AfterAll {
    if ($script:workRoot -and (Test-Path $script:workRoot)) {
        Remove-Item $script:workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Get-ServiceAccountType' {
    It 'classifies <Name> as <Expected>' -ForEach @(
        @{ Name = 'LocalSystem'; Expected = 'LocalSystem' }
        @{ Name = 'localsystem'; Expected = 'LocalSystem' }
        @{ Name = 'NT AUTHORITY\SYSTEM'; Expected = 'LocalSystem' }
        @{ Name = 'NT AUTHORITY\LocalService'; Expected = 'LocalService' }
        @{ Name = 'NT AUTHORITY\Local Service'; Expected = 'LocalService' }
        @{ Name = 'NT AUTHORITY\NetworkService'; Expected = 'NetworkService' }
        @{ Name = 'NT AUTHORITY\NETWORK SERVICE'; Expected = 'NetworkService' }
        @{ Name = 'NT SERVICE\SomeService'; Expected = 'VirtualAccount' }
        @{ Name = 'CONTOSO\gmsa-app$'; Expected = 'ManagedServiceAccount' }
        @{ Name = 'gmsa-app$@contoso.example'; Expected = 'ManagedServiceAccount' }
        @{ Name = 'CONTOSO\svc-app'; Expected = 'DomainAccount' }
        @{ Name = 'svc-app@contoso.example'; Expected = 'DomainAccount' }
        @{ Name = '.\svc-local'; Expected = 'LocalAccount' }
        @{ Name = 'TESTPC01\svc-local'; Expected = 'LocalAccount' }
        @{ Name = 'testpc01\svc-local'; Expected = 'LocalAccount' }
        @{ Name = 'bare-name'; Expected = 'LocalAccount' }
        @{ Name = 'NT AUTHORITY\Something'; Expected = 'Unknown' }
        @{ Name = ''; Expected = 'Unknown' }
        @{ Name = '   '; Expected = 'Unknown' }
        @{ Name = $null; Expected = 'Unknown' }
    ) {
        Get-ServiceAccountType -StartName $Name -LocalMachineName 'TESTPC01' | Should -Be $Expected
    }

    It 'does not treat a machine-name account ending in $ as a managed service account' {
        Get-ServiceAccountType -StartName 'TESTPC01\acct$' -LocalMachineName 'TESTPC01' | Should -Be 'LocalAccount'
    }

    It 'treats another machine name as a domain, so a different machine''s account is not called local' {
        Get-ServiceAccountType -StartName 'OTHERPC\svc-app' -LocalMachineName 'TESTPC01' | Should -Be 'DomainAccount'
    }

    It 'returns Unknown for an empty user part' {
        Get-ServiceAccountType -StartName 'CONTOSO\' -LocalMachineName 'TESTPC01' | Should -Be 'Unknown'
    }

    It 'works when the machine name is unknown' {
        Get-ServiceAccountType -StartName 'CONTOSO\svc-app' -LocalMachineName $null | Should -Be 'DomainAccount'
    }
}

Describe 'Get-ServiceExecutablePath' {
    It 'returns a quoted path without its arguments' {
        Get-ServiceExecutablePath -PathName '"C:\Program Files\Contoso App\app.exe" -run --token=abc' |
            Should -Be 'C:\Program Files\Contoso App\app.exe'
    }

    It 'returns an unquoted path without its arguments' {
        Get-ServiceExecutablePath -PathName 'C:\Windows\system32\svchost.exe -k netsvcs -p' |
            Should -Be 'C:\Windows\system32\svchost.exe'
    }

    It 'returns an unquoted path that has no arguments' {
        Get-ServiceExecutablePath -PathName 'C:\Tools\agent.exe' | Should -Be 'C:\Tools\agent.exe'
    }

    It 'falls back to the first token when there is no known extension' {
        Get-ServiceExecutablePath -PathName 'C:\Tools\agent /flag' | Should -Be 'C:\Tools\agent'
    }

    It 'returns an empty string for null and empty input' {
        Get-ServiceExecutablePath -PathName $null | Should -Be ''
        Get-ServiceExecutablePath -PathName '' | Should -Be ''
    }
}

Describe 'ConvertFrom-ServiceFailureAction' {
    It 'parses restart, restart, none with delays converted to seconds' {
        $bytes = Get-FailureActionBlob -Reset 86400 -Action @(@(1, 60000), @(1, 120000), @(0, 0))
        $result = ConvertFrom-ServiceFailureAction -Bytes $bytes
        $result.Configured | Should -BeTrue
        $result.ResetPeriodSeconds | Should -Be 86400
        @($result.Actions).Count | Should -Be 3
        $result.First | Should -Be 'Restart after 60s'
        $result.Second | Should -Be 'Restart after 120s'
        $result.Subsequent | Should -Be 'None'
        $result.Summary | Should -Be 'Restart after 60s; Restart after 120s; None'
    }

    It 'names reboot and run-command actions' {
        $result = ConvertFrom-ServiceFailureAction -Bytes (Get-FailureActionBlob -Action @(@(2, 0), @(3, 5000), @(9, 0)))
        $result.First | Should -Be 'Reboot after 0s'
        $result.Second | Should -Be 'RunCommand after 5s'
        $result.Subsequent | Should -Be 'Unknown(9) after 0s'
    }

    It 'reports a value with zero actions as configured with None' {
        $result = ConvertFrom-ServiceFailureAction -Bytes (Get-FailureActionBlob -Action @())
        $result.Configured | Should -BeTrue
        $result.Summary | Should -Be 'None'
        $result.First | Should -Be ''
    }

    It 'reports null as not configured, not as a failure' {
        $result = ConvertFrom-ServiceFailureAction -Bytes $null
        $result.Configured | Should -BeFalse
        $result.Summary | Should -Be 'NotConfigured'
        $result.Note | Should -Be ''
    }

    It 'reports an empty array as not configured' {
        (ConvertFrom-ServiceFailureAction -Bytes ([byte[]]@())).Configured | Should -BeFalse
    }

    It 'reports a truncated value as not configured with a note instead of throwing' {
        $result = ConvertFrom-ServiceFailureAction -Bytes ([byte[]]@(1, 2, 3))
        $result.Configured | Should -BeFalse
        $result.Note | Should -Match 'too short'
    }

    It 'reports an action count larger than the data as not configured with a note' {
        $bytes = Get-FailureActionBlob -Action @(, @(1, 1000))
        $bytes[12] = 50
        $result = ConvertFrom-ServiceFailureAction -Bytes $bytes
        $result.Configured | Should -BeFalse
        $result.Note | Should -Match 'inconsistent'
    }

    It 'reports an action array offset pointing into the header as not configured with a note' {
        $bytes = Get-FailureActionBlob -Action @(, @(1, 1000))
        $bytes[16] = 4
        $result = ConvertFrom-ServiceFailureAction -Bytes $bytes
        $result.Configured | Should -BeFalse
        $result.Note | Should -Match 'inconsistent'
    }
}

Describe 'Export-ServiceLogonAccountAudit script runs' {
    BeforeAll {
        # Stubs shadow the live reads in the child process. Nothing here touches the
        # real service table or registry. The fixture holds one service of every
        # account type, one with a null StartName, and one with no recovery value.
        $script:setup = @'
function New-FailureBase64 {
    param([object[]]$Action)
    $list = [System.Collections.Generic.List[byte]]::new()
    foreach ($value in @([uint32]86400, 0, 0, [uint32]@($Action).Count, 20)) { $list.AddRange([BitConverter]::GetBytes([uint32]$value)) }
    foreach ($pair in @($Action)) { $list.AddRange([BitConverter]::GetBytes([uint32]$pair[0])); $list.AddRange([BitConverter]::GetBytes([uint32]$pair[1])) }
    [Convert]::ToBase64String($list.ToArray())
}
function New-Svc {
    param($Name, $StartName, $Path = 'C:\Tools\app.exe -x', $State = 'Running', $Mode = 'Auto')
    [pscustomobject]@{ Name = $Name; DisplayName = "Display $Name"; StartName = $StartName; StartMode = $Mode; State = $State; PathName = $Path }
}
function Get-CimInstance {
    param($ClassName, $ErrorAction)
    if ($env:OPS_TEST_CIM_FAIL) { throw 'Access is denied.' }
    if ($env:OPS_TEST_NO_SERVICES) { return @() }
    New-Svc 'SvcSystem' 'LocalSystem'
    New-Svc 'SvcLocalSvc' 'NT AUTHORITY\LocalService'
    New-Svc 'SvcNet' 'NT AUTHORITY\NetworkService'
    New-Svc 'SvcVirtual' 'NT SERVICE\SvcVirtual'
    New-Svc 'SvcManaged' 'CONTOSO\gmsa-app$'
    New-Svc 'SvcDomain' 'CONTOSO\svc-app' -Path '"C:\Program Files\Contoso\app.exe" --password=hunter2'
    New-Svc 'SvcLocalAcct' '.\svc-local' -State 'Stopped' -Mode 'Manual'
    New-Svc 'SvcNull' $null
}
function Get-ItemProperty {
    param($LiteralPath, $Name, $ErrorAction)
    if ($LiteralPath -like '*\SvcDomain') { return [pscustomobject]@{ FailureActions = [Convert]::FromBase64String((New-FailureBase64 @(,@(1, 60000)))) } }
    throw "Cannot find path '$LiteralPath' because it does not exist."
}
function New-PSSessionOption { param($OperationTimeout, $OpenTimeout) 'opt' }
function Invoke-Command {
    param($ComputerName, $ScriptBlock, $SessionOption, $ErrorAction)
    if ($ComputerName -eq 'BAD01') { throw 'WinRM cannot complete the operation.' }
    $probe = & $ScriptBlock
    $probe.ComputerName = $ComputerName
    $probe
}
'@
    }

    Context 'local run, all services' {
        BeforeAll {
            $script:run = Invoke-ScriptUnderTest -RelativePath 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' `
                -Setup $script:setup -Argument @{ OutputDirectory = (Join-Path $script:workRoot 'all') } -TimeoutSeconds 120
            $script:summary = $script:run.Summary
            $dir = $script:summary.OutputDirectory
            $script:services = @(Import-Csv (Join-Path $dir 'services.csv'))
            $script:named = @(Import-Csv (Join-Path $dir 'named-account-services.csv'))
            $script:hosts = @(Import-Csv (Join-Path $dir 'hosts.csv'))
        }

        BeforeEach { Confirm-LiveScriptRun -Run $script:run }

        It 'writes the standard run-directory layout' {
            (Split-Path $script:summary.OutputDirectory -Leaf) | Should -Match '^service-logon-account-audit-\d{8}_\d{6}$'
            foreach ($name in @('services', 'named-account-services', 'hosts')) {
                Test-Path (Join-Path $script:summary.OutputDirectory "$name.csv") | Should -BeTrue
                Test-Path (Join-Path $script:summary.OutputDirectory "$name.json") | Should -BeTrue
            }
            Test-Path (Join-Path $script:summary.OutputDirectory 'summary.json') | Should -BeTrue
        }

        It 'counts every service and the named-account subset' {
            $script:summary.ServicesRead | Should -Be 8
            $script:summary.NamedAccountServices | Should -Be 2
            $script:summary.NamedAccountRunningServices | Should -Be 1
            $script:services.Count | Should -Be 8
            $script:named.Count | Should -Be 2
            $script:summary.HostsRead | Should -Be 1
            $script:summary.HostsNotRun | Should -Be 0
        }

        It 'counts services per account type' {
            $counts = $script:summary.AccountTypeCounts
            $counts.LocalSystem | Should -Be 1
            $counts.LocalService | Should -Be 1
            $counts.NetworkService | Should -Be 1
            $counts.VirtualAccount | Should -Be 1
            $counts.ManagedServiceAccount | Should -Be 1
            $counts.DomainAccount | Should -Be 1
            $counts.LocalAccount | Should -Be 1
            $counts.Unknown | Should -Be 1
        }

        It 'flags NamedAccount only for domain and local accounts' {
            @($script:services | Where-Object { $_.NamedAccount -eq 'True' } | ForEach-Object { $_.ServiceName } | Sort-Object) |
                Should -Be @('SvcDomain', 'SvcLocalAcct')
        }

        It 'reports a null StartName as Unknown and keeps the row' {
            $row = $script:services | Where-Object { $_.ServiceName -eq 'SvcNull' }
            $row.AccountType | Should -Be 'Unknown'
            $row.StartName | Should -Be ''
            $row.NamedAccount | Should -Be 'False'
        }

        It 'reports the executable without its arguments' {
            $row = $script:services | Where-Object { $_.ServiceName -eq 'SvcDomain' }
            $row.PathExecutable | Should -Be 'C:\Program Files\Contoso\app.exe'
            (Get-Content -LiteralPath (Join-Path $script:summary.OutputDirectory 'services.csv') -Raw) | Should -Not -Match 'hunter2'
        }

        It 'carries start mode, state and recovery actions per service' {
            $domain = $script:services | Where-Object { $_.ServiceName -eq 'SvcDomain' }
            $domain.RecoveryConfigured | Should -Be 'True'
            $domain.FirstFailure | Should -Be 'Restart after 60s'
            $domain.RecoveryActions | Should -Be 'Restart after 60s'
            $local = $script:services | Where-Object { $_.ServiceName -eq 'SvcLocalAcct' }
            $local.State | Should -Be 'Stopped'
            $local.StartMode | Should -Be 'Manual'
            $local.RecoveryConfigured | Should -Be 'False'
            $local.RecoveryActions | Should -Be 'NotConfigured'
        }
    }

    Context '-NamedAccountOnly' {
        BeforeAll {
            $script:runNamed = Invoke-ScriptUnderTest -RelativePath 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' `
                -Setup $script:setup -Argument @{ OutputDirectory = (Join-Path $script:workRoot 'named'); NamedAccountOnly = $true } -TimeoutSeconds 120
            $script:namedSummary = $script:runNamed.Summary
        }

        BeforeEach { Confirm-LiveScriptRun -Run $script:runNamed }

        It 'limits the services report to named accounts but still counts every service read' {
            @(Import-Csv (Join-Path $script:namedSummary.OutputDirectory 'services.csv')).Count | Should -Be 2
            $script:namedSummary.ServicesRead | Should -Be 8
            $script:namedSummary.NamedAccountOnly | Should -BeTrue
        }
    }

    Context 'unreachable and empty hosts' {
        BeforeAll {
            $script:runRemote = Invoke-ScriptUnderTest -RelativePath 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' `
                -Setup $script:setup -Argument @{ OutputDirectory = (Join-Path $script:workRoot 'remote') } `
                -RawArgument @{ ComputerName = "'GOOD01,BAD01'" } -TimeoutSeconds 120
            $script:remoteSummary = $script:runRemote.Summary
            if ($script:runRemote.Status -eq 'Completed') {
                $script:remoteHosts = @(Import-Csv (Join-Path $script:remoteSummary.OutputDirectory 'hosts.csv'))
                $script:remoteServices = @(Import-Csv (Join-Path $script:remoteSummary.OutputDirectory 'services.csv'))
            }

            $script:runEmpty = Invoke-ScriptUnderTest -RelativePath 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' `
                -Setup ($script:setup + "`n`$env:OPS_TEST_NO_SERVICES = '1'") -Argument @{ OutputDirectory = (Join-Path $script:workRoot 'empty') } -TimeoutSeconds 120
            $script:emptySummary = $script:runEmpty.Summary
        }

        It 'splits a comma-joined -ComputerName and reads each host as its own name' {
            Confirm-LiveScriptRun -Run $script:runRemote
            $script:remoteSummary.ComputersQueried | Should -Be 2
            @($script:remoteServices | Select-Object -ExpandProperty ComputerName -Unique) | Should -Be @('GOOD01')
        }

        It 'reports an unreachable host as NotRun with the error, never as zero findings' {
            Confirm-LiveScriptRun -Run $script:runRemote
            $bad = $script:remoteHosts | Where-Object { $_.ComputerName -eq 'BAD01' }
            $bad.Status | Should -Be 'NotRun'
            $bad.Note | Should -Match 'WinRM'
            $script:remoteSummary.HostsNotRun | Should -Be 1
            @($script:remoteSummary.NotRunComputers) | Should -Be @('BAD01')
            $script:remoteSummary.HostsRead | Should -Be 1
        }

        It 'reports a host that returns no services as NotRun, and still writes the empty reports' {
            Confirm-LiveScriptRun -Run $script:runEmpty
            $script:emptySummary.HostsNotRun | Should -Be 1
            $script:emptySummary.HostsRead | Should -Be 0
            $script:emptySummary.ServicesRead | Should -Be 0
            $script:emptySummary.NamedAccountServices | Should -Be 0
            Test-Path (Join-Path $script:emptySummary.OutputDirectory 'services.csv') | Should -BeTrue
            (Import-Csv (Join-Path $script:emptySummary.OutputDirectory 'hosts.csv')).Note | Should -Match 'no services'
        }
    }

    Context 'a failing service read' {
        It 'reports the local host NotRun with the error when the CIM read fails' {
            $run = Invoke-ScriptUnderTest -RelativePath 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1' `
                -Setup ($script:setup + "`n`$env:OPS_TEST_CIM_FAIL = '1'") -Argument @{ OutputDirectory = (Join-Path $script:workRoot 'fail') } -TimeoutSeconds 120
            Confirm-LiveScriptRun -Run $run
            $run.Summary.HostsNotRun | Should -Be 1
            $run.Summary.ServicesRead | Should -Be 0
            (Import-Csv (Join-Path $run.Summary.OutputDirectory 'hosts.csv')).Note | Should -Match 'Access is denied'
        }
    }
}

Describe 'Export-ServiceLogonAccountAudit parameter contract' {
    It 'is read-only: it declares no state-changing cmdlet call' {
        $path = Join-Path (Get-RepositoryRoot) 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1'
        $text = Get-Content -LiteralPath $path -Raw
        $text | Should -Not -Match '(?m)^\s*(Set-Service|Stop-Service|Start-Service|Restart-Service|sc\.exe|Set-ItemProperty|New-ItemProperty|Remove-ItemProperty)\b'
    }

    It 'rejects an out-of-range RemoteTimeoutSeconds' {
        $path = Join-Path (Get-RepositoryRoot) 'scripts\it-operations\windows-hardening\Export-ServiceLogonAccountAudit.ps1'
        { & $path -RemoteTimeoutSeconds 1 -OutputDirectory (Join-Path $script:workRoot 'range') } | Should -Throw
    }
}
