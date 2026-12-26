#Requires -Modules Pester

# Spec for Set-WindowsServerServiceBaseline.ps1 and the server probes it relies on: the service catalog read from the
# script's parse tree, the shape of its parameters, and Get-OpsServerProductType and Get-OpsServerRole driven through
# the OPSTOOLKIT_TEST_HOSTFACTS fixture so no assertion reads the real machine. The state-changing behaviour is in
# Integration.StateChanging.HardeningServerServiceBaseline.Tests.ps1.

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    $script:scriptPath = Join-Path $script:repoRoot 'scripts\it-operations\windows-hardening\Set-WindowsServerServiceBaseline.ps1'
    Import-Module (Join-Path $script:repoRoot 'modules\OpsToolkit.Hardening') -Force
    $script:savedFacts = $env:OPSTOOLKIT_TEST_HOSTFACTS

    $script:parseErrors = $null
    $script:ast = [System.Management.Automation.Language.Parser]::ParseFile($script:scriptPath, [ref]$null, [ref]$script:parseErrors)

    # (ServiceName, Gate) of every Get-ServiceControl call in the control table, in order.
    $calls = $script:ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Get-ServiceControl'
        }, $true)
    $script:catalog = @($calls | ForEach-Object {
            $elements = @($_.CommandElements | Select-Object -Skip 1)
            [pscustomobject]@{ Name = $elements[0].Value; Label = $elements[1].Value; Gate = if ($elements.Count -gt 2) { $elements[2].Value } else { 'None' } }
        })

    function Set-Fact {
        param([string]$Json)
        $env:OPSTOOLKIT_TEST_HOSTFACTS = $Json
    }
}

AfterAll {
    $env:OPSTOOLKIT_TEST_HOSTFACTS = $script:savedFacts
    Remove-Module OpsToolkit.Hardening -Force -ErrorAction SilentlyContinue
}

Describe 'Set-WindowsServerServiceBaseline script shape' {
    It 'parses without errors and is ASCII only' {
        @($script:parseErrors).Count | Should -Be 0
        $bytes = [System.IO.File]::ReadAllBytes($script:scriptPath)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }

    It 'declares local-only parameters and no ComputerName' {
        $names = @($script:ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names | Should -Be @('ExcludeService', 'ReportDirectory', 'Rollback')
        $names | Should -Not -Contain 'ComputerName'
    }

    It 'declares ShouldProcess with ConfirmImpact High, as the other hardening scripts do' {
        $binding = @($script:ast.ParamBlock.Attributes | Where-Object { $_.TypeName.Name -eq 'CmdletBinding' })[0]
        $text = $binding.Extent.Text
        $text | Should -Match 'SupportsShouldProcess\s*=\s*\$true'
        $text | Should -Match "ConfirmImpact\s*=\s*'High'"
    }

    It 'cites the Microsoft guidance it follows and states what breaks' {
        $help = $script:ast.GetHelpContent()
        $help.Synopsis | Should -Not -BeNullOrEmpty
        $help.Description | Should -Match 'Guidance on disabling system services on Windows Server 2016 with Desktop Experience'
        $help.Description | Should -Match 'What breaks'
    }
}

Describe 'Set-WindowsServerServiceBaseline catalog' {
    It 'holds exactly the 31 services of the approved list' {
        $expected = @('AxInstSV', 'bthserv', 'dmwappushservice', 'MapsBroker', 'lfsvc', 'SharedAccess', 'lltdsvc', 'wlidsvc', 'PhoneSvc',
            'PcaSvc', 'QWAVE', 'RmSvc', 'SensorDataService', 'SensrSvc', 'SensorService', 'ShellHWDetection', 'SSDPSRV', 'upnphost', 'WiaRpc',
            'stisvc', 'WalletService', 'FrameServer', 'wisvc', 'icssvc', 'WpnService', 'XblAuthManager', 'XblGameSave',
            'Spooler', 'PrintNotify', 'Audiosrv', 'AudioEndpointBuilder')
        @($script:catalog | ForEach-Object { $_.Name }) | Should -Be $expected
        @($script:catalog | Select-Object -ExpandProperty Name -Unique).Count | Should -Be $script:catalog.Count
    }

    It 'leaves out services that must never be disabled or were not confirmed' {
        foreach ($name in 'TabletInputService', 'XboxNetApiSvc', 'XboxGipSvc') {
            $script:catalog.Name | Should -Not -Contain $name
        }
    }

    It 'gates the print and audio services and nothing else' {
        @($script:catalog | Where-Object { $_.Gate -ne 'None' } | ForEach-Object { "$($_.Name)=$($_.Gate)" }) |
            Should -Be @('Spooler=PrintServerOrDc', 'PrintNotify=PrintServer', 'Audiosrv=SessionHost', 'AudioEndpointBuilder=SessionHost')
    }

    It 'gives every service a label' {
        @($script:catalog | Where-Object { [string]::IsNullOrWhiteSpace($_.Label) }).Count | Should -Be 0
    }
}

Describe 'Get-OpsServerProductType' {
    AfterEach { Set-Fact -Json $null }

    It 'reads <Value> as ProductType <Expected>' -ForEach @(
        @{ Value = 1; Expected = 1 }
        @{ Value = 2; Expected = 2 }
        @{ Value = 3; Expected = 3 }
    ) {
        Set-Fact -Json "{ `"ProductType`": $Value }"
        $result = Get-OpsServerProductType
        $result.Read | Should -BeTrue
        $result.ProductType | Should -Be $Expected
    }

    It 'leaves ProductType null and Read false for <Name>' -ForEach @(
        @{ Name = 'an error fixture'; Json = '{ "ProductType": "error" }' }
        @{ Name = 'a value above 3'; Json = '{ "ProductType": 7 }' }
        @{ Name = 'zero'; Json = '{ "ProductType": 0 }' }
        @{ Name = 'text that is not a number'; Json = '{ "ProductType": "server" }' }
    ) {
        Set-Fact -Json $Json
        $result = Get-OpsServerProductType
        $result.Read | Should -BeFalse
        $result.ProductType | Should -BeNullOrEmpty
        $result.Reason | Should -Not -BeNullOrEmpty
    }

    It 'does not change the shape of Get-OpsHostContext' {
        Set-Fact -Json '{ "ProductType": 3, "InstalledRoles": [] }'
        $names = @((Get-OpsHostContext -DsregcmdPath 'definitely-not-a-real-dsregcmd.exe').PSObject.Properties.Name)
        $names | Should -Be @('JoinType', 'AzureAdJoined', 'DomainJoined', 'WorkplaceJoined', 'IsAvdSessionHost', 'IsMdmManaged', 'IsVirtualMachine', 'Platform', 'Notes', 'Unread')
    }
}

Describe 'Get-OpsServerRole' {
    AfterEach { Set-Fact -Json $null }

    It 'returns the installed roles from the fixture' {
        Set-Fact -Json '{ "InstalledRoles": ["Print-Server", "RDS-RD-Server"] }'
        $result = Get-OpsServerRole
        $result.Read | Should -BeTrue
        $result.Roles | Should -Be @('Print-Server', 'RDS-RD-Server')
    }

    It 'reads a single role as a one-element list' {
        Set-Fact -Json '{ "InstalledRoles": ["Print-Server"] }'
        $result = Get-OpsServerRole
        $result.Read | Should -BeTrue
        @($result.Roles).Count | Should -Be 1
    }

    It 'reads an empty role list as read, with nothing installed' {
        Set-Fact -Json '{ "InstalledRoles": [] }'
        $result = Get-OpsServerRole
        $result.Read | Should -BeTrue
        @($result.Roles).Count | Should -Be 0
    }

    It 'reads an error fixture as unread, never as an empty list' {
        Set-Fact -Json '{ "InstalledRoles": "error" }'
        $result = Get-OpsServerRole
        $result.Read | Should -BeFalse
        @($result.Roles).Count | Should -Be 0
        $result.Reason | Should -Not -BeNullOrEmpty
    }

    It 'reads a missing ServerManager module as unread' {
        if (Get-Module -ListAvailable -Name ServerManager) { Set-ItResult -Skipped -Because 'ServerManager is installed on this machine'; return }
        Set-Fact -Json '{ "ProductType": 3 }'
        $result = Get-OpsServerRole
        $result.Read | Should -BeFalse
        $result.Reason | Should -Match 'ServerManager'
    }
}
