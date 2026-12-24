#Requires -Modules Pester

# Invoke-IisLogRetention deletes files, so this spec is built around one rule: nothing it runs may
# touch a real log directory. Every fixture lives in a temp folder created here, IIS is the
# stand-in module from tests\Fixtures\FakeWebAdministration (never the real one), and the child
# process gets a Remove-Item shim that refuses any path outside the fixture root, refuses -Recurse,
# and records every deletion it is asked for before really deleting inside the fixture.
#
# Same shape as the other state-changing specs: the script runs with -WhatIf, which must delete
# nothing (asserted from the recorder and from the files still being on disk), and again
# executing, which must delete exactly the old .log files and nothing else.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'TestHelpers.psm1') -Force
    $script:iisModulePath = Use-FakeWebAdministration
    $script:workRoot = Join-Path ([System.IO.Path]::GetTempPath()) "ops-iislog-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $script:workRoot -Force | Out-Null
    $script:junctions = [System.Collections.Generic.List[string]]::new()

    # Replaces Remove-Item in the child process. The real cmdlet is called only after the safety
    # checks, and only for a path inside the fixture root.
    $script:removeItemShim = @'
function Remove-Item {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$LiteralPath, [switch]$Force, [switch]$Recurse)
    $fixtureRoot = [System.IO.Path]::GetFullPath($env:OPSTOOLKIT_TEST_LOG_FIXTURE_ROOT)
    $full = [System.IO.Path]::GetFullPath($LiteralPath)
    if (-not $full.StartsWith($fixtureRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "TEST SAFETY: refusing to delete outside the fixture root: $full"
    }
    if ($Recurse) { throw 'TEST SAFETY: the script must never delete recursively.' }
    Add-Content -LiteralPath $env:OPSTOOLKIT_TEST_MUTATION_LOG -Value $full -Encoding utf8 -WhatIf:$false
    if ($env:OPSTOOLKIT_TEST_REMOVE_FAIL_NAME -and (Split-Path -Path $full -Leaf) -eq $env:OPSTOOLKIT_TEST_REMOVE_FAIL_NAME) {
        throw 'The process cannot access the file because it is being used by another process.'
    }
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $full -Force
}
'@

    function ConvertTo-SingleQuoted {
        <#
        .SYNOPSIS
        Escape a value for a single-quoted PowerShell string in the child setup text.
        #>
        param([string]$Value)
        $Value -replace "'", "''"
    }

    function Initialize-AgedFile {
        <#
        .SYNOPSIS
        Create a file of a known size whose LastWriteTime is the given number of days ago.
        #>
        param([string]$Path, [int]$AgeDays, [int]$Bytes = 100, [int]$CreatedDaysAgo = -1)

        New-Item -ItemType Directory -Path (Split-Path -Path $Path -Parent) -Force | Out-Null
        [System.IO.File]::WriteAllBytes($Path, [byte[]]::new($Bytes))
        $item = Get-Item -LiteralPath $Path
        if ($CreatedDaysAgo -ge 0) { $item.CreationTime = (Get-Date).AddDays(-$CreatedDaysAgo) }
        $item.LastWriteTime = (Get-Date).AddDays(-$AgeDays)
        $Path
    }

    function Initialize-MainFixture {
        <#
        .SYNOPSIS
        Build the log tree, the stand-in IIS settings, and the lists of files that must go and stay.

        .DESCRIPTION
        Two log roots. The first holds a site with its own directory, an FTP folder, a site with no
        folder yet, a site whose folder is a junction to a directory outside the root, and a decoy
        file in a subfolder. The second is the server-wide default, used by a site with no
        directory of its own. Two more sites point at a drive root and at the Windows directory,
        which the script must refuse before it looks inside either.
        #>
        param([string]$Tag)

        $root = Join-Path $script:workRoot $Tag
        $rootA = Join-Path $root 'logs-a'
        $rootD = Join-Path $root 'logs-default'
        $httpErr = Join-Path $root 'httperr'
        $outside = Join-Path $root 'outside'
        New-Item -ItemType Directory -Path $root -Force | Out-Null

        $old = @(
            (Initialize-AgedFile -Path (Join-Path $rootA 'W3SVC1\old-a1.log') -AgeDays 45 -Bytes 1000)
            (Initialize-AgedFile -Path (Join-Path $rootA 'W3SVC1\old-a2.log') -AgeDays 40 -Bytes 2000)
            (Initialize-AgedFile -Path (Join-Path $rootA 'FTPSVC1\ftp-old.log') -AgeDays 50 -Bytes 500)
            (Initialize-AgedFile -Path (Join-Path $rootD 'W3SVC2\old-d1.log') -AgeDays 35 -Bytes 4000)
            (Initialize-AgedFile -Path (Join-Path $httpErr 'httperr1.log') -AgeDays 60 -Bytes 800)
        )
        $kept = @(
            # Created long ago but written yesterday: the creation time must not matter.
            (Initialize-AgedFile -Path (Join-Path $rootA 'W3SVC1\new-a.log') -AgeDays 2 -CreatedDaysAgo 400)
            (Initialize-AgedFile -Path (Join-Path $rootA 'W3SVC1\notes.txt') -AgeDays 60)
            (Initialize-AgedFile -Path (Join-Path $rootA 'W3SVC1\archive\deep-old.log') -AgeDays 90)
            (Initialize-AgedFile -Path (Join-Path $rootD 'W3SVC2\new-d.log') -AgeDays 1)
            (Initialize-AgedFile -Path (Join-Path $httpErr 'httperr2.log') -AgeDays 1)
            (Initialize-AgedFile -Path (Join-Path $httpErr 'readme.txt') -AgeDays 60)
            (Initialize-AgedFile -Path (Join-Path $outside 'victim.log') -AgeDays 90)
            (Initialize-AgedFile -Path (Join-Path $outside 'linked-target\linked-old.log') -AgeDays 90)
        )

        # A site folder that is a junction to somewhere else entirely.
        $junction = Join-Path $rootA 'W3SVC4'
        New-Item -ItemType Junction -Path $junction -Target (Join-Path $outside 'linked-target') | Out-Null
        $script:junctions.Add($junction)

        $siteIds = @{ 'Default Web Site' = 1; 'Intranet' = 2; 'NoLogs' = 3; 'Linked' = 4; 'RootSite' = 5; 'WinDirSite' = 6 }
        $logDir = @{
            'siteDefaults' = $rootD
            'Default Web Site' = $rootA
            'NoLogs' = $rootA
            'Linked' = $rootA
            'RootSite' = '%SystemDrive%\'
            'WinDirSite' = '%SystemRoot%'
        }

        [pscustomobject]@{
            Root = $root; RootA = $rootA; RootD = $rootD; HttpErr = $httpErr; Outside = $outside; Junction = $junction
            Sites = 'Default Web Site;Intranet;NoLogs;Linked;RootSite;WinDirSite'
            SiteIdJson = ($siteIds | ConvertTo-Json -Compress)
            LogDirJson = ($logDir | ConvertTo-Json -Compress)
            Old = $old
            Kept = $kept
            All = @($old + $kept)
        }
    }

    function Invoke-RetentionCase {
        <#
        .SYNOPSIS
        Run the script in a child process against the stand-in IIS and return the run, the files it
        deleted, and the reports it wrote.
        #>
        param(
            [string]$Name,
            [string]$FixtureRoot,
            [hashtable]$Argument,
            [string]$Sites = '',
            [string]$SiteIdJson = '',
            [string]$LogDirJson = '',
            [string]$FailRemoveName = '',
            [string]$SystemDrive = '',
            [switch]$FailImport,
            [switch]$NoIisModule
        )

        $mutationLog = Join-Path $script:workRoot "$Name.deletions.log"
        $reportRoot = Join-Path $script:workRoot "$Name-reports"
        $lines = @(
            "`$env:OPSTOOLKIT_TEST_MUTATION_LOG = '$(ConvertTo-SingleQuoted $mutationLog)'"
            "`$env:OPSTOOLKIT_TEST_LOG_FIXTURE_ROOT = '$(ConvertTo-SingleQuoted $FixtureRoot)'"
            "`$env:OPSTOOLKIT_TEST_IIS_SITES = '$(ConvertTo-SingleQuoted $Sites)'"
            "`$env:OPSTOOLKIT_TEST_IIS_SITEIDS = '$(ConvertTo-SingleQuoted $SiteIdJson)'"
            "`$env:OPSTOOLKIT_TEST_IIS_LOGDIR = '$(ConvertTo-SingleQuoted $LogDirJson)'"
            "`$env:OPSTOOLKIT_TEST_REMOVE_FAIL_NAME = '$(ConvertTo-SingleQuoted $FailRemoveName)'"
        )
        if ($SystemDrive) { $lines += "`$env:SystemDrive = '$(ConvertTo-SingleQuoted $SystemDrive)'" }
        if ($FailImport) { $lines += "`$env:OPSTOOLKIT_TEST_IIS_FAIL_IMPORT = '1'" }
        $lines += $script:removeItemShim

        $arguments = @{ OutputDirectory = $reportRoot } + $Argument
        $parameters = @{
            RelativePath = 'scripts\iis\Invoke-IisLogRetention.ps1'
            Setup = ($lines -join "`n")
            Argument = $arguments
        }
        if (-not $NoIisModule) { $parameters['ModulePath'] = $script:iisModulePath }
        $run = Invoke-ScriptUnderTest @parameters

        $deleted = @(if (Test-Path -LiteralPath $mutationLog) { Get-Content -LiteralPath $mutationLog | Where-Object { $_ } })
        $runDirectory = if ($run.Summary) { [string]$run.Summary.OutputDirectory } else { '' }
        [pscustomobject]@{
            Run = $run
            Summary = $run.Summary
            Deleted = $deleted
            RunDirectory = $runDirectory
            ReportRoot = $reportRoot
        }
    }

    function Read-Report {
        <#
        .SYNOPSIS
        Read one CSV report from a run directory as objects, or nothing when the report is empty.
        #>
        param([string]$RunDirectory, [string]$Name)
        @(Import-Csv -LiteralPath (Join-Path $RunDirectory "$Name.csv"))
    }

    function Get-LeafSet {
        <#
        .SYNOPSIS
        Reduce full paths to a sorted list of leaf names for a readable comparison.
        #>
        param([string[]]$Path)
        @($Path | Where-Object { $_ } | ForEach-Object { Split-Path -Path $_ -Leaf } | Sort-Object)
    }
}

AfterAll {
    # A junction is removed as a link first, so tearing down the tree can never follow it.
    foreach ($junction in $script:junctions) {
        if (Test-Path -LiteralPath $junction) {
            try { [System.IO.Directory]::Delete($junction) } catch { Write-Warning "Could not remove junction ${junction}: $($_.Exception.Message)" }
        }
    }
    foreach ($p in $script:iisModulePath, $script:workRoot) {
        if ($p -and (Test-Path -LiteralPath $p)) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Invoke-IisLogRetention against the stand-in IIS, -WhatIf then executing' {
    BeforeAll {
        $script:fx = Initialize-MainFixture -Tag 'main'
        $common = @{
            Sites = $script:fx.Sites; SiteIdJson = $script:fx.SiteIdJson; LogDirJson = $script:fx.LogDirJson
            FixtureRoot = $script:fx.Root
        }

        $script:whatIf = Invoke-RetentionCase -Name 'main-whatif' @common `
            -Argument @{ RetentionDays = 30; HttpErrLogDirectory = $script:fx.HttpErr; WhatIf = $true }
        # Taken now, before the executing run, so "still on disk" is a statement about -WhatIf.
        $script:existsAfterWhatIf = @($script:fx.All | Where-Object { Test-Path -LiteralPath $_ })

        $script:exec = Invoke-RetentionCase -Name 'main-exec' @common `
            -Argument @{ RetentionDays = 30; HttpErrLogDirectory = $script:fx.HttpErr; Confirm = $false }
        $script:existsAfterExec = @($script:fx.All | Where-Object { Test-Path -LiteralPath $_ })

        $script:again = Invoke-RetentionCase -Name 'main-again' @common `
            -Argument @{ RetentionDays = 30; HttpErrLogDirectory = $script:fx.HttpErr; Confirm = $false }
    }

    It 'runs to completion in both modes' {
        $script:whatIf.Run.ExitCode | Should -Be 0 -Because "the -WhatIf run failed: $($script:whatIf.Run.Output)"
        $script:exec.Run.ExitCode | Should -Be 0 -Because "the executing run failed: $($script:exec.Run.Output)"
    }

    It 'deletes nothing under -WhatIf: no deletion is attempted and every file is still on disk' {
        $script:whatIf.Deleted.Count | Should -Be 0 -Because "-WhatIf attempted: $($script:whatIf.Deleted -join '; ')"
        $script:existsAfterWhatIf.Count | Should -Be $script:fx.All.Count
        $script:whatIf.Summary.FilesDeleted | Should -Be 0
        $script:whatIf.Summary.BytesReclaimed | Should -Be 0
    }

    It 'previews exactly the files the executing run later deletes' {
        $script:whatIf.Summary.WhatIf | Should -BeTrue
        $script:whatIf.Summary.FilesPlanned | Should -Be 5
        $script:whatIf.Summary.FilesPreviewed | Should -Be 5
        $script:whatIf.Summary.BytesPreviewed | Should -Be 8300

        $plan = Read-Report -RunDirectory $script:whatIf.RunDirectory -Name 'plan'
        @($plan | Where-Object { $_.Decision -eq 'Delete' } | ForEach-Object { $_.FullPath } | Sort-Object) |
            Should -Be @($script:fx.Old | Sort-Object)
        $state = Read-Report -RunDirectory $script:whatIf.RunDirectory -Name 'state'
        @($state | Where-Object { $_.Result -eq 'Previewed' }).Count | Should -Be 5
    }

    It 'writes the plan, state and summary reports in a timestamped run directory even under -WhatIf' {
        $leaf = Split-Path -Path $script:whatIf.RunDirectory -Leaf
        $leaf | Should -Match '^iis-log-retention-\d{8}_\d{6}'
        foreach ($name in 'plan', 'state', 'directories', 'hosts', 'reclaimed-by-site') {
            Test-Path -LiteralPath (Join-Path $script:whatIf.RunDirectory "$name.csv") | Should -BeTrue -Because "$name.csv"
            Test-Path -LiteralPath (Join-Path $script:whatIf.RunDirectory "$name.json") | Should -BeTrue -Because "$name.json"
        }
        Test-Path -LiteralPath (Join-Path $script:whatIf.RunDirectory 'summary.json') | Should -BeTrue
    }

    It 'records size, age and site for every file in the plan' {
        $plan = Read-Report -RunDirectory $script:whatIf.RunDirectory -Name 'plan'
        foreach ($row in $plan) {
            [long]$row.SizeBytes | Should -BeGreaterThan 0
            [double]$row.AgeDays | Should -BeGreaterThan 30
            $row.Site | Should -Not -BeNullOrEmpty
        }
        ($plan | Where-Object { $_.FullPath -like '*old-d1.log' }).Site | Should -Be 'Intranet'
        ($plan | Where-Object { $_.FullPath -like '*httperr1.log' }).Kind | Should -Be 'HTTPERR'
    }

    It 'deletes exactly the old .log files when executing, and attempts nothing else' {
        @($script:exec.Deleted | Sort-Object) | Should -Be @($script:fx.Old | Sort-Object)
        foreach ($path in $script:fx.Old) { Test-Path -LiteralPath $path | Should -BeFalse -Because $path }
        foreach ($path in $script:fx.Kept) { Test-Path -LiteralPath $path | Should -BeTrue -Because "$path must survive" }
        $script:existsAfterExec.Count | Should -Be $script:fx.Kept.Count
    }

    It 'never deletes a directory' {
        foreach ($dir in 'W3SVC1', 'FTPSVC1', 'W3SVC1\archive') { Test-Path -LiteralPath (Join-Path $script:fx.RootA $dir) -PathType Container | Should -BeTrue }
        Test-Path -LiteralPath (Join-Path $script:fx.RootD 'W3SVC2') -PathType Container | Should -BeTrue
        Test-Path -LiteralPath $script:fx.HttpErr -PathType Container | Should -BeTrue
    }

    It 'reports the bytes reclaimed in total and per site' {
        $script:exec.Summary.FilesDeleted | Should -Be 5
        $script:exec.Summary.FilesFailed | Should -Be 0
        $script:exec.Summary.BytesReclaimed | Should -Be 8300

        $bySite = Read-Report -RunDirectory $script:exec.RunDirectory -Name 'reclaimed-by-site'
        ([long](($bySite | Where-Object { $_.Site -eq 'Default Web Site' -and $_.Kind -eq 'W3SVC' }).BytesReclaimed)) | Should -Be 3000
        ([long](($bySite | Where-Object { $_.Site -eq 'Default Web Site' -and $_.Kind -eq 'FTPSVC' }).BytesReclaimed)) | Should -Be 500
        ([long](($bySite | Where-Object { $_.Site -eq 'Intranet' }).BytesReclaimed)) | Should -Be 4000
        ([long](($bySite | Where-Object { $_.Kind -eq 'HTTPERR' }).BytesReclaimed)) | Should -Be 800
    }

    It 'records Deleted for each removed file in the state report' {
        $state = Read-Report -RunDirectory $script:exec.RunDirectory -Name 'state'
        @($state | Where-Object { $_.Result -eq 'Deleted' }).Count | Should -Be 5
        @($state | Where-Object { $_.Result -notin 'Deleted' }).Count | Should -Be 0
    }

    It 'reads each log directory from the site configuration, falling back to the server default' {
        $dirs = Read-Report -RunDirectory $script:exec.RunDirectory -Name 'directories'
        ($dirs | Where-Object { $_.Site -eq 'Default Web Site' -and $_.Kind -eq 'W3SVC' }).Directory | Should -Be (Join-Path $script:fx.RootA 'W3SVC1')
        # Intranet sets no directory of its own, so it takes the server-wide one.
        ($dirs | Where-Object { $_.Site -eq 'Intranet' -and $_.Kind -eq 'W3SVC' }).Directory | Should -Be (Join-Path $script:fx.RootD 'W3SVC2')
    }

    It 'reports a site whose log folder does not exist yet as Missing, without an error' {
        $dirs = Read-Report -RunDirectory $script:exec.RunDirectory -Name 'directories'
        ($dirs | Where-Object { $_.Site -eq 'NoLogs' -and $_.Kind -eq 'W3SVC' }).Status | Should -Be 'Missing'
        # Most sites have no FTP folder, so a missing FTPSVC folder is not listed at all.
        @($dirs | Where-Object { $_.Kind -eq 'FTPSVC' -and $_.Status -eq 'Missing' }).Count | Should -Be 0
    }

    It 'refuses a site folder that is a junction and leaves the files it points to alone' {
        $dirs = Read-Report -RunDirectory $script:exec.RunDirectory -Name 'directories'
        $linked = $dirs | Where-Object { $_.Site -eq 'Linked' -and $_.Kind -eq 'W3SVC' }
        $linked.Status | Should -Be 'Refused'
        $linked.Note | Should -Match 'reparse point'
        Test-Path -LiteralPath (Join-Path $script:fx.Outside 'linked-target\linked-old.log') | Should -BeTrue
    }

    It 'refuses a log root that is a drive root or a system directory before looking inside it' {
        $dirs = Read-Report -RunDirectory $script:exec.RunDirectory -Name 'directories'
        foreach ($site in 'RootSite', 'WinDirSite') {
            $row = $dirs | Where-Object { $_.Site -eq $site -and $_.Kind -eq 'W3SVC' }
            $row.Status | Should -Be 'Refused' -Because $site
            $row.Note | Should -Match 'Log root refused'
        }
        # The junction folder, plus the W3SVC and FTPSVC folders under each of the two refused roots.
        $script:exec.Summary.DirectoriesRefused | Should -Be 5
    }

    It 'plans nothing on a second run and reports it as a completed run, not a failure' {
        $script:again.Run.ExitCode | Should -Be 0 -Because $script:again.Run.Output
        $script:again.Summary.FilesPlanned | Should -Be 0
        $script:again.Summary.FilesDeleted | Should -Be 0
        $script:again.Summary.ComputersCompleted | Should -Be 1
        $script:again.Summary.ComputersNotRun | Should -Be 0
        $script:again.Deleted.Count | Should -Be 0
        @(Read-Report -RunDirectory $script:again.RunDirectory -Name 'plan').Count | Should -Be 0
    }

    It 'says in the summary that there is no rollback' {
        $script:exec.Summary.Rollback | Should -Match 'cannot be restored'
    }
}

Describe 'Invoke-IisLogRetention when a delete fails' {
    BeforeAll {
        $script:fxFail = Initialize-MainFixture -Tag 'fail'
        $script:fail = Invoke-RetentionCase -Name 'fail-exec' -FixtureRoot $script:fxFail.Root `
            -Sites $script:fxFail.Sites -SiteIdJson $script:fxFail.SiteIdJson -LogDirJson $script:fxFail.LogDirJson `
            -FailRemoveName 'old-a2.log' `
            -Argument @{ RetentionDays = 30; HttpErrLogDirectory = $script:fxFail.HttpErr; Confirm = $false }
    }

    It 'reports the failure with its error, keeps going, and does not count the bytes' {
        $script:fail.Run.ExitCode | Should -Be 0 -Because $script:fail.Run.Output
        $state = Read-Report -RunDirectory $script:fail.RunDirectory -Name 'state'
        $failed = @($state | Where-Object { $_.Result -eq 'Failed' })
        $failed.Count | Should -Be 1
        $failed[0].FullPath | Should -BeLike '*old-a2.log'
        $failed[0].Error | Should -Match 'being used by another process'
        $failed[0].BytesReclaimed | Should -Be 0

        $script:fail.Summary.FilesFailed | Should -Be 1
        $script:fail.Summary.FilesDeleted | Should -Be 4
        $script:fail.Summary.BytesReclaimed | Should -Be 6300
        Test-Path -LiteralPath (Join-Path $script:fxFail.RootA 'W3SVC1\old-a2.log') | Should -BeTrue
    }
}

Describe 'Invoke-IisLogRetention discovery fallbacks and empty cases' {
    It 'falls back to the stock inetpub path when neither the site nor the default sets a directory' {
        $root = Join-Path $script:workRoot 'stock'
        $fakeDrive = Join-Path $root 'sysdrive'
        $logs = Join-Path $fakeDrive 'inetpub\logs\LogFiles\W3SVC1'
        $old = Initialize-AgedFile -Path (Join-Path $logs 'stock-old.log') -AgeDays 60 -Bytes 250

        $case = Invoke-RetentionCase -Name 'stock-whatif' -FixtureRoot $root -SystemDrive $fakeDrive `
            -Sites 'Only Site' -SiteIdJson '{"Only Site":1}' `
            -Argument @{ RetentionDays = 30; SkipHttpErr = $true; WhatIf = $true }

        $case.Run.ExitCode | Should -Be 0 -Because $case.Run.Output
        @(Read-Report -RunDirectory $case.RunDirectory -Name 'plan' | ForEach-Object { $_.FullPath }) | Should -Be @($old)
        $case.Deleted.Count | Should -Be 0
        Test-Path -LiteralPath $old | Should -BeTrue
    }

    It 'completes cleanly on a server with no sites and still writes empty reports' {
        $root = Join-Path $script:workRoot 'nosites'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $case = Invoke-RetentionCase -Name 'nosites' -FixtureRoot $root `
            -Argument @{ RetentionDays = 30; SkipHttpErr = $true; Confirm = $false }

        $case.Run.ExitCode | Should -Be 0 -Because $case.Run.Output
        $case.Summary.ComputersCompleted | Should -Be 1
        $case.Summary.FilesPlanned | Should -Be 0
        $case.Summary.DirectoriesScanned | Should -Be 0
        Test-Path -LiteralPath (Join-Path $case.RunDirectory 'plan.csv') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $case.RunDirectory 'summary.json') | Should -BeTrue
        $case.Deleted.Count | Should -Be 0
    }

    It 'deletes nothing when no file is older than the retention window' {
        $fx = Initialize-MainFixture -Tag 'longwindow'
        $case = Invoke-RetentionCase -Name 'longwindow' -FixtureRoot $fx.Root -Sites $fx.Sites -SiteIdJson $fx.SiteIdJson -LogDirJson $fx.LogDirJson `
            -Argument @{ RetentionDays = 3650; HttpErrLogDirectory = $fx.HttpErr; Confirm = $false }

        $case.Run.ExitCode | Should -Be 0 -Because $case.Run.Output
        $case.Summary.FilesPlanned | Should -Be 0
        $case.Deleted.Count | Should -Be 0
        @($fx.All | Where-Object { -not (Test-Path -LiteralPath $_) }).Count | Should -Be 0
    }
}

Describe 'Invoke-IisLogRetention on a host without IIS' {
    It 'reports the host NotRun, deletes nothing, and does not scan HTTPERR either' {
        $fx = Initialize-MainFixture -Tag 'noiis'
        $case = Invoke-RetentionCase -Name 'noiis' -FixtureRoot $fx.Root -Sites $fx.Sites -SiteIdJson $fx.SiteIdJson -LogDirJson $fx.LogDirJson -FailImport `
            -Argument @{ RetentionDays = 30; HttpErrLogDirectory = $fx.HttpErr; Confirm = $false }

        $case.Run.ExitCode | Should -Be 0 -Because $case.Run.Output
        $case.Summary.ComputersRequested | Should -Be 1
        $case.Summary.ComputersCompleted | Should -Be 0
        $case.Summary.ComputersNotRun | Should -Be 1
        @($case.Summary.NotRunComputers | Where-Object { $_ }).Count | Should -Be 1
        $hosts = Read-Report -RunDirectory $case.RunDirectory -Name 'hosts'
        $hosts[0].Status | Should -Be 'NotRun'
        $hosts[0].Note | Should -Match 'IIS configuration could not be read'
        $case.Deleted.Count | Should -Be 0
        @($fx.All | Where-Object { -not (Test-Path -LiteralPath $_) }).Count | Should -Be 0
    }

    It 'still cleans an override directory, because that does not need IIS' {
        $root = Join-Path $script:workRoot 'noiis-override'
        $old = Initialize-AgedFile -Path (Join-Path $root 'logs\W3SVC1\old.log') -AgeDays 60 -Bytes 300
        $new = Initialize-AgedFile -Path (Join-Path $root 'logs\W3SVC1\new.log') -AgeDays 1
        $case = Invoke-RetentionCase -Name 'noiis-override' -FixtureRoot $root -FailImport `
            -Argument @{ RetentionDays = 30; LogDirectory = (Join-Path $root 'logs'); SkipHttpErr = $true; Confirm = $false }

        $case.Run.ExitCode | Should -Be 0 -Because $case.Run.Output
        $case.Summary.ComputersCompleted | Should -Be 1
        Test-Path -LiteralPath $old | Should -BeFalse
        Test-Path -LiteralPath $new | Should -BeTrue
    }
}

Describe 'Invoke-IisLogRetention -ComputerName' {
    It 'reports an unreachable host NotRun, never as zero deletions, and still cleans the reachable one' {
        $root = Join-Path $script:workRoot 'remote'
        $old = Initialize-AgedFile -Path (Join-Path $root 'logs\W3SVC1\old.log') -AgeDays 60 -Bytes 300
        # One comma-joined value, exactly as pwsh -File delivers a list.
        $argument = @{
            RetentionDays = 30
            LogDirectory = (Join-Path $root 'logs')
            SkipHttpErr = $true
            Confirm = $false
            ComputerName = "$env:COMPUTERNAME,ops-fixture-unreachable.invalid"
            RemoteTimeoutSeconds = 10
        }
        $case = Invoke-RetentionCase -Name 'remote' -FixtureRoot $root -Argument $argument

        $case.Run.ExitCode | Should -Be 0 -Because $case.Run.Output
        $case.Summary.ComputersRequested | Should -Be 2
        $case.Summary.ComputersCompleted | Should -Be 1
        $case.Summary.ComputersNotRun | Should -Be 1
        @($case.Summary.NotRunComputers) | Should -Be @('ops-fixture-unreachable.invalid')

        $hosts = Read-Report -RunDirectory $case.RunDirectory -Name 'hosts'
        ($hosts | Where-Object { $_.ComputerName -eq 'ops-fixture-unreachable.invalid' }).Status | Should -Be 'NotRun'
        ($hosts | Where-Object { $_.ComputerName -eq $env:COMPUTERNAME }).Status | Should -Be 'Completed'
        Test-Path -LiteralPath $old | Should -BeFalse
    }
}

Describe 'Invoke-IisLogRetention -LogDirectory without IIS, -WhatIf then executing' {
    BeforeAll {
        $script:ovRoot = Join-Path $script:workRoot 'override'
        $script:ovLogs = Join-Path $script:ovRoot 'logs'
        $script:ovOld = @(
            (Initialize-AgedFile -Path (Join-Path $script:ovLogs 'W3SVC1\o1.log') -AgeDays 45 -Bytes 700)
            (Initialize-AgedFile -Path (Join-Path $script:ovLogs 'W3SVC2\o2.log') -AgeDays 45 -Bytes 300)
        )
        $script:ovKept = @(
            (Initialize-AgedFile -Path (Join-Path $script:ovLogs 'W3SVC1\n1.log') -AgeDays 3)
            (Initialize-AgedFile -Path (Join-Path $script:ovLogs 'Other\old-but-not-iis.log') -AgeDays 90)
            (Initialize-AgedFile -Path (Join-Path $script:ovRoot 'outside\victim.log') -AgeDays 90)
        )

        # A symbolic link named like a log, pointing at an old file outside the folder. Creating one
        # needs a privilege this account may not hold; when it cannot be made the case is skipped.
        $script:symlinkTarget = Initialize-AgedFile -Path (Join-Path $script:ovRoot 'outside\link-target.log') -AgeDays 90
        $script:symlinkPath = Join-Path $script:ovLogs 'W3SVC1\link.log'
        $script:symlinkMade = $false
        try {
            New-Item -ItemType SymbolicLink -Path $script:symlinkPath -Target $script:symlinkTarget -ErrorAction Stop | Out-Null
            (Get-Item -LiteralPath $script:symlinkPath -Force).LastWriteTime = (Get-Date).AddDays(-90)
            $script:symlinkMade = $true
        } catch {
            $script:symlinkMade = $false
        }

        $script:ovWhatIf = Invoke-RetentionCase -Name 'ov-whatif' -FixtureRoot $script:ovRoot -NoIisModule `
            -Argument @{ RetentionDays = 30; LogDirectory = $script:ovLogs; SkipHttpErr = $true; WhatIf = $true }
        $script:ovExistsAfterWhatIf = @(@($script:ovOld + $script:ovKept) | Where-Object { Test-Path -LiteralPath $_ })
        $script:ovExec = Invoke-RetentionCase -Name 'ov-exec' -FixtureRoot $script:ovRoot -NoIisModule `
            -Argument @{ RetentionDays = 30; LogDirectory = $script:ovLogs; SkipHttpErr = $true; Confirm = $false }
    }

    It 'deletes nothing under -WhatIf' {
        $script:ovWhatIf.Run.ExitCode | Should -Be 0 -Because $script:ovWhatIf.Run.Output
        $script:ovWhatIf.Deleted.Count | Should -Be 0
        $script:ovExistsAfterWhatIf.Count | Should -Be (@($script:ovOld + $script:ovKept).Count)
        $script:ovWhatIf.Summary.FilesPreviewed | Should -Be 2
    }

    It 'deletes exactly the old .log files in the W3SVC folders when executing' {
        $script:ovExec.Run.ExitCode | Should -Be 0 -Because $script:ovExec.Run.Output
        @($script:ovExec.Deleted | Sort-Object) | Should -Be @($script:ovOld | Sort-Object)
        foreach ($path in $script:ovKept) { Test-Path -LiteralPath $path | Should -BeTrue -Because $path }
        $script:ovExec.Summary.BytesReclaimed | Should -Be 1000
    }

    It 'refuses a file that is a symbolic link and leaves its target alone' {
        if (-not $script:symlinkMade) {
            Set-ItResult -Skipped -Because 'this account cannot create a symbolic link here, so the case was not run'
            return
        }
        $state = Read-Report -RunDirectory $script:ovExec.RunDirectory -Name 'state'
        ($state | Where-Object { $_.FullPath -like '*link.log' }).Result | Should -Be 'Refused'
        Test-Path -LiteralPath $script:symlinkTarget | Should -BeTrue
        Test-Path -LiteralPath $script:symlinkPath | Should -BeTrue
    }
}

Describe 'Invoke-IisLogRetention parameter validation' {
    It 'refuses <Name> and deletes nothing' -ForEach @(
        @{ Name = 'a retention of 0 days'; Argument = @{ RetentionDays = 0 } }
        @{ Name = 'a negative retention'; Argument = @{ RetentionDays = -3 } }
        @{ Name = 'a retention over the maximum'; Argument = @{ RetentionDays = 3651 } }
        @{ Name = 'a missing retention'; Argument = @{} }
        @{ Name = 'a relative log directory'; Argument = @{ RetentionDays = 30; LogDirectory = 'logs' } }
        @{ Name = 'a log directory with a wildcard'; Argument = @{ RetentionDays = 30; LogDirectory = 'D:\Logs\*' } }
    ) {
        $root = Join-Path $script:workRoot "validate-$([guid]::NewGuid().ToString('N'))"
        $old = Initialize-AgedFile -Path (Join-Path $root 'logs\W3SVC1\old.log') -AgeDays 60
        $case = Invoke-RetentionCase -Name "validate-$([guid]::NewGuid().ToString('N'))" -FixtureRoot $root -NoIisModule -Argument ($Argument + @{ Confirm = $false })

        $case.Run.ExitCode | Should -Not -Be 0
        $case.Deleted.Count | Should -Be 0
        Test-Path -LiteralPath $old | Should -BeTrue
    }

    It 'refuses a -LogDirectory that does not exist on this machine' {
        $root = Join-Path $script:workRoot 'validate-missing'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $case = Invoke-RetentionCase -Name 'validate-missing' -FixtureRoot $root -NoIisModule `
            -Argument @{ RetentionDays = 30; LogDirectory = (Join-Path $root 'does-not-exist'); SkipHttpErr = $true; Confirm = $false }
        $case.Run.ExitCode | Should -Not -Be 0
        $case.Run.Output | Should -Match 'does not exist'
        $case.Deleted.Count | Should -Be 0
    }
}
