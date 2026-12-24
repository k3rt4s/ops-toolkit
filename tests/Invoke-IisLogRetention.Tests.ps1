#Requires -Modules Pester

# Unit specs for the decision and safety functions in Invoke-IisLogRetention.ps1. The script
# deletes files, so these run against Pester's TestDrive only and never against a real log
# directory. The end-to-end -WhatIf and executing pair is in
# Integration.StateChanging.IisLogRetention.Tests.ps1.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot 'TestHelpers.psm1') -Force
    Import-ReportingModule
    Import-ScriptFunction -RelativePath 'scripts\iis\Invoke-IisLogRetention.ps1'

    function Get-FakeLogFile {
        <#
        .SYNOPSIS
        Build the minimal file object the decision function reads, without touching a disk.
        #>
        param(
            [string]$FullName,
            [datetime]$LastWriteUtc,
            [string]$Attributes = 'Archive',
            [datetime]$CreationUtc = [datetime]::UtcNow
        )

        [pscustomobject]@{
            FullName = $FullName
            Extension = [System.IO.Path]::GetExtension($FullName)
            Attributes = [System.IO.FileAttributes]$Attributes
            LastWriteTimeUtc = $LastWriteUtc
            CreationTimeUtc = $CreationUtc
        }
    }

    function Initialize-AgedFile {
        <#
        .SYNOPSIS
        Create a file of a known size whose LastWriteTime is the given number of days ago.
        #>
        param([string]$Path, [int]$AgeDays, [int]$Bytes = 100)

        New-Item -ItemType Directory -Path (Split-Path -Path $Path -Parent) -Force | Out-Null
        [System.IO.File]::WriteAllBytes($Path, [byte[]]::new($Bytes))
        (Get-Item -LiteralPath $Path).LastWriteTime = (Get-Date).AddDays(-$AgeDays)
        $Path
    }
}

Describe 'ConvertTo-LogDirectoryPath' {
    It 'expands an environment variable and removes the trailing separator' {
        $env:OPS_TEST_LOGROOT = 'D:\Logs\Web'
        try {
            ConvertTo-LogDirectoryPath -Raw '%OPS_TEST_LOGROOT%\' | Should -Be 'D:\Logs\Web'
        } finally {
            Remove-Item Env:\OPS_TEST_LOGROOT -ErrorAction SilentlyContinue
        }
    }

    It 'keeps the separator on a drive root' {
        ConvertTo-LogDirectoryPath -Raw 'D:\' | Should -Be 'D:\'
    }

    It 'normalizes a dot-dot segment so it cannot be used to climb' {
        ConvertTo-LogDirectoryPath -Raw 'D:\Logs\Web\..\Other' | Should -Be 'D:\Logs\Other'
    }

    It 'returns null for <Name>' -ForEach @(
        @{ Name = 'a blank value'; Value = '   ' }
        @{ Name = 'a null value'; Value = $null }
        @{ Name = 'a variable that does not expand'; Value = '%OPS_NO_SUCH_VARIABLE%\Logs' }
        @{ Name = 'a relative path'; Value = 'logs\web' }
        @{ Name = 'a drive-relative path'; Value = 'D:logs' }
        @{ Name = 'a wildcard'; Value = 'D:\Logs\*' }
    ) {
        ConvertTo-LogDirectoryPath -Raw $Value | Should -BeNullOrEmpty
    }
}

Describe 'Get-LogRetentionCutoffUtc' {
    It 'subtracts the retention window from the reference instant' {
        $now = [datetime]::new(2026, 12, 23, 12, 0, 0, [System.DateTimeKind]::Utc)
        (Get-LogRetentionCutoffUtc -RetentionDays 30 -NowUtc $now) | Should -Be ([datetime]::new(2026, 11, 23, 12, 0, 0, [System.DateTimeKind]::Utc))
    }

    It 'rejects <Days> days' -ForEach @(@{ Days = 0 }, @{ Days = -5 }, @{ Days = 3651 }) {
        { Get-LogRetentionCutoffUtc -RetentionDays $Days } | Should -Throw
    }
}

Describe 'Test-PathInsideDirectory' {
    It 'accepts a path inside the directory, ignoring case' {
        Test-PathInsideDirectory -Path 'D:\LOGS\web\W3SVC1\a.log' -Directory 'd:\logs\Web' | Should -BeTrue
    }

    It 'does not count the directory itself unless asked' {
        Test-PathInsideDirectory -Path 'D:\Logs\Web' -Directory 'D:\Logs\Web' | Should -BeFalse
        Test-PathInsideDirectory -Path 'D:\Logs\Web' -Directory 'D:\Logs\Web' -AllowEqual | Should -BeTrue
    }

    It 'rejects a sibling that only shares a name prefix' {
        Test-PathInsideDirectory -Path 'D:\Logs\Web2\a.log' -Directory 'D:\Logs\Web' | Should -BeFalse
    }

    It 'rejects a path that climbs out with dot-dot' {
        Test-PathInsideDirectory -Path 'D:\Logs\Web\..\Secrets\a.log' -Directory 'D:\Logs\Web' | Should -BeFalse
    }
}

Describe 'Get-LogRootRefusal' {
    BeforeAll {
        $script:protected = @('C:\Windows', 'C:\Windows\System32', 'C:\Program Files', 'C:\Users')
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'a drive root'; Path = 'D:\'; Match = 'Drive or share root' }
        @{ Name = 'a protected directory'; Path = 'C:\Windows'; Match = 'System directory' }
        @{ Name = 'a protected directory by case-insensitive match'; Path = 'c:\program files\'; Match = 'System directory' }
        @{ Name = 'a relative path'; Path = 'logs'; Match = 'fully qualified' }
        @{ Name = 'an empty path'; Path = ''; Match = 'fully qualified' }
    ) {
        Get-LogRootRefusal -Path $Path -ProtectedDirectory $script:protected | Should -Match $Match
    }

    It 'refuses a directory that contains a protected one' {
        Get-LogRootRefusal -Path 'C:\Windows\..' -ProtectedDirectory @('C:\Users\Someone') | Should -Match 'Drive or share root'
        Get-LogRootRefusal -Path 'C:\Users' -ProtectedDirectory @('C:\Users\Someone') | Should -Match 'Contains system directory'
    }

    It 'accepts the stock HTTPERR folder, which sits inside System32' {
        Get-LogRootRefusal -Path 'C:\Windows\System32\LogFiles\HTTPERR' -ProtectedDirectory $script:protected | Should -BeNullOrEmpty
    }

    It 'accepts an ordinary log root' {
        Get-LogRootRefusal -Path 'D:\WebLogs' -ProtectedDirectory $script:protected | Should -BeNullOrEmpty
    }
}

Describe 'Get-LogFileDecision' {
    BeforeAll {
        $script:dir = 'D:\Logs\W3SVC1'
        $script:cutoff = [datetime]::new(2026, 12, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
        $script:old = $script:cutoff.AddDays(-1)
    }

    It 'deletes a .log file written before the cutoff' {
        $d = Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\u_ex1.log' -LastWriteUtc $script:old) -Directory $script:dir -CutoffUtc $script:cutoff
        $d.Decision | Should -Be 'Delete'
    }

    It 'matches the extension without regard to case' {
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\U_EX1.LOG' -LastWriteUtc $script:old) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Delete'
    }

    It 'ignores a file that is not .log: <Name>' -ForEach @(
        @{ Name = 'u_ex1.txt' }, @{ Name = 'u_ex1.log.gz' }, @{ Name = 'u_ex1.logx' }, @{ Name = 'u_ex1.zip' }, @{ Name = 'noextension' }
    ) {
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName "D:\Logs\W3SVC1\$Name" -LastWriteUtc $script:old) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Ignore'
    }

    It 'keeps a file written exactly at the cutoff and one written after it' {
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\a.log' -LastWriteUtc $script:cutoff) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Keep'
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\b.log' -LastWriteUtc $script:cutoff.AddDays(5)) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Keep'
    }

    It 'judges by LastWriteTime, not CreationTime' {
        # A log copied or restored last week has a new CreationTime but a last entry months ago.
        $copied = Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\copied.log' -LastWriteUtc $script:old -CreationUtc $script:cutoff.AddDays(20)
        (Get-LogFileDecision -File $copied -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Delete'

        # A log created long ago and still being appended to must stay.
        $live = Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\live.log' -LastWriteUtc $script:cutoff.AddDays(20) -CreationUtc $script:old.AddDays(-400)
        (Get-LogFileDecision -File $live -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Keep'
    }

    It 'refuses a file that is a reparse point' {
        $link = Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\link.log' -LastWriteUtc $script:old -Attributes 'Archive,ReparsePoint'
        (Get-LogFileDecision -File $link -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Refused'
    }

    It 'refuses a file that is not directly inside the log directory' {
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Logs\W3SVC1\sub\a.log' -LastWriteUtc $script:old) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Refused'
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Logs\W3SVC10\a.log' -LastWriteUtc $script:old) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Refused'
        (Get-LogFileDecision -File (Get-FakeLogFile -FullName 'D:\Other\a.log' -LastWriteUtc $script:old) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Refused'
    }

    It 'refuses rather than guesses when the file facts cannot be read' {
        (Get-LogFileDecision -File ([pscustomobject]@{ Extension = '.log' }) -Directory $script:dir -CutoffUtc $script:cutoff).Decision | Should -Be 'Refused'
    }
}

Describe 'Resolve-HttpErrDirectory' {
    It 'uses the HTTPERR folder under the default log folder when the value is not set' {
        $expected = Join-Path (ConvertTo-LogDirectoryPath -Raw '%SystemRoot%\System32\LogFiles') 'HTTPERR'
        Resolve-HttpErrDirectory -RegistryValue $null | Should -Be $expected
        Resolve-HttpErrDirectory -RegistryValue '' | Should -Be $expected
    }

    It 'appends HTTPERR to a configured folder and expands variables in it' {
        Resolve-HttpErrDirectory -RegistryValue 'D:\HttpLogs' | Should -Be 'D:\HttpLogs\HTTPERR'
        Resolve-HttpErrDirectory -RegistryValue '%SystemRoot%\Custom' | Should -Be (Join-Path (ConvertTo-LogDirectoryPath -Raw '%SystemRoot%\Custom') 'HTTPERR')
    }

    It 'uses a value that already ends in HTTPERR as it stands' {
        Resolve-HttpErrDirectory -RegistryValue 'D:\HttpLogs\HTTPERR' | Should -Be 'D:\HttpLogs\HTTPERR'
    }

    It 'returns null for a value that does not resolve' {
        Resolve-HttpErrDirectory -RegistryValue '%OPS_NO_SUCH_VARIABLE%\x' | Should -BeNullOrEmpty
    }
}

Describe 'Get-HttpErrRegistryValue' {
    It 'reads without throwing and returns a string or nothing' {
        # A read of the real registry value is harmless; the point is that a missing key is null.
        { Get-HttpErrRegistryValue } | Should -Not -Throw
    }
}

Describe 'Get-LogRetentionTargetScan' {
    BeforeAll {
        $script:cutoff = (Get-Date).ToUniversalTime().AddDays(-30)
    }

    It 'lists only old .log files directly in the folder and counts the kept ones' {
        $root = Join-Path $TestDrive 'scan-basic'
        $dir = Join-Path $root 'W3SVC1'
        $null = Initialize-AgedFile -Path (Join-Path $dir 'old1.log') -AgeDays 45 -Bytes 100
        $null = Initialize-AgedFile -Path (Join-Path $dir 'old2.LOG') -AgeDays 40 -Bytes 200
        $null = Initialize-AgedFile -Path (Join-Path $dir 'new.log') -AgeDays 2
        $null = Initialize-AgedFile -Path (Join-Path $dir 'old.txt') -AgeDays 90
        $null = Initialize-AgedFile -Path (Join-Path $dir 'sub\deep-old.log') -AgeDays 90

        $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $root; Directory = $dir } -CutoffUtc $script:cutoff

        $scan.Directory.Status | Should -Be 'Scanned'
        $scan.Directory.FilesEvaluated | Should -Be 3
        $scan.Directory.FilesKept | Should -Be 1
        $scan.Directory.FilesOlderThanCutoff | Should -Be 2
        @($scan.File | ForEach-Object { Split-Path $_.FullPath -Leaf } | Sort-Object) | Should -Be @('old1.log', 'old2.LOG')
        ($scan.File | Measure-Object -Property SizeBytes -Sum).Sum | Should -Be 300
    }

    It 'reports a folder that does not exist as Missing, not as an error' {
        $root = Join-Path $TestDrive 'scan-missing'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $root; Directory = (Join-Path $root 'W3SVC9') } -CutoffUtc $script:cutoff
        $scan.Directory.Status | Should -Be 'Missing'
        @($scan.File).Count | Should -Be 0
    }

    It 'returns an empty file list for a folder with nothing old' {
        $root = Join-Path $TestDrive 'scan-nothing-old'
        $dir = Join-Path $root 'W3SVC1'
        $null = Initialize-AgedFile -Path (Join-Path $dir 'new.log') -AgeDays 1
        $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $root; Directory = $dir } -CutoffUtc $script:cutoff
        $scan.Directory.Status | Should -Be 'Scanned'
        @($scan.File).Count | Should -Be 0
        $scan.Directory.FilesKept | Should -Be 1
    }

    It 'refuses a folder that is a junction, and lists nothing from where it points' {
        $root = Join-Path $TestDrive 'scan-junction'
        $outside = Join-Path $TestDrive 'scan-junction-outside'
        $null = Initialize-AgedFile -Path (Join-Path $outside 'victim.log') -AgeDays 90
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $link = Join-Path $root 'W3SVC1'
        New-Item -ItemType Junction -Path $link -Target $outside | Out-Null
        try {
            $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $root; Directory = $link } -CutoffUtc $script:cutoff
            $scan.Directory.Status | Should -Be 'Refused'
            $scan.Directory.Note | Should -Match 'reparse point'
            @($scan.File).Count | Should -Be 0
        } finally {
            [System.IO.Directory]::Delete($link)
        }
        Test-Path -LiteralPath (Join-Path $outside 'victim.log') | Should -BeTrue
    }

    It 'refuses a log root that is a junction' {
        $realRoot = Join-Path $TestDrive 'scan-rootlink-real'
        $null = Initialize-AgedFile -Path (Join-Path $realRoot 'W3SVC1\victim.log') -AgeDays 90
        $linkRoot = Join-Path $TestDrive 'scan-rootlink'
        New-Item -ItemType Junction -Path $linkRoot -Target $realRoot | Out-Null
        try {
            $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $linkRoot; Directory = (Join-Path $linkRoot 'W3SVC1') } -CutoffUtc $script:cutoff
            $scan.Directory.Status | Should -Be 'Refused'
            @($scan.File).Count | Should -Be 0
        } finally {
            [System.IO.Directory]::Delete($linkRoot)
        }
    }

    It 'refuses a directory outside its root and a drive-root log root' {
        $root = Join-Path $TestDrive 'scan-outside-root'
        $other = Join-Path $TestDrive 'scan-outside-other'
        $null = Initialize-AgedFile -Path (Join-Path $other 'victim.log') -AgeDays 90
        New-Item -ItemType Directory -Path $root -Force | Out-Null

        $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $root; Directory = $other } -CutoffUtc $script:cutoff
        $scan.Directory.Status | Should -Be 'Refused'
        $scan.Directory.Note | Should -Match 'outside its log root'
        @($scan.File).Count | Should -Be 0

        $driveRoot = [System.IO.Path]::GetPathRoot($TestDrive)
        $scan = Get-LogRetentionTargetScan -Target @{ Site = 'S'; Kind = 'W3SVC'; Root = $driveRoot; Directory = (Join-Path $driveRoot 'W3SVC1') } -CutoffUtc $script:cutoff
        $scan.Directory.Status | Should -Be 'Refused'
        $scan.Directory.Note | Should -Match 'Drive or share root'
    }
}

Describe 'Invoke-LogRetentionDeletion' {
    BeforeAll {
        $script:cutoff = (Get-Date).ToUniversalTime().AddDays(-30)
    }

    It 'deletes an old .log file, reports its size, and leaves everything else' {
        $root = Join-Path $TestDrive 'del-basic'
        $dir = Join-Path $root 'W3SVC1'
        $old = Initialize-AgedFile -Path (Join-Path $dir 'old.log') -AgeDays 60 -Bytes 321
        $new = Initialize-AgedFile -Path (Join-Path $dir 'new.log') -AgeDays 1
        $txt = Initialize-AgedFile -Path (Join-Path $dir 'old.txt') -AgeDays 60

        $result = @(Invoke-LogRetentionDeletion -Target @{ Root = $root; Directory = $dir } -FullPath @($old) -CutoffUtc $script:cutoff)

        $result.Count | Should -Be 1
        $result[0].Result | Should -Be 'Deleted'
        $result[0].BytesDeleted | Should -Be 321
        Test-Path -LiteralPath $old | Should -BeFalse
        Test-Path -LiteralPath $new | Should -BeTrue
        Test-Path -LiteralPath $txt | Should -BeTrue
        Test-Path -LiteralPath $dir -PathType Container | Should -BeTrue
    }

    It 'checks again at deletion time and skips a file that is no longer old' {
        $root = Join-Path $TestDrive 'del-recheck'
        $dir = Join-Path $root 'W3SVC1'
        $file = Initialize-AgedFile -Path (Join-Path $dir 'was-old.log') -AgeDays 60
        # Written to after the plan was made.
        (Get-Item -LiteralPath $file).LastWriteTime = Get-Date

        $result = @(Invoke-LogRetentionDeletion -Target @{ Root = $root; Directory = $dir } -FullPath @($file) -CutoffUtc $script:cutoff)

        $result[0].Result | Should -Be 'Skipped'
        $result[0].Error | Should -Match 'No longer eligible'
        Test-Path -LiteralPath $file | Should -BeTrue
    }

    It 'refuses a file that is not directly inside the target folder, including one in a subfolder or outside the root' {
        $root = Join-Path $TestDrive 'del-outside'
        $dir = Join-Path $root 'W3SVC1'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $deep = Initialize-AgedFile -Path (Join-Path $dir 'sub\deep.log') -AgeDays 60
        $outside = Initialize-AgedFile -Path (Join-Path $TestDrive 'del-outside-victim\victim.log') -AgeDays 60
        $traversal = Join-Path $dir '..\..\del-outside-victim\victim.log'

        $result = @(Invoke-LogRetentionDeletion -Target @{ Root = $root; Directory = $dir } -FullPath @($deep, $outside, $traversal) -CutoffUtc $script:cutoff)

        @($result | Where-Object { $_.Result -eq 'Deleted' }).Count | Should -Be 0
        @($result | Where-Object { $_.Result -eq 'Skipped' }).Count | Should -Be 3
        Test-Path -LiteralPath $deep | Should -BeTrue
        Test-Path -LiteralPath $outside | Should -BeTrue
    }

    It 'reports a file that vanished as Skipped, not as a failure' {
        $root = Join-Path $TestDrive 'del-vanished'
        $dir = Join-Path $root 'W3SVC1'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $result = @(Invoke-LogRetentionDeletion -Target @{ Root = $root; Directory = $dir } -FullPath @((Join-Path $dir 'gone.log')) -CutoffUtc $script:cutoff)
        $result[0].Result | Should -Be 'Skipped'
        $result[0].Error | Should -Match 'no longer exists'
    }

    It 'deletes nothing when the folder has become a junction after the plan' {
        $root = Join-Path $TestDrive 'del-junction'
        $outside = Join-Path $TestDrive 'del-junction-outside'
        $victim = Initialize-AgedFile -Path (Join-Path $outside 'victim.log') -AgeDays 90
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $link = Join-Path $root 'W3SVC1'
        New-Item -ItemType Junction -Path $link -Target $outside | Out-Null
        try {
            $result = @(Invoke-LogRetentionDeletion -Target @{ Root = $root; Directory = $link } -FullPath @((Join-Path $link 'victim.log')) -CutoffUtc $script:cutoff)
            $result[0].Result | Should -Be 'Skipped'
            $result[0].Error | Should -Match 'reparse point'
        } finally {
            [System.IO.Directory]::Delete($link)
        }
        Test-Path -LiteralPath $victim | Should -BeTrue
    }

    It 'returns an empty result for an empty file list' {
        $root = Join-Path $TestDrive 'del-empty'
        New-Item -ItemType Directory -Path (Join-Path $root 'W3SVC1') -Force | Out-Null
        @(Invoke-LogRetentionDeletion -Target @{ Root = $root; Directory = (Join-Path $root 'W3SVC1') } -FullPath @() -CutoffUtc $script:cutoff).Count | Should -Be 0
    }
}

Describe 'Get-LogRetentionHostPlan with a -LogDirectory override' {
    It 'finds the W3SVC and FTPSVC folders under a root and ignores other folders' {
        $root = Join-Path $TestDrive 'plan-override'
        $null = Initialize-AgedFile -Path (Join-Path $root 'W3SVC1\old.log') -AgeDays 60
        $null = Initialize-AgedFile -Path (Join-Path $root 'W3SVC2\new.log') -AgeDays 1
        $null = Initialize-AgedFile -Path (Join-Path $root 'FTPSVC1\old.log') -AgeDays 60
        $null = Initialize-AgedFile -Path (Join-Path $root 'Other\old.log') -AgeDays 60

        $plan = Get-LogRetentionHostPlan -CutoffUtc ((Get-Date).ToUniversalTime().AddDays(-30)) -LogDirectory @($root) -SkipHttpErr $true

        $plan.Status | Should -Be 'Completed'
        @($plan.Directories | ForEach-Object { Split-Path $_.Directory -Leaf } | Sort-Object) | Should -Be @('FTPSVC1', 'W3SVC1', 'W3SVC2')
        @($plan.Files).Count | Should -Be 2
    }

    It 'accepts a single W3SVC folder as the override' {
        $root = Join-Path $TestDrive 'plan-single'
        $null = Initialize-AgedFile -Path (Join-Path $root 'W3SVC3\old.log') -AgeDays 60
        $plan = Get-LogRetentionHostPlan -CutoffUtc ((Get-Date).ToUniversalTime().AddDays(-30)) -LogDirectory @((Join-Path $root 'W3SVC3')) -SkipHttpErr $true
        @($plan.Files).Count | Should -Be 1
    }

    It 'makes a directly named W3SVC folder its own root, so a drive-root parent is not refused' {
        $folder = Join-Path $TestDrive 'plan-own-root\W3SVC4'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $found = Get-LogOverrideTarget -LogDirectory @($folder)
        @($found.Target).Count | Should -Be 1
        $found.Target[0].Root | Should -Be $found.Target[0].Directory
        $found.Target[0].Kind | Should -Be 'W3SVC'
    }

    It 'notes a directly named W3SVC folder that does not exist instead of planning it' {
        $found = Get-LogOverrideTarget -LogDirectory @((Join-Path $TestDrive 'plan-absent\W3SVC9'))
        @($found.Target).Count | Should -Be 0
        @($found.Note)[0] | Should -Match 'does not exist'
    }

    It 'reports NotRun when no -LogDirectory value resolves to a log folder' {
        $plan = Get-LogRetentionHostPlan -CutoffUtc ((Get-Date).ToUniversalTime().AddDays(-30)) -LogDirectory @((Join-Path $TestDrive 'plan-nowhere')) -HttpErrLogDirectory (Join-Path $TestDrive 'plan-nowhere-httperr')
        $plan.Status | Should -Be 'NotRun'
        $plan.Note | Should -Match 'nothing was scanned or deleted'
        @($plan.Files).Count | Should -Be 0
    }

    It 'scans the HTTPERR folder when one is given and reports an empty host as Completed' {
        $root = Join-Path $TestDrive 'plan-empty'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $httpErr = Join-Path $TestDrive 'plan-httperr'
        $null = Initialize-AgedFile -Path (Join-Path $httpErr 'httperr1.log') -AgeDays 60

        $plan = Get-LogRetentionHostPlan -CutoffUtc ((Get-Date).ToUniversalTime().AddDays(-30)) -LogDirectory @($root) -HttpErrLogDirectory $httpErr

        $plan.Status | Should -Be 'Completed'
        $plan.Note | Should -Match 'no W3SVC or FTPSVC folders'
        @($plan.Files).Count | Should -Be 1
        $plan.Files[0].Kind | Should -Be 'HTTPERR'
    }
}
