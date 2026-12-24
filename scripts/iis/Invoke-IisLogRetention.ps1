<#
.SYNOPSIS
Delete IIS W3C and HTTPERR log files older than a retention window, with plan and state reports and -WhatIf.

.DESCRIPTION
Instructions:
- Read the root README.md before running this script.
- Run from an elevated shell: reading the IIS configuration needs administrator rights.
- Run with -WhatIf first and review the plan report. Deleted log files cannot be restored: there
  is no rollback, and the plan and state reports are the only record of what was removed.
- A live run asks for confirmation once per log directory. Pass -Confirm:$false for an
  unattended run, such as a scheduled task, after rehearsing it with -WhatIf.
- -RetentionDays is required, from 1 to 3650. There is no default, so no run ever applies a
  retention window nobody chose.
- -ComputerName reads and cleans the logs on remote machines, which needs WinRM and local
  administrator rights on each. A host that cannot be reached, or that has no IIS, is reported
  NotRun and nothing is deleted there. A NotRun host is never counted as a clean one.
- Reports go to a timestamped run directory under -OutputDirectory, which defaults to
  reports\iis (git-ignored, never committed). They are written under -WhatIf too, because the
  plan is the preview.

Purpose:
IIS never prunes its own logs, so a busy server eventually fills its volume. This reads each
site's log directory from the IIS configuration, using the site's own logFile directory, then the
server-wide site default, then the stock inetpub path, and expands variables such as
%SystemDrive%. Per site it scans the W3SVC<id> folder, and the FTPSVC<id> folder beside it if one
exists. It also scans the HTTP.sys error log (HTTPERR), whose location comes from the
ErrorLoggingDir registry value under HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters:
HTTP.sys writes into an HTTPERR folder under that value (default %SystemRoot%\System32\LogFiles),
and a value that already ends in HTTPERR is used as it stands.

What is deleted, and what never is:
- Only files whose extension is .log, directly inside one of those folders. Nothing is searched
  recursively, no directory is ever deleted, and every other file type is left alone.
- Only files whose LastWriteTime is older than the cutoff. LastWriteTime is the time of the last
  log entry. CreationTime is not used, because copying or restoring a log resets it to the copy
  time, which would make an old log look new, and a file IIS is still writing has a recent
  LastWriteTime and so is always kept.
- A log root that is a drive root, a system directory or an ancestor of one is refused. A folder
  or file that is a reparse point (junction or symbolic link) is refused, as is anything whose
  resolved path is not inside its log root. Every file is checked again at the moment of
  deletion, after the plan was written.
- Central binary logging and any log kept outside the per-site folders are not handled.
- -LogDirectory is for a host whose IIS configuration cannot be read. Each value is a log root
  holding W3SVC<id> and FTPSVC<id> folders, or one such folder itself. It replaces IIS discovery
  for the sites; HTTPERR is still scanned unless -SkipHttpErr is given. -HttpErrLogDirectory
  names the HTTPERR folder directly. On a remote host these paths are read on that host.

Required syntax:
pwsh -File .\scripts\iis\Invoke-IisLogRetention.ps1 -RetentionDays 90 -WhatIf
pwsh -File .\scripts\iis\Invoke-IisLogRetention.ps1 -RetentionDays 90 -Confirm:$false
pwsh -NoProfile -Command "& '.\scripts\iis\Invoke-IisLogRetention.ps1' -RetentionDays 30 -ComputerName WEB01,WEB02 -WhatIf"
pwsh -File .\scripts\iis\Invoke-IisLogRetention.ps1 -RetentionDays 60 -LogDirectory D:\WebLogs -SkipHttpErr -WhatIf

.OUTPUTS
Writes a run directory named iis-log-retention-yyyyMMdd_HHmmss under -OutputDirectory holding
CSV and JSON for the plan (every file offered for deletion, with size, age and site), the state
(Deleted, Failed, Previewed, Declined, Skipped or Refused, with any error), the directories scanned,
the hosts (Completed or NotRun with a note) and the bytes reclaimed per site, plus summary.json.
Returns the summary object, which carries totals and the list of NotRun hosts.

.NOTES
Status:
Active script in the ops-toolkit repo. No rollback exists, because deleted files cannot be
recovered. Written without access to an IIS host: the discovery against a real IIS configuration
and the HTTPERR location are unverified; the tests run against a stand-in IIS module.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 3650)]
    [int]$RetentionDays,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({
            if (-not [System.IO.Path]::IsPathFullyQualified($_) -or $_.IndexOfAny([char[]]'*?<>|"') -ge 0) {
                throw "'$_' must be a fully qualified directory path without wildcards."
            }
            $true
        })]
    [string[]]$LogDirectory,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({
            if (-not [System.IO.Path]::IsPathFullyQualified($_) -or $_.IndexOfAny([char[]]'*?<>|"') -ge 0) {
                throw "'$_' must be a fully qualified directory path without wildcards."
            }
            $true
        })]
    [string]$HttpErrLogDirectory,

    [Parameter()]
    [switch]$SkipHttpErr,

    [Parameter()]
    [ValidateRange(5, 3600)]
    [int]$RemoteTimeoutSeconds = 600,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\..\reports\iis'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPrefix = 'iis-log-retention'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot '..\..\modules\OpsToolkit.Reporting') -Force

# pwsh -File hands every argument as a literal string, so an estate-scoped caller
# that joins targets into one comma-separated value needs them split back into a
# real array here. An unbound -ComputerName is left alone.
if ($PSBoundParameters.ContainsKey('ComputerName')) {
    $ComputerName = ConvertTo-OpsSplitList -Value $ComputerName
}

# ---------------------------------------------------------------------------
# Decision and safety functions. Everything from here down to the main section is
# shipped as text to a remote host, so none of it may depend on this script's
# variables or on any command outside the box except Get-OpsPropertyValue, which
# travels with it.
# ---------------------------------------------------------------------------

function ConvertTo-LogDirectoryPath {
    <#
    .SYNOPSIS
    Expand environment variables in a log directory and return a normalized absolute path, or null.

    .DESCRIPTION
    Returns null for a blank value, for a variable that does not expand, for wildcard or invalid
    characters, and for a path that is not fully qualified, so a caller never works on a path it
    could not fully resolve. A trailing separator is removed except on a drive root.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Raw
    )

    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $expanded = [System.Environment]::ExpandEnvironmentVariables($Raw.Trim())
    if ($expanded.Contains('%')) { return $null }
    if ($expanded.IndexOfAny([char[]]'*?<>|"') -ge 0) { return $null }
    if (-not [System.IO.Path]::IsPathFullyQualified($expanded)) { return $null }

    $full = [System.IO.Path]::GetFullPath($expanded)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) {
        $full = $full.TrimEnd('\', '/')
    }
    $full
}

function Get-ProtectedDirectory {
    <#
    .SYNOPSIS
    Return the system directories a log root may never equal or contain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $systemRoot = [System.Environment]::GetEnvironmentVariable('SystemRoot')
    $systemDrive = [System.Environment]::GetEnvironmentVariable('SystemDrive')
    $userProfile = [System.Environment]::GetEnvironmentVariable('USERPROFILE')

    $candidate = [System.Collections.Generic.List[string]]::new()
    if ($systemRoot) {
        $candidate.Add($systemRoot)
        $candidate.Add((Join-Path $systemRoot 'System32'))
        $candidate.Add((Join-Path $systemRoot 'SysWOW64'))
    }
    foreach ($name in @('ProgramFiles', 'ProgramFiles(x86)', 'ProgramData')) {
        $value = [System.Environment]::GetEnvironmentVariable($name)
        if ($value) { $candidate.Add($value) }
    }
    if ($systemDrive) { $candidate.Add((Join-Path $systemDrive 'Users')) }
    if ($userProfile) { $candidate.Add($userProfile) }

    @($candidate | ForEach-Object { ConvertTo-LogDirectoryPath -Raw $_ } | Where-Object { $_ } | Select-Object -Unique)
}

function Get-LogRetentionCutoffUtc {
    <#
    .SYNOPSIS
    Return the UTC instant before which a log file counts as past retention.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 3650)]
        [int]$RetentionDays,

        [Parameter()]
        [datetime]$NowUtc = [datetime]::UtcNow
    )

    $NowUtc.ToUniversalTime().AddDays(-$RetentionDays)
}

function Test-IsReparsePoint {
    <#
    .SYNOPSIS
    Return true when a file or directory object carries the reparse point attribute.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()]
        [AllowNull()]
        [object]$Item
    )

    $attributes = Get-OpsPropertyValue -InputObject $Item -Name 'Attributes'
    if ($null -eq $attributes) { return $false }
    (([int]$attributes) -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0
}

function Test-PathInsideDirectory {
    <#
    .SYNOPSIS
    Return true when a path lies inside a directory, comparing normalized paths ignoring case.

    .DESCRIPTION
    Compares whole path segments, so a sibling that merely starts with the same characters does not
    count, and normalizes first, so a dot-dot segment cannot climb out. The directory itself counts
    only when -AllowEqual is given.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Directory,

        [Parameter()]
        [switch]$AllowEqual
    )

    $candidate = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $container = [System.IO.Path]::GetFullPath($Directory).TrimEnd('\', '/')
    if ($AllowEqual -and $candidate -ieq $container) { return $true }
    $candidate.StartsWith($container + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-LogRootRefusal {
    <#
    .SYNOPSIS
    Return the reason a log root is refused, or null when it is acceptable.

    .DESCRIPTION
    A root is refused when it is not a fully qualified path, is a drive or share root, equals a
    protected system directory, or contains one. A root inside a system directory, such as the
    stock HTTPERR folder under System32, is fine.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Path,

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$ProtectedDirectory = (Get-ProtectedDirectory)
    )

    $full = ConvertTo-LogDirectoryPath -Raw $Path
    if (-not $full) { return 'Not a fully qualified directory path' }
    if ($full -ieq [System.IO.Path]::GetPathRoot($full)) { return 'Drive or share root' }

    foreach ($protected in @($ProtectedDirectory | Where-Object { $_ })) {
        $normalized = ConvertTo-LogDirectoryPath -Raw $protected
        if (-not $normalized) { continue }
        if ($full -ieq $normalized) { return "System directory $normalized" }
        if (Test-PathInsideDirectory -Path $normalized -Directory $full) { return "Contains system directory $normalized" }
    }
    $null
}

function Get-LogDirectoryRefusal {
    <#
    .SYNOPSIS
    Return the reason a log directory may not be cleaned, or null when it is safe to scan or delete in.

    .DESCRIPTION
    Refuses a bad root, a directory not inside its root, a root or directory that is a reparse
    point, and a directory whose resolved path differs from the one asked for. A directory that does
    not exist is not refused here, because absence is not a safety problem; callers check it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Directory,

        [Parameter(Mandatory = $true)]
        [string]$Root,

        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$ProtectedDirectory = (Get-ProtectedDirectory)
    )

    $rootRefusal = Get-LogRootRefusal -Path $Root -ProtectedDirectory $ProtectedDirectory
    if ($rootRefusal) { return "Log root refused: $rootRefusal" }

    $fullDirectory = ConvertTo-LogDirectoryPath -Raw $Directory
    $fullRoot = ConvertTo-LogDirectoryPath -Raw $Root
    if (-not $fullDirectory) { return 'Directory is not a fully qualified path' }
    if (-not (Test-PathInsideDirectory -Path $fullDirectory -Directory $fullRoot -AllowEqual)) {
        return 'Directory is outside its log root'
    }

    if (Test-Path -LiteralPath $fullRoot) {
        if (Test-IsReparsePoint -Item (Get-Item -LiteralPath $fullRoot -Force)) {
            return 'Log root is a reparse point (junction or link); configure the real path instead'
        }
    }
    if (Test-Path -LiteralPath $fullDirectory) {
        if (Test-IsReparsePoint -Item (Get-Item -LiteralPath $fullDirectory -Force)) {
            return 'Directory is a reparse point (junction or link)'
        }
        $resolved = (Resolve-Path -LiteralPath $fullDirectory -ErrorAction Stop).ProviderPath.TrimEnd('\', '/')
        if ($resolved -ine $fullDirectory) {
            return "Directory resolves to a different path ($resolved)"
        }
    }
    $null
}

function Get-LogFileDecision {
    <#
    .SYNOPSIS
    Decide whether one log file is deleted, kept, refused or ignored.

    .DESCRIPTION
    Decision is Ignore for anything not ending in .log, Refused for a file that is a reparse point
    or is not directly inside the log directory, Keep for a file whose LastWriteTime is at or after
    the cutoff, and Delete otherwise. The file object only needs FullName, Extension, Attributes and
    LastWriteTimeUtc, so the rule can be tested without touching a disk.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$File,

        [Parameter(Mandatory = $true)]
        [string]$Directory,

        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc
    )

    $fullName = [string](Get-OpsPropertyValue -InputObject $File -Name 'FullName')
    $extension = [string](Get-OpsPropertyValue -InputObject $File -Name 'Extension')
    $lastWriteUtc = Get-OpsPropertyValue -InputObject $File -Name 'LastWriteTimeUtc'

    if ($extension -ine '.log') {
        return [pscustomobject]@{ Decision = 'Ignore'; Reason = 'Not a .log file' }
    }
    if (-not $fullName -or $null -eq $lastWriteUtc) {
        return [pscustomobject]@{ Decision = 'Refused'; Reason = 'File name or LastWriteTime could not be read' }
    }

    $expectedParent = [System.IO.Path]::GetFullPath($Directory).TrimEnd('\', '/')
    $actualParent = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($fullName))
    if (-not $actualParent -or $actualParent.TrimEnd('\', '/') -ine $expectedParent) {
        return [pscustomobject]@{ Decision = 'Refused'; Reason = 'File is not directly inside the log directory' }
    }
    if (Test-IsReparsePoint -Item $File) {
        return [pscustomobject]@{ Decision = 'Refused'; Reason = 'File is a reparse point (link); links are never deleted' }
    }
    if (([datetime]$lastWriteUtc).ToUniversalTime() -ge $CutoffUtc) {
        return [pscustomobject]@{ Decision = 'Keep'; Reason = 'Newer than the retention cutoff' }
    }
    [pscustomobject]@{ Decision = 'Delete'; Reason = 'Last written before the retention cutoff' }
}

function Resolve-HttpErrDirectory {
    <#
    .SYNOPSIS
    Turn the ErrorLoggingDir registry value into the folder HTTP.sys writes its error logs to.

    .DESCRIPTION
    HTTP.sys writes into an HTTPERR folder under ErrorLoggingDir. A blank value means the default
    %SystemRoot%\System32\LogFiles, and a value that already ends in HTTPERR is used as it stands.
    Returns null when the value does not resolve to a full path.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$RegistryValue
    )

    $base = if ([string]::IsNullOrWhiteSpace($RegistryValue)) { '%SystemRoot%\System32\LogFiles' } else { $RegistryValue }
    $path = ConvertTo-LogDirectoryPath -Raw $base
    if (-not $path) { return $null }
    if ((Split-Path -Path $path -Leaf) -ieq 'HTTPERR') { return $path }
    Join-Path $path 'HTTPERR'
}

function Get-HttpErrRegistryValue {
    <#
    .SYNOPSIS
    Read the HTTP.sys ErrorLoggingDir registry value, or null when it is not set.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $properties = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -Name 'ErrorLoggingDir' -ErrorAction Stop
        [string](Get-OpsPropertyValue -InputObject $properties -Name 'ErrorLoggingDir')
    } catch {
        $null
    }
}

function Get-IisConfigValue {
    <#
    .SYNOPSIS
    Read one IIS configuration attribute from applicationHost, unwrapping a ConfigurationAttribute.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Filter,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $result = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $Filter -Name $Name
    $inner = Get-OpsPropertyValue -InputObject $result -Name 'Value'
    if ($null -ne $inner) { return $inner }
    $result
}

function Get-IisLogTarget {
    <#
    .SYNOPSIS
    Read every site's log directory from the IIS configuration and list the folders to scan.

    .DESCRIPTION
    The directory is the site's own logFile directory, else the server-wide site default, else the
    stock %SystemDrive%\inetpub\logs\LogFiles. Each site yields its W3SVC<id> folder and its
    FTPSVC<id> folder. Throws when IIS cannot be read, so the caller reports the host NotRun.
    A site that cannot be read is skipped with a note, never guessed at.
    #>
    [CmdletBinding()]
    param()

    Import-Module WebAdministration -ErrorAction Stop

    $notes = [System.Collections.Generic.List[string]]::new()
    $targets = [System.Collections.Generic.List[object]]::new()

    $defaultRaw = [string](Get-IisConfigValue -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name 'directory')
    $stockDefault = '%SystemDrive%\inetpub\logs\LogFiles'

    foreach ($site in @(Get-ChildItem -LiteralPath 'IIS:\Sites')) {
        $siteName = [string](Get-OpsPropertyValue -InputObject $site -Name 'Name')
        if (-not $siteName) { continue }
        if ($siteName.Contains("'")) {
            $notes.Add("Site '$siteName' skipped: a quote in the name cannot be used in a configuration query.")
            continue
        }

        $siteFilter = "system.applicationHost/sites/site[@name='$siteName']"
        $siteId = 0
        if (-not [int]::TryParse([string](Get-IisConfigValue -Filter $siteFilter -Name 'id'), [ref]$siteId) -or $siteId -lt 1) {
            $notes.Add("Site '$siteName' skipped: its numeric id could not be read.")
            continue
        }

        $rawDirectory = [string](Get-IisConfigValue -Filter "$siteFilter/logFile" -Name 'directory')
        if ([string]::IsNullOrWhiteSpace($rawDirectory)) { $rawDirectory = $defaultRaw }
        if ([string]::IsNullOrWhiteSpace($rawDirectory)) { $rawDirectory = $stockDefault }

        $root = ConvertTo-LogDirectoryPath -Raw $rawDirectory
        if (-not $root) {
            $notes.Add("Site '$siteName' skipped: log directory '$rawDirectory' is not a full path or does not expand.")
            continue
        }

        $targets.Add([pscustomobject]@{ Site = $siteName; Kind = 'W3SVC'; Root = $root; Directory = (Join-Path $root "W3SVC$siteId") })
        $targets.Add([pscustomobject]@{ Site = $siteName; Kind = 'FTPSVC'; Root = $root; Directory = (Join-Path $root "FTPSVC$siteId") })
    }

    [pscustomobject]@{ Target = @($targets); Note = @($notes) }
}

function Get-LogOverrideTarget {
    <#
    .SYNOPSIS
    Turn -LogDirectory values into folders to scan, for a host whose IIS configuration cannot be read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$LogDirectory
    )

    $notes = [System.Collections.Generic.List[string]]::new()
    $targets = [System.Collections.Generic.List[object]]::new()

    foreach ($raw in $LogDirectory) {
        $path = ConvertTo-LogDirectoryPath -Raw $raw
        if (-not $path) {
            $notes.Add("Log directory '$raw' is not a full path or does not expand; skipped.")
            continue
        }
        $leaf = Split-Path -Path $path -Leaf
        if ($leaf -match '^(W3SVC|FTPSVC)\d+$') {
            $kind = $Matches[1]
            if (-not (Test-Path -LiteralPath $path -PathType Container)) {
                $notes.Add("Log directory '$path' does not exist on this host; skipped.")
                continue
            }
            # The named folder is its own root: its parent may be a drive root, which would be refused.
            $targets.Add([pscustomobject]@{ Site = $leaf; Kind = $kind; Root = $path; Directory = $path })
            continue
        }
        if (-not (Test-Path -LiteralPath $path -PathType Container)) {
            $notes.Add("Log directory '$path' does not exist on this host; skipped.")
            continue
        }
        $children = @(Get-ChildItem -LiteralPath $path -Directory -Force | Where-Object { $_.Name -match '^(W3SVC|FTPSVC)\d+$' })
        if ($children.Count -eq 0) {
            $notes.Add("Log directory '$path' has no W3SVC or FTPSVC folders.")
        }
        foreach ($child in $children) {
            $kind = if ($child.Name -like 'FTPSVC*') { 'FTPSVC' } else { 'W3SVC' }
            $targets.Add([pscustomobject]@{ Site = $child.Name; Kind = $kind; Root = $path; Directory = $child.FullName })
        }
    }

    [pscustomobject]@{ Target = @($targets); Note = @($notes) }
}

function Get-LogRetentionTargetScan {
    <#
    .SYNOPSIS
    Scan one log folder and return its directory row plus a row per file offered for deletion or refused.

    .DESCRIPTION
    Files kept because they are newer than the cutoff are counted, not listed, so a plan stays
    readable on a server with years of daily logs. The scan never recurses.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Target,

        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc,

        [Parameter()]
        [datetime]$NowUtc = [datetime]::UtcNow
    )

    $site = [string](Get-OpsPropertyValue -InputObject $Target -Name 'Site')
    $kind = [string](Get-OpsPropertyValue -InputObject $Target -Name 'Kind')
    $root = [string](Get-OpsPropertyValue -InputObject $Target -Name 'Root')
    $directory = [string](Get-OpsPropertyValue -InputObject $Target -Name 'Directory')

    $row = [pscustomobject]@{
        Site = $site; Kind = $kind; Root = $root; Directory = $directory
        Status = 'Scanned'; Note = ''
        FilesEvaluated = 0; FilesOlderThanCutoff = 0; FilesKept = 0; FilesRefused = 0
    }
    $files = [System.Collections.Generic.List[object]]::new()

    $refusal = Get-LogDirectoryRefusal -Directory $directory -Root $root
    if ($refusal) {
        $row.Status = 'Refused'
        $row.Note = $refusal
        return [pscustomobject]@{ Directory = $row; File = @() }
    }
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        $row.Status = 'Missing'
        $row.Note = 'Directory does not exist'
        return [pscustomobject]@{ Directory = $row; File = @() }
    }

    foreach ($item in @(Get-ChildItem -LiteralPath $directory -File -Force)) {
        $decision = Get-LogFileDecision -File $item -Directory $directory -CutoffUtc $CutoffUtc
        if ($decision.Decision -eq 'Ignore') { continue }
        $row.FilesEvaluated++
        if ($decision.Decision -eq 'Keep') { $row.FilesKept++; continue }
        if ($decision.Decision -eq 'Refused') { $row.FilesRefused++ } else { $row.FilesOlderThanCutoff++ }

        $files.Add([pscustomobject]@{
                Site = $site
                Kind = $kind
                Root = $root
                Directory = $directory
                FullPath = $item.FullName
                SizeBytes = [long]$item.Length
                LastWriteTimeUtc = $item.LastWriteTimeUtc
                AgeDays = [math]::Round(($NowUtc - $item.LastWriteTimeUtc).TotalDays, 1)
                Decision = $decision.Decision
                Reason = $decision.Reason
            })
    }

    [pscustomobject]@{ Directory = $row; File = @($files) }
}

function Get-LogRetentionHostPlan {
    <#
    .SYNOPSIS
    Discover the log folders on this host and return what a retention run would delete. Reads only.

    .DESCRIPTION
    Status is Completed, or NotRun with a note when IIS cannot be read and no -LogDirectory override
    was given, or when no -LogDirectory value resolves to a log folder. A NotRun host deletes nothing and is never reported as a host with nothing to delete.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc,

        [Parameter()]
        [AllowNull()]
        [string[]]$LogDirectory,

        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$HttpErrLogDirectory,

        [Parameter()]
        [bool]$SkipHttpErr = $false
    )

    $notes = [System.Collections.Generic.List[string]]::new()
    $targets = [System.Collections.Generic.List[object]]::new()
    $override = @($LogDirectory | Where-Object { $_ })

    if ($override.Count -gt 0) {
        $found = Get-LogOverrideTarget -LogDirectory $override
        foreach ($t in @($found.Target)) { $targets.Add($t) }
        foreach ($n in @($found.Note)) { $notes.Add($n) }
        $existing = @($override | Where-Object {
                $candidate = ConvertTo-LogDirectoryPath -Raw $_
                $candidate -and (Test-Path -LiteralPath $candidate -PathType Container)
            })
        if ($existing.Count -eq 0) {
            return [pscustomobject]@{
                Status = 'NotRun'
                Note = "No -LogDirectory value resolved to a log folder, so nothing was scanned or deleted. $($notes -join ' ')".Trim()
                Directories = @()
                Files = @()
            }
        }
    } else {
        try {
            $found = Get-IisLogTarget
            foreach ($t in @($found.Target)) { $targets.Add($t) }
            foreach ($n in @($found.Note)) { $notes.Add($n) }
        } catch {
            return [pscustomobject]@{
                Status = 'NotRun'
                Note = "IIS configuration could not be read, so nothing was scanned or deleted: $($_.Exception.Message)"
                Directories = @()
                Files = @()
            }
        }
    }

    if (-not $SkipHttpErr) {
        $httpErr = if ($HttpErrLogDirectory) {
            ConvertTo-LogDirectoryPath -Raw $HttpErrLogDirectory
        } else {
            Resolve-HttpErrDirectory -RegistryValue (Get-HttpErrRegistryValue)
        }
        if ($httpErr) {
            $targets.Add([pscustomobject]@{ Site = 'HTTP.sys'; Kind = 'HTTPERR'; Root = $httpErr; Directory = $httpErr })
        } else {
            $notes.Add('The HTTPERR log directory could not be resolved to a full path; it was not scanned.')
        }
    }

    $directories = [System.Collections.Generic.List[object]]::new()
    $files = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $nowUtc = [datetime]::UtcNow

    foreach ($target in $targets) {
        $directoryPath = [string](Get-OpsPropertyValue -InputObject $target -Name 'Directory')
        if (-not $seen.Add($directoryPath)) { continue }

        $scan = Get-LogRetentionTargetScan -Target $target -CutoffUtc $CutoffUtc -NowUtc $nowUtc
        $scanRow = Get-OpsPropertyValue -InputObject $scan -Name 'Directory'
        # Most hosts have no FTP site, so a missing FTPSVC folder is the ordinary case, not a finding.
        if ((Get-OpsPropertyValue -InputObject $scanRow -Name 'Kind') -eq 'FTPSVC' -and
            (Get-OpsPropertyValue -InputObject $scanRow -Name 'Status') -eq 'Missing') {
            continue
        }
        $directories.Add($scanRow)
        foreach ($f in @(Get-OpsPropertyValue -InputObject $scan -Name 'File')) { $files.Add($f) }
    }

    [pscustomobject]@{
        Status = 'Completed'
        Note = ($notes -join ' ')
        Directories = @($directories)
        Files = @($files)
    }
}

function Invoke-LogRetentionDeletion {
    <#
    .SYNOPSIS
    Delete the named log files from one log folder, checking each one again first.

    .DESCRIPTION
    The plan may be minutes or hours old, so every file is re-read and re-decided here: the folder
    must still pass the safety checks, and the file must still be a plain .log file inside it older
    than the cutoff. A file that no longer qualifies is Skipped, not deleted. Deletion is
    irreversible. Nothing here removes a directory or recurses.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Target,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$FullPath,

        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc
    )

    $directory = [string](Get-OpsPropertyValue -InputObject $Target -Name 'Directory')
    $root = [string](Get-OpsPropertyValue -InputObject $Target -Name 'Root')
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($path in @($FullPath | Where-Object { $_ })) {
        $result = [pscustomobject]@{ FullPath = $path; Result = 'Skipped'; BytesDeleted = [long]0; Error = '' }
        $results.Add($result)

        $refusal = Get-LogDirectoryRefusal -Directory $directory -Root $root
        if ($refusal) { $result.Error = $refusal; continue }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $result.Error = 'File no longer exists'; continue }

        $item = Get-Item -LiteralPath $path -Force
        $decision = Get-LogFileDecision -File $item -Directory $directory -CutoffUtc $CutoffUtc
        if ($decision.Decision -ne 'Delete') { $result.Error = "No longer eligible: $($decision.Reason)"; continue }

        $size = [long]$item.Length
        try {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            $result.Result = 'Deleted'
            $result.BytesDeleted = $size
        } catch {
            $result.Result = 'Failed'
            $result.Error = $_.Exception.Message
        }
    }

    @($results)
}

function Get-RemoteFunctionBundle {
    <#
    .SYNOPSIS
    Return the text of every function a remote host needs, so one code path runs everywhere.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $name = @(
        'Get-OpsPropertyValue', 'ConvertTo-LogDirectoryPath', 'Get-ProtectedDirectory', 'Get-LogRetentionCutoffUtc',
        'Test-IsReparsePoint', 'Test-PathInsideDirectory', 'Get-LogRootRefusal', 'Get-LogDirectoryRefusal',
        'Get-LogFileDecision', 'Resolve-HttpErrDirectory', 'Get-HttpErrRegistryValue', 'Get-IisConfigValue',
        'Get-IisLogTarget', 'Get-LogOverrideTarget', 'Get-LogRetentionTargetScan', 'Get-LogRetentionHostPlan',
        'Invoke-LogRetentionDeletion'
    )
    $parts = foreach ($n in $name) {
        $command = Get-Command -Name $n -CommandType Function -ErrorAction Stop
        "function $n {`n$($command.ScriptBlock.ToString())`n}"
    }
    $parts -join "`n"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# Both blocks run the same bundled functions whether the host is this machine or a remote one, so
# a local run exercises exactly the code a remote run ships.
$planBlock = {
    param($Bundle, $Option)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    . ([scriptblock]::Create($Bundle))
    Get-LogRetentionHostPlan @Option
}
$deleteBlock = {
    param($Bundle, $Target, $FullPath, $CutoffUtc)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    . ([scriptblock]::Create($Bundle))
    Invoke-LogRetentionDeletion -Target $Target -FullPath $FullPath -CutoffUtc $CutoffUtc
}

function Test-IsLocalComputerName {
    param([string]$Name)
    $Name -in @($env:COMPUTERNAME, 'localhost', '.', '127.0.0.1')
}

function Get-PropertyTotal {
    <#
    .SYNOPSIS
    Add up one numeric property over a set of rows, returning 0 for an empty set.

    .DESCRIPTION
    Measure-Object on an empty set returns an object with no Sum property, which strict mode
    turns into an error, so the total is added up here instead.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$Row,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $total = [long]0
    foreach ($item in @($Row | Where-Object { $null -ne $_ })) {
        $total += [long](Get-OpsPropertyValue -InputObject $item -Name $Name)
    }
    $total
}

$asOf = Get-Date
$cutoffUtc = Get-LogRetentionCutoffUtc -RetentionDays $RetentionDays -NowUtc $asOf.ToUniversalTime()
$bundle = Get-RemoteFunctionBundle
$machines = @(if ($ComputerName) { $ComputerName } else { $env:COMPUTERNAME })
$planOption = @{
    CutoffUtc = $cutoffUtc
    LogDirectory = @($LogDirectory | Where-Object { $_ })
    HttpErrLogDirectory = [string]$HttpErrLogDirectory
    SkipHttpErr = [bool]$SkipHttpErr
}

# An override that does not exist is an operator error on this machine, so fail before anything
# runs. On a remote host the path is on that host and absence is reported per directory instead.
foreach ($override in @($LogDirectory | Where-Object { $_ })) {
    if (@($machines | Where-Object { -not (Test-IsLocalComputerName -Name $_) }).Count -eq 0 -and
        -not (Test-Path -LiteralPath $override -PathType Container)) {
        throw "-LogDirectory '$override' does not exist."
    }
}

$planRows = [System.Collections.Generic.List[object]]::new()
$stateRows = [System.Collections.Generic.List[object]]::new()
$directoryRows = [System.Collections.Generic.List[object]]::new()
$hostRows = [System.Collections.Generic.List[object]]::new()
$sessionOption = New-PSSessionOption -OperationTimeout ($RemoteTimeoutSeconds * 1000) -OpenTimeout ($RemoteTimeoutSeconds * 1000)

foreach ($machine in $machines) {
    $isLocal = Test-IsLocalComputerName -Name $machine

    $hostPlan = $null
    try {
        $hostPlan = if ($isLocal) {
            & $planBlock $bundle $planOption
        } else {
            Invoke-Command -ComputerName $machine -ScriptBlock $planBlock -ArgumentList $bundle, $planOption `
                -SessionOption $sessionOption -ErrorAction Stop
        }
    } catch {
        Write-Warning "Could not read the log folders on $machine : $($_.Exception.Message)"
        $hostRows.Add([pscustomobject]@{
                ComputerName = $machine; Status = 'NotRun'
                Note = "Host could not be reached or queried, so nothing was deleted: $($_.Exception.Message)"
                DirectoriesScanned = 0; FilesPlanned = 0
            })
        continue
    }

    $hostStatus = [string](Get-OpsPropertyValue -InputObject $hostPlan -Name 'Status')
    $hostNote = [string](Get-OpsPropertyValue -InputObject $hostPlan -Name 'Note')
    $hostDirectories = @(Get-OpsPropertyValue -InputObject $hostPlan -Name 'Directories' | Where-Object { $null -ne $_ })
    $hostFiles = @(Get-OpsPropertyValue -InputObject $hostPlan -Name 'Files' | Where-Object { $null -ne $_ })

    if ($hostStatus -ne 'Completed') {
        Write-Warning "${machine}: $hostNote"
        $hostRows.Add([pscustomobject]@{
                ComputerName = $machine; Status = 'NotRun'; Note = $hostNote; DirectoriesScanned = 0; FilesPlanned = 0
            })
        continue
    }

    foreach ($d in $hostDirectories) {
        $directoryRows.Add([pscustomobject]@{
                ComputerName = $machine
                Site = [string](Get-OpsPropertyValue -InputObject $d -Name 'Site')
                Kind = [string](Get-OpsPropertyValue -InputObject $d -Name 'Kind')
                Root = [string](Get-OpsPropertyValue -InputObject $d -Name 'Root')
                Directory = [string](Get-OpsPropertyValue -InputObject $d -Name 'Directory')
                Status = [string](Get-OpsPropertyValue -InputObject $d -Name 'Status')
                Note = [string](Get-OpsPropertyValue -InputObject $d -Name 'Note')
                FilesEvaluated = [int](Get-OpsPropertyValue -InputObject $d -Name 'FilesEvaluated')
                FilesOlderThanCutoff = [int](Get-OpsPropertyValue -InputObject $d -Name 'FilesOlderThanCutoff')
                FilesKept = [int](Get-OpsPropertyValue -InputObject $d -Name 'FilesKept')
                FilesRefused = [int](Get-OpsPropertyValue -InputObject $d -Name 'FilesRefused')
            })
    }

    $machinePlan = foreach ($f in $hostFiles) {
        [pscustomobject]@{
            ComputerName = $machine
            Site = [string](Get-OpsPropertyValue -InputObject $f -Name 'Site')
            Kind = [string](Get-OpsPropertyValue -InputObject $f -Name 'Kind')
            Root = [string](Get-OpsPropertyValue -InputObject $f -Name 'Root')
            Directory = [string](Get-OpsPropertyValue -InputObject $f -Name 'Directory')
            FullPath = [string](Get-OpsPropertyValue -InputObject $f -Name 'FullPath')
            SizeBytes = [long](Get-OpsPropertyValue -InputObject $f -Name 'SizeBytes')
            LastWriteTimeUtc = (Get-OpsPropertyValue -InputObject $f -Name 'LastWriteTimeUtc')
            AgeDays = (Get-OpsPropertyValue -InputObject $f -Name 'AgeDays')
            Decision = [string](Get-OpsPropertyValue -InputObject $f -Name 'Decision')
            Reason = [string](Get-OpsPropertyValue -InputObject $f -Name 'Reason')
        }
    }
    $machinePlan = @($machinePlan | Where-Object { $null -ne $_ })
    foreach ($p in $machinePlan) { $planRows.Add($p) }

    $outcome = @{}
    $deleteCandidates = @($machinePlan | Where-Object { $_.Decision -eq 'Delete' })
    foreach ($group in @($deleteCandidates | Group-Object -Property Directory)) {
        $first = $group.Group[0]
        $groupBytes = (Get-PropertyTotal -Row $group.Group -Name SizeBytes)
        $label = "${machine}:$($group.Name)"
        $action = "Permanently delete $($group.Count) log file(s), $($groupBytes.ToString("N0")) bytes, last written more than $RetentionDays day(s) ago (cannot be restored)"

        if (-not $PSCmdlet.ShouldProcess($label, $action)) {
            $skipResult = if ($WhatIfPreference) { 'Previewed' } else { 'Declined' }
            foreach ($file in $group.Group) {
                $outcome[$file.FullPath.ToLowerInvariant()] = [pscustomobject]@{ Result = $skipResult; Error = ''; BytesDeleted = [long]0 }
            }
            continue
        }

        $target = @{ Site = $first.Site; Kind = $first.Kind; Root = $first.Root; Directory = $first.Directory }
        $paths = @($group.Group | ForEach-Object { $_.FullPath })
        try {
            $deleted = if ($isLocal) {
                & $deleteBlock $bundle $target $paths $cutoffUtc
            } else {
                Invoke-Command -ComputerName $machine -ScriptBlock $deleteBlock `
                    -ArgumentList $bundle, $target, $paths, $cutoffUtc -SessionOption $sessionOption -ErrorAction Stop
            }
            foreach ($r in @($deleted | Where-Object { $null -ne $_ })) {
                $outcome[([string](Get-OpsPropertyValue -InputObject $r -Name 'FullPath')).ToLowerInvariant()] = [pscustomobject]@{
                    Result = [string](Get-OpsPropertyValue -InputObject $r -Name 'Result')
                    Error = [string](Get-OpsPropertyValue -InputObject $r -Name 'Error')
                    BytesDeleted = [long](Get-OpsPropertyValue -InputObject $r -Name 'BytesDeleted')
                }
            }
        } catch {
            Write-Warning "Deletion in $label failed: $($_.Exception.Message)"
            foreach ($file in $group.Group) {
                $outcome[$file.FullPath.ToLowerInvariant()] = [pscustomobject]@{
                    Result = 'Failed'; Error = "The delete call did not complete, so the file may or may not be gone: $($_.Exception.Message)"
                    BytesDeleted = [long]0
                }
            }
        }
    }

    foreach ($p in $machinePlan) {
        $result = if ($p.Decision -eq 'Refused') {
            [pscustomobject]@{ Result = 'Refused'; Error = $p.Reason; BytesDeleted = [long]0 }
        } elseif ($outcome.ContainsKey($p.FullPath.ToLowerInvariant())) {
            $outcome[$p.FullPath.ToLowerInvariant()]
        } else {
            [pscustomobject]@{ Result = 'Failed'; Error = 'No result was returned for this file.'; BytesDeleted = [long]0 }
        }
        $stateRows.Add([pscustomobject]@{
                ComputerName = $p.ComputerName; Site = $p.Site; Kind = $p.Kind; Directory = $p.Directory
                FullPath = $p.FullPath; SizeBytes = $p.SizeBytes; LastWriteTimeUtc = $p.LastWriteTimeUtc; AgeDays = $p.AgeDays
                Decision = $p.Decision; Result = $result.Result; BytesReclaimed = $result.BytesDeleted; Error = $result.Error
            })
    }

    $hostRows.Add([pscustomobject]@{
            ComputerName = $machine; Status = 'Completed'; Note = $hostNote
            DirectoriesScanned = @($hostDirectories | Where-Object { (Get-OpsPropertyValue -InputObject $_ -Name 'Status') -eq 'Scanned' }).Count
            FilesPlanned = $deleteCandidates.Count
        })
}

# Bytes reclaimed per site and per directory, one row per directory scanned.
$siteRows = foreach ($d in @($directoryRows)) {
    $mine = @($stateRows | Where-Object { $_.ComputerName -eq $d.ComputerName -and $_.Directory -eq $d.Directory })
    $deletedRows = @($mine | Where-Object { $_.Result -eq 'Deleted' })
    $previewRows = @($mine | Where-Object { $_.Result -eq 'Previewed' })
    [pscustomobject]@{
        ComputerName = $d.ComputerName; Site = $d.Site; Kind = $d.Kind; Directory = $d.Directory; DirectoryStatus = $d.Status
        FilesEvaluated = $d.FilesEvaluated
        FilesDeleted = $deletedRows.Count
        FilesPreviewed = $previewRows.Count
        FilesFailed = @($mine | Where-Object { $_.Result -eq 'Failed' }).Count
        FilesRefused = @($mine | Where-Object { $_.Result -eq 'Refused' }).Count
        BytesReclaimed = (Get-PropertyTotal -Row $deletedRows -Name BytesReclaimed)
        BytesPreviewed = (Get-PropertyTotal -Row $previewRows -Name SizeBytes)
    }
}
$siteRows = @($siteRows | Where-Object { $null -ne $_ })

# The run directory and every report in it are written even under -WhatIf: the plan is the preview.
$runDirectory = Resolve-OpsRunDirectory -OutputDirectory $OutputDirectory -Prefix $OutputPrefix
$exports = @(
    Export-OpsReport -Name 'plan' -Record @($planRows) -Directory $runDirectory
    Export-OpsReport -Name 'state' -Record @($stateRows) -Directory $runDirectory
    Export-OpsReport -Name 'directories' -Record @($directoryRows) -Directory $runDirectory
    Export-OpsReport -Name 'hosts' -Record @($hostRows) -Directory $runDirectory
    Export-OpsReport -Name 'reclaimed-by-site' -Record $siteRows -Directory $runDirectory
)

$notRun = @($hostRows | Where-Object { $_.Status -eq 'NotRun' })
$failedRows = @($stateRows | Where-Object { $_.Result -eq 'Failed' })
$deletedState = @($stateRows | Where-Object { $_.Result -eq 'Deleted' })
$previewedState = @($stateRows | Where-Object { $_.Result -eq 'Previewed' })
if ($failedRows.Count -gt 0) {
    Write-Warning "$($failedRows.Count) log file(s) could not be deleted; see the state report."
}

$summary = [pscustomobject]@{
    GeneratedAt = $asOf
    OutputDirectory = $runDirectory
    RetentionDays = $RetentionDays
    CutoffUtc = $cutoffUtc
    WhatIf = [bool]$WhatIfPreference
    Rollback = 'None. Deleted log files cannot be restored; the plan report is the record of what was removed.'
    ComputersRequested = $machines.Count
    ComputersCompleted = @($hostRows | Where-Object { $_.Status -eq 'Completed' }).Count
    ComputersNotRun = $notRun.Count
    NotRunComputers = @($notRun | ForEach-Object { $_.ComputerName })
    DirectoriesScanned = @($directoryRows | Where-Object { $_.Status -eq 'Scanned' }).Count
    DirectoriesRefused = @($directoryRows | Where-Object { $_.Status -eq 'Refused' }).Count
    FilesPlanned = @($planRows | Where-Object { $_.Decision -eq 'Delete' }).Count
    FilesDeleted = $deletedState.Count
    FilesPreviewed = $previewedState.Count
    FilesDeclined = @($stateRows | Where-Object { $_.Result -eq 'Declined' }).Count
    FilesFailed = $failedRows.Count
    FilesSkipped = @($stateRows | Where-Object { $_.Result -eq 'Skipped' }).Count
    FilesRefused = @($stateRows | Where-Object { $_.Result -eq 'Refused' }).Count
    BytesReclaimed = (Get-PropertyTotal -Row $deletedState -Name BytesReclaimed)
    BytesPreviewed = (Get-PropertyTotal -Row $previewedState -Name SizeBytes)
    BytesBySite = @($siteRows | Select-Object ComputerName, Site, Kind, BytesReclaimed, BytesPreviewed)
    Exports = @($exports)
}

Export-OpsSummary -Summary $summary -Directory $runDirectory
