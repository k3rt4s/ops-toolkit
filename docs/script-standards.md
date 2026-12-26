# Script Standards

Script header standard, coding standards, and the repository validation suite for the ops-toolkit.

## Script Header Standard

Every kept script should start with instructions in the native comment format for its language:

- PowerShell: comment-based help using only keywords PowerShell recognizes, so
  `Get-Help <script> -Full` works. Use `.SYNOPSIS`, then `.DESCRIPTION` carrying the
  `Instructions:`, `Purpose:`, and `Required syntax:` sections as plain labelled
  text, then `.OUTPUTS`, then `.NOTES` carrying `Status:`.
- Bash: shebang first, then an `# Instructions` block.
- Batch/CMD: `REM Instructions` block.
- VBScript: `' Instructions` block.

The header should tell the operator to read this README, review parameters or variables, run with admin rights only when needed, use `-WhatIf` when supported, and note whether the script is active, lab-only, or legacy keep.

Do not invent new dotted keywords. PowerShell accepts only a fixed set, and a single unrecognized keyword such as `.INSTRUCTIONS` silently invalidates the entire help block, leaving `Get-Help` with nothing but auto-generated syntax. Custom sections belong inside `.DESCRIPTION` or `.NOTES` as labelled text. Verify with:

```powershell
Get-ChildItem .\scripts -Filter *.ps1 -Recurse | ForEach-Object { (Get-Help $_.FullName).Synopsis }
```

Any script whose synopsis comes back as its own filename followed by a parameter list has a broken help block.

## Script Standards

- Prefer PowerShell 7.4+ and current modules for new work; keep Windows PowerShell 5.1 compatibility only where the target platform requires it.
- Use `Az` cmdlets for Azure PowerShell. Do not add new `AzureRM` automation.
- New or updated PowerShell scripts should use `[CmdletBinding()]`, named parameters, explicit output paths, and `Set-StrictMode -Version 3.0` where compatible.
- State-changing scripts should support `-WhatIf` and `-Confirm` through `SupportsShouldProcess`.
- Do not use interactive menus or mandatory prompts for automation. If required arguments are missing, print usage and exit with code `2`.
- Avoid hard-coded customer domains, email addresses, tenant IDs, subscription IDs, storage keys, and local output paths. Pass them as parameters.
- Use `PSScriptAnalyzerSettings.psd1` when linting PowerShell scripts.
- Treat VBScript/CMD as archived reference only. Active automation should be PowerShell unless a target system requires another shell.
- Put generated reports under `reports\`; do not commit generated output.
- Write reports through `modules\OpsToolkit.Reporting` rather than with a local copy
  of the same helpers. Every script writes to a timestamped run directory named
  `<prefix>-yyyyMMdd_HHmmss` (with `_2`, `_3` and so on appended when a run of the same
  prefix already started in that second, so a folder is never reused), containing one
  CSV and one JSON per report plus a `summary.json`. That layout is what `Compare-OpsToolkitRun.ps1` needs in order to
  diff one run against the previous one; a script writing loose timestamped files
  cannot be compared at all.

## Validation

Run the suite before every commit that touches a script, and before any push:

```powershell
pwsh -File .\Invoke-RepoValidation.ps1
pwsh -File .\Invoke-RepoValidation.ps1 -Strict -OutputDirectory .\reports\validation
```

It runs seven gates:

- Parser check across every `.ps1` and `.psm1`.
- Full PSScriptAnalyzer rule pass against `PSScriptAnalyzerSettings.psd1`.
- Comment-based help check, because a non-standard keyword silently disables
  `Get-Help` and nothing else catches it.
- Bash syntax check for the lab and pentesting shell scripts.
- Stale-reference search: every script path named in a Markdown file must exist.
- Module manifest check: every manifest loads and exports what it declares.
- Pester tests under `tests\`, run in a child process so the Pester version cannot
  collide with whatever the caller already has loaded. Requires Pester 5 or later;
  the Pester 3.4 that ships with Windows cannot run these specs, and its absence is
  reported as a missing tool rather than as a pass. The suite has two layers: unit
  specs over the decision logic, and integration specs that run whole scripts end to
  end against stubbed back ends, including the Graph, Exchange and Active Directory
  scripts that cannot reach a live system from a build workstation. See
  [tests/README.md](../tests/README.md). Live-machine integrations run in bounded child
  process trees; a timeout is reported as `NotRun`, never as a pass or a failed
  assertion.

Exit code 0 means the gates passed, 1 means a gate failed, 2 means a required tool
is missing. Analyzer warnings do not fail the run unless `-Strict` is used.
