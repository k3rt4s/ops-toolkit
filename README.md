# ops-toolkit

Hardened operations and security administration scripts for Active Directory, Azure, IIS, Microsoft 365, Windows hardening, IT operations, and reporting. Every state-changing script supports `-WhatIf` and writes plan/state/rollback reports, parameters are validated explicitly, and no customer data, tenant IDs, subscription IDs, or storage keys are hard-coded.

**Author:** Jon Bowker
**Linting:** PSScriptAnalyzer (settings in `PSScriptAnalyzerSettings.psd1`)
**Board:** `C:\Code_data\ops-toolkit\WORK_BOARD.md` (this is a public repo; the board is not committed here)

## Contents

<!-- BEGIN CONTENTS (auto-generated, do not edit by hand) -->

- [archive/](archive/README.md): Retired scripts and supporting files kept for historical reference inside the ops-toolkit repo.
- [data/](data/README.md): Non-secret, version-controlled input files used by ops-toolkit scripts as reference data.
- [docs/](docs/README.md): Reference material, lab guides, diagrams, and review notes for the ops-toolkit.
- [modules/](modules/README.md): Shared PowerShell modules imported by ops-toolkit scripts by relative path.
- [scripts/](scripts/README.md): Runnable automation lives under this folder, grouped by platform or operational domain.
- [tests/](tests/README.md): Pester specs covering the ops-toolkit scripts, in two layers: unit specs over the decision logic, and integration specs that run whole scripts end to end against stubbed back ends.
- [CHANGELOG.md](CHANGELOG.md): Notable changes to the ops-toolkit.
- [FUTURE_FEATURES.md](FUTURE_FEATURES.md): Backlog for the ops-toolkit.
- [Invoke-RepoValidation.ps1](Invoke-RepoValidation.ps1): Run the ops-toolkit repository validation suite: parser, analyzer, help, shell syntax, and stale references.
- [PSScriptAnalyzerSettings.psd1](PSScriptAnalyzerSettings.psd1)
- [THEORY.md](THEORY.md): What a session needs to believe before it changes this repo's scripts or tests.
- [USER_STORIES.md](USER_STORIES.md): User-value master for the ops-toolkit scripts.

<!-- END CONTENTS -->

## Layout

```text
ops-toolkit\
├── archive\                 Retired legacy scripts and supporting files
├── data\                    Package lists and non-secret script input data
├── docs\                    Labs, diagrams, review notes, and reference material
├── modules\                 Shared PowerShell modules imported by relative path
├── reports\                 Generated script output, ignored by git
├── scripts\                 Runnable automation grouped by platform/domain
├── tests\                   Pester specs for the scripts
├── .editorconfig
├── .gitignore
├── Invoke-RepoValidation.ps1  Repository validation suite
├── PSScriptAnalyzerSettings.psd1
└── README.md
```

## Quick start

Run any script with `pwsh`, preview first with `-WhatIf`, and read the plan and state reports it writes under `reports\`.

```powershell
pwsh -File .\scripts\active-directory\Export-AdPrivilegedAccessAudit.ps1 -Server dc01.example.com
pwsh -File .\scripts\it-operations\windows-hardening\Set-WindowsDefenderHardening.ps1 -ReportDirectory <dir> -WhatIf
pwsh -File .\Invoke-RepoValidation.ps1
```

## Key features

- Every state-changing script supports `-WhatIf` and writes plan, state, and rollback reports.
- Read-only collectors for Active Directory, Entra ID, Microsoft 365, Azure, IIS, certificates, and logging posture.
- Windows 11 hardening scripts, each with its own rollback.
- Evidence packs and run-to-run comparison built on the shared `OpsToolkit.Reporting` module.
- Seven-gate validation suite: parser, analyzer, help, shell syntax, stale references, manifests, Pester.

## More documentation

- [docs/usage-examples.md](docs/usage-examples.md): a command example for every script.
- [docs/script-reference.md](docs/script-reference.md): what changed in the reorganization, retired items, script and data inventory, per-script update notes, legacy replacements.
- [docs/script-standards.md](docs/script-standards.md): script header standard, script standards, and the validation suite.
- [docs/retirement-review.md](docs/retirement-review.md) and [docs/legacy-script-inventory.md](docs/legacy-script-inventory.md): keep or retire rationale.
- [THEORY.md](THEORY.md), [CHANGELOG.md](CHANGELOG.md), [FUTURE_FEATURES.md](FUTURE_FEATURES.md).

## License

MIT, see [LICENSE](LICENSE).
