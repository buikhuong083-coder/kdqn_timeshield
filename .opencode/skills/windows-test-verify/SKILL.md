---
name: windows-test-verify
description: Verify KDQN TimeShield changes with safe Python self-tests, smoke checks, packaging checks, and explicit Windows manual-test boundaries.
compatibility: opencode
metadata:
  scope: testing
  platform: windows
---

Start with the smallest safe verification:
- `python guard.py --selftest`
- `python -c "import lib.crypto as c; c._selftest()"`
- Parse/import every touched Python module.
- Run repository tests only after inspecting their runner and scope.

For packaging changes:
- Inspect `packaging/README.md` and `packaging/build.ps1`.
- Run `packaging\build.ps1 -Clean` only when PyInstaller and Inno Setup are installed and the user requests a build.
- Confirm the installer artifact, payload layout, and CI result.

For installed Windows behavior, separate read-only diagnostics from destructive tests. Get explicit approval before changing hosts, firewall rules, registry, ACLs, Task Scheduler, ProgramData, or locking the workstation. Record the exact command, elevation state, machine state, expected result, observed result, and cleanup result.

Never claim runtime protection from selftests alone. Report source-only, frozen-build, and clean-VM evidence separately.
