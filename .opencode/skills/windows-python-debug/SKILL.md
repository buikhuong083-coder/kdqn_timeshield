---
name: windows-python-debug
description: Investigate crashes, timer errors, guard failures, installer failures, and Windows runtime behavior with evidence before fixes.
compatibility: opencode
metadata:
  scope: debugging
  platform: windows
---

Use for bugs, crashes, failed builds, unexpected timer behavior, guard exits, ACL errors, or installer diagnostics.

Workflow:
1. Read `process/context/all-context.md` and, for test questions, `process/context/tests/all-tests.md`.
2. Capture the exact symptom, log lines, exit code, and recent diff before hypothesizing.
3. Trace the path across GUI, config, guard, worker thread, hosts/firewall, registry, and packaging as applicable.
4. Form competing hypotheses and eliminate them with small read-only probes.
5. Prefer pure logic checks before elevated machine changes.
6. State the confirmed root cause, affected files, minimal fix, and verification evidence.

Safe first checks:
- `python guard.py --selftest`
- `python -c "import lib.crypto as c; c._selftest()"`
- AST/import smoke checks for touched modules
- Read `C:\ProgramData\KDQN-TimeShield\logs\` only when the user has an installation

Do not use POSIX-only commands or assume pytest, npm, Docker, WMIC, or third-party packages exist. Use PowerShell and the repository's standard-library checks. Do not run install, uninstall, firewall, hosts, registry, ACL, or Task Scheduler mutations without explicit approval.
