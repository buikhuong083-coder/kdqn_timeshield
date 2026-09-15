---
name: repo-context
description: Load KDQN TimeShield architecture, threat model, paths, and project conventions before substantial work.
compatibility: opencode
metadata:
  scope: repository
  stack: python-windows-stdlib
---

Read `process/context/all-context.md` before substantial work. Route testing work to `process/context/tests/all-tests.md` and planning work to `process/context/planning/all-planning.md`.

Project constraints:
- Windows 10/11 and Python 3.8+.
- Runtime code uses the Python standard library only.
- The application controls screen time, game processes, firewall rules, hosts blocking, ACLs, signed configuration, and an elevated Tkinter admin GUI.
- The child is assumed not to know the admin/UAC password. Do not claim protection against an administrator who can boot external media or reinstall Windows.
- Avoid mutating hosts, firewall, registry, ACLs, Task Scheduler, or ProgramData during tests unless the user explicitly approves an isolated test.
- Preserve English user-facing text and existing source conventions.
- Keep source installation and packaged PyInstaller/Inno Setup installation behavior compatible.
