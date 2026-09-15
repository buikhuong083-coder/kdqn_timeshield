---
name: context:tests
description: "tests group entrypoint — Python unittest suite, guard selftests, packaging verification, and safe Windows manual boundaries"
keywords: tests, testing, verification, self-test, selftest, unittest, guard lifecycle, hosts, firewall, Task Scheduler, packaging, build
related: []
date: 15-09-26
---

# KDQN TimeShield - All Tests

Attach this file after `process/context/all-context.md` when the task involves testing, verification, or test debugging.

## Current verification status (2026-09-15)

- `python guard.py --selftest`: PASS.
- `python -c "import lib.crypto as c; c._selftest()"`: PASS.
- AST/import smoke and temporary-prefix `py_compile`: PASS.
- `packaging\build.ps1 -Clean`: PASS; PyInstaller 6.22.2 and Inno Setup 6.7.3 produced the six-executable package.
- Frozen Guard `--selftest`: PASS; non-elevated Recovery startup correctly refused with an administrator-rights error.
- Full repository suite: 169 tests, six failures caused by the restricted shell's inability to inspect protected live-install processes and `guard.stop`; this is an environment limitation, not evidence of a clean pass.
- Approved-workstation recovery/reinstall and elevated frozen installer `--check`: PASS. Clean-VM acceptance remains pending.

## Current verification layers

1. Pure guard smoke suite: `python guard.py --selftest`
2. Crypto smoke suite: `python -c "import lib.crypto as c; c._selftest()"`
3. Repository unit/lifecycle suite: `python -m unittest discover -s tests -p "test_*.py" -v`
4. AST/import smoke checks for touched modules
5. Packaging build: `packaging\build.ps1 -Clean` only when PyInstaller and Inno Setup are installed and a build is requested
6. Manual elevated Windows/clean-VM acceptance for installer, persistent Task Scheduler guard, overlay, timer expiry, blocking, reset/pause, reboot, and uninstall

## What tests may not mutate

Automated tests must not mutate the real hosts file, firewall rules, registry, ACLs, Task Scheduler, ProgramData, or workstation lock state. Existing tests mock Windows adapters or use temporary files. Manual mutation tests require explicit user approval and an isolated machine/VM.

## Useful commands

| Purpose | Command | Safety |
|---|---|---|
| guard pure smoke | `python guard.py --selftest` | no machine mutation |
| crypto smoke | `python -c "import lib.crypto as c; c._selftest()"` | no machine mutation |
| full repository suite | `python -m unittest discover -s tests -p "test_*.py" -v` | mocked/temp state; inspect tests before running |
| hosts read-only | `python lib/hosts.py --dry-run` | no hosts write |
| installation diagnostics | `python install.py --check` | may require elevation for source mode; read-only intent |
| packaging build | `packaging\build.ps1 -Clean` | creates local build output; requires build tools and explicit request |

## Manual acceptance boundary

A passing Python suite proves logic and mocked adapter behavior only. It does not prove UAC, SYSTEM Task Scheduler launch, interactive overlay behavior, hosts/firewall permissions, reboot persistence, or clean uninstall. Record those separately from a clean Windows 10/11 VM or an explicitly approved test machine.

## Known gaps

- No CI runtime acceptance on a clean Windows VM is implied by local unit tests.
- External command output and Windows policy behavior are covered primarily through mocks and contract tests.
- A successful PyInstaller/Inno build is not equivalent to an installed, rebooted, working parental-control system.
