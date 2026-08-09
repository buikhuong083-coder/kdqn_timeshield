---
name: context:tests
description: "tests group entrypoint — test runner status, verification commands, debugging quirks"
keywords: tests, testing, verification, self-test, pytest, unittest, run commands, debugging
related: [context:root]
date: 09-08-26
---

# KDQN Security - All Tests

Last updated: 2026-08-09

Attach this file first when the task involves testing, verification, or test debugging.

This is the fast operator guide for the testing surface:

- which runner to use
- what command to start with
- how to quickly debug common failures
- which deeper file to read next

Do not load the whole `process/context/tests/` folder by default. Start here, then drill down.

---

## How This File Works

This is the `all-tests.md` entrypoint for the `tests/` context group. It follows the `all-*.md` routing convention:

1. Agents read `all-context.md` first and get routed here for testing tasks
2. This file gives quick decision rules and commands
3. For deeper details, agents follow the routing table below to specific docs

As the project grows, add deeper docs to this group (e.g., `debugging-and-pitfalls.md`) and add routing entries below. This file stays the fast-start entrypoint.

---

## What This Covers

- test runner status
- quick commands
- what must NOT be run against a real machine
- current testing gaps worth remembering

## Read This When

Use this file when you need to:

- verify a change after implementation
- decide whether a change needs a test at all
- debug a runtime failure (config, hosts, install)

## Quick Routing

(No deeper test docs yet. Add routing entries here as they are created.)

## Quick Decision Guide

### Current state: no automated test runner

The project has **no test runner, no pytest, no CI**. `crypto.py` has a `_selftest()` block run via `python lib/crypto.py` (asserts sign/verify + tamper detection + password hashing) — that is the only in-repo self-check today.

The user's explicit priority is: **make the core functionality work first**; automated tests and conventions are deferred until a real need appears. Do not introduce a test framework unprompted.

### Manual verification is the norm

Changes are verified by running scripts on a real Windows machine, elevated, and reading `C:\ProgramData\KDQN\logs\kdqn-YYYYMMDD.log`.

## Commands

| Purpose | Command | Notes |
|---|---|---|
| crypto self-test | `python lib/crypto.py` | prints `crypto self-test: OK`; pure logic, safe |
| hosts dry-run (no write) | `python lib/hosts.py --dry-run` | prints `HOSTS:` path, current blocks, and whether a write would be needed — **no mutation** |
| hosts read-only | `python lib/hosts.py` | prints `current:` blocked domains |
| run guard in foreground | `python guard.py` (elevated) | interactive overlay; Ctrl-C to stop; watch the log |
| watch the log | `type C:\ProgramData\KDQN\logs\kdqn-%date:~-4,4%%date:~-10,2%%date:~-7,2%.log` | or open `logs\` in the GUI "📋 Nhật ký" tab |

## Debugging Quick Reference

- **Install reported "success" but nothing runs** → known open bug: `install.py` does not verify its own output. Check the log, confirm `pythonw.exe` exists (install falls back silently to `python.exe` otherwise, showing a console window), and confirm the `KDQN-Guard` task exists (`schtasks /query /tn KDQN-Guard`).
- **Guard not blocking games** → confirm it runs elevated; process-name blocking is weak anyway (rename bypasses it). Prefer firewall path rules.
- **Web blocking not working** → check `C:\Windows\System32\drivers\etc\hosts` for the `# === KDQN SECURITY BLOCKLIST START/END ===` zone; the child may be using DNS-over-HTTPS or a custom DNS, which `hosts` cannot block.
- **Suspected tamper/clock-change lockouts** → the log shows `CẢNH BÁO: config sai chữ ký...` (safe mode) or `CẢNH BÁO: đồng hồ hệ thống bị đổi` (drift).

## Known Gaps

- No unit tests for pure logic (config sign/verify round-trip, hosts zone parse, blocklist merge, password hash format).
- No `--check` mode in `install.py` (proposed: verify environment before/after install so it cannot falsely report "complete").
- No simulation/abstraction over `tasklist`/`netsh`/`icacls`/`schtasks`, so no safe automated test harness for the command layer yet.
- **Never** run install/uninstall/firewall/hosts mutations against a real machine as a test without an explicit isolated path and the user's awareness.
