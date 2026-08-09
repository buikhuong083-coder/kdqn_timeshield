---
name: context:root
description: "root context router — repo overview, architecture, stack, patterns, security model, routing to groups"
keywords: kdqn, security, parental, guard, watchdog, config, blocklist, hosts, firewall, install, uninstall, architecture, context
related: [context:planning, context:tests]
date: 09-08-26
---

# KDQN Security - All Context

Last updated: 2026-08-09

This file is the root context entrypoint for the repo.

Use it for two things:

1. quick routing to the right context pack or root file
2. broad architecture and repository understanding

Start here before loading deeper context files.

---

## How This File Works (the `all-*.md` Convention)

Every `process/context/` directory has one `all-*.md` entrypoint that acts as an attachable quick router for that domain. This root file (`all-context.md`) is the top-level router. Context groups each have their own `all-{group}.md` entrypoint.

**The pattern:**

```
process/context/
  all-context.md                      <-- THIS FILE: root router
  planning/
    all-planning.md                   <-- group router for planning
  tests/
    all-tests.md                      <-- group router for tests
```

**How agents use it:**

1. Agent reads `all-context.md` first (this file)
2. Finds the relevant context group from the routing tables below
3. Reads that group's `all-{group}.md` entrypoint
4. Only then loads the specific deep doc needed

This layered routing keeps context windows small. Never load the whole `process/context/` tree.

**What each `all-{group}.md` must contain:**

- Scope (what the group covers and does NOT cover)
- Read-when rules (when an agent should load this group)
- Quick procedures or decision rules
- Source paths (list of deeper docs in the group)
- Update triggers (when to refresh this group's content)
- Routing to deeper docs within the group

---

## Quick Start

For most substantial tasks:

1. read this file first
2. choose the smallest relevant root file or context group from the tables below
3. only then load deeper files

---

## Current Root Entry Points

<!-- The two tables below (Root Entry Points + Context Groups) are GENERATED from each
     context doc's frontmatter by `discover-context.mjs --emit-routing`. Do NOT hand-edit
     between the GENERATED markers — your edits will be overwritten on the next rebuild.
     To change a row, edit the owning doc's frontmatter (description / keywords) and re-emit.
     `--check-routing` fails lint if this block drifts from the frontmatter on disk. -->

<!-- GENERATED:routing -->
| File | Read when |
|---|---|
| `process/context/all-context.md` | any substantial planning, research, review, or implementation task |
| `process/context/planning/all-planning.md` | planning group entrypoint — plan-shape calibration, SIMPLE vs COMPLEX, example PRDs |
| `process/context/tests/all-tests.md` | tests group entrypoint — test runner status, verification commands, debugging quirks |

## Current Context Groups

| Group | Entry point | Scope |
|---|---|---|
| `planning/` | `process/context/planning/all-planning.md` | planning group entrypoint — plan-shape calibration, SIMPLE vs COMPLEX, example PRDs |
| `tests/` | `process/context/tests/all-tests.md` | tests group entrypoint — test runner status, verification commands, debugging quirks |
<!-- /GENERATED:routing -->

## Task Routing Table

| If the task involves... | Start with |
|---|---|
| architecture or stack questions | this file |
| testing or verification | `process/context/tests/all-tests.md` |
| creating a new plan | `process/context/planning/all-planning.md` |
| install / uninstall / Task Scheduler / ACL behavior | this file (`## Security & Install Model` below) |
| blocklist / hosts / firewall behavior | this file (`## Security & Install Model` + source in `lib/`) |

## Context Group Lifecycle

Context groups are durable knowledge domains, not feature folders.

Create a group when:

- a topic has 3+ durable docs
- a single doc exceeds roughly 800 lines with separable subtopics
- multiple agents repeatedly need only one slice of a large context file
- the topic maps to a stable operational domain (tests, infra, database, auth, UI, workflows, etc.)

Do not create a group when:

- the content is a temporary report
- the content is a plan or execution artifact
- the topic is feature-specific and belongs in `process/features/...`

Move or split one group at a time. Use `all-{group}.md` entrypoints. Run the `audit-context` skill after every context organization change.

## Naming Convention

There are no `README.md` files inside `process/context/`.

Canonical entrypoints use `all-*.md`:

- root: `process/context/all-context.md`
- group: `process/context/{group}/all-{group}.md`

Each `all-{group}.md` file should act as the attachable quick router for that domain:

- tell the agent what the group covers
- give quick procedures and decision rules
- route to smaller deeper files

## Context Update Protocol

When durable project knowledge changes:

1. update the smallest relevant context file
2. update this file if routing, ownership, naming, or groups changed
3. update the owning `all-{group}.md` entrypoint when a group exists
4. run `audit-context`

---

## Project Overview

**KDQN Security** is a Vietnamese-language parental control app for Windows. It lets a parent:

- Give the child a fixed allowance of screen time (in minutes). When time runs out the workstation is **locked** (`LockWorkStation`).
- **Block game apps** (Roblox, Minecraft, Steam, Valorant, ...) by process name and/or outbound firewall rule, and **block web games** by domain via the `hosts` file.
- **Prevent the child from disabling or tampering** with the app, resetting the timer, or changing the system clock.
- Show a small always-on-top countdown overlay in the corner.

**Threat model (settled with the user):** the child shares the parent's admin account but does **not** know the admin password, so the child cannot elevate through UAC. The design assumes "cannot elevate." A technically skilled admin (boot USB, reinstall Windows) cannot be stopped by any software — stated honestly to the user.

**Non-negotiable protection pillars (user-confirmed):**
1. Game blocking stays **always on**, even outside an active session.
2. Any unsigned/tampered config puts the app into **safe mode** (lock screen + block everything) until the admin resets via GUI.

## Repository Structure

```
kdqn_security/
  guard.py               -- main supervisor (elevated via Task Scheduler): countdown overlay,
                             game-kill loop, hosts enforcement, lock on deadline,
                             clock-drift detection, tamper -> safe mode
  guard_admin.py         -- admin GUI (tkinter, Vietnamese): login, set time, block lists,
                             logs, reinstall/uninstall
  watchdog.py            -- resurrects guard if it is killed (run every minute)
  install.py             -- one-time install: dirs+ACL, secret key, signed config, admin password,
                             Task Scheduler tasks, firewall rules, hosts block, shortcut
  install.bat            -- double-click entry that launches install.py elevated
  uninstall.py           -- removes tasks, firewall rules, hosts zone, data dir, shortcut
  lib/
    __init__.py
    common.py            -- fixed paths (C:\ProgramData\KDQN), logging, elevation check,
                             run_cmd() wrapper, relaunch_elevated()
    crypto.py            -- HMAC-SHA256 sign/verify, 32-byte secret key, PBKDF2 password hashing
    config.py            -- signed config read/write with temporary ACL grant + atomic replace
    blocklists.py        -- default blocked processes, web domains, game exe paths
    windows.py           -- LockWorkStation, tasklist/taskkill, wmic path lookup,
                             DisableTaskMgr registry policy
    hosts.py             -- web blocking via hosts file (KDQN-marked zone)
    firewall.py          -- outbound blocking via `netsh advfirewall` rules (KDQN- prefix)
  process/               -- agent harness (this system)
  README.md              -- user-facing manual (Vietnamese)
```

## Technology Stack

- **Language:** Python 3.8+ — **standard library only, zero pip dependencies** (deliberate: the child's/install machine only needs Python installed)
- **GUI:** tkinter (`guard_admin.py`, `guard.py` overlay) — bundled with Windows Python
- **No framework, no database, no web server**
- **OS:** Windows 10/11 only
- **Win32 API via ctypes:** `LockWorkStation`, `IsUserAnAdmin`, `ShellExecuteW` (UAC `runas`), registry via `winreg`
- **External commands via subprocess:** `tasklist`, `taskkill`, `netsh advfirewall`, `icacls`, `schtasks`, `wmic`, `cscript` (fallback shortcut)
- **Scheduling:** Windows Task Scheduler — `KDQN-Guard` (At Logon, `/RL HIGHEST`), `KDQN-Watchdog` (Startup + repeat every minute, `/RL HIGHEST`)
- **Crypto:** HMAC-SHA256 (config signature), PBKDF2-SHA256 120k iterations (admin password hash)
- **Deliberate non-choice:** no Windows Service (session 0 cannot show the overlay or lock the interactive desktop)

## Security & Install Model

**Data location (fixed):** `C:\ProgramData\KDQN\`
- `config.json` — time session + blocklists, **HMAC-signed**
- `secret.key` — 32-byte signing key
- `admin.hash` — PBKDF2 password hash (`salt$digest`)
- `logs\kdqn-YYYYMMDD.log` — daily logs

**Two-layer write protection:**
1. **ACL** (`icacls`): `SYSTEM` full, `Administrators` read-only. The child (same admin account, non-elevated) cannot write. The GUI temporarily grants write (`open_write()`), writes atomically (`tempfile.mkstemp` + `os.replace`), then restores ACL (`close_write()`).
2. **HMAC signature:** even if someone writes the file, `config.load_validated()` re-verifies the signature every read. Mismatch → safe mode.

**Tamper / clock-change defenses in `guard.py` `_enforce()`:**
- Config fails validation → log warning + `lock_workstation()` (safe mode)
- `time.time()` vs `time.monotonic()` drift > 2s between checks → log + lock (clock rollback)

**Known security limits (be honest):**
- `secret.key` sits next to the config and is readable by Administrators — HMAC detects modification but cannot stop someone with write access; the ACL is what blocks writes. This matches the agreed threat model.
- Process-name blocking (`taskkill /IM`) is trivially bypassed by renaming the game exe. **Firewall path rules (`lib/firewall.py`) are the stronger layer** — prefer path-based rules over name matching for anything that matters.
- `hosts` only blocks plain DNS. The child could switch to a custom DNS or use DoH / direct IP to bypass. Guard re-enforces the hosts zone on startup and every 60s.

## Key Patterns and Conventions

**Language:** all user-facing text (GUI, messages, log lines, comments) is **Vietnamese**. README and this context are bilingual; code is Vietnamese-first.

**Stdlib-only constraint (hard rule):** never add a pip dependency. All system interaction goes through Windows built-ins + `subprocess`. Exception already in code: `pywin32`/`pythoncom` used only opportunistically in `install.py` shortcut creation, with a `cscript` VBS fallback.

**Command wrapper:** `common.run_cmd(args, timeout=30, capture=True)` returns `(returncode, stdout, stderr)`, never raises (`FileNotFoundError` → `(127, "", ...)`, `TimeoutExpired` → `(124, "", ...)`). Always go through this for external commands.

**`lib` imports:** every entry script does `sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))` before `import lib.*` so scripts run from any CWD.

**Elevation:** entry points are elevated-only. `install.py`/`uninstall.py` call `ShellExecuteW(..., "runas", ...)` then `sys.exit(0)`; the elevated copy does the real work. `guard_admin.py` uses `common.relaunch_elevated()`. `guard.py` runs but degrades gracefully when not elevated (no hosts writes / weak lock) and logs a one-time warning — watchdog still works.

**Safe-mode philosophy:** any unexpected state (bad signature, missing config, clock jump) → lock the machine rather than continue degraded. Never silently relax enforcement.

**Error handling:** defensive `try/except` at function boundaries; functions return `(ok, message)` tuples or `None` on failure rather than raising. Log via `common.log(msg, tag=...)` (stderr + daily file).

**Atomic writes:** config and hosts are written via temp file + `os.replace` to avoid torn files.

**State-change logging:** `guard.py` uses `_last` dict + `_state_changed()` to log transitions only once.

## Environment and Configuration

No `.env` files, no external services, no API keys.

Fixed paths in `lib/common.py` (authoritative):
- `BASE_DIR` = `%PROGRAMDATA%\KDQN`
- `CONFIG_PATH` = `...\config.json`, `SECRET_PATH` = `...\secret.key`, `PASSWORD_PATH` = `...\admin.hash`, `LOG_DIR` = `...\logs`
- `PROJECT_DIR` = repo root; `GUARD_SCRIPT`/`WATCHDOG_SCRIPT`/`ADMIN_SCRIPT` point back into the repo

Constants:
- Task names: `KDQN-Guard`, `KDQN-Watchdog`
- Firewall rule prefix: `KDQN-`
- Hosts markers: `# === KDQN SECURITY BLOCKLIST START/END ===`
- Guard loop interval: `LOOP_SECONDS = 2`; hosts re-check: every 60s

## Known Pain Points (warn agents)

- **Install reports success without verifying** (user-reported bug, open): `install.py` prints "Cài đặt hoàn tất" unconditionally. It does not verify that `pythonw.exe` exists, that the tasks were actually created, or that config validates after write. This is the #1 candidate fix (see `process/general-plans` / feature backlog).
- **Silent `pythonw` fallback:** `install.py:_pythonw()` falls back to `python.exe` when `pythonw.exe` is missing — guard then runs in a visible console window the child can see and close (closing the console can kill guard). Should fail loudly instead.
- **No automated tests.** Only `crypto.py:_selftest()` exists. Scripts run manually on a real machine. Do not run `netsh`/`icacls`/`schtasks`/`hosts` mutations in tests against the real machine without an explicit isolated/dry-run path.
- **Not a git repository.** No version control, no commit history.
- **User priority:** make the core functionality actually work first. Test/CI/hard conventions are deferred — only add when a real need arises. Respect the "no pip dependency" rule above all.

## Scan Metadata

- Generated: 2026-08-09
- HEAD: N/A (not a git repository)
- Mode: fresh (Flow A)
- Package manager: none (Python stdlib)
