---
name: context:root
description: "root context router — repo overview, architecture, stack, patterns, security model, routing to groups"
keywords: kdqn, timeshield, parental, guard, config, blocklist, hosts, firewall, install, uninstall, architecture, context, compute_enforcement, selftest, brand, english
related: [context:planning, context:tests]
date: 12-08-26
---

# KDQN TimeShield - All Context

Last updated: 2026-09-15

This file is the root context entrypoint for the repo.

Use it for two things:

1. quick routing to the right context pack or root file
2. broad architecture and repository understanding

Start here before loading deeper context files.

## Current Project Status (2026-09-15)

- The current implementation uses one protected SYSTEM Task Scheduler task named `KDQN-TimeShield-Guard` plus a separate interactive countdown overlay.
- Countdown overlay show/hide is implemented; the overlay polls signed state every 500 ms, so checkbox changes do not restart the process or cause UI lag.
- Recovery accepts the current TimeShield password once when both current and legacy layouts are present, then cleans both layouts. Legacy-only recovery still requires the legacy password.
- Approved-workstation acceptance passed: elevated Setup recovery removed both layouts, reinstall completed, and elevated `KDQN-TimeShield-Installer.exe --check` returned `All required checks: OK`.
- `packaging\build.ps1 -Clean` completed with PyInstaller 6.22.2 and Inno Setup 6.7.3. Setup 1.0.13 SHA-256: `A8CD74EAA0854E8F65EA99D8620926BD62D3C546AA65199E26C482B07CCFB17D`.
- Git integration is complete through merge commit `fd1d7dd`; `main` and `origin/main` are synchronized.
- Verification: guard self-test, crypto self-test, AST/import smoke, temporary-prefix compilation, frozen Guard self-test, targeted lifecycle tests, and packaging build passed. The full suite reached 169 tests with six restricted-shell failures involving protected live-install PID/`guard.stop` access; do not report that run as a clean full pass.
- The only release gate still pending is clean-VM install/uninstall/reboot evidence. Do not treat approved-workstation acceptance as clean-VM validation.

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

## Workflow Boundary

Superpowers is the official workflow owner for agent work in this repository. This context tree is project knowledge only; it does not define a mandatory response protocol, hook, bootstrap guard, mode lock, statusline, stop validator, or orchestrator. Process plans and reports are durable records, not runtime instructions. RIPER references in historical documents are legacy and opt-in only.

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

<!-- Keep these routing tables synchronized with the context entrypoints. This block is
     documentation only; no runtime hook or removed harness tool consumes it. -->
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

Move or split one group at a time. Use `all-{group}.md` entrypoints and keep the routing tables synchronized manually. Do not rely on removed harness-specific context-audit tooling.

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
4. perform a focused manual consistency check; no removed harness audit command is required

---

## Project Overview

**KDQN TimeShield** (formerly KDQN Security) is an English-language parental control app for Windows. It lets a parent:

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
   guard.py               -- persistent SYSTEM guard: process/firewall/hosts blocking,
                              timer expiry locking, clock-drift detection, tamper -> safe mode,
                              reconciliation, --selftest
   guard_admin.py         -- elevated Tkinter admin GUI: login, set time, block lists,
                              diagnostics, logs, uninstall
   timer_overlay.py       -- interactive user-session countdown overlay
   install.py             -- one-time install: dirs+ACL, secret key, signed config,
                              admin password, Task Scheduler task, firewall rules, hosts block, shortcut
   install.bat            -- double-click entry that launches install.py elevated
   uninstall.py           -- stops/removes task and managed processes, firewall rules, hosts zone,
                              data dir, shortcut

  uninstall.bat          -- double-click entry that launches uninstall.py elevated
  lib/
    __init__.py
    common.py            -- fixed paths (C:\ProgramData\KDQN-TimeShield), logging, elevation check,
                             run_cmd() wrapper, relaunch_elevated()
    crypto.py            -- HMAC-SHA256 sign/verify, 32-byte secret key, PBKDF2 password hashing
    config.py            -- signed config read/write with temporary ACL grant + atomic replace
    blocklists.py        -- default blocked processes, web domains, game exe paths
     windows.py           -- LockWorkStation, process identity/termination, mutexes,
                              registry policies, overlay autostart, runtime adapters
     tasks.py             -- current SYSTEM Task Scheduler task XML/create/query/run/stop/delete

    hosts.py             -- web blocking via hosts file (KDQN-TimeShield-marked zone)
    firewall.py          -- outbound blocking via `netsh advfirewall` rules (KDQN-TimeShield- prefix)
    network.py           -- network policy detection and enforcement
    verify.py            -- install verification (preflight checks, shortcut verification)
  .opencode/             -- optional OpenCode project skills and specialist subagents
  process/               -- durable project context, plans, and verification artifacts
  README.md              -- user-facing manual (English)
```

**Current runtime model:** the guard is persistent and launched by one protected SYSTEM Task Scheduler task. The GUI edits signed state but does not own the guard process. `timer_overlay.py` is a separate interactive user-session process. Legacy task/process cleanup for former `KDQN-Guard` and `KDQN-Watchdog` installations remains only in uninstall/recovery paths.

## Technology Stack

- **Language:** Python 3.8+ — **standard library only, zero pip dependencies** (deliberate: the child's/install machine only needs Python installed)
- **GUI:** tkinter (`guard_admin.py`, `guard.py` overlay) — bundled with Windows Python
- **No framework, no database, no web server**
- **OS:** Windows 10/11 only
- **Win32 API via ctypes:** `LockWorkStation`, `IsUserAnAdmin`, `ShellExecuteW` (UAC `runas`), registry via `winreg`
- **External commands via subprocess:** `tasklist`, `taskkill`, `netsh advfirewall`, `icacls`, `schtasks`, PowerShell/CIM fallback, `cscript` (fallback shortcut)
- **Scheduling:** one current Windows Task Scheduler task `KDQN-TimeShield-Guard`, running as SYSTEM at logon with restart-on-failure settings; legacy task names are cleanup-only
- **Crypto:** HMAC-SHA256 (config signature), PBKDF2-SHA256 120k iterations (admin password hash)
- **Deliberate non-choice:** no Windows Service (session 0 cannot show the overlay or lock the interactive desktop)

## Security & Install Model

**Data location (fixed):** `C:\ProgramData\KDQN-TimeShield\`
- `config.json` — time session + blocklists, **HMAC-signed**
- `secret.key` — 32-byte signing key
- `admin.hash` — PBKDF2 password hash (`salt$digest`)
- `logs\kdqntimeshield-YYYYMMDD.log` — daily logs

**Two-layer write protection:**
1. **ACL** (`icacls`): `SYSTEM` full, ordinary Administrators read-only with `WRITE_DAC` reserved for elevated GUI maintenance. The child (same admin account, non-elevated) cannot write. The GUI temporarily grants write (`open_write()`), writes atomically (`tempfile.mkstemp` + `os.replace`), then restores ACL (`close_write()`). Guard state replacement reapplies the ACL maintenance right so expiry does not strand the GUI.
2. **HMAC signature:** even if someone writes the file, `config.load_validated()` re-verifies the signature every read. Mismatch → safe mode.

**Tamper / clock-change defenses in `guard.py` `_enforce()`:**
- Config fails validation → log warning + `lock_workstation()` (safe mode)
- `time.time()` vs `time.monotonic()` drift below -30s between checks → log + lock (clock rollback); forward jumps and normal sleep/wake drift are not treated as child-favorable rollback

**Known security limits (be honest):**
- `secret.key` sits next to the config and is readable by Administrators — HMAC detects modification but cannot stop someone with write access; the ACL is what blocks writes. This matches the agreed threat model.
- Process-name blocking (`taskkill /IM`) is trivially bypassed by renaming the game exe. **Firewall path rules (`lib/firewall.py`) are the stronger layer** — prefer path-based rules over name matching for anything that matters.
- `hosts` only blocks plain DNS. The child could switch to a custom DNS or use DoH / direct IP to bypass. Guard re-enforces the hosts zone on startup and every 60s.
- The persistent guard task restarts the guard after eligible failures, but a disabled task, unavailable executable, or denied Windows boundary can still leave an enforcement channel degraded; diagnostics and logs must report that state.

**Legacy task names** (`KDQN-Guard`, `KDQN-Watchdog`) appear ONLY in cleanup paths:
- `lib/verify.py:105` `_LEGACY_TASKS` — skip preflight for old installs
- `install.py:363`, `uninstall.py:45` `schtasks /Delete` loops — clean old machines
These are NOT part of the new system. Do not change them.

## Key Patterns and Conventions

**Language:** all user-facing text (GUI, messages, log lines, comments) is **English**. The codebase was translated from Vietnamese as part of the timeshield-release rebrand (2026-08).

**Stdlib-only constraint (hard rule):** never add a pip dependency. All system interaction goes through Windows built-ins + `subprocess`. Exception already in code: `pywin32`/`pythoncom` used only opportunistically in `install.py` shortcut creation, with a `cscript` VBS fallback.

**Command wrapper:** `common.run_cmd(args, timeout=30, capture=True)` returns `(returncode, stdout, stderr)`, never raises (`FileNotFoundError` → `(127, "", ...)`, `TimeoutExpired` → `(124, "", ...)`). Always go through this for external commands.

**`lib` imports:** every entry script does `sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))` before `import lib.*` so scripts run from any CWD.

**Elevation:** entry points are elevated-only. `install.py`/`uninstall.py` call `ShellExecuteW(..., "runas", ...)` then `sys.exit(0)`; the elevated copy does the real work. `guard_admin.py` uses `common.relaunch_elevated()`. `guard.py` runs but degrades gracefully when not elevated (no hosts writes / weak lock) and logs a one-time warning.

**Safe-mode philosophy:** any unexpected state (bad signature, missing config, clock jump) → lock the machine rather than continue degraded. Never silently relax enforcement.

**Error handling:** defensive `try/except` at function boundaries; functions return `(ok, message)` tuples or `None` on failure rather than raising. Log via `common.log(msg, tag=...)` (stderr + daily file).

**Atomic writes:** config and hosts are written via temp file + `os.replace` to avoid torn files.

**State-change logging:** `guard.py` uses `_last` dict + `_state_changed()` to log transitions only once.

**Testing contract:** `compute_enforcement`, timer/persistence policy helpers, blocklist/hosts adapters, scheduler XML, recovery, and GUI lifecycle paths are covered by pure or mocked `unittest` tests under `tests/`. Run `python guard.py --selftest` for the guard's pure smoke suite, `python -c "import lib.crypto as c; c._selftest()"` for crypto, and `python -m unittest discover -s tests -p "test_*.py" -v` for the repository suite. Tests must not mutate real hosts, firewall, registry, ACL, Task Scheduler, or workstation lock state.

## Environment and Configuration

No `.env` files, no external services, no API keys.

Fixed paths in `lib/common.py` (authoritative):
- `BASE_DIR` = `%PROGRAMDATA%\KDQN-TimeShield`
- `CONFIG_PATH` = `...\config.json`, `SECRET_PATH` = `...\secret.key`, `PASSWORD_PATH` = `...\admin.hash`, `LOG_DIR` = `...\logs`
- `PROJECT_DIR` = repo root; `GUARD_SCRIPT`/`ADMIN_SCRIPT` point back into the repo
- `WATCHDOG_SCRIPT` is not defined; legacy watchdog cleanup is process/task-name based only

Constants:
- Task names (legacy cleanup only): `KDQN-Guard`, `KDQN-Watchdog` — used only in `_LEGACY_TASKS` and `schtasks /Delete` cleanup loops
- Task name (current): `KDQN-TimeShield-Guard` (At Logon, SYSTEM, restart-on-failure)
- Firewall rule prefix: `KDQN-TimeShield-`
- Hosts markers: `# === KDQN TIMESHIELD BLOCKLIST START/END ===`
- Guard loop interval: `LOOP_SECONDS = 2`; hosts re-check: every 60s
- Log tag: `KDQN-TS`
- Log filename: `kdqntimeshield-YYYYMMDD.log`
- Window class: `KDQN-TimeShield`
- Shortcut: `KDQN TimeShield.lnk`
- Display name: "KDQN TimeShield" (GUI title, login header, install/uninstall messages)

## Known Pain Points (warn agents)

- **Clean-VM acceptance remains required:** source selftests, mocked unit tests, and a successful PyInstaller/Inno build do not prove UAC, SYSTEM Task Scheduler launch, reboot persistence, interactive overlay behavior, or full uninstall cleanup.
- **Windows boundary failures must be visible:** a disabled/missing task, denied hosts/firewall/registry/ACL operation, or unavailable packaged payload can degrade one enforcement channel even while other channels work. Preserve diagnostics and fail-closed behavior.
- **Process-name blocking remains weak:** renaming an executable can bypass `taskkill /IM`; configured path-based firewall rules are stronger and should be preferred.
- **Do not mutate real machine state in automated tests:** use the existing unittest mocks/temp files and reserve elevated hosts/firewall/registry/ACL/Task Scheduler tests for an explicitly approved isolated machine or VM.
- **User priority:** core functionality and reliable enforcement come before workflow/tooling complexity. Respect the standard-library runtime constraint and keep release claims evidence-based.

## Scan Metadata

- Generated: 2026-08-09
- Last updated: 2026-08-12 (timeshield-release rebrand: KDQN Security → KDQN TimeShield, Vietnamese → English, watchdog deleted, brand constants updated)
- HEAD: main (401d65a)
- Mode: delta
- Package manager: none (Python stdlib)
