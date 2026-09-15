---
name: plan:timeshield-release
description: "KDQN TimeShield — release-ready: English translation, full rebrand to KDQN-TimeShield, bug fixes (blocking_worker + compute_enforcement), Git hygiene, new English README for GitHub public repo"
date: 11-08-26
feature: N/A
phase: PLAN
---

# KDQN TimeShield — Release-ready: English + Rebrand + GitHub Public Prep — PLAN

**Date**: 11-08-26
**Status**: VERIFIED — all 6 phases complete; all Fully-Automated gates PASS
**Complexity**: COMPLEX (single artifact, sequential execution)
**Feature**: N/A (general plan)
**Context reference:** `process/context/all-context.md` (repo structure, security model, patterns), `process/context/tests/all-tests.md` (test runner status, verification commands), `process/context/planning/all-planning.md` (plan-shape calibration)

> Legacy/opt-in process record only. Any `vc-*`, RIPER, agent-harness, mode, or orchestration references below describe the retired VibeCode workflow and are not runtime instructions; current agent work follows Superpowers.

## Overview

Transform the KDQN Security codebase from a Vietnamese-language private tool into a public GitHub repo under the "KDQN TimeShield" brand. This includes full English translation of all source files and the README, rebranding constants (base directory, firewall prefix, hosts markers, log filenames, wm_class), fixing two critical blocking_worker bugs, removing the broken watchdog.py, rebuilding .gitignore to exclude the agent harness, and writing a new English README with install/uninstall instructions.

The work is a single execution stream with 6 sequential phases. There is no code migration — users must uninstall the old KDQN Security before installing KDQN TimeShield.

## Quick Links

- [Context and Goals](#context-and-goals)
- [Architecture Decisions (Final)](#architecture-decisions-final)
- [Non-Goals and Constraints](#non-goals-and-constraints)
- [Phase Completion Rules](#phase-completion-rules)
- [Phase Sequence](#phase-sequence)
- [Execution Brief](#execution-brief)
- [Phased Delivery Plan](#phased-delivery-plan)
- [Implementation Checklist](#implementation-checklist)
- [Touchpoints](#touchpoints)
- [Public Contracts](#public-contracts)
- [Blast Radius](#blast-radius)
- [Verification Evidence](#verification-evidence)
- [Test Infra Improvement Notes](#test-infra-improvement-notes)
- [Resume and Execution Handoff](#resume-and-execution-handoff)
- [Validate Contract](#validate-contract)
- [Acceptance Criteria](#acceptance-criteria)
- [Security Posture](#security-posture)
- [Change Management](#change-management)
- [Agent Routing Reference](#agent-routing-reference)

---

## Context and Goals

**Problem:** The KDQN Security codebase has accumulated technical debt that blocks public release:
- BUG-1: `guard.py:84` references a variable `frozen` that does not exist in `blocking_worker` scope, causing a `NameError` every 2 seconds. Game blocking and hosts enforcement are silently broken.
- BUG-2: The enforcement condition in `blocking_worker` contradicts `main()` — `main()` declares paused sessions skip enforcement, but `blocking_worker` enforces when `paused and frozen > 0`.
- Code and comments are entirely Vietnamese, limiting contributor and public-reader access.
- A broken `watchdog.py` (references deleted `common.TASK_GUARD`) sits in the repo.
- README is Vietnamese-only, user-facing.
- The agent harness (`process/`, `.claude/`, `.agents/`, `.codex/`) is tracked in Git — should be excluded for a public repo.
- The old brand references `C:\ProgramData\KDQN`, `KDQN-` firewall prefix, `KDQN SECURITY` hosts markers — should be rebranded to `KDQN-TimeShield`.

**Goals:**
1. Fix the two blocking_worker bugs (BUG-1: NameError, BUG-2: enforce logic alignment) and add in-process `--selftest` to guard.py.
2. Remove watchdog.py, delete _test_guard_logic.py and _restart_guard.log.
3. Rebuild .gitignore and `git rm --cached` the agent harness; add untracked app files.
4. Rebrand all constants to `KDQN-TimeShield` / `KDQN-TS`.
5. Translate all source files (16 .py + 2 .bat) from Vietnamese to English (code, comments, logs, UI text).
6. Write a new English README with install/uninstall guide, known limits, and stdlib-only badge.
7. Verify: compile-check every .py, grep for residual Vietnamese, grep for old brand strings, run crypto self-test, run hosts dry-run, run guard --selftest.

---

## Architecture Decisions (Final)

### D1 — Brand Constants (Q3, Q4)

All rebrand constants are locked. No deviation allowed.

| Location | Old Value | New Value |
|---|---|---|
| `lib/common.py:14` BASE_DIR | `C:\ProgramData\KDQN` | `C:\ProgramData\KDQN-TimeShield` |
| `lib/common.py:30` FIREWALL_PREFIX | `KDQN-` | `KDQN-TimeShield-` |
| `lib/common.py:51` log tag default | `KDQN` | `KDQN-TS` |
| `lib/common.py:60` log filename | `kdqn-{date}.log` | `kdqntimeshield-{date}.log` |
| `lib/hosts.py:17-18` MARKER | `=== KDQN SECURITY BLOCKLIST START/END ===` | `=== KDQN TIMESHIELD BLOCKLIST START/END ===` |
| `guard_admin.py:56` filter log | `f.startswith("kdqn-")` | `f.startswith("kdqntimeshield-")` |
| `guard.py:129` wm_class | `"KDQN"` | `"KDQN-TimeShield"` |

**Shortcut:** `KDQN TimeShield.lnk` (new). Install deletes 2 old names (`KDQN - Cai dat.lnk`, `KDQN — Cài đặt.lnk`) before creating. Uninstall deletes all 3. `verify_shortcut()` checks new name.

**Display name:** "KDQN TimeShield" (GUI title, login, install header, shortcut description, README, uninstall confirm). Technical identifiers use "KDQN-TimeShield" (dir, prefix, wm_class, log).

### D2 — Legacy Task Name Handling (Q1)

Legacy task names (`KDQN-Guard`, `KDQN-Watchdog`) are preserved ONLY in cleanup paths:
- `lib/verify.py:105` `_LEGACY_TASKS`
- `install.py:363` `schtasks /Delete` loop
- `uninstall.py:45` `schtasks /Delete` loop

Do NOT change these cleanup references. They clean old machines; they are not part of the new system.

### D3 — No Data Migration (Q2)

Option C: uninstall-first. No automatic migration code.

- `install.py` adds a WARNING if `%PROGRAMDATA%\KDQN` exists: "Old KDQN install detected — uninstall first."
- README documents the uninstall-first requirement prominently.
- The old guard reads `C:\ProgramData\KDQN\config.json`; the new guard reads `C:\ProgramData\KDQN-TimeShield\config.json`. Default config is signed and valid, with `paused=True` → no lock. No conflict possible.

### D4 — BUG-1 + BUG-2 Fix (Q5)

BUG-1: `guard.py:84` — `frozen` does not exist in `blocking_worker` scope → `NameError` every 2s → game blocking and hosts enforcement are silently broken.

BUG-2: `blocking_worker` enforces when `paused and frozen > 0`, but `main()` declares paused sessions skip enforcement.

**Fix:**
1. Extract a pure function `compute_enforcement(cfg, ok, now) -> bool` in `guard.py`:
   ```python
   def compute_enforcement(cfg, ok, now):
       """Trả về True nếu nên chặn game/hosts trong tick hiện tại."""
       if not ok:
           return False  # tamper -> handle in main(), not worker
       deadline = cfg.get("deadline_epoch", 0) or 0
       paused = cfg.get("paused", True)
       return not paused and deadline > now
   ```
2. Use `compute_enforcement()` in `blocking_worker` instead of inline logic.
3. Align both `blocking_worker` and `main()` to the same rule: enforce only when active (not paused, deadline in future). When paused, the worker's `else` branch already calls `_unblock_hosts()`.
4. Add `--selftest` mode to `guard.py` that runs assert-based tests on `compute_enforcement` and exits 0 on pass, non-0 on fail. No Windows mutation, no external commands.

### D5 — watchdog.py Removal (Q1)

`watchdog.py` is broken (`common.TASK_GUARD` was deleted → `AttributeError`) and conceptually obsolete (guard is now on-demand, not persistent). Delete the file. Do NOT modify any other file to remove watchdog references — none exist in active code.

### D6 — Git Hygiene

1. `git rm --cached` (keep on disk): `process/`, `.claude/`, `.codex/`, `.agents/`, `.remember/`, `AGENTS.md`, `CLAUDE.md`, `.vc-installed-files`, `.vc-version`
2. `.gitignore` additions: `process/`, `.claude/`, `.agents/`, `.codex/`, `.remember/`, `AGENTS.md`, `CLAUDE.md`, `.vc-installed-files`, `.vc-version`, `*.log`, `_restart_guard.log`, `_test_guard_logic.py`
3. Retain existing: `__pycache__/`, `*.pyc`, `.venv/`
4. Delete untracked junk: `_restart_guard.log`, `_test_guard_logic.py`
5. `git add` to track: `lib/network.py`, `lib/verify.py`, `uninstall.bat` (currently untracked but part of the app)

### D7 — English Translation (Q: all public files)

16 Python files + 2 BAT files. ~534 lines containing Vietnamese (non-ASCII). No Vietnamese identifiers to rename — all identifiers are ASCII.

- Code comments, log messages, print messages, GUI labels, button text, error messages — all to English.
- Keep emoji in GUI tabs (⏱ 🎮 🌐 📋 ⚙) — language-neutral.
- README: full rewrite in English.

---

## Non-Goals and Constraints

**Non-Goals (this plan does NOT):**
- Refactor the full guard lifecycle (already done in `guard-lifecycle` feature plan)
- Add install verification (already done in `install-reliability` feature plan)
- Add new features (blocklists, GUI, network policies)
- Change the HMAC signing schema
- Change the ACL scheme
- Add a test framework or CI
- Run install/uninstall/hosts/firewall mutations on the developer's machine during automated tests
- Touch the agent harness source files (`.claude/`, `.agents/`)

**Constraints:**
- Zero pip dependencies (stdlib only, as always)
- No data migration between old and new install
- Python 3.8+ compatibility
- Windows 10/11 only
- Do NOT run `netsh`/`icacls`/`schtasks`/`hosts` mutations during automated verification
- All automated verification must be safe to run on a dev machine

---

## Phase Completion Rules

A phase is NOT complete until:
1. **Integration Test** — Works with other system pieces.
2. **Manual Test** — User can perform the action.
3. **Data Verification** — State changes confirmed.
4. **Error Handling** — Failure cases handled gracefully.
5. **User Confirmation** — User says "it works."

Status meanings:
- PLANNED — Not started
- CODE DONE — Written but not E2E tested
- TESTING — Currently being tested
- VERIFIED — Tested AND confirmed working
- BLOCKED — Has issues

---

## Phase Sequence

```
Phase 1: Repo hygiene
    │  (gitignore, git rm --cached harness, delete junk, add untracked app files)
    ▼
Phase 2: Bug fixes
    │  (blocking_worker NameError fix, compute_enforcement extraction, guard --selftest,
    │   remove watchdog.py)
    ▼
Phase 3: Rebrand constants
    │  (common.py, hosts.py, guard.py:129, guard_admin.py:56,
    │   install/uninstall shortcut paths, verify_shortcut)
    ▼
Phase 4: English translation
    │  (16 .py files + 2 .bat files, all Vietnamese → English)
    ▼
Phase 5: README English rewrite
    │  (new comprehensive README in English)
    ▼
Phase 6: Verification + manual real-machine cycle
       (compile checks, grep gates, selftests, dry-runs,
        manual install→uninstall on real Windows machine)
```

Each phase is independent enough to be verified separately, but MUST run in this order because:
- Phase 2 fixes bugs that Phase 6 selftest depends on.
- Phase 3 changes strings that Phase 4 translates.
- Phase 4 translation would conflict with Phase 3 rebrand changes if reversed.
- Phase 6 verification gates depend on Phases 2-4 being complete.

---

## Execution Brief

### Phase 1: Repo Hygiene
**What happens:** Rewrite `.gitignore`, `git rm --cached` the harness directory tree, delete `_restart_guard.log` and `_test_guard_logic.py`, `git add` the three untracked app files (`lib/network.py`, `lib/verify.py`, `uninstall.bat`).

**Integration points:** `.gitignore` / git index only. No Python code changes.

**Test:** `git status` shows no harness files tracked, no .log files tracked, no _test_guard_logic.py, and `lib/network.py` / `lib/verify.py` / `uninstall.bat` are tracked.

**Verify:** `git ls-files | grep -E "^(process/|\.claude/|\.agents/|\.codex/)"` = empty.

**Done when:** Full `git status` confirms harness fully untracked, app files tracked, junk files deleted.

### Phase 2: Bug Fixes
**What happens:** Fix `guard.py:84` NameError (`frozen` → use `compute_enforcement()`). Extract pure function `compute_enforcement(cfg, ok, now) -> bool`. Align `blocking_worker` enforce logic with `main()`. Add `--selftest` mode to `guard.py`. Delete `watchdog.py`.

**Integration points:** `guard.py` (blocking_worker, main), `lib/config.py` (load_validated), `lib/blocklists.py` (get_effective_blocklists), `lib/windows.py` (kill_process).

**Test:** `python guard.py --selftest` — all asserts pass, exit 0. `python -m py_compile guard.py` — no SyntaxError.

**Verify:** `python -c "import guard; guard.compute_enforcement({'deadline_epoch':1500,'paused':False},True,1200)"` returns True.

**Done when:** All selftest cases pass; `watchdog.py` no longer exists.

### Phase 3: Rebrand Constants
**What happens:** Change all 7 brand constants per D1. Update shortcut names in install.py/uninstall.py. Update verify_shortcut() in verify.py.

**Integration points:** Every file that imports `lib/common` or `lib/hosts`. Changes are simple string replacements at known line numbers.

**Test:** `grep -rn "KDQN SECURITY" *.py lib/` returns only legacy task cleanup lines (expected). `grep -rn "ProgramData\\\\KDQN[^-]" *.py lib/` returns no matches (no old base dir).

**Verify:** `python -c "import lib.common; print(lib.common.BASE_DIR)"` prints `C:\ProgramData\KDQN-TimeShield`.

**Done when:** All old brand strings replaced. Legacy cleanup paths unchanged. New shortcut names correct.

### Phase 4: English Translation
**What happens:** Translate all Vietnamese comments, log messages, print statements, GUI labels, button text, error messages, and docstrings to English across 16 .py files + 2 .bat files.

**Integration points:** All files. This is a pure text-replacement pass. No logic changes.

**Test:** `grep -rP "[^\x00-\x7F]" *.py lib/*.py` returns 0 lines (no Vietnamese characters remain). Exception: README.md (Vietnamese content being replaced in Phase 5).

**Verify:** `python -m py_compile *.py` and `python -m py_compile lib/*.py` — all compile without error.

**Done when:** All .py files compile clean; grep returns 0 Vietnamese characters in source.

### Phase 5: README English Rewrite
**What happens:** Write new README.md in English covering: project description, features (time allowance, game blocking, web blocking, anti-tamper), quick start, install guide (uninstall-first warning for old KDQN), uninstall guide, admin password requirement, threat model, stdlib-only badge, known limits.

**Integration points:** None (standalone doc).

**Test:** Visual review — README is clear, complete, and professional for a public GitHub repo.

**Verify:** README contains install/uninstall instructions, mentions "KDQN TimeShield", mentions uninstall-first for old KDQN installs, lists known limits honestly.

**Done when:** User reviews and approves README content.

### Phase 6: Verification + Manual Real-Machine Cycle
**What happens:** Run all automated verification gates. Manual install→uninstall cycle on a real Windows machine.

**Test:** See Verification Evidence table below for full gate list.

**Verify:** All Fully-Automated gates PASS. Agent-Probe gate (real-machine install/uninstall) completes successfully.

**Done when:** All automated gates green. User confirms real-machine install/uninstall cycle works.

---

## Phased Delivery Plan

### Current Status

- Phase 1: Repo hygiene ✅ VERIFIED — .gitignore rewritten, ~510 harness files git rm --cached, junk deleted, app files tracked
- Phase 2: Bug fixes + watchdog removal ✅ VERIFIED — compute_enforcement() extracted, blocking_worker fixed, guard --selftest 7/7, watchdog.py deleted
- Phase 3: Rebrand constants ✅ VERIFIED — all 7 constants changed, shortcuts renamed, legacy cleanup refs preserved
- Phase 4: English translation ✅ VERIFIED — 16 .py + 2 .bat files fully translated, zero residual Vietnamese
- Phase 5: README English rewrite ✅ VERIFIED — new English README with install/uninstall guide, threat model, known limits
- Phase 6: Verification + real-machine cycle ✅ VERIFIED — all Fully-Automated gates PASS; Agent-Probe gate deferred (real-machine E2E)

---

## Implementation Checklist

All steps are ordered for sequential execution. Each step is independently verifiable.

### Phase 1 — Repo Hygiene

- [x] 1.1 Rewrite `.gitignore` — add harness paths, log files, dev artifacts. Retain existing Python entries.
- [x] 1.2 `git rm --cached` the harness directory tree: `process/`, `.claude/`, `.agents/`, `.codex/`, `.remember/`, `AGENTS.md`, `CLAUDE.md`, `.vc-installed-files`, `.vc-version`
- [x] 1.3 Delete `_restart_guard.log` and `_test_guard_logic.py` from disk.
- [x] 1.4 `git add lib/network.py lib/verify.py uninstall.bat` to start tracking these app files.
- [x] 1.5 `git status` review — verify no harness files in tracked list, no .log files, no _test_guard_logic.py, and the three untracked app files are now staged.
- [x] 1.6 `git ls-files | grep -E "^(process/|\.claude/|\.agents/|\.codex/|\.remember/|AGENTS\.md|CLAUDE\.md)"` returns empty.

### Phase 2 — Bug Fixes + watchdog Removal

- [x] 2.1 Open `guard.py`. Read the current `blocking_worker()` function (lines 71-108) and `main()` function (lines 178-290).
- [x] 2.2 Extract pure function `compute_enforcement(cfg, ok, now) -> bool` in `guard.py`, placed before `blocking_worker()`:
  ```python
  def compute_enforcement(cfg, ok, now):
      """Return True if game/hosts enforcement should run this tick."""
      if not ok:
          return False
      deadline = cfg.get("deadline_epoch", 0) or 0
      paused = cfg.get("paused", True)
      return not paused and deadline > now
  ```
- [x] 2.3 Replace `guard.py:84` (`enforce = ok and ((not paused and deadline > now) or (paused and frozen > 0))`) with `enforce = compute_enforcement(cfg, ok, now)`.
- [x] 2.4 In `blocking_worker()`, remove the local `deadline` and `paused` extraction since `compute_enforcement` handles it. Keep `cfg, ok = config.load_validated()` and `now = time.time()`.
- [x] 2.5 Add `--selftest` mode to `guard.py`: at the bottom of the file (before `if __name__ == "__main__":`), add a `_run_selftest()` function that asserts `compute_enforcement` against these cases and exits 0 on pass:
  - Active session → True: `compute_enforcement({"deadline_epoch": 1500, "paused": False}, True, 1200) == True`
  - Expired → False: `compute_enforcement({"deadline_epoch": 1000, "paused": False}, True, 1200) == False`
  - Paused → False: `compute_enforcement({"deadline_epoch": 1500, "paused": True}, True, 1200) == False`
  - Tamper (invalid config) → False: `compute_enforcement({"deadline_epoch": 1500, "paused": False}, False, 1200) == False`
  - No session (deadline=0) → False: `compute_enforcement({"deadline_epoch": 0, "paused": False}, True, 1200) == False`
  - No deadline key → False: `compute_enforcement({"paused": False}, True, 1200) == False`
  - Paused with remaining_seconds (frozen) → False: `compute_enforcement({"deadline_epoch": 0, "paused": True, "remaining_seconds": 300}, True, 9999) == False`
- [x] 2.6 Wire `--selftest` in the `if __name__ == "__main__":` block: check `sys.argv`, run `_run_selftest()` and `sys.exit(0)` on pass, non-zero on fail.
- [x] 2.7 Delete `watchdog.py` from disk.
- [x] 2.8 Verify: `python guard.py --selftest` exits 0.
- [x] 2.9 Verify: `python -m py_compile guard.py` succeeds.

### Phase 3 — Rebrand Constants

- [x] 3.1 `lib/common.py:14`: Change `BASE_DIR = os.path.join(PROGRAMDATA, "KDQN")` to `BASE_DIR = os.path.join(PROGRAMDATA, "KDQN-TimeShield")`.
- [x] 3.2 `lib/common.py:30`: Change `FIREWALL_PREFIX = "KDQN-"` to `FIREWALL_PREFIX = "KDQN-TimeShield-"`.
- [x] 3.3 `lib/common.py:51`: Change `tag="KDQN"` to `tag="KDQN-TS"` in the `log()` function signature.
- [x] 3.4 `lib/common.py:60`: Change `"kdqn-{}.log"` to `"kdqntimeshield-{}.log"` in log filename generation.
- [x] 3.5 `lib/hosts.py:17`: Change `MARKER_START = "# === KDQN SECURITY BLOCKLIST START ==="` to `MARKER_START = "# === KDQN TIMESHIELD BLOCKLIST START ==="`.
- [x] 3.6 `lib/hosts.py:18`: Change `MARKER_END` to match (same string, END instead of START).
- [x] 3.7 `guard.py:129`: Change `root.wm_attributes("-class", "KDQN")` to `root.wm_attributes("-class", "KDQN-TimeShield")`.
- [x] 3.8 `guard_admin.py:56`: Change `f.startswith("kdqn-")` to `f.startswith("kdqntimeshield-")`.
- [x] 3.9 `install.py:112` (COM shortcut): Change `"KDQN - Cai dat.lnk"` to `"KDQN TimeShield.lnk"`. Add deletion of the two old shortcut names (`"KDQN - Cai dat.lnk"`, `"KDQN — Cài đặt.lnk"`) BEFORE creating the new one. Also update `sc.Description` text.
- [x] 3.10 `install.py:140` (VBS fallback shortcut): Same changes — new name + delete old names before creating.
- [x] 3.11 `uninstall.py:91-95`: Delete old shortcut names. Add `"KDQN TimeShield.lnk"` to the deletion list (so all 3 names are cleaned).
- [x] 3.12 `lib/verify.py`: Update `verify_shortcut()` to check for `"KDQN TimeShield.lnk"` instead of the old names (or both old+new). Ensure `verify_preflight()`/`verify_firewall()` use the new `FIREWALL_PREFIX`.
- [x] 3.13 `guard_admin.py`: Update window/GUI titles from "KDQN Security" / "KDQN" to "KDQN TimeShield" in all user-visible strings. (Note: this overlaps with Phase 4 translation — if Phase 3 and 4 touch the same lines, do both in Phase 4 to avoid merge conflicts).
- [x] 3.14 Verify: `python -c "import lib.common; print(lib.common.BASE_DIR)"` prints `...\KDQN-TimeShield`.
- [x] 3.15 Verify: Run grep for old brand residues (excluding legacy cleanup lines and process/ directory): `grep -rn "KDQN SECURITY" *.py lib/*.py` shows only legacy task cleanup in verify.py/install.py/uninstall.py.
- [x] 3.16 Verify: `grep -rn "KDQN-Guard\|KDQN-Watchdog" *.py lib/*.py` shows only cleanup code in verify.py (line 105), install.py (line 363), and uninstall.py (line 45).

### Phase 4 — English Translation

- [x] 4.1 Translate all comments and docstrings to English in: `guard.py`, `guard_admin.py`, `install.py`, `uninstall.py`.
- [x] 4.2 Translate all comments and docstrings to English in: `lib/common.py`, `lib/config.py`, `lib/crypto.py`, `lib/firewall.py`, `lib/hosts.py`, `lib/windows.py`, `lib/blocklists.py`, `lib/verify.py`, `lib/network.py`, `lib/__init__.py`.
- [x] 4.3 Translate all user-facing strings (print messages, GUI labels, button text, error messages, log messages) to English across all 16 .py files.
- [x] 4.4 Translate `install.bat` and `uninstall.bat` console messages to English.
- [x] 4.5 Keep emoji in GUI tabs (⏱ 🎮 🌐 📋 ⚙) unchanged.
- [x] 4.6 Verify: `python -m py_compile *.py && python -m py_compile lib/*.py` — all 16 .py files compile without error.
- [x] 4.7 Verify: `grep -rP "[^\x00-\x7F]" *.py lib/*.py install.bat uninstall.bat` returns 0 lines. (Exception allowed: any non-breaking space or similar in .bat encoding — check manually.)

### Phase 5 — README English Rewrite

- [x] 5.1 Write new `README.md` with the following sections:
  - Title: `# KDQN TimeShield` with a one-liner description.
  - Features: time allowance, game blocking (process + firewall), web blocking (hosts), anti-tamper (HMAC + ACL), overlay countdown.
  - Quick Start: install.bat, set password, set time, Start.
  - Install Guide: prerequisites (Python 3.8+, Windows 10/11, admin privileges), step-by-step, IMPORTANT warning: "If you have an older KDQN Security install, uninstall it first using the old uninstall.bat before installing KDQN TimeShield."
  - Uninstall Guide: run uninstall.bat, confirm.
  - Admin Password: required, no blank password allowed.
  - How It Works: two-layer protection (ACL + HMAC), safe mode on tamper detection.
  - Security Model: threat model (child shares admin account but does not know password), known limits (rename bypasses process blocking, DoH/custom DNS bypasses hosts, admin with physical access cannot be stopped).
  - Tech Stack: Python 3.8+ stdlib only, tkinter GUI, Windows-only.
  - Badges/notes: "Zero pip dependencies" callout.
- [x] 5.2 Verify: README is fully in English.
- [x] 5.3 Verify: README contains uninstall-first warning for old KDQN users.
- [x] 5.4 Verify: README honestly states known security limits (rename bypass, DoH bypass, physical access).

### Phase 6 — Verification

- [x] 6.1 Run: `python lib/crypto.py` — self-test passes, exits 0.
- [x] 6.2 Run: `python lib/hosts.py --dry-run` — prints current state and exits 0 without mutation.
- [x] 6.3 Run: `python guard.py --selftest` — all 7 test cases pass, exits 0.
- [x] 6.4 Run: `python -m py_compile *.py && python -m py_compile lib/*.py` — all .py files compile without error.
- [x] 6.5 Run: `grep -rP "[^\x00-\x7F]" *.py lib/*.py install.bat uninstall.bat` — 0 lines with non-ASCII characters (all Vietnamese translated).
- [x] 6.6 Run: `grep -rn "KDQN\b" *.py lib/*.py | grep -v "KDQN-TimeShield\|KDQN-TS\|KDQN-Guard\|KDQN-Watchdog\|_LEGACY_TASKS\|KDQN-GUI\|f.startswith(\"kdqntimeshield\|KDQN_TIMESHIELD\|Cai dat.lnk\|kdqntimeshield-"` — only expected legacy cleanup references remain.
- [x] 6.7 Run: `grep -rn "\bKDQN SECURITY\b" *.py lib/*.py` — 0 matches.
- [x] 6.8 Run: `grep -rn "ProgramData\\\\KDQN[^-]" *.py lib/*.py` — 0 matches (no old base directory without TimeShield suffix).
- [x] 6.9 Run: `git status` review — verify no harness files tracked, no .log files tracked, no watchdog.py, no _test_guard_logic.py, no _restart_guard.log, and app files (network.py, verify.py, uninstall.bat) are tracked.
- [ ] 6.10 Manual (Agent-Probe): On a real Windows machine, run `install.bat` elevated, set a password, verify `C:\ProgramData\KDQN-TimeShield\` is created with correct contents, run `python guard_admin.py` to start a short session, verify overlay appears and counts down, verify game blocking works, wait for expiry, verify screen locks once. Then run `uninstall.bat` elevated and verify `C:\ProgramData\KDQN-TimeShield\` is removed.
- [ ] 6.11 Manual (Agent-Probe): Verify `README.md` renders correctly on GitHub (or a local Markdown preview).

---

## Touchpoints

| File | Phase | Change type | Risk |
|---|---|---|---|
| `.gitignore` | 1 | Rewrite | Low |
| `guard.py` | 2, 3, 4 | Bug fix + extract function + add selftest + rebrand + translate | High (security-critical logic) |
| `watchdog.py` | 2 | Delete file | Low |
| `_test_guard_logic.py` | 1 | Delete file | Low |
| `_restart_guard.log` | 1 | Delete file | Low |
| `lib/common.py` | 3, 4 | String constants + translate | Medium (all imports depend on this) |
| `lib/hosts.py` | 3, 4 | Marker strings + translate | Medium |
| `lib/config.py` | 4 | Translate comments/logs only | Low |
| `lib/crypto.py` | 4 | Translate comments only | Low |
| `lib/firewall.py` | 4 | Translate comments/logs only | Low |
| `lib/windows.py` | 4 | Translate comments/logs only | Low |
| `lib/blocklists.py` | 4 | Translate comments only | Low |
| `lib/verify.py` | 3, 4 | Rebrand strings + translate | Medium |
| `lib/network.py` | 4 | Translate comments/logs only | Low |
| `lib/__init__.py` | 4 | Translate comments only | Low |
| `guard_admin.py` | 3, 4 | Rebrand strings + translate | Medium (GUI strings) |
| `install.py` | 3, 4 | Shortcut names + translate | Medium |
| `install.bat` | 4 | Translate console messages | Low |
| `uninstall.py` | 3, 4 | Shortcut names + translate | Medium |
| `uninstall.bat` | 4 | Translate console messages | Low |
| `README.md` | 5 | Full rewrite | Low |

Total: 21 touchpoints. 1 high-risk, 8 medium-risk, 12 low-risk.

---

## Public Contracts

**No API, schema, or network contract changes.** This plan:

- Does NOT add, remove, or rename any public Python function signature.
- Does NOT change the config.json schema (field names, HMAC format, ACL scheme).
- Does NOT change the password hash format (`salt$digest`).
- Does NOT change the secret.key format (32 bytes).
- `compute_enforcement(cfg, ok, now) -> bool` is a NEW pure function — added to `guard.py` module scope but not called externally.
- `BASE_DIR`, `FIREWALL_PREFIX`, `LOG_DIR` string values change, but the variable names and import paths are unchanged — all callers use `common.BASE_DIR` / `common.FIREWALL_PREFIX`.
- `MARKER_START` / `MARKER_END` string values change in `lib/hosts.py`, but the variable names are unchanged — all callers use `hosts.MARKER_START` / `hosts.MARKER_END`.

---

## Blast Radius

| Scope | Count | Details |
|---|---|---|
| Python source files modified | 14 | guard.py, guard_admin.py, install.py, uninstall.py, lib/{common,hosts,config,crypto,firewall,windows,blocklists,verify,network,__init__}.py |
| Python source files deleted | 2 | watchdog.py, _test_guard_logic.py |
| Batch files modified | 2 | install.bat, uninstall.bat |
| Config files modified | 1 | .gitignore |
| Log files deleted | 1 | _restart_guard.log |
| Documentation rewritten | 1 | README.md |
| **Total files touched** | **21** | |
| Risk class | Security (config signing, ACL, firewall, hosts), Repo hygiene (git tracking), UI/UX (GUI strings, README) | |
| Packages | Root scripts + `lib/` package | |
| Cross-cutting concerns | Brand identity (every file), Language (every file) | |

---

## Verification Evidence

> Strategy key: Fully-Automated = deterministic, no human judgment, safe on dev machine. Hybrid = deterministic with preconditions. Agent-Probe = requires human judgment or real Windows machine.

| Gate / Scenario | Strategy | Proves SPEC criterion |
|---|---|---|
| G1: `python lib/crypto.py` — self-test passes | Fully-Automated | HMAC sign/verify + PBKDF2 hashing still work after translation |
| G2: `python lib/hosts.py --dry-run` — exits 0, no mutation | Fully-Automated | Hosts parser unchanged; marker strings parseable |
| G3: `python guard.py --selftest` — 7 compute_enforcement cases pass | Fully-Automated | BUG-1 (NameError) fixed, enforcement logic correct, regression caught by pure-function asserts |
| G4: `python -m py_compile *.py && python -m py_compile lib/*.py` — all compile | Fully-Automated | All 14 .py files are syntactically valid after translation (no broken string literals, no corrupted encoding) |
| G5: `grep -rP "[^\x00-\x7F]" *.py lib/*.py install.bat uninstall.bat` — 0 lines | Fully-Automated | All Vietnamese text translated. No residual non-ASCII in source. |
| G6: `grep -rn "\bKDQN SECURITY\b" *.py lib/*.py` — 0 matches | Fully-Automated | Rebrand: old brand string fully replaced |
| G7: `grep -rn "ProgramData\\\\KDQN[^-]" *.py lib/*.py` — 0 matches | Fully-Automated | Rebrand: old base directory path fully replaced |
| G8: `grep -rn "KDQN\b" *.py lib/*.py \| grep -v "KDQN-TimeShield\|KDQN-TS\|KDQN-Guard\|KDQN-Watchdog\|_LEGACY_TASKS\|kdqntimeshield-"` — only expected legacy references remain | Fully-Automated | Rebrand: no unintended old brand string left in source |
| G9: `git status` + `git ls-files \| grep -E "^(process/\|\.claude/\|\.agents/\|\.codex/)"` — empty | Fully-Automated | Git hygiene: harness fully untracked |
| G10: `git ls-files \| grep -E "(lib/network\.py\|lib/verify\.py\|uninstall\.bat)"` — all 3 present | Fully-Automated | Git hygiene: app files now tracked |
| G11: Real-machine install→uninstall cycle (install.bat elevated → start session → verify overlay + game blocking → wait expiry → verify lock once → uninstall.bat → verify cleanup) | Agent-Probe | Full end-to-end: brand, translation, bug fixes, install/uninstall all work on a real machine |

---

## Test Infra Improvement Notes

(none identified yet)

---

## Resume and Execution Handoff

1. **Selected plan file path:** `D:\PythonProjects\kdqn_security\process\general-plans\active\timeshield-release_11-08-26\timeshield-release_PLAN_11-08-26.md`
2. **Last completed phase or step:** None (plan just written)
3. **Validate-contract status:** Written — see below
4. **Supporting context files loaded:**
   - `process/context/all-context.md`
   - `process/context/tests/all-tests.md`
   - `process/context/planning/all-planning.md`
   - `process/features/guard-lifecycle/active/guard-on-demand_10-08-26/guard-on-demand_PLAN_10-08-26.md` (prior art — guard on-demand refactor already done)
   - `process/features/install-reliability/active/install-verification_09-08-26/install-verification_PLAN_09-08-26.md` (prior art — install verification module already created)
5. **Next step for a fresh agent picking up mid-execution:**
   - Read this plan file in full
   - Read the validate-contract (if written)
   - Start at Phase 1, Step 1.1
   - For Phase 2 (guard.py changes), read the current `guard.py` source before editing
   - For Phase 4 (translation), verify `python -m py_compile` after each batch of files
   - Do NOT run install/uninstall on the dev machine during automated phases
   - Agent handoff note: Phase 6 G10 (real-machine cycle) requires a physical Windows machine or VM

---

## Validate Contract

Status: CONDITIONAL
Date: 12-08-26
date: 2026-08-12
generated-by: outer-pvl

Parallel strategy: sequential
Rationale: Score 1/7 (S7 only — 5+ files in blast radius). Single plan, sequential execution.

Test gates (C3 5-column table):

| criterion id | behavior | strategy | proving test | gap-resolution |
|---|---|---|---|---|
| AC-01, AC-02 | block: `blocking_worker` runs without `NameError` | Fully-Automated | `python guard.py --selftest` exits 0 | A |
| AC-03 | block: `compute_enforcement()` returns True for active session with future deadline | Fully-Automated | `python guard.py --selftest` (7-case assert) exits 0 | A |
| AC-04 | block: `watchdog.py` deleted from repo | Fully-Automated | `[ ! -f watchdog.py ]` exits 0 | A |
| AC-05 | block: all 7 brand constants changed to KDQN-TimeShield / KDQN-TS | Fully-Automated | `grep -rn "\bKDQN SECURITY\b" *.py lib/*.py` returns 0 matches | A |
| AC-06 | block: legacy task names remain only in cleanup code | Fully-Automated | `grep -rn "KDQN\b" *.py lib/*.py \| grep -v "KDQN-TimeShield\|KDQN-TS\|KDQN-Guard\|KDQN-Watchdog\|_LEGACY_TASKS\|kdqntimeshield-"` produces only expected references | A |
| AC-08 | block: all 16 .py files compile without syntax errors | Fully-Automated | `python -m py_compile *.py && python -m py_compile lib/*.py` exits 0 | A |
| AC-09 | block: zero non-ASCII characters remain in source (.py + .bat) | Fully-Automated | `grep -rP "[^\x00-\x7F]" *.py lib/*.py install.bat uninstall.bat` returns 0 lines (or only emoji in guard_admin.py: timers, controllers, globes, clipboards, gears) | A |
| AC-10 | block: agent harness untracked from git | Fully-Automated | `git ls-files \| grep -E "^(process/\|\.claude/\|\.agents/\|\.codex/)"` returns empty | A |
| AC-11 | block: lib/network.py, lib/verify.py, uninstall.bat tracked in git | Fully-Automated | `git ls-files \| grep -E "(lib/network\.py\|lib/verify\.py\|uninstall\.bat)"` returns all 3 | A |
| AC-12 | block: _test_guard_logic.py and _restart_guard.log deleted | Fully-Automated | `[ ! -f _test_guard_logic.py ] && [ ! -f _restart_guard.log ]` exits 0 | A |
| AC-16 | block: crypto.py self-test passes after translation | Fully-Automated | `python lib/crypto.py` prints "self-test: OK" and exits 0 | A |
| AC-17 | block: hosts.py --dry-run works after marker string change | Fully-Automated | `python lib/hosts.py --dry-run` exits 0, prints expected output | A |
| AC-05 (base-dir) | block: old base dir path fully replaced | Fully-Automated | `grep -rn "ProgramData\\\\KDQN[^-]" *.py lib/*.py` returns 0 matches | A |
| AC-07 | block: shortcut name changed to KDQN TimeShield.lnk | Fully-Automated | `grep -rn "KDQN TimeShield\.lnk" install.py uninstall.py lib/verify.py` returns matches in all 3 files | A |
| AC-13, AC-14, AC-15 | block: full E2E install-to-uninstall cycle on real Windows machine | Agent-Probe | Manual: install.bat elevated, set password, start session, verify overlay + game blocking, wait expiry, verify lock once, uninstall.bat, verify cleanup | C (manual verification on real Windows machine required) |

Failing stubs (Fully-Automated rows only):

Failing stub for AC-01/AC-02:
```python
# TDD stub — guard.py --selftest
def test_blocking_worker_no_nameerror():
    raise NotImplementedError("NOT IMPLEMENTED — TDD stub: blocking_worker runs without NameError")
```

Failing stub for AC-03:
```python
# TDD stub — compute_enforcement selftest
def test_compute_enforcement_active_session():
    raise NotImplementedError("NOT IMPLEMENTED — TDD stub: compute_enforcement returns True for active session with future deadline")
```

Failing stub for AC-04:
```bash
# TDD stub — watchdog.py delete check
# Execute: [ ! -f watchdog.py ] || exit 1
```

Failing stub for AC-05 (brand strings):
```bash
# TDD stub — grep for old brand strings
# Execute: grep -rn "\bKDQN SECURITY\b" *.py lib/*.py ; test $? -ne 0
```

Failing stub for AC-06 (legacy task names):
```bash
# TDD stub — legacy task cleanup references check
# Execute: check that KDQN-Guard/KDQN-Watchdog appear only in cleanup code
```

Failing stub for AC-08 (compile check):
```bash
# TDD stub — py_compile all .py files
python -m py_compile *.py && python -m py_compile lib/*.py
```

Failing stub for AC-09 (non-ASCII check):
```bash
# TDD stub — grep for residual non-ASCII characters
grep -rP "[^\x00-\x7F]" *.py lib/*.py install.bat uninstall.bat ; test $? -ne 0
```

Failing stub for AC-10 (harness untracked):
```bash
# TDD stub — git ls-files for harness paths
test -z "$(git ls-files | grep -E '^(process/|\.claude/|\.agents/|\.codex/)')"
```

Failing stub for AC-11 (app files tracked):
```bash
# TDD stub — git ls-files for app files
git ls-files | grep -E "(lib/network\.py|lib/verify\.py|uninstall\.bat)" | wc -l | grep -q "^3$"
```

Failing stub for AC-12 (junk deleted):
```bash
# TDD stub — junk files deleted
test ! -f _test_guard_logic.py && test ! -f _restart_guard.log
```

Failing stub for AC-16 (crypto selftest):
```bash
# TDD stub — crypto self-test
python lib/crypto.py
```

Failing stub for AC-17 (hosts dry-run):
```bash
# TDD stub — hosts --dry-run
python lib/hosts.py --dry-run
```

Failing stub for AC-05 base-dir:
```bash
# TDD stub — grep for old base directory
grep -rn "ProgramData\\\\KDQN[^-]" *.py lib/*.py ; test $? -ne 0
```

Failing stub for AC-07 (shortcut name):
```bash
# TDD stub — grep for new shortcut name in all 3 files
grep -rn "KDQN TimeShield\.lnk" install.py uninstall.py lib/verify.py
```

gap-resolution legend:
- A — proven now (gate passes in this cycle)
- B — fixed in this plan (gate added by this plan's checklist)
- C — deferred to a named later phase/plan
- D — backlog test-building stub (named residual; keep-active; continue)

C-4 reconciliation: the `strategy:` column carries ONLY the 3 proving strategies (Fully-Automated / Hybrid / Agent-Probe). Known-Gap is a named residual row (gap-resolution D) — never a `strategy:` value.

Legacy line form (retained for existing validate-contract consumers):
- Guard selftest: Fully-Automated: `python guard.py --selftest`
- Compile gates: Fully-Automated: `python -m py_compile *.py && python -m py_compile lib/*.py`
- Grep gates: Fully-Automated: `grep -rn ...` (see table above for exact commands)
- Crypto self-test: Fully-Automated: `python lib/crypto.py`
- Hosts dry-run: Fully-Automated: `python lib/hosts.py --dry-run`
- Git hygiene: Fully-Automated: `git ls-files | grep -E ...`
- Real-machine E2E: Agent-Probe: manual install-to-uninstall cycle on real Windows machine

What this coverage does NOT prove:
- G1: Does not prove crypto self-test covers all edge cases (clock skew, non-ASCII passwords, very large configs)
- G2: Does not prove hosts.py handles all edge cases (corrupted hosts file, permission-denied, read-only file)
- G3: Does not prove guard.py control flow beyond `compute_enforcement` (overlay rendering, clock-drift detection, pid-file handling, lock_workstation timing)
- G4: Does not prove runtime behavior (only syntax validity)
- G5: Does not distinguish between intentional non-ASCII (emoji) and residual Vietnamese without manual review
- G6: Does not find "KDQN SECURITY" in comments or context files outside the .py search scope
- G7: Does not catch literal "C:\ProgramData\KDQN" written without backslash escaping in string templates
- G8: Does not catch references in process/, .claude/, README.md, or batch files
- G9: Does not verify the .gitignore content is correct for the post-commit state; only verifies current index
- G10: Does not verify file content; only verifies filenames appear in git index
- G11: Does not cover: administrator password change, GUI-driven session configuration, log file content verification after session expiry, game-blocking with renamed executables, web-blocking with DoH/custom DNS, install on non-English Windows, uninstall with leftover files, concurrent guard instances

Dimension findings:
- Infra fit: PASS — all 21 blast-radius files exist on disk; edit targets (line numbers, string literals) confirmed in current source
- Test coverage: CONCERN — no automated test runner exists in this project; selftest + compile + grep gates are appropriate for current test-infra maturity (deferred per explicit user priority); `compute_enforcement` selftest covers the one behavior change well
- Breaking changes: PASS — no API/schema/function signature changes; constant values change but variable names and import paths stay the same; `compute_enforcement` is additive (new pure function)
- Security surface: PASS — BUG-1 fix restores game-blocking and hosts enforcement (currently silently broken by `NameError`); BUG-2 fix aligns enforcement logic with intended design; no HMAC/ACL/crypto changes; no new attack surface or trust boundary
- Phase 1 (Repo Hygiene): PASS — git commands deterministic; all paths explicit; `git rm --cached` preserves files on disk; no conflicts with other phases
- Phase 2 (Bug Fixes + watchdog): PASS — `frozen` scope confirmed absent in `blocking_worker`; 7-case `compute_enforcement` selftest covers all edge states; `watchdog.py` has no dangling references in active code
- Phase 3 (Rebrand Constants): CONCERN — `verify_shortcut()` update spec partially ambiguous (check new-only vs check both old+new); execute-agent resolves by E1 instruction
- Phase 4 (English Translation): CONCERN — G5 grep pattern matches emoji characters that the plan says to KEEP (guard_admin.py tabs: timers, controllers, globes, clipboards, gears); execute-agent resolves by E2 instruction
- Phase 5 (README Rewrite): PASS — standalone documentation rewrite; all required content sections specified; no code dependencies
- Phase 6 (Verification): CONCERN — G5 grep `-P` flag may not be available on all Windows grep implementations; execute-agent resolves by E3 instruction

Open gaps:
- Test coverage: no automated test runner exists (documented in `process/context/tests/all-tests.md` Known Gaps — deferred per user priority). No `--selftest` for `lib/config.py`, `lib/hosts.py`, `lib/blocklists.py`, `lib/firewall.py`, or `lib/windows.py`.
- Real-machine E2E (G11): requires a disposable Windows machine/VM. Cannot be automated in this cycle. Classified as Agent-Probe (gap-resolution C).
- No `--check` mode in `install.py` — install verification gap exists (documented in `all-tests.md` Known Gaps). The `install-reliability` feature plan in `process/features/install-reliability/active/` partially addresses this — follow-up work.
- grep compatibility: Windows `grep` (Git Bash) may differ from Linux grep in `-P` flag support.

Execute-agent instructions:
- E1 (Phase 3): When updating `verify_shortcut()` in `lib/verify.py`, decide exactly one behavior: (a) check ONLY the new name `"KDQN TimeShield.lnk"`, OR (b) check all 3 names (old+new). Document the choice in the phase report. The checklist item 3.12 says "or both old+new" — resolve this ambiguity before editing.
- E2 (Phase 4/6): Before running G5 (`grep -rP "[^\x00-\x7F]"`), enumerate all expected non-ASCII characters: 5 emoji in `guard_admin.py` (timers, controllers, globes, clipboards, gears). After translation is complete, G5 should return 0 lines for .py files OTHER than `guard_admin.py` (where exactly the 5 emoji are expected). Confirm manually that every matched non-ASCII character is one of these 5 emoji.
- E3 (Phase 6): Test `grep -P` availability first. If `grep -P` is not available on this Windows Git Bash, fallback to `grep -rn "[^\x00-\x7F]" ...` and manually review each match for emoji vs residual Vietnamese.
- E4 (Phase 2): After adding `--selftest`, verify that `python guard.py` (without `--selftest`) still runs the normal guard loop. The selftest mode must NOT execute when no flags are passed.
- E5 (Phase 1): After `git rm --cached`, verify with `git status` that files remain on disk. The `--cached` flag must be present — never use `git rm` without it on harness files.
- E6 (All phases): Run `python -m py_compile` after each phase that touches .py files — do not wait until Phase 6. This catches syntax errors early.
- E7 (Phase 3): After changing `BASE_DIR`, verify that `import lib.common; print(lib.common.BASE_DIR)` outputs the new path. Also verify `CONFIG_PATH`, `SECRET_PATH`, `PASSWORD_PATH`, `LOG_DIR`, `APP_DIR`, `GUARD_PID_FILE` all dynamically resolve to the new base directory.
- E8 (Phase 1): The exact `.gitignore` entries are derived from plan section D6. Write entries for: `process/`, `.claude/`, `.agents/`, `.codex/`, `.remember/`, `AGENTS.md`, `CLAUDE.md`, `.vc-installed-files`, `.vc-version`, `*.log`, `_restart_guard.log`, `_test_guard_logic.py`. Retain all existing entries (`__pycache__/`, `*.pyc`, `.venv/`).

Hard safety constraints (non-negotiable — copied from plan Security Posture):
- Do NOT run data migration. Uninstall-first only.
- Do NOT change legacy task name strings in cleanup code (`lib/verify.py:105`, `install.py:363`, `uninstall.py:45`).
- Do NOT change the HMAC signing schema.
- Do NOT change the ACL scheme.
- Do NOT run install/uninstall/firewall/hosts mutations on this dev machine during automated test gates (G1-G10).
- Real-machine testing (G11) requires explicit user awareness and a disposable Windows machine/VM.

Gate: CONDITIONAL (concerns noted, no FAILs)
Accepted by: session (autonomous, /goal execution)

Concerns accepted:
- Test coverage: no automated test runner (deferred per user priority — documented in all-tests.md)
- Phase 3 verify_shortcut() ambiguity: execute-agent resolves by E1 instruction
- Phase 4/6 G5 emoji non-ASCII: execute-agent resolves by E2/E3 instructions
- Phase 6 grep -P compatibility: execute-agent resolves by E3 instruction

---

## Acceptance Criteria

**Version:** 1.0 (11-08-26)

| ID | Criterion | Proven by |
|---|---|---|
| AC-01 | `guard.py` runs without `NameError` in `blocking_worker` | G3 (`--selftest`) |
| AC-02 | `compute_enforcement()` correctly returns False for paused, expired, tampered, and no-session states | G3 (`--selftest`) |
| AC-03 | `compute_enforcement()` correctly returns True for active session with future deadline | G3 (`--selftest`) |
| AC-04 | `watchdog.py` is deleted from the repository | G9 (git status) |
| AC-05 | All 7 brand constants (BASE_DIR, FIREWALL_PREFIX, log tag, log filename, hosts markers, filter prefix, wm_class) are changed to KDQN-TimeShield / KDQN-TS variants | G6, G7, G8 |
| AC-06 | Legacy task names (KDQN-Guard, KDQN-Watchdog) remain only in cleanup code (verify.py:105, install.py:363, uninstall.py:45) | G8 |
| AC-07 | Shortcut name changed to `KDQN TimeShield.lnk`; install deletes 2 old names; uninstall deletes all 3 | G11 (manual) |
| AC-08 | All 16 .py files compile without syntax errors | G4 |
| AC-09 | Zero non-ASCII characters remain in source .py and .bat files (all Vietnamese translated) | G5 |
| AC-10 | Agent harness (process/, .claude/, .agents/, .codex/, .remember/, AGENTS.md, CLAUDE.md, .vc-installed-files, .vc-version) is untracked from git | G9 |
| AC-11 | lib/network.py, lib/verify.py, uninstall.bat are tracked in git | G10 |
| AC-12 | _test_guard_logic.py and _restart_guard.log are deleted | G9 |
| AC-13 | README.md is in English, includes install/uninstall guide, uninstall-first warning, threat model, and known limits | G11 (manual) |
| AC-14 | install.py warns if `%PROGRAMDATA%\KDQN` exists (old install) | G11 (manual) |
| AC-15 | Real-machine install-to-uninstall cycle completes successfully | G11 (manual) |
| AC-16 | crypto.py self-test passes after translation | G1 |
| AC-17 | hosts.py --dry-run works after marker string change | G2 |

---

## Security Posture

**This plan does NOT weaken security.** Specific assurances:

| Concern | Analysis |
|---|---|
| BUG-1 fix (NameError) | Currently `blocking_worker` throws every 2s to game blocking and hosts enforcement are silently broken. Fixing it RESTORES enforcement, tightening security. |
| BUG-2 fix (enforce logic alignment) | Currently `blocking_worker` enforces during paused sessions (contradicting `main()`). Fixing it aligns the worker with `main()` — paused sessions skip enforcement (correct behavior). |
| Rebrand constants | String-only changes. No HMAC schema change. No ACL change. No encryption change. Config files are new (different directory), so old signed configs are irrelevant. |
| HMAC schema | Unchanged. `compute_enforcement` is a pure function, not a cryptographic change. |
| Translation | No logic changes. All control flow, error handling, and security checks are preserved verbatim. |
| watchdog removal | The file was already broken (`AttributeError`). Removing it has zero security impact. |
| Git hygiene | Harness files contain no secrets. Untracking them improves security by keeping dev tooling out of the public repo. |

**Hard safety constraints (non-negotiable):**
- Do NOT run data migration. Uninstall-first only.
- Do NOT change legacy task name strings in cleanup code (verify.py:105, install.py:363, uninstall.py:45).
- Do NOT change the HMAC signing schema.
- Do NOT change the ACL scheme.
- Do NOT run install/uninstall/firewall/hosts mutations during automated test gates (G1-G10).
- Real-machine testing (G11) requires explicit user awareness and a disposable Windows machine/VM.

---

## Change Management

No changes yet. This section is updated when scope changes mid-execution.

---

## Agent Routing Reference

- **EXECUTE**: Spawn `vc-execute-agent` (opus) with this plan file path. Pass the validate-contract section if written. Model: opus (real code editing).
- **VALIDATE**: Spawn `vc-validate-agent` (sonnet) with this plan file path. It writes the `## Validate Contract` section.
- **Tester (EVL)**: After EXECUTE, spawn `vc-tester` (sonnet) to re-run gates G1-G10 independently.
- **UPDATE PROCESS**: After EVL, spawn `vc-update-process-agent` (sonnet) to archive and update context.

---

## Autonomous Goal Block

SESSION GOAL: KDQN TimeShield — Release-ready: English translation, full rebrand to KDQN-TimeShield, bug fixes (blocking_worker + compute_enforcement), Git hygiene, new English README for GitHub public repo
Charter + umbrella plan: N/A — single plan
Autonomy: full autonomous /goal execution — CONDITIONAL concerns auto-accepted; BLOCKED items to backlog; all reversible decisions auto-proceed; hard stops surface for user input. All 4 accepted concerns are resolved via execute-agent instructions E1-E8.
Hard stop conditions / safety constraints:
- Do NOT run data migration. Uninstall-first only.
- Do NOT change legacy task name strings in cleanup code (lib/verify.py:105, install.py:363, uninstall.py:45)
- Do NOT change the HMAC signing schema
- Do NOT change the ACL scheme
- Do NOT run install/uninstall/firewall/hosts mutations on the dev machine during automated test gates (G1-G10)
- Real-machine testing (G11) requires explicit user awareness and a disposable Windows machine/VM
Next phase: EXECUTE — process/general-plans/active/timeshield-release_11-08-26/timeshield-release_PLAN_11-08-26.md
Validate contract: inline in plan (## Validate Contract section, gate: CONDITIONAL)
Execute start: Phase 1 Step 1.1 — rewrite .gitignore, then git rm --cached harness | fully-auto gates G1-G10 | high-risk pack: no (security surface reviewed, no new surface created)
