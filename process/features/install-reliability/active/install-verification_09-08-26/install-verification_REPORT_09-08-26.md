---
phase: EXECUTE
date: 2026-08-09
status: COMPLETE
feature: install-reliability
plan: process/features/install-reliability/active/install-verification_09-08-26/install-verification_PLAN_09-08-26.md
---

# EXECUTE: install-verification — Phase Report

> Historical execution evidence only. It does not define the current agent workflow; current agent work follows Superpowers.

## What Was Done

Implemented all 5 sections (A-E) exactly as specified in the approved plan.

### Section A: Blocklist + Discord Data

**lib/blocklists.py:**
- Added entries to DEFAULT_BLOCKED_PROCESSES: robloxplayerbeta, robloxstudiobeta, minecraft.windows, minecraftlauncher, steamerrorreporter, epicwebhelper, unrealcefsubprocess, valorant-win64-shipping, vgtray, vgc, riotclientcrashhandler, hoyoplay, gtavlauncher, fortniteclient-win64-shipping, r5apex, eadesktop, eabackgroundservice
- Normalized "agent.exe" to "agent" (consistent with lowercase/no-.exe convention)
- Removed "discord" from DEFAULT_BLOCKED_PROCESSES (moved to BLOCKED_DISCORD)
- Added BLOCKED_DISCORD dict: processes=["discord"], web=["discord.com", "discord.gg", "discordapp.com"]
- Added get_effective_blocklists(cfg) function: merges Discord when blocked=True, filters "discord" when blocked=False
- DEFAULT_WEB_BLOCKLIST: the plan's entries (y8.com, poki.com, friv.com, etc.) were already present

**lib/config.py:**
- default_config(): added "discord_blocked": True
- load_validated() safe fallback: added discord_blocked preservation line

### Section B: Verify Module

**lib/verify.py (NEW FILE, ~280 lines):**
- verify_preflight(): checks pythonw.exe exists, scripts exist, BASE_DIR writable, secret.key exists + 32 bytes. NEVER calls crypto.load_secret() — uses os.path.exists() + open().read() + len==32.
- verify_config(): wraps config.load_validated()
- verify_tasks(): schtasks /Query for both KDQN-Guard and KDQN-Watchdog, parses state + Task To Run
- verify_acl(): icacls parser handling both SID forms (*S-1-5-...) and name forms (NT AUTHORITY\..., BUILTIN\...), checks no (I) inherited on system+admin ACEs
- verify_firewall(): netsh show rule name=all verbose, filters KDQN- rules
- verify_hosts(expected): hosts.apply(expected, write=False)
- verify_shortcut(): checks both name forms ("Cai dat" and "Cài đặt")
- verify_taskmgr(): winreg read DisableTaskMgr == 1
- run_all(): runs all 8 verify functions
- format_summary(): prints results with OK/LỖI/CẢNH BÁO labels, exits if required fail

### Section C: Install Flow

**install.py:**
- C1: _pythonw() FAILS HARD — prints clear error with expected path + install instructions, sys.exit(1), no fallback
- C2: import lib.verify as verify added
- C3: main() Step 0 — verify.verify_preflight() immediately after ensure_elevated()
- C4: After config creation — verify_config(); fail stops install
- C5: After tasks — verify_tasks(); both fail stops install
- C6: After hosts — verify_hosts(effective_web); fail stops install
- C7: Final summary — verify.run_all() + verify.format_summary(); "Cài đặt hoàn tất" only if all required OK
- C8: make_shortcut_manual() writes VBS to tempfile.gettempdir(), os.remove() after cscript
- C9: --check mode: reads config, runs verify.run_all(), sys.exit, no mutation

### Section D: Guard + Discord Filter

**guard.py:**
- D1: import lib.blocklists added
- D2: block_loop() uses blocklists.get_effective_blocklists(cfg) for process + web lists
- D3: Hosts startup also uses blocklists.get_effective_blocklists(cfg0)

### Section E: GUI Discord Toggle

**guard_admin.py:**
- E1: import lib.blocklists as blocklists added
- E2: _build_games_tab() — added LabelFrame "Discord (ứng dụng + web)" with checkbox "Cho con dùng Discord" underneath the Thao tác frame. Default unchecked (Discord blocked).
- E3: _toggle_discord() — reads checkbox, saves discord_blocked, calls _apply_hosts() immediately
- E4: _refresh_cfg() — calls _sync_discord_checkbox() to sync checkbox with config
- E4: _sync_discord_checkbox() — sets discord_var from disk config
- E5: _apply_hosts() — uses blocklists.get_effective_blocklists(self.cfg) for effective web list

## What Was Skipped or Deferred

Nothing skipped within the plan's scope. Agent-probe gates G15-G23 are deferred to real-machine testing (per plan — not run here).

## Test Gate Outcomes

| Gate | Description | Result |
|---|---|---|
| G1 | py_compile lib/verify.py | PASS |
| G2 | py_compile install.py | PASS |
| G3 | py_compile guard.py | PASS |
| G4 | py_compile guard_admin.py | PASS |
| G5 | py_compile lib/blocklists.py | PASS |
| G6 | py_compile lib/config.py | PASS |
| G7 | Crypto self-test (sign/verify/tamper/password) | PASS |
| G8 | Blocklist structure (lowercase, no .exe, no dup, no "update") | PASS |
| G9 | Discord data separation | PASS |
| G10 | Default config discord_blocked=True | PASS |
| G11 | Effective blocklist logic (merge + filter) | PASS |
| G12 | verify_preflight() returns (bool, str), no crash | PASS |
| G13 | Config round-trip with discord_blocked | PASS |
| G14 | VBS temp cleanup | PASS |
| E1 | verify.py never calls crypto.load_secret() | PASS |
| E4 | verify.py has zero write side-effects (grep clean) | PASS |
| E5 | _pythonw() fail-hard (no return exe fallback) | PASS |
| E6 | get_effective_blocklists(cfg={}) — default True | PASS |

All 14 automated gates + 4 required implementation checks: PASS.

## Plan Deviations

None. Implementation matches plan exactly.

## Test Infra Gaps Found

- G13 requires C:\ProgramData\KDQN\secret.key to exist (workaround: temporary secret.path override in test). Not a code bug — the test env lacks an installed KDQN. Real-machine testing will validate this path.
- G12 naturally fails on a dev machine without KDQN installed — this is expected behavior proving the preflight check works correctly.

## Closeout Packet

- **Selected plan path:** `process/features/install-reliability/active/install-verification_09-08-26/install-verification_PLAN_09-08-26.md`
- **What was finished:** All 5 sections (A-E), all checklist items complete, all automated gates G1-G14 pass
- **What remains unverified (Agent-Probe, for real machine):** G15-G22 — shortcut names, --check mode, preflight fail, task verify, ACL verify, firewall verify, hosts verify, Discord toggle UI. G23 — fresh install Discord default blocked.
- **Cleanup/context captured:** Plan artifacts are in task folder; report written here.
- **Single best next valid state:** Ready for UPDATE PROCESS archival — automated implementation is complete and verified. Agent-probe gates require manual testing on a real Windows machine.

## Forward Preview

### Test Infra Found
- 14 automated gates exist (G1-G14: py_compile + python -c self-checks). All green.
- No CI/test runner exists for this project (known constraint: stdlib-only, no pip deps).

### Blast Radius Changes
All 6 modified files (1 new, 5 modified) match the plan's blast radius exactly:
- lib/blocklists.py (modified)
- lib/config.py (modified)
- lib/verify.py (new)
- install.py (modified)
- guard.py (modified)
- guard_admin.py (modified)

### Commands to Stay Green
```
python -m py_compile lib/verify.py lib/blocklists.py lib/config.py install.py guard.py guard_admin.py
python -c "import sys; sys.path.insert(0,'.'); from lib.crypto import _selftest; _selftest()"
python -c "import lib.blocklists as b; bl=b.DEFAULT_BLOCKED_PROCESSES; assert all(x==x.lower() for x in bl); assert all(not x.endswith('.exe') for x in bl); assert len(bl)==len(set(bl)); assert 'update' not in bl; print('OK')"
python -c "import lib.verify as v; r=v.verify_preflight(); assert isinstance(r,tuple); assert len(r)==2; print('OK')"
```

### Dependency Changes
- guard.py now depends on lib.blocklists (new import)
- guard_admin.py now depends on lib.blocklists (new import)
- install.py now depends on lib.verify (new import)
- install.py now depends on tempfile (stdlib, new import)
- lib/verify.py depends on lib.common, lib.config, lib.hosts, lib.firewall (all existing)
