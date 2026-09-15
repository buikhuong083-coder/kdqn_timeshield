---
name: plan:block-enforcement-persistence
description: "Standard COMPLEX plan for persistent block enforcement, timer-safe guard state, and one protected Windows Task Scheduler lifecycle."
date: 28-08-26
feature: guard-lifecycle
phase: PLAN
metadata:
  node_type: memory
  type: plan
---

# KDQN TimeShield - Block Enforcement Persistence Plan

**Date:** 28-08-26  
**Complexity:** COMPLEX - one tightly coupled execution stream  
**Feature:** guard-lifecycle  
**Status:** [PLANNED]  
**Locked SPEC:** `process/features/guard-lifecycle/active/block-enforcement-persistence_28-08-26/block-enforcement-persistence_SPEC_28-08-26.md`  
**Authoritative approach:** scheduled headless guard plus separate admin GUI

> Workflow boundary: this feature plan defines product contracts and verification gates only. It does not require a mode tag, external agent, hook, or orchestrator; current agent work follows Superpowers.

Date: 28-08-26
Status: PLANNED
Complexity: COMPLEX

## Quick Links

- [Context and Goals](#context-and-goals)
- [Execution Brief](#execution-brief)
- [Architecture Decisions](#architecture-decisions-final)
- [State and Configuration Contract](#state-and-configuration-contract)
- [RFCs](#rfcs-sequential)
- [Implementation Checklist](#implementation-checklist)
- [Acceptance Criteria](#acceptance-criteria-mapped-to-spec)
- [Verification Evidence](#verification-evidence)
- [Resume and Execution Handoff](#resume-and-execution-handoff)
- [Validate Contract](#validate-contract)

## Context and Goals

KDQN TimeShield currently treats the guard as an on-demand, session-owned process. The current guard enforces process and hosts blocking only while a timer is active, exits when no session exists, and unblocks hosts outside sessions. The current GUI spawns and kills that process. The installer creates firewall rules but writes an empty hosts zone and does not create the persistent current task required by this SPEC. The current configuration fallback also copies tampered list values, and `lib/config.py:check_password` accepts any password when the password file is missing.

This plan changes the lifecycle to one persistent, headless guard launched and restarted by one protected Task Scheduler task. The GUI remains an administrator control surface and never owns, spawns, or kills the persistent guard. Blocking state is persisted independently from timer state. The installer applies the configured effective blocklists immediately, creates and verifies the current task, and reports failure instead of claiming success when the operating-system boundary cannot be proven.

The implementation must preserve the product's existing security model and compatibility requirements:

- Windows 10/11 only; Python standard library at runtime; no service and no new third-party runtime dependency.
- Shipped UI and user-facing messages remain English.
- Config signing, ACL protection, UAC elevation, existing blocklist editing, and Discord merge behavior remain compatible.
- Automated tests never mutate the real hosts file, firewall, registry, or Task Scheduler.
- Real Windows lifecycle checks run only as explicitly identified hybrid or agent-probe gates on an isolated test machine.
- Existing stale context documents are evidence of prior assumptions, not current behavior. Context correction is post-execution UPDATE PROCESS work and is not part of this plan artifact write.

### Goals

1. Establish `blocking_enabled=True` and active configured process/domain protection immediately after installation.
2. Keep blocking enforcement available with no timer, during running and paused timers, after expiry, after logout/login, and after guard restart.
3. Keep timer state independent from blocking state, including when blocking is disabled and re-enabled.
4. Request the expiry lock once per persisted expiry event and avoid repeatedly locking after login or restart once the lock request has completed.
5. Use one protected current Task Scheduler task to start/restart the guard and add singleton protection beyond stale PID handling.
6. Make invalid or tampered settings fail safe with trusted built-in lists, blocking, and a lock request without trusting attacker-controlled list values.
7. Make install, diagnostics, packaging, and uninstall verify the same contracts.

### Current evidence used

- `guard.py`: `compute_enforcement` currently depends on a valid active timer; `blocking_worker` clears hosts outside active sessions; `main` exits when no session exists; expiry/tamper lock behavior is process-local.
- `guard_admin.py`: `_spawn_guard`, `_kill_guard`, `_do_reset`, `_do_pause`, and `_apply_hosts` couple GUI actions to the on-demand guard and timer state; there is no global blocking control.
- `install.py`: default config is created, firewall rules are created, hosts is deliberately emptied, and no current Task Scheduler task is created.
- `uninstall.py`: current code deletes only legacy task names, can race a running guard, and kills the PID without the new persistent-task stop protocol.
- `lib/config.py`: defaults lack `blocking_enabled` and persisted expiry state; invalid fallback copies untrusted blocklists; missing password file is fail-open.
- `lib/verify.py`: `verify_tasks()` only checks legacy tasks and treats task checks as advisory.
- `lib/blocklists.py`, `lib/hosts.py`, `lib/firewall.py`, `lib/windows.py`, and `lib/common.py`: existing effective-list, marked-hosts, prefixed-firewall, command-wrapper, path, process-identity, and Win32 interaction patterns are the reuse baseline.
- `packaging/*.spec`, `packaging/build.ps1`, and `packaging/kdqn-timeshield.iss`: packaged entry points route to shared installer/uninstaller authority; hidden imports and runtime documentation must reflect any new task helper.
- Completed `guard-on-demand` plan: historical and superseded; use only to understand existing lifecycle decisions and known residual risks.
- Active packaging and install-verification plans: reference-only; neither is the selected plan for this task.

## Phase Completion Rules

This is a standard COMPLEX plan with sequential RFC gates. Each RFC is a phase boundary for execution purposes. An RFC is not complete until all five conditions below are evidenced:

1. **Integration test:** its contract works with the already-completed RFCs and the next consumer boundary.
2. **Manual or OS test:** the required user or Windows operation is performed when the RFC has a hybrid or agent-probe gate.
3. **State verification:** persisted config, task metadata, hosts/firewall state, or packaging output is inspected as applicable.
4. **Error handling:** the RFC's specified failure scenarios are exercised or explicitly recorded as pending at the correct tier.
5. **User confirmation:** the executor presents a post-RFC summary and the user confirms the tested behavior before the next RFC starts.

Status meanings:

- `[PLANNED]` - not started.
- `[CODE DONE]` - implementation exists but the RFC is not end-to-end verified.
- `[TESTING]` - implementation is under verification.
- `[VERIFIED]` - automated and required hybrid/probe evidence is green and the user confirmed the result.
- `[BLOCKED]` - an unresolved issue prevents the RFC gate from passing.

Every RFC report must record: manual steps performed, state/task/file evidence, errors encountered and fixed, remaining hybrid/probe results, and the user's confirmation. No RFC may be marked `[VERIFIED]` from compilation or file existence alone.

## Execution Brief

### RFC-001 - State model, config migration, and fail-safe policy

**What happens:** Add the persisted blocking and expiry-lock fields, normalize backward-compatible valid configs, replace the unsafe tampered-config fallback with trusted built-in defaults, and define pure policy decisions that do not touch Windows.

**Integration points:** `lib/config.py` supplies normalized state to `guard.py`, `guard_admin.py`, `install.py`, and `lib/verify.py`; `lib/blocklists.py` remains the source of trusted built-in lists and Discord merging.

**Test:** Run the new stdlib-only state suite, `python guard.py --selftest`, and the crypto self-test. Exercise fresh, legacy, tampered, invalid, running, paused, expired, and toggle transitions with temporary config data and faked system adapters only.

**Verify:** Signed config round trips with the new fields; legacy configs gain `blocking_enabled=True` without losing timer or custom lists; invalid config returns built-in lists only and `ok=False`; expiry state can be persisted atomically.

**Done when:** Pure state gates are green, the schema migration rules are unambiguous, and the user confirms the state behavior summary.

### RFC-002 - Persistent Task Scheduler lifecycle and headless guard

**What happens:** Add one scheduler authority and convert the guard into a persistent, headless reconciler. The task starts the installed guard, restarts it after failure, ignores duplicate instances, and is not controlled by GUI process ownership.

**Integration points:** `lib/tasks.py` builds/verifies the exact source or frozen action; `install.py` creates and starts it; `lib/verify.py` verifies it; `uninstall.py` disables, ends, verifies, and deletes it; `guard.py` uses the mutex and state policy.

**Test:** Pure tests cover task XML/action construction, task-output parsing, mutex decision logic through fakes, guard policy transitions, and lock-once state. An isolated Windows probe verifies task XML, enabled state, exact action, restart behavior, login recovery, and duplicate prevention.

**Verify:** `KDQN-TimeShield-Guard` is the only current task; legacy names are cleanup-only; action paths point into the protected installed app; task is highest-run-level, SYSTEM-owned, enabled, restart-configured, and configured to ignore new instances.

**Done when:** The guard continues with no timer, preserves blocking after expiry, does not relock after a completed expiry event, and the user confirms the login/restart probes.

### RFC-003 - Admin GUI and consistent blocking toggle

**What happens:** Replace GUI guard ownership with config/task control, add a password-gated blocking toggle, and reconcile process, hosts, and KDQN firewall rules from the same desired state without changing timer fields.

**Integration points:** GUI writes signed config through `lib/config.py`, calls the shared blocking reconciliation surface, and may request task diagnostics/run-now only through the scheduler authority; it never calls `Popen` or `taskkill` for the persistent guard.

**Test:** Fully automated tests cover password success/failure, missing password file, toggle transitions, timer preservation, and fake OS reconciliation. A Windows GUI probe confirms visible state, password gating, immediate behavior, and no GUI-owned guard process.

**Verify:** Enabled means configured process killing, hosts entries, and prefixed firewall rules are enabled/reconciled; disabled means those three enforcement channels are disabled/cleared while timer state is byte-for-byte unchanged except for its signature update.

**Done when:** The user confirms toggle-off/on behavior, expiry while disabled, and timer preservation.

### RFC-004 - Install, diagnostics, uninstall, migration, and packaging

**What happens:** Make installation establish protection before any timer, create and verify the task, preserve custom lists and Discord behavior, report task/OS failures, and make uninstall race-safe. Update verification and packaged hidden imports/docs to use the same shared scheduler authority.

**Integration points:** Installer ordering is config migration -> payload -> firewall/hosts desired state -> task create/start -> verification; uninstall ordering is task disable/end/delete -> guard absence -> hosts/firewall/registry cleanup -> payload/data cleanup. Packaged and source entry points call the same authorities.

**Test:** Pure mocked install/uninstall orchestration tests prove ordering and rollback decisions. Hybrid isolated-VM install/uninstall verifies fresh install, old config repair, packaged/source action paths, task presence, immediate blocklists, and no residual task after uninstall.

**Verify:** Installation does not print success or return zero when task creation/start/action verification fails. Uninstall does not delete payload while the task can restart the guard; if stop/delete cannot be proven, it leaves protection in place and returns failure.

**Done when:** Source and packaged paths are contract-equivalent and the user confirms the isolated-machine install/uninstall report.

### RFC-005 - Full regression, evidence, and handoff

**What happens:** Run all fully automated gates, then execute the required hybrid and agent-probe matrix on the approved isolated Windows environment. Reconcile any deviations before closeout.

**Integration points:** All SPEC acceptance criteria map bidirectionally to named gates in [Verification Evidence](#verification-evidence); all four preceding RFCs must be `[VERIFIED]` before this gate can pass.

**Test:** Run the exact automated commands in the test matrix, then perform the clean install, toggle, timer, logout/login, restart, tamper, duplicate, failure-injection, packaging, and uninstall probes.

**Verify:** Collect command output, task XML/query output, config snapshots, hosts/firewall snapshots, logs, exit codes, and user confirmation. Do not classify an unrun OS probe as PASS.

**Done when:** Every developed behavior has a Fully-Automated, Hybrid, or Agent-Probe proving strategy; no developed behavior is terminally classified as Known-Gap.

**Expected outcome:**

- One enabled `KDQN-TimeShield-Guard` task starts/restarts one headless guard.
- Blocking defaults to enabled and is active before a timer is entered.
- Blocking, timer, pause, and expiry are separate persisted concerns.
- Timer expiry requests a lock without clearing blocking and does not repeatedly relock after login/restart once complete.
- Invalid/tampered config uses only trusted built-in lists, keeps blocking on, and requests a safe-mode lock.
- GUI controls state but never owns or kills the persistent guard.
- Install and uninstall report verifiable outcomes and preserve safe partial-failure behavior.

## Phased / Sequential RFC Workflow

This is not a phase program and must produce exactly one plan artifact. The RFCs are sequential gates inside that artifact.

For each RFC, the executor follows this order and pauses at the stated boundary:

1. **Pre-RFC research:** reload this plan, the locked SPEC, relevant prior RFC report, the routed context files, and the concrete source touchpoints. Confirm the current implementation still matches the plan.
2. **Research handoff:** report current findings, blockers, changed line locations, and any evidence that would invalidate a contract. Stop for explicit user approval before implementation.
3. **Contract lock:** restate the exact functions, fields, external commands, error policy, and proving gates for that RFC. If the contract changes, return to PLAN and document the change before coding.
4. **Implementation:** execute only the approved RFC checklist. No source, schema, task, or packaging scope may be added silently.
5. **Testing and verification:** run all Fully-Automated gates first, then eligible Hybrid/Agent-Probe gates. Fully-Automated failures must be fixed and rerun.
6. **Post-RFC handoff:** present `What's Functional Now`, `What Was Tested`, `What You Can Test`, unresolved concerns, and `Ready For`. Wait for user confirmation.

No RFC may proceed while its predecessor is only `[CODE DONE]`, while a required fully automated gate is failing, or while a task/config contract is ambiguous.

## Non-Goals and Constraints

### Non-goals

- No Windows Service, service-wrapper, database, web server, or third-party runtime dependency.
- No blocking of all Internet traffic, all domains, all Windows processes, or unlisted applications.
- No guarantee against custom DNS, DoH, direct-IP access, process renaming, boot media, reinstallation, or an administrator with full machine control.
- No redesign of blocklist editing or Discord policy beyond preserving the existing effective merge/filter behavior.
- No GUI redesign beyond the minimum clear blocking state/toggle and accurate timer/guard/task status.
- No automated mutation against the real machine.
- No modification of the locked SPEC in this task.

### Hard constraints

- All external commands use `lib/common.py:run_cmd`; no direct shell invocation from application code.
- All user-facing UI, installer output, diagnostics, and new log messages are English.
- Config writes remain signed and atomic; ACL behavior remains enforced for admin writes.
- Trusted built-in fallback lists are the constants in `lib/blocklists.py`, including the existing Discord merge behavior. Tampered list values are never copied into safe-mode state.
- The current task name is exactly `KDQN-TimeShield-Guard`. `KDQN-Guard` and `KDQN-Watchdog` remain legacy cleanup names only.
- The persistent guard is not started with `guard_admin.py`'s `subprocess.Popen`, and normal GUI actions never call `taskkill` on it.
- The protected installed action points to `C:\ProgramData\KDQN-TimeShield\app` in source installs or the installed frozen Guard executable in packaged installs; it must not point to the writable repository.
- `blocking_enabled` and expiry state must be backward-compatible additions; existing custom process/domain lists and `discord_blocked` values remain intact when the config signature is valid.

## Architecture Decisions (Final)

1. **One current scheduled task:** use only `KDQN-TimeShield-Guard` for logon start and restart-on-failure. Do not create a second watchdog task. This minimizes lifecycle ownership and makes task verification unambiguous.
2. **Headless persistent guard:** the guard remains alive when there is no timer, when a timer is paused, and after expiry. It reconciles blocking continuously and owns no GUI window. The existing overlay is removed from the persistent path or made optional without making enforcement depend on tkinter.
3. **Scheduler identity and action:** register the task at highest run level under SYSTEM with an enabled logon trigger, exact executable/arguments, `MultipleInstancesPolicy=IgnoreNew`, `StartWhenAvailable`, no execution time limit, and restart-on-failure settings. Source mode uses the installed `pythonw.exe` plus installed `guard.py`; frozen mode uses the installed Guard executable.
4. **Defense in depth for singleton:** retain PID diagnostics but acquire a named global Windows mutex before writing the PID. A duplicate exits without deleting the winner's PID. Scheduler single-instance policy and mutex protect against scheduler/manual/rapid-restart duplication; PID identity checks protect GUI diagnostics and uninstall cleanup from stale PID reuse.
5. **Desired-state blocking:** `blocking_enabled` is the single persisted desired state for process, hosts, and KDQN firewall enforcement. The guard and GUI use one reconciliation path. Disable means no process killing, an empty KDQN hosts zone, and disabled KDQN-prefixed firewall rules; enable reverses all three without deleting user configuration or rules.
6. **Independent timer state:** timer fields are never changed by blocking toggle operations. Start/reset/pause/resume change only timer fields and the expiry-lock state needed for timer correctness. Blocking remains enabled across timer transitions unless the administrator explicitly changes it.
7. **Persisted expiry lifecycle:** add an explicit expiry lock state with `none`, `pending`, and `locked` values. On expiry, persist terminal timer state and `pending` before requesting `LockWorkStation`; after a successful request, persist `locked`. A completed `locked` state prevents repeated lock requests after login/restart. A failed request remains pending, is logged, and is retried only through a bounded retry policy, never a tight loop.
8. **Fail-safe invalid config:** invalid/missing/tampered config returns a trusted default configuration and `ok=False`; it does not preserve any attacker-controlled list, toggle, timer, or Discord value. The guard keeps built-in blocking active and issues one safe-mode lock request per guard process, then continues protection instead of exiting and leaving the machine unprotected.
9. **Password fail-closed:** a missing, empty, malformed, or unverifiable `admin.hash` rejects login and every sensitive action. No password-file absence grants access. The GUI reports the recovery condition without modifying config.
10. **Install-before-use:** installation writes/migrates signed config, applies effective hosts and enabled firewall state, creates/starts/verifies the current task, and only then reports success. A task or required protection verification failure returns nonzero and is explicit.
11. **Uninstall stops the source of recurrence:** uninstall first disables and ends the current task, waits for the guard to disappear using verified process identity, deletes and verifies the task, and only then removes hosts, firewall, registry policy, payload, and data. Failure to stop/delete aborts destructive cleanup and preserves protection.
12. **Pure policy boundary:** timer/blocking/fail-safe/expiry decisions are pure functions. Windows calls, command execution, file mutation, mutex acquisition, and lock requests are adapters that can be faked in stdlib tests.

## State and Configuration Contract

### Persisted fields

Existing fields remain: `remaining_seconds`, `deadline_epoch`, `session_started_epoch`, `paused`, `show_countdown`, `discord_blocked`, `blocklist`, `web_blocklist`, `block_everything_when_unsigned`, and `signature`.

Add exactly these lifecycle fields:

| Field | Type / allowed values | Default | Meaning | Mutation authority |
|---|---|---:|---|---|
| `blocking_enabled` | boolean | `true` | Desired enforcement state for process, hosts, and KDQN firewall rules | Password-gated GUI; trusted install migration |
| `expiry_lock_state` | `"none"`, `"pending"`, `"locked"` | `"none"` | Durable lifecycle of the current timer expiry lock request | GUI when starting/resetting timer; guard at expiry |

The existing `signature` remains the signature of the payload without the `signature` field. New fields are included in the signed payload. No field is added to represent a separate watchdog or a second timer.

### Normalization and migration

- A valid config missing `blocking_enabled` loads as `True` and is persisted with that field on the next trusted installer repair or GUI save. It must not discard custom lists, Discord preference, or timer fields.
- A valid config missing `expiry_lock_state` derives `none` for an unset, running, or paused timer. If an old non-paused timer deadline is already at or before `now`, migration derives `locked` to prevent an existing on-demand install from relocking repeatedly after login; the migration logs that an expired legacy timer was treated as already handled.
- A valid config with unknown lifecycle values is not accepted as normal state. It enters the invalid-config fail-safe path and uses trusted built-in defaults.
- A missing/corrupt/invalid-signature config returns trusted `default_config()` values with `blocking_enabled=True`, `expiry_lock_state="pending"` only for the in-memory safe-mode lock event, `ok=False`, and no untrusted list/timer values copied from the file. The implementation must not silently save an invalid file over the administrator's evidence.
- Install repair must create the current task when it is absent, preserve a valid existing config, and never recreate the config from defaults merely because the task is absent.

### Derived timer states

The pure policy layer exposes these states without adding a redundant persisted `timer_status` field:

| Derived state | Required fields | Blocking effect | Lock effect |
|---|---|---|---|
| `unset` | `paused=True`, `remaining_seconds<=0`, `deadline_epoch<=0`, `expiry_lock_state=none` | Follow `blocking_enabled` | No lock |
| `running` | `paused=False`, `deadline_epoch>now`, `expiry_lock_state=none` | Follow `blocking_enabled` | No lock |
| `paused` | `paused=True`, `remaining_seconds>0`, `expiry_lock_state=none` | Follow `blocking_enabled` | No lock |
| `expired-pending` | deadline at/before `now` or terminal zeroed fields with `expiry_lock_state=pending` | Follow `blocking_enabled` | Request lock under retry policy |
| `expired-locked` | `expiry_lock_state=locked` | Follow `blocking_enabled` | Never repeat for this timer until a new valid start |

### State transition matrix

| Event | Before | Persisted update | Enforcement | Required failure behavior |
|---|---|---|---|---|
| Fresh install | No config/task | Defaults, `blocking_enabled=true`, expiry `none`; effective lists applied; task created and run | Process, hosts, firewall on | Any required step failure is nonzero and not reported complete |
| Start valid minutes | Any non-invalid state | Set remaining/deadline/session start, `paused=false`, expiry `none`; preserve `blocking_enabled` | Reconcile current blocking state; timer runs independently | Invalid minutes or save failure leaves old state unchanged |
| Blocking enable | Any timer state | Password-gated `blocking_enabled=true`; no timer field changes | Kill configured processes, apply hosts, enable KDQN rules | Wrong/empty password no write; OS partial failure is surfaced and retried, with safe overblocking allowed |
| Blocking disable | Any timer state | Password-gated `blocking_enabled=false`; no timer field changes | Stop process killing, clear KDQN hosts zone, disable KDQN rules | Wrong/empty password no write; partial cleanup is reported and reconciled, never silently claimed complete |
| Pause | Running | Freeze remaining seconds, `paused=true`, deadline zero, expiry `none` | Continue or stop enforcement solely from `blocking_enabled`; do not clear hosts because of pause | Save failure leaves running timer and blocking state unchanged |
| Resume | Paused with remaining time | New deadline from frozen seconds, `paused=false`, expiry `none` | Continue current blocking state | No remaining time refuses resume and does not extend time |
| Timer expiry | Running deadline reached | Atomically terminalize timer and set expiry `pending` before lock | Keep configured blocking state | Save failure logs protection failure; lock is still requested once, with restart/retry evidence required |
| Lock succeeds | Expired pending | Set expiry `locked` | Keep configured blocking state | If completion save fails, keep in-memory latch, log durable-state failure, and diagnostics reports it |
| Login/restart | Any valid state | No timer/toggle reset | Task starts/restarts guard; guard restores selected state | Missing task/action/guard is a protection failure, not a silent pass |
| Invalid/tampered config | Any | Do not trust or overwrite file | Trusted built-in blocking plus lock request; continue headless | One safe-mode lock request per guard process; log invalid state and diagnostics failure |
| Uninstall | Any | No new config writes | Stop task/guard first, then remove system artifacts | If task cannot be stopped/deleted, abort destructive cleanup and return nonzero |

## High-Level Data Flow

1. Installer or GUI reads the signed config through `config.load_validated()`.
2. Config normalization produces trusted lifecycle fields for valid legacy config; invalid config produces built-in safe defaults and `ok=False`.
3. `blocklists.get_effective_blocklists()` merges or filters Discord exactly as today for valid and trusted default configs.
4. The pure guard policy evaluates `config_ok`, `blocking_enabled`, timer fields, current time, expiry-lock state, and prior in-process lock latches.
5. The guard reconciles process killing, the marked hosts zone, and prefixed firewall rule enabled state to the same `blocking_enabled` decision.
6. The guard separately advances the timer state. At expiry it persists `pending`, requests `LockWorkStation`, and persists `locked` after success.
7. The scheduler task re-launches the same installed headless action after eligible failures and ignores duplicate instances; the mutex prevents duplicate work even when the scheduler/manual boundary races.
8. The GUI authenticates the administrator, persists only the requested timer or blocking change, and asks the same reconciliation helpers to converge OS state. It does not own guard lifetime.
9. Verification reads config, task metadata/XML, process identity, hosts, firewall, ACL, and packaging output without mutating system state except explicitly scoped isolated-machine probes.

## Security Posture

### Trust boundaries

- The signed config and ACL remain the trust boundary for administrator-selected state. Only a valid signature permits user-selected lists and toggle values.
- Invalid/tampered config is untrusted input. Safe mode uses constants from `lib/blocklists.py`; never use tampered `blocklist`, `web_blocklist`, `discord_blocked`, or `blocking_enabled` values in fallback enforcement.
- The task runs at highest privilege under SYSTEM and points to the protected installed payload. The GUI is a separate elevated admin surface and does not become the guard supervisor.
- The global mutex is a local process-liveness boundary, not a security boundary by itself. Task identity, installed-payload ACLs, UAC, and existing process/registry protections remain necessary.

### Threats and mitigations

| Threat | Mitigation | Residual |
|---|---|---|
| Child edits config/list/toggle | ACL + HMAC; invalid input falls back to built-in blocking and lock | Full administrator can bypass software |
| Child kills/restarts guard | SYSTEM/highest task, HKLM session policies where already supported, named mutex, scheduler restart | Elevated administrator can stop it |
| Stale PID kills unrelated process | PID is diagnostic only; `windows.is_pid_guard` checks identity; mutex guards ownership | OS identity query may be unavailable; fail closed for kill decisions |
| Duplicate guard instances | Task XML `IgnoreNew` plus global mutex; duplicate exits before PID cleanup | A hostile elevated administrator can bypass mutex |
| Tampered list weakens safe mode | Safe fallback ignores all tampered list values and uses built-in constants | Built-in list remains finite and documented |
| Toggle changes only one channel | Shared reconciliation and per-channel result reporting; guard retries desired state | Temporary partial state may overblock until repaired |
| Expiry lock loop | Persisted pending/locked state plus in-process latch and bounded retries | If state completion cannot be written, restart may need one additional request |
| Uninstall task race | Disable, end, wait, verify absence, delete, verify again before payload removal | External elevated actor can race uninstall |
| Missing password file | `check_password` rejects missing/empty/malformed file; no fail-open path | Recovery requires trusted reinstall/admin procedure |

### Security verification requirements

- Verify no new direct `subprocess` calls bypass `common.run_cmd` for application command execution.
- Verify no GUI path calls `Popen` or `taskkill` for the persistent guard.
- Verify no safe-mode code copies list or toggle values from invalid config.
- Verify task action is never the repository path after installation.
- Verify a duplicate guard cannot delete the winning instance's PID file.
- Verify uninstall failure never leaves a restart-capable task pointing at deleted payload.

## Component Details

### `lib/config.py`

- Extend `default_config()` with `blocking_enabled=True` and `expiry_lock_state="none"`.
- Add one normalization path for valid legacy configs; preserve valid custom lists, Discord field, and all timer fields.
- Replace current invalid fallback copying with trusted defaults only and return `ok=False`.
- Add explicit atomic persistence support for guard-owned expiry state without unnecessarily changing ACLs when the caller is SYSTEM.
- Make `check_password()` fail closed on missing, empty, malformed, or unreadable password files.
- Preserve HMAC signing and atomic write semantics; ensure all new fields are signed.

### `lib/tasks.py` (new)

- Own the current task name, legacy-name list, installed action resolution, task XML construction, task create/update, run-now, query, disable/end/delete, and read-only verification.
- Use `common.run_cmd` for every `schtasks` command and temporary XML cleanup through standard-library file APIs.
- Normalize source and frozen actions into a verifiable command/arguments/working-directory contract.
- Parse task XML/query output without assuming localized human text when XML is available; human-readable query output remains diagnostic evidence.
- Expose pure XML/action/parser helpers for tests without executing `schtasks`.

### `guard.py`

- Become a persistent headless guard; no exit merely because no timer exists.
- Acquire the named mutex before writing `guard.pid`; release it on shutdown. A duplicate exits without cleanup of the winning PID.
- Evaluate pure policy separately for blocking and timer/lock state.
- Reconcile process, hosts, and firewall state based only on `blocking_enabled` from valid config or trusted fail-safe defaults.
- Keep blocking after pause, expiry, login, and restart when enabled.
- Persist expiry pending before lock, persist locked after successful lock, and keep bounded retry/latch state when lock or persistence fails.
- Keep safe-mode blocking active after a tampered config lock request rather than exiting and leaving no enforcement.
- Preserve clock-drift protection and existing Task Manager/session-policy behavior where compatible with a persistent guard; never clear persistent blocking during ordinary guard cleanup.
- Retain or update in-file self-tests so `python guard.py --selftest` remains a supported pure check.

### `guard_admin.py`

- Add a clearly labeled blocking state and password-gated enable/disable control.
- Revert UI state on failed authorization; empty and incorrect passwords never call the state mutation callback.
- Remove `_spawn_guard`/`_kill_guard` ownership of the persistent guard. Timer operations save config and rely on the scheduled guard; they may request a task run only through `lib/tasks.py` when the contract explicitly requires recovery.
- Do not clear hosts on pause/reset. Timer actions must not mutate `blocking_enabled` or expiry state except start/reset rules.
- Apply all three enforcement channels through the shared reconciliation helper and display partial failures clearly.
- Show scheduler/guard state in diagnostics, including task absent/disabled/wrong action, duplicate/guard missing, and expiry lock persistence failures.
- Preserve blocklist editing and Discord toggle semantics, including effective-list merge behavior.

### `install.py`

- Keep source and frozen installs on the same authority path.
- Preserve valid existing config and migrate missing lifecycle fields; initialize fresh installs with blocking enabled and expiry state none.
- Apply effective configured hosts immediately and create/enable applicable firewall rules before declaring protection active.
- Create/update, run, and verify the one current scheduler task after the installed action exists.
- Make current-task verification required for successful install; retain legacy-task cleanup as separate cleanup behavior.
- On task creation/start/action verification failure, return nonzero, log the exact failure, and do not print a successful completion message.
- Ensure source mode action uses installed `pythonw.exe` and app-dir `guard.py`; frozen mode action uses installed Guard executable.

### `uninstall.py`

- Use the scheduler authority to disable and end the current task, wait for verified guard absence, delete the task, and verify it is gone.
- Retain stale PID safety; never kill an unrelated process when identity cannot be proven.
- Only after task recurrence is stopped, remove hosts block zone, KDQN firewall rules, DoH policy, task-manager policy, payload, data, and shortcuts according to source/frozen mode.
- Abort or return nonzero before destructive payload removal if the current task or guard cannot be stopped safely.
- Delete legacy task names as cleanup after the current task contract is handled.

### `lib/firewall.py`, `lib/hosts.py`, `lib/windows.py`, `lib/common.py`, `lib/verify.py`

- `lib/firewall.py`: add exact-rule enable/disable/reconcile helpers for all `KDQN-TimeShield-` rules; preserve prefix naming and read-only listing.
- `lib/hosts.py`: preserve marked-zone behavior and expose a clear, testable reconciliation result for enabled effective domains versus empty disabled state.
- `lib/windows.py`: add named-mutex adapter and retain safe PID identity checks; make lock result and process/task queries observable to callers.
- `lib/common.py`: add current task/mutex constants and any shared installed-action path helpers without duplicating path resolution.
- `lib/verify.py`: verify the current task's existence, enabled state, run level/identity, action path/arguments, restart/single-instance settings, and legacy cleanup status; make task failure visible in install summary.

### Packaging

- Add `lib.tasks` to the hidden-import lists in `packaging/pyinstaller_admin.spec`, `packaging/pyinstaller_guard.spec`, `packaging/pyinstaller_install.spec`, and `packaging/pyinstaller_uninstall.spec` when the new helper is imported by those entry points.
- Update `packaging/README.md` to describe one current task, source/frozen action resolution, immediate block application, and the clean-VM requirement.
- Inspect `packaging/kdqn-timeshield.iss`, `packaging/build.ps1`, `packaging/install_bootstrap.py`, and `packaging/uninstall_bootstrap.py`; change them only if the shared authority/action layout requires it. The plan does not add installer-side duplicated security mutations.

## Public Contracts

### Internal module contracts

- `config.load_validated(path=None)` returns `(normalized_cfg, ok)`. `ok=False` means the caller must use the returned trusted safe defaults and must not trust the file's list/toggle/timer fields.
- `config.check_password(password, path=None)` returns `False` for missing, empty, malformed, unreadable, or incorrect password files/passwords; it never fails open.
- The pure policy function in `guard.py` returns deterministic blocking/timer/lock decisions from config, config validity, current time, persisted expiry state, and explicit in-process latches. It has no Windows/file/command side effects.
- The blocking reconciliation surface returns per-channel outcomes for process, hosts, and firewall operations and an aggregate success flag. Failure cannot be mistaken for successful protection.
- `lib.tasks` exposes one canonical task name and action/verification contract. All callers use it rather than constructing `schtasks` arguments independently.
- `verify.run_all()` includes a current-task result and distinguishes current-task failure from legacy-task cleanup warnings.

### Config contract

- New fields are signed and atomically written.
- Missing `blocking_enabled` means enabled for valid legacy configs.
- Missing `expiry_lock_state` is derived using the migration rules above.
- Invalid/tampered config never trusts attacker-controlled list, Discord, blocking, or timer values.
- Toggle operations do not alter `remaining_seconds`, `deadline_epoch`, `session_started_epoch`, or `paused`.

### Task contract

- Name: `KDQN-TimeShield-Guard`.
- One enabled task only; `KDQN-Guard` and `KDQN-Watchdog` are legacy cleanup names.
- Trigger: interactive user logon; task is also manually run by installation after successful registration. Restart-on-failure is task settings, not a second watchdog task.
- Principal: SYSTEM, highest available run level, protected installed action.
- Action: exact installed source or frozen Guard path; no repository path; working directory is the installed app directory.
- Settings: ignore new instances, start when available, no finite execution timeout, bounded restart-on-failure settings.
- Lifecycle authority: install creates/updates/runs/verifies; guard runs; GUI reads/requests diagnostics only; uninstall disables/ends/deletes/verifies.

### Backward compatibility contract

- Existing config lists, Discord merge/filter behavior, timer fields, signed format, and installed paths remain usable.
- Existing installs with no current task are repaired by installer rerun or trusted installation repair; no second task is created.
- Existing installs missing `blocking_enabled` become enabled by default.
- Existing legacy tasks are deleted by install/uninstall cleanup but are not treated as current functionality.
- Source and packaged installations use the same lifecycle authority and verification semantics.

## Touchpoints

### Files to modify

- `guard.py` - persistent headless loop, pure policy, mutex/PID ownership, enforcement reconciliation, expiry-lock persistence, and selftests.
- `guard_admin.py` - password-gated blocking toggle, timer-only controls, scheduler diagnostics, and removal of GUI guard ownership.
- `install.py` - immediate block application, config migration, current-task creation/start/verification, and required failure reporting.
- `uninstall.py` - current-task stop/delete/verify ordering, race-safe guard cleanup, and protected rollback boundary.
- `lib/common.py` - current task/mutex constants and shared installed-action paths.
- `lib/config.py` - lifecycle defaults, migration, safe fallback, atomic guard-state persistence, and fail-closed password checks.
- `lib/firewall.py` - prefixed-rule enable/disable/reconciliation operations.
- `lib/windows.py` - named mutex adapters and compatible guard identity/lock observability.
- `lib/verify.py` - current task and lifecycle verification integrated into install/diagnostics.
- `lib/tasks.py` - new shared Task Scheduler authority for action resolution, XML, lifecycle, and verification.
- `tests/test_guard_lifecycle.py` - new stdlib-only pure and mocked test suite.
- `packaging/pyinstaller_admin.spec`, `packaging/pyinstaller_guard.spec`, `packaging/pyinstaller_install.spec`, `packaging/pyinstaller_uninstall.spec` - hidden import parity for `lib.tasks` where required.
- `packaging/README.md` - current task, immediate blocking, source/frozen action, and clean-VM documentation.

### Files to inspect and change only if parity requires it

- `lib/blocklists.py` - preserve custom and Discord merge behavior; modify only if a trusted-default helper is required by the final implementation.
- `lib/hosts.py` - preserve marked-zone semantics; modify only if reconciliation results need a clearer adapter contract.
- `lib/network.py` - retain DoH policy behavior; change only if persistent lifecycle ordering requires it.
- `packaging/kdqn-timeshield.iss`, `packaging/build.ps1`, `packaging/install_bootstrap.py`, `packaging/uninstall_bootstrap.py` - no duplicated security logic; edit only for verified packaged-authority/action parity.
- `README.md` - update user-facing lifecycle documentation during execution if the selected implementation changes the documented operation.

### Explicitly not modified in this PLAN session

- The locked SPEC.
- Removed agent-harness directories and their runtime hooks.
- Unrelated active packaging or install-verification plan artifacts.

## Blast Radius

| Surface | Files | Change class | Risk |
|---|---|---|---|
| Pure config/state | `lib/config.py`, `lib/blocklists.py`, `guard.py` | New signed fields, migration, safe fallback, pure policy | Critical trust/state |
| Scheduler authority | `lib/tasks.py` (new), `lib/common.py`, `lib/windows.py`, `guard.py` | New task XML/action, mutex, restart/singleton lifecycle | Critical OS lifecycle |
| Enforcement channels | `guard.py`, `lib/hosts.py`, `lib/firewall.py`, `lib/blocklists.py` | Always-on desired-state reconciliation | High system mutation |
| Admin GUI | `guard_admin.py` | Toggle/auth/state display; remove guard ownership | High authorization/UX |
| Install/verify/uninstall | `install.py`, `uninstall.py`, `lib/verify.py` | Ordered lifecycle, required verification, race-safe cleanup | Critical destructive/OS |
| Packaging | `packaging/pyinstaller_*.spec`, `packaging/README.md`, conditional `packaging/kdqn-timeshield.iss` and bootstraps | Hidden import/runtime documentation/action parity | High release/runtime |
| Automated tests | `tests/test_guard_lifecycle.py` (new), optional in-file selftests | Stdlib-only pure and mocked adapter coverage | Medium test infrastructure |
| Durable process docs | `process/context/*` after execution only | Reconcile stale on-demand/task/language claims | Process maintenance, not this write |

No source implementation is being performed in PLAN mode. No context or agent file is changed by this plan creation.

## RFCs (Sequential)

### RFC-001 - Config schema, migration, and pure lifecycle policy

**Dependencies:** Locked SPEC; current `lib/config.py`, `lib/blocklists.py`, and `guard.py`; no scheduler work may begin until these contracts are accepted.

#### Stage 0: Pre-RFC research

- Read current default/load/save/password paths and existing in-file selftests.
- Confirm signed payload behavior and ACL write paths before changing fields.
- Confirm `get_effective_blocklists` preserves custom entries and Discord filtering.
- Confirm old timer combinations and migration derivation cases with fixtures.
- Present findings and stop for user approval.

#### Stage 1: Contract lock

- Lock field names/types/defaults and the migration table from [State and Configuration Contract](#state-and-configuration-contract).
- Lock invalid fallback to trusted built-in values only.
- Lock pure policy outputs for blocking, timer status, lock request, and expiry persistence actions.
- Lock fail-closed password behavior.

#### Stage 2: Implementation scope

- Update `lib/config.py` defaults, normalization, fallback, atomic guard-state write support, and password check.
- Update `guard.py` policy boundary and pure tests without calling OS mutation.
- Update `lib/blocklists.py` only if needed to expose a trusted, deduplicated default path without changing existing custom/Discord semantics.

#### Stage 3: Test and verification

- Add/extend `tests/test_guard_lifecycle.py` for all pure state transitions, tampered-list rejection, migration, password failure, and timer-preservation assertions.
- Run `python -m unittest discover -s tests -p "test_*.py"`.
- Run `python guard.py --selftest` and `python lib/crypto.py`.
- Run `python -m py_compile` for touched Python modules.

#### Post-RFC failure scenarios

- Bad signature, malformed JSON, unknown lifecycle value, missing secret, missing password, empty password, mismatched timer fields, expired legacy timer, and save failure.

#### Gate

RFC-001 proves the state contract only. It does not prove Task Scheduler, real hosts/firewall, GUI, or LockWorkStation behavior.

### RFC-002 - One protected Task Scheduler task and persistent guard

**Dependencies:** RFC-001 normalized config and pure policy contract.

#### Stage 0: Pre-RFC research

- Inspect source/frozen path resolution in `lib/common.py` and packaging outputs.
- Inspect current process identity and PID behavior in `lib/windows.py` and `guard.py`.
- Confirm Windows Task Scheduler XML fields supported by the target Windows versions and how `schtasks /Query /XML` reports them.
- Confirm whether SYSTEM logon-triggered headless execution can call the existing lock and registry APIs on the target test VM.
- Present findings and stop for user approval.

#### Stage 1: Contract lock

- Lock task name, principal, trigger, exact action, settings, restart count/delay, single-instance behavior, and delete/verify protocol.
- Lock mutex name and ownership sequence: acquire -> write PID -> reconcile -> release/remove PID only if owner.
- Lock guard startup/restart/duplicate/expiry/tamper behavior.

#### Stage 2: Implementation scope

- Create `lib/tasks.py` as the sole scheduler authority.
- Add shared constants/path helpers in `lib/common.py`.
- Add mutex adapter and any process identity compatibility in `lib/windows.py`.
- Refactor `guard.py` into a persistent headless loop using the RFC-001 pure policy and scheduler-independent singleton guard.
- Preserve clock-drift and existing session-policy protections where they do not conflict with always-on blocking.

#### Stage 3: Test and verification

- Fully automated: task XML/action construction and parsing, duplicate decision logic, guard state transitions, lock-once state, and no-session persistence with fakes.
- Agent probe on isolated Windows: query task XML, verify enabled/principal/action/settings, start/restart guard, kill only the test guard to prove scheduler restart, run duplicate launch, logout/login, and guard restart.
- Verify no GUI code path is required for guard survival.

#### Post-RFC failure scenarios

- Task action path missing, task creation denied, task disabled, task starts wrong executable, restart limit reached, guard crash, duplicate guard, stale PID, mutex acquisition failure, config unreadable, hosts/firewall partial failure, and LockWorkStation returning false.

#### Gate

RFC-002 proves persistent guard/task lifecycle and singleton behavior. It does not prove installer ordering, GUI authorization, or uninstall cleanup.

### RFC-003 - GUI control and enforcement reconciliation

**Dependencies:** RFC-001 config contract and RFC-002 persistent guard/task contract.

#### Stage 0: Pre-RFC research

- Inspect `guard_admin.py` login, `_ask_password`, timer actions, blocklist editing, diagnostics, and current guard spawn/kill calls.
- Confirm GUI state refresh and callback ordering for failed password attempts.
- Confirm available firewall/hosts APIs and how to report per-channel failures without blocking the GUI main loop.
- Present findings and stop for user approval.

#### Stage 1: Contract lock

- Lock control label/state values, password gate, no-write-on-failure behavior, timer immutability, and reconciliation result wording.
- Lock removal of GUI-owned persistent guard spawn/kill and replacement with scheduler authority calls only where explicitly required.

#### Stage 2: Implementation scope

- Add the global blocking toggle and state indicator to `guard_admin.py`.
- Make password verification fail closed and revert the control after bad/empty input.
- Route enable/disable through one shared reconciliation path for process, hosts, and firewall.
- Ensure pause/reset never clears hosts solely because timer state changed.
- Preserve existing process/domain editing and Discord behavior.
- Extend diagnostics with current task and reconciliation outcomes.

#### Stage 3: Test and verification

- Fully automated: correct/wrong/empty/missing password, toggle state persistence, timer field equality before/after toggle, Discord merge compatibility, and mocked process/hosts/firewall reconciliation.
- Hybrid/Agent-Probe: launch GUI on isolated Windows, verify visible enabled/disabled state, change state with correct password, reject wrong password, confirm timer continues, and confirm guard remains task-owned.

#### Post-RFC failure scenarios

- GUI cannot read config, password file missing, config save fails, hosts clear/apply fails, firewall enable/disable fails, process query/kill fails, scheduler task missing, and one-channel partial reconciliation.

#### Gate

RFC-003 proves authorized control of the desired state and timer independence. It does not prove fresh install or uninstall.

### RFC-004 - Install, verify, uninstall, migration, and packaging parity

**Dependencies:** RFC-001 through RFC-003.

#### Stage 0: Pre-RFC research

- Inspect install step order, source/frozen action paths, ACL timing, firewall/hosts calls, verification summary, and Inno Setup wait behavior.
- Inspect uninstall payload retention and current task cleanup behavior.
- Inspect all four PyInstaller hidden-import lists and packaged app layout.
- Review active install-verification artifacts only for reusable evidence; do not select or merge that plan.
- Present findings and stop for user approval.

#### Stage 1: Contract lock

- Lock fresh-install order and required success conditions.
- Lock valid legacy migration and no-current-task repair behavior.
- Lock task/start/action verification fields and failure exit behavior.
- Lock uninstall stop/delete race protocol and rollback boundary.
- Lock source/frozen packaging parity.

#### Stage 2: Implementation scope

- Update `install.py`, `uninstall.py`, and `lib/verify.py` to call `lib/tasks.py` and share lifecycle semantics.
- Update `lib/firewall.py` and any required hosts/common helpers for desired-state reconciliation.
- Update all affected PyInstaller specs and `packaging/README.md`; inspect Inno/bootstraps for required parity-only edits.
- Preserve legacy task cleanup and existing ACL/shortcut/DoH behavior.

#### Stage 3: Test and verification

- Fully automated mocked orchestration proves install ordering, no-success-on-task-failure, old-config preservation, uninstall abort-before-delete, and packaged/source action selection.
- Hybrid isolated-VM tests run source install and packaged install when build prerequisites are available, inspect config/hosts/firewall/task/ACL, exercise login/restart, and uninstall.
- Agent probe records exact Task Scheduler and machine state before/after and verifies no residual current or legacy task.

#### Post-RFC failure scenarios

- Missing `pythonw.exe`, missing frozen payload, config migration signature failure, firewall partial creation, hosts write failure, task create failure, task run failure, wrong action, task verification parser failure, active guard during uninstall, task restart race, payload deletion failure, and Inno authority nonzero exit.

#### Gate

RFC-004 proves install/repair/uninstall and package runtime parity. It does not waive the real-Windows gate for OS behavior.

### RFC-005 - Full validation and closeout evidence

**Dependencies:** RFC-001 through RFC-004 each `[VERIFIED]`.

#### Stage 0: Pre-validation research

- Re-read this plan, the locked SPEC, all RFC reports, and current context routing.
- Confirm exactly one selected plan path and no unplanned source changes.
- Resolve any plan/code deviation before running final gates.

#### Stage 1: Automated gates

- Run every Fully-Automated command in [Verification Evidence](#verification-evidence) in sequence.
- Fix and rerun failures; do not downgrade a developed behavior to Known-Gap.

#### Stage 2: Hybrid and probe gates

- Run only on the explicitly approved isolated Windows environment.
- Record prerequisites, commands, screenshots or console evidence where useful, task XML/query output, logs, and cleanup result.

#### Stage 3: User confirmation and handoff

- Present the final closeout packet with verified versus unverified behavior, residual risks, uncommitted file count, and exact next state.
- Route durable context corrections to UPDATE PROCESS; do not silently edit context during execution.

#### Gate

RFC-005 proves the complete SPEC acceptance matrix and produces the evidence needed for UPDATE PROCESS. It is not complete while any required OS probe is unrun or any automated gate fails.

## Implementation Checklist

1. Add `blocking_enabled=True` and `expiry_lock_state="none"` to `lib/config.py:default_config()` and include both fields in the signed payload contract.
2. Add valid-config normalization in `lib/config.py:load_validated()` for missing lifecycle fields, preserving custom lists, Discord preference, and timer fields.
3. Replace invalid-config fallback in `lib/config.py:load_validated()` so it returns built-in process/domain lists and safe defaults without copying any tampered values.
4. Change `lib/config.py:check_password()` to reject missing, empty, malformed, unreadable, and incorrect password files/passwords.
5. Add an atomic guard-state persistence path in `lib/config.py` that does not weaken the installed ACL when used by the SYSTEM guard, and define its failure result for callers.
6. Add or extend pure policy functions and selftests in `guard.py` for independent blocking/timer decisions, migration states, safe mode, expiry pending/locked, exact deadline boundaries, and timer preservation.
7. Create `lib/tasks.py` with the single current task constant, source/frozen action resolver, XML builder, create/update/run/query/disable/end/delete helpers, and read-only verification result contract.
8. Add scheduler/mutex constants and shared installed-action helpers to `lib/common.py` without duplicating path resolution in entry scripts.
9. Add named global mutex acquisition/release adapters in `lib/windows.py`; preserve stale-PID identity checks and ensure duplicate exit cannot remove the winner's PID file.
10. Refactor `guard.py` startup to acquire the mutex before writing `guard.pid`, remain alive with no session, and use the RFC-001 policy for all blocking/timer states.
11. Implement guard reconciliation so `blocking_enabled` controls process killing, marked hosts entries, and all `KDQN-TimeShield-` firewall rule enabled states consistently.
12. Implement persisted expiry transition in `guard.py`: terminalize timer and persist `pending` before lock, request `LockWorkStation`, persist `locked` on success, and apply bounded retry/latch behavior on failures.
13. Keep safe-mode invalid-config blocking active after the one lock request, and log configuration, lock, hosts, firewall, and persistence failures with enough detail for diagnostics.
14. Add the global blocking toggle and visible state indicator to `guard_admin.py`, gated by the existing password dialog and reverted on authorization failure.
15. Remove GUI ownership of persistent guard lifetime from `guard_admin.py`; timer actions must not spawn/kill the guard and pause/reset must not clear hosts because of timer state.
16. Route GUI enable/disable and blocklist/Discord changes through shared process/hosts/firewall reconciliation, showing partial failures and retaining timer fields unchanged.
17. Extend GUI diagnostics in `guard_admin.py` to display current task, action verification, guard identity, blocking desired state, expiry-lock state, and channel reconciliation outcomes.
18. Update `lib/firewall.py` with exact-rule enable/disable/reconcile operations for all prefixed rules while preserving existing add/list/remove behavior.
19. Update `lib/verify.py` to make the current task required for installation success, verify task XML/action/enabled/principal/settings, and keep legacy names cleanup-only.
20. Update `install.py` to preserve/migrate valid config, initialize enabled blocking, apply effective hosts and firewall state immediately, create/run/verify the current task, and return nonzero without success output on required failure.
21. Update `uninstall.py` to disable/end/wait/delete/verify the current task before removing system artifacts, abort destructive payload cleanup when recurrence cannot be stopped, and retain safe PID identity checks.
22. Add mocked orchestration assertions in `tests/test_guard_lifecycle.py` for install/uninstall order, task failure handling, config migration, safe fallback, password failure, timer preservation, toggle reconciliation, and lock-once state.
23. Add pure scheduler contract assertions in `tests/test_guard_lifecycle.py` for action path selection, XML settings, single-instance policy, restart settings, localized-output-safe parsing, and duplicate ownership decisions.
24. Add the new `lib.tasks` hidden import to `packaging/pyinstaller_admin.spec`, `packaging/pyinstaller_guard.spec`, `packaging/pyinstaller_install.spec`, and `packaging/pyinstaller_uninstall.spec` where import analysis requires it.
25. Update `packaging/README.md` for the one-task architecture, immediate default protection, source/frozen action paths, required clean-VM evidence, and uninstall race behavior; inspect Inno/bootstraps for parity without duplicating authority logic.
26. Run `python -m unittest discover -s tests -p "test_*.py"`, `python guard.py --selftest`, `python lib/crypto.py`, `python -B -m lib.hosts --dry-run`, and `python -m py_compile` for every touched Python file; record outputs.
27. Run the isolated Windows hybrid/probe matrix: fresh install, task XML/action, enabled state, immediate blocklists, toggle, timer expiry, login/restart, duplicate launch, crash restart, failure injection, packaged build/runtime, and uninstall.
28. Reconcile all deviations, update the selected plan's Validate Contract during VALIDATE, and prepare the closeout packet for explicit UPDATE PROCESS approval.

## Acceptance Criteria Mapped to SPEC

Every criterion below is copied from the locked SPEC conceptually and is bidirectionally linked to a named proving scenario in [Verification Evidence](#verification-evidence). The strategy tags are exact and Known-Gap is never used as a proving strategy.

- **AC1:** Fresh installation has blocking enabled and configured process/domain blocklists active before any timer. **proven by:** `G-Install-Fresh-Default-Block`. **strategy:** Hybrid.
- **AC2:** "Block everything" means only configured process/domain blocklists; unrelated processes and Internet are not treated as blocked. **proven by:** `G-State-Configured-Scope`. **strategy:** Fully-Automated.
- **AC3:** Valid minutes start the countdown and leave blocking active. **proven by:** `G-State-Timer-Entry`. **strategy:** Fully-Automated.
- **AC4:** At/after deadline a lock is requested and blocking is not cleared. **proven by:** `G-State-Timer-Expiry` and `G-Expiry-Lock-OS`. **strategy:** Hybrid.
- **AC5:** Logout/login preserves enabled blocking and re-enforces the configured list. **proven by:** `G-Login-Recovery`. **strategy:** Agent-Probe.
- **AC6:** Guard restart/re-enforcement recovers selected blocking and timer state without reset. **proven by:** `G-Persistence-Restart-Reconcile`. **strategy:** Agent-Probe.
- **AC7:** Correct admin password changes blocking through the clear control. **proven by:** `G-Toggle-Authentication`. **strategy:** Fully-Automated.
- **AC8:** Empty/incorrect password leaves blocking unchanged and reports failed authorization. **proven by:** `G-Toggle-Authentication`. **strategy:** Fully-Automated.
- **AC9:** Toggle off stops configured process/domain enforcement; toggle on resumes it; neither changes timer. **proven by:** `G-Toggle-Separate-Timer`. **strategy:** Fully-Automated.
- **AC10:** Expiry after blocking is off still requests lock; re-enable grants no extra time. **proven by:** `G-Toggle-Off-Expiry-OS` and `G-Toggle-Separate-Timer`. **strategy:** Hybrid.
- **AC11:** Missing/invalid/tampered settings fail safe with built-in blocking and lock request. **proven by:** `G-Invalid-Tampered-Config`. **strategy:** Fully-Automated.
- **AC12:** Unconfirmed startup/restart/re-enforcement at the OS boundary is surfaced as protection failure, not silently successful. **proven by:** `G-Persistence-Failure-Surface`. **strategy:** Agent-Probe.
- **AC13:** Existing blocklist editing and Discord behavior remain compatible. **proven by:** `G-Blocklist-Discord-Compatibility`. **strategy:** Hybrid.

## Test Coverage Plan

The routed test context was loaded fully. It states there is no existing framework, CI, or deeper test-doc chain. Existing test surfaces are the in-file `guard.py --selftest`, `python lib/crypto.py`, and `python -B -m lib.hosts --dry-run`; no standalone test files were found in the planned blast radius. The plan adds only Python standard-library `unittest`; it adds no pip dependency.

### Fully-Automated gates

- Pure config migration, signed round-trip, invalid fallback, password fail-closed, and timer field preservation using temporary files and fakes.
- Pure guard policy for unset/running/paused/expired, enabled/disabled, exact deadline, invalid config, pending/locked expiry, and no repeated lock decision.
- Pure blocklist/Discord merge/filter and configured-scope assertions.
- Pure scheduler XML/action construction and parser checks; no `schtasks` execution.
- Mocked process/hosts/firewall reconciliation and install/uninstall ordering; no machine mutation.
- Existing `python guard.py --selftest`, `python lib/crypto.py`, and `python -B -m lib.hosts --dry-run` remain green.
- `python -m py_compile` for all touched Python files.

### Hybrid gates

- Fresh source/package install on an isolated Windows 10/11 machine with explicit administrator awareness; deterministic checks after prerequisites are satisfied.
- Packaged build using `packaging\build.ps1 -Clean` on a machine with the documented build prerequisites, followed by installed-payload verification.
- Installed GUI/blocklist/Discord behavior and hosts/firewall reconciliation where a real protected ProgramData installation is required.

### Agent-Probe gates

- Task Scheduler task XML/action/principal/enabled/restart/singleton settings on real Windows.
- Guard crash/restart, duplicate launch, logout/login, restart recovery, LockWorkStation behavior, and uninstall race.
- Failure injection for task create/run, guard crash, lock failure, partial hosts/firewall failure, missing password, and tampered config at the OS boundary.

### Known gaps and residuals

No developed behavior is assigned Known-Gap as a terminal state. The documented product limitations (DNS/DoH/direct-IP bypass, process rename bypass, full administrator bypass, and non-Windows support) remain SPEC non-goals and are not silently represented as passing protection guarantees. If a required OS probe cannot run, record a named test-building backlog stub and keep the related gate CONDITIONAL; do not archive it as PASS.

## Risks and Mitigations

### Risk Predictions

Pre-implementation five-persona prediction for the chosen scheduled-headless-guard approach:

| Persona | Prediction | Required mitigation |
|---|---|---|
| Architect | Scheduler XML, action resolution, GUI ownership, and guard state can drift if more than one module builds task commands. | Centralize all task operations in `lib/tasks.py`; verify exact XML/action from the same expected contract. |
| Security | Tampered config list copying and fail-open missing password can turn safe mode or toggle auth into bypasses. | Use trusted built-in fallback only; reject missing/empty/malformed password files; add explicit automated assertions. |
| Performance | Always-on reconciliation can repeatedly invoke `tasklist`, `netsh`, hosts writes, or registry operations. | Keep pure decision logic separate, use existing intervals, write only on change, and reconcile firewall/hosts with bounded cadence. |
| UX | Removing on-demand spawn changes the meaning of Start/Pause/Reset and can make a failed toggle look successful. | Keep timer controls, add explicit blocking state, preserve timer fields, show per-channel failure, and explain scheduler status in diagnostics. |
| Devil's Advocate | A persisted expiry flag written at the wrong time can either relock after login or skip the first lock after a crash. | Use `pending` then `locked`, write terminal timer state before request, apply bounded retries, and test crash/write-failure ordering with fakes and probes. |

**Prediction verdict:** CAUTION - viable with the listed contract and evidence gates; no unresolved design blocker remains, but scheduler and expiry ordering are hard gates.

### Highest-risk scenario set

The following scenarios must be included in RFC checklists and tests:

1. **Expiry persistence ordering:** deadline is reached, persistence of `pending` succeeds/fails, `LockWorkStation` succeeds/fails, and persistence of `locked` succeeds/fails. Expected result is no tight loop, blocking remains active, and diagnostics expose incomplete durable state.
2. **Scheduler/uninstall race:** task is active or about to restart while uninstall begins. Expected result is disable/end/wait/identity-check/delete/verify before payload removal; inability to prove stop aborts destructive cleanup.
3. **Tamper and fallback:** config signature remains valid only for the original payload; tampered lists/toggle/password absence are presented. Expected result is built-in blocking plus lock request, no attacker list trust, no password bypass, and no successful install/diagnostic claim when required state is unverifiable.

## Integration Notes

- `lib/tasks.py` is a new internal module, not a public third-party API. All four frozen entry points must include it if PyInstaller does not discover it transitively.
- `guard.py` may run as SYSTEM, so guard-owned config persistence must avoid assumptions that only the GUI can temporarily grant ACL rights. It must still preserve ACL integrity and HMAC signing.
- Existing `lib/windows.py:set_session_policies` uses HKLM. Persistent guard behavior must not accidentally clear these policies merely because a timer is paused or unset; cleanup should occur only under the defined uninstall/restore path.
- Existing firewall rules are path-based and may exist for only installed default executables. The toggle must control all KDQN-prefixed rules that exist; it does not invent firewall paths for arbitrary process-name additions.
- Hosts remains an imperfect DNS defense and must be documented honestly. The plan only guarantees marked-zone reconciliation for configured domains.
- Packaged Inno Setup already waits for shared installer/uninstaller authorities. Do not duplicate task/hosts/firewall mutations in `.iss` code.
- The current context claims conflict with the locked direction in several places: on-demand guard, no Task Scheduler, Vietnamese-first text, and active-task constants. UPDATE PROCESS must correct those durable claims after verified implementation; this PLAN does not modify them.
- Any implementation deviation affecting field names, task XML, action path, or task ownership returns to PLAN/VALIDATE before execution continues.

## Verification Evidence

| Gate / Scenario | Strategy | Proves SPEC criterion |
|---|---|---|
| `G-State-Configured-Scope` - stdlib state test proves only configured process/domain lists are selected and unrelated scope is not added | Fully-Automated | AC2 |
| `G-State-Timer-Entry` - pure state test starts valid minutes, preserves `blocking_enabled`, and preserves selected block policy | Fully-Automated | AC3 |
| `G-State-Timer-Expiry` - pure state test reaches deadline, requests pending lock, preserves blocking, and transitions to locked without repeat decision | Fully-Automated | AC4 |
| `G-Toggle-Authentication` - correct password changes state; empty, wrong, missing, or malformed password leaves state unchanged | Fully-Automated | AC7; AC8 |
| `G-Toggle-Separate-Timer` - pure test toggles off/on across running, paused, and unset timers and asserts timer fields are unchanged | Fully-Automated | AC9 |
| `G-Invalid-Tampered-Config` - invalid signature/malformed config returns trusted built-in lists, enabled blocking, and safe-mode lock decision without copied tampered values | Fully-Automated | AC11 |
| `G-Blocklist-Discord-Compatibility` - mocked/configured list tests preserve custom entries and Discord merge/filter behavior | Fully-Automated | AC13 |
| `G-Scheduler-Contract` - pure task XML/action/parser/mutex tests assert one task, exact installed action, restart, and IgnoreNew settings | Fully-Automated | AC6; AC12 |
| `G-Install-Uninstall-Ordering` - mocked command tests assert install protection/task ordering and uninstall abort-before-payload-delete behavior | Fully-Automated | AC1; AC12 |
| `G-Compile-And-Existing-Selftests` - compile touched modules, run `python guard.py --selftest`, `python lib/crypto.py`, and `python -B -m lib.hosts --dry-run` | Fully-Automated | AC2; AC3; AC7; AC8; AC11; AC13 |
| `G-Install-Fresh-Default-Block` - isolated Windows fresh install verifies enabled config, effective hosts, enabled firewall rules, current task, and no timer prerequisite | Hybrid | AC1 |
| `G-Expiry-Lock-OS` - isolated Windows timer reaches deadline, LockWorkStation is requested, blocking remains, and login does not trigger the same completed expiry lock again | Hybrid | AC4 |
| `G-Toggle-Off-Expiry-OS` - isolated Windows turns blocking off, lets timer expire, confirms lock request, logs in, and confirms re-enable grants no time | Hybrid | AC10 |
| `G-Blocklist-Discord-Compatibility` - installed GUI edits lists/Discord and verifies signed config plus effective hosts/process behavior | Hybrid | AC13 |
| `G-Task-Existence-Action` - real Windows query/XML verifies `KDQN-TimeShield-Guard`, enabled state, SYSTEM/highest principal, exact installed action, restart, and IgnoreNew settings | Agent-Probe | AC6; AC12 |
| `G-Login-Recovery` - real Windows logout/login verifies enabled blocking is re-enforced and selected state remains enabled | Agent-Probe | AC5 |
| `G-Persistence-Restart-Reconcile` - real Windows guard restart/task restart verifies blocking and timer state are recovered without reset or extension | Agent-Probe | AC6 |
| `G-Persistence-Failure-Surface` - real Windows failure injection for missing/disabled/wrong task, guard crash, and failed re-enforcement verifies diagnostics/error output does not claim protection | Agent-Probe | AC12 |
| `G-Toggle-Off-Expiry-OS` - real Windows probe verifies LockWorkStation failure/return evidence and no extra time after re-enable | Agent-Probe | AC10 |
| `G-Uninstall-Race` - real Windows active-task uninstall probe verifies disable/end/wait/delete/verify before payload cleanup and nonzero abort on stop failure | Agent-Probe | AC12 |

### Exact automated commands

The current repository's safe commands remain the baseline. After tests are added, run these exact commands from the repository root in sequence:

1. `python -m unittest discover -s tests -p "test_*.py"`
2. `python guard.py --selftest`
3. `python lib/crypto.py`
4. `python -B -m lib.hosts --dry-run`
5. `python -m py_compile guard.py guard_admin.py install.py uninstall.py lib/common.py lib/config.py lib/blocklists.py lib/hosts.py lib/firewall.py lib/windows.py lib/network.py lib/verify.py lib/tasks.py tests/test_guard_lifecycle.py`

These commands must not call real install/uninstall, `netsh` mutation, `icacls` mutation, hosts writes, registry writes, or `schtasks` mutation. Mocked tests must fail if those adapters are allowed to escape.

### Hybrid/probe preconditions

- Dedicated Windows 10/11 VM or explicitly approved isolated test machine.
- Administrator/UAC access and a known test password.
- Snapshot or documented pre-test state for hosts, firewall, registry policy, ProgramData, Desktop shortcut, and Task Scheduler.
- PyInstaller 6.x and Inno Setup 6.x only for packaging gates; these are build-time requirements and not runtime dependencies.
- Explicit cleanup result after every probe; no production machine mutation.

## Test Infra Improvement Notes

- Add only standard-library `unittest` tests under `tests/test_guard_lifecycle.py`; do not add pytest, a package manager, or runtime dependency.
- Add fake command, file, hosts, firewall, registry, mutex, and lock adapters so all pure/mocked tests prove that real machine mutation cannot occur.
- Keep real Windows lifecycle evidence outside automated tests and label it Hybrid or Agent-Probe with prerequisites and cleanup.
- If repeated OS probes reveal stable parsing or setup needs, create a follow-up test-infrastructure backlog note during EVL rather than expanding this plan silently.

## Resume and Execution Handoff

1. **Selected plan file path:** `process/features/guard-lifecycle/active/block-enforcement-persistence_28-08-26/block-enforcement-persistence_PLAN_28-08-26.md`
2. **Locked SPEC path:** `process/features/guard-lifecycle/active/block-enforcement-persistence_28-08-26/block-enforcement-persistence_SPEC_28-08-26.md`
3. **Last completed phase or step:** PLAN artifact creation; all RFCs remain `[PLANNED]` and implementation has not started.
4. **Validate-contract status:** pending; a validation pass under the current Superpowers workflow must write the V1-V7 contract before implementation. The placeholder below is a blocker for implementation.
5. **Supporting context files loaded:** `process/context/all-context.md`, `process/context/tests/all-tests.md`, and `process/context/planning/all-planning.md`. No removed harness-specific context files are required.
6. **Relevant historical artifacts:** `process/features/guard-lifecycle/completed/guard-on-demand_10-08-26/guard-on-demand_PLAN_10-08-26.md` is superseded reference material; the active packaging and install-verification plans are not selected and must not be merged into this plan.
7. **Branch/worktree:** `main`; worktree clean at plan start; local branch is ahead of `origin/main` by four commits. Do not reset or discard unrelated changes if the state changes before EXECUTE.
8. **Test runner:** no existing runner; use sequential standard-library commands listed in [Verification Evidence](#verification-evidence).
9. **Next step for a fresh validation pass:** under the current Superpowers workflow, load this exact plan and the locked SPEC, confirm every AC has a bidirectional `proven by`/strategy link, validate the task/config contracts, run V1-V7, and write the Validate Contract section. Do not implement source code.
10. **Next step for implementation after validation:** use the current Superpowers implementation workflow with this plan path, the completed Validate Contract, the locked SPEC path, and the RFC-001-only checklist; stop after RFC-001 verification and user confirmation before RFC-002.

## Validate Contract

Status: CONDITIONAL
Date: 28-08-26
date: 2026-08-28
recorded-by: project validation pass
Parallel strategy: sequential
Rationale: 0 FAIL and 7 CONCERN from V1-V4; shared state, scheduler, guard, GUI, install, and uninstall contracts require ordered execution.

Test gates (C3 5-column table):

| criterion id | behavior | strategy | proving test | gap-resolution |
|---|---|---|---|---|
| AC2 | G-State-Configured-Scope proves only configured process/domain scope is selected | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC3 | G-State-Timer-Entry proves valid timer entry preserves blocking | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC4 | G-State-Timer-Expiry proves expiry requests a lock and preserves blocking | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC7; AC8 | G-Toggle-Authentication proves correct, empty, wrong, missing, and malformed password handling | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC9 | G-Toggle-Separate-Timer proves blocking toggles do not change timer fields | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC11 | G-Invalid-Tampered-Config proves trusted built-in fallback, enabled blocking, and safe-mode lock decision | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC13 | G-Blocklist-Discord-Compatibility proves custom entries and Discord merge/filter behavior | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC6; AC12 | G-Scheduler-Contract proves task XML, exact action, restart, mutex, and IgnoreNew settings | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC1; AC12 | G-Install-Uninstall-Ordering proves protection-first install and abort-before-payload-delete uninstall ordering | Fully-Automated | `python -m unittest discover -s tests -p "test_*.py"` | B |
| AC2; AC3; AC7; AC8; AC11; AC13 | G-Compile-And-Existing-Selftests proves the listed baseline commands remain green | Fully-Automated | `python guard.py --selftest`<br>`python lib/crypto.py`<br>`python -B -m lib.hosts --dry-run`<br>`python -m py_compile guard.py guard_admin.py install.py uninstall.py lib/common.py lib/config.py lib/blocklists.py lib/hosts.py lib/firewall.py lib/windows.py lib/network.py lib/verify.py lib/tasks.py tests/test_guard_lifecycle.py` | B |
| AC1 | G-Install-Fresh-Default-Block proves fresh source/package install enables blocking before a timer | Hybrid | Isolated Windows 10/11 install; verify config, hosts, firewall, and current task | B |
| AC4 | G-Expiry-Lock-OS proves `LockWorkStation` is requested at expiry, blocking remains, and completed expiry does not relock after login | Hybrid | Isolated Windows expiry and login probe | B |
| AC10 | G-Toggle-Off-Expiry-OS proves expiry still locks while blocking is off and re-enable grants no time | Hybrid | Isolated Windows toggle-off, expiry, login, and re-enable probe | B |
| AC13 | G-Blocklist-Discord-Compatibility proves installed GUI edits preserve signed config and effective behavior | Hybrid | Installed Windows GUI/blocklist/Discord probe | B |
| AC6; AC12 | G-Task-Existence-Action proves the enabled SYSTEM/highest-level task has the exact installed action, restart, and IgnoreNew settings | Agent-Probe | Real Windows task query/XML inspection | B |
| AC5 | G-Login-Recovery proves logout/login re-enforces enabled blocking and selected state | Agent-Probe | Real Windows logout/login probe | B |
| AC6 | G-Persistence-Restart-Reconcile proves guard/task restart recovers blocking and timer state without reset or extension | Agent-Probe | Real Windows guard/task restart probe | B |
| AC12 | G-Persistence-Failure-Surface proves failed task, crash, or re-enforcement is surfaced as protection failure | Agent-Probe | Real Windows failure-injection probe | B |
| AC10 | G-Toggle-Off-Expiry-OS proves `LockWorkStation` failure/return evidence and no extra time after re-enable | Agent-Probe | Real Windows LockWorkStation failure probe | B |
| AC12 | G-Uninstall-Race proves disable/end/wait/delete/verify precedes payload cleanup and stop failure returns nonzero | Agent-Probe | Real Windows active-task uninstall race probe | B |

Failing stubs (Fully-Automated gates):

```js
test("should cover G-State-Configured-Scope", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-State-Configured-Scope") })
test("should cover G-State-Timer-Entry", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-State-Timer-Entry") })
test("should cover G-State-Timer-Expiry", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-State-Timer-Expiry") })
test("should cover G-Toggle-Authentication", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Toggle-Authentication") })
test("should cover G-Toggle-Separate-Timer", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Toggle-Separate-Timer") })
test("should cover G-Invalid-Tampered-Config", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Invalid-Tampered-Config") })
test("should cover G-Blocklist-Discord-Compatibility", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Blocklist-Discord-Compatibility") })
test("should cover G-Scheduler-Contract", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Scheduler-Contract") })
test("should cover G-Install-Uninstall-Ordering", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Install-Uninstall-Ordering") })
test("should cover G-Compile-And-Existing-Selftests", () => { throw new Error("NOT IMPLEMENTED - TDD stub: G-Compile-And-Existing-Selftests") })
```

Legacy line form:
- State and configuration: Fully-automated: `python -m unittest discover -s tests -p "test_*.py"` | hybrid: isolated Windows install/lifecycle | agent-probe: login/restart/failure | known-gap: none
- Scheduler and OS boundary: Fully-automated: mocked scheduler contract tests | hybrid: isolated Windows install and expiry probes | agent-probe: SYSTEM task, LockWorkStation, crash, and uninstall probes | known-gap: documented residuals below

Dimension findings:
- Infra fit: CONCERN - standard-library automation is available, but SYSTEM Task Scheduler and LockWorkStation evidence requires an isolated Windows environment.
- Test coverage: CONCERN - 0 FAIL and 7 CONCERN; automated state coverage is specified while crash-window and OS lifecycle evidence remain pending.
- Breaking changes: CONCERN - persistent guard ownership and task migration require ordered install, GUI, restart, login, and uninstall verification.
- Security surface: CONCERN - tamper fallback and fail-closed auth are covered automatically; durable expiry and SYSTEM lock behavior require Windows evidence.
- RFC feasibility: CONCERN - mechanically feasible; highest-risk edits are bounded retry, durable expiry state, and crash-safe pending/locked ordering.

Open gaps:
- LockWorkStation/SYSTEM: the real SYSTEM-context lock request, return/failure handling, and task principal still require the isolated Windows probes.
- Crash window: persistence behavior between `pending`, `LockWorkStation`, and `locked` across guard crash/restart is not proven by automated tests.
- Windows login/restart probe: recovery and no-auto-relock behavior require real logout/login and guard/task restart evidence.

What this coverage does NOT prove:
- Fully-Automated gates do not prove real Windows Task Scheduler, SYSTEM identity, LockWorkStation, login/restart recovery, crash timing, or uninstall races.
- Hybrid gates do not prove behavior on production machines, unsupported Windows versions, or outside the stated isolated-machine prerequisites.
- Agent-Probe gates do not prove the documented non-goals: DNS/DoH/direct-IP bypass, process renaming, boot media, reinstallation, or a full administrator bypass.

Gate: CONDITIONAL
Accepted by: user for the implementation phase after validation; accepted concerns: bounded retry, durable expiry state, SYSTEM LockWorkStation probe, Windows login/restart probe.

## Project Goal and Verification Scope

The goal and success criteria below are product scope and verification evidence only; they do not authorize autonomous execution or define an agent protocol.

Goal: Deliver the persistent, fail-safe Windows block-enforcement lifecycle defined by this plan, with blocking independent from timer state and with verified scheduler, login, restart, expiry, GUI, install, and uninstall behavior.

Plan: `process/features/guard-lifecycle/active/block-enforcement-persistence_28-08-26/block-enforcement-persistence_PLAN_28-08-26.md`

Success criteria:
- Blocking is enabled and configured before any timer, remains active through pause and expiry, and is restored after login or guard restart.
- Expiry lock state is durable, bounded, failure-reporting, and does not auto-relock after a completed lock event.
- One protected `KDQN-TimeShield-Guard` task owns the persistent guard; GUI controls state without spawning or killing it.
- Automated gates and required isolated Windows probes are executed and recorded before closeout.

> Legacy/opt-in documentation only: the Cursor/RIPER-5 terminology below records historical planning conventions. It is not a runtime instruction or a mandatory workflow; Superpowers owns current agent workflow.

## Legacy/Opt-in Cursor / RIPER-5 Guidance

- **PLAN:** this file is the single authoritative implementation contract. Do not create a second plan, phase plan, or source change.
- **VALIDATE:** run the mandatory V1-V7 validation, tighten any gaps in this file, and replace the Validate Contract placeholder. Validate must preserve the exact SPEC AC links and test-tier rules.
- **EXECUTE:** receive exactly this plan path and implement one RFC at a time. Re-read the plan and current RFC report before each step. Do not infer missing task/config behavior from stale context.
- **Testing:** Fully-Automated gates run first and must be green. Hybrid and Agent-Probe gates require the listed isolated Windows preconditions. Known-Gap is a residual/backlog classification only, never a terminal PASS for developed behavior.
- **UPDATE PROCESS:** after verified execution and user confirmation, archive this task folder as a unit only when evidence and context/process updates are complete. Update stale context claims about on-demand lifecycle, task names, language, and test commands through the required Tier-1 audits.
- **Change management:** any new public field, task name, action path, scheduler setting, destructive cleanup behavior, or file outside the blast radius requires a return to PLAN/VALIDATE and explicit user approval.

## Strategy Decision Record

The required strategy comparison for this PLAN session evaluated the four available orchestration choices:

| Strategy | Assessment | Cost/coordination estimate | Decision |
|---|---|---|---|
| Sequential single stream | Shared config, scheduler, GUI, install, uninstall, and test contracts are ordered and reviewed at each RFC gate | One execution stream; lowest merge/conflict cost; longer wall-clock time | **Recommended** |
| Parallel subagents | Could split source areas, but each area changes the same state/task contracts and would require conflict-heavy reconciliation | Multiple agents plus integration/rework cost | Rejected |
| Workflow orchestration | Useful for the outer RIPER-5 gates, but does not replace sequential implementation ownership inside the RFCs | Moderate orchestration overhead | Supporting workflow only |
| Coordinated parallel subagents | Appropriate for a phase program with independent plans; this request explicitly forbids that shape | Highest coordination cost and unnecessary registry work | Not applicable |

The final next-phase strategy comparison must be run at the end of PLAN for VALIDATE. Because this is one plan file, VALIDATE should use one validator with the full contract; no phase fan-out is authorized.

## Final Handoff

Plan complete. For any future work, use the current Superpowers workflow; validation remains a project gate and not a mode switch.
