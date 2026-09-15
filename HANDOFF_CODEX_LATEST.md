# KDQN TimeShield — Codex Handoff (Latest)

Date: 2026-09-15
Repository: D:\PythonProjects\kdqn_security
Branch: main

## Current checkpoint (2026-09-15)

- Countdown overlay show/hide is implemented and the 500 ms polling path keeps checkbox changes responsive without restarting the overlay on every toggle.
- Recovery now validates the current KDQN TimeShield password once when both the current and legacy layouts are present, then removes both layouts. A legacy-only recovery still requires the legacy password.
- `packaging\build.ps1 -Clean` completed with PyInstaller 6.22.2 and Inno Setup 6.7.3. The generated Setup 1.0.13 SHA-256 is `A8CD74EAA0854E8F65EA99D8620926BD62D3C546AA65199E26C482B07CCFB17D`.
- Approved-workstation acceptance passed: elevated Setup recovery removed both layouts, reinstall completed, and elevated `KDQN-TimeShield-Installer.exe --check` returned `All required checks: OK`.
- `0 created, 5 skipped` firewall rules is expected on this machine because none of the five default game executable paths exists; configured existing executable paths are reconciled lazily.
- Safe self-tests, crypto self-test, targeted lifecycle tests, AST/import smoke, and temporary-prefix bytecode compilation passed. The full suite reached 169 tests with six failures limited to protected live-install/process-identity tests from the restricted non-elevated shell; this is recorded as an environment limitation, not a clean pass.
- Remaining release gate: clean-VM install/uninstall evidence is still pending. Do not represent the current-workstation acceptance as clean-VM validation.
- Git integration is complete: `1df88f7` and merge commit `fd1d7dd` are on `origin/main`.

This current checkpoint is authoritative. The detailed investigation notes below are historical context and may describe earlier pending states.

## Read first

Read AGENTS.md, process/context/all-context.md, and process/context/tests/all-tests.md before acting. Treat the current working tree as user-owned. It contains substantial pre-existing modified and untracked work, including .claude/, .opencode/, process/, and tests/.

Do not reset, clean, delete, revert, commit, push, tag, release, or uninstall anything unless the user explicitly requests it. Do not repeat the original installer investigation or the resolved lock-helper investigation; continue from Resolved native blocker below.

## Goal

Fix and verify the KDQN TimeShield Windows installation flow. The original installer selected a per-user Python under AppData and then produced this secondary CMD error:

    ERROR: pythonw.exe is not under a protected runtime path: C:\Users\khuongbv\AppData\Local\Programs\Python\Python312\pythonw.exe
    . was unexpected at this time.

The security boundary is non-negotiable: source-mode installation must never accept a user-writable AppData Python for the SYSTEM guard. The child threat model assumes the child cannot pass the administrator/UAC password. Do not claim protection against an administrator with boot media or reinstall access.

## Confirmed root causes

1. The old install.bat preferred py -3.12 / py -3 and had LocalAppData fallbacks. On the original host these resolved to the Python312 AppData installation. common.is_protected_runtime() intentionally rejects that runtime because the source guard is registered as a SYSTEM Task Scheduler task.

2. The old batch wrapper interpolated %ERRORLEVEL% inside a parenthesized if. A real environment variable named ERRORLEVEL with value . expanded into if .==0 (, causing CMD to report . was unexpected at this time.

## Completed changes

### install.bat

The current working-tree change:

- removes py -3 and AppData Python selection;
- searches protected all-users Python installations under Program Files locations;
- supports Python 3.8 through 3.14 and checks pythonw.exe;
- probes the interpreter in isolated mode and verifies encodings and tkinter;
- avoids unsafe PYTHONHOME/PYTHONPATH influence for the launcher probe;
- uses if errorlevel 1 for failure routing instead of interpolated %ERRORLEVEL%;
- reports clearly when only AppData Python is available.

### Tests and related source

tests/test_guard_lifecycle.py contains focused installer coverage using real cmd.exe behavior for:

- a shadowed/non-numeric ERRORLEVEL;
- refusal to fall back to AppData Python;
- skipping a broken protected Python runtime.

An uninstall lifecycle test was isolated from a real stop request by mocking _request_guard_stop(). Do not undo this isolation or allow tests to mutate real Windows state.

The session also touched lib/windows.py. Inspect the actual current diff before editing because the native lock failure is now the active investigation point.

## Original-host installation evidence

These are recorded facts from the original Windows host; re-check them read-only on another machine rather than assuming they apply there:

- Python.org 3.13.7 was installed for all users at C:\Program Files\Python313.
- Tkinter 8.6 loaded successfully.
- common.is_protected_runtime() returned True for that runtime.
- The installer was Authenticode-signed by Python Software Foundation.
- Installer SHA-256 was B12E2E82461AC8E51FC43289050BC8EB937A32D84CE4D242E2C88258C37CF2BB.

The elevated install.bat run completed:

- signed config/HMAC creation;
- hosts blocklist with 53 domains;
- ACL setup;
- current task KDQN-TimeShield-Guard;
- guard launch through C:\Program Files\Python313\pythonw.exe;
- HKLM Run overlay entry pointing to Python313;
- a SYSTEM-owned guard.pid.

Do not remove the partial C:\Program Files\Python312 installation without a separate explicit request.

## Verification results

Passed before the native failure:

    python guard.py --selftest
    => selftest: ALL PASSED

    python -c "import lib.crypto as c; c._selftest()"
    => crypto self-test: OK

    Expanded AST/import checks
    => 21 files, OK

    Expanded py_compile with a temporary bytecode prefix
    => 21 files, OK

    Focused installer tests
    => 3/3, PASS

The latest repository suite reached 169 tests with six failures caused by Access denied while the restricted shell inspected the live SYSTEM guard PID and protected `guard.stop` path. Treat this as an environment limitation, not a clean full pass; use an elevated or isolated strategy before interpreting those live-install lifecycle tests.

The literal command form with lib\*.py failed with Python error 22 because Python does not expand wildcards itself on Windows. The same check passed when given an expanded file list.

## Resolved native blocker (fix applied)

The manual Windows runbook stopped at the first native failure:

    LockWorkStation returned FALSE (Win32 error 5)
    interactive session lock failed:
    Source file 'C:\WINDOWS\TEMP\1clgxhun.0.cs' could not be found
    (helper=C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe)

Relevant log:

    C:\ProgramData\KDQN-TimeShield\logs\kdqntimeshield-20260914.log

The root cause was confirmed. `_launch_lock_helper()` passed the user token's
environment block to `CreateProcessAsUserW`, and that block supplied
`TEMP/TMP=C:\Windows\Temp` in the failing SYSTEM-to-user bridge. PowerShell
`Add-Type` creates temporary compiler source there; the non-elevated user
could not write it, which surfaced as the misleading missing `.cs` error.

The surgical fix now:

- resolves `<user profile>\AppData\Local\Temp` with `GetUserProfileDirectoryW`;
- passes that path to `_lock_helper_command()` for the active user;
- sets both `$env:TEMP` and `$env:TMP` in the helper script before `Add-Type`;
- keeps the existing PowerShell bridge, session token flow, signal protocol,
  timeout, and fail-closed behavior unchanged.

Regression and safety coverage added in `tests/test_guard_lifecycle.py` verifies
the profile lookup, generated environment override, and active-session bridge.
The real workstation was not locked.

The investigation is complete; do not replace the lock mechanism or make a
second scheduler/service/autostart path. If continuing the manual runbook,
resume at the native lock check and stop at the next native failure. The
remaining checks are still manual and were not automated here.

The shared install log recorded a successful retry at 22:12:10 after the
22:10:20 ACL failure. The live `windows.py` now matches the repository fix, and
the current `config.json` ACL is `SYSTEM:F`, `Administrators:R+WDAC`, and
`Everyone:R`. Treat the first ACL failure as a transient run result unless it
recurs after a clean, controlled reproduction; do not add an unproven ACL race
workaround.

The log contains native lock successes at 22:14:02 and 22:25:16. However,
those entries came from Guard PID 11380, which started at 17:55:16, while the
fixed `windows.py` was copied to the live source-mode installation at
20:54:36. Therefore those successes prove the older running Guard could
complete the bridge, but they do not yet prove that the newly fixed module was
loaded.

    WIN session 2: interactive lock helper reported LockWorkStation success
    GUARD LockWorkStation request accepted (attempt 1/3)

The existing Guard was subsequently restarted through the canonical Task
Scheduler path and logged `Guard started (pid=23036, persistent)` at 22:43:49,
after the fixed source had been deployed. A one-minute test timer was then
allowed to expire. The fresh Guard logged at 22:50:44/22:50:45:

    WIN session 2: interactive lock helper reported LockWorkStation success
    GUARD LockWorkStation request accepted (attempt 1/3)

The read-only post-event check showed `expiry_lock_state=locked`,
`paused=True`, and no further lock request after ten seconds. This validates
the deployed bridge and the lock-once state transition. The persistent
`guard.pid` remains expected while the Guard remains running; separate
uninstall/cleanup validation is still pending. A separate `schtasks /Run` call
from the restricted Codex shell returned `Access is denied` and did not
perform the restart.

The Pause/Resume reconciliation check was then completed. While a two-minute
timer was active, the read-only state showed `paused=False`,
`blocking_enabled=True`, and hosts matching the effective blocklist. After
Pause, the state showed `paused=True`, `remaining_seconds=7`,
`deadline_epoch=0`, and blocking remained enabled; `hosts.apply(...,
write=False)` returned `(True, False)`. After Resume, the remaining seven
seconds ran to expiry and the Guard logged another successful interactive
lock at 22:59:15. The terminal state was `expiry_lock_state=locked`,
`paused=True`, with blocking still enabled. Hosts remained an exact match
(`102` managed entries; `read_only_effective=(True, False)`).

Before the confirmation, the investigation considered whether this was:

- an actual LockWorkStation access/elevation/session-boundary failure;
- a PowerShell Add-Type or temporary-source lifetime/race failure;
- a helper invocation/environment problem;
- or a test/runbook artifact unrelated to the production lock path.

## Verification after the fix

Passed safely:

    WindowsOwnershipTests => 17/17, PASS
    generated helper Add-Type smoke with initial TEMP/TMP=C:\Windows\Temp
        => KDQN_LOCK_HELPER_STARTED and KDQN_SAFE_ADD_TYPE_OK
    python guard.py --selftest
        => selftest: ALL PASSED
    python -c "import lib.crypto as c; c._selftest()"
        => crypto self-test: OK
    temporary-prefix py_compile for lib/windows.py and tests/test_guard_lifecycle.py
        => exit 0
    AST/import smoke for lib/windows.py
        => OK

The default bytecode location `lib\__pycache__` is currently not writable in
this live tree, so use a temporary `PYTHONPYCACHEPREFIX` for future compile
checks. Do not run the full suite against the live installation.

## Remaining acceptance work

- Clean-VM install, reboot, runtime, and uninstall evidence remains pending.
- The approved workstation recovery/reinstall and elevated frozen installer `--check` have already passed.

## Safety boundaries

- Automated tests must not write the real hosts file, firewall, registry, ACLs, Task Scheduler, ProgramData, or workstation lock state.
- Use common.run_cmd() for external commands and do not log secrets.
- Keep runtime dependencies standard-library-only.
- Preserve source and frozen installation compatibility.
- Preserve the one-lock lifecycle and fail-closed safe mode.
- A passing unit suite is not clean-VM acceptance.
- Do not claim protection against boot-media/reinstall access or a hostile administrator.
- Do not create new commits or push new changes unless the user explicitly asks for it.

## Recommended continuation

1. Read `AGENTS.md`, `process/context/all-context.md`, and `process/context/tests/all-tests.md`.
2. Treat the current checkpoint above as the source of truth; do not repeat the completed installer, recovery, overlay, or lock-helper investigations.
3. Keep the standard-library runtime boundary and the safe Windows-test mutation rules.
4. If additional release validation is requested, run the clean-VM acceptance sequence and record the evidence in `packaging/README.md` and the Windows test runbook.
5. For new implementation work, add focused tests first and verify source plus frozen compatibility before claiming completion.

## Prompt to give the other Codex

Read `HANDOFF_CODEX_LATEST.md` completely, then read `AGENTS.md`, `process/context/all-context.md`, and `process/context/tests/all-tests.md`. Continue from the current checkpoint: implementation, approved-workstation recovery/reinstall, packaging, commit, and push are complete; clean-VM acceptance is the remaining release gate. Do not repeat completed investigations or mutate hosts/firewall/registry/ACL/Task Scheduler/workstation lock state without explicit approval. Verify any new change with focused tests and preserve the threat-model boundary.
