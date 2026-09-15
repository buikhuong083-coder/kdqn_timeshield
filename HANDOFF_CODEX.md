# KDQN TimeShield — Codex Handoff

> The authoritative current handoff is [HANDOFF_CODEX_LATEST.md](HANDOFF_CODEX_LATEST.md). Read that file first; the sections below preserve the earlier pre-install investigation history.

Date: 2026-09-14  
Repository: `D:\PythonProjects\kdqn_security`  
Branch: `main`  
Baseline HEAD before this debugging session: `28f662f` (`v1.0.0`)

## User-reported failure

The user ran:

```text
D:\PythonProjects\kdqn_security>install.bat
============================================
  KDQN TimeShield - Setup
============================================
=== KDQN TimeShield Installation ===
ERROR: pythonw.exe is not under a protected runtime path: C:\Users\khuongbv\AppData\Local\Programs\Python\Python312\pythonw.exe

. was unexpected at this time.
```

The user wants Codex to take over the fix and Windows verification. Do not discard the current working tree: it already contains substantial pre-existing modified and untracked project work.

## Confirmed root causes

### 1. The batch launcher selects an insecure per-user Python

The old `install.bat` tried `py -3.12` first, then `py -3`, and then included `%LOCALAPPDATA%\Programs\Python\...` fallbacks. On this machine those resolve to:

```text
C:\Users\khuongbv\AppData\Local\Programs\Python\Python312\python.exe
C:\Users\khuongbv\AppData\Local\Programs\Python\Python312\pythonw.exe
```

`lib/verify.py:36-70` intentionally rejects that runtime in source mode. `verify_preflight()` calls `common.get_pythonw_path()` and then `common.is_protected_runtime()`; `lib/common.py:144-182` accepts protected locations such as Program Files, Windows, and the installed app directory, but not a user-writable AppData installation. This is a deliberate security boundary because the source Guard is later registered in the SYSTEM Task Scheduler task.

The first failure is therefore expected for the selected interpreter, but the launcher is wrong: it must not choose a per-user Python before a protected all-users runtime.

### 2. The batch error wrapper can hide the real failure

The old wrapper did:

```bat
set RC=%ERRORLEVEL%
if %RC%==0 (
    ...
) else (
    ...
)
```

If the environment contains a real variable named `ERRORLEVEL` with a nonnumeric value such as `.`, `%ERRORLEVEL%` expands to that value instead of the CMD dynamic pseudo-variable. The resulting command is effectively `if .==0 (` and CMD reports:

```text
. was unexpected at this time.
```

That secondary parser error obscures the useful Python preflight error. The result branch must not rely on an unquoted interpolated value inside a parenthesized `if`; it should use CMD's `if errorlevel N` form or otherwise capture/quote the result safely. Clear any shadowing `ERRORLEVEL` variable if that remains necessary, but do not weaken the Python protection check.

## Evidence collected on this Windows host

```text
OS: Windows 11 Pro 10.0.22621
Current user: khuongbv
Current process elevation: IsUserAnAdmin=0 in this Claude shell
Python: C:\Users\khuongbv\AppData\Local\Programs\Python\Python312\python.exe
pythonw.exe exists: True
common.is_protected_runtime(pythonw.exe): False
PROGRAMFILES: C:\Program Files
```

The original read-only diagnostic (`python install.py --check`) reported:

```text
[ERROR] Preflight: pythonw.exe is not under a protected runtime path: C:\Users\khuongbv\AppData\Local\Programs\Python\Python312\pythonw.exe
[ERROR] Config: Config INVALID: wrong signature or file missing
[ERROR] Hosts: Hosts blocklist does not match expected state
[ERROR] Acl: ACL for C:\ProgramData\KDQN-TimeShield contains unexpected principals: builtin\users, creator owner, erasgroup\khuongbv
[ERROR] Current task KDQN-TimeShield-Guard: ERROR: The system cannot find the file specified. (state=unknown)
```

The machine is not installed. These files are absent:

```text
C:\ProgramData\KDQN-TimeShield\secret.key
C:\ProgramData\KDQN-TimeShield\admin.hash
C:\ProgramData\KDQN-TimeShield\config.json
C:\ProgramData\KDQN-TimeShield\guard.pid
```

The HKLM session policy values were checked after all probes and remained:

```json
{"DisableTaskMgr":0,"DisableRegistryTools":0,"NoDispCPL":0,"DisableControlPanel":0}
```

No real hosts, firewall, registry policy, ACL, Task Scheduler, or workstation-lock mutation was performed by the debugging probes. A temporary overlay process used for a smoke test was terminated and confirmed absent.

## Current uncommitted attempted fix

`install.bat` has already been edited in the working tree. The current attempt:

- removes `py -3.12` / `py -3` selection;
- removes `%LOCALAPPDATA%\Programs\Python` candidates;
- searches explicit Python 3.12–3.14 paths under `%PROGRAMFILES%`, `%PROGRAMW6432%`, and `%PROGRAMFILES(X86)%`;
- clears a shadowing `ERRORLEVEL` environment variable at the run label;
- uses `if errorlevel 1 goto :python_failed` instead of `if %RC%==0 (...)`;
- reports a generic nonzero installer failure without a second CMD parser failure.

`tests/test_guard_lifecycle.py` also contains an added `InstallerBatchTests` static contract test around line 36. The entire `tests/` tree is already untracked in the starting worktree, so do not reset it. The test currently checks that the batch file has a protected Program Files candidate, no `py -3` or AppData candidate, and the safe failure branch. Inspect it for duplicate/overly implementation-specific assertions before finalizing.

This attempted patch has **not** been committed or pushed. Treat it as a proposal to review, not as proof that the issue is fully fixed.

## Required Codex work

1. Inspect `install.bat`, `lib/verify.py`, and `lib/common.py` before changing anything. Preserve the protected-runtime requirement.
2. Reproduce both original symptoms with a temporary batch fixture if useful:
   - a per-user Python selection must reach the protected-runtime rejection;
   - a nonnumeric/shadowed `ERRORLEVEL` must not produce `. was unexpected at this time.`
3. Decide whether the launcher should use explicit all-users paths (the current attempt) or invoke the Python launcher only after verifying that its selected `sys.executable` is under a protected root. Whichever approach is chosen must work on Python.org all-users installs and must fail clearly when only AppData Python exists.
4. Add a focused regression test. Prefer an actual temporary `cmd.exe` fixture for the wrapper behavior over a test that only searches for strings. Do not make tests mutate real Windows protection state.
5. Run the source checks and report exact results:

```bat
python guard.py --selftest
python -c "import lib.crypto as c; c._selftest()"
python -m unittest discover -s tests -p "test_*.py" -v
python -m py_compile guard.py guard_admin.py install.py uninstall.py timer_overlay.py lib\*.py tests\*.py packaging\*.py
```

6. In an elevated Command Prompt, rerun:

```bat
cd /d D:\PythonProjects\kdqn_security
install.bat
```

Use a Python.org **Install for all users** runtime under `C:\Program Files` (include `pythonw.exe`/Tkinter). Do not bypass the preflight by allowing the AppData runtime.
7. If installation succeeds, continue the existing `TESTING_WINDOWS.md` runbook sequentially, especially:
   - file-level ACLs for `secret.key`, `admin.hash`, and `config.json`;
   - one-lock expiry behavior and post-login `guard.pid` cleanup;
   - Pause/Resume immediate hosts reconciliation;
   - password change and re-login.
8. Stop at the first native failure and capture output, `icacls`, and the relevant `C:\ProgramData\KDQN-TimeShield\logs\` lines. Do not guess at security-sensitive fixes.
9. Do not add a new scheduler/service/autostart mechanism, do not change the agreed lock-once lifecycle, and do not commit/push unless the user explicitly asks.

## Verification already achieved before handoff

The existing project checks passed before handing off:

```text
python guard.py --selftest              -> selftest: ALL PASSED
crypto self-test                         -> OK
python -m unittest discover ...          -> 158 tests, OK
python -m py_compile ...                 -> no output / success
```

A focused installer test also passed after the attempted batch edit, but the actual elevated source installation remains unverified because the selected runtime is still the per-user AppData Python and the Claude shell is not elevated.

## Important security constraints

- Child threat model: child does not know the administrator/UAC password.
- Do not claim protection against an administrator with boot media or reinstall access.
- Keep source and frozen installation modes compatible.
- Runtime dependencies remain standard-library-only.
- Automated tests must not mutate hosts, firewall, registry, ACL, Task Scheduler, ProgramData, or workstation lock state.
