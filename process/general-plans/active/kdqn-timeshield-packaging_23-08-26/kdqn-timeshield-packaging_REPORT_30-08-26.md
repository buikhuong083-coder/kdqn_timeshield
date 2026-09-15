# KDQN TimeShield Recovery Cleanup Investigation

Date: 2026-08-30
Mode: DEBUG
Scope: independent investigation only; no source code change and no install/uninstall execution on the development machine.
Plan: `process/general-plans/active/kdqn-timeshield-packaging_23-08-26/kdqn-timeshield-packaging_PLAN_23-08-26.md`

## TL;DR

The target failure is proven at the file-system boundary: Recovery reached `data-cleanup` after `process-stop` passed, then Windows rejected removal of `C:/ProgramData/KDQN-TimeShield/logs` with Win32 error 32, a sharing violation. The `recovery_pid=6944` value identifies the Recovery/uninstaller process that wrote the diagnostic; it does not identify the process holding the log handle.

The most likely direct cause is a still-open handle owned by an external scanner, backup/indexing component, or a managed process whose handle survived process termination. The exact owner is not proven because the target handle/process snapshot and target executable hash were not supplied. Current source in the checkout already contains bounded cleanup retries and a read-only lock diagnostic path, but that does not prove that the target Recovery binary contained those changes.

## Evidence and safety boundary

- Operator-provided target evidence: `stage=data-cleanup`, `WinError 32`, failure to remove `C:/ProgramData/KDQN-TimeShield/logs`, `recovery_pid=6944`, and successful `process-stop`.
- Source trace inspected: `uninstall.py`, `lib/common.py`, `packaging/kdqn-timeshield.iss`, `packaging/recovery_bootstrap.py`, and the active packaging plan.
- Local validation performed: 18 targeted lifecycle tests passed; the logger-close temporary-tree probe passed; `git diff --check` passed for the inspected source files.
- No install, uninstall, Setup execution, Task Scheduler mutation, firewall mutation, hosts mutation, registry mutation, or lock operation was run on the development machine.
- The working tree was already dirty before this investigation. No source file was modified by this investigation.

## Execution trace

1. Inno Setup detects a previous installation and extracts `KDQN-TimeShield-Recovery.exe` to `{tmp}`. It invokes the executable with `--recovery` and waits for termination (`packaging/kdqn-timeshield.iss:348-376`). The working directory is therefore the temporary directory, not the protected ProgramData tree.
2. `packaging/recovery_bootstrap.py:95-108` imports `uninstall` and calls `uninstall.main()` with `--recovery`.
3. `uninstall.py:_main_impl` computes `packaged` only from `--packaged`, `--keep-app`, or `--frozen` (`uninstall.py:1208-1219`). Recovery itself does not set that flag.
4. The recovery path performs authorization, legacy task cleanup, `stop_current_task`, current task deletion, hosts/firewall/policy cleanup, payload cleanup, and then data cleanup (`uninstall.py:1229-1349`). The supplied evidence places the failure after `process-stop` succeeded.
5. In Recovery, `keep_payload = packaged and not recovery` is false. The current installation therefore uses `_remove_payload(False)` and `_remove_data(base_dir=common.BASE_DIR)`, not the normal packaged `--keep-app` branch (`uninstall.py:1317-1338`).
6. `_remove_data` grants the cleanup ACL and calls `_remove_tree` on the entire base directory (`uninstall.py:1141-1151`). Normal packaged uninstall instead calls `_remove_packaged_data`, which deletes the individual sensitive files and then calls `_remove_tree(common.LOG_DIR)` (`uninstall.py:1154-1181`). Both paths converge on tree deletion for the logs.
7. Windows returns Win32 error 32 while removing the logs tree. Error 32 is a sharing violation, so the failure is consistent with an open handle that was not opened with compatible delete sharing. This is a different failure class from a read-only attribute or an ACL denial.
8. `_write_recovery_result` records `os.getpid()` as both `pid` and `recovery_pid` and labels the role `uninstaller` (`uninstall.py:50-67`). Therefore `6944` is the Recovery process identity, not the lock owner.
9. Inno receives the non-zero recovery result and aborts before the new installation is applied (`packaging/kdqn-timeshield.iss:390-423`). This fail-closed behavior preserves residue rather than risking an incomplete replacement.

The target timestamps were not supplied, so the sequence above is ordered by control flow rather than assigned invented wall-clock times. The plan's `2026-08-30 19:06:02` OpenProcess event concerns an earlier Guard termination issue and must not be conflated with the later log-directory sharing violation.

## Competing hypotheses

### H1 - External process holds a log handle

**Assessment: most consistent, not owner-proven.** Antivirus, indexing, backup, crash reporting, or another scanner can briefly open a log file or directory while Recovery attempts deletion. WinError 32 directly supports this mechanism. The target evidence does not include a Restart Manager result, handle snapshot, or process name, so the hypothesis cannot be promoted from mechanism-level evidence to a named owner.

### H2 - A managed TimeShield process still owns the handle

**Assessment: not confirmed, not fully eliminated.** `stop_current_task` captures and verifies known Guard, Admin, Overlay, and legacy Watchdog identities (`uninstall.py:619-629`) and the target reports that `process-stop` passed. That proves the managed lifecycle gate passed; it does not prove that every handle previously opened by those processes is closed, nor does it cover an untracked helper. The logger itself uses a `with open(...)` scope (`lib/common.py:205-235`), and the local temporary probe closed and removed its test tree successfully, so a persistent handle leak in that logging function is not supported by local evidence.

### H3 - Recovery working directory, ACL, or file attributes cause the failure

**Assessment: ruled out as the primary failure class.** Inno starts Recovery from `{tmp}` (`packaging/kdqn-timeshield.iss:370-375`), so the protected tree is not the Recovery current directory. The cleanup path grants an ACL and clears read-only/system/hidden attributes before deletion (`uninstall.py:954-955`, `uninstall.py:1141-1148`). A sharing violation points to handle compatibility/ownership, not primarily to those conditions. They remain useful secondary checks but do not explain the supplied error as well as H1/H2.

### H4 - `recovery_pid=6944` is the lock owner

**Assessment: ruled out by code semantics.** The value is assigned directly from `os.getpid()` in the Recovery result writer. It is diagnostic-writer identity, not a lock-owner query. Treating it as the holder would send remediation toward the wrong process.

## Root cause

The confirmed root-cause boundary is the Recovery cleanup deletion of the logs tree: a Windows sharing violation remains at the `rmtree` boundary after the managed stop gate has passed. The direct lock owner is unresolved, but the evidence proves that Recovery cannot complete destructive cleanup while at least one file-system handle is incompatible with the deletion attempt.

The design gap is twofold. First, `process-stop` proves only the absence of the known managed process identities; it is not a proof that all external or inherited handles are gone. Second, target diagnostics do not establish the failed child path and lock owner in the evidence supplied here. The current working tree's `_remove_tree` implementation (`uninstall.py:1011-1121`) already includes retry/backoff, failed-path reporting, and a read-only lock diagnostic probe. That is evidence of a source-side remediation, not evidence of target artifact provenance. The target Recovery hash and its embedded source behavior remain unavailable.

## Environmental and artifact checks

- The active plan explicitly marks clean-VM and target-machine runtime evidence as pending and keeps the release gate conditional (`PLAN:226-263`, `PLAN:355-364`).
- The local Setup hash matches the plan's version `1.0.5` hash: `02CE9AF463645378D83C64BA7748931076067905FBFD3BFC9779B2FFFC6B9249`.
- Local Recovery hash measured during the investigation: `589680A303EFAB85CF658EFD548F59A8CF36177486CA2066A70B22B292DD09B6`.
- Local Uninstaller hash measured during the investigation: `28DF12D3CC023F48EAD4D9A6EA8F5ED110287437805E4F30D8761FE0CDF7F4D0`.
- These local hashes cannot prove what was executed on the target because no target hash or provenance record was supplied.
- `common.log` uses scoped file opens and the temporary logger-close probe passed. `common.relaunch_elevated` is not used by the Recovery Inno branch; its unused `wait` parameter is a separate latent issue and is not causal here.

## Recommendations for EXECUTE / target validation

1. Preserve the fail-closed behavior: do not continue installation while the old protected data tree remains.
2. Confirm target artifact identity before interpreting source behavior: collect SHA-256 for Setup, Recovery, and Uninstaller on the target and compare them with the intended build outputs.
3. Reproduce only on an isolated target or clean VM, not on the development machine. Capture the full Recovery result, including failed child path, WinError, retry count, executable path, working directory, and lock diagnostic.
4. When WinError 32 recurs, collect a read-only Restart Manager/handle snapshot for the failed file and the logs directory. Record process name, PID, service, and timestamp; do not kill an unverified process.
5. Add isolated regression coverage for both `_remove_data` and `_remove_packaged_data`: transient sharing violation should retry and succeed; persistent sharing violation should fail closed with an actionable failed path and lock diagnostic.
6. Rebuild the packaged Recovery/Uninstaller after the approved fix and rerun target validation. A source test pass alone does not satisfy the packaging plan's AC4/AC8 target gate.

## Unresolved questions

- Which exact target process owns the incompatible handle, if any, and which child file under `logs` failed first?
- Did target Recovery execute the current source-side retry/diagnostic implementation, or an older packaged binary?
- Was the target event transient (scanner/indexer timing) or persistent across the complete retry window?
- Did the target's result file contain only `WinError 32`, or was a more specific failed path available but omitted from the operator summary?

## 1.0.7 follow-up

- The operator-provided `2026-08-30 21:24:53` failure predates the full rebuild completed at `2026-08-30 22:56:49`; its generic `WinError 32` detail cannot prove whether the target executed the cleanup hardening.
- `uninstall.py` now treats a locked tree as removable only when recursive inspection proves that no file or reparse point remains. This handles an empty `logs` directory locked at the directory boundary without skipping protected data.
- Inno Setup now ignores empty directories during its residue check, while still reporting files and reparse points as residue.
- The final `1.0.7` package was rebuilt after the Python and Inno patches. Setup SHA-256: `F1E8F6332B10C25C0C9CE12C747ADFD47B5F8A9ED03AFA983C9ECE4FFFBF46F5`; Guard SHA-256: `96490F9B4E323502118F3C792B79FF5AD2F21EA7E33DD664AB6619E66AC92892`; Recovery SHA-256: `682F1EA0A744A0129DAE3E0898D022BAF2312A7CFE21265279F6117993ED1C5C`; Uninstaller SHA-256: `8C78BB58685C670EE548F4DB766E16DBA1814644DB19FC486631549F0613AE59`.
- Fresh verification: `python -m unittest discover -s tests -p 'test_*.py'` → `118/118 PASS`; `KDQN-TimeShield-Guard.exe --selftest` → all checks passed; AST parse and `git diff --check` → PASS.

## Status and handoff

The investigation is complete at the mechanism/root-cause boundary and is suitable for a constrained EXECUTE handoff. It is not a release approval: exact handle ownership and target binary identity remain open, so the high-risk auto-stop remains active.

FIX BOUNDARY:
affected_files: [uninstall.py, tests/test_guard_lifecycle.py]
root_cause: Recovery reaches tree deletion after the managed process-stop gate and encounters a Windows sharing violation while removing the logs tree; recovery_pid=6944 identifies the Recovery writer, not the lock owner. The target artifact does not provide enough failed-path/handle-owner evidence to distinguish an external scanner from a surviving managed handle.
proposed_fix: In uninstall.py::_remove_tree, retain fail-closed deletion, capture the first failed child path and WinError, add bounded retry/backoff for ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION, and emit a read-only lock diagnostic; add isolated regression tests covering transient and persistent sharing violations through both _remove_data and _remove_packaged_data. Rebuild and verify the packaged Recovery artifact before target validation.
risk_class: high

## 1.0.8 build handoff

- The operator's latest `stage=data-cleanup` failure is from the pre-1.0.8 behavior: `admin.hash` remained after the tree delete stopped at the locked `logs` directory. The current cleanup removes sensitive files first, then accepts only an empty locked directory as temporary residue; a remaining log file still fails closed with its exact path.
- The full packaging pipeline completed for `1.0.8`. The initial `-Clean` attempt was blocked by a workspace `build_output\\dist` directory handle, so the build was rerun without `-Clean`; the output directory was empty before PyInstaller wrote the bundles, and each spec used PyInstaller `--clean`.
- Source verification: `python -m unittest discover -s tests -p 'test_*.py'` => `120/120 PASS`; `python guard.py --selftest` => all checks passed; frozen Guard self-test => all checks passed; `git diff --check` => PASS.
- Artifact: `build_output\\dist\\KDQN-TimeShield-Setup-1.0.8.exe`.
- Setup SHA-256: `BB1D1B1630403C397D076344CB0EDE9372213BC1B2E5DE4F55D47A89331F3B51`.
- Recovery SHA-256: `E40A205E0746824CA43D2DFD4BC4231A24F85BDECC5A718DC66DE54BCC62B94B`.
- Uninstaller SHA-256: `C13B26D3316424C12DCBC7E447D5993AEA03CA096423F8821017646531813468`.
- Target installation and uninstall remain unverified from this development machine; do not infer target success from the local test/build pass. Use the exact `1.0.8` Setup artifact on the target and send the full error-copy detail if any new failure occurs.

## 1.0.9 deferred-cleanup follow-up

- The supplied `2026-08-30 23:35:57` failure is a Windows sharing violation while Recovery removes `C:\ProgramData\KDQN-TimeShield\logs`; `recovery_pid` identifies the Recovery writer, not the external handle owner. The accompanying `admin.hash` residue belongs to the older cleanup order and is no longer left behind by the current source path because sensitive files are removed before log-tree cleanup.
- Recovery now supports a separately dispatched `--deferred-cleanup --cleanup-path ...` mode. Inno invokes it only after the first Recovery process exits, restricts it to the two known log directories, waits for completion, verifies residue, and reports both the initial and deferred diagnostics in the copyable error dialog.
- The Inno integration was compiled successfully after adding the forward declaration and correcting the log paths to single Windows separators. The build script now enumerates all six PyInstaller specs.
- Source verification: `python -m unittest discover -s tests -p 'test_*.py'` => `123/123 PASS`; Guard source and frozen self-tests => all checks passed; Python compilation and `git diff --check` => PASS.
- Final local artifacts: Setup `build_output\\dist\\KDQN-TimeShield-Setup-1.0.9.exe` SHA-256 `480DD45A54DD876DA8524A6495EECFC2C14D84E452E2FD1891D41FAB74683B9D`; Recovery SHA-256 `1BF6D408CB9BCCBCD91D97B191E1469E62D8A1513AEAE0C1C9DC235D21663859`; Uninstaller SHA-256 `BDB501DC228F9AB1A8D0061B0CA8C34AB700B660CAD6AFAD86B1261E9FD3D6DE`; Guard SHA-256 `8BF7AEE0F256F34CCCCAF8B0566BFC1D2CA17E2FBECD0EB737BDF5E6BF047F2D`.
- An initial full `build.ps1` retry was temporarily blocked by a stale Windows handle on the old Uninstaller bundle; after the lock released, the Uninstaller bundle rebuilt successfully and a subsequent full `build.ps1` completed with exit code `0`. No process was killed and no install/uninstall was run on the development machine.
- Target validation remains required: copy the exact `1.0.9` Setup to the target, reproduce the upgrade/uninstall, and if it still fails use the new Copy button to send the complete `initial` + `deferred` result. Do not infer target success from local tests alone.
