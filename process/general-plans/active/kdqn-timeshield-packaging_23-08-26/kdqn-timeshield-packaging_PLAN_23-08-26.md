# KDQN TimeShield Packaging Plan

Plan ID: kdqn-timeshield-packaging_PLAN_23-08-26
Date: 23-08-26
Status: EXECUTE — BUILD COMPLETE; TARGET VALIDATION PENDING
Complexity: COMPLEX
**Phase:** EXECUTE / HANDOFF
**Context:** process/context/all-context.md; process/context/tests/all-tests.md
**Selected plan:** This file is the single active plan for packaging.

> Workflow boundary: this packaging plan is product/build documentation. It does not require a mode tag, VibeCode agent, hook, or orchestrator; current agent work follows Superpowers.

### Phase Completion Rules
- PLAN is complete only when touchpoints, contracts, checklist, rollback, and verification evidence are explicit.
- VALIDATE is complete only when V1–V7 are recorded honestly; packaged-build gates remain conditional until PyInstaller, ISCC, and a clean Windows VM are available.
- Implementation may begin only after plan validation and explicit user approval; no generated binaries or secrets are committed.

---

## Context and Goals

KDQN TimeShield is a parental-control guard for Windows that locks the machine when a child's screen time expires, blocks game processes and web games, and protects itself via HMAC-signed config, ACL-protected files, UAC elevation, and registry hardening. Currently it is distributed as **Python source** requiring the target machine to have Python 3.8+ installed. The installer (`install.py`) copies source files to `C:\ProgramData\KDQN-TimeShield\app`, configures firewall/hosts/registry, and creates a Desktop shortcut that launches `guard_admin.py` elevated.

**Goal:** Produce a single Windows installer executable (`KDQN-TimeShield-Setup.exe`) via **PyInstaller + Inno Setup** such that:
- Target machines need **no Python installation**.
- All existing behaviors are preserved exactly: UAC elevation, ProgramData layout, ACLs, HMAC config, firewall rules, hosts block zone, DoH registry policies, Desktop shortcut, and uninstall flow.
- The existing source installer remains available for development/debugging.
- Build is reproducible on a CI runner (GitHub Actions) or a local Windows machine with Python; **local PyInstaller and ISCC are currently unavailable** on this machine, so packaging steps are validated conditionally (CI or a clean VM).

---

## Scope

### In Scope
- PyInstaller spec/build for two entry points:
  - `guard_admin.py` → `KDQN-TimeShield-Admin.exe` (GUI, elevated, console hidden)
  - `guard.py` → `KDQN-TimeShield-Guard.exe` (background, no console, `--debug` optional)
- Inno Setup script (`.iss`) that:
  - Installs the two PyInstaller bundles under `{app}`.
  - Creates `C:\ProgramData\KDQN-TimeShield\` structure (logs, config, key, ACLs).
  - Runs post-install steps: firewall rules, hosts zone, DoH policies, Desktop shortcut.
  - Registers uninstall entry that runs `uninstall.py` logic (or a bundled uninstaller).
- Preservation of **all** runtime behaviors from the source installer (`install.py:216-425`).
- CI workflow (GitHub Actions) that builds and publishes the installer artifact.

### Out of Scope
- Changing guard logic, config schema, crypto, or any protection mechanism.
- Adding new features (telemetry, cloud sync, multi-user, etc.).
- macOS/Linux packaging.

---

## Requirements

### Functional
| ID | Requirement | Source Anchor |
|---|---|---|
| F1 | Admin GUI launches elevated via UAC without a console; source mode may use `pythonw.exe`, packaged mode must launch the frozen Admin executable. | `install.py:64-85`, `guard_admin.py:37-49`, `lib/common.py:91-112` |
| F2 | Guard process is spawned from the GUI using the packaged Guard executable (or source `pythonw.exe` only in source mode); debug behavior remains explicit. | `guard_admin.py:214-232`, `guard.py:624-630` |
| F3 | Config stored at `C:\ProgramData\KDQN-TimeShield\config.json` with HMAC-SHA256 + secret key | `install.py:216-260`, `lib/crypto.py`, `lib/config.py` |
| F4 | ACL on `C:\ProgramData\KDQN-TimeShield\app` and `lib\`: SYSTEM full, Admins read-only, Everyone RX | `install.py:336-344` |
| F5 | Firewall outbound block rules created per executable path (netsh advfirewall) | `install.py:347-350`, `lib/firewall.py` |
| F6 | Hosts file block zone managed (apply/verify) | `install.py:352-366`, `lib/hosts.py`, `lib/verify.py:273-285` |
| F7 | DNS-over-HTTPS disabled via HKLM registry policies for Chrome/Edge/Firefox/Opera | `install.py:368-372`, `lib/network.py` |
| F8 | Desktop shortcut `KDQN TimeShield.lnk` points to the packaged Admin executable (source mode keeps the `.py` shortcut fallback) and is elevated. | `install.py:374-379` |
| F9 | Uninstall removes guard, data dir, app dir, firewall rules, hosts zone, legacy tasks, shortcut, re-enables Task Manager | `uninstall.py:1-112`, `install.py:381-384` |
| F10 | Source `install.py --check` remains a read-only source-install check; packaged builds additionally require a frozen verification entry point because `lib/verify.py:35-90` assumes Python and `.py` paths. | `lib/verify.py:35-90`, `lib/verify.py:379-522` |

### Non-Functional
| ID | Requirement |
|---|---|
| NF1 | Installer size < 50 MB (compressed). |
| NF2 | Cold start of Admin GUI < 3 s on typical hardware. |
| NF3 | Build reproducible on GitHub Actions `windows-latest`. |
| NF4 | No external Python required on target. |
| NF5 | Code signing ready (cert not required in this plan; placeholder steps included). |

---

## Acceptance Criteria

| AC ID | Criterion | Verification |
|---|---|---|
| AC1 | `KDQN-TimeShield-Setup.exe` runs on a clean Windows 10/11 VM **without Python installed** and completes without error. | Manual VM test + CI artifact test. |
| AC2 | After install, shortcut exists, Admin GUI opens elevated (UAC), Guard can be started, timer locks machine on expiry. | E2E test script + manual spot-check. |
| AC3 | `install.py --check` (run from source) passes against the installed layout. | Run source `install.py --check` post-install. |
| AC4 | Uninstall (via shortcut or `uninstall.bat`) restores machine to pre-install state (firewall, hosts, registry, shortcut, data dir removed). | Pre/post diff of registry, firewall, hosts, file system. |
| AC5 | HMAC config tampering triggers safe mode (lock + block). | Modify `config.json` → verify guard enters safe mode. |
| AC6 | ACL on `app/` and `lib/` prevents non-admin write. | Attempt write as standard user → access denied. |
| AC7 | PyInstaller bundles contain no `.pyc` source leakage; only bytecode. | Inspect bundle with `pyi-archive_viewer`. |
| AC8 | Build passes on GitHub Actions `windows-latest` with PyInstaller + ISCC available. | CI workflow green. |

---

## Design Decisions

| Decision | Rationale |
|---|---|
| Two PyInstaller entry points (Admin + Guard) | `guard_admin.py` needs UAC elevation + tkinter; `guard.py` runs headless with optional `--debug` console. Combining them increases bundle size and complicates elevation. |
| Inno Setup for installer | Handles UAC, shortcuts, uninstall registry entry, conditional tasks (firewall/hosts/registry), and per-machine `ProgramData` layout natively. |
| Keep source installer (`install.py`) | Developers can still run `python install.py`; it remains the single source-mode authority. Packaged install/uninstall bootstraps must import/reuse that authority or a shared extracted function, never duplicate firewall/hosts/ACL/HMAC/registry mutations. |
| PyInstaller `--onedir` (not `--onefile`) | Faster cold start, easier DLL loading for `tkinter`, `win32api`, `winreg`, `psutil`. `--onefile` adds ~2 s unpack overhead per launch. |
| Bundle `lib/` as Python modules; hidden imports are evidence-based only | Run an import audit and PyInstaller analysis first; include only modules proven missing from analysis (for example the source-level COM imports at `install.py:106-107`). Do not maintain a speculative exhaustive list. |
| Inno Setup runs a frozen installer bootstrap | The bootstrap is a PyInstaller executable with its own entry point and calls the shared installer authority. Inno never assumes a bundled `pythonw.exe`, and Pascal Script does not reimplement security mutations. |
| Secret key and HMAC generated at **first install** (not build time) | Each installation must have a unique secret. The frozen installer bootstrap prompts for the required password and calls the shared install authority; no secret is stored in the installer. |
| Conditional CI/VM validation | Local PyInstaller and ISCC are unavailable; packaging steps run in CI or are manually validated on a clean VM. The plan documents the exact commands so they are reproducible. |

---

## Touchpoints

| File | Role | Change Type |
|---|---|---|
| `install.py` | Source installer and shared mutation authority | **Targeted change** — preserve source CLI and expose a reusable frozen bootstrap path; do not duplicate security mutations. |
| `guard_admin.py` | Admin GUI entry point | **Read-only** — PyInstaller entry point. |
| `guard.py` | Guard entry point | **Read-only** — PyInstaller entry point. |
| `uninstall.py` | Shared uninstall authority | **Targeted change** — preserve source CLI and expose a frozen uninstaller entry point; Inno invokes the packaged executable, not a `.py` file. |
| `lib/common.py` | Paths, elevation, ACL, shortcut helpers | **Read-only** — must work from bundled paths. |
| `lib/verify.py` | Verification suite | **Read-only** — used by `--check` and CI. |
| `lib/crypto.py`, `lib/config.py` | HMAC, password hashing | **Read-only**. |
| `lib/firewall.py`, `lib/hosts.py`, `lib/network.py`, `lib/windows.py` | System modifications | **Read-only**. |
| `README.md` | User-facing docs | **Update** — add "Download installer" section. |
| **New:** `packaging/pyinstaller_admin.spec` | PyInstaller spec for Admin GUI | **Create**. |
| **New:** `packaging/pyinstaller_guard.spec` | PyInstaller spec for Guard | **Create**. |
| **New:** `packaging/kdqn-timeshield.iss` | Inno Setup script | **Create**. |
| **New:** `packaging/install_bootstrap.py` | Frozen installer entry point that calls shared installer authority | **Create** — no duplicated security logic. |
| **New:** `packaging/uninstall_bootstrap.py` | Frozen uninstaller entry point that calls shared uninstall authority | **Create** — no target Python assumption. |
| **New:** `.github/workflows/build-installer.yml` | CI workflow | **Create**. |

---

## Public Contracts

No public API changes. The installer is a distribution artifact.

- **Installer CLI (optional):** `KDQN-TimeShield-Setup.exe [/SILENT] [/DIR=...]` — standard Inno flags.
- **Installed CLI:** `KDQN-TimeShield-Admin.exe` (GUI), `KDQN-TimeShield-Guard.exe [--debug]`.
- **Config file:** `C:\ProgramData\KDQN-TimeShield\config.json` (HMAC-signed, schema unchanged).
- **Uninstall:** Windows "Add/Remove Programs" entry + `uninstall.bat`/`uninstall.py`.

---

## Blast Radius

| Area | Impact | Mitigation |
|---|---|---|
| `C:\ProgramData\KDQN-TimeShield\` | Created/managed by installer | Idempotent post-install; ACLs protect. |
| Windows Firewall | Outbound block rules added | Rules prefixed `KDQN-TimeShield-`; uninstall removes by prefix. |
| `C:\Windows\System32\drivers\etc\hosts` | Block zone appended | Zone delimited by `# KDQN-TimeShield-BLOCK-START/END`; uninstall restores. |
| HKLM\Software\Policies (DoH, TaskMgr, etc.) | Registry values set | Uninstall deletes only KDQN values; preserves others. |
| Desktop shortcut | Created/removed | Inno Setup manages. |
| `PATH` / Python | **No change** — target needs no Python. | N/A. |

---

## Implementation Checklist

- [x] Freeze `guard_admin.py` and `guard.py` as evidence-based PyInstaller onedir executables.
- [x] Add a frozen installer bootstrap and frozen uninstaller bootstrap; never invoke a missing `pythonw.exe` or a `.py` script on the target.
- [x] Keep `install.py`/`uninstall.py` as the source-mode authority and share security mutation functions rather than duplicating them.
- [x] Make packaged runtime paths resolve consistently with `C:\ProgramData\KDQN-TimeShield\app`.
- [x] Build Inno Setup installer and run source checks; packaged/clean-VM checks remain pending.
- [x] Update README without adding secrets or generated binaries.

## Implementation Steps

### Step 1: Add PyInstaller Specs
Create `packaging/pyinstaller_admin.spec`:
- Entry: `guard_admin.py`
- Name: `KDQN-TimeShield-Admin`
- `--onedir`, `--windowed`, `--noconfirm`, `--clean`
- First run PyInstaller analysis and a clean import audit. Start with imports proven by source (`tkinter`, `pythoncom`, `win32com.client`, and the actual `lib.*` modules); add a hidden import only when the analysis warning or a smoke test demonstrates it is required.
- Datas/paths must be explicit for the `lib` package and frozen bootstrap modules; do not include speculative modules such as `wmi` or `comtypes` without source/build evidence.
- Datas: `[('lib', 'lib'), ('uninstall.py', '.')]`
- Icon: optional `assets/icon.ico` (create if missing).

Create `packaging/pyinstaller_guard.spec`:
- Entry: `guard.py`
- Name: `KDQN-TimeShield-Guard`
- `--onedir`, `--console` (for `--debug`), `--noconfirm`, `--clean`
- Hidden imports: same as above minus `tkinter`/GUI.
- Datas: `[('lib', 'lib')]`.

### Step 2: Create Frozen Installer and Uninstaller Bootstraps
Create `packaging/install_bootstrap.py` and `packaging/uninstall_bootstrap.py`:
- Each is a standalone PyInstaller entry point; the target never needs Python, `pythonw.exe`, or a `.py` file.
- The installer bootstrap runs elevated, prompts for the mandatory password, and calls the existing installer authority/shared functions for key, config, ACL, firewall, hosts, registry, verification, and shortcut work.
- The uninstaller bootstrap calls the existing uninstall authority/shared functions and returns its exit code.
- The source `install.py` and `uninstall.py` CLI paths remain usable; only shared functions or a narrowly-scoped frozen dispatch path may be added.
- No security mutation is reimplemented in Pascal Script or duplicated in a second Python module.

### Step 3: Write Inno Setup Script
Create `packaging/kdqn-timeshield.iss`:
- `[Setup]`: AppName, AppVersion, DefaultDirName=`{pf}\KDQN-TimeShield`, PrivilegesRequired=`admin`, OutputBaseFilename=`KDQN-TimeShield-Setup`.
- `[Files]`: Source: `dist\KDQN-TimeShield-Admin\*` → DestDir: `{app}\Admin`; Source: `dist\KDQN-TimeShield-Guard\*` → DestDir: `{app}\Guard`.
- `[Dirs]`: Create `C:\ProgramData\KDQN-TimeShield\logs`, `app`, `app\lib` with permissions.
- `[Registry]`: DoH policies, TaskMgr disable, uninstall keys.
- `[Run]`: run the frozen installer bootstrap executable with `waituntilterminated`; check its exit code before offering the Admin GUI.
- `[UninstallRun]`: run the frozen uninstaller executable with `waituntilterminated` before deleting application files.
- `[Icons]`: shortcut target is the installed frozen Admin executable, with the existing elevated/runas behavior; source `.py` shortcut behavior remains only for source installs.
- Authoritative installed location: `C:\ProgramData\KDQN-TimeShield\app`; if Inno uses `{app}` as a staging directory, the bootstrap must install/copy the frozen executables to that exact APP_DIR and all shortcuts/verification/uninstall paths must use it. Do not leave `{app}\Admin` as a second runtime authority.
- `[Code]`: no duplicated ACL/firewall/hosts/registry logic; only lifecycle orchestration and exit-code handling.

### Step 4: CI Workflow
Create `.github/workflows/build-installer.yml`:
- Trigger: `push` tags `v*`, `workflow_dispatch`.
- Runner: `windows-latest`.
- Steps:
  1. Checkout.
  2. Setup Python 3.12.
  3. Install PyInstaller, Inno Setup (ISCC via `choco install innosetup` or download).
  4. Run `pyinstaller packaging/pyinstaller_admin.spec`.
  5. Run `pyinstaller packaging/pyinstaller_guard.spec`.
  6. Run `ISCC packaging/kdqn-timeshield.iss`.
  7. Upload `Output\KDQN-TimeShield-Setup.exe` as artifact.
  8. (Optional) Spin up a clean VM via `actions/setup-windows` or self-hosted runner to run AC1–AC4.

### Step 5: Update README
Add "Download" section with link to GitHub Releases; note that source install via `install.bat` remains supported for developers.

### Step 6: Local Validation (Conditional)
Since **local PyInstaller and ISCC are unavailable**, validation is conditional:
- If run on a machine with PyInstaller + Inno Setup: execute steps 1–3 manually and test AC1–AC8.
- Otherwise, rely on CI workflow for validation.

---

## Verification Evidence

| Step | Evidence | Method |
|---|---|---|
| 1 | Specs produce working bundles | Run `dist\KDQN-TimeShield-Admin\KDQN-TimeShield-Admin.exe` → GUI opens. |
| 2 | Post-install creates correct layout | Inspect `C:\ProgramData\KDQN-TimeShield\` — key, config, ACLs, logs. |
| 3 | Firewall rules created | `netsh advfirewall firewall show rule name=all | findstr KDQN-TimeShield`. |
| 4 | Hosts zone present | `type C:\Windows\System32\drivers\etc\hosts | findstr KDQN-TimeShield`. |
| 5 | DoH policies set | `reg query HKLM\SOFTWARE\Policies /s | findstr /i doh`. |
| 6 | Shortcut exists & elevated | Right-click shortcut → Properties → Advanced → "Run as administrator" checked. |
| 7 | Uninstall cleans all | Run uninstall → verify all Blast Radius items removed. |
| 8 | Source and packaged verification are distinct | Run `python install.py --check` only for the source compatibility check; run the frozen verification bootstrap on the no-Python packaged install and record both results. |
| 9 | HMAC tamper detection | Edit `config.json` → start guard → verify safe mode (lock). |
| 10 | ACL enforcement | Standard user tries write to `app\` → access denied. |

## Execution Evidence (2026-08-30)

- Target log diagnosis: `path=?` and `creation=None` prevented the frozen Guard from being classified as managed, so recovery returned an uncertain process-stop failure even after task disable/end succeeded.
- `lib\windows.py` now falls back to the first executable in the verified command line when Windows denies image-path/creation-time inspection; termination still uses an opened process handle and exact image/command-line identity matching.
- Added regression coverage for command-line-only frozen Guard detection and safe termination when creation time is unavailable.
- `packaging\kdqn-timeshield.iss` now uses a custom recovery/installer error dialog with a scrollable detail field and `Copy lỗi`; the copy action selects the full diagnostic text and sends `WM_COPY`.
- Recovery failure displays the copy-enabled dialog once, then aborts `PrepareToInstall` so Inno Setup does not show a second non-copyable error dialog.
- `packaging\build.ps1` completed successfully with PyInstaller and Inno Setup.
- Final artifact: `build_output\dist\KDQN-TimeShield-Setup.exe`.
- Product version: `1.0.4`.
- SHA-256: `B9BB19966A890CCF6B34C6908B5D6150C72247CD302730A01FF44940C6C6F557`.
- Guard executable SHA-256: `5ADBA63F2FAA6B6592AEBBF76952686F2A0B8F873B8ED56A22B8BE0786541433`.
- Source verification: `python -m unittest discover -s tests -p test_*.py` → `106/106 PASS`.
- Inno Setup direct compile of `packaging\kdqn-timeshield.iss` → successful; compiler version `6.4.1`.
- Guard bundle archive contains `guard`, `lib.common`, and `lib.windows`; the rebuilt helper path uses Guard `--lock-once` instead of `rundll32.exe`.
- AST parsing and `git diff --check` passed for the changed diagnostic/process-termination code.
- No install, uninstall, Task Scheduler, firewall, hosts, or lock operation was run on the development machine. Clean-VM and target-machine runtime evidence remain pending.
- Target log at `2026-08-30 19:06:02` confirmed the remaining failure was `OpenProcess` access denial for verified SYSTEM Guard PID `10144`; `schtasks /End` succeeded but did not terminate the orphaned process.
- `lib\windows.py` now captures the OpenProcess access mask and Win32 error, enables `SeDebugPrivilege` just-in-time for verified termination, retries once, and fails closed when the privilege is unavailable.
- Added regression coverage for Win32 error diagnostics, successful privilege enablement, `ERROR_NOT_ALL_ASSIGNED`, non-access-denied failures, and no-privilege fail-closed behavior.
- Source verification after the fix: `python -m unittest discover -s tests -p test_*.py` → `112/112 PASS`; AST parsing and `git diff --check` passed.
- Product version: `1.0.5`; installer SHA-256: `02CE9AF463645378D83C64BA7748931076067905FBFD3BFC9779B2FFFC6B9249`; Guard SHA-256: `DE9360A4B8CC214DE64CC6256657F97A1FD25AF65559FCB343D3BB0033818D07`.
- The rebuilt Guard bundle passes `KDQN-TimeShield-Guard.exe --selftest`; archive inspection confirms `lib.windows` is embedded in Guard, Uninstaller, and Recovery. Target/clean-VM uninstall evidence remains pending.
- Target log at `2026-08-30 21:24:53` confirmed a distinct remaining failure: data cleanup reached the `logs` directory and Windows returned `WinError 32`; `recovery_pid=6944` is the Recovery writer, not the lock owner.
- A Windows temporary-directory reproduction confirmed that a process whose current directory is the target produces the same directory-level `WinError 32`; persistent external-lock reproduction also confirmed the failure remains after bounded retries.
- `uninstall.py` now moves the uninstaller out of either protected tree before cleanup, retries sharing/lock violations with bounded backoff, captures the failed path and operation, and records PID, executable, cwd, Win32 error, and a read-only Restart Manager probe.
- Added three cleanup regression tests plus a file-lock diagnostic test; source verification after the cleanup fix: `python -m unittest discover -s tests -p test_*.py` → `116/116 PASS`; AST parsing and `git diff --check` passed.
- Product version: `1.0.6`; installer SHA-256: `FAB2EB9E4CEEE2B68589CA86DF852828FC54675D586A4474B6114A616DC7EF91`; Recovery SHA-256: `D4C53A848B14AE4128143BCEBDDE4341BF234EE687420B3C4138099BF43120BA`; Uninstaller SHA-256: `5520AD70EFA943479ED3CA43E76F25131E545D47511AE083B011B43A4E87AFE4`.
- `KDQN-TimeShield-Guard.exe --selftest` passes on the rebuilt bundle; `packaging\build.ps1` completed with PyInstaller 6.22.2 and Inno Setup 6.4.1. Target/clean-VM uninstall evidence remains pending.
- The `1.0.7` cleanup patch was rebuilt through the full PyInstaller + Inno Setup pipeline. Source tests: `118/118 PASS`; Guard bundle self-test: all checks passed; target/clean-VM runtime evidence remains pending.
- Product version: `1.0.7`; final installer SHA-256: `F1E8F6332B10C25C0C9CE12C747ADFD47B5F8A9ED03AFA983C9ECE4FFFBF46F5`; final Guard SHA-256: `96490F9B4E323502118F3C792B79FF5AD2F21EA7E33DD664AB6619E66AC92892`; final Recovery SHA-256: `682F1EA0A744A0129DAE3E0898D022BAF2312A7CFE21265279F6117993ED1C5C`; final Uninstaller SHA-256: `8C78BB58685C670EE548F4DB766E16DBA1814644DB19FC486631549F0613AE59`.
- The `1.0.8` cleanup patch was rebuilt through PyInstaller and Inno Setup. Source tests: `120/120 PASS`; source Guard self-test and frozen Guard self-test: all checks passed; target/clean-VM runtime evidence remains pending.
- Product version: `1.0.8`; Setup SHA-256: `BB1D1B1630403C397D076344CB0EDE9372213BC1B2E5DE4F55D47A89331F3B51`; Recovery SHA-256: `E40A205E0746824CA43D2DFD4BC4231A24F85BDECC5A718DC66DE54BCC62B94B`; Uninstaller SHA-256: `C13B26D3316424C12DCBC7E447D5993AEA03CA096423F8821017646531813468`.

---

## Test Infra Improvement Notes

- Add a **smoke test script** (`packaging/smoke_test.ps1`) that automates AC1–AC8 on a clean VM.
- Extend `lib/verify.py` with a `verify_packaged_install()` that checks PyInstaller-specific paths (`sys._MEIPASS` not used; bundles are `--onedir`).
- CI: add a **test stage** that downloads the artifact, installs on a fresh VM (via `actions/setup-windows` or Azure VM), runs smoke test, and reports.
- Consider **test matrix**: Windows 10 21H2, Windows 11 22H2, with/without Python pre-installed.

---

## Rollback / Recovery

| Scenario | Recovery |
|---|---|
| PyInstaller spec broken | Revert spec; source installer unchanged. |
| Inno script fails mid-install | Inno rolls back files; post-install not run. User runs source `install.bat`. |
| Bundled app crashes on target | Fallback: user runs source `install.bat` (requires Python). |
| ACL / firewall / hosts corruption | Run `uninstall.bat` (source or packaged) → clean state. |
| Secret key lost | Uninstall + reinstall generates new key. |
| CI build fails | Fix spec/iss; re-run workflow. No production impact. |

---

## Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| PyInstaller misses an import or binary dependency | Medium | App crashes on launch | Use source import audit plus PyInstaller warnings, add only evidence-based hidden imports/binaries, and test on a no-Python VM. |
| Inno Setup lifecycle diverges from shared installer authority | Medium | Inconsistent protection | Keep Pascal Script orchestration-only and route all security mutations through the frozen installer bootstrap/shared authority. |
| Frozen executable resolution is wrong | High | Guard/Admin or UAC relaunch fails | Use explicit packaged executable paths; never require a general `pythonw.exe` or `.py` script on target; prove in a no-Python smoke test. |
| Antivirus flags PyInstaller bundle | Medium | Install blocked | Code signing (future); submit to AV vendors; `--onedir` less suspicious than `--onefile`. |
| UAC prompt not shown / elevation fails | Low | Install silent fail | Inno `PrivilegesRequired=admin`; run the frozen installer bootstrap and verify its exit code. |
| Target Python presence differs | Low | Packaged mode must be independent of it | Packaged paths invoke only frozen executables; source mode continues to use the developer's Python. |
| Local validation unavailable (PyInstaller/ISCC missing) | **High (current)** | Cannot validate locally | CI + clean VM validation mandatory before release. |

---

## Resume and Execution Handoff

### If Plan is Paused
- **Current step:** Step 1 (specs) or Step 3 (Inno script).
- **Key files to resume:** `packaging/pyinstaller_admin.spec`, `packaging/pyinstaller_guard.spec`, `packaging/pyinstaller_install.spec`, `packaging/pyinstaller_uninstall.spec`, `packaging/kdqn-timeshield.iss`, `packaging/install_bootstrap.py`, `packaging/uninstall_bootstrap.py`.
- **Command to rebuild:** `pyinstaller packaging/pyinstaller_admin.spec && pyinstaller packaging/pyinstaller_guard.spec && ISCC packaging/kdqn-timeshield.iss`.

### Execution Handoff (for EXECUTE agent)
1. Create `packaging/` directory.
2. Write two `.spec` files per Step 1.
3. Write and freeze `install_bootstrap.py` and `uninstall_bootstrap.py` per Step 2.
4. Write `kdqn-timeshield.iss` per Step 3.
5. Run PyInstaller + ISCC (on CI or local with tools).
6. Test AC1–AC8 on clean VM.
7. Add CI workflow (Step 4).
8. Update README (Step 5).

**Required context for EXECUTE:**
- Source installer logic: `install.py:216-425`
- Admin GUI elevation: `guard_admin.py:37-49`, `guard_admin.py:214-232`, `guard_admin.py:718-736`
- Common paths/elevation/ACL: `lib/common.py:13-36`, `lib/common.py:91-112`
- Verification suite: `lib/verify.py:35-90`, `lib/verify.py:379-522`
- Uninstall logic: `uninstall.py:1-112`
- User-facing docs: `README.md:1-140`

---

## Validate Contract

### V1 — Plan Structure
- [ ] All 14 sections present.
- [ ] Sections reference correct source anchors.

### V2 — Requirements Traceability
- [ ] Every functional requirement (F1–F10) maps to at least one source anchor.
- [ ] Every acceptance criterion (AC1–AC8) is testable and traced.

### V3 — Blast Radius Completeness
- [ ] All modified system areas listed (ProgramData, Firewall, Hosts, Registry, Shortcut, ACL).
- [ ] Uninstall reverses each.

### V4 — Design Decision Justification
- [ ] Two entry points justified.
- [ ] Inno Setup over WiX/NSIS justified.
- [ ] `--onedir` over `--onefile` justified.
- [ ] Post-install reuse justified.

### V5 — Implementation Steps Executable
- [ ] Steps are sequential, no hidden dependencies.
- [ ] New files named and located.
- [ ] Conditional local validation explicitly called out.

### V6 — Verification Evidence Concrete
- [ ] Each AC has a verification method.
- [ ] Smoke test script specified.

### V7 — Gate: PASS / CONDITIONAL / BLOCKED
- **Verdict:** CONDITIONAL — local PyInstaller/ISCC build and source tests pass, but clean-VM and target-machine runtime evidence are unavailable; release verification cannot claim PASS.
- **Conditions to PASS:**
  1. CI workflow green on `windows-latest`.
  2. Clean VM test passes AC1–AC8.
  3. Code signing placeholder added (optional for this phase).

---

**Next Phase:** TARGET VALIDATION / HANDOFF.
**Execution Status:** Source/package implementation and local build are complete. The 1.0.9 cleanup hardening removes sensitive state before tree cleanup, moves the uninstaller out of protected trees, retries sharing violations, dispatches deferred log cleanup after Recovery exits, proves that only empty directories may remain after a locked delete, and records lock diagnostics in a copyable error dialog. Copy `build_output\\dist\\KDQN-TimeShield-Setup-1.0.9.exe` to an isolated Windows 10/11 target or clean VM, then record install, timer expiry/lock, login recovery, uninstall, and diagnostic-log evidence before marking the release gate PASS.
