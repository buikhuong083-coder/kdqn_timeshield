# KDQN-TimeShield Packaging Documentation

## End-User Installer Output

**KDQN-TimeShield-Setup.exe** — Inno Setup 6 installer producing a per-machine installation.

---

## Build Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| **Operating System** | Windows 10 / Windows 11 | Build and target runtime |
| **Python** | 3.8+ | Required **only for building** (PyInstaller step); not required at runtime |
| **PyInstaller** | 6.x | `pip install pyinstaller==6.*` |
| **Inno Setup** | 6.x | ISCC compiler (`iscc.exe`) on PATH |

---

## Build Command

From the **repository root**:

```powershell
packaging\build.ps1 -Clean
```

This script:
1. Cleans previous build artifacts
2. Runs PyInstaller to produce frozen executables
3. Invokes ISCC to compile the Inno Setup script
4. Outputs `KDQN-TimeShield-Setup.exe` in `build_output/dist/`

---

## Executable Outputs (PyInstaller)

Four frozen executables are produced:

| Executable | Purpose |
|------------|---------|
| `KDQN-TimeShield-Admin.exe` | Elevated admin GUI |
| `KDQN-TimeShield-Guard.exe` | Background enforcement guard |
| `KDQN-TimeShield-Installer.exe` | Frozen installation authority |
| `KDQN-TimeShield-Uninstaller.exe` | Frozen uninstall authority |

---

## ProgramData Install Layout

After installation, the following structure exists under `%ProgramData%\KDQN-TimeShield\`:

```
%ProgramData%\KDQN-TimeShield\
├── config.json
├── secret.key                  # generated at install time
├── admin.hash
├── logs\
└── app\
    ├── Admin\KDQN-TimeShield-Admin.exe
    ├── Guard\KDQN-TimeShield-Guard.exe
    ├── KDQN-TimeShield-Installer.exe
    └── KDQN-TimeShield-Uninstaller.exe
```

---

## Security Authority

**Installation and uninstallation authority remains in the shared Python modules embedded in the frozen executables.** The four executable entrypoints are thin dispatchers around that shared authority; the packaged target does not need a Python installation or source files.

1. Request elevation via UAC manifest
2. Execute the shared installer authority embedded in the frozen executable
3. Return the authority's exit code to Inno Setup

This design ensures:
- No generated secrets at build time (no embedded credentials, keys, or tokens)
- Source-of-truth logic stays in auditable `.py` files
- The same `install.py` / `uninstall.py` used by developers (`install.bat`) are the ones executed during end-user install/uninstall

---

## Developer Install (Source Workflow)

Developers continue to use:

```cmd
install.bat
```

This invokes `install.py` directly with the local Python interpreter — **no PyInstaller, no Inno Setup required**. The `install.bat` path is unchanged and remains the supported developer workflow.

---

## No Generated Secrets at Build Time

The build process **does not generate, embed, or derive any secrets**:
- No API keys, certificates, or tokens are created during packaging
- No machine-specific secrets are baked into the installer
- All runtime secrets are provisioned post-install via the application's normal configuration flow

---

## Conditional Build & Runtime Acceptance

> **⚠️ Current workspace status:** The repository **lacks** `pyinstaller` and `iscc` (Inno Setup Compiler) in the build environment, and there is **no clean-VM evidence** (fresh Windows 10/11 VM test run) documented.

Therefore:

| Gate | Status | Condition to Pass |
|------|--------|-------------------|
| **Build Acceptance** | **Conditional** | Successful `packaging\build.ps1 -Clean` run on a machine with PyInstaller 6 + Inno Setup 6 installed, producing all four executables and `KDQN-TimeShield-Setup.exe` |
| **Runtime Acceptance** | **Conditional** | Installer executes on a clean Windows 10/11 VM, produces the exact ProgramData layout above, application starts, and uninstall restores machine state |

**Do not ship** until both gates have documented PASS evidence from a clean-VM run.

---

## File Checklist for Release

- [ ] `packaging/build.ps1` — build script (present)
- [ ] `packaging/kdqn-timeshield.iss` — Inno Setup script (present)
- [ ] `packaging/*.spec` — PyInstaller spec files for four executables (present)
- [ ] `install.py` / `uninstall.py` — authority scripts (present)
- [ ] `install.bat` — developer entry point (present)
- [ ] Clean-VM build log (pending)
- [ ] Clean-VM install/uninstall test log (pending)

---

## Quick Reference

```text
Repo root
├── packaging/
│   ├── build.ps1              # Build entry point
│   ├── kdqn-timeshield.iss    # Inno Setup script
│   ├── *.spec                 # PyInstaller specs
│   └── build_output/dist/
│       └── KDQN-TimeShield-Setup.exe  # Final installer (generated)
├── install.py                 # Install authority (source of truth)
├── uninstall.py               # Uninstall authority (source of truth)
├── install.bat                # Developer workflow
└── lib/                    # Shared security authority modules
```
