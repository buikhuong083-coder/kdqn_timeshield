---
name: windows-packaging
description: Build and review the PyInstaller and Inno Setup installer for KDQN TimeShield without shipping secrets or unverified artifacts.
compatibility: opencode
metadata:
  scope: packaging
  platform: windows
---

Read `packaging/README.md` and inspect every active PyInstaller spec before changing the build.

Build contract:
- Runtime remains standard-library-only; PyInstaller/Inno are build-time tools.
- Secrets are generated on the target machine, never at build time.
- Use `packaging\build.ps1 -Clean` from the repository root when the required tools are installed.
- Verify source paths, frozen executable names, elevation behavior, hidden imports, console visibility, uninstall cleanup, and the final installer artifact.
- Test the installer on a clean Windows 10/11 VM before release. A successful CI build is not runtime acceptance.
- Keep generated build output out of git and never stage keys, password hashes, logs, or user data.

When a build fails, use the CI log or local output to identify the first failing stage; do not patch downstream symptoms.
