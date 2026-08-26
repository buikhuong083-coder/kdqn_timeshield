# -*- coding: utf-8 -*-
"""Frozen uninstaller bootstrap for KDQN TimeShield.

This is the entry point for the packaged uninstaller (KDQN-TimeShield-Uninstaller.exe).
It calls the shared uninstaller authority (uninstall.py) with --frozen flag.
"""
import os
import sys

# PyInstaller extracts bundled modules under _MEIPASS; source mode uses the repo root.
ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Force UTF-8 console to avoid crash on non-Vietnamese terminals
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Import and run the shared uninstaller authority
import uninstall

if __name__ == "__main__":
    # Keep the running payload until Inno has waited for process exit.
    if "--keep-app" not in sys.argv:
        sys.argv.append("--keep-app")
    sys.exit(uninstall.main())
