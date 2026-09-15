# -*- coding: utf-8 -*-
"""Frozen installer bootstrap for KDQN TimeShield.

This is the entry point for the packaged installer (KDQN-TimeShield-Installer.exe).
It calls the shared installer authority (install.py) with --frozen flag.
"""
import os
import sys
import tempfile
import traceback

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

def _write_bootstrap_error(exc):
    """Preserve startup failures when the console closes before the user reads it."""
    try:
        path = os.path.join(tempfile.gettempdir(), "KDQN-TimeShield-install-bootstrap.log")
        with open(path, "a", encoding="utf-8") as stream:
            stream.write("\n=== bootstrap failure ===\n")
            stream.write("{}\n".format(exc))
            stream.write(traceback.format_exc())
    except Exception:
        pass


# Import and run the shared installer authority.
try:
    import install
except Exception as exc:
    _write_bootstrap_error(exc)
    raise

if __name__ == "__main__":
    # Pass --frozen to skip source file copying and use frozen executables.
    if "--frozen" not in sys.argv:
        sys.argv.append("--frozen")
    try:
        exit_code = install.main()
    except Exception as exc:
        _write_bootstrap_error(exc)
        raise
    sys.exit(exit_code)
