# -*- coding: utf-8 -*-
"""Frozen uninstaller bootstrap for KDQN TimeShield.

This is the entry point for the packaged uninstaller (KDQN-TimeShield-Uninstaller.exe).
It calls the shared uninstaller authority (uninstall.py) with --frozen flag.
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
    payload = "\n=== bootstrap failure ===\n{}\n{}".format(
        exc, traceback.format_exc(),
    )
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    paths = (
        os.path.join(programdata, "KDQN-TimeShield-uninstall-bootstrap.log"),
        os.path.join(tempfile.gettempdir(), "KDQN-TimeShield-uninstall-bootstrap.log"),
    )
    wrote = False
    for path in paths:
        try:
            with open(path, "a", encoding="utf-8") as stream:
                stream.write(payload)
            wrote = True
        except Exception:
            continue
    if wrote:
        return


# Import and run the shared uninstaller authority.
try:
    import uninstall
except Exception as exc:
    _write_bootstrap_error(exc)
    raise

if __name__ == "__main__":
    # Keep the running payload until Inno has waited for process exit.
    if "--deferred-cleanup" not in sys.argv and "--keep-app" not in sys.argv:
        sys.argv.append("--keep-app")
    try:
        exit_code = uninstall.main()
    except BaseException as exc:
        _write_bootstrap_error(exc)
        exit_code = 1
    if exit_code is None:
        exit_code = 0
    elif not isinstance(exit_code, int):
        exit_code = 1
    sys.exit(exit_code)
