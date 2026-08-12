# -*- coding: utf-8 -*-
"""Shared utilities: fixed paths, logging, elevation check, command runner.

All important paths are fixed under C:\\ProgramData\\KDQN-TimeShield to
maintain integrity (guard always knows where config is, machine-independent).
"""
import ctypes
import os
import sys
import time
from datetime import datetime

PROGRAMDATA = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
BASE_DIR = os.path.join(PROGRAMDATA, "KDQN-TimeShield")

CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
SECRET_PATH = os.path.join(BASE_DIR, "secret.key")
PASSWORD_PATH = os.path.join(BASE_DIR, "admin.hash")
LOG_DIR = os.path.join(BASE_DIR, "logs")

# Script paths in the repo (project directory)
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD_SCRIPT = os.path.join(PROJECT_DIR, "guard.py")
ADMIN_SCRIPT = os.path.join(PROJECT_DIR, "guard_admin.py")

APP_DIR = os.path.join(BASE_DIR, "app")

GUARD_PID_FILE = os.path.join(BASE_DIR, "guard.pid")

FIREWALL_PREFIX = "KDQN-TimeShield-"


def get_script(name):
    """Return path to script, preferring installed version (APP_DIR), repo fallback."""
    p = os.path.join(APP_DIR, name)
    return p if os.path.exists(p) else os.path.join(PROJECT_DIR, name)


def is_elevated():
    """True if the current process is running with Administrator rights."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg, tag="KDQN-TS"):
    """Write a line to stderr + daily log file under ProgramData."""
    line = "[{}] {} {}".format(now_str(), tag, msg)
    try:
        sys.stderr.write(line + "\n")
    except Exception:
        pass
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        path = os.path.join(LOG_DIR, "kdqntimeshield-{}.log".format(datetime.now().strftime("%Y%m%d")))
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def run_cmd(args, timeout=30, capture=True):
    """Run a system command; returns (returncode, stdout, stderr).

    Never raises — errors are returned for caller handling.
    """
    import subprocess
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        p = subprocess.run(
            args,
            capture_output=capture,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=flags,
        )
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except FileNotFoundError:
        return 127, "", "not found: {}".format(args[0])
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def relaunch_elevated(args, cwd=None, wait=True):
    """Re-launch current program with admin rights (UAC prompt).

    ShellExecuteW("runas", pythonw.exe, "script.py ..."). Previously the
    parameter was doubled (pythonw.exe + pythonw.exe + script), causing the
    elevated copy to open pythonw.exe as script — fixed.
    """
    pythonw = sys.executable
    # Prefer pythonw.exe (no console) for elevated copy — avoids black window.
    if pythonw.lower().endswith("python.exe"):
        pw = pythonw[:-10] + "pythonw.exe"
        if os.path.exists(pw):
            pythonw = pw
    params = " ".join('"{}"'.format(p) for p in list(args))
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", pythonw, params, cwd or PROJECT_DIR, 1
        )
        return ret > 32
    except Exception as e:
        log("relaunch_elevated fail: {}".format(e))
        return False


def monotonic_secs():
    """Monotonic seconds since boot — absolute reference for clock cross-check."""
    return time.monotonic()
