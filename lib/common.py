# -*- coding: utf-8 -*-
r"""Shared utilities: fixed paths, logging, elevation check, command runner.

All important paths are fixed under C:\ProgramData\KDQN-TimeShield to
maintain integrity (guard always knows where config is, machine-independent).
"""
import ctypes
import os
import sys
import tempfile
import time
from datetime import datetime

PROGRAMDATA = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
BASE_DIR = os.path.join(PROGRAMDATA, "KDQN-TimeShield")

# The first releases stored their state under KDQN.  Keep these paths explicit
# so the standalone recovery executable can remove that install during upgrade.
LEGACY_BASE_DIR = os.path.join(PROGRAMDATA, "KDQN")
LEGACY_CONFIG_PATH = os.path.join(LEGACY_BASE_DIR, "config.json")
LEGACY_SECRET_PATH = os.path.join(LEGACY_BASE_DIR, "secret.key")
LEGACY_LOG_DIR = os.path.join(LEGACY_BASE_DIR, "logs")

CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
SECRET_PATH = os.path.join(BASE_DIR, "secret.key")
PASSWORD_PATH = os.path.join(BASE_DIR, "admin.hash")
LOG_DIR = os.path.join(BASE_DIR, "logs")

# Script paths in the repo (project directory)
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD_SCRIPT = os.path.join(PROJECT_DIR, "guard.py")
ADMIN_SCRIPT = os.path.join(PROJECT_DIR, "guard_admin.py")
OVERLAY_SCRIPT = os.path.join(PROJECT_DIR, "timer_overlay.py")

APP_DIR = os.path.join(BASE_DIR, "app")

LEGACY_APP_DIR = os.path.join(LEGACY_BASE_DIR, "app")

GUARD_PID_FILE = os.path.join(BASE_DIR, "guard.pid")
GUARD_STOP_REQUEST_FILE = os.path.join(APP_DIR, "guard.stop")
LEGACY_PASSWORD_PATH = os.path.join(LEGACY_BASE_DIR, "admin.hash")
LEGACY_GUARD_PID_FILE = os.path.join(LEGACY_BASE_DIR, "guard.pid")
LEGACY_GUARD_STOP_REQUEST_FILE = os.path.join(LEGACY_APP_DIR, "guard.stop")

FIREWALL_PREFIX = "KDQN-TimeShield-"
LEGACY_FIREWALL_PREFIX = "KDQN-"
CURRENT_TASK_NAME = "KDQN-TimeShield-Guard"
GUARD_MUTEX_NAME = r"Global\KDQN-TimeShield-Guard"
CONFIG_MUTEX_NAME = r"Global\KDQN-TimeShield-Config"
OVERLAY_RUN_KEY_NAME = "KDQN-TimeShield-Overlay"
TASK_RESTART_COUNT = 3
TASK_RESTART_DELAY = "PT1M"


def is_frozen():
    """Return True if running in a PyInstaller frozen bundle."""
    return getattr(sys, "frozen", False)


def _meipass():
    """Return sys._MEIPASS if frozen, else None."""
    return getattr(sys, "_MEIPASS", None)


def get_frozen_exe_dir():
    """Return the directory containing the frozen executable (for onedir bundles)."""
    if is_frozen():
        return os.path.dirname(sys.executable)
    return None


def get_frozen_admin_path():
    """Return path to the frozen Admin executable in APP_DIR."""
    return os.path.join(APP_DIR, "Admin", "KDQN-TimeShield-Admin.exe")


def get_frozen_guard_path():
    """Return path to the frozen Guard executable in APP_DIR."""
    return os.path.join(APP_DIR, "Guard", "KDQN-TimeShield-Guard.exe")


def get_frozen_overlay_path():
    """Return path to the frozen Overlay executable in APP_DIR."""
    return os.path.join(APP_DIR, "Overlay", "KDQN-TimeShield-Overlay.exe")


def get_frozen_installer_path():
    """Return path to the frozen Installer executable in APP_DIR."""
    return os.path.join(APP_DIR, "KDQN-TimeShield-Installer.exe")


def get_frozen_uninstaller_path():
    """Return path to the frozen Uninstaller executable in APP_DIR."""
    return os.path.join(APP_DIR, "KDQN-TimeShield-Uninstaller.exe")


def get_script(name):
    """Return path to script/executable, preferring installed frozen version, then source.

    Priority order:
    1. Frozen executable in APP_DIR (for guard_admin.py, guard.py, timer_overlay.py, uninstall.py)
    2. Source .py in APP_DIR (legacy source install)
    3. Source .py in PROJECT_DIR (development)
    """
    # For frozen entry points, use the frozen executables
    if name == "guard_admin.py":
        frozen = get_frozen_admin_path()
        if os.path.exists(frozen):
            return frozen
    elif name == "guard.py":
        frozen = get_frozen_guard_path()
        if os.path.exists(frozen):
            return frozen
    elif name == "timer_overlay.py":
        frozen = get_frozen_overlay_path()
        if os.path.exists(frozen):
            return frozen
    elif name == "uninstall.py":
        frozen = get_frozen_uninstaller_path()
        if os.path.exists(frozen):
            return frozen

    # Fallback to installed source scripts
    p = os.path.join(APP_DIR, name)
    if os.path.exists(p):
        return p

    # Fallback to project source
    return os.path.join(PROJECT_DIR, name)


def get_guard_executable():
    """Return the executable to use when spawning the guard process.

    In frozen mode: returns the frozen Guard executable path.
    In source mode: returns None (caller should use
    [sys.executable or pythonw, get_script("guard.py")]).
    """
    if is_frozen():
        return get_frozen_guard_path()
    return None


def get_pythonw_path(executable=None):
    """Return the matching pythonw.exe path, or None when unavailable."""
    exe = executable or sys.executable
    candidates = []
    if exe.lower().endswith("python.exe"):
        candidates.append(exe[:-10] + "pythonw.exe")
    candidates.append(os.path.join(os.path.dirname(exe), "pythonw.exe"))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def is_protected_runtime(path):
    """Return True only for an interpreter outside ordinary user-writable roots."""
    if not path or not os.path.isfile(path):
        return False
    try:
        target = os.path.normcase(os.path.abspath(path))
    except (OSError, TypeError, ValueError):
        return False

    roots = [
        os.environ.get("PROGRAMFILES", r"C:\Program Files"),
        os.environ.get("PROGRAMW6432", r"C:\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
        os.environ.get("SystemRoot", r"C:\Windows"),
        APP_DIR,
    ]
    for root in roots:
        if not root:
            continue
        try:
            root_path = os.path.normcase(os.path.abspath(root))
            if os.path.commonpath((target, root_path)) == root_path:
                return True
        except (OSError, ValueError):
            continue
    return False


def get_installed_guard_script():
    """Return the protected source-install guard path."""
    return os.path.join(APP_DIR, "guard.py")


def get_installed_overlay_script():
    """Return the protected source-install overlay path."""
    return os.path.join(APP_DIR, "timer_overlay.py")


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
    primary = os.path.join(
        LOG_DIR,
        "kdqntimeshield-{}.log".format(datetime.now().strftime("%Y%m%d")),
    )
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(primary, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        return
    except Exception:
        # A partial install can leave ProgramData ACLs unusable. Keep a
        # diagnostic copy in the user's temp directory so recovery has evidence.
        pass
    try:
        fallback_dir = os.path.join(tempfile.gettempdir(), "KDQN-TimeShield")
        os.makedirs(fallback_dir, exist_ok=True)
        fallback = os.path.join(
            fallback_dir,
            "kdqntimeshield-{}.log".format(datetime.now().strftime("%Y%m%d")),
        )
        with open(fallback, "a", encoding="utf-8") as f:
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

    In frozen mode: uses the frozen executable directly.
    In source mode: uses pythonw.exe + script.
    """
    if is_frozen():
        # Frozen: relaunch the current executable directly; args are flags only.
        exe = sys.executable
        params = " ".join('"{}"'.format(p) for p in list(args) if p)
        try:
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", exe, params, cwd or APP_DIR, 1
            )
            return ret > 32
        except Exception as e:
            log("relaunch_elevated fail: {}".format(e))
            return False

    # Source mode: use pythonw.exe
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
