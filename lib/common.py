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


def get_frozen_installer_path():
    """Return path to the frozen Installer executable in APP_DIR."""
    return os.path.join(APP_DIR, "KDQN-TimeShield-Installer.exe")


def get_frozen_uninstaller_path():
    """Return path to the frozen Uninstaller executable in APP_DIR."""
    return os.path.join(APP_DIR, "KDQN-TimeShield-Uninstaller.exe")


def get_script(name):
    """Return path to script/executable, preferring installed frozen version, then source.

    Priority order:
    1. Frozen executable in APP_DIR (for guard_admin.py, guard.py, uninstall.py)
    2. Source .py in PROJECT_DIR (development) if we are RUNNING from the repo
    3. Source .py in APP_DIR (legacy source install)

    M11: previously APP_DIR was always preferred, so a dev who edited guard.py
    in the repo and launched guard_admin.py from the repo accidentally spawned
    the STALE installed copy. Now: if lib.common itself lives under PROJECT_DIR
    (we are running from the repo), prefer PROJECT_DIR so dev edits take effect.
    When running from the installed APP_DIR copy, keep preferring APP_DIR.
    """
    # Frozen entry points first (packaged install)
    if name == "guard_admin.py":
        frozen = get_frozen_admin_path()
        if os.path.exists(frozen):
            return frozen
    elif name == "guard.py":
        frozen = get_frozen_guard_path()
        if os.path.exists(frozen):
            return frozen
    elif name == "uninstall.py":
        frozen = get_frozen_uninstaller_path()
        if os.path.exists(frozen):
            return frozen

    # Running from the repo (lib.common's __file__ lives in PROJECT_DIR)?
    running_from_repo = False
    try:
        mod_path = os.path.abspath(__file__)
        if mod_path.startswith(os.path.abspath(PROJECT_DIR) + os.sep):
            running_from_repo = True
    except Exception:
        pass

    if running_from_repo:
        p = os.path.join(PROJECT_DIR, name)
        if os.path.exists(p):
            return p

    # Fallback to installed source scripts
    p = os.path.join(APP_DIR, name)
    if os.path.exists(p):
        return p

    # Fallback to project source (last resort)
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


def uac_enabled():
    """Return True if UAC (LUA) is enabled on this machine.

    The whole threat model (C2) assumes the child CANNOT elevate because UAC
    presents a credential prompt. If EnableLUA=0, UAC is off and any admin-group
    member gets a full token with a Yes-click — every protection collapses.
    Returns None when the registry is unreadable (non-Windows / not admin) so
    callers can decide how to treat it. Read-only.
    """
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        )
        try:
            val, _ = winreg.QueryValueEx(key, "EnableLUA")
            return val != 0
        finally:
            winreg.CloseKey(key)
    except Exception:
        return None


def harden_file(path, admin_write=False):
    """Restrict a single file to SYSTEM + Administrators, removing Everyone/Users.

    Used for secret.key and admin.hash so the HMAC signing key and the admin
    credential hash are NOT readable by the non-elevated child (the whole point
    of the signature layer). Set admin_write=True when the elevated admin GUI
    needs to rewrite the file (admin.hash for password rotation); the signing
    key itself only needs read (guard verifies) plus SYSTEM for regeneration.

    Best-effort: failures are logged, never raised — callers verify state via
    verify_acl/verify. The ACE is written on the file directly (no OI/CI —
    a file has no children); an explicit ACE overrides any inherited one.
    """
    if not os.path.exists(path):
        return
    admin_perm = "M" if admin_write else "R"
    # /inheritance:r drops inherited ACEs so no Everyone/Users leaks in.
    run_cmd(["icacls", path, "/inheritance:r"])
    run_cmd(["icacls", path, "/remove", "*S-1-5-32-544"])
    run_cmd(["icacls", path, "/remove", "*S-1-1-0"])
    run_cmd(["icacls", path, "/grant", "*S-1-5-18:F",
                                 "/grant", "*S-1-5-32-544:{}".format(admin_perm)])
