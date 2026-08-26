# -*- coding: utf-8 -*-
"""Windows interactions: lock workstation, kill processes, policies, detection."""
import ctypes
import os
import re

import lib.common as common

_IMAGE_HEADER_RE = re.compile(r"^\S+\s+\d+\s+\d+\s+(.*?)\s+([A-Za-z]:\\\S+)$", re.IGNORECASE)


def lock_workstation():
    """Lock the Windows screen (LockWorkStation). Returns True on success."""
    try:
        return ctypes.windll.user32.LockWorkStation() != 0
    except Exception:
        return False


def get_running_processes():
    """Return a set of running process names (without .exe, lowercase)."""
    rc, out, _ = common.run_cmd(["tasklist", "/FO", "CSV", "/NH"])
    names = set()
    if rc != 0:
        return names
    for line in out.splitlines():
        m = re.match(r'"([^"]+)"', line)
        if m:
            base = m.group(1).lower().replace(".exe", "")
            if base:
                names.add(base)
    return names


def kill_process(name):
    """Kill a process by name (.exe appended automatically if missing). Returns (ok, message)."""
    image = name if name.lower().endswith(".exe") else name + ".exe"
    rc, _, err = common.run_cmd(["taskkill", "/F", "/T", "/IM", image])
    if rc == 0:
        return True, "blocked {}".format(name)
    return False, err.strip() or "failed to block {}".format(name)


def get_process_path(name):
    """Find the executable path of a process via wmic (if available)."""
    rc, out, _ = common.run_cmd(
        ["wmic", "process", "where", "name='{}.exe'".format(name), "get", "ExecutablePath", "/value"],
        timeout=15,
    )
    for line in out.splitlines():
        line = line.strip()
        if line.lower().startswith("executablepath="):
            return line.split("=", 1)[1].strip()
    return ""


def is_pid_guard(pid):
    """True if pid is still alive AND its command line contains 'guard.py'.

    Prevents stale-PID kills: after guard crashes or the machine reboots, the
    OS may recycle the PID for an unrelated process (e.g. explorer.exe). We
    must not taskkill that. Verify both liveness and command line.
    """
    if not pid:
        return False
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    # Liveness check via tasklist filter
    rc, out, _ = common.run_cmd(
        ["tasklist", "/FI", "PID eq {}".format(pid_int), "/FO", "CSV", "/NH"],
        timeout=10,
    )
    if rc != 0 or not out or not out.strip():
        return False
    # Must contain a quoted name (INFO: no process ran for filter → empty)
    if not out.strip().startswith('"'):
        return False
    # Prefer command-line identity, but accept the frozen Guard image name.
    rc2, out2, _ = common.run_cmd(
        ["powershell", "-NoProfile", "-Command",
         "(Get-CimInstance Win32_Process -Filter 'ProcessId={}' -ErrorAction SilentlyContinue).CommandLine".format(pid_int)],
        timeout=10,
    )
    identity = (out2 or "").lower()
    if rc2 == 0 and identity:
        return "guard.py" in identity or "kdqn-timeshield-guard.exe" in identity

    # CommandLine unavailable (access denied, PS blocked): fall back to the
    # image name from the tasklist output we already captured above.
    image = out.lower()
    return "kdqn-timeshield-guard.exe" in image


# HKLM policies enforced during a session to block the child from common
# bypass tools. All values are REG_DWORD (1 = block, 0 = unblock).
# HKLM (not HKCU) because HKLM requires admin to modify — a non-elevated
# child sharing the admin account but without the UAC password cannot
# delete these values via regedit.
_SESSION_POLICIES = [
    ("DisableTaskMgr",        "Block Task Manager (kill guard)"),
    ("DisableRegistryTools",  "Block regedit (delete policies)"),
    ("NoDispCPL",             "Block Display Settings"),
    ("DisableControlPanel",   "Block Control Panel / Settings Date&Time"),
]


def set_session_policies(disable=True):
    """Apply or remove all HKLM session policies during a guard session.

    disable=True  -> set all values to 1 (block child from bypass tools).
    disable=False -> set all values to 0 (restore normal Windows behavior),
                     called when guard exits cleanly.

    Returns (ok_count, fail_count). Failures are logged but do not stop the
    session — a single missing policy is a soft failure (child tries Task
    Manager and it still opens, but other policies still hold).
    """
    import winreg
    val = 1 if disable else 0
    ok_count = 0
    fail_count = 0
    try:
        key = winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            0, winreg.KEY_SET_VALUE,
        )
    except Exception as e:
        common.log("set_session_policies: cannot open HKLM key: {}".format(e), tag="WIN")
        return 0, len(_SESSION_POLICIES)
    try:
        for value_name, _desc in _SESSION_POLICIES:
            try:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, val)
                ok_count += 1
            except Exception as e:
                fail_count += 1
                common.log("set_session_policies: {} failed: {}".format(value_name, e), tag="WIN")
    finally:
        winreg.CloseKey(key)
    return ok_count, fail_count


def set_taskmanager_disabled(disable=True):
    """Enable/disable the Task Manager policy in the registry (HKLM).

    Backward-compatible wrapper around set_session_policies — keeps callers
    that specifically target Task Manager working. New callers should use
    set_session_policies() to apply the full set of session policies.
    """
    ok, _ = set_session_policies(disable=disable)
    return ok > 0
