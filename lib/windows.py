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


def set_taskmanager_disabled(disable=True):
    """Enable/disable the Task Manager policy in the registry (HKCU)."""
    import winreg
    val = 1 if disable else 0
    try:
        key = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(key, "DisableTaskMgr", 0, winreg.REG_DWORD, val)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False
