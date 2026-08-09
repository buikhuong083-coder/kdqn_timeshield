# -*- coding: utf-8 -*-
"""Tương tác Windows: khóa màn hình, giết tiến trình, chính sách, nhận diện."""
import ctypes
import os
import re

import lib.common as common

_IMAGE_HEADER_RE = re.compile(r"^\S+\s+\d+\s+\d+\s+(.*?)\s+([A-Za-z]:\\\S+)$", re.IGNORECASE)


def lock_workstation():
    """Khóa màn hình Windows (LockWorkStation). Trả về True nếu gọi thành công."""
    try:
        return ctypes.windll.user32.LockWorkStation() != 0
    except Exception:
        return False


def get_running_processes():
    """Trả về set tên tiến trình đang chạy (không đuôi .exe, chữ thường)."""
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
    """Kill tiến trình theo tên (tự thêm .exe nếu thiếu). Trả về (ok, message)."""
    image = name if name.lower().endswith(".exe") else name + ".exe"
    rc, _, err = common.run_cmd(["taskkill", "/F", "/T", "/IM", image])
    if rc == 0:
        return True, "đã chặn {}".format(name)
    return False, err.strip() or "không chặn được {}".format(name)


def get_process_path(name):
    """Tìm đường dẫn executable của tiến trình bằng wmic (nếu có)."""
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
    """Bật/tắt chính sách vô hiệu Task Manager trong registry (HKLM)."""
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
