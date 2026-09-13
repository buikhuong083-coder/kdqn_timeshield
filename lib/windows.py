# -*- coding: utf-8 -*-
"""Windows interactions: lock workstation, kill processes, policies, detection."""
import ctypes
import os
import re

import lib.common as common

_IMAGE_HEADER_RE = re.compile(r"^\S+\s+\d+\s+\d+\s+(.*?)\s+([A-Za-z]:\\\S+)$", re.IGNORECASE)

_SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")


def _SYSTEM32(exe):
    """Absolute path to a System32 tool, e.g. tasklist.exe.

    M7: bare tool names (tasklist/taskkill/wmic) resolve via the process's own
    directory first on Windows CreateProcess — a child who writes a fake
    tasklist.exe into the pythonw.exe install dir (per-user Python) would have
    the ELEVATED guard execute their binary (or none) and silently disable
    process blocking. Pinning the System32 path removes that hijack vector.
    """
    return os.path.join(_SYSTEM_ROOT, "System32", exe)


def lock_workstation():
    """Lock the Windows screen (LockWorkStation). Returns True on success."""
    try:
        return ctypes.windll.user32.LockWorkStation() != 0
    except Exception:
        return False


def get_running_processes():
    """Return a set of running process names (without .exe, lowercase).

    M7: caller must know when enumeration FAILED — previously a failed tasklist
    (PATH-hijacked, child deleted tasklist.exe, policy blocked it) silently
    returned an empty set, so the kill loop "blocked nothing" with no signal.
    On failure return (set(), False); on success (set, True).
    """
    rc, out, _ = common.run_cmd([_SYSTEM32("tasklist.exe"), "/FO", "CSV", "/NH"])
    if rc != 0:
        return set(), False
    names = set()
    for line in out.splitlines():
        m = re.match(r'"([^"]+)"', line)
        if m:
            base = m.group(1).lower().replace(".exe", "")
            if base:
                names.add(base)
    return names, True


def kill_process(name):
    """Kill a process by name (.exe appended automatically if missing). Returns (ok, message)."""
    image = name if name.lower().endswith(".exe") else name + ".exe"
    rc, _, err = common.run_cmd([_SYSTEM32("taskkill.exe"), "/F", "/T", "/IM", image])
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
        [_SYSTEM32("tasklist.exe"), "/FI", "PID eq {}".format(pid_int), "/FO", "CSV", "/NH"],
        timeout=10,
    )
    if rc != 0 or not out or not out.strip():
        return False
    # Must contain a quoted name (INFO: no process ran for filter → empty)
    if not out.strip().startswith('"'):
        return False
    # Prefer command-line identity, but accept the frozen Guard image name.
    _ps = os.path.join(_SYSTEM_ROOT, r"System32\WindowsPowerShell\v1.0\powershell.exe")
    rc2, out2, _ = common.run_cmd(
        [_ps, "-NoProfile", "-Command",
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
# Policies are written under the key Explorer actually consults. Writing a
# value under the wrong parent key silently disables it (e.g. DisableControlPanel
# must live under Policies\Explorer, not Policies\System — M2 in CODE_REVIEW.md).
_SESSION_POLICY_SYSTEM = [
    ("DisableTaskMgr",        "Block Task Manager (kill guard)"),
    ("DisableRegistryTools",  "Block regedit (delete policies)"),
    ("NoDispCPL",             "Block Display Settings"),
]
_SESSION_POLICY_EXPLORER = [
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
    import winreg  # lazy: winreg is Windows-only; keeps selftests runnable on non-Windows
    val = 1 if disable else 0
    ok_count = 0
    fail_count = 0

    def _apply(key_path, policies):
        """Write each policy under its (correct) parent key. Never raises."""
        nonlocal ok_count, fail_count
        try:
            key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE,
            )
        except Exception as e:
            common.log("set_session_policies: cannot open {}: {}".format(key_path, e), tag="WIN")
            fail_count += len(policies)
            return
        try:
            for value_name, _desc in policies:
                try:
                    winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, val)
                    ok_count += 1
                except Exception as e:
                    fail_count += 1
                    common.log("set_session_policies: {} ({}): {}".format(value_name, key_path, e), tag="WIN")
        finally:
            winreg.CloseKey(key)

    _apply(r"Software\Microsoft\Windows\CurrentVersion\Policies\System", _SESSION_POLICY_SYSTEM)
    _apply(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", _SESSION_POLICY_EXPLORER)
    return ok_count, fail_count


def set_taskmanager_disabled(disable=True):
    """Enable/disable the Task Manager policy in the registry (HKLM).

    Backward-compatible wrapper around set_session_policies — keeps callers
    that specifically target Task Manager working. New callers should use
    set_session_policies() to apply the full set of session policies.
    """
    ok, _ = set_session_policies(disable=disable)
    return ok > 0


def kill_guard_pid(pid):
    """Force-kill a PID ONLY if it is a live guard process.

    Central safety wrapper: never taskkill an arbitrary PID. A stale guard.pid
    can point at a recycled PID (guard crashed or the machine rebooted); the
    OS may have given it to explorer.exe or anything else. is_pid_guard()
    verifies liveness + command-line identity before we kill anything.
    Returns True if the guard was killed (or the pid was stale/safe).
    """
    if not pid:
        return True
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if not is_pid_guard(pid):
        # Stale or recycled PID — never kill it. Treat as "handled": we must
        # not taskkill an unrelated process.
        common.log("kill_guard_pid: refusing to kill non-guard pid {}".format(pid))
        return True
    rc, _, _ = common.run_cmd([_SYSTEM32("taskkill.exe"), "/F", "/PID", str(pid_int)])
    return rc == 0
