# -*- coding: utf-8 -*-
"""Windows interactions: lock workstation, kill processes, policies, detection."""
import base64
import ctypes
import csv
import json
import os
import re
import shlex
import sys
import tempfile
import time
from ctypes import wintypes

import lib.common as common

_IMAGE_HEADER_RE = re.compile(r"^\S+\s+\d+\s+\d+\s+(.*?)\s+([A-Za-z]:\\\S+)$", re.IGNORECASE)

WAIT_OBJECT_0 = 0x00000000
WAIT_ABANDONED = 0x00000080
WAIT_TIMEOUT = 0x00000102
INFINITE = 0xFFFFFFFF
ERROR_ALREADY_EXISTS = 183
WTS_ACTIVE = 0
INVALID_SESSION_ID = 0xFFFFFFFF
MAXIMUM_ALLOWED = 0x02000000
SECURITY_IMPERSONATION = 2
TOKEN_PRIMARY = 1
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
STARTF_USESHOWWINDOW = 0x00000001
STARTF_USESTDHANDLES = 0x00000100
SW_HIDE = 0
HANDLE_FLAG_INHERIT = 0x00000001
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SYNCHRONIZE = 0x00100000
PROCESS_INSPECTION_ACCESS = PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE
PROCESS_TERMINATION_ACCESS = (
    PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE
)
PROCESS_TERMINATION_LIMITED_ACCESS = (
    PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE
)
ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NOT_ALL_ASSIGNED = 1300
ERROR_MORE_DATA = 234
ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_PRIVILEGES = 0x0020
SE_PRIVILEGE_ENABLED = 0x00000002
RM_SESSION_KEY_LENGTH = 32
LOCK_HELPER_TIMEOUT_MS = 5000
LOCK_HELPER_POLL_INTERVAL_SECONDS = 0.05

_GUARD_PROCESS_IMAGES = frozenset((
    "kdqn-timeshield-guard.exe",
    "kdqn-guard.exe",
))
_UI_PROCESS_IMAGES = frozenset((
    "kdqn-timeshield-admin.exe",
    "kdqn-timeshield-overlay.exe",
    "kdqn-admin.exe",
    "kdqn-overlay.exe",
))
_OVERLAY_PROCESS_IMAGES = frozenset((
    "kdqn-timeshield-overlay.exe",
    "kdqn-overlay.exe",
))
_MANAGED_PROCESS_IMAGES = frozenset(
    _GUARD_PROCESS_IMAGES | _UI_PROCESS_IMAGES | {"kdqn-watchdog.exe"}
)
_GUARD_SOURCE_SCRIPTS = frozenset(("guard.py",))
_UI_SOURCE_SCRIPTS = frozenset(("guard_admin.py", "timer_overlay.py"))
_OVERLAY_SOURCE_SCRIPTS = frozenset(("timer_overlay.py",))
_MANAGED_SOURCE_SCRIPTS = frozenset(
    _GUARD_SOURCE_SCRIPTS | _UI_SOURCE_SCRIPTS | {"watchdog.py"}
)
_PROCESS_DIAGNOSTIC = ""
_PROCESS_OPEN_ERROR = None


class _WtsSessionInfo(ctypes.Structure):
    _fields_ = (
        ("SessionId", wintypes.DWORD),
        ("pWinStationName", wintypes.LPWSTR),
        ("State", wintypes.DWORD),
    )


class _StartupInfo(ctypes.Structure):
    _fields_ = (
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    )


class _SecurityAttributes(ctypes.Structure):
    _fields_ = (
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    )


class _ProcessInformation(ctypes.Structure):
    _fields_ = (
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    )


class _FileTime(ctypes.Structure):
    _fields_ = (
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    )


class _RmUniqueProcess(ctypes.Structure):
    _fields_ = (
        ("dwProcessId", wintypes.DWORD),
        ("ProcessStartTime", _FileTime),
    )


class _RmProcessInfo(ctypes.Structure):
    _fields_ = (
        ("Process", _RmUniqueProcess),
        ("strAppName", wintypes.WCHAR * 256),
        ("strServiceShortName", wintypes.WCHAR * 64),
        ("ApplicationType", wintypes.UINT),
        ("AppStatus", wintypes.UINT),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    )


class _Luid(ctypes.Structure):
    _fields_ = (
        ("LowPart", wintypes.DWORD),
        ("HighPart", wintypes.LONG),
    )


class _LuidAndAttributes(ctypes.Structure):
    _fields_ = (
        ("Luid", _Luid),
        ("Attributes", wintypes.DWORD),
    )


class _TokenPrivileges(ctypes.Structure):
    _fields_ = (
        ("PrivilegeCount", wintypes.DWORD),
        ("Privileges", _LuidAndAttributes * 1),
    )


def _mutex_result(ok, acquired, duplicate, handle, message):
    return {
        "ok": bool(ok),
        "acquired": bool(acquired),
        "duplicate": bool(duplicate),
        "handle": handle,
        "message": message,
    }


def _set_process_diagnostic(message, log=True):
    global _PROCESS_DIAGNOSTIC
    _PROCESS_DIAGNOSTIC = str(message or "").strip()
    if _PROCESS_DIAGNOSTIC and log:
        common.log(_PROCESS_DIAGNOSTIC, tag="WIN")


def get_process_diagnostic():
    """Return the most recent process-inspection diagnostic."""
    return _PROCESS_DIAGNOSTIC


def _clear_process_diagnostic():
    global _PROCESS_DIAGNOSTIC, _PROCESS_OPEN_ERROR
    _PROCESS_DIAGNOSTIC = ""
    _PROCESS_OPEN_ERROR = None


def _path_is_within(candidate, root):
    try:
        candidate = os.path.normcase(os.path.abspath(candidate))
        root = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath((candidate, root)) == root
    except (OSError, ValueError):
        return False


def _lock_resource_files(paths, limit=64):
    resources = []
    seen = set()
    for value in paths or ():
        try:
            path = os.path.abspath(os.fspath(value))
        except (TypeError, ValueError, OSError):
            continue
        candidates = []
        if os.path.isfile(path):
            candidates.append(path)
        elif os.path.isdir(path):
            for root, directories, filenames in os.walk(path):
                directories[:] = [name for name in directories if name not in (".", "..")]
                candidates.extend(os.path.join(root, name) for name in filenames)
                if len(candidates) >= limit:
                    break
            if not candidates:
                candidates.append(path)
        for candidate in candidates:
            normalized = os.path.normcase(os.path.abspath(candidate))
            if normalized in seen:
                continue
            seen.add(normalized)
            resources.append(candidate)
            if len(resources) >= limit:
                return resources
    return resources


def _restart_manager_lockers(resources):
    if os.name != "nt":
        return "not Windows"
    if not resources:
        return "not run; no file resources were available"
    try:
        restart_manager = ctypes.WinDLL("rstrtmgr")
        start_session = restart_manager.RmStartSession
        register_resources = restart_manager.RmRegisterResources
        get_list = restart_manager.RmGetList
        end_session = restart_manager.RmEndSession
        _set_function_signature(
            start_session,
            [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPWSTR],
            wintypes.DWORD,
        )
        _set_function_signature(
            register_resources,
            [
                wintypes.DWORD,
                wintypes.UINT,
                ctypes.POINTER(wintypes.LPCWSTR),
                wintypes.UINT,
                ctypes.POINTER(_RmUniqueProcess),
                wintypes.UINT,
                ctypes.POINTER(wintypes.LPCWSTR),
            ],
            wintypes.DWORD,
        )
        _set_function_signature(
            get_list,
            [
                wintypes.DWORD,
                ctypes.POINTER(wintypes.UINT),
                ctypes.POINTER(wintypes.UINT),
                ctypes.POINTER(_RmProcessInfo),
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.DWORD,
        )
        _set_function_signature(end_session, [wintypes.DWORD], wintypes.DWORD)
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        return "unavailable: {}".format(exc)

    session = wintypes.DWORD(0)
    session_key = ctypes.create_unicode_buffer(RM_SESSION_KEY_LENGTH + 1)
    start_code = int(start_session(ctypes.byref(session), 0, session_key))
    if start_code != 0:
        return "RmStartSession failed (Win32 error {})".format(start_code)
    try:
        resource_array = (wintypes.LPCWSTR * len(resources))(*resources)
        register_code = int(
            register_resources(
                session,
                len(resources),
                resource_array,
                0,
                None,
                0,
                None,
            )
        )
        if register_code != 0:
            return "RmRegisterResources failed (Win32 error {})".format(register_code)

        needed = wintypes.UINT(0)
        count = wintypes.UINT(0)
        reboot_reasons = wintypes.DWORD(0)
        list_code = int(
            get_list(
                session,
                ctypes.byref(needed),
                ctypes.byref(count),
                None,
                ctypes.byref(reboot_reasons),
            )
        )
        if list_code == 0 and needed.value == 0:
            return "no lockers reported"
        if list_code != ERROR_MORE_DATA or needed.value == 0:
            return "RmGetList failed (Win32 error {})".format(list_code)

        process_info = (_RmProcessInfo * int(needed.value))()
        count.value = needed.value
        list_code = int(
            get_list(
                session,
                ctypes.byref(needed),
                ctypes.byref(count),
                process_info,
                ctypes.byref(reboot_reasons),
            )
        )
        if list_code != 0:
            return "RmGetList failed (Win32 error {})".format(list_code)
        lockers = []
        for index in range(int(count.value)):
            item = process_info[index]
            app_name = str(item.strAppName).strip() or "?"
            service_name = str(item.strServiceShortName).strip()
            detail = "pid={},app={}".format(item.Process.dwProcessId, app_name)
            if service_name:
                detail += ",service={}".format(service_name)
            lockers.append(detail)
        return ", ".join(lockers) if lockers else "no lockers reported"
    finally:
        try:
            end_session(session)
        except Exception:
            pass


def get_file_lock_diagnostic(paths):
    """Return read-only diagnostics for a file or directory removal lock."""
    if os.name != "nt":
        return "platform=non-Windows"
    values = []
    for value in paths or ():
        try:
            path = os.path.abspath(os.fspath(value))
        except (TypeError, ValueError, OSError):
            continue
        if path not in values:
            values.append(path)
    try:
        current_cwd = os.getcwd()
    except OSError as exc:
        current_cwd = "<unavailable: {}>".format(exc)
    cwd_roots = [
        path if os.path.isdir(path) else os.path.dirname(path)
        for path in values
    ]
    cwd_matches = any(_path_is_within(current_cwd, root) for root in cwd_roots)
    resources = _lock_resource_files(values)
    restart_detail = _restart_manager_lockers(resources)
    return (
        "diagnostic_pid={}; executable={}; cwd={}; cwd_in_target={}; "
        "registered_resources={}; restart_manager={}"
    ).format(
        os.getpid(),
        os.path.abspath(sys.executable),
        current_cwd,
        cwd_matches,
        len(resources),
        restart_detail,
    )


def _last_error(kernel32):
    """Read the Win32 error without requiring a real DLL in mocked tests."""
    try:
        getter = getattr(kernel32, "GetLastError", None)
        if getter is not None:
            return int(getter())
    except Exception:
        pass
    try:
        getter = getattr(ctypes, "get_last_error", None)
        if getter is not None:
            return int(getter())
    except Exception:
        pass
    return 0


def _close_mutex_handle(kernel32, handle):
    try:
        _set_kernel32_signature(
            "CloseHandle", [ctypes.c_void_p], ctypes.c_bool,
        )
        return bool(kernel32.CloseHandle(handle))
    except Exception as exc:
        common.log("CloseHandle failed for guard mutex: {}".format(exc), tag="WIN")
        return False


def _kernel32():
    """Return kernel32, or ``None`` when Win32 is unavailable."""
    try:
        return ctypes.windll.kernel32
    except AttributeError:
        if os.name != "nt":
            return None
        raise


def _advapi32():
    """Return advapi32, or ``None`` when Win32 is unavailable."""
    try:
        return ctypes.windll.advapi32
    except AttributeError:
        if os.name != "nt":
            return None
        raise


def _set_kernel32_signature(function_name, argtypes, restype):
    """Configure ctypes functions while leaving simple fakes untouched."""
    try:
        function = getattr(ctypes.windll.kernel32, function_name)
        function.argtypes = argtypes
        function.restype = restype
    except (AttributeError, TypeError):
        pass


def _set_function_signature(function, argtypes, restype):
    """Configure a Win32 function while leaving simple fakes untouched."""
    try:
        function.argtypes = argtypes
        function.restype = restype
    except (AttributeError, TypeError):
        pass


def write_guard_pid(pid, path):
    """Write the diagnostic guard PID and return ``(ok, message)``."""
    try:
        pid_text = str(pid).strip()
        if not pid_text:
            return False, "guard PID is empty"
        target = os.fspath(path)
        parent = os.path.dirname(os.path.abspath(target))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "w", encoding="ascii") as stream:
            stream.write(pid_text)
        if os.name == "nt":
            rc, out, err = common.run_cmd(
                [
                    "icacls", target, "/inheritance:r",
                    "/remove", "*S-1-5-32-544",
                    "/remove", "*S-1-1-0",
                    "/grant", "*S-1-5-18:F",
                    "/grant", "*S-1-5-32-544:R",
                    "/grant", "*S-1-1-0:R",
                ],
                timeout=10,
            )
            if rc != 0:
                # Do not leave a newly-created PID file with inherited ACLs.
                remove_guard_pid_if_owner(pid, target)
                return False, "could not harden guard PID ACL: {}".format(
                    (err or out or "icacls failed").strip(),
                )
        return True, "guard PID written"
    except Exception as exc:
        common.log("write_guard_pid failed: {}".format(exc), tag="WIN")
        return False, "could not write guard PID: {}".format(exc)


def remove_guard_pid_if_owner(pid, path):
    """Remove a PID file only when it still names the supplied PID."""
    try:
        expected = str(pid).strip()
        target = os.fspath(path)
        try:
            with open(target, "r", encoding="ascii") as stream:
                current = stream.read().strip()
        except FileNotFoundError:
            return True, "guard PID file already absent"

        if current != expected:
            return False, "guard PID file is owned by another process"
        try:
            os.remove(target)
        except FileNotFoundError:
            return True, "guard PID file already absent"
        return True, "guard PID file removed"
    except Exception as exc:
        common.log("remove_guard_pid_if_owner failed: {}".format(exc), tag="WIN")
        return False, "could not remove guard PID: {}".format(exc)


def _guard_stop_path(path=None):
    return os.fspath(path or common.GUARD_STOP_REQUEST_FILE)


def _harden_guard_stop_request_acl(target):
    if os.name != "nt":
        return True, "ACL not applicable"
    rc, out, err = common.run_cmd(
        [
            "icacls", target, "/inheritance:r",
            "/remove", "*S-1-1-0",
            "/grant", "*S-1-5-18:F",
            "/grant", "*S-1-5-32-544:M",
        ],
        timeout=10,
    )
    if rc != 0:
        return False, (err or out or "icacls failed").strip()
    return True, "Guard stop request ACL hardened"


def ensure_guard_stop_channel(path=None):
    """Create the Guard stop channel while running as the SYSTEM Guard."""
    target = _guard_stop_path(path)
    try:
        parent = os.path.dirname(os.path.abspath(target))
        if parent:
            os.makedirs(parent, exist_ok=True)
        if not os.path.exists(target):
            with open(target, "w", encoding="utf-8") as stream:
                stream.write("{}")
        return _harden_guard_stop_request_acl(target)
    except Exception as exc:
        return False, "could not create Guard stop channel: {}".format(exc)


def write_guard_stop_request(identities=None, path=None):
    """Publish an identity-scoped request for a Guard to exit gracefully."""
    target = _guard_stop_path(path)
    entries = []
    for identity in identities or ():
        if not isinstance(identity, dict):
            continue
        try:
            pid = int(identity.get("pid"))
        except (TypeError, ValueError):
            continue
        if pid <= 0:
            continue
        creation_time = identity.get("creation_time")
        try:
            creation_time = int(creation_time)
        except (TypeError, ValueError):
            continue
        entries.append({"pid": pid, "creation_time": creation_time})
    if not entries:
        return False, "no live Guard identities were captured"
    payload = {
        "version": 1,
        "requested_at": time.time(),
        "identities": entries,
    }
    temporary_path = None
    try:
        parent = os.path.dirname(os.path.abspath(target))
        if parent:
            os.makedirs(parent, exist_ok=True)
        fd, temporary_path = tempfile.mkstemp(
            prefix=".guard-stop-", suffix=".tmp", dir=parent or None,
        )
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, separators=(",", ":"))
        try:
            os.replace(temporary_path, target)
            temporary_path = None
        except PermissionError:
            with open(target, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, separators=(",", ":"))
            os.remove(temporary_path)
            temporary_path = None
        acl_ok, acl_message = _harden_guard_stop_request_acl(target)
        if not acl_ok:
            return False, "could not harden Guard stop request ACL: {}".format(acl_message)
        return True, "Guard stop request written"
    except Exception as exc:
        return False, "could not write Guard stop request: {}".format(exc)
    finally:
        if temporary_path:
            try:
                os.remove(temporary_path)
            except OSError:
                pass


def read_guard_stop_request(path=None, max_age=300):
    """Read a recent, well-formed Guard stop request without mutating it."""
    target = _guard_stop_path(path)
    try:
        with open(target, "r", encoding="utf-8") as stream:
            request = json.load(stream)
    except (FileNotFoundError, OSError, ValueError, TypeError):
        return None
    if not isinstance(request, dict) or request.get("version") != 1:
        return None
    try:
        requested_at = float(request.get("requested_at"))
    except (TypeError, ValueError):
        return None
    now = time.time()
    if requested_at <= 0 or requested_at - now > 30 or now - requested_at > max_age:
        return None
    identities = request.get("identities")
    if not isinstance(identities, list):
        return None
    return {
        "version": 1,
        "requested_at": requested_at,
        "identities": identities,
    }


def guard_stop_requested(pid, started_at, path=None):
    """Return True only when a recent request names this Guard instance."""
    request = read_guard_stop_request(path)
    if request is None:
        return False
    try:
        current_pid = int(pid)
        guard_started_at = float(started_at)
    except (TypeError, ValueError):
        return False
    requested_at = request["requested_at"]
    if requested_at + 1 < guard_started_at:
        return False
    for identity in request["identities"]:
        if not isinstance(identity, dict):
            continue
        try:
            if int(identity.get("pid")) != current_pid:
                continue
        except (TypeError, ValueError):
            continue
        expected_creation = identity.get("creation_time")
        if expected_creation is None:
            continue
        current_creation = get_process_creation_time(
            current_pid, log_failure=False,
        )
        if current_creation is None:
            return False
        try:
            return int(current_creation) == int(expected_creation)
        except (TypeError, ValueError):
            return False
    return False


def remove_guard_stop_request(path=None):
    """Remove the Guard stop request after all targeted processes are gone."""
    try:
        os.remove(_guard_stop_path(path))
        return True, "Guard stop request removed"
    except FileNotFoundError:
        return True, "Guard stop request already absent"
    except OSError as exc:
        return False, "could not remove Guard stop request: {}".format(exc)


def acquire_global_mutex(name=None, timeout_ms=0):
    """Create and own a named global mutex, returning a structured result."""
    mutex_name = name or common.GUARD_MUTEX_NAME
    try:
        kernel32 = _kernel32()
    except Exception as exc:
        common.log("acquire_global_mutex failed: {}".format(exc), tag="WIN")
        return _mutex_result(False, False, False, None, "CreateMutexW failed: {}".format(exc))
    if kernel32 is None:
        return _mutex_result(True, True, False, None, "mutex acquired (non-Windows no-op)")

    try:
        _set_kernel32_signature(
            "CreateMutexW",
            [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p],
            ctypes.c_void_p,
        )
        # Initial ownership makes the create-and-claim operation atomic.
        handle = kernel32.CreateMutexW(None, True, mutex_name)
        error = _last_error(kernel32)
    except Exception as exc:
        common.log("acquire_global_mutex failed: {}".format(exc), tag="WIN")
        return _mutex_result(False, False, False, None, "CreateMutexW failed: {}".format(exc))

    if not handle:
        return _mutex_result(
            False, False, False, None,
            "CreateMutexW failed (error {})".format(error),
        )

    if error == ERROR_ALREADY_EXISTS:
        if timeout_ms:
            try:
                _set_kernel32_signature(
                    "WaitForSingleObject",
                    [ctypes.c_void_p, ctypes.c_uint32],
                    ctypes.c_uint32,
                )
                result = kernel32.WaitForSingleObject(handle, int(timeout_ms))
            except Exception as exc:
                _close_mutex_handle(kernel32, handle)
                return _mutex_result(
                    False, False, True, None,
                    "could not wait for existing mutex: {}".format(exc),
                )
            if result in (WAIT_OBJECT_0, WAIT_ABANDONED):
                return _mutex_result(True, True, False, handle, "mutex acquired after waiting")

        closed = _close_mutex_handle(kernel32, handle)
        if not closed:
            return _mutex_result(
                False, False, True, None,
                "mutex already exists; failed to close duplicate handle",
            )
        return _mutex_result(True, False, True, None, "mutex already exists")

    return _mutex_result(True, True, False, handle, "mutex acquired")


def acquire_guard_mutex(name=None, timeout_ms=0):
    """Acquire the named global guard mutex before claiming the PID file.

    Returns ``(handle, acquired)``. Non-Windows callers get a no-op handle so
    pure tests can exercise the ownership protocol without Win32.
    """
    result = acquire_global_mutex(name, timeout_ms=timeout_ms)
    return result["handle"], result["acquired"]


def release_guard_mutex(handle):
    """Release and close a mutex handle owned by this process."""
    if not handle:
        return True
    kernel32 = None
    released = False
    try:
        kernel32 = _kernel32()
        if kernel32 is None:
            return True
        _set_kernel32_signature(
            "ReleaseMutex", [ctypes.c_void_p], ctypes.c_bool,
        )
        released = bool(kernel32.ReleaseMutex(handle))
    except Exception as exc:
        common.log("release_guard_mutex failed: {}".format(exc), tag="WIN")
    closed = _close_mutex_handle(kernel32, handle) if kernel32 is not None else False
    return released and closed


def _call_lock_workstation():
    """Call LockWorkStation directly and return ``(ok, diagnostic)``."""
    try:
        user32 = ctypes.windll.user32
        function = user32.LockWorkStation
        _set_function_signature(function, [], wintypes.BOOL)
        if bool(function()):
            return True, "LockWorkStation returned TRUE"
        kernel32 = getattr(ctypes.windll, "kernel32", None)
        return False, "LockWorkStation returned FALSE (Win32 error {})".format(
            _last_error(kernel32),
        )
    except Exception as exc:
        return False, "LockWorkStation exception: {}".format(exc)


def lock_workstation_direct():
    """Call LockWorkStation without crossing into another user session."""
    ok, detail = _call_lock_workstation()
    if not ok:
        common.log(detail, tag="WIN")
    return ok


def _active_user_session_ids():
    """Return active interactive sessions, preferring the physical console."""
    session_ids = []
    errors = []

    try:
        kernel32 = ctypes.windll.kernel32
        get_console = kernel32.WTSGetActiveConsoleSessionId
        _set_function_signature(get_console, [], wintypes.DWORD)
        console_id = int(get_console())
        if console_id != INVALID_SESSION_ID:
            session_ids.append(console_id)
    except Exception as exc:
        errors.append("console session lookup failed: {}".format(exc))

    try:
        wtsapi32 = ctypes.windll.wtsapi32
        enumerate_sessions = wtsapi32.WTSEnumerateSessionsW
        _set_function_signature(
            enumerate_sessions,
            [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.POINTER(_WtsSessionInfo)),
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.BOOL,
        )
        free_memory = wtsapi32.WTSFreeMemory
        _set_function_signature(free_memory, [ctypes.c_void_p], None)
        sessions = ctypes.POINTER(_WtsSessionInfo)()
        count = wintypes.DWORD(0)
        if not enumerate_sessions(None, 0, 1, ctypes.byref(sessions), ctypes.byref(count)):
            errors.append("WTSEnumerateSessionsW returned FALSE (Win32 error {})".format(
                _last_error(getattr(ctypes.windll, "kernel32", None)),
            ))
        else:
            try:
                for index in range(int(count.value)):
                    session = sessions[index]
                    if int(session.State) == WTS_ACTIVE:
                        session_id = int(session.SessionId)
                        if session_id not in session_ids:
                            session_ids.append(session_id)
            finally:
                if sessions:
                    free_memory(sessions)
    except Exception as exc:
        errors.append("active session enumeration failed: {}".format(exc))

    detail = "; ".join(errors) if errors else "no active user session found"
    return session_ids, detail


def _current_process_session_id():
    """Return the Windows session containing the current process."""
    try:
        kernel32 = ctypes.windll.kernel32
        get_current_process_id = kernel32.GetCurrentProcessId
        _set_function_signature(get_current_process_id, [], wintypes.DWORD)
        process_id_to_session_id = kernel32.ProcessIdToSessionId
        _set_function_signature(
            process_id_to_session_id,
            [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)],
            wintypes.BOOL,
        )
        session_id = wintypes.DWORD()
        if not process_id_to_session_id(
            get_current_process_id(), ctypes.byref(session_id),
        ):
            return None
        return int(session_id.value)
    except Exception:
        return None


def _user_temp_directory(token, kernel32, userenv):
    """Resolve an existing per-user temporary directory from a token."""
    try:
        get_profile_directory = userenv.GetUserProfileDirectoryW
        _set_function_signature(
            get_profile_directory,
            [
                wintypes.HANDLE,
                wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.BOOL,
        )
    except (AttributeError, TypeError):
        return None, "GetUserProfileDirectoryW is unavailable"

    size = wintypes.DWORD(260)
    while True:
        buffer = ctypes.create_unicode_buffer(int(size.value))
        if get_profile_directory(token, buffer, ctypes.byref(size)):
            profile = buffer.value.strip()
            if not profile:
                return None, "user profile directory is empty"
            temp_directory = os.path.join(
                profile, "AppData", "Local", "Temp",
            )
            if not os.path.isdir(temp_directory):
                return None, "user temporary directory is unavailable: {}".format(
                    temp_directory,
                )
            return os.path.normpath(temp_directory), None
        error = _last_error(kernel32)
        if error != ERROR_INSUFFICIENT_BUFFER:
            return None, "GetUserProfileDirectoryW failed (Win32 error {})".format(
                error,
            )
        required = max(int(size.value) + 1, len(buffer) * 2)
        if required > 32768:
            return None, "user profile directory path is too long"
        size = wintypes.DWORD(required)


def _lock_helper_command(temp_directory=None):
    """Resolve a minimal PowerShell lock bridge for an interactive session."""
    system_roots = (
        os.environ.get("SystemRoot"),
        os.environ.get("WINDIR"),
        r"C:\Windows",
    )
    seen = set()
    for root in system_roots:
        if not root:
            continue
        normalized_root = os.path.normcase(os.path.abspath(root))
        if normalized_root in seen:
            continue
        seen.add(normalized_root)
        helper = os.path.join(
            root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
        )
        if os.path.isfile(helper):
            environment_setup = ""
            if temp_directory:
                temp_literal = str(temp_directory).replace("'", "''")
                environment_setup = (
                    "$env:TEMP = '{}'; $env:TMP = '{}'; "
                ).format(temp_literal, temp_literal)
            script = (
                "$ErrorActionPreference = 'Stop'; "
                + environment_setup
                + "function Write-Signal([string]$value) { "
                "[Console]::Out.WriteLine($value); [Console]::Out.Flush() }; "
                "$source = 'using System; using System.Runtime.InteropServices; "
                "public static class KDQNTimeShieldLock { "
                "[DllImport(\"user32.dll\", SetLastError=true)] "
                "public static extern bool LockWorkStation(); }'; "
                "try { Write-Signal 'KDQN_LOCK_HELPER_STARTED'; "
                "$type = Add-Type -TypeDefinition $source -PassThru; "
                "if ($type::LockWorkStation()) { "
                "Write-Signal 'KDQN_LOCK_REQUESTED'; exit 0 }; "
                "$errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); "
                "Write-Signal ('KDQN_LOCK_FAILED:' + $errorCode); exit 1 } "
                "catch { Write-Signal ('KDQN_LOCK_ERROR:' + $_.Exception.Message); exit 1 }"
            )
            encoded_script = base64.b64encode(
                script.encode("utf-16le"),
            ).decode("ascii")
            return (
                helper,
                '"{}" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden '
                '-EncodedCommand {}'.format(helper, encoded_script),
                common.APP_DIR,
            )
    return (
        None,
        None,
        "Windows PowerShell lock helper is missing under SystemRoot/System32",
    )


def _format_process_exit_code(value):
    """Format a helper exit code as signed decimal and unsigned hexadecimal."""
    unsigned = int(value) & 0xFFFFFFFF
    signed = unsigned if unsigned < 0x80000000 else unsigned - 0x100000000
    return "{} (0x{:08X})".format(signed, unsigned)


def _close_win32_handle(kernel32, handle):
    if not handle:
        return
    try:
        close_handle = kernel32.CloseHandle
        _set_function_signature(close_handle, [wintypes.HANDLE], wintypes.BOOL)
        close_handle(handle)
    except Exception:
        pass


def _create_lock_helper_pipe(kernel32):
    """Create a one-way inherited pipe for the interactive lock result."""
    try:
        create_pipe = kernel32.CreatePipe
        _set_function_signature(
            create_pipe,
            [
                ctypes.POINTER(wintypes.HANDLE),
                ctypes.POINTER(wintypes.HANDLE),
                ctypes.POINTER(_SecurityAttributes),
                wintypes.DWORD,
            ],
            wintypes.BOOL,
        )
        set_handle_information = kernel32.SetHandleInformation
        _set_function_signature(
            set_handle_information,
            [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD],
            wintypes.BOOL,
        )
    except (AttributeError, TypeError):
        return None, "lock helper observation pipe API is unavailable"

    read_handle = wintypes.HANDLE()
    write_handle = wintypes.HANDLE()
    security_attributes = _SecurityAttributes()
    security_attributes.nLength = ctypes.sizeof(_SecurityAttributes)
    security_attributes.lpSecurityDescriptor = None
    security_attributes.bInheritHandle = True
    if not create_pipe(
        ctypes.byref(read_handle),
        ctypes.byref(write_handle),
        ctypes.byref(security_attributes),
        0,
    ):
        return None, "CreatePipe failed (Win32 error {})".format(_last_error(kernel32))
    if not read_handle or not write_handle:
        _close_win32_handle(kernel32, read_handle)
        _close_win32_handle(kernel32, write_handle)
        return None, "CreatePipe returned an invalid handle"
    if not set_handle_information(read_handle, HANDLE_FLAG_INHERIT, 0):
        error = _last_error(kernel32)
        _close_win32_handle(kernel32, read_handle)
        _close_win32_handle(kernel32, write_handle)
        return None, "SetHandleInformation failed (Win32 error {})".format(error)
    return (read_handle, write_handle), None


def _read_lock_helper_pipe(kernel32, read_handle):
    """Read currently available helper output without blocking the guard."""
    if not read_handle:
        return "", False
    try:
        peek_named_pipe = kernel32.PeekNamedPipe
        _set_function_signature(
            peek_named_pipe,
            [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
            ],
            wintypes.BOOL,
        )
        available = wintypes.DWORD(0)
        if not peek_named_pipe(
            read_handle, None, 0, None, ctypes.byref(available), None,
        ):
            return "", False
        if int(available.value) <= 0:
            return "", True

        read_file = kernel32.ReadFile
        _set_function_signature(
            read_file,
            [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
            ],
            wintypes.BOOL,
        )
        buffer = ctypes.create_string_buffer(int(available.value))
        bytes_read = wintypes.DWORD(0)
        if not read_file(
            read_handle,
            buffer,
            int(available.value),
            ctypes.byref(bytes_read),
            None,
        ):
            return "", False
        return buffer.raw[:int(bytes_read.value)].decode("utf-8", errors="replace"), True
    except (AttributeError, TypeError, ValueError, OSError):
        return "", False


def _lock_helper_signal(output):
    """Return a terminal signal and detail from helper output, if present."""
    for raw_line in reversed((output or "").splitlines()):
        line = raw_line.strip()
        if line == "KDQN_LOCK_REQUESTED":
            return "requested", "interactive lock helper reported LockWorkStation success"
        if line == "KDQN_LOCK_FAILED":
            return "failed", "interactive lock helper reported LockWorkStation returned FALSE"
        if line.startswith("KDQN_LOCK_FAILED:"):
            error_code = line.split(":", 1)[1].strip() or "unknown"
            return "failed", (
                "interactive lock helper reported LockWorkStation returned FALSE "
                "(Win32 error {})"
            ).format(error_code)
        if line.startswith("KDQN_LOCK_ERROR:"):
            detail = line.split(":", 1)[1].strip() or "unknown helper exception"
            return "failed", "interactive lock helper exception: {}".format(detail)
    return None, None


def _terminate_lock_helper_process(kernel32, process_handle):
    """Stop a lock helper that did not report a successful API call."""
    try:
        wait_for_single_object = kernel32.WaitForSingleObject
        _set_function_signature(
            wait_for_single_object,
            [wintypes.HANDLE, wintypes.DWORD],
            wintypes.DWORD,
        )
        current_state = int(wait_for_single_object(process_handle, 0))
        if current_state in (WAIT_OBJECT_0, WAIT_ABANDONED):
            return True, "lock helper already exited"
        if current_state != WAIT_TIMEOUT:
            return False, "lock helper state could not be verified (wait result {})".format(
                current_state,
            )
        terminate_process = kernel32.TerminateProcess
        _set_function_signature(
            terminate_process,
            [wintypes.HANDLE, wintypes.UINT],
            wintypes.BOOL,
        )
        if not terminate_process(process_handle, 1):
            return False, "could not terminate lock helper (Win32 error {})".format(
                _last_error(kernel32),
            )
        wait_result = int(wait_for_single_object(process_handle, 1000))
        if wait_result in (WAIT_OBJECT_0, WAIT_ABANDONED):
            return True, "lock helper terminated after unsuccessful request"
        return False, "lock helper termination could not be verified (wait result {})".format(
            wait_result,
        )
    except (AttributeError, TypeError, ValueError, OSError) as exc:
        return False, "lock helper termination exception: {}".format(exc)


def _open_process_handle(pid, access, log_failure=True):
    """Open a process handle without falling back to a PID-only operation."""
    global _PROCESS_OPEN_ERROR
    _PROCESS_OPEN_ERROR = None
    try:
        pid_int = int(pid)
        kernel32 = _kernel32()
        if kernel32 is None:
            _set_process_diagnostic(
                "OpenProcess unavailable for PID {} (Win32 is unavailable)".format(pid_int),
                log=log_failure,
            )
            return None
        open_process = kernel32.OpenProcess
        _set_function_signature(
            open_process,
            [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD],
            wintypes.HANDLE,
        )
        handle = open_process(access, False, pid_int)
        if handle:
            return handle
        _PROCESS_OPEN_ERROR = _last_error(kernel32)
        _set_process_diagnostic(
            "OpenProcess failed for PID {} (access=0x{:08X}; Win32 error {})".format(
                pid_int, int(access), _PROCESS_OPEN_ERROR,
            ),
            log=log_failure,
        )
        return None
    except (AttributeError, TypeError, ValueError, OSError) as exc:
        _set_process_diagnostic(
            "OpenProcess could not be called for PID {} (access=0x{:08X}; detail: {})".format(
                pid, int(access), exc,
            ),
            log=log_failure,
        )
        return None


def _enable_debug_privilege():
    """Enable SeDebugPrivilege on the elevated recovery process."""
    try:
        kernel32 = _kernel32()
        advapi32 = _advapi32()
        if kernel32 is None or advapi32 is None:
            detail = "SeDebugPrivilege unavailable because Win32 is unavailable"
            _set_process_diagnostic(detail)
            return False, detail

        get_current_process = kernel32.GetCurrentProcess
        _set_function_signature(get_current_process, [], wintypes.HANDLE)
        current_process = get_current_process()

        open_process_token = advapi32.OpenProcessToken
        _set_function_signature(
            open_process_token,
            [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.HANDLE),
            ],
            wintypes.BOOL,
        )
        token = wintypes.HANDLE()
        if not open_process_token(
            current_process,
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            ctypes.byref(token),
        ):
            error = _last_error(kernel32)
            detail = "OpenProcessToken failed (Win32 error {})".format(error)
            _set_process_diagnostic(detail)
            return False, detail

        try:
            lookup_privilege_value = advapi32.LookupPrivilegeValueW
            _set_function_signature(
                lookup_privilege_value,
                [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(_Luid)],
                wintypes.BOOL,
            )
            luid = _Luid()
            if not lookup_privilege_value(None, "SeDebugPrivilege", ctypes.byref(luid)):
                error = _last_error(kernel32)
                detail = "LookupPrivilegeValueW(SeDebugPrivilege) failed (Win32 error {})".format(
                    error,
                )
                _set_process_diagnostic(detail)
                return False, detail

            privileges = _TokenPrivileges()
            privileges.PrivilegeCount = 1
            privileges.Privileges[0].Luid = luid
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

            adjust_token_privileges = advapi32.AdjustTokenPrivileges
            _set_function_signature(
                adjust_token_privileges,
                [
                    wintypes.HANDLE,
                    wintypes.BOOL,
                    ctypes.POINTER(_TokenPrivileges),
                    wintypes.DWORD,
                    ctypes.c_void_p,
                    ctypes.POINTER(wintypes.DWORD),
                ],
                wintypes.BOOL,
            )
            set_last_error = getattr(kernel32, "SetLastError", None)
            if set_last_error is not None:
                _set_function_signature(set_last_error, [wintypes.DWORD], None)
                set_last_error(0)
            if not adjust_token_privileges(
                token,
                False,
                ctypes.byref(privileges),
                0,
                None,
                None,
            ):
                error = _last_error(kernel32)
                detail = "AdjustTokenPrivileges failed (Win32 error {})".format(error)
                _set_process_diagnostic(detail)
                return False, detail

            error = _last_error(kernel32)
            if error == ERROR_NOT_ALL_ASSIGNED:
                detail = (
                    "SeDebugPrivilege is not assigned to the elevated token "
                    "(Win32 error {})"
                ).format(error)
                _set_process_diagnostic(detail)
                return False, detail
            return True, "SeDebugPrivilege enabled"
        finally:
            _close_win32_handle(kernel32, token)
    except (AttributeError, TypeError, ValueError, OSError) as exc:
        detail = "SeDebugPrivilege setup failed: {}".format(exc)
        _set_process_diagnostic(detail)
        return False, detail


def _open_process_for_termination(pid, access_requests):
    """Open a captured process, retrying once after enabling SeDebugPrivilege."""
    attempts = []
    debug_attempted = False
    for access in access_requests:
        handle = _open_process_handle(pid, access, log_failure=False)
        error = _PROCESS_OPEN_ERROR
        if handle:
            return handle, attempts
        attempts.append(
            "OpenProcess access=0x{:08X} failed with Win32 error {}".format(
                int(access), error if error is not None else "unknown",
            )
        )
        if error != ERROR_ACCESS_DENIED or debug_attempted:
            continue

        debug_attempted = True
        privilege_ok, privilege_detail = _enable_debug_privilege()
        attempts.append("SeDebugPrivilege: {}".format(privilege_detail))
        if not privilege_ok:
            continue

        handle = _open_process_handle(pid, access, log_failure=False)
        retry_error = _PROCESS_OPEN_ERROR
        if handle:
            return handle, attempts
        attempts.append(
            "OpenProcess retry access=0x{:08X} failed with Win32 error {}".format(
                int(access), retry_error if retry_error is not None else "unknown",
            )
        )
    return None, attempts


def _terminate_guard_via_cim(identity, exit_code=1):
    """Terminate a verified Guard through the SYSTEM-backed CIM provider."""
    if os.name != "nt" or not isinstance(identity, dict):
        return None, "CIM termination is unavailable"
    image = str(identity.get("image", "")).strip()
    command_line = str(identity.get("command_line", "")).strip()
    executable_path = str(identity.get("executable_path", "")).strip()
    if not image or not (command_line or executable_path):
        return None, "CIM termination requires an executable identity"
    try:
        pid = int(identity.get("pid"))
    except (TypeError, ValueError):
        return None, "CIM termination received an invalid PID"
    expected_creation = identity.get("creation_time")
    try:
        if expected_creation is not None:
            expected_creation = str(int(expected_creation))
    except (TypeError, ValueError):
        expected_creation = ""
    values = [image, command_line, executable_path, expected_creation]
    encoded_values = [
        base64.b64encode(str(value or "").encode("utf-8")).decode("ascii")
        for value in values
    ]
    script = r'''
$ErrorActionPreference = 'Stop'
function Decode([string]$value) {
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($value))
}
function Get-CreationFileTime($value) {
    if ($null -eq $value -or -not [string]$value) {
        return $null
    }
    try {
        return [Int64]$value
    } catch {
        try {
            return ([DateTime]$value).ToFileTimeUtc()
        } catch {
            try {
                return ([System.Management.ManagementDateTimeConverter]::ToDateTime(
                    [string]$value
                )).ToFileTimeUtc()
            } catch {
                return $null
            }
        }
    }
}
$expectedImage = Decode '__IMAGE__'
$expectedCommand = Decode '__COMMAND__'
$expectedPath = Decode '__PATH__'
$expectedCreation = Decode '__CREATION__'
$process = Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId=__PID__'
if ($null -eq $process) {
    Write-Output 'ABSENT'
    exit 0
}
$commandMatches = $false
$pathMatches = $false
if ($expectedCommand -and $process.CommandLine) {
    $commandMatches = $process.CommandLine -ieq $expectedCommand
}
if ($expectedPath -and $process.ExecutablePath) {
    $pathMatches = $process.ExecutablePath -ieq $expectedPath
}
$creationMatches = $true
if ($expectedCreation) {
    $actualCreation = Get-CreationFileTime $process.CreationDate
    $creationMatches = $null -ne $actualCreation -and ([Int64]$actualCreation -eq [Int64]$expectedCreation)
}
if ($process.Name -ine $expectedImage -or (-not $commandMatches -and -not $pathMatches) -or -not $creationMatches) {
    Write-Output 'IDENTITY_MISMATCH'
    exit 2
}
$result = Invoke-CimMethod -InputObject $process -MethodName Terminate
if ($null -eq $result -or [int]$result.ReturnValue -ne 0) {
    $returnValue = if ($null -eq $result) { 'unknown' } else { [int]$result.ReturnValue }
    Write-Output ('TERMINATE_FAILED:' + $returnValue)
    exit 1
}
for ($index = 0; $index -lt 20; $index++) {
    if ($null -eq (Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId=__PID__')) {
        Write-Output 'TERMINATED'
        exit 0
    }
    Start-Sleep -Milliseconds 100
}
Write-Output 'STILL_RUNNING'
exit 1
'''.replace('__IMAGE__', encoded_values[0]).replace(
        '__COMMAND__', encoded_values[1],
    ).replace('__PATH__', encoded_values[2]).replace(
        '__CREATION__', encoded_values[3],
    ).replace('__PID__', str(pid))
    encoded_script = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    common.log(
        "CIM Guard termination invoked for PID {}".format(pid),
        tag="WIN",
    )
    rc, out, err = common.run_cmd(
        [
            "powershell", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded_script,
        ],
        timeout=30,
    )
    result = (out or "").strip().splitlines()
    marker = result[-1].strip() if result else ""
    if rc == 0 and marker in ("ABSENT", "TERMINATED"):
        message = "CIM {} for Guard PID {}".format(
            "confirmed process was already absent" if marker == "ABSENT" else "terminated",
            pid,
        )
        common.log(message, tag="WIN")
        return True, message
    detail = marker or (err or "CIM termination failed").strip()
    message = "CIM Guard termination failed for PID {}: {}".format(pid, detail)
    common.log(message, tag="WIN")
    return False, message


def _terminate_guard_via_taskkill(identity):
    """Terminate a verified Guard through the Windows taskkill service."""
    if os.name != "nt" or not isinstance(identity, dict):
        return None, "taskkill termination is unavailable"
    if not is_guard_process_identity(identity):
        return None, "taskkill termination requires a verified Guard identity"
    try:
        pid = int(identity.get("pid"))
    except (TypeError, ValueError):
        return None, "taskkill termination received an invalid PID"

    inspection_ok, current = inspect_process_identity(pid)
    if not inspection_ok:
        return None, "could not revalidate Guard PID {} before taskkill".format(pid)
    if current is None:
        return True, "Guard PID {} was already absent before taskkill".format(pid)
    if not _process_identity_matches(identity, current):
        return False, "Guard PID {} identity changed before taskkill".format(pid)

    rc, out, err = common.run_cmd(
        ["taskkill", "/F", "/PID", str(pid)], timeout=20,
    )
    deadline = time.time() + 5
    while True:
        inspection_ok, current = inspect_process_identity(pid)
        if inspection_ok and current is None:
            return True, "taskkill terminated verified Guard PID {}".format(pid)
        if inspection_ok and current is not None and not _process_identity_matches(identity, current):
            return True, "verified Guard PID {} exited before PID reuse".format(pid)
        if time.time() >= deadline:
            break
        time.sleep(0.1)

    detail = (out or "taskkill did not verify termination").strip()
    if rc != 0:
        detail = (err or out or "taskkill failed").strip()
    return False, "taskkill Guard termination failed for PID {}: {}".format(pid, detail)


def _process_creation_time_from_handle(handle):
    """Return the Win32 creation time for an open process handle."""
    if not handle:
        return None
    try:
        kernel32 = _kernel32()
        if kernel32 is None:
            return None
        get_process_times = kernel32.GetProcessTimes
        _set_function_signature(
            get_process_times,
            [
                wintypes.HANDLE,
                ctypes.POINTER(_FileTime),
                ctypes.POINTER(_FileTime),
                ctypes.POINTER(_FileTime),
                ctypes.POINTER(_FileTime),
            ],
            wintypes.BOOL,
        )
        creation_time = _FileTime()
        exit_time = _FileTime()
        kernel_time = _FileTime()
        user_time = _FileTime()
        if not get_process_times(
            handle,
            ctypes.byref(creation_time),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        ):
            return None
        return (int(creation_time.dwHighDateTime) << 32) | int(
            creation_time.dwLowDateTime
        )
    except (AttributeError, TypeError, ValueError, OSError):
        return None


def get_process_creation_time(pid, log_failure=True):
    """Read a process creation timestamp using a query handle."""
    handle = _open_process_handle(pid, PROCESS_INSPECTION_ACCESS, log_failure=log_failure)
    if not handle:
        handle = _open_process_handle(
            pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            log_failure=log_failure,
        )
    if not handle:
        return None
    try:
        return _process_creation_time_from_handle(handle)
    finally:
        try:
            _close_win32_handle(_kernel32(), handle)
        except Exception:
            pass


def get_process_image_path(pid, log_failure=True):
    """Read the executable path from a query handle for a process."""
    handle = _open_process_handle(
        pid, PROCESS_QUERY_LIMITED_INFORMATION, log_failure=log_failure,
    )
    if not handle:
        return None
    try:
        kernel32 = _kernel32()
        if kernel32 is None:
            return None
        query_image_path = kernel32.QueryFullProcessImageNameW
        _set_function_signature(
            query_image_path,
            [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)],
            wintypes.BOOL,
        )
        buffer = ctypes.create_unicode_buffer(32768)
        length = wintypes.DWORD(len(buffer))
        if not query_image_path(handle, 0, buffer, ctypes.byref(length)):
            return None
        return buffer.value[: int(length.value)]
    except (AttributeError, TypeError, ValueError, OSError):
        return None
    finally:
        try:
            _close_win32_handle(_kernel32(), handle)
        except Exception:
            pass


def _try_guard_cim_termination(identity, exit_code, primary_detail):
    """Use verified CIM and taskkill fallbacks for a Guard."""
    if not is_guard_process_identity(identity):
        return None
    cim_terminated, cim_message = _terminate_guard_via_cim(
        identity, exit_code=exit_code,
    )
    if cim_terminated:
        return True, cim_message
    taskkill_terminated, taskkill_message = _terminate_guard_via_taskkill(identity)
    if taskkill_terminated:
        return True, taskkill_message
    failures = [primary_detail]
    if cim_terminated is not None:
        failures.append(cim_message)
    if taskkill_terminated is not None:
        failures.append(taskkill_message)
    if len(failures) == 1:
        return None
    return False, "; ".join(failures)


def terminate_process_identity(identity, exit_code=1, wait_ms=5000):
    """Terminate only the process represented by a captured identity.

    The process handle is opened and retained across the identity check and
    termination call. Creation-time comparison prevents a recycled PID from
    being terminated, while the handle prevents a later PID reuse race.
    """
    if not isinstance(identity, dict):
        return False, "process identity is missing"
    pid = identity.get("pid")
    try:
        expected_creation_time = int(identity.get("creation_time"))
    except (TypeError, ValueError):
        expected_creation_time = None

    access_requests = [
        PROCESS_TERMINATION_ACCESS
        if expected_creation_time is not None
        else PROCESS_TERMINATION_LIMITED_ACCESS,
    ]
    if expected_creation_time is None:
        access_requests.append(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE)
    handle, open_attempts = _open_process_for_termination(pid, access_requests)
    if not handle:
        detail = "could not open captured process PID {}".format(pid)
        if open_attempts:
            detail = "could not open captured process PID {} ({})".format(
                pid, "; ".join(open_attempts),
            )
        cim_result = _try_guard_cim_termination(
            identity, exit_code, detail,
        )
        if cim_result is not None:
            return cim_result
        _set_process_diagnostic(detail)
        return False, detail
    try:
        current_creation_time = _process_creation_time_from_handle(handle)
        if expected_creation_time is not None and current_creation_time is None:
            detail = "could not inspect captured process PID {}".format(pid)
            cim_result = _try_guard_cim_termination(
                identity, exit_code, detail,
            )
            return cim_result if cim_result is not None else (False, detail)
        if (
            expected_creation_time is not None
            and current_creation_time != expected_creation_time
        ):
            return False, "captured process PID {} was replaced".format(pid)
        if expected_creation_time is None:
            inspection_ok, current_identity = inspect_process_identity(pid)
            if not inspection_ok:
                detail = "could not inspect captured process PID {}".format(pid)
                cim_result = _try_guard_cim_termination(
                    identity, exit_code, detail,
                )
                return cim_result if cim_result is not None else (False, detail)
            if current_identity is None:
                return True, "captured process PID {} already exited".format(pid)
            if not _process_identity_matches(identity, current_identity):
                return False, "captured process PID {} identity changed".format(pid)

        kernel32 = _kernel32()
        terminate_process = kernel32.TerminateProcess
        _set_function_signature(
            terminate_process,
            [wintypes.HANDLE, wintypes.UINT],
            wintypes.BOOL,
        )
        if not terminate_process(handle, int(exit_code)):
            error = _last_error(kernel32)
            detail = "TerminateProcess failed for PID {} (Win32 error {})".format(
                pid, error,
            )
            cim_result = _try_guard_cim_termination(
                identity, exit_code, detail,
            )
            return cim_result if cim_result is not None else (False, detail)

        wait_for_single_object = kernel32.WaitForSingleObject
        _set_function_signature(
            wait_for_single_object,
            [wintypes.HANDLE, wintypes.DWORD],
            wintypes.DWORD,
        )
        wait_result = int(wait_for_single_object(handle, max(0, int(wait_ms))))
        if wait_result in (WAIT_OBJECT_0, WAIT_ABANDONED):
            return True, "terminated captured process PID {}".format(pid)
        if wait_result == WAIT_TIMEOUT:
            detail = "captured process PID {} is still running".format(pid)
        else:
            detail = "could not verify termination of PID {}".format(pid)
        cim_result = _try_guard_cim_termination(
            identity, exit_code, detail,
        )
        return cim_result if cim_result is not None else (False, detail)
    finally:
        try:
            _close_win32_handle(_kernel32(), handle)
        except Exception:
            pass


def _launch_lock_helper(token, application, command_line, working_directory):
    """Run the lock helper and observe the API result before desktop transition."""
    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32
    pipe_result, pipe_detail = _create_lock_helper_pipe(kernel32)
    if pipe_result is None:
        return False, pipe_detail
    read_handle, write_handle = pipe_result
    startup = _StartupInfo()
    startup.cb = ctypes.sizeof(_StartupInfo)
    startup.lpDesktop = "winsta0\\default"
    startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES
    startup.wShowWindow = SW_HIDE
    startup.hStdOutput = write_handle
    startup.hStdError = write_handle
    process_info = _ProcessInformation()
    command_buffer = ctypes.create_unicode_buffer(command_line)

    create_process = advapi32.CreateProcessAsUserW
    _set_function_signature(
        create_process,
        [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(_StartupInfo),
            ctypes.POINTER(_ProcessInformation),
        ],
        wintypes.BOOL,
    )
    flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
    environment = ctypes.c_void_p()
    try:
        userenv = ctypes.windll.userenv
        create_environment_block = userenv.CreateEnvironmentBlock
        _set_function_signature(
            create_environment_block,
            [
                ctypes.POINTER(ctypes.c_void_p),
                wintypes.HANDLE,
                wintypes.BOOL,
            ],
            wintypes.BOOL,
        )
        if not create_environment_block(ctypes.byref(environment), token, False):
            _close_win32_handle(kernel32, read_handle)
            _close_win32_handle(kernel32, write_handle)
            return False, "CreateEnvironmentBlock failed (Win32 error {})".format(
                _last_error(kernel32),
            )
    except Exception as exc:
        _close_win32_handle(kernel32, read_handle)
        _close_win32_handle(kernel32, write_handle)
        return False, "CreateEnvironmentBlock exception: {}".format(exc)

    try:
        created = bool(create_process(
            token,
            application,
            command_buffer,
            None,
            None,
            True,
            flags,
            environment,
            working_directory,
            ctypes.byref(startup),
            ctypes.byref(process_info),
        ))
    finally:
        try:
            destroy_environment_block = userenv.DestroyEnvironmentBlock
            _set_function_signature(
                destroy_environment_block,
                [ctypes.c_void_p],
                wintypes.BOOL,
            )
            destroy_environment_block(environment)
        except Exception:
            pass
        _close_win32_handle(kernel32, write_handle)
    if not created:
        _close_win32_handle(kernel32, read_handle)
        return False, "CreateProcessAsUserW failed (Win32 error {})".format(
            _last_error(kernel32),
        )

    try:
        wait_for_single_object = kernel32.WaitForSingleObject
        _set_function_signature(
            wait_for_single_object,
            [wintypes.HANDLE, wintypes.DWORD],
            wintypes.DWORD,
        )
        captured = ""
        pipe_open = True
        deadline = time.monotonic() + (LOCK_HELPER_TIMEOUT_MS / 1000.0)
        process_finished = False
        while True:
            if pipe_open:
                chunk, pipe_open = _read_lock_helper_pipe(kernel32, read_handle)
                captured += chunk
                signal, detail = _lock_helper_signal(captured)
                if signal == "requested":
                    return True, detail
                if signal == "failed":
                    _terminate_lock_helper_process(kernel32, process_info.hProcess)
                    return False, detail

            wait_result = int(wait_for_single_object(process_info.hProcess, 50))
            if wait_result in (WAIT_OBJECT_0, WAIT_ABANDONED):
                process_finished = True
                break
            if wait_result != WAIT_TIMEOUT:
                detail = "interactive lock helper wait failed (result {})".format(wait_result)
                _terminated, termination_detail = _terminate_lock_helper_process(
                    kernel32, process_info.hProcess,
                )
                return False, "{}; {}".format(detail, termination_detail)
            if time.monotonic() >= deadline:
                break
            time.sleep(LOCK_HELPER_POLL_INTERVAL_SECONDS)

        if pipe_open:
            chunk, _pipe_open = _read_lock_helper_pipe(kernel32, read_handle)
            captured += chunk
        signal, detail = _lock_helper_signal(captured)
        if signal == "requested":
            return True, detail
        if signal == "failed":
            _terminate_lock_helper_process(kernel32, process_info.hProcess)
            return False, detail

        if process_finished:
            exit_code = wintypes.DWORD(1)
            get_exit_code = kernel32.GetExitCodeProcess
            _set_function_signature(
                get_exit_code,
                [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)],
                wintypes.BOOL,
            )
            if not get_exit_code(process_info.hProcess, ctypes.byref(exit_code)):
                return False, "could not read interactive lock helper exit code"
            detail = "interactive lock helper exited with code {} without LockWorkStation success signal".format(
                _format_process_exit_code(exit_code.value),
            )
        else:
            detail = "interactive lock helper timed out without LockWorkStation success signal"
            _terminated, termination_detail = _terminate_lock_helper_process(
                kernel32, process_info.hProcess,
            )
            detail += "; {}".format(termination_detail)
        if captured.strip():
            detail += "; output={}".format(captured.strip().replace("\r", " ").replace("\n", " | "))
        return False, detail
    finally:
        _close_win32_handle(kernel32, read_handle)
        _close_win32_handle(kernel32, process_info.hThread)
        _close_win32_handle(kernel32, process_info.hProcess)


def _lock_workstation_in_active_session():
    """Bridge a SYSTEM guard into an active user's interactive desktop."""
    session_ids, session_detail = _active_user_session_ids()
    if not session_ids:
        return False, session_detail

    try:
        wtsapi32 = ctypes.windll.wtsapi32
        query_user_token = wtsapi32.WTSQueryUserToken
        _set_function_signature(
            query_user_token,
            [wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)],
            wintypes.BOOL,
        )
        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        userenv = ctypes.windll.userenv
    except Exception as exc:
        return False, "interactive session API unavailable: {}".format(exc)

    application, _, command_detail = _lock_helper_command()
    if not application:
        return False, command_detail

    failures = []
    for session_id in session_ids:
        token = wintypes.HANDLE()
        if not query_user_token(session_id, ctypes.byref(token)):
            failures.append(
                "WTSQueryUserToken({}) failed (Win32 error {})".format(
                    session_id, _last_error(kernel32),
                )
            )
            continue
        primary_token = wintypes.HANDLE()
        try:
            duplicate_token = advapi32.DuplicateTokenEx
            _set_function_signature(
                duplicate_token,
                [
                    wintypes.HANDLE,
                    wintypes.DWORD,
                    ctypes.c_void_p,
                    ctypes.c_int,
                    ctypes.c_int,
                    ctypes.POINTER(wintypes.HANDLE),
                ],
                wintypes.BOOL,
            )
            if not duplicate_token(
                token,
                MAXIMUM_ALLOWED,
                None,
                SECURITY_IMPERSONATION,
                TOKEN_PRIMARY,
                ctypes.byref(primary_token),
            ):
                failures.append(
                    "session {}: DuplicateTokenEx failed (Win32 error {})".format(
                        session_id, _last_error(kernel32),
                    )
                )
                continue
            temp_directory, temp_detail = _user_temp_directory(
                token, kernel32, userenv,
            )
            if not temp_directory:
                failures.append(
                    "session {}: {}".format(session_id, temp_detail),
                )
                continue
            application, command_line, command_detail = _lock_helper_command(
                temp_directory,
            )
            if not application:
                failures.append(
                    "session {}: {}".format(session_id, command_detail),
                )
                continue
            ok, detail = _launch_lock_helper(
                primary_token, application, command_line, common.APP_DIR,
            )
            if ok:
                common.log(
                    "session {}: {}".format(session_id, detail),
                    tag="WIN",
                )
                return True, detail
            failures.append(
                "session {}: {} (helper={})".format(session_id, detail, application),
            )
        finally:
            _close_win32_handle(kernel32, primary_token)
            _close_win32_handle(kernel32, token)
    return False, "; ".join(failures) or session_detail


def lock_workstation():
    """Lock the active user's desktop, including from a SYSTEM guard task."""
    direct_ok, direct_detail = _call_lock_workstation()
    if direct_ok:
        common.log(direct_detail, tag="WIN")
        return True
    if os.name != "nt":
        return False
    try:
        bridged_ok, bridge_detail = _lock_workstation_in_active_session()
    except Exception as exc:
        bridged_ok, bridge_detail = False, "interactive session bridge exception: {}".format(exc)
    if not bridged_ok:
        common.log(
            "{}; interactive session lock failed: {}".format(
                direct_detail, bridge_detail,
            ),
            tag="WIN",
        )
    return bool(bridged_ok)


def get_running_processes():
    """Return running process names, or ``None`` when enumeration is uncertain."""
    rc, out, err = common.run_cmd(
        ["tasklist", "/FO", "CSV", "/NH"], timeout=10,
    )
    names = set()
    saw_empty_result = False
    if rc != 0 or not out or not out.strip():
        common.log(
            "tasklist process enumeration failed: {}".format(
                (err or "no output").strip(),
            ),
            tag="WIN",
        )
        return None
    try:
        for row in csv.reader(out.splitlines()):
            if not row or not any(value.strip() for value in row):
                continue
            if len(row) == 1 and row[0].strip().casefold().startswith("info:"):
                saw_empty_result = True
                continue
            if len(row) < 2 or not row[0].strip() or not row[1].strip().isdigit():
                common.log("tasklist process enumeration returned malformed data", tag="WIN")
                return None
            base = row[0].strip().lower().replace(".exe", "")
            if base:
                names.add(base)
    except (csv.Error, TypeError, AttributeError) as exc:
        common.log("tasklist process enumeration could not be parsed: {}".format(exc), tag="WIN")
        return None
    if not names and not saw_empty_result:
        common.log("tasklist process enumeration returned no verifiable processes", tag="WIN")
        return None
    return names


def kill_process(name):
    """Kill a process by name (.exe appended automatically if missing). Returns (ok, message)."""
    image = name if name.lower().endswith(".exe") else name + ".exe"
    rc, out, err = common.run_cmd(["taskkill", "/F", "/T", "/IM", image])
    if rc == 0:
        return True, "blocked {}".format(name)

    # taskkill can race a process tree that exits while its child PIDs are
    # being enumerated. Recheck the target before treating that race as a
    # protection failure; preserve genuine failures when inspection is unclear.
    running = get_running_processes()
    normalized_image = image.lower().replace(".exe", "")
    if running is not None:
        normalized_running = {
            str(value).strip().lower().replace(".exe", "")
            for value in running
        }
        if normalized_image not in normalized_running:
            return True, "blocked {} (already exited during taskkill)".format(name)

    detail = (err or out or "failed to block {}".format(name)).strip()
    return False, detail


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
    """Return true only when a PID has an exact Guard identity."""
    if not pid:
        return False
    inspection_ok, identity = _capture_process_identity(pid)
    return bool(inspection_ok and identity and is_guard_process_identity(identity))


def _parse_cim_process_identity(output, pid_int):
    """Parse a CIM response as ``(state, identity, detail)``."""
    text = (output or "").strip()
    if not text:
        return "fallback", None, "CIM identity probe returned no structured data"
    if text.casefold() == "absent":
        return "absent", None, "CIM identity probe reported the process absent"
    try:
        payload = json.loads(text.splitlines()[-1])
    except (TypeError, ValueError):
        return "fallback", None, "CIM identity probe returned legacy plain text"
    if isinstance(payload, list):
        payload = payload[0] if payload else None
    if not isinstance(payload, dict):
        return "error", None, "CIM identity probe returned an invalid object"
    try:
        captured_pid = int(payload.get("ProcessId", pid_int))
    except (TypeError, ValueError):
        return "error", None, "CIM identity probe returned an invalid PID"
    if captured_pid != int(pid_int):
        return "error", None, (
            "CIM identity probe returned PID {} while inspecting PID {}"
        ).format(
            captured_pid, pid_int,
        )

    creation_time = payload.get("CreationTime")
    if creation_time not in (None, ""):
        try:
            creation_time = int(creation_time)
        except (TypeError, ValueError):
            creation_time = None
    image = str(payload.get("Name") or "").strip().casefold()
    if not image:
        return "error", None, "CIM identity probe returned no process image"
    return "present", {
        "pid": captured_pid,
        "image": image,
        "command_line": str(payload.get("CommandLine") or "").strip().casefold(),
        "creation_time": creation_time,
        "executable_path": str(payload.get("ExecutablePath") or "").strip(),
    }, "CIM identity probe succeeded"


def _capture_process_identity(pid):
    """Return ``(inspection_ok, identity)`` for a read-only PID probe."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        _set_process_diagnostic("process identity probe received invalid PID {!r}".format(pid))
        return False, None
    rc, out, _err = common.run_cmd(
        ["tasklist", "/FI", "PID eq {}".format(pid_int), "/FO", "CSV", "/NH"],
        timeout=10,
    )
    if rc != 0 or not out or not out.strip():
        _set_process_diagnostic(
            "tasklist identity probe failed for PID {} (return code {}; detail: {})".format(
                pid_int,
                rc,
                (_err or "no output").strip().replace("\r", " ").replace("\n", " | "),
            )
        )
        return False, None
    if out.strip().casefold().startswith("info:"):
        return True, None
    image = ""
    try:
        for row in csv.reader(out.splitlines()):
            if row and row[0].strip():
                image = row[0].strip().casefold()
                break
    except (csv.Error, TypeError) as exc:
        _set_process_diagnostic(
            "tasklist identity probe could not parse PID {}: {}".format(pid_int, exc)
        )
        return False, None
    if not image:
        _set_process_diagnostic("tasklist identity probe returned no image for PID {}".format(pid_int))
        return False, None

    rc2, out2, err2 = common.run_cmd(
        [
            "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
            "Bypass", "-EncodedCommand",
            base64.b64encode((r'''
$ErrorActionPreference = 'Stop'
$process = Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId=__PID__'
if ($null -eq $process) {
    Write-Output 'ABSENT'
    exit 0
}
$creationTime = $null
if ($process.CreationDate) {
    try {
        $creationTime = [System.Management.ManagementDateTimeConverter]::ToDateTime(
            [string]$process.CreationDate
        ).ToFileTimeUtc()
    } catch {
        $creationTime = $null
    }
}
[pscustomobject]@{
    Name = $process.Name
    ProcessId = [int]$process.ProcessId
    CommandLine = $process.CommandLine
    ExecutablePath = $process.ExecutablePath
    CreationTime = $creationTime
} | ConvertTo-Json -Compress
'''.replace("__PID__", str(pid_int))).encode("utf-16le")).decode("ascii"),
        ],
        timeout=10,
    )
    if rc2 == 0:
        cim_state, cim_identity, cim_detail = _parse_cim_process_identity(
            out2, pid_int,
        )
    else:
        cim_state, cim_identity, cim_detail = "unavailable", None, (
            "CIM identity probe failed for PID {} (return code {}; detail: {})"
        ).format(
            pid_int,
            rc2,
            (err2 or out2 or "no output").strip().replace("\r", " ").replace("\n", " | "),
        )
    if cim_state == "absent":
        _set_process_diagnostic(cim_detail)
        return True, None
    if cim_state == "present":
        cim_image = cim_identity.get("image")
        if cim_image and cim_image != image:
            _set_process_diagnostic(
                "tasklist/CIM identity mismatch for PID {}: {} vs {}".format(
                    pid_int, image, cim_image,
                )
            )
            return False, None
        cim_identity["image"] = image
        if cim_identity.get("creation_time") is None:
            cim_identity["creation_time"] = get_process_creation_time(
                pid_int, log_failure=False,
            )
        if not cim_identity.get("executable_path"):
            cim_identity["executable_path"] = get_process_image_path(
                pid_int, log_failure=False,
            )
        return True, cim_identity

    identity = {
        "pid": pid_int,
        "image": image,
        "command_line": "",
        "creation_time": get_process_creation_time(pid_int, log_failure=False),
        "executable_path": get_process_image_path(pid_int, log_failure=False),
    }
    if rc2 == 0 and cim_state == "fallback":
        command_line = (out2 or "").strip().casefold()
        identity["command_line"] = command_line
        if not identity["executable_path"]:
            command_args = _command_line_args(command_line)
            if command_args:
                identity["executable_path"] = command_args[0]
        return True, identity
    if cim_state == "error":
        _set_process_diagnostic(cim_detail)
        return False, None
    _set_process_diagnostic(cim_detail)
    return False, identity


def get_process_identity(pid):
    """Capture the observable identity of a process at a PID."""
    inspection_ok, identity = _capture_process_identity(pid)
    return identity if inspection_ok else None


def inspect_process_identity(pid):
    """Return ``(inspection_ok, identity)`` for a tri-state PID inspection."""
    return _capture_process_identity(pid)


def _command_line_args(command_line):
    """Parse a Windows command line into exact argument values."""
    if not isinstance(command_line, str) or not command_line.strip():
        return []
    try:
        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32
        command_line_to_argv = shell32.CommandLineToArgvW
        _set_function_signature(
            command_line_to_argv,
            [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)],
            ctypes.POINTER(wintypes.LPWSTR),
        )
        argc = ctypes.c_int()
        argv = command_line_to_argv(command_line, ctypes.byref(argc))
        if argv:
            try:
                return [argv[index] for index in range(int(argc.value))]
            finally:
                local_free = getattr(kernel32, "LocalFree", None)
                if local_free is not None:
                    _set_function_signature(
                        local_free, [wintypes.HLOCAL], wintypes.HLOCAL,
                    )
                    local_free(argv)
    except (AttributeError, TypeError, ValueError, OSError):
        pass
    try:
        return shlex.split(command_line, posix=False)
    except (ValueError, TypeError):
        return []


def _normalize_process_path(value):
    """Normalize a Windows path for exact identity comparisons."""
    if not isinstance(value, str):
        return ""
    text = value.strip().strip('"').strip("'")
    if not text:
        return ""
    try:
        import ntpath
        return ntpath.normcase(ntpath.normpath(text)).replace("\\", "/")
    except (TypeError, ValueError):
        return text.casefold().replace("\\", "/")


def _identity_has_source_script(identity, scripts):
    if not isinstance(identity, dict):
        return False
    if str(identity.get("image", "")).casefold() not in ("python.exe", "pythonw.exe"):
        return False
    command_args = [
        _normalize_process_path(argument)
        for argument in _command_line_args(identity.get("command_line", ""))
    ]
    roots = (common.APP_DIR, common.LEGACY_APP_DIR, common.PROJECT_DIR)
    if len(command_args) < 2:
        return False
    script_argument = _normalize_process_path(command_args[1])
    for root in roots:
        normalized_root = _normalize_process_path(root)
        if not normalized_root:
            continue
        for script in scripts:
            candidate = _normalize_process_path(
                "{}/{}".format(normalized_root.rstrip("/"), script)
            )
            if candidate and candidate == script_argument:
                return True
    return False


def _identity_has_frozen_binary(identity):
    """Return true only for a managed frozen executable under app roots."""
    if not isinstance(identity, dict):
        return False
    image = str(identity.get("image", "")).casefold()
    if image not in _MANAGED_PROCESS_IMAGES:
        return False
    executable_paths = []
    executable_path = _normalize_process_path(identity.get("executable_path", ""))
    if executable_path:
        executable_paths.append(executable_path)
    command_args = _command_line_args(identity.get("command_line", ""))
    if command_args:
        command_path = _normalize_process_path(command_args[0])
        if command_path and command_path not in executable_paths:
            executable_paths.append(command_path)
    if not executable_paths:
        return False
    for root in (common.APP_DIR, common.LEGACY_APP_DIR):
        normalized_root = _normalize_process_path(root)
        if not normalized_root:
            continue
        for subdirectory in ("", "Guard", "Admin", "Overlay", "Watchdog"):
            candidate = _normalize_process_path(
                os.path.join(normalized_root, subdirectory, image)
            )
            if candidate in executable_paths:
                return True
    return False


def is_guard_process_identity(identity):
    """Return True only for a captured Python or frozen Guard identity."""
    if not isinstance(identity, dict):
        return False
    return (
        (
            str(identity.get("image", "")).casefold() in _GUARD_PROCESS_IMAGES
            and _identity_has_frozen_binary(identity)
        )
        or _identity_has_source_script(identity, _GUARD_SOURCE_SCRIPTS)
    )


def is_admin_overlay_process_identity(identity):
    """Return True for a captured Admin or timer Overlay process."""
    if not isinstance(identity, dict):
        return False
    return (
        (
            str(identity.get("image", "")).casefold() in _UI_PROCESS_IMAGES
            and _identity_has_frozen_binary(identity)
        )
        or _identity_has_source_script(identity, _UI_SOURCE_SCRIPTS)
    )


def is_overlay_process_identity(identity):
    """Return True for a captured timer Overlay process."""
    if not isinstance(identity, dict):
        return False
    image = str(identity.get("image", "")).casefold()
    return (
        (image in _OVERLAY_PROCESS_IMAGES and _identity_has_frozen_binary(identity))
        or _identity_has_source_script(identity, _OVERLAY_SOURCE_SCRIPTS)
    )


def is_watchdog_process_identity(identity):
    """Return True for a captured legacy watchdog identity."""
    if not isinstance(identity, dict):
        return False
    return (
        (
            str(identity.get("image", "")).casefold() == "kdqn-watchdog.exe"
            and _identity_has_frozen_binary(identity)
        )
        or _identity_has_source_script(identity, ("watchdog.py",))
    )


def is_timeshield_process_identity(identity):
    """Return True for a captured KDQN Guard, Admin, Overlay, or watchdog."""
    if not isinstance(identity, dict):
        return False
    return (
        (
            str(identity.get("image", "")).casefold() in _MANAGED_PROCESS_IMAGES
            and _identity_has_frozen_binary(identity)
        )
        or _identity_has_source_script(identity, _MANAGED_SOURCE_SCRIPTS)
    )


def _process_identity_matches(expected, current):
    if not isinstance(expected, dict) or not isinstance(current, dict):
        return False
    expected_image = str(expected.get("image", "")).casefold()
    current_image = str(current.get("image", "")).casefold()
    if not expected_image or expected_image != current_image:
        return False

    expected_creation = expected.get("creation_time")
    if expected_creation is not None:
        current_creation = current.get("creation_time")
        if current_creation is None or current_creation != expected_creation:
            return False

    expected_command = str(expected.get("command_line", "")).strip().casefold()
    current_command = str(current.get("command_line", "")).strip().casefold()
    if expected_command:
        return bool(current_command and current_command == expected_command)

    expected_path = _normalize_process_path(expected.get("executable_path", ""))
    current_path = _normalize_process_path(current.get("executable_path", ""))
    return bool(expected_path and current_path and expected_path == current_path)


def is_process_identity_alive(identity):
    """Check a captured identity without consulting the PID file."""
    if not isinstance(identity, dict):
        return False
    inspection_ok, current = _capture_process_identity(identity.get("pid"))
    if not inspection_ok:
        return None
    if current is None:
        return False
    expected_creation = identity.get("creation_time")
    if expected_creation is not None:
        if current.get("creation_time") is None:
            return None
        if current.get("creation_time") != expected_creation:
            return False
    expected_command = identity.get("command_line", "")
    if expected_command:
        return (
            current.get("image") == identity.get("image")
            and current.get("command_line") == expected_command
        )
    return (
        current.get("image") == identity.get("image")
        and is_timeshield_process_identity(current)
    )


def is_timeshield_process_identity_alive(identity):
    """Check a captured Guard, Admin, Overlay, or watchdog identity."""
    if not isinstance(identity, dict):
        return False
    inspection_ok, current = _capture_process_identity(identity.get("pid"))
    if not inspection_ok:
        return None
    if current is None:
        return False
    expected_creation = identity.get("creation_time")
    if expected_creation is not None:
        if current.get("creation_time") is None:
            return None
        if current.get("creation_time") != expected_creation:
            return False
    expected_command = identity.get("command_line", "")
    if expected_command:
        return (
            current.get("image") == identity.get("image")
            and current.get("command_line") == expected_command
        )
    return (
        current.get("image") == identity.get("image")
        and is_timeshield_process_identity(current)
    )


def _get_process_identities(label, candidate_images, identity_predicate):
    """Scan candidate process images and return only verified identities."""
    _clear_process_diagnostic()
    rc, out, err = common.run_cmd(
        ["tasklist", "/FO", "CSV", "/NH"], timeout=10,
    )
    if rc != 0 or not out or not out.strip():
        _set_process_diagnostic(
            "{} process scan failed: {}".format(
                label, (err or "tasklist returned no output").strip(),
            ),
        )
        return None

    identities = []
    seen_pids = set()
    try:
        rows = csv.reader(out.splitlines())
        for row in rows:
            if not row or not any(value.strip() for value in row):
                continue
            if len(row) == 1 and row[0].strip().casefold().startswith("info:"):
                continue
            if len(row) < 2:
                _set_process_diagnostic(
                    "{} process scan returned malformed tasklist data".format(label)
                )
                return None
            image = row[0].strip().casefold()
            if image not in candidate_images:
                continue
            try:
                pid = int(row[1].strip())
            except (TypeError, ValueError):
                _set_process_diagnostic(
                    "{} process scan returned an invalid PID".format(label)
                )
                return None
            if pid in seen_pids:
                continue
            seen_pids.add(pid)

            inspection_ok, identity = _capture_process_identity(pid)
            if not inspection_ok:
                detail = get_process_diagnostic() or "unknown process identity inspection failure"
                _set_process_diagnostic(
                    "{} process scan could not verify PID {} identity: {}".format(
                        label, pid, detail,
                    )
                )
                return None
            if identity is None:
                continue
            if image in ("python.exe", "pythonw.exe") and not identity.get("command_line"):
                _set_process_diagnostic(
                    "{} process scan could not inspect Python command line for PID {}".format(
                        label, pid,
                    )
                )
                return None
            if identity_predicate(identity):
                identities.append(identity)
    except (csv.Error, TypeError, AttributeError) as exc:
        _set_process_diagnostic(
            "{} process scan could not parse tasklist output: {}".format(label, exc)
        )
        return None
    return identities


def get_guard_process_identities():
    """Return all live Guard identities, or ``None`` when inspection failed."""
    return _get_process_identities(
        "Guard",
        frozenset(("python.exe", "pythonw.exe")) | _GUARD_PROCESS_IMAGES,
        is_guard_process_identity,
    )


def get_admin_overlay_process_identities():
    """Return live Admin/Overlay identities, or ``None`` on scan failure."""
    return _get_process_identities(
        "Admin/Overlay",
        frozenset(("python.exe", "pythonw.exe")) | _UI_PROCESS_IMAGES,
        is_admin_overlay_process_identity,
    )


def get_watchdog_process_identities():
    """Return live legacy watchdog identities, or ``None`` on scan failure."""
    return _get_process_identities(
        "Watchdog",
        frozenset(("python.exe", "pythonw.exe", "kdqn-watchdog.exe")),
        is_watchdog_process_identity,
    )


def probe_pid_alive(pid):
    """Return True/False for PID liveness, or None when it is uncertain."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return None
    rc, out, err = common.run_cmd(
        ["tasklist", "/FI", "PID eq {}".format(pid_int), "/FO", "CSV", "/NH"],
        timeout=10,
    )
    if rc != 0 or not out or not out.strip():
        common.log(
            "PID liveness check failed for {}: {}".format(
                pid_int, (err or "tasklist returned no output").strip(),
            ),
            tag="WIN",
        )
        return None
    text = out.strip()
    if text.startswith('"'):
        return True
    if text.casefold().startswith("info:"):
        return False
    return None


def is_pid_alive(pid):
    """Return True when the PID exists, without making an identity claim."""
    return probe_pid_alive(pid) is True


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


def set_session_policies(disable=True, max_attempts=3,
                         retry_delay=0.25, retry_delay_max=2.0):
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
            succeeded = False
            attempts = max(1, int(max_attempts))
            for attempt in range(attempts):
                try:
                    winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, val)
                    ok_count += 1
                    succeeded = True
                    break
                except Exception as e:
                    if attempt + 1 < attempts:
                        delay = min(
                            float(retry_delay_max),
                            float(retry_delay) * (2 ** attempt),
                        )
                        time.sleep(max(0.0, delay))
                    else:
                        fail_count += 1
                        common.log(
                            "set_session_policies: {} failed after {} attempts: {}".format(
                                value_name, attempts, e,
                            ),
                            tag="WIN",
                        )
            if not succeeded:
                continue
    finally:
        winreg.CloseKey(key)
    return ok_count, fail_count


def set_taskmanager_disabled(disable=True, **kwargs):
    """Enable/disable the Task Manager policy in the registry (HKLM).

    Backward-compatible wrapper around set_session_policies — keeps callers
    that specifically target Task Manager working. New callers should use
    set_session_policies() to apply the full set of session policies.
    """
    ok, _ = set_session_policies(disable=disable, **kwargs)
    return ok > 0


def set_legacy_taskmanager_disabled(disable=False):
    """Clear the HKCU policy written by the pre-TimeShield KDQN release."""
    path = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
    try:
        import winreg

        if disable:
            key = winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE,
            )
            try:
                winreg.SetValueEx(key, "DisableTaskMgr", 0, winreg.REG_DWORD, 1)
            finally:
                winreg.CloseKey(key)
            return True

        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE,
        )
        try:
            try:
                winreg.DeleteValue(key, "DisableTaskMgr")
            except FileNotFoundError:
                pass
        finally:
            winreg.CloseKey(key)
        return True
    except FileNotFoundError:
        return True
    except Exception as exc:
        common.log("legacy Task Manager policy cleanup failed: {}".format(exc), tag="WIN")
        return False


def register_overlay_autostart(packaged=False):
    """Register timer overlay in HKLM Run key so it starts automatically on user logon."""
    if os.name != "nt":
        return True, "not Windows"
    try:
        import winreg
        if packaged:
            exe = common.get_frozen_overlay_path()
            command = '"{}"'.format(exe)
        else:
            pythonw = common.get_pythonw_path()
            script = common.get_installed_overlay_script()
            if not pythonw or not script:
                return False, "overlay python runtime or script missing"
            command = '"{}" "{}"'.format(pythonw, script)

        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        )
        try:
            winreg.SetValueEx(key, common.OVERLAY_RUN_KEY_NAME, 0, winreg.REG_SZ, command)
            return True, "overlay autostart registered in HKLM Run"
        finally:
            winreg.CloseKey(key)
    except Exception as exc:
        return False, "cannot register overlay autostart: {}".format(exc)


def unregister_overlay_autostart():
    """Remove timer overlay from HKLM/HKCU Run keys."""
    if os.name != "nt":
        return True, "not Windows"
    try:
        import winreg
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                key = winreg.OpenKey(
                    root,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                    0,
                    winreg.KEY_SET_VALUE,
                )
                try:
                    winreg.DeleteValue(key, common.OVERLAY_RUN_KEY_NAME)
                except FileNotFoundError:
                    pass
                finally:
                    winreg.CloseKey(key)
            except Exception:
                pass
        return True, "overlay autostart removed"
    except Exception as exc:
        return False, "cannot unregister overlay autostart: {}".format(exc)


def _launch_overlay_direct(args, message="launched directly"):
    """Launch the overlay from the current interactive process context."""
    import subprocess

    try:
        subprocess.Popen(
            args,
            cwd=common.APP_DIR if os.path.isdir(common.APP_DIR) else common.PROJECT_DIR,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return True, message
    except Exception as exc:
        return False, "launch failed: {}".format(exc)


def restart_overlay(packaged=False):
    """Replace a running timer Overlay with the current installed payload."""
    if os.name != "nt":
        return True, "not Windows"

    identities = get_admin_overlay_process_identities()
    if identities is None:
        return False, get_process_diagnostic() or "could not inspect Admin/Overlay processes"

    failures = []
    for identity in identities:
        if not is_overlay_process_identity(identity):
            continue
        try:
            alive = is_timeshield_process_identity_alive(identity)
        except Exception as exc:
            alive = None
            failures.append("PID {} identity check failed: {}".format(identity.get("pid"), exc))
        if alive is None:
            failures.append("could not verify Overlay PID {} before termination".format(identity.get("pid")))
            continue
        if not alive:
            continue
        terminated, message = terminate_process_identity(identity)
        if not terminated:
            failures.append(message)

    if failures:
        return False, "; ".join(str(item) for item in failures)

    deadline = time.time() + 5
    while True:
        current = get_admin_overlay_process_identities()
        if current is None:
            return False, get_process_diagnostic() or "could not verify Overlay termination"
        if not any(is_overlay_process_identity(identity) for identity in current):
            break
        if time.time() >= deadline:
            return False, "existing Overlay process is still running"
        time.sleep(0.1)

    return launch_overlay(packaged=packaged)


def launch_overlay(packaged=False):
    """Launch timer overlay in the current or active interactive user session."""
    if os.name != "nt":
        return True, "not Windows"
    if packaged:
        target = common.get_frozen_overlay_path()
        args = [target]
    else:
        pythonw = common.get_pythonw_path() or sys.executable
        target = common.get_installed_overlay_script()
        if not os.path.isfile(target):
            target = common.OVERLAY_SCRIPT
        args = [pythonw, target]

    if not common.is_elevated():
        return _launch_overlay_direct(args)

    kernel32 = ctypes.windll.kernel32
    wtsapi32 = ctypes.windll.wtsapi32
    advapi32 = ctypes.windll.advapi32

    sessions, _ = _active_user_session_ids()
    current_session = _current_process_session_id()
    if current_session is not None and current_session in sessions:
        return _launch_overlay_direct(args)
    if not sessions:
        return _launch_overlay_direct(args, "launched")

    failures = []
    for session_id in sessions:
        token = wintypes.HANDLE()
        query_token = wtsapi32.WTSQueryUserToken
        _set_function_signature(
            query_token, [wintypes.ULONG, ctypes.POINTER(wintypes.HANDLE)], wintypes.BOOL,
        )
        if not query_token(session_id, ctypes.byref(token)):
            failures.append("session {}: WTSQueryUserToken failed".format(session_id))
            continue
        primary_token = wintypes.HANDLE()
        dup_token = advapi32.DuplicateTokenEx
        _set_function_signature(
            dup_token,
            [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)],
            wintypes.BOOL,
        )
        if not dup_token(token, MAXIMUM_ALLOWED, None, SECURITY_IMPERSONATION, TOKEN_PRIMARY, ctypes.byref(primary_token)):
            _close_win32_handle(kernel32, token)
            failures.append("session {}: DuplicateTokenEx failed".format(session_id))
            continue
        try:
            command_line = " ".join('"{}"'.format(a) for a in args)
            startup = _StartupInfo()
            startup.cb = ctypes.sizeof(_StartupInfo)
            startup.lpDesktop = "winsta0\\default"
            process_info = _ProcessInformation()
            command_buffer = ctypes.create_unicode_buffer(command_line)
            create_process = advapi32.CreateProcessAsUserW
            _set_function_signature(
                create_process,
                [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(_StartupInfo), ctypes.POINTER(_ProcessInformation)],
                wintypes.BOOL,
            )
            created = bool(create_process(
                primary_token, None, command_buffer, None, None, False, 0, None,
                common.APP_DIR if os.path.isdir(common.APP_DIR) else common.PROJECT_DIR,
                ctypes.byref(startup), ctypes.byref(process_info),
            ))
            if created:
                _close_win32_handle(kernel32, process_info.hProcess)
                _close_win32_handle(kernel32, process_info.hThread)
                return True, "launched in session {}".format(session_id)
            failures.append("session {}: CreateProcessAsUserW failed".format(session_id))
        finally:
            _close_win32_handle(kernel32, primary_token)
            _close_win32_handle(kernel32, token)
    return False, "; ".join(failures) or "no interactive session"
