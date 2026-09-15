# -*- coding: utf-8 -*-
"""Race-safe KDQN TimeShield uninstaller."""
import errno
import getpass
import os
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lib.common as common
import lib.config as config
import lib.firewall as firewall
import lib.hosts as hosts
import lib.network as network
import lib.tasks as tasks
import lib.windows as windows


_RECOVERY_STAGE = "startup"
_RECOVERY_DETAIL = ""
_REMOVE_RETRY_DELAYS = (0.0, 0.25, 0.5, 1.0, 2.0, 4.0)
_SENSITIVE_DATA_NAMES = (
    "config.json", "secret.key", "admin.hash", "guard.pid", "guard.stop",
)
_DEFERRED_CLEANUP_FLAG = "--deferred-cleanup"
_CLEANUP_PATH_FLAG = "--cleanup-path"
_DEFERRED_CLEANUP_RETRY_DELAYS = (0.0, 1.0, 2.0, 4.0, 8.0)
_GUARD_GRACEFUL_STOP_SECONDS = 3.0


def _diagnostic_text(value, limit=2000):
    text = str(value or "").replace("\r", " ").replace("\n", " | ").strip()
    if len(text) > limit:
        return text[:limit - 3] + "..."
    return text


def _argument_value(flag):
    for index, argument in enumerate(sys.argv):
        if not isinstance(argument, str):
            continue
        if argument.startswith(flag + "="):
            return argument.split("=", 1)[1].strip()
        if argument == flag and index + 1 < len(sys.argv):
            return str(sys.argv[index + 1]).strip()
    return ""


def _known_log_paths():
    return tuple(
        os.path.abspath(path)
        for path in (common.LOG_DIR, common.LEGACY_LOG_DIR)
    )


def _is_known_log_path(path):
    try:
        candidate = os.path.normcase(
            os.path.normpath(os.path.abspath(os.fspath(path)))
        )
    except (TypeError, ValueError, OSError):
        return False
    return any(
        candidate == os.path.normcase(os.path.normpath(known_path))
        for known_path in _known_log_paths()
    )


def _recovery_result_path():
    for index, argument in enumerate(sys.argv):
        if not isinstance(argument, str):
            continue
        if argument.startswith("--result-file="):
            candidate = argument.split("=", 1)[1].strip()
            if candidate:
                return os.path.abspath(candidate)
        if argument == "--result-file" and index + 1 < len(sys.argv):
            candidate = str(sys.argv[index + 1]).strip()
            if candidate:
                return os.path.abspath(candidate)
    return os.path.join(tempfile.gettempdir(), "KDQN-TimeShield-recovery-result.txt")


def _write_recovery_result(status, exit_code=None, stage=None, detail=None):
    if "--recovery" not in sys.argv and _DEFERRED_CLEANUP_FLAG not in sys.argv:
        return
    result_path = _recovery_result_path()
    parent = os.path.dirname(result_path)
    recovery_pid = os.getpid()
    lines = [
        "status={}".format(_diagnostic_text(status, limit=64)),
        "stage={}".format(_diagnostic_text(stage or _RECOVERY_STAGE, limit=128)),
        "timestamp={}".format(common.now_str()),
        "pid={}".format(recovery_pid),
        "pid_role=uninstaller",
        "recovery_pid={}".format(recovery_pid),
    ]
    if exit_code is not None:
        lines.append("exit_code={}".format(exit_code))
    if detail:
        lines.append("detail={}".format(_diagnostic_text(detail)))
    payload = "\n".join(lines) + "\n"
    temporary_path = "{}.tmp-{}".format(result_path, os.getpid())
    try:
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(temporary_path, "w", encoding="utf-8") as stream:
            stream.write(payload)
        os.replace(temporary_path, result_path)
        return
    except Exception:
        try:
            if os.path.exists(temporary_path):
                os.remove(temporary_path)
        except OSError:
            pass
    try:
        with open(result_path, "w", encoding="utf-8") as stream:
            stream.write(payload)
    except Exception:
        pass


def _set_recovery_stage(stage, detail=""):
    global _RECOVERY_STAGE, _RECOVERY_DETAIL
    _RECOVERY_STAGE = _diagnostic_text(stage, limit=128) or "unknown"
    _RECOVERY_DETAIL = _diagnostic_text(detail)
    _write_recovery_result(
        "running",
        stage=_RECOVERY_STAGE,
        detail=_RECOVERY_DETAIL,
    )


def _process_failure_detail(message):
    try:
        diagnostic = windows.get_process_diagnostic()
    except Exception:
        diagnostic = ""
    if diagnostic:
        return "{}: {}".format(message, diagnostic)
    return message


_SENSITIVE_PROCESS_ARGUMENT_RE = re.compile(
    r"(?i)((?:--?|/)(?:password|passwd|secret|token|key)(?:=|\s+))(\"[^\"]*\"|\S+)"
)


def _redact_process_command(command_line):
    text = _diagnostic_text(command_line, limit=800)
    if not text:
        return ""
    return _SENSITIVE_PROCESS_ARGUMENT_RE.sub(r"\1<redacted>", text)


def _process_identity_detail(identity):
    if not isinstance(identity, dict):
        return "invalid_identity={!r}".format(identity)
    details = [
        "pid={}".format(identity.get("pid", "?")),
        "image={}".format(_diagnostic_text(identity.get("image"), limit=160) or "?"),
        "path={}".format(
            _diagnostic_text(identity.get("executable_path"), limit=500) or "?"
        ),
        "creation={}".format(identity.get("creation_time", "?")),
    ]
    command_line = _redact_process_command(identity.get("command_line"))
    if command_line:
        details.append("command={}".format(command_line))
    return "; ".join(details)


def _process_identity_list_detail(identities):
    if identities is None:
        return "inspection=not-run-or-uncertain"
    if not identities:
        return "none"
    return _diagnostic_text(
        " || ".join(_process_identity_detail(identity) for identity in identities),
        limit=1200,
    )


def _merge_process_identities(*identity_groups):
    """Merge snapshots by PID while preserving the strongest identity data."""
    merged = {}
    for identities in identity_groups:
        for identity in identities or ():
            if not isinstance(identity, dict):
                continue
            try:
                pid = int(identity.get("pid"))
            except (TypeError, ValueError):
                continue
            previous = merged.get(pid)
            if previous is None:
                merged[pid] = identity
                continue
            previous_creation = previous.get("creation_time")
            current_creation = identity.get("creation_time")
            if previous_creation is not None and current_creation is not None:
                if previous_creation != current_creation:
                    merged[pid] = identity
                    continue
            elif previous_creation is None and current_creation is not None:
                merged[pid] = identity
                continue
            previous_score = sum(bool(previous.get(field)) for field in (
                "command_line", "executable_path", "creation_time",
            ))
            current_score = sum(bool(identity.get(field)) for field in (
                "command_line", "executable_path", "creation_time",
            ))
            if current_score >= previous_score:
                merged[pid] = identity
    return list(merged.values())


def _capture_watchdog_identities():
    """Capture legacy watchdog processes that could restart the Guard."""
    if os.name != "nt":
        return []
    if not installation_present(common.LEGACY_BASE_DIR):
        return []
    try:
        identities = windows.get_watchdog_process_identities()
    except AttributeError:
        return []
    except Exception:
        return None
    if identities is None:
        return None
    return list(identities)


def _watchdog_absent(identities=None):
    """Prove that no legacy watchdog process remains."""
    if os.name != "nt":
        return True
    if not installation_present(common.LEGACY_BASE_DIR):
        return True
    try:
        current_scan = windows.get_watchdog_process_identities()
    except AttributeError:
        return True
    except Exception:
        return None
    if current_scan is None:
        return None
    if current_scan:
        return False
    for identity in identities or ():
        try:
            alive = windows.is_timeshield_process_identity_alive(identity)
            if alive is None:
                return None
            if alive:
                return False
        except Exception:
            return None
    return True


def _guard_pid_detail(pid_path=None):
    details = []
    for path in _pid_paths(pid_path):
        pid = _pid_value(path)
        if not pid:
            details.append("path={}; state=absent".format(path))
            continue
        try:
            alive = windows.probe_pid_alive(pid)
        except Exception as exc:
            alive = None
            details.append(
                "path={}; pid={}; alive=unknown; probe_error={}".format(
                    path, pid, _diagnostic_text(exc, limit=240),
                )
            )
            continue
        inspection_ok = True
        try:
            if alive is False:
                identity = None
            else:
                inspection_ok, identity = windows.inspect_process_identity(pid)
        except Exception:
            inspection_ok, identity = False, None
        if identity is None:
            inspection_detail = ""
            if not inspection_ok:
                try:
                    inspection_detail = windows.get_process_diagnostic()
                except Exception:
                    inspection_detail = ""
            suffix = (
                "; inspect_error={}".format(_diagnostic_text(inspection_detail, limit=320))
                if inspection_detail else ""
            )
            details.append(
                "path={}; pid={}; alive={}; identity=unavailable{}".format(
                    path, pid, alive, suffix,
                )
            )
            continue
        if not inspection_ok:
            classification = "identity-inspection-failed"
        elif windows.is_guard_process_identity(identity):
            classification = "guard"
        elif windows.is_timeshield_process_identity(identity):
            classification = "managed-non-guard"
        else:
            classification = "unmanaged-or-reused-pid"
        details.append(
            "path={}; {}; classification={}".format(
                path, _process_identity_detail(identity), classification,
            )
        )
    return _diagnostic_text(" || ".join(details), limit=1200)


def _process_stop_diagnostic(
    reason,
    disable_result,
    end_result,
    captured_guard,
    captured_ui,
    captured_watchdog,
    current_guard,
    current_ui,
    current_watchdog,
    pid_path=None,
    termination_attempts=None,
    stop_request=None,
):
    try:
        task_exists, task_state, task_message = tasks.query_state()
        task_detail = "exists_or_valid={}; state={}; message={}".format(
            task_exists, task_state or "?", _diagnostic_text(task_message, limit=320),
        )
    except Exception as exc:
        task_detail = "query_error={}".format(_diagnostic_text(exc, limit=320))
    attempts = termination_attempts or []
    attempt_detail = "none" if not attempts else " || ".join(attempts)
    try:
        windows_diagnostic = windows.get_process_diagnostic()
    except Exception:
        windows_diagnostic = ""
    parts = [
        _diagnostic_text(reason, limit=320),
        "task={}".format(task_detail),
        "windows_diagnostic={}".format(
            _diagnostic_text(windows_diagnostic, limit=480) or "none",
        ),
        "disable=ok:{} message={}".format(
            disable_result[0], _diagnostic_text(disable_result[1], limit=320),
        ),
        "end=ok:{} message={}".format(
            end_result[0], _diagnostic_text(end_result[1], limit=320),
        ),
        "guard_pid={}".format(_guard_pid_detail(pid_path)),
        "captured_guard=[{}]".format(_process_identity_list_detail(captured_guard)),
        "captured_ui=[{}]".format(_process_identity_list_detail(captured_ui)),
        "captured_watchdog=[{}]".format(_process_identity_list_detail(captured_watchdog)),
        "current_guard=[{}]".format(_process_identity_list_detail(current_guard)),
        "current_ui=[{}]".format(_process_identity_list_detail(current_ui)),
        "current_watchdog=[{}]".format(_process_identity_list_detail(current_watchdog)),
        "termination_attempts=[{}]".format(_diagnostic_text(attempt_detail, limit=1600)),
        "stop_request={}".format(
            _diagnostic_text(stop_request, limit=480) if stop_request else "not-requested",
        ),
    ]
    return _diagnostic_text("; ".join(parts), limit=2000)


def installation_present(base_dir):
    """Return True when a KDQN data/payload directory needs recovery."""
    base_dir = os.fspath(base_dir)
    if not os.path.isdir(base_dir):
        return False
    if any(os.path.isfile(os.path.join(base_dir, name)) for name in (
        "config.json", "secret.key", "admin.hash", "guard.pid", "unins000.exe",
    )):
        return True
    return (
        os.path.isdir(os.path.join(base_dir, "app"))
        or os.path.isdir(os.path.join(base_dir, "logs"))
    )


def _password_path(legacy=False):
    return common.LEGACY_PASSWORD_PATH if legacy else common.PASSWORD_PATH


def _pid_paths(pid_path=None):
    if pid_path is None:
        return [common.GUARD_PID_FILE, common.LEGACY_GUARD_PID_FILE]
    if isinstance(pid_path, (list, tuple, set)):
        return [os.fspath(path) for path in pid_path]
    return [os.fspath(pid_path)]


def _recovery_targets():
    """Return installed targets in deterministic order: new, then legacy."""
    targets = []
    if installation_present(common.BASE_DIR):
        targets.append(False)
    if installation_present(common.LEGACY_BASE_DIR):
        targets.append(True)
    return targets


def _external_uninstall_log_paths():
    programdata = getattr(common, "PROGRAMDATA", None) or os.environ.get(
        "PROGRAMDATA", r"C:\ProgramData"
    )
    return (
        os.path.join(programdata, "KDQN-TimeShield-uninstall.log"),
        os.path.join(tempfile.gettempdir(), "KDQN-TimeShield-uninstall.log"),
        os.path.join(tempfile.gettempdir(), "KDQN-TimeShield", "uninstall.log"),
    )


def _write_external_uninstall_log(line):
    first_path = None
    for path in _external_uninstall_log_paths():
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "a", encoding="utf-8") as stream:
                stream.write(line)
            if first_path is None:
                first_path = path
        except Exception:
            continue
    if first_path is not None:
        return first_path
    try:
        sys.stderr.write(line)
    except Exception:
        pass
    return None


def _log_uninstall(message, final=False, external_only=False):
    """Write diagnostics both to the install log and outside removable data."""
    if (
        not final
        and not external_only
        and "--recovery" not in sys.argv
    ):
        try:
            common.log(message, tag="UNINSTALL")
        except Exception:
            pass
    line = "[{}] UNINSTALL {}\n".format(common.now_str(), message)
    _write_external_uninstall_log(line)


def ensure_elevated():
    if common.is_elevated():
        return True
    print("ERROR: Administrator rights required to uninstall KDQN TimeShield.")
    return False


def authorize_uninstall(legacy=False):
    """Require the installed admin password before any cleanup can start."""
    password_path = _password_path(legacy=legacy)

    if "--recovery" in sys.argv and not os.path.exists(password_path):
        print("No existing admin password was found; continuing partial-install recovery.")
        return True
    password = None
    try:
        if "--password-stdin" in sys.argv:
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            password = getpass.getpass("Admin password: ")
        if not isinstance(password, str) or not password:
            print("ERROR: Admin password is required to uninstall.")
            return False
        if legacy:
            password_ok = config.check_password(password, path=password_path)
        else:
            password_ok = config.check_password(password)
        if not password_ok:
            print("ERROR: Incorrect admin password. Uninstall cancelled.")
            return False
        return True
    except (EOFError, KeyboardInterrupt):
        print("ERROR: Password input was cancelled. Uninstall cancelled.")
        return False
    except Exception:
        # Authentication errors must never turn into an accidental uninstall.
        print("ERROR: Could not verify the admin password. Uninstall cancelled.")
        return False
    finally:
        password = None


def _pid_value(path=None):
    path = path or common.GUARD_PID_FILE
    try:
        with open(path, "r", encoding="ascii") as stream:
            return stream.read().strip()
    except Exception:
        return ""


def _capture_guard_identity(pid_path=None):
    """Capture the guard named by the PID file, when it is still the Guard."""
    for path in _pid_paths(pid_path):
        pid = _pid_value(path)
        if not pid:
            continue
        inspection_ok, identity = windows.inspect_process_identity(pid)
        if inspection_ok and windows.is_guard_process_identity(identity):
            return identity
    return None


def _capture_guard_identities(pid_path=None):
    """Capture all live Guards before task disable/end can change the set."""
    identities = windows.get_guard_process_identities()
    if identities is None:
        pid_identity = _capture_guard_identity(pid_path)
        if pid_identity is None:
            return None
        return [pid_identity]
    captured = list(identities)
    for path in _pid_paths(pid_path):
        pid_identity = _capture_guard_identity(path)
        if pid_identity is not None and all(
            item.get("pid") != pid_identity.get("pid") for item in captured
        ):
            captured.append(pid_identity)
    return captured


def _request_guard_stop(identities):
    """Ask an installed Guard to leave through its application-level protocol."""
    if not identities:
        return True, "no captured Guard identities; graceful request not needed"
    try:
        return windows.write_guard_stop_request(identities)
    except Exception as exc:
        return False, "Guard stop request exception: {}".format(exc)


def _installed_payload_present():
    return any(
        os.path.isdir(path)
        for path in (common.APP_DIR, common.LEGACY_APP_DIR)
    )


def _capture_admin_overlay_identities():
    """Capture installed UI processes before cleanup changes their files."""
    if not _installed_payload_present():
        return []
    try:
        identities = windows.get_admin_overlay_process_identities()
    except Exception:
        return None
    if identities is None:
        return None
    return list(identities)


def _admin_overlay_absent(identities=None):
    """Prove that no installed Admin or Overlay process remains."""
    if not _installed_payload_present():
        return True
    try:
        current_scan = windows.get_admin_overlay_process_identities()
    except Exception:
        return None
    if current_scan is None:
        return None
    if current_scan:
        return False
    for identity in identities or ():
        try:
            alive = windows.is_timeshield_process_identity_alive(identity)
            if alive is None:
                return None
            if alive:
                return False
        except Exception:
            return None
    return True


def _guard_absent(identities=None, pid_path=None):
    """Prove captured Guards and a fresh independent scan are all gone."""
    try:
        current_scan = windows.get_guard_process_identities()
    except Exception:
        return None
    scan_uncertain = current_scan is None
    if current_scan:
        return False

    if isinstance(identities, dict):
        identities = [identities]
    if scan_uncertain and not identities:
        return None
    for identity in identities or ():
        try:
            alive = windows.is_process_identity_alive(identity)
            if alive is None:
                return None
            if alive:
                return False
        except Exception:
            return None

    for path in _pid_paths(pid_path):
        pid = _pid_value(path)
        if not pid:
            continue
        # A PID file is only evidence of a Guard after its current identity is
        # inspected; a recycled PID must not block cleanup or be terminated.
        try:
            pid_alive = windows.probe_pid_alive(pid)
            if pid_alive is None:
                return None
            if not pid_alive:
                continue
            inspection_ok, identity = windows.inspect_process_identity(pid)
            if not inspection_ok:
                return None
            if identity is None:
                retry_alive = windows.probe_pid_alive(pid)
                if retry_alive is None:
                    return None
                if retry_alive:
                    return None
                continue
            if windows.is_guard_process_identity(identity):
                return False
            image = str(identity.get("image", "")).casefold()
            command_line = str(identity.get("command_line", "")).casefold()
            if image in ("kdqn-timeshield-guard.exe", "kdqn-guard.exe") or "guard.py" in command_line:
                return None
            common.log(
                "ignoring stale/reused Guard PID file {}: {}".format(
                    path, _diagnostic_text(_process_identity_detail(identity), limit=600),
                ),
                tag="UNINSTALL",
            )
        except Exception:
            return None
    return True


def _task_missing(message):
    text = str(message).casefold()
    return any(token in text for token in (
        "not found", "cannot find", "does not exist", "specified file",
        "no instance", "not running", "not currently running",
        "no rules match", "specified criteria", "no rules",
        "no task", "no tasks", "không tìm thấy", "không thể tìm",
        "không tồn tại", "không có", "không chạy", "không được tìm",
    ))


def stop_current_task(timeout=30, pid_path=None):
    """Disable/end the task and prove every managed process is gone."""
    captured_identities = _capture_guard_identities(pid_path)
    if captured_identities is None:
        return False, _process_failure_detail("could not inspect running Guard processes")
    captured_ui_identities = _capture_admin_overlay_identities()
    if captured_ui_identities is None:
        return False, _process_failure_detail("could not inspect running Admin/Overlay processes")
    captured_watchdog_identities = _capture_watchdog_identities()
    if captured_watchdog_identities is None:
        return False, _process_failure_detail("could not inspect running legacy Watchdog processes")

    disable_ok, disable_message = tasks.disable_task()
    if not disable_ok and not _task_missing(disable_message):
        return False, "could not disable current task: {}".format(disable_message)

    stop_ok, stop_message = _request_guard_stop(captured_identities)
    stop_request = "ok={}; message={}".format(
        stop_ok, _diagnostic_text(stop_message, limit=320),
    )
    if not stop_ok:
        common.log(
            "Guard graceful stop request unavailable: {}".format(stop_message),
            tag="UNINSTALL",
        )

    graceful_deadline = time.time() + min(
        max(0, timeout), _GUARD_GRACEFUL_STOP_SECONDS,
    )
    if stop_ok and captured_identities:
        while time.time() < graceful_deadline:
            graceful_absent = _guard_absent(captured_identities, pid_path=pid_path)
            if graceful_absent is True:
                break
            if graceful_absent is None:
                break
            time.sleep(0.25)

    end_ok, end_message = tasks.end_task()
    if not end_ok and not _task_missing(end_message):
        return False, "could not end current task: {}".format(end_message)

    deadline = time.time() + max(0, timeout)
    while True:
        absent = _guard_absent(captured_identities, pid_path=pid_path)
        if absent is None:
            break
        ui_absent = _admin_overlay_absent(captured_ui_identities)
        if ui_absent is None:
            break
        watchdog_absent = _watchdog_absent(captured_watchdog_identities)
        if watchdog_absent is None:
            break
        if absent and ui_absent and watchdog_absent:
            request_removed, request_removal_message = windows.remove_guard_stop_request()
            stop_request = "{}; cleanup_ok={}; cleanup_message={}".format(
                stop_request, request_removed,
                _diagnostic_text(request_removal_message, limit=320),
            )
            if not request_removed:
                return False, _process_stop_diagnostic(
                    "could not remove Guard stop request",
                    (disable_ok, disable_message),
                    (end_ok, end_message),
                    captured_identities,
                    captured_ui_identities,
                    captured_watchdog_identities,
                    None,
                    None,
                    None,
                    pid_path=pid_path,
                    stop_request=stop_request,
                )
            return True, (
                "Guard, Admin/Overlay, and legacy Watchdog processes absent after task stop; "
                "stop_request={}".format(stop_request)
            )
        if time.time() >= deadline:
            break
        time.sleep(0.5)

    termination_attempts = []
    terminated_any = False
    current_guard_identities = None
    current_ui_identities = None
    current_watchdog_identities = None
    deadline = time.time() + 10
    while True:
        current_guard_identities = _capture_guard_identities(pid_path)
        if current_guard_identities is None and captured_identities:
            current_guard_identities = list(captured_identities)
        current_ui_identities = _capture_admin_overlay_identities()
        current_watchdog_identities = _capture_watchdog_identities()
        if (
            current_guard_identities is None
            or current_ui_identities is None
            or current_watchdog_identities is None
        ):
            return False, _process_stop_diagnostic(
                "could not refresh managed process identities before termination",
                (disable_ok, disable_message),
                (end_ok, end_message),
                captured_identities,
                captured_ui_identities,
                captured_watchdog_identities,
                current_guard_identities,
                current_ui_identities,
                current_watchdog_identities,
                pid_path=pid_path,
                termination_attempts=termination_attempts,
                stop_request=stop_request,
            )

        process_groups = (
            (
                "Guard",
                _merge_process_identities(captured_identities, current_guard_identities),
                windows.is_process_identity_alive,
            ),
            (
                "Admin/Overlay",
                _merge_process_identities(captured_ui_identities, current_ui_identities),
                windows.is_timeshield_process_identity_alive,
            ),
            (
                "Watchdog",
                _merge_process_identities(captured_watchdog_identities, current_watchdog_identities),
                windows.is_timeshield_process_identity_alive,
            ),
        )
        for label, identities, alive_checker in process_groups:
            for identity in identities:
                try:
                    alive = alive_checker(identity)
                except Exception as exc:
                    alive = None
                    termination_attempts.append(
                        "{} {} alive=unknown; verification_error={}".format(
                            label, _process_identity_detail(identity),
                            _diagnostic_text(exc, limit=240),
                        )
                    )
                if alive is None and label == "Guard":
                    terminated, terminate_message = windows.terminate_process_identity(identity)
                    termination_attempts.append(
                        "{} {}; alive=unknown; terminated={}; result={}".format(
                            label, _process_identity_detail(identity), terminated,
                            _diagnostic_text(terminate_message, limit=320),
                        )
                    )
                    if terminated:
                        terminated_any = True
                        continue
                    return False, _process_stop_diagnostic(
                        "could not terminate {} process after uncertain identity probe".format(label),
                        (disable_ok, disable_message),
                        (end_ok, end_message),
                        captured_identities,
                        captured_ui_identities,
                        captured_watchdog_identities,
                        current_guard_identities,
                        current_ui_identities,
                        current_watchdog_identities,
                        pid_path=pid_path,
                        termination_attempts=termination_attempts,
                        stop_request=stop_request,
                    )
                if alive is None:
                    return False, _process_stop_diagnostic(
                        "could not verify {} identity before termination".format(label),
                        (disable_ok, disable_message),
                        (end_ok, end_message),
                        captured_identities,
                        captured_ui_identities,
                        captured_watchdog_identities,
                        current_guard_identities,
                        current_ui_identities,
                        current_watchdog_identities,
                        pid_path=pid_path,
                        termination_attempts=termination_attempts,
                        stop_request=stop_request,
                    )
                if not alive:
                    continue
                terminated, terminate_message = windows.terminate_process_identity(identity)
                termination_attempts.append(
                    "{} {}; alive=true; terminated={}; result={}".format(
                        label,
                        _process_identity_detail(identity),
                        terminated,
                        _diagnostic_text(terminate_message, limit=320),
                    )
                )
                if not terminated:
                    return False, _process_stop_diagnostic(
                        "could not terminate {} process".format(label),
                        (disable_ok, disable_message),
                        (end_ok, end_message),
                        captured_identities,
                        captured_ui_identities,
                        captured_watchdog_identities,
                        current_guard_identities,
                        current_ui_identities,
                        current_watchdog_identities,
                        pid_path=pid_path,
                        termination_attempts=termination_attempts,
                        stop_request=stop_request,
                    )
                terminated_any = True

        absent = _guard_absent(
            _merge_process_identities(captured_identities, current_guard_identities),
            pid_path=pid_path,
        )
        ui_absent = _admin_overlay_absent(
            _merge_process_identities(captured_ui_identities, current_ui_identities)
        )
        watchdog_absent = _watchdog_absent(
            _merge_process_identities(captured_watchdog_identities, current_watchdog_identities)
        )
        if absent is None or ui_absent is None or watchdog_absent is None:
            return False, _process_stop_diagnostic(
                "could not verify managed process absence after termination",
                (disable_ok, disable_message),
                (end_ok, end_message),
                captured_identities,
                captured_ui_identities,
                captured_watchdog_identities,
                current_guard_identities,
                current_ui_identities,
                current_watchdog_identities,
                pid_path=pid_path,
                termination_attempts=termination_attempts,
                stop_request=stop_request,
            )
        if absent and ui_absent and watchdog_absent:
            request_removed, request_removal_message = windows.remove_guard_stop_request()
            stop_request = "{}; cleanup_ok={}; cleanup_message={}".format(
                stop_request, request_removed,
                _diagnostic_text(request_removal_message, limit=320),
            )
            if not request_removed:
                return False, _process_stop_diagnostic(
                    "could not remove Guard stop request",
                    (disable_ok, disable_message),
                    (end_ok, end_message),
                    captured_identities,
                    captured_ui_identities,
                    captured_watchdog_identities,
                    current_guard_identities,
                    current_ui_identities,
                    current_watchdog_identities,
                    pid_path=pid_path,
                    termination_attempts=termination_attempts,
                    stop_request=stop_request,
                )
            return True, (
                "verified managed identities and terminated them"
                if terminated_any else "managed processes absent after task stop"
            ) + "; stop_request={}".format(stop_request)
        if time.time() >= deadline:
            break
        time.sleep(0.5)
    return False, _process_stop_diagnostic(
        "managed process is still running after task stop",
        (disable_ok, disable_message),
        (end_ok, end_message),
        captured_identities,
        captured_ui_identities,
        captured_watchdog_identities,
        current_guard_identities,
        current_ui_identities,
        current_watchdog_identities,
        pid_path=pid_path,
        termination_attempts=termination_attempts,
        stop_request=stop_request,
    )


def delete_current_task():
    ok, message = tasks.delete_task()
    if not ok and not _task_missing(message):
        return False, message
    exists, _state, state_message = tasks.query_state()
    if exists:
        return False, "current task still exists after delete"
    if not _task_missing(state_message):
        return False, "could not verify current task absence: {}".format(state_message)
    return True, state_message


def _cleanup_legacy_tasks():
    """Disable, end, delete, and verify removal of legacy task names."""
    for task_name in ("KDQN-Guard", "KDQN-Watchdog"):
        for action in ("/Change", "/End", "/Delete"):
            args = ["schtasks", action, "/TN", task_name]
            if action == "/Delete":
                args.append("/F")
            if action == "/Change":
                args.append("/DISABLE")
            rc, out, err = common.run_cmd(args, timeout=20)
            if rc != 0 and not _task_missing(err or out):
                return False, "could not {} legacy task {}: {}".format(
                    action[1:].lower(), task_name, (err or out or "command failed").strip(),
                )

        rc, out, err = common.run_cmd(
            ["schtasks", "/Query", "/TN", task_name, "/FO", "LIST", "/V"],
            timeout=20,
        )
        if rc == 0:
            return False, "legacy task {} still exists after cleanup".format(task_name)
        if not _task_missing(err or out):
            return False, "could not verify legacy task {} removal: {}".format(
                task_name, (err or out or "query failed").strip(),
            )
    return True, "legacy tasks absent"


def _remove_firewall_rules(prefixes=None):
    listed, names, message = firewall.list_rules_status(prefixes=prefixes)
    if not listed:
        return False, message
    failures = []
    removed = 0
    for name in names:
        ok, remove_message = firewall.remove_block_by_full_name(name)
        if ok or _task_missing(remove_message):
            removed += 1
        else:
            failures.append("{}: {}".format(name, remove_message))
    if failures:
        return False, "; ".join(failures)
    listed_after, remaining, verify_message = firewall.list_rules_status(prefixes=prefixes)
    if not listed_after:
        return False, "could not verify firewall cleanup: {}".format(verify_message)
    if remaining:
        return False, "firewall rules remain after cleanup: {}".format(", ".join(remaining))
    return True, "{} firewall rule(s) removed".format(removed)


def _remove_legacy_firewall_rules():
    """Remove old KDQN rules while leaving current TimeShield rules alone."""
    listed, names, message = firewall.list_rules_status(
        prefixes=common.LEGACY_FIREWALL_PREFIX,
    )
    if not listed:
        return False, message
    current_prefix = common.FIREWALL_PREFIX.casefold()
    failures = []
    removed = 0
    for name in names:
        if name.casefold().startswith(current_prefix):
            continue
        ok, remove_message = firewall.remove_block_by_full_name(name)
        if ok or _task_missing(remove_message):
            removed += 1
        else:
            failures.append("{}: {}".format(name, remove_message))
    if failures:
        return False, "; ".join(failures)
    listed_after, remaining, verify_message = firewall.list_rules_status(
        prefixes=common.LEGACY_FIREWALL_PREFIX,
    )
    remaining = [
        name for name in remaining
        if not name.casefold().startswith(current_prefix)
    ]
    if not listed_after:
        return False, "could not verify legacy firewall cleanup: {}".format(verify_message)
    if remaining:
        return False, "legacy firewall rules remain after cleanup: {}".format(", ".join(remaining))
    return True, "{} legacy firewall rule(s) removed".format(removed)


def _grant_cleanup_acl(path):
    """Grant the elevated Administrators token access before deletion."""
    if not os.path.exists(path):
        return True, "cleanup path already absent"
    rc, out, err = common.run_cmd(
        ["icacls", path, "/grant", "*S-1-5-32-544:F", "/T"],
    )
    if rc != 0:
        # A broken legacy install may deny the first ACL edit. Taking ownership
        # of this exact known application directory is the recovery fallback.
        take_rc, take_out, take_err = common.run_cmd(
            ["takeown", "/F", path, "/R", "/D", "Y"], timeout=60,
        )
        if take_rc != 0:
            return False, (take_err or take_out or err or out or "icacls failed").strip()
        rc, out, err = common.run_cmd(
            ["icacls", path, "/grant", "*S-1-5-32-544:F", "/T"], timeout=60,
        )
        if rc != 0:
            return False, (err or out or "icacls failed after takeown").strip()
    return True, "cleanup ACL granted"


def _clear_file_attributes(path):
    common.run_cmd(["attrib", "-R", "-S", "-H", path, "/S", "/D"], timeout=30)


def _path_is_within(candidate, root):
    try:
        candidate = os.path.normcase(os.path.abspath(candidate))
        root = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath((candidate, root)) == root
    except (OSError, ValueError):
        return False


def _tree_has_residue(path):
    """Return ``(has_residue, detail)`` for files or reparse points below a tree."""
    path = os.path.abspath(os.fspath(path))
    if not os.path.lexists(path):
        return False, "path absent"
    if os.path.islink(path):
        return True, "reparse/link remains: {}".format(path)
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    if entry.is_symlink():
                        return True, "reparse/link remains: {}".format(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        has_residue, detail = _tree_has_residue(entry.path)
                    else:
                        return True, "file remains: {}".format(entry.path)
                except OSError as exc:
                    return True, "could not inspect {}: {}".format(entry.path, exc)
                if has_residue:
                    return True, detail
    except OSError as exc:
        return True, "could not inspect {}: {}".format(path, exc)
    return False, "only empty directories remain"


def _prepare_cleanup_cwd(path):
    """Move this process out of a tree before attempting to remove it."""
    try:
        original = os.getcwd()
    except OSError as exc:
        original = "<unavailable: {}>".format(exc)
    if not isinstance(original, str) or not _path_is_within(original, path):
        return original, original, False

    candidates = [
        tempfile.gettempdir(),
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        os.environ.get("SystemRoot", ""),
        os.path.dirname(os.path.abspath(path)),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            candidate = os.path.abspath(candidate)
            if not os.path.isdir(candidate) or _path_is_within(candidate, path):
                continue
            os.chdir(candidate)
            return original, candidate, True
        except (OSError, ValueError):
            continue
    return original, original, False


def _prepare_uninstaller_cwd():
    """Ensure the uninstaller does not keep either install tree as its cwd."""
    try:
        current = os.getcwd()
    except OSError:
        current = ""
    for target in (common.BASE_DIR, common.LEGACY_BASE_DIR):
        if current and _path_is_within(current, target):
            before, after, moved = _prepare_cleanup_cwd(target)
            safe = not _path_is_within(after, target)
            return before, after, moved, safe
    return current or "<unavailable>", current or "<unavailable>", False, True


def _is_retryable_cleanup_error(exc):
    return (
        getattr(exc, "winerror", None) in (
            getattr(windows, "ERROR_SHARING_VIOLATION", 32),
            getattr(windows, "ERROR_LOCK_VIOLATION", 33),
        )
        or getattr(exc, "errno", None) in (errno.EACCES, errno.EBUSY)
    )


def _cleanup_failure_detail(path, exc, attempt, failure_records, cwd_before, cwd_after, cwd_moved):
    failed_path = failure_records[-1].get("path") if failure_records else path
    operation = failure_records[-1].get("operation") if failure_records else "rmtree"
    winerror = getattr(exc, "winerror", None)
    if winerror is None and _is_retryable_cleanup_error(exc):
        winerror = getattr(exc, "errno", None)
    details = [
        "target={}".format(path),
        "failed_path={}".format(failed_path),
        "operation={}".format(operation),
        "attempt={}/{}".format(attempt, len(_REMOVE_RETRY_DELAYS)),
        "exception={}: {}".format(type(exc).__name__, exc),
        "winerror={}".format(winerror if winerror is not None else "none"),
        "errno={}".format(getattr(exc, "errno", None)),
        "cleanup_pid={}".format(os.getpid()),
        "cleanup_executable={}".format(os.path.abspath(sys.executable)),
        "cwd_before={}".format(cwd_before),
        "cwd_after={}".format(cwd_after),
        "cwd_moved={}".format(cwd_moved),
    ]
    if failure_records:
        details.append(
            "onerror={}".format(
                _diagnostic_text(
                    " || ".join(
                        "{}:{}:{}".format(
                            item.get("operation", "?"),
                            item.get("path", "?"),
                            item.get("error", "?"),
                        )
                        for item in failure_records
                    ),
                    limit=1200,
                )
            )
        )
    if winerror in (
        getattr(windows, "ERROR_SHARING_VIOLATION", 32),
        getattr(windows, "ERROR_LOCK_VIOLATION", 33),
    ):
        try:
            lock_detail = windows.get_file_lock_diagnostic((failed_path, path))
        except Exception as diagnostic_exc:
            lock_detail = "probe failed: {}: {}".format(
                type(diagnostic_exc).__name__, diagnostic_exc,
            )
        details.append("lock_diagnostic={}".format(_diagnostic_text(lock_detail, limit=1200)))
    return _diagnostic_text("; ".join(details), limit=2000)


def _remove_tree(path, allow_empty_residue=False):
    """Remove a protected tree and verify that no residue remains."""
    path = os.path.abspath(os.fspath(path))
    if not os.path.lexists(path):
        return True, "already absent"
    cwd_before, cwd_after, cwd_moved = _prepare_cleanup_cwd(path)
    last_exc = None
    for attempt, delay in enumerate(_REMOVE_RETRY_DELAYS, start=1):
        if delay:
            time.sleep(delay)
        failure_records = []
        _clear_file_attributes(path)
        try:
            if os.path.islink(path):
                os.unlink(path)
            else:
                def onerror(function, failed_path, exc_info):
                    error = exc_info[1] if exc_info and len(exc_info) > 1 else None
                    failure_records.append({
                        "operation": getattr(function, "__name__", repr(function)),
                        "path": failed_path,
                        "error": "{}: {}".format(type(error).__name__, error),
                    })
                    _clear_file_attributes(failed_path)
                    try:
                        os.chmod(failed_path, 0o700)
                    except OSError:
                        pass
                    function(failed_path)

                shutil.rmtree(path, onerror=onerror)
        except Exception as exc:
            last_exc = exc
            if _is_retryable_cleanup_error(exc) and attempt < len(_REMOVE_RETRY_DELAYS):
                continue
            if _is_retryable_cleanup_error(exc) and allow_empty_residue:
                has_residue, residue_detail = _tree_has_residue(path)
                if not has_residue:
                    return True, (
                        "empty directory retained because Windows still holds a lock "
                        "({})"
                    ).format(residue_detail)
                failure_detail = _cleanup_failure_detail(
                    path, exc, attempt, failure_records,
                    cwd_before, cwd_after, cwd_moved,
                )
                return False, "{}; residue={}".format(failure_detail, residue_detail)
            return False, _cleanup_failure_detail(
                path, exc, attempt, failure_records,
                cwd_before, cwd_after, cwd_moved,
            )
        if not os.path.lexists(path):
            return True, "removed" if attempt == 1 else "removed after {} attempts".format(attempt)
        last_exc = OSError("path still exists after removal")
        if attempt >= len(_REMOVE_RETRY_DELAYS):
            if allow_empty_residue:
                has_residue, residue_detail = _tree_has_residue(path)
                if not has_residue:
                    return True, (
                        "empty directory retained because Windows still holds a lock "
                        "({})"
                    ).format(residue_detail)
                failure_detail = _cleanup_failure_detail(
                    path, last_exc, attempt, failure_records,
                    cwd_before, cwd_after, cwd_moved,
                )
                return False, "{}; residue={}".format(failure_detail, residue_detail)
            return False, _cleanup_failure_detail(
                path, last_exc, attempt, failure_records,
                cwd_before, cwd_after, cwd_moved,
            )
    return False, _cleanup_failure_detail(
        path, last_exc or OSError("removal did not complete"),
        len(_REMOVE_RETRY_DELAYS), [], cwd_before, cwd_after, cwd_moved,
    )


def _remove_sensitive_data_files(base_dir):
    """Remove sensitive state before attempting any directory-level cleanup."""
    base_dir = os.path.abspath(os.fspath(base_dir))
    removed = []
    for name in _SENSITIVE_DATA_NAMES:
        path = os.path.join(base_dir, name)
        if not os.path.lexists(path):
            continue
        cwd_before, cwd_after, cwd_moved = _prepare_cleanup_cwd(path)
        last_exc = None
        for attempt, delay in enumerate(_REMOVE_RETRY_DELAYS, start=1):
            if delay:
                time.sleep(delay)
            _clear_file_attributes(path)
            try:
                if os.path.islink(path):
                    os.unlink(path)
                else:
                    os.remove(path)
                removed.append(name)
                break
            except OSError as exc:
                last_exc = exc
                if not _is_retryable_cleanup_error(exc) or attempt >= len(_REMOVE_RETRY_DELAYS):
                    detail = _cleanup_failure_detail(
                        path, exc, attempt, [], cwd_before, cwd_after, cwd_moved,
                    )
                    return False, "sensitive data cleanup failed: {}".format(detail)
        if last_exc is not None and name not in removed:
            detail = _cleanup_failure_detail(
                path, last_exc, len(_REMOVE_RETRY_DELAYS), [],
                cwd_before, cwd_after, cwd_moved,
            )
            return False, "sensitive data cleanup failed: {}".format(detail)
    return True, "sensitive files removed: {}".format(", ".join(removed) or "none")


def _remove_payload(packaged, app_dir=None):
    app_dir = app_dir or common.APP_DIR
    if packaged:
        # The packaged uninstaller is executing from this payload. Inno removes
        # the retained app directory after this process exits.
        return True, "packaged payload retained until installer exits"
    if not os.path.isdir(app_dir):
        return True, "app payload already absent"
    acl_ok, acl_message = _grant_cleanup_acl(app_dir)
    if not acl_ok:
        return False, "could not grant app cleanup ACL: {}".format(acl_message)
    removed, message = _remove_tree(app_dir, allow_empty_residue=True)
    if not removed:
        return False, "could not remove app payload: {}".format(message)
    return True, "app payload removed"


def _remove_data(base_dir=None):
    base_dir = base_dir or common.BASE_DIR
    if not os.path.isdir(base_dir):
        return True, "data directory already absent"
    acl_ok, acl_message = _grant_cleanup_acl(base_dir)
    if not acl_ok:
        return False, "could not grant data cleanup ACL: {}".format(acl_message)
    sensitive_ok, sensitive_message = _remove_sensitive_data_files(base_dir)
    if not sensitive_ok:
        return False, sensitive_message
    logs_path = os.path.join(base_dir, "logs")
    logs_message = "already absent"
    if os.path.lexists(logs_path):
        logs_removed, logs_message = _remove_tree(logs_path, allow_empty_residue=True)
        if not logs_removed:
            return False, "could not remove logs: {}".format(logs_message)
    removed, message = _remove_tree(base_dir, allow_empty_residue=True)
    if not removed:
        return False, "could not remove data directory: {}".format(message)
    return True, "data directory removed ({}; logs_cleanup={}; tree_cleanup={})".format(
        sensitive_message, logs_message, message,
    )


def _remove_packaged_data():
    """Remove sensitive data while retaining the running app payload."""
    if not os.path.isdir(common.BASE_DIR):
        return True, "data directory already absent"
    acl_ok, acl_message = _grant_cleanup_acl(common.BASE_DIR)
    if not acl_ok:
        return False, "could not grant data cleanup ACL: {}".format(acl_message)

    sensitive_ok, sensitive_message = _remove_sensitive_data_files(common.BASE_DIR)
    if not sensitive_ok:
        return False, sensitive_message
    try:
        if os.path.isdir(common.LOG_DIR):
            removed, message = _remove_tree(common.LOG_DIR, allow_empty_residue=True)
            if not removed:
                return False, "could not remove logs: {}".format(message)
    except OSError as exc:
        return False, "could not remove logs: {}".format(exc)
    return True, "sensitive data removed ({}; logs_cleanup={})".format(
        sensitive_message, message if os.path.isdir(common.LOG_DIR) else "already absent",
    )


def _run_deferred_cleanup():
    """Retry one approved log tree after the original cleanup process exits."""
    cleanup_path = _argument_value(_CLEANUP_PATH_FLAG).strip().strip('"').strip("'")
    if not cleanup_path or not _is_known_log_path(cleanup_path):
        detail = "refusing deferred cleanup for unapproved path: {}".format(
            cleanup_path or "missing",
        )
        _write_external_uninstall_log(
            "[{}] UNINSTALL {}\n".format(common.now_str(), detail),
        )
        _write_recovery_result(
            "failed", exit_code=1, stage="deferred-cleanup", detail=detail,
        )
        return 1

    cleanup_path = os.path.abspath(cleanup_path)
    if os.path.islink(cleanup_path):
        detail = "refusing deferred cleanup of reparse/link path: {}".format(cleanup_path)
        _write_external_uninstall_log(
            "[{}] UNINSTALL {}\n".format(common.now_str(), detail),
        )
        _write_recovery_result(
            "failed", exit_code=1, stage="deferred-cleanup", detail=detail,
        )
        return 1

    cwd_before, cwd_after, cwd_moved = _prepare_cleanup_cwd(cleanup_path)
    if _path_is_within(cwd_after, cleanup_path):
        detail = (
            "refusing deferred cleanup because cwd remains inside target: "
            "target={}; cwd_before={}; cwd_after={}; cwd_moved={}"
        ).format(cleanup_path, cwd_before, cwd_after, cwd_moved)
        _write_external_uninstall_log(
            "[{}] UNINSTALL {}\n".format(common.now_str(), detail),
        )
        _write_recovery_result(
            "failed", exit_code=1, stage="deferred-cleanup", detail=detail,
        )
        return 1

    if not os.path.lexists(cleanup_path):
        detail = "deferred log cleanup already complete: {}".format(cleanup_path)
        _write_external_uninstall_log(
            "[{}] UNINSTALL {}\n".format(common.now_str(), detail),
        )
        _write_recovery_result(
            "success", exit_code=0, stage="deferred-cleanup", detail=detail,
        )
        return 0

    last_message = "cleanup did not complete"
    for attempt, delay in enumerate(_DEFERRED_CLEANUP_RETRY_DELAYS, start=1):
        if delay:
            time.sleep(delay)
        removed, message = _remove_tree(cleanup_path, allow_empty_residue=True)
        last_message = "attempt={}/{}; {}".format(
            attempt, len(_DEFERRED_CLEANUP_RETRY_DELAYS), message,
        )
        has_residue, residue_detail = _tree_has_residue(cleanup_path)
        if removed and not has_residue:
            detail = "deferred log cleanup complete: {}; {}".format(
                cleanup_path, last_message,
            )
            _write_external_uninstall_log(
                "[{}] UNINSTALL {}\n".format(common.now_str(), detail),
            )
            _write_recovery_result(
                "success", exit_code=0, stage="deferred-cleanup", detail=detail,
            )
            return 0
        if residue_detail:
            last_message = "{}; residue={}".format(last_message, residue_detail)

    detail = "deferred log cleanup failed: {}; {}".format(
        cleanup_path, last_message,
    )
    _write_external_uninstall_log(
        "[{}] UNINSTALL {}\n".format(common.now_str(), detail),
    )
    _write_recovery_result(
        "failed", exit_code=1, stage="deferred-cleanup", detail=detail,
    )
    return 1


def _remove_shortcut():
    try:
        desktop = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
        removed = []
        for name in (
            "KDQN TimeShield.lnk",
            "KDQN - Cai dat.lnk",
            "KDQN — Cài đặt.lnk",
        ):
            path = os.path.join(desktop, name)
            if os.path.exists(path):
                os.remove(path)
                removed.append(name)
        return True, "shortcut(s) removed: {}".format(len(removed))
    except Exception as exc:
        return False, "shortcut removal failed: {}".format(exc)


def _main_impl():
    _set_recovery_stage("elevation")
    if not ensure_elevated():
        _set_recovery_stage("elevation", "administrator rights required")
        _log_uninstall("uninstall refused: administrator rights required")
        return 1
    recovery = "--recovery" in sys.argv
    packaged = any(flag in sys.argv for flag in ("--packaged", "--keep-app", "--frozen"))
    _set_recovery_stage("detect-installation")
    if recovery:
        targets = _recovery_targets()
        if not targets:
            _set_recovery_stage("detect-installation", "no installation found")
            print("No KDQN installation was found; recovery has nothing to remove.")
            return 0
    else:
        targets = ["--legacy" in sys.argv]
    current_present = any(not legacy for legacy in targets)
    legacy_present = any(targets)

    print("=== KDQN TimeShield Uninstall ===")
    _log_uninstall(
        "uninstall started (packaged={}, elevated={})".format(
            packaged, common.is_elevated(),
        )
    )

    migrate_legacy_with_current_password = (
        recovery
        and current_present
        and legacy_present
        and os.path.exists(common.PASSWORD_PATH)
    )
    authorization_targets = targets
    if migrate_legacy_with_current_password:
        authorization_targets = [False]
    for legacy in authorization_targets:
        target_name = "legacy KDQN" if legacy else "KDQN TimeShield"
        _set_recovery_stage("authorization", target_name)
        if not authorize_uninstall(legacy=legacy):
            _set_recovery_stage("authorization", "{} password authorization failed".format(target_name))
            _log_uninstall("uninstall cancelled: password authorization failed")
            return 1
    if migrate_legacy_with_current_password:
        message = "legacy KDQN cleanup authorized by current KDQN TimeShield password"
        _set_recovery_stage("authorization", message)
        print("Current KDQN TimeShield password authorized cleanup of the legacy KDQN installation.")
        _log_uninstall(message)

    _set_recovery_stage("legacy-task-cleanup")
    legacy_ok, legacy_message = _cleanup_legacy_tasks()
    _set_recovery_stage("legacy-task-cleanup", legacy_message)
    print("[0] Legacy task cleanup: {}".format(legacy_message))
    _log_uninstall("legacy task cleanup: {}".format(legacy_message))
    if not legacy_ok:
        _log_uninstall("uninstall failed at legacy task cleanup: {}".format(legacy_message))
        print("ERROR: {}".format(legacy_message))
        print("Payload and data were preserved because a restart-capable task remains.")
        return 1

    _set_recovery_stage("process-stop")
    stopped, stop_message = stop_current_task()
    _set_recovery_stage("process-stop", stop_message)
    print("[1] Stop current task: {}".format(stop_message))
    _log_uninstall("process/task stop: {}".format(stop_message))
    if not stopped:
        _log_uninstall("uninstall failed at current task stop: {}".format(stop_message))
        print("ERROR: {}".format(stop_message))
        print("Payload and data were preserved because the guard may restart.")
        return 1

    _set_recovery_stage("task-delete")
    deleted, delete_message = delete_current_task()
    _set_recovery_stage("task-delete", delete_message)
    print("[2] Delete current task: {}".format(delete_message))
    _log_uninstall("current task deletion: {}".format(delete_message))
    if not deleted:
        _log_uninstall("uninstall failed at current task delete: {}".format(delete_message))
        print("ERROR: {}".format(delete_message))
        print("Payload and data were preserved.")
        return 1

    _set_recovery_stage("hosts-cleanup")
    cleared, _changed = hosts.remove_managed_zones(write=True)
    _set_recovery_stage("hosts-cleanup", "OK" if cleared else "hosts cleanup failed")
    print("[3] Remove hosts block zone: {}".format("OK" if cleared else "ERROR"))
    _log_uninstall("hosts cleanup: {}".format("OK" if cleared else "ERROR"))
    if not cleared:
        _log_uninstall("uninstall failed at hosts cleanup")
        return 1

    if current_present:
        _set_recovery_stage("firewall-cleanup")
        firewall_ok, firewall_message = _remove_firewall_rules()
        _set_recovery_stage("firewall-cleanup", firewall_message)
        print("[4] Remove TimeShield firewall rules: {}".format(firewall_message))
        _log_uninstall("TimeShield firewall cleanup: {}".format(firewall_message))
        if not firewall_ok:
            _log_uninstall("uninstall failed at firewall cleanup: {}".format(firewall_message))
            return 1
    if legacy_present:
        _set_recovery_stage("legacy-firewall-cleanup")
        legacy_firewall_ok, legacy_firewall_message = _remove_legacy_firewall_rules()
        _set_recovery_stage("legacy-firewall-cleanup", legacy_firewall_message)
        print("[4] Remove legacy KDQN firewall rules: {}".format(legacy_firewall_message))
        _log_uninstall("legacy firewall cleanup: {}".format(legacy_firewall_message))
        if not legacy_firewall_ok:
            _log_uninstall(
                "uninstall failed at legacy firewall cleanup: {}".format(legacy_firewall_message)
            )
            return 1

    _set_recovery_stage("restore-policies")
    windows.set_taskmanager_disabled(False)
    if legacy_present:
        windows.set_legacy_taskmanager_disabled(False)
    network.remove_doh_policies()
    windows.unregister_overlay_autostart()
    print("[5] Restore session policies and DNS settings: OK")
    _log_uninstall("session policies, DNS, and overlay autostart restored")

    external_logging_only = True
    for legacy in targets:
        _set_recovery_stage("payload-cleanup", "legacy" if legacy else "current")
        if legacy:
            base_dir = common.LEGACY_BASE_DIR
            payload_ok, payload_message = _remove_payload(
                False, app_dir=os.path.join(base_dir, "app")
            )
        else:
            base_dir = common.BASE_DIR
            keep_payload = packaged and not recovery
            payload_ok, payload_message = _remove_payload(keep_payload)
        _set_recovery_stage("payload-cleanup", payload_message)
        print("[6] Payload {}: {}".format(base_dir, payload_message))
        _log_uninstall(
            "payload cleanup {}: {}".format(base_dir, payload_message),
            external_only=external_logging_only,
        )
        if not payload_ok:
            _log_uninstall(
                "uninstall failed at payload cleanup: {}".format(payload_message),
                external_only=external_logging_only,
            )
            return 1

        _set_recovery_stage("data-cleanup", base_dir)
        if legacy or not (packaged and not recovery):
            data_ok, data_message = _remove_data(base_dir=base_dir)
        else:
            data_ok, data_message = _remove_packaged_data()
        _set_recovery_stage("data-cleanup", data_message)
        print("[7] Data {}: {}".format(base_dir, data_message))
        _log_uninstall(
            "data cleanup {}: {}".format(base_dir, data_message),
            external_only=True,
        )
        if not data_ok:
            _log_uninstall(
                "uninstall failed at data cleanup: {}".format(data_message),
                external_only=True,
            )
            return 1

    _set_recovery_stage("shortcut-cleanup")
    shortcut_ok, shortcut_message = _remove_shortcut()
    _set_recovery_stage("shortcut-cleanup", shortcut_message)
    print("[8] Shortcut: {}".format(shortcut_message))
    _log_uninstall(
        "shortcut cleanup: {}".format(shortcut_message),
        external_only=True,
    )
    if not shortcut_ok:
        print("WARNING: {}".format(shortcut_message))
        _log_uninstall(
            "uninstall shortcut warning: {}".format(shortcut_message),
            external_only=True,
        )
    print("Uninstall complete.")
    _set_recovery_stage("complete", "uninstall complete")
    _log_uninstall("uninstall complete", final=True)
    return 0


def main():
    if _DEFERRED_CLEANUP_FLAG in sys.argv:
        try:
            result = _run_deferred_cleanup()
            try:
                return int(result)
            except (TypeError, ValueError):
                detail = "deferred cleanup returned invalid exit code: {!r}".format(result)
        except BaseException as exc:
            detail = "{}: {}".format(type(exc).__name__, exc)
        _set_recovery_stage("deferred-cleanup", detail)
        _write_external_uninstall_log(
            "[{}] UNINSTALL deferred cleanup failed: {}\n".format(
                common.now_str(), detail,
            ),
        )
        _write_recovery_result(
            "failed", exit_code=1, stage=_RECOVERY_STAGE, detail=_RECOVERY_DETAIL,
        )
        return 1
    cwd_before, cwd_after, cwd_moved, cwd_safe = _prepare_uninstaller_cwd()
    cwd_detail = "uninstaller entry; cwd_before={}; cwd_after={}; cwd_moved={}".format(
        cwd_before, cwd_after, cwd_moved,
    )
    _set_recovery_stage("startup", cwd_detail)
    _write_recovery_result("running", stage=_RECOVERY_STAGE, detail=_RECOVERY_DETAIL)
    _log_uninstall(
        "uninstaller entry (argv={!r})".format(sys.argv[1:]),
    )
    if not cwd_safe:
        detail = (
            "refusing cleanup because uninstaller cwd remains inside an install tree; "
            "cwd_before={}; cwd_after={}; cwd_moved={}".format(
                cwd_before, cwd_after, cwd_moved,
            )
        )
        _set_recovery_stage("startup", detail)
        _log_uninstall("uninstall stopped: {}".format(detail), final=True)
        _write_recovery_result(
            "failed",
            exit_code=1,
            stage=_RECOVERY_STAGE,
            detail=_RECOVERY_DETAIL,
        )
        return 1
    try:
        result = _main_impl()
        if result is None:
            _write_recovery_result(
                "success",
                exit_code=0,
                stage=_RECOVERY_STAGE,
                detail=_RECOVERY_DETAIL,
            )
            return 0
        try:
            code = int(result)
        except (TypeError, ValueError):
            _log_uninstall(
                "uninstaller returned an invalid exit code: {!r}".format(result),
                final=True,
            )
            _set_recovery_stage("return-contract", "invalid exit code: {!r}".format(result))
            _write_recovery_result(
                "failed",
                exit_code=1,
                stage=_RECOVERY_STAGE,
                detail=_RECOVERY_DETAIL,
            )
            return 1
        _write_recovery_result(
            "success" if code == 0 else "failed",
            exit_code=code,
            stage=_RECOVERY_STAGE,
            detail=_RECOVERY_DETAIL,
        )
        return code
    except SystemExit as exc:
        code = exc.code
        if code is None:
            code = 0
        elif not isinstance(code, int):
            code = 1
        failure_stage = _RECOVERY_STAGE
        _set_recovery_stage(failure_stage, "SystemExit({})".format(code))
        _log_uninstall(
            "uninstaller stopped with SystemExit({})".format(code),
            final=True,
        )
        _write_recovery_result(
            "success" if code == 0 else "failed",
            exit_code=code,
            stage=_RECOVERY_STAGE,
            detail=_RECOVERY_DETAIL,
        )
        return code
    except BaseException as exc:
        failure_stage = _RECOVERY_STAGE
        _set_recovery_stage(
            failure_stage,
            "{}: {}".format(type(exc).__name__, exc),
        )
        _log_uninstall(
            "uninstaller crashed: {}: {}".format(type(exc).__name__, exc),
            final=True,
        )
        _write_recovery_result(
            "failed",
            exit_code=1,
            stage=_RECOVERY_STAGE,
            detail=_RECOVERY_DETAIL,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
