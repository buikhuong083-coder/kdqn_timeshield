# -*- coding: utf-8 -*-
"""Frozen recovery authority used before replacing a broken installation."""
import os
import sys
import tempfile
import traceback
from datetime import datetime

ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _result_path():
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


def _write_result(status, exit_code, stage, detail):
    recovery_pid = os.getpid()
    payload = "\n".join(
        (
            "status={}".format(status),
            "stage={}".format(stage),
            "timestamp={}".format(datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "pid={}".format(recovery_pid),
            "pid_role=uninstaller",
            "recovery_pid={}".format(recovery_pid),
            "exit_code={}".format(exit_code),
            "detail={}".format(str(detail or "").replace("\r", " ").replace("\n", " | ")),
        )
    ) + "\n"
    path = _result_path()
    temporary_path = "{}.tmp-{}".format(path, os.getpid())
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(temporary_path, "w", encoding="utf-8") as stream:
            stream.write(payload)
        os.replace(temporary_path, path)
        return
    except Exception:
        try:
            if os.path.exists(temporary_path):
                os.remove(temporary_path)
        except OSError:
            pass
    try:
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(payload)
    except Exception:
        pass


def _write_bootstrap_error(exc):
    payload = "\n=== bootstrap failure ===\n{}\n{}".format(
        exc, traceback.format_exc(),
    )
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    paths = (
        os.path.join(programdata, "KDQN-TimeShield-recovery-bootstrap.log"),
        os.path.join(tempfile.gettempdir(), "KDQN-TimeShield-recovery-bootstrap.log"),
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


try:
    import uninstall
except Exception as exc:
    _write_bootstrap_error(exc)
    _write_result("failed", 1, "bootstrap-import", "{}: {}".format(type(exc).__name__, exc))
    sys.exit(1)


if __name__ == "__main__":
    if "--recovery" not in sys.argv and "--deferred-cleanup" not in sys.argv:
        sys.argv.append("--recovery")
    try:
        exit_code = uninstall.main()
    except BaseException as exc:
        _write_bootstrap_error(exc)
        _write_result("failed", 1, "bootstrap-runtime", "{}: {}".format(type(exc).__name__, exc))
        exit_code = 1
    if exit_code is None:
        exit_code = 0
    elif not isinstance(exit_code, int):
        exit_code = 1
    sys.exit(exit_code)
