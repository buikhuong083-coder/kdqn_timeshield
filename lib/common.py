# -*- coding: utf-8 -*-
"""Tiện ích dùng chung: đường dẫn cố định, nhật ký, kiểm tra quyền, chạy lệnh.

Mọi đường dẫn quan trọng đều cố định dưới C:\\ProgramData\\KDQN để giữ tính toàn
vẹn (guard luôn biết cấu hình nằm ở đâu, không phụ thuộc máy nào).
"""
import ctypes
import os
import sys
import time
from datetime import datetime

PROGRAMDATA = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
BASE_DIR = os.path.join(PROGRAMDATA, "KDQN")

CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
SECRET_PATH = os.path.join(BASE_DIR, "secret.key")
PASSWORD_PATH = os.path.join(BASE_DIR, "admin.hash")
LOG_DIR = os.path.join(BASE_DIR, "logs")

# Đường dẫn các script trong repo (thư mục dự án)
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD_SCRIPT = os.path.join(PROJECT_DIR, "guard.py")
WATCHDOG_SCRIPT = os.path.join(PROJECT_DIR, "watchdog.py")
ADMIN_SCRIPT = os.path.join(PROJECT_DIR, "guard_admin.py")

TASK_GUARD = "KDQN-Guard"
TASK_WATCHDOG = "KDQN-Watchdog"
FIREWALL_PREFIX = "KDQN-"


def is_elevated():
    """True nếu tiến trình hiện tại đang chạy với quyền Administrator (elevated)."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg, tag="KDQN"):
    """Ghi một dòng vào stderr + file nhật ký hàng ngày dưới ProgramData."""
    line = "[{}] {} {}".format(now_str(), tag, msg)
    try:
        sys.stderr.write(line + "\n")
    except Exception:
        pass
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        path = os.path.join(LOG_DIR, "kdqn-{}.log".format(datetime.now().strftime("%Y%m%d")))
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def run_cmd(args, timeout=30, capture=True):
    """Chạy lệnh hệ thống; trả về (returncode, stdout, stderr).

    Không raise — lỗi được trả về để người gọi xử lý.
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
    """Chạy lại chương trình hiện tại với quyền admin (UAC prompt)."""
    import subprocess
    pythonw = sys.executable
    params = " ".join(['"{}"'.format(p) for p in [pythonw] + list(args)])
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", pythonw, params, cwd or PROJECT_DIR, 1
        )
        return ret > 32
    except Exception as e:
        log("relaunch_elevated fail: {}".format(e))
        return False


def monotonic_secs():
    """Giây monotonic từ khi boot — mốc tuyệt đối để so chéo đồng hồ."""
    return time.monotonic()
