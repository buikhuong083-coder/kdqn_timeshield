# -*- coding: utf-8 -*-
"""Watchdog — đảm bảo guard.py luôn chạy.

Được Task Scheduler gọi lúc hệ thống khởi động và lặp lại mỗi phút. Chạy vài
giây rồi thoát. Nếu không thấy tiến trình guard nào đang chạy, nó kích hoạt
lại task KDQN-Guard (schtasks /run) — guard tự hồi sinh sau ≤ 1 phút kể cả khi
bị con tắt hoặc crash.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lib.common as common
import lib.windows as windows

GUARD_MARKER = "guard.py"
TASK_GUARD = common.TASK_GUARD


def guard_alive():
    """True nếu có tiến trình python đang chạy guard.py."""
    rc, out, _ = common.run_cmd(["tasklist", "/FO", "CSV", "/NH"], timeout=20)
    if rc != 0:
        return True  # không xác định được -> coi như còn sống (tránh spam)
    for line in out.splitlines():
        if GUARD_MARKER in line.lower():
            return True
    # Trường hợp tasklist không hiện do quyền — kiểm tra qua WMIC
    rc2, out2, _ = common.run_cmd(
        ["wmic", "process", "where", "name='pythonw.exe'", "get", "CommandLine"],
        timeout=20,
    )
    if rc2 == 0 and GUARD_MARKER in out2.lower():
        return True
    return False


def main():
    if not common.is_elevated():
        common.log("Watchdog không elevated — bỏ qua", tag="WATCH")
        return

    alive = guard_alive()
    if alive:
        return

    common.log("Guard không chạy — hồi sinh qua Task Scheduler", tag="WATCH")
    rc, out, err = common.run_cmd(["schtasks", "/run", "/tn", TASK_GUARD], timeout=20)
    if rc == 0:
        common.log("Đã kích hoạt lại {}".format(TASK_GUARD), tag="WATCH")
    else:
        common.log("Không kích hoạt được {}: {} {}".format(TASK_GUARD, out, err), tag="WATCH")
        # Fallback: khởi chạy trực tiếp (không cần task)
        common.relaunch_elevated([common.GUARD_SCRIPT], wait=False)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        common.log("Watchdog lỗi: {}".format(e), tag="WATCH")
