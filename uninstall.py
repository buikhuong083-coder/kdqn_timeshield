# -*- coding: utf-8 -*-
"""Gỡ cài đặt KDQN Security (cần quyền admin).

Dọn: Task Scheduler (guard + watchdog), firewall rules KDQN-*, vùng chặn trong
hosts, thư mục ProgramData\\KDQN, và bật lại Task Manager.
"""
import ctypes
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lib.common as common
import lib.firewall as firewall
import lib.hosts as hosts
import lib.windows as windows


def ensure_elevated():
    if common.is_elevated():
        return True
    params = '"{}" "{}"'.format(sys.executable, __file__)
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, common.PROJECT_DIR, 1)
    if ret > 32:
        sys.exit(0)
    print("Không nâng quyền được — gỡ cài đặt bị hủy.")
    sys.exit(1)


def main():
    ensure_elevated()

    print("=== Gỡ cài đặt KDQN Security ===")

    # 1) Task Scheduler
    for task in (common.TASK_GUARD, common.TASK_WATCHDOG):
        rc, out, err = common.run_cmd(["schtasks", "/Delete", "/F", "/TN", task])
        print("[1] Xóa task", task, "->", "OK" if rc == 0 else ("LỖI: " + (err or out).strip()[:80]))

    # 2) Firewall rules KDQN-*
    rc, out, err = common.run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule",
                                   "name=" + firewall._PREFIX + "all"])
    print("[2] Xóa firewall rules ->", "OK" if rc == 0 else ("LỖI: " + (err or out).strip()[:80]))

    # 3) Hosts: xóa vùng chặn KDQN
    ok, changed = hosts.apply([], write=True)
    print("[3] Xóa vùng chặn hosts ->", "OK" if ok else "LỖI")

    # 4) Xóa thư mục dữ liệu
    if os.path.exists(common.BASE_DIR):
        try:
            import shutil
            shutil.rmtree(common.BASE_DIR, ignore_errors=True)
            print("[4] Đã xóa", common.BASE_DIR)
        except Exception as e:
            print("[4] Lỗi xóa thư mục:", e)

    # 5) Bật lại Task Manager
    windows.set_taskmanager_disabled(False)
    print("[5] Đã bật lại Task Manager.")

    # 6) Xóa shortcut
    try:
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        for name in ("KDQN - Cai dat.lnk", "KDQN — Cài đặt.lnk"):
            p = os.path.join(desktop, name)
            if os.path.exists(p):
                os.remove(p)
        print("[6] Đã xóa shortcut.")
    except Exception:
        pass

    print()
    print("Đã gỡ cài đặt xong.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
