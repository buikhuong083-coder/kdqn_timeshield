# -*- coding: utf-8 -*-
"""KDQN TimeShield uninstaller (requires admin rights).

Cleans up: running guard, app dir, data dir, firewall rules KDQN-TimeShield-*,
hosts block zone, legacy Task Scheduler tasks, and re-enables Task Manager.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lib.common as common
import lib.firewall as firewall
import lib.hosts as hosts
import lib.network as network
import lib.windows as windows


def ensure_elevated():
    if common.is_elevated():
        return True
    print("ERROR: Administrator rights required to uninstall KDQN TimeShield.")
    print("Right-click uninstall.py -> Run as administrator.")
    sys.exit(1)


def main():
    ensure_elevated()

    print("=== KDQN TimeShield Uninstall ===")

    # 1) Kill running guard
    try:
        if os.path.exists(common.GUARD_PID_FILE):
            with open(common.GUARD_PID_FILE, "r") as f:
                pid = f.read().strip()
            if pid:
                common.run_cmd(["taskkill", "/F", "/PID", pid])
            os.remove(common.GUARD_PID_FILE)
        print("[1] Guard stopped")
    except Exception as e:
        print("[1] Guard: {}".format(e))

    # 2) Delete legacy Task Scheduler tasks
    for task in ("KDQN-Guard", "KDQN-Watchdog"):
        rc, out, err = common.run_cmd(["schtasks", "/Delete", "/F", "/TN", task])
        status = "OK" if rc == 0 else "not found/skipped"
        print("[2] Delete task {} -> {}".format(task, status))

    # 3) Delete all firewall rules matching KDQN-TimeShield-* prefix.
    #    Old code used 'name=KDQN-TimeShield-all' which netsh treats as a
    #    literal rule name (not a wildcard) — nothing was deleted. Now we
    #    list all rules, filter by prefix, and delete each one by full name.
    rule_names = firewall.list_blocked()
    deleted = 0
    for name in rule_names:
        ok_fw, _ = firewall.remove_block_by_full_name(name)
        if ok_fw:
            deleted += 1
    print("[3] Delete firewall rules -> {} rule(s) removed".format(deleted))

    # 4) Hosts: remove KDQN TimeShield block zone
    ok, changed = hosts.apply([], write=True)
    print("[4] Remove hosts block zone ->", "OK" if ok else "ERROR")

    # 5) Delete app dir
    if os.path.exists(common.APP_DIR):
        # Administrators only have M (no DELETE on directory) -> grant F before deleting
        common.run_cmd(["icacls", common.APP_DIR, "/grant", "*S-1-5-32-544:F", "/T"])
        try:
            import shutil
            shutil.rmtree(common.APP_DIR, ignore_errors=True)
            print("[5] Deleted", common.APP_DIR)
        except Exception as e:
            print("[5] Error deleting app dir:", e)

    # 6) Delete data directory
    if os.path.exists(common.BASE_DIR):
        common.run_cmd(["icacls", common.BASE_DIR, "/grant", "*S-1-5-32-544:F", "/T"])
        try:
            import shutil
            shutil.rmtree(common.BASE_DIR, ignore_errors=True)
            print("[6] Deleted", common.BASE_DIR)
        except Exception as e:
            print("[6] Error deleting data directory:", e)

    # 7) Re-enable Task Manager
    windows.set_taskmanager_disabled(False)
    print("[7] Task Manager re-enabled.")

    # 7b) Remove DoH policy
    network.remove_doh_policies()
    print("[7b] DNS-over-HTTPS policy removed.")

    # 8) Delete shortcut (old + new names)
    try:
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        for name in ("KDQN TimeShield.lnk", "KDQN - Cai dat.lnk", "KDQN — Cài đặt.lnk"):
            p = os.path.join(desktop, name)
            if os.path.exists(p):
                os.remove(p)
        print("[8] Deleted shortcut.")
    except Exception:
        pass

    print()
    print("Uninstall complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
