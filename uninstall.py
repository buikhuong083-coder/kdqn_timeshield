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
    packaged = any(flag in sys.argv for flag in ("--packaged", "--keep-app", "--frozen"))

    print("=== KDQN TimeShield Uninstall ===")

    # 1) Kill running guard. M3: only kill if the PID is actually a live guard
    #    (is_pid_guard identity check) — a recycled PID after a crash/reboot
    #    points at an unrelated process and must never be force-killed.
    try:
        if os.path.exists(common.GUARD_PID_FILE):
            with open(common.GUARD_PID_FILE, "r") as f:
                pid = f.read().strip()
            if pid:
                windows.kill_guard_pid(pid)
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
    # M11: legacy "KDQN Security" installs created rules with the old "KDQN-"
    # prefix. Those are never matched by list_blocked() (which filters on
    # "KDQN-TimeShield-"), so a rebranded machine kept stale rules forever.
    legacy = firewall.list_blocked(prefix="KDQN-")
    for name in legacy:
        ok_fw, _ = firewall.remove_block_by_full_name(name)
        if ok_fw:
            deleted += 1
    print("[3] Delete firewall rules -> {} rule(s) removed".format(deleted))

    # 4) Hosts: remove KDQN TimeShield block zone
    ok, changed = hosts.apply([], write=True)
    print("[4] Remove hosts block zone ->", "OK" if ok else "ERROR")

    # 5/6) Payload vs data cleanup.
    # Packaged mode keeps the app payload (the running Uninstaller.exe lives
    # inside it and Windows cannot delete a running executable's directory),
    # but MUST still wipe the sensitive data files. Otherwise secret.key,
    # admin.hash, config.json, and logs survive "uninstall" both when invoked
    # from the GUI and via Inno — whose dirifempty({app}) then also fails
    # silently because the leftover files keep BASE_DIR non-empty.
    if packaged:
        removed = []
        for data_path in (common.CONFIG_PATH, common.SECRET_PATH,
                          common.PASSWORD_PATH, common.GUARD_PID_FILE):
            try:
                if os.path.exists(data_path):
                    os.remove(data_path)
                    removed.append(os.path.basename(data_path))
            except OSError:
                pass
        try:
            import shutil as _shutil
            if os.path.isdir(common.LOG_DIR):
                _shutil.rmtree(common.LOG_DIR, ignore_errors=True)
                removed.append("logs/")
        except Exception:
            pass

        # H2b: GUI-driven uninstall has no Inno after it, so the payload must
        # be removed here (unless --keep-app is set, i.e. Inno is orchestrating
        # and will delete {app}\app via [UninstallDelete] after we exit).
        keep_app = "--keep-app" in sys.argv
        if not keep_app and os.path.exists(common.APP_DIR):
            common.run_cmd(["icacls", common.APP_DIR, "/grant", "*S-1-5-32-544:F", "/T"])
            try:
                import shutil
                shutil.rmtree(common.APP_DIR, ignore_errors=True)
                removed.append("app/")
            except Exception as e:
                print("[5] Error deleting app dir:", e)

        print("[5] {} app payload.".format("Retained for installer cleanup" if keep_app else "Deleted"))
        print("[6] Removed sensitive data files: {}".format(", ".join(removed) or "none present"))
    elif os.path.exists(common.APP_DIR):
        # Administrators only have M (no DELETE on directory) -> grant F before deleting
        common.run_cmd(["icacls", common.APP_DIR, "/grant", "*S-1-5-32-544:F", "/T"])
        try:
            import shutil
            shutil.rmtree(common.APP_DIR, ignore_errors=True)
            print("[5] Deleted", common.APP_DIR)
        except Exception as e:
            print("[5] Error deleting app dir:", e)

    # 6) Source mode: delete the whole data directory (includes any leftover
    # payload). Packaged mode already wiped data files above; Inno removes
    # the retained {app}\app payload after this process exits.
    if not packaged and os.path.exists(common.BASE_DIR):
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
