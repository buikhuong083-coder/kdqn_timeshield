# -*- coding: utf-8 -*-
"""KDQN TimeShield installer.

Installation establishes the protected app, applies the configured blocking
state, creates the one current Task Scheduler task, starts it, and verifies
the result before reporting success.
"""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.crypto as crypto
import lib.firewall as firewall
import lib.hosts as hosts
import lib.network as network
import lib.tasks as tasks
import lib.verify as verify
import lib.windows as windows


_INSTALL_LOG = os.path.join(common.LOG_DIR, "install.log")


def ensure_elevated():
    if common.is_elevated():
        return True
    print("ERROR: Administrator privileges required for installation.")
    print("Run install.bat or start the installer as Administrator.")
    raise SystemExit(1)


def _append_install_log(message):
    line = "[{}] {}\n".format(common.now_str(), message)
    paths = (
        _INSTALL_LOG,
        os.path.join(tempfile.gettempdir(), "KDQN-TimeShield-install.log"),
    )
    for path in paths:
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "a", encoding="utf-8") as stream:
                stream.write(line)
            return path
        except Exception:
            continue
    return None


def _pythonw():
    path = common.get_pythonw_path()
    if not path:
        raise RuntimeError("pythonw.exe not found")
    return path


def _run_icacls(args, path):
    """Run an ACL mutation and fail closed when Windows rejects it."""
    rc, out, err = common.run_cmd(["icacls"] + list(args), timeout=30)
    if rc != 0:
        detail = (err or out or "unknown error").strip()[:240]
        raise RuntimeError("ACL update failed for {}: {}".format(path, detail))
    return out


def _grant_admin_write(path):
    if not os.path.exists(path):
        raise RuntimeError("cannot grant ACL write access; path is missing: {}".format(path))
    _run_icacls(
        [path, "/grant", "*S-1-5-32-544:(OI)(CI)M"],
        path,
    )


def _apply_app_acl(packaged):
    directories = [common.APP_DIR]
    directories.append(os.path.join(common.APP_DIR, "Admin" if packaged else "lib"))
    if packaged:
        directories.append(os.path.join(common.APP_DIR, "Guard"))
        directories.append(os.path.join(common.APP_DIR, "Overlay"))
    for directory in directories:
        commands = [
            ["icacls", directory, "/inheritance:r"],
            ["icacls", directory, "/remove", "*S-1-5-32-544"],
            ["icacls", directory, "/remove", "*S-1-1-0"],
            ["icacls", directory, "/grant", "*S-1-5-18:(OI)(CI)F",
             "/grant", "*S-1-5-32-544:(OI)(CI)M", "/grant", "*S-1-1-0:(OI)(CI)RX"],
        ]
        for command in commands:
            _run_icacls(command[1:], directory)


def _resolve_task_action(packaged):
    """Resolve and enforce the requested source/frozen task action mode."""
    action = tasks.resolve_guard_action(packaged=packaged, require_exists=True)
    if not action:
        raise RuntimeError("installed guard action is missing")
    if bool(action.get("frozen")) != bool(packaged):
        mode = "packaged" if packaged else "source"
        actual = "packaged" if action.get("frozen") else "source"
        raise RuntimeError(
            "guard action mode mismatch: expected {}, found {}".format(mode, actual)
        )
    return action


def make_shortcut(packaged=False):
    """Create the admin shortcut, using COM then a cscript fallback."""
    # The packaged installer intentionally has no pywin32 dependency. Use the
    # Windows-native script path directly instead of logging an avoidable import
    # warning before reaching the same fallback.
    if packaged:
        return make_shortcut_manual(packaged=True)
    try:
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        os.makedirs(desktop, exist_ok=True)
        target = common.get_frozen_admin_path() if packaged else _pythonw()
        arguments = "" if packaged else '"{}"'.format(os.path.join(common.APP_DIR, "guard_admin.py"))
        shortcut = os.path.join(desktop, "KDQN TimeShield.lnk")
        shell = win32com.client.Dispatch("WScript.Shell")
        link = shell.CreateShortcut(shortcut)
        link.TargetPath = target
        link.Arguments = arguments
        link.WorkingDirectory = common.APP_DIR if packaged else common.PROJECT_DIR
        link.IconLocation = "%SystemRoot%\\System32\\imageres.dll,68"
        link.Description = "KDQN TimeShield - Admin"
        link.Save()
        return True
    except Exception as exc:
        _append_install_log("shortcut COM failed: {}".format(exc))
        return make_shortcut_manual(packaged=packaged)


def make_shortcut_manual(packaged=False):
    vbs_path = None
    try:
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        os.makedirs(desktop, exist_ok=True)
        target = common.get_frozen_admin_path() if packaged else _pythonw()
        arguments = "" if packaged else os.path.join(common.APP_DIR, "guard_admin.py")
        working = common.APP_DIR if packaged else common.PROJECT_DIR
        vbs_path = os.path.join(tempfile.gettempdir(), "kdqn_timeshield_shortcut.vbs")
        script = (
            'Set oWS = CreateObject("WScript.Shell")\n'
            'Set sc = oWS.CreateShortcut(oWS.SpecialFolders("Desktop") & "\\KDQN TimeShield.lnk")\n'
            'sc.TargetPath = "{target}"\n'
            'sc.Arguments = "{arguments}"\n'
            'sc.WorkingDirectory = "{working}"\n'
            'sc.Description = "KDQN TimeShield - Admin"\n'
            'sc.Save\n'
        ).format(target=target.replace('"', '""'), arguments=arguments.replace('"', '""'), working=working.replace('"', '""'))
        with open(vbs_path, "w", encoding="utf-8") as stream:
            stream.write(script)
        rc, _out, _err = common.run_cmd(["cscript", "//nologo", vbs_path])
        return rc == 0
    except Exception as exc:
        _append_install_log("shortcut fallback failed: {}".format(exc))
        return False
    finally:
        if vbs_path:
            try:
                os.remove(vbs_path)
            except OSError:
                pass


def create_firewall_rules(cfg=None):
    """Create rules for default and configured executable paths.

    Missing game executables are valid skips; an existing executable whose
    rule cannot be created is a protection failure.
    """
    created = 0
    skipped = 0
    failures = []
    configured_paths = list((cfg or {}).get("blocked_exe_paths", []))
    seen_paths = set()
    for path in blocklists.DEFAULT_GAME_EXE_PATHS:
        seen_paths.add(os.path.normcase(os.path.abspath(path)).casefold())
        if not os.path.exists(path):
            skipped += 1
            continue
        ok, message = firewall.add_block(path, os.path.splitext(os.path.basename(path))[0])
        if ok:
            created += 1
        else:
            failures.append("{}: {}".format(path, message))
    for path in configured_paths:
        normalized = os.path.normcase(os.path.abspath(path)).casefold()
        if normalized in seen_paths:
            continue
        seen_paths.add(normalized)
        if not os.path.isfile(path):
            failures.append("{}: executable not found".format(path))
            continue
        ok, message = firewall.add_block(
            path,
            firewall.path_rule_name(path)[len(common.FIREWALL_PREFIX):],
        )
        if ok:
            created += 1
        else:
            failures.append("{}: {}".format(path, message))
    return created, skipped, failures


def _load_or_create_config():
    """Return a valid config and whether a write/migration is needed."""
    if not os.path.exists(common.CONFIG_PATH):
        cfg = config.default_config()
        config.save_config(cfg, acl=False)
        return cfg, True

    cfg, ok = config.load_validated()
    if not ok:
        raise RuntimeError("existing config is invalid; it was not overwritten")
    lifecycle_missing = "blocking_enabled" not in (config.load_config() or {}) or "expiry_lock_state" not in (config.load_config() or {})
    if lifecycle_missing:
        config.save_config(cfg, acl=False)
    return cfg, lifecycle_missing


def _ensure_password():
    if os.path.exists(common.PASSWORD_PATH):
        try:
            with open(common.PASSWORD_PATH, "r", encoding="utf-8") as stream:
                raw = stream.read().strip()
            salt_hex, digest_hex = raw.split("$", 1)
            if (len(salt_hex) != 32 or len(digest_hex) != 64
                    or len(bytes.fromhex(salt_hex)) != 16
                    or len(bytes.fromhex(digest_hex)) != 32):
                raise RuntimeError("admin.hash is malformed")
        except ValueError:
            raise RuntimeError("admin.hash is malformed")
        except OSError as exc:
            raise RuntimeError("cannot read admin.hash: {}".format(exc))
        return False
    if "--noninteractive" in sys.argv:
        raise RuntimeError("--noninteractive requires an existing admin password")
    while True:
        first = input("Admin password: ").strip()
        if not first:
            print("Password cannot be empty.")
            continue
        second = input("Confirm password: ").strip()
        if first != second:
            print("Passwords do not match.")
            continue
        break
    os.makedirs(os.path.dirname(common.PASSWORD_PATH), exist_ok=True)
    with open(common.PASSWORD_PATH, "w", encoding="utf-8") as stream:
        stream.write(crypto.hash_password(first))
    return True


def _kill_configured_processes(cfg):
    """Stop already-running configured apps before the task starts."""
    processes, _domains = blocklists.get_effective_blocklists(cfg)
    try:
        running = windows.get_running_processes()
    except Exception as exc:
        return False, "could not inspect running processes: {}".format(exc)
    if running is None:
        return False, "could not verify running processes"

    running_lower = {str(name).lower().replace(".exe", "") for name in running}
    failures = []
    for name in processes:
        normalized = str(name).strip().lower().replace(".exe", "")
        if not normalized or normalized not in running_lower:
            continue
        image = normalized + ".exe"
        try:
            ok, message = windows.kill_process(image)
        except Exception as exc:
            ok, message = False, str(exc)
        if not ok:
            failures.append("{}: {}".format(image, message))
    if failures:
        return False, "process blocking failed: {}".format("; ".join(failures))
    return True, "configured running processes checked"


def _apply_desired_blocking(cfg):
    enabled = cfg.get("blocking_enabled", True) is not False
    _processes, domains = blocklists.get_effective_blocklists(cfg)
    if enabled:
        process_ok, process_message = _kill_configured_processes(cfg)
        if not process_ok:
            return False, process_message
    ok_hosts, _changed = hosts.apply(domains if enabled else [], write=True)
    if not ok_hosts:
        return False, "hosts blocklist could not be applied"
    configured_paths = cfg.get("blocked_exe_paths", [])
    if configured_paths:
        firewall_ok, firewall_detail = firewall.reconcile(
            enabled, program_paths=configured_paths,
        )
    else:
        firewall_ok, firewall_detail = firewall.reconcile(enabled)
    if not firewall_ok:
        return False, "firewall reconciliation failed: {}".format(firewall_detail)
    if enabled:
        doh_ok, doh_message = network.apply_doh_policies()
        if not doh_ok:
            return False, "DNS-over-HTTPS policy failed: {}".format(doh_message)
    return True, "blocking state applied"


def _task_missing(message):
    text = str(message).casefold()
    return any(token in text for token in (
        "not found", "cannot find", "does not exist", "specified file",
        "no instance", "not running", "not currently running",
    ))


def _cleanup_legacy_tasks():
    """Remove legacy restart-capable tasks before starting the current task."""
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


def _verify_install(cfg, packaged):
    _processes, domains = blocklists.get_effective_blocklists(cfg)
    expected_hosts = domains if cfg.get("blocking_enabled", True) else []
    expected_firewall_names = sorted({
        os.path.splitext(os.path.basename(path))[0]
        for path in blocklists.DEFAULT_GAME_EXE_PATHS
        if os.path.isfile(path)
    })
    expected_firewall_rule_names = [
        firewall.path_rule_name(path)
        for path in cfg.get("blocked_exe_paths", [])
        if os.path.isfile(path)
    ]
    results = verify.run_all(
        expected_hosts=expected_hosts,
        expected_firewall_names=expected_firewall_names,
        expected_firewall_rule_names=expected_firewall_rule_names,
        packaged=packaged,
    )
    return verify.format_summary(results, exit_on_required_fail=False)


def main():
    check_only = "--check" in sys.argv
    packaged = "--frozen" in sys.argv or common.is_frozen()
    if check_only:
        results = verify.run_all(packaged=packaged)
        return 0 if verify.format_summary(results, exit_on_required_fail=False) else 1

    ensure_elevated()
    print("=== KDQN TimeShield Installation ===")
    _append_install_log("=== install started (packaged={}, elevated={}) ===".format(packaged, common.is_elevated()))

    try:
        ok, message = verify.verify_preflight(packaged=packaged)
        if not ok:
            print("ERROR: {}".format(message))
            _append_install_log("preflight failed: {}".format(message))
            return 1
        config.make_secure(update_acl=False)
        _grant_admin_write(common.BASE_DIR)
        crypto.load_secret()
        cfg, migrated = _load_or_create_config()
        _ensure_password()
        print("[1] Config: {}".format("migrated" if migrated else "ready"))

        os.makedirs(common.APP_DIR, exist_ok=True)
        _grant_admin_write(common.APP_DIR)
        if packaged:
            required = (
                common.get_frozen_admin_path(), common.get_frozen_guard_path(), common.get_frozen_overlay_path(),
                common.get_frozen_installer_path(), common.get_frozen_uninstaller_path(),
            )
            missing = [path for path in required if not os.path.isfile(path)]
            if missing:
                raise RuntimeError("missing frozen payload: {}".format("; ".join(missing)))
        else:
            shutil.copytree(os.path.join(common.PROJECT_DIR, "lib"), os.path.join(common.APP_DIR, "lib"), dirs_exist_ok=True)
            for name in ("guard.py", "guard_admin.py", "timer_overlay.py", "uninstall.py"):
                shutil.copy2(os.path.join(common.PROJECT_DIR, name), os.path.join(common.APP_DIR, name))
        _apply_app_acl(packaged)
        print("[2] Protected app payload: ready")

        created, skipped, failures = create_firewall_rules(cfg)
        if failures:
            raise RuntimeError("firewall rule creation failed: {}".format("; ".join(failures)))
        print("[3] Firewall rules: {} created, {} skipped".format(created, skipped))

        applied, apply_message = _apply_desired_blocking(cfg)
        if not applied:
            raise RuntimeError(apply_message)
        print("[4] Immediate blocking: OK")

        legacy_ok, legacy_message = _cleanup_legacy_tasks()
        if not legacy_ok:
            raise RuntimeError(legacy_message)

        action = _resolve_task_action(packaged)
        task_ok, task_message = tasks.create_or_update(action, packaged=packaged)
        if not task_ok:
            raise RuntimeError("current task creation failed: {}".format(task_message))
        run_ok, run_message = tasks.run_task()
        if not run_ok:
            raise RuntimeError("current task start failed: {}".format(run_message))
        verify_task_ok, verify_task_message = tasks.verify_registered(
            action=action, packaged=packaged,
        )
        if not verify_task_ok:
            raise RuntimeError("current task verification failed: {}".format(verify_task_message))
        print("[5] Current task: {}".format(tasks.TASK_NAME))

        made = make_shortcut(packaged=packaged)
        print("[6] Desktop shortcut: {}".format("OK" if made else "warning"))
        overlay_ok, overlay_message = windows.register_overlay_autostart(packaged=packaged)
        overlay_launch_ok, overlay_launch_message = windows.restart_overlay(packaged=packaged)
        _append_install_log(
            "overlay autostart: {}; launch: {}".format(
                overlay_message,
                overlay_launch_message,
            )
        )
        print(
            "[7] Countdown overlay: autostart {}, launch {}".format(
                "OK" if overlay_ok else "warning",
                "OK" if overlay_launch_ok else "warning",
            )
        )
        config.make_secure(update_acl=True)
        if not _verify_install(cfg, packaged):
            raise RuntimeError("final installation verification failed")
        print()
        print("Installation complete.")
        print("Blocking is enabled by default and is enforced by the persistent Task Scheduler guard.")
        _append_install_log("=== INSTALL COMPLETE ===")
        return 0
    except Exception as exc:
        _append_install_log("=== INSTALL FAILED: {} ===".format(exc))
        print("ERROR: {}".format(exc))
        print("Installation NOT complete; protection was not claimed as ready.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
