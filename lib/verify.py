# -*- coding: utf-8 -*-
"""Read-only installation and protection verification."""
import os
import re

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.firewall as firewall
import lib.hosts as hosts
import lib.tasks as tasks
import lib.windows as windows


_LEGACY_TASKS = ("KDQN-Guard", "KDQN-Watchdog")


def verify_packaged_install():
    """Check that all frozen payloads are present under the protected app dir."""
    missing = []
    for getter, label in (
        (common.get_frozen_admin_path, "Admin"),
        (common.get_frozen_guard_path, "Guard"),
        (common.get_frozen_overlay_path, "Overlay"),
        (common.get_frozen_installer_path, "Installer"),
        (common.get_frozen_uninstaller_path, "Uninstaller"),
    ):
        path = getter()
        if not os.path.isfile(path):
            missing.append("{} ({})".format(label, path))
    if missing:
        return False, "Missing packaged payload: {}".format("; ".join(missing))
    return True, "All frozen payloads present under protected app dir"


def verify_preflight(packaged=None):
    """Check runtime prerequisites without changing system state."""
    if packaged is None:
        packaged = common.is_frozen()
    if os.name != "nt":
        return False, "Windows is required"
    if packaged:
        if not os.path.isfile(common.get_frozen_guard_path()):
            return False, "Frozen Guard executable not found: {}".format(common.get_frozen_guard_path())
    else:
        pythonw = common.get_pythonw_path()
        if not pythonw:
            return False, "pythonw.exe not found"
        if not common.is_protected_runtime(pythonw):
            return False, "pythonw.exe is not under a protected runtime path: {}".format(pythonw)
        for path, label in ((common.GUARD_SCRIPT, "guard.py"), (common.ADMIN_SCRIPT, "guard_admin.py"),
            (common.OVERLAY_SCRIPT, "timer_overlay.py")):
            if not os.path.isfile(path):
                return False, "Missing {}: {}".format(label, path)

    try:
        os.makedirs(common.BASE_DIR, exist_ok=True)
        os.makedirs(common.LOG_DIR, exist_ok=True)
    except Exception as exc:
        return False, "Cannot create data directory: {}".format(exc)

    if os.path.exists(common.SECRET_PATH):
        try:
            with open(common.SECRET_PATH, "rb") as stream:
                size = len(stream.read())
            if size != 32:
                return False, "secret.key wrong size ({} bytes)".format(size)
        except Exception as exc:
            return False, "Cannot read secret.key: {}".format(exc)
    return True, "Preflight OK"


def verify_config(path=None):
    cfg, ok = config.load_validated(path)
    if ok:
        return True, "Config valid (HMAC signature OK)"
    return False, "Config INVALID: wrong signature or file missing"


def _resolve_task_action(packaged):
    """Resolve the installed action and reject implicit mode changes."""
    action = tasks.resolve_guard_action(packaged=packaged, require_exists=True)
    if not action:
        return None, "installed guard action is missing"
    if bool(action.get("frozen")) != bool(packaged):
        expected = "packaged" if packaged else "source"
        actual = "packaged" if action.get("frozen") else "source"
        return None, "guard action mode mismatch: expected {}, found {}".format(expected, actual)
    return action, None


def verify_current_task(packaged=None):
    """Verify one current task, its enabled state, and its exact contract."""
    if packaged is None:
        packaged = common.is_frozen()
    state_ok, state, state_message = tasks.query_state()
    if not state_ok:
        return False, "{} (state={})".format(state_message, state or "unknown")
    action, action_error = _resolve_task_action(packaged)
    if action_error:
        return False, action_error
    ok, message = tasks.verify_registered(action=action, packaged=packaged)
    if not ok:
        return False, message
    return True, "{}; {}".format(state_message, message)


def verify_tasks(packaged=None):
    """Return current task result followed by legacy cleanup warnings."""
    if packaged is None:
        packaged = common.is_frozen()
    results = []
    ok, message = verify_current_task(packaged=packaged)
    results.append((tasks.TASK_NAME, ok, message))
    for task_name in _LEGACY_TASKS:
        rc, out, err = common.run_cmd(
            ["schtasks", "/Query", "/TN", task_name, "/FO", "LIST", "/V"],
            timeout=15,
        )
        if rc != 0:
            results.append((task_name, False, "legacy task not found"))
        else:
            results.append((task_name, True, "legacy task remains and should be removed"))
    return results


def _acl_entries(text, path=None):
    """Extract principal/right pairs from standard icacls output.

    ``icacls`` may put the queried path and its first ACE on one line, for
    example ``C:\\... NT AUTHORITY\\SYSTEM:(F)``. Strip that exact path
    prefix before parsing so the drive-letter colon cannot become the
    principal.
    """
    entries = []
    path_prefix = str(path).rstrip("\\/").casefold() if path else None
    for line in text.splitlines():
        line = line.strip()
        if not line or "(" not in line:
            continue
        if path_prefix and line.casefold().startswith(path_prefix):
            remainder = line[len(path_prefix):]
            if not remainder or remainder[0] in " :\\/\t":
                line = remainder.lstrip(" :\t\\/")
        match = re.match(
            r"^(?P<principal>.+):\s*(?P<rights>(?:\([^)]*\))+)$",
            line,
        )
        if not match:
            continue
        principal = match.group("principal").strip().casefold()
        rights = match.group("rights").strip().casefold()
        if principal and rights:
            entries.append((principal, rights))
    return entries


def _acl_principal(entries, *names):
    wanted = tuple(name.casefold() for name in names)
    return [(principal, rights) for principal, rights in entries if principal in wanted]


def _acl_rights_are_restrictive(rights, allowed):
    """Require explicit allowed rights and reject inheritance/write grants."""
    if "(i)" in rights:
        return False
    groups = re.findall(r"\(([^)]*)\)", rights)
    if not groups:
        return False
    normalized = {
        permission.strip().replace(" ", "")
        for group in groups
        for permission in group.split(",")
    }
    return normalized.issubset(set(allowed) | {"oi", "ci", "io"})


def _verify_acl_path(path, admin_allowed):
    rc, out, err = common.run_cmd(["icacls", path], timeout=10)
    if rc != 0:
        return False, "Cannot run icacls for {}: {}".format(path, (err or out).strip()[:160])

    entries = _acl_entries(out, path=path)
    system = _acl_principal(entries, "s-1-5-18", r"nt authority\system")
    admins = _acl_principal(entries, "s-1-5-32-544", r"builtin\administrators", "administrators")
    everyone = _acl_principal(entries, "s-1-1-0", "everyone")
    allowed_principals = {
        "s-1-5-18", r"nt authority\system",
        "s-1-5-32-544", r"builtin\administrators", "administrators",
        "s-1-1-0", "everyone",
    }
    unexpected = [principal for principal, _rights in entries
                  if principal not in allowed_principals]
    if unexpected:
        return False, "ACL for {} contains unexpected principals: {}".format(
            path, ", ".join(sorted(set(unexpected)))
        )
    if not system or not any(_acl_rights_are_restrictive(rights, {"f"}) for _, rights in system):
        return False, "ACL for {} lacks restrictive SYSTEM full access".format(path)
    if not admins or not all(_acl_rights_are_restrictive(rights, admin_allowed) for _, rights in admins):
        return False, "ACL for {} grants Administrators write access or is malformed".format(path)
    if not everyone or not all(_acl_rights_are_restrictive(rights, {"rx", "r"}) for _, rights in everyone):
        return False, "ACL for {} grants Everyone write access or is malformed".format(path)
    return True, "ACL is restrictive for {}".format(path)


def verify_acl():
    """Require non-inherited, least-privilege ACLs on the data boundary."""
    checked = [
        (common.BASE_DIR, {"rx", "r"}),
        (common.LOG_DIR, {"rx", "r"}),
    ]
    if os.path.isdir(common.APP_DIR):
        # The installer permits elevated administrators to update the payload,
        # while SYSTEM owns it and Everyone remains read/execute only.
        checked.append((common.APP_DIR, {"rx", "r", "m"}))
    acl_maintenance_paths = {
        common.CONFIG_PATH,
        common.SECRET_PATH,
        common.PASSWORD_PATH,
    }
    for path in (
            common.CONFIG_PATH,
            common.SECRET_PATH,
            common.PASSWORD_PATH,
            common.GUARD_PID_FILE,
    ):
        if os.path.isfile(path):
            admin_allowed = {"r", "wdac"} if path in acl_maintenance_paths else {"r"}
            checked.append((path, admin_allowed))
    for path, admin_allowed in checked:
        ok, message = _verify_acl_path(path, admin_allowed)
        if not ok:
            return False, message
    return True, "ACLs are restrictive on the protected install boundary"


def rule_name_expected(name):
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return "{}{}".format(common.FIREWALL_PREFIX, clean)


def verify_firewall(expected_names=None, expected_rule_names=None):
    """Verify that firewall enumeration works and expected rules exist."""
    ok, names, message = firewall.list_rules_status()
    if not ok:
        return False, message
    current = set(names)
    missing = []
    if expected_names:
        missing.extend(
            rule_name_expected(name)
            for name in expected_names
            if rule_name_expected(name) not in current
        )
    if expected_rule_names:
        missing.extend(name for name in expected_rule_names if name not in current)
    if missing:
        return False, "Missing firewall rules: {}".format(", ".join(missing))
    return True, "{}; rules are managed by KDQN toggle".format(message)


def verify_hosts(expected_domains):
    ok, changed = hosts.apply(expected_domains, write=False)
    if not ok:
        return False, "Hosts file cannot be read"
    if changed:
        return False, "Hosts blocklist does not match expected state"
    return True, "Hosts blocklist matches ({} domain(s))".format(len(expected_domains))


def verify_shortcut():
    desktop = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
    path = os.path.join(desktop, "KDQN TimeShield.lnk")
    if os.path.isfile(path):
        return True, "Shortcut found: {}".format(path)
    return False, "KDQN TimeShield shortcut not found"


def verify_taskmgr():
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        )
        values = {}
        for name in ("DisableTaskMgr", "DisableRegistryTools", "NoDispCPL", "DisableControlPanel"):
            try:
                values[name] = winreg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                values[name] = None
        winreg.CloseKey(key)
        primary = values.get("DisableTaskMgr") == 1
        return primary, "TaskMgr {} (other policies set: {})".format(
            "disabled" if primary else "enabled", sum(value == 1 for value in values.values()) - int(primary),
        )
    except Exception as exc:
        return False, "Session policy check failed: {}".format(exc)


def verify_guard_pid():
    if not os.path.exists(common.GUARD_PID_FILE):
        return False, "guard.pid not present"
    try:
        with open(common.GUARD_PID_FILE, "r", encoding="ascii") as stream:
            pid = stream.read().strip()
    except Exception as exc:
        return False, "guard.pid unreadable: {}".format(exc)
    if not pid or not windows.is_pid_guard(pid):
        return False, "guard.pid ({}) is stale or not a guard".format(pid)
    return True, "guard.pid ({}) points to a live guard".format(pid)


def run_all(
        expected_hosts=None,
        packaged=None,
        expected_firewall_names=None,
        expected_firewall_rule_names=None,
):
    """Run all read-only checks and return a structured result dictionary."""
    if packaged is None:
        packaged = common.is_frozen()
    results = {
        "preflight": verify_preflight(packaged=packaged),
        "config": verify_config(),
        "tasks": verify_tasks(packaged=packaged),
        "acl": verify_acl(),
        "firewall": verify_firewall(
            expected_names=expected_firewall_names,
            expected_rule_names=expected_firewall_rule_names,
        ),
        "shortcut": verify_shortcut(),
        "taskmgr": verify_taskmgr(),
        "guard_pid": verify_guard_pid(),
    }
    if expected_hosts is None:
        try:
            cfg, valid = config.load_validated()
            if valid and cfg.get("blocking_enabled", True):
                _processes, expected_hosts = blocklists.get_effective_blocklists(cfg)
            else:
                expected_hosts = []
        except Exception:
            expected_hosts = []
    results["hosts"] = verify_hosts(expected_hosts)
    if packaged:
        results["packaged"] = verify_packaged_install()
    return results


def _task_failures(results):
    failures = []
    for name, ok, message in results.get("tasks", []):
        if name == tasks.TASK_NAME and not ok:
            failures.append("task: {}".format(message))
    return failures


def format_summary(results, exit_on_required_fail=True):
    """Print checks, requiring every protection boundary to be proven."""
    required = []
    warnings = []
    for key in ("preflight", "config", "hosts", "firewall", "acl", "packaged"):
        if key not in results:
            continue
        ok, message = results.get(key, (False, "not run"))
        label = key.capitalize()
        print("  [{}] {}: {}".format("OK" if ok else "ERROR", label, message))
        if not ok:
            required.append("{}: {}".format(key, message))

    task_results = results.get("tasks", [])
    for name, ok, message in task_results:
        if name == tasks.TASK_NAME:
            print("  [{}] Current task {}: {}".format("OK" if ok else "ERROR", name, message))
            if not ok:
                required.append("task: {}".format(message))
        elif ok:
            print("  [WARNING] Legacy task {}: {}".format(name, message))
            warnings.append("legacy task {}: {}".format(name, message))
        else:
            print("  [OK] Legacy task {}: {}".format(name, message))

    for key in ("shortcut", "taskmgr", "guard_pid"):
        if key not in results:
            continue
        ok, message = results[key]
        print("  [{}] {}: {}".format("OK" if ok else "WARNING", key.capitalize(), message))
        if not ok:
            warnings.append("{}: {}".format(key, message))

    print()
    if required:
        print("ERROR: {} required check(s) failed.".format(len(required)))
        for item in required:
            print("  - {}".format(item))
        if exit_on_required_fail:
            print("Installation NOT complete.")
            raise SystemExit(1)
    else:
        print("All required checks: OK")
    if warnings:
        print("WARNING: {} advisory check(s) need attention.".format(len(warnings)))
        for item in warnings:
            print("  - {}".format(item))
    return not required
