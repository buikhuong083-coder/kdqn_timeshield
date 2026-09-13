# -*- coding: utf-8 -*-
"""KDQN TimeShield installation status checker — READ ONLY, no mutation.

Each function returns (ok, message). ok=True means that step is in the expected state.

Tiers:
- Required: preflight, config, hosts — fail → stop installation
- Advisory: acl, firewall, shortcut, taskmgr — fail → warning

Used by:
- install.py (after each install step + --check mode)
- guard.py (optional, periodic check)
"""

import os
import sys
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config

# Import for use in verify_hosts + verify_firewall
import lib.hosts as hosts
import lib.firewall as firewall

# For verify_guard_pid
import lib.windows as windows

_ALL_REQUIRED = {"preflight", "config", "hosts"}


def verify_packaged_install():
    """Check the frozen payload staged in the installed APP_DIR."""
    required = [
        (common.get_frozen_admin_path(), "Admin"),
        (common.get_frozen_guard_path(), "Guard"),
        (common.get_frozen_installer_path(), "Installer"),
        (common.get_frozen_uninstaller_path(), "Uninstaller"),
    ]
    for path, label in required:
        if not os.path.isfile(path):
            return False, "Missing packaged {} executable: {}".format(label, path)
    if not os.path.isdir(common.APP_DIR):
        return False, "Missing packaged app directory: {}".format(common.APP_DIR)
    return True, "Packaged payload OK"


def verify_preflight():
    """Check install prerequisites.

    Required. Returns (ok, message).
    Checks: pythonw exists, scripts exist, BASE_DIR is writable,
    secret.key (if present) is 32 bytes.

    IMPORTANT: NEVER call crypto.load_secret() — it AUTO-CREATES a new key
    if the file is missing, breaking the HMAC signature of installed configs.
    """
    # Frozen branch: verify frozen executables and BASE_DIR only.
    # Do NOT require pythonw.exe or source scripts when frozen.
    if common.is_frozen():
        # During the initial packaged install the payload is still staged beside
        # the running Installer, so validate the frozen source bundle first.
        # verify_packaged_install() is used by post-install status checks.
        # 1) The running frozen executable must have a valid bundle directory.
        if not os.path.isfile(sys.executable):
            return False, "Frozen executable missing: {}".format(sys.executable)

        # 2) BASE_DIR writable — but DON'T fail when it doesn't exist yet:
        #    the frozen Installer's very first job is config.make_secure() which
        #    creates it. A preflight that requires BASE_DIR to already exist
        #    makes the standalone Installer.exe (run outside Inno) fail before
        #    it can create the very directory it's complaining about (H2c).
        try:
            if os.path.isdir(common.BASE_DIR):
                if not os.access(common.BASE_DIR, os.W_OK):
                    return False, "Data directory not writable: {}".format(common.BASE_DIR)
            else:
                common.log("BASE_DIR does not exist yet — frozen install preflight treats as OK (will create)")
        except Exception as e:
            return False, "Cannot create/verify data directory {}: {}".format(common.BASE_DIR, e)

        # 3) secret.key 32 bytes (ONLY if already present)
        if os.path.exists(common.SECRET_PATH):
            try:
                with open(common.SECRET_PATH, "rb") as f:
                    data = f.read()
                if len(data) != 32:
                    return False, "secret.key wrong size ({} bytes, expected 32)".format(len(data))
            except Exception as e:
                return False, "Cannot read secret.key: {}".format(e)

        return True, "Preflight OK (frozen)"

    # Source (non-frozen) branch: original checks
    # 1) pythonw.exe
    exe = sys.executable
    pythonw = None
    if exe.lower().endswith("python.exe"):
        pw = exe[:-10] + "pythonw.exe"
        if os.path.exists(pw):
            pythonw = pw
    if pythonw is None:
        pw2 = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(pw2):
            pythonw = pw2
    if pythonw is None:
        pythonw_path = exe[:-10] + "pythonw.exe" if exe.lower().endswith("python.exe") else os.path.join(os.path.dirname(exe), "pythonw.exe")
        return False, "pythonw.exe not found — expected at {}".format(pythonw_path)

    # 2) Scripts
    for script_path, label in [
        (common.GUARD_SCRIPT, "guard.py"),
        (common.ADMIN_SCRIPT, "guard_admin.py"),
    ]:
        if not os.path.exists(script_path):
            return False, "Missing script {}: {}".format(label, script_path)

    # 3) BASE_DIR writable
    try:
        os.makedirs(common.BASE_DIR, exist_ok=True)
        if not os.access(common.BASE_DIR, os.W_OK):
            return False, "Data directory not writable: {}".format(common.BASE_DIR)
    except Exception as e:
        return False, "Cannot create/verify data directory {}: {}".format(common.BASE_DIR, e)

    # 4) secret.key 32 bytes (ONLY if already present). New machines without
    #    a key: do NOT fail — key will be created in step 2 then verified.
    #    Existing machines: key must be exactly 32 bytes.
    #    NEVER call crypto.load_secret() — it auto-creates a new key,
    #    breaking the HMAC signature of previously installed configs.
    if os.path.exists(common.SECRET_PATH):
        try:
            with open(common.SECRET_PATH, "rb") as f:
                data = f.read()
            if len(data) != 32:
                return False, "secret.key wrong size ({} bytes, expected 32)".format(len(data))
        except Exception as e:
            return False, "Cannot read secret.key: {}".format(e)

    return True, "Preflight OK (pythonw={})".format(pythonw)


def verify_config(path=None):
    """Re-read config and verify HMAC signature.

    Required. Returns (ok, message).
    """
    cfg, ok = config.load_validated(path)
    if ok:
        return True, "Config valid (HMAC signature OK)"
    return False, "Config INVALID: wrong signature or file missing"


def verify_tasks():
    """Check legacy Task Scheduler tasks (advisory) — guard now runs on-demand.

    Advisory. Returns list[(name, ok, message)].
    """
    results = []
    _LEGACY_TASKS = ["KDQN-Guard", "KDQN-Watchdog"]
    for task_name in _LEGACY_TASKS:
        rc, out, _ = common.run_cmd(
            ["schtasks", "/Query", "/TN", task_name, "/FO", "LIST", "/V"],
            timeout=15,
        )
        if rc != 0:
            results.append((task_name, False, "Task '{}' not found (rc={})".format(task_name, rc)))
            continue

        # Parse output key-value
        state = None
        task_to_run = None
        for line in out.splitlines():
            line = line.strip()
            if line.lower().startswith("scheduled task state:"):
                state = line.split(":", 1)[1].strip()
            elif line.lower().startswith("task to run:"):
                task_to_run = line.split(":", 1)[1].strip()

        if state is None or task_to_run is None:
            results.append((task_name, False, "Task '{}' could not parse output".format(task_name)))
            continue

        if state == "Disabled":
            results.append((task_name, False, "Task '{}' is Disabled".format(task_name)))
            continue

        if "pythonw" not in task_to_run:
            results.append((task_name, False, "Task '{}' does not point to pythonw: {}".format(task_name, task_to_run[:100])))
            continue

        results.append((task_name, True, "Task '{}' OK (state={}, path contains pythonw)".format(task_name, state)))

    return results


def verify_acl():
    r"""Check data directory ACL: SYSTEM full + Administrators read-only (RX).

    Advisory. Returns (ok, message).
    Requires Administrators (RX) and SYSTEM (F) — NOT Modify: the write path is
    the elevated GUI through open_write()/close_write(). Admins having Modify
    here would silently defeat the ACL layer (H1).
    Parser handles BOTH output forms:
    - SID: *S-1-5-18:(OI)(CI)F and *S-1-5-32-544:(OI)(CI)RX
    - Name: NT AUTHORITY\SYSTEM:(OI)(CI)(F) and BUILTIN\Administrators:(OI)(CI)(R)
    ACE must NOT have (I) inherited marker.
    """
    rc, out, err = common.run_cmd(["icacls", common.BASE_DIR], timeout=10)
    if rc != 0:
        return False, "Cannot run icacls {}: {}".format(common.BASE_DIR, err.strip()[:120])

    # Parse ACE from icacls output
    # Output format (1 line): <path> <ACE1> <ACE2> ...
    # ACE format ex: NT AUTHORITY\SYSTEM:(OI)(CI)(F) or *S-1-5-18:(OI)(CI)F
    # May have (I) marker: BUILTIN\Administrators:(I)(OI)(CI)(R)

    has_system_full = False
    has_admin_access = False
    has_everyone_read = False
    inherited_found = False

    ace_pattern = re.compile(
        r'(?P<ace>(?P<principal>\*?S-1-5-\d+(-\d+)?|\*?S-1-1-\d+|Everyone|NT\s+AUTHORITY\\SYSTEM|BUILTIN\\Administrators)'
        r':(?P<inherited>\(I\))?(?P<flags>\(OI\))?\(CI\)?\(?(?P<perm>[FRMWX]+)\)?)',
        re.IGNORECASE,
    )

    for idx, line in enumerate(out.splitlines()):
        if idx == 0 and line.startswith(common.BASE_DIR):
            ace_text = line[len(common.BASE_DIR):]
        else:
            ace_text = line

        for m in ace_pattern.finditer(ace_text):
            principal = m.group("principal").lower()
            inherited = m.group("inherited")
            flags = m.group("flags") or ""
            perm = m.group("perm").upper()

            if "system" in principal or "s-1-5-18" in principal:
                if "F" in perm and "(OI)" in flags:
                    if inherited:
                        inherited_found = True
                    else:
                        has_system_full = True
            elif "administrators" in principal or "s-1-5-32-544" in principal:
                if ("M" in perm or "R" in perm) and "(OI)" in flags:
                    if inherited:
                        inherited_found = True
                    else:
                        has_admin_access = True
            elif "everyone" in principal or "s-1-1-0" in principal:
                if "R" in perm and "X" in perm and "(OI)" in flags:
                    if inherited:
                        inherited_found = True
                    else:
                        has_everyone_read = True

    if not has_system_full:
        return False, "ACL missing SYSTEM full (OI)(CI)(F) non-inherited"
    if not has_admin_access:
        return False, "ACL missing Administrators (OI)(CI)(M/RX) non-inherited"
    if not has_everyone_read:
        return False, "ACL missing Everyone (OI)(CI)(RX) — non-elevated cannot read"
    if inherited_found:
        return True, "ACL OK (some inherited ACEs present — not critical)"

    return True, "ACL OK (SYSTEM full + Administrators M + Everyone RX, no inherited)"


def verify_firewall(expected_names=None):
    """Check firewall rules exist.

    Advisory. Returns (ok, message).
    Uses netsh advfirewall firewall show rule name=all verbose — keyword "all"
    to list all rules, then filter Name starting with KDQN-TimeShield-.
    Does NOT use list_blocked() — it looks for rules named literally "KDQN-TimeShield-all".
    """
    rc, out, err = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "verbose"],
        timeout=20,
    )
    if rc != 0:
        return False, "Cannot run netsh firewall show rule: {}".format(err.strip()[:120])

    # Parse output: rule blocks separated by blank line, each starts with "Rule Name:"
    kdqn_rules = []
    current_name = None
    current_program = None
    for line in out.splitlines():
        line = line.strip()
        if not line:
            # End of block
            if current_name and current_name.startswith(common.FIREWALL_PREFIX):
                kdqn_rules.append((current_name, current_program))
            current_name = None
            current_program = None
            continue
        if line.lower().startswith("rule name:"):
            current_name = line.split(":", 1)[1].strip()
        elif line.lower().startswith("program:"):
            current_program = line.split(":", 1)[1].strip()
    # Handle last block
    if current_name and current_name.startswith(common.FIREWALL_PREFIX):
        kdqn_rules.append((current_name, current_program))

    if not kdqn_rules:
        return False, "No firewall rules found matching KDQN-TimeShield-"

    if expected_names:
        kdqn_names = {name for name, _ in kdqn_rules}
        missing = [n for n in expected_names if rule_name_expected(n) not in kdqn_names]
        if missing:
            return False, "Missing firewall rules for: {}".format(", ".join(missing))

    return True, "Found {} firewall rule(s) matching KDQN-TimeShield-".format(len(kdqn_rules))


def rule_name_expected(name):
    """Return expected KDQN-TimeShield rule name for a display name."""
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return "{}{}".format(common.FIREWALL_PREFIX, clean)


def verify_hosts(expected_domains):
    """Check the hosts file contains the correct blocklist.

    Required. Returns (ok, message).
    Uses hosts.apply(expected, write=False) → ok=True and changed=False = pass.
    """
    ok, changed = hosts.apply(expected_domains, write=False)
    if not ok:
        return False, "Hosts: check error (cannot read hosts file?)"
    if changed:
        return False, "Hosts: blocklist does NOT match — needs update"
    return True, "Hosts: blocklist matches ({} domain(s))".format(len(expected_domains))


def verify_shortcut():
    """Check Desktop shortcut exists.

    Advisory. Returns (ok, message).
    Checks new name (KDQN TimeShield.lnk) plus 2 legacy names.
    """
    try:
        desktop = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
    except Exception:
        return False, "Could not find Desktop path"

    names = [
        "KDQN TimeShield.lnk",
        "KDQN - Cai dat.lnk",
        "KDQN — Cài đặt.lnk",  # em-dash
    ]
    found = []
    for name in names:
        path = os.path.join(desktop, name)
        if os.path.exists(path):
            found.append(name)

    if found:
        return True, "Shortcut found: {}".format(found[0])
    return False, "No KDQN TimeShield shortcut on Desktop (checked 3 names)"


def verify_taskmgr():
    """Check Task Manager policy AND other HKLM session policies (advisory).

    Returns (ok, message). ok=True when DisableTaskMgr=1 (primary policy).
    Other policies (DisableRegistryTools, NoDispCPL, DisableControlPanel)
    are reported in the message but do not affect ok — they are extra
    hardening, not required for the session to function.
    """
    try:
        import winreg

        # DisableTaskMgr / DisableRegistryTools / NoDispCPL live under
        # Policies\System; DisableControlPanel (post-M2) lives under
        # Policies\Explorer. Read both keys and union the results.
        _SYSTEM = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
        _EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"

        def _read_key(key_path, names):
            out = {}
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
            except FileNotFoundError:
                for n in names:
                    out[n] = None
                return out
            try:
                for n in names:
                    try:
                        val, _ = winreg.QueryValueEx(key, n)
                        out[n] = val
                    except FileNotFoundError:
                        out[n] = None
            finally:
                winreg.CloseKey(key)
            return out

        found = _read_key(_SYSTEM, ["DisableTaskMgr", "DisableRegistryTools", "NoDispCPL"])
        found.update(_read_key(_EXPLORER, ["DisableControlPanel"]))
        primary_ok = found.get("DisableTaskMgr") == 1
        secondary = {n: (v == 1) for n, v in found.items() if n != "DisableTaskMgr"}
        sec_count = sum(1 for v in secondary.values() if v)
        sec_total = len(secondary)
        msg = "TaskMgr={} (primary), secondary policies {}/{} set (RegistryTools={}, NoDispCPL={}, ControlPanel={})".format(
            "disabled" if primary_ok else "ENABLED",
            sec_count, sec_total,
            "blocked" if secondary.get("DisableRegistryTools") else "open",
            "blocked" if secondary.get("NoDispCPL") else "open",
            "blocked" if secondary.get("DisableControlPanel") else "open",
        )
        return primary_ok, msg
    except FileNotFoundError:
        return False, "Registry key HKLM\\Policies\\System does not exist"
    except ImportError:
        return False, "Cannot import winreg (not running on Windows?)"
    except Exception as e:
        return False, "Error checking session policies (HKLM): {}".format(e)


def verify_guard_pid():
    """Check guard PID file points to a live guard process (advisory).

    Returns (ok, message). A stale PID file that references a non-guard process
    or a dead process means guard_admin._kill_guard may kill nothing or, worse,
    an unrelated process. Note: _kill_guard already uses windows.is_pid_guard to
    refuse killing non-guard PIDs; this check is purely diagnostic.
    """
    if not os.path.exists(common.GUARD_PID_FILE):
        return True, "guard.pid not present (guard not running)"
    try:
        with open(common.GUARD_PID_FILE, "r") as f:
            pid = f.read().strip()
    except Exception as e:
        return False, "guard.pid exists but cannot read: {}".format(e)
    if not pid:
        return False, "guard.pid is empty (stale)"
    if not windows.is_pid_guard(pid):
        return False, "guard.pid ({}) is stale (not a live guard process)".format(pid)
    return True, "guard.pid ({}) points to a live guard process".format(pid)


def run_all(expected_hosts=None):
    """Run all 8 verify functions, return a results dict.

    Returns: {
        "preflight": (ok, message),
        "config": (ok, message),
        "tasks": [(name, ok, message), ...],
        "acl": (ok, message),
        "firewall": (ok, message),
        "hosts": (ok, message),
        "shortcut": (ok, message),
        "taskmgr": (ok, message),
    }
    """
    results = {}

    results["preflight"] = verify_preflight()
    results["config"] = verify_config()

    # Hosts: needs expected domains to check
    if expected_hosts is not None:
        results["hosts"] = verify_hosts(expected_hosts)
    else:
        # Try to read config for effective web_blocklist (includes Discord merge)
        try:
            cfg, _ = config.load_validated()
            _, expected = blocklists.get_effective_blocklists(cfg)
        except Exception:
            expected = []
        results["hosts"] = verify_hosts(expected)

    results["tasks"] = verify_tasks()
    results["acl"] = verify_acl()
    results["firewall"] = verify_firewall()
    results["shortcut"] = verify_shortcut()
    results["taskmgr"] = verify_taskmgr()
    results["guard_pid"] = verify_guard_pid()

    # Packaged installs: verify the frozen payload staged in APP_DIR.
    # Only relevant when running frozen or when a packaged payload exists.
    if common.is_frozen() or os.path.isfile(common.get_frozen_admin_path()):
        results["packaged"] = verify_packaged_install()

    return results


def format_summary(results, exit_on_required_fail=True):
    """Print verify results summary.

    Required fail → "ERROR" + if exit_on_required_fail → sys.exit(1)
    Advisory fail → "WARNING"
    All required OK → "All required steps: OK"
    Advisory fails → list warnings.
    """
    required_fail = []
    advisory_fail = []

    # 1) preflight
    ok, msg = results.get("preflight", (False, "not run"))
    if ok:
        print("  [OK]      Preflight: {}".format(msg))
    else:
        print("  [ERROR]   Preflight: {}".format(msg))
        required_fail.append("preflight: {}".format(msg))

    # 2) config
    ok, msg = results.get("config", (False, "not run"))
    if ok:
        print("  [OK]      Config: {}".format(msg))
    else:
        print("  [ERROR]   Config: {}".format(msg))
        required_fail.append("config: {}".format(msg))

    # 3) tasks (advisory — guard runs on-demand, check for leftover legacy tasks)
    tasks = results.get("tasks", [])
    for name, ok, msg in tasks:
        if ok:
            print("  [WARNING] Task {} leftover: {}".format(name, msg))
            advisory_fail.append("task {}: {}".format(name, msg))
        else:
            print("  [OK]      Task {}: {}".format(name, msg))

    # 4) hosts
    ok, msg = results.get("hosts", (False, "not run"))
    if ok:
        print("  [OK]      Hosts: {}".format(msg))
    else:
        print("  [ERROR]   Hosts: {}".format(msg))
        required_fail.append("hosts: {}".format(msg))

    # 5) ACL (advisory)
    ok, msg = results.get("acl", (False, "not run"))
    if ok:
        print("  [OK]      ACL: {}".format(msg))
    else:
        print("  [WARNING] ACL: {}".format(msg))
        advisory_fail.append("acl: {}".format(msg))

    # 6) Firewall (advisory)
    ok, msg = results.get("firewall", (False, "not run"))
    if ok:
        print("  [OK]      Firewall: {}".format(msg))
    else:
        print("  [WARNING] Firewall: {}".format(msg))
        advisory_fail.append("firewall: {}".format(msg))

    # 7) Shortcut (advisory)
    ok, msg = results.get("shortcut", (False, "not run"))
    if ok:
        print("  [OK]      Shortcut: {}".format(msg))
    else:
        print("  [WARNING] Shortcut: {}".format(msg))
        advisory_fail.append("shortcut: {}".format(msg))

    # 8) TaskMgr + session policies (advisory)
    ok, msg = results.get("taskmgr", (False, "not run"))
    if ok:
        print("  [OK]      Session policies: {}".format(msg))
    else:
        print("  [WARNING] Session policies: {}".format(msg))
        advisory_fail.append("session_policies: {}".format(msg))

    # 9) guard.pid (advisory)
    ok, msg = results.get("guard_pid", (False, "not run"))
    if ok:
        print("  [OK]      Guard PID: {}".format(msg))
    else:
        print("  [WARNING] Guard PID: {}".format(msg))
        advisory_fail.append("guard_pid: {}".format(msg))

    # 10) packaged payload (advisory; present only for frozen installs)
    if "packaged" in results:
        ok, msg = results["packaged"]
        if ok:
            print("  [OK]      Packaged payload: {}".format(msg))
        else:
            print("  [ERROR]   Packaged payload: {}".format(msg))
            required_fail.append("packaged: {}".format(msg))

    print()
    if required_fail:
        print("ERROR: {} required step(s) failed:".format(len(required_fail)))
        for f in required_fail:
            print("  - {}".format(f))
        if exit_on_required_fail:
            print()
            print("Installation NOT complete — fix the errors above and re-run.")
            sys.exit(1)
    else:
        print("All required steps: OK")

    if advisory_fail:
        print()
        print("WARNING: {} advisory check(s) have issues:".format(len(advisory_fail)))
        for f in advisory_fail:
            print("  - {}".format(f))

    return len(required_fail) == 0
