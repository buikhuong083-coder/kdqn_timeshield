# -*- coding: utf-8 -*-
"""Block game apps at network level: outbound firewall by executable path.

netsh advfirewall creates an outbound block rule per .exe file. Rules exist
independently of processes so they can't be bypassed by renaming; only requires
elevated rights.
"""
import hashlib
import os
import re

import lib.common as common

_PREFIX = common.FIREWALL_PREFIX  # "KDQN-TimeShield-"
_PATH_RULE_PREFIX = "Path-"


def rule_name(name):
    """Rule name = KDQN-TimeShield-<name>. Strip characters unsafe for netsh."""
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return "{}{}".format(_PREFIX, clean)


def normalize_program_path(program_path):
    """Return a stable absolute spelling for an executable path."""
    path = str(program_path or "").strip()
    if not path:
        return ""
    return os.path.normcase(os.path.abspath(os.path.normpath(path)))


def path_rule_name(program_path):
    """Return a collision-resistant managed rule name for one executable path."""
    normalized = normalize_program_path(program_path)
    digest = hashlib.sha256(normalized.casefold().encode("utf-8")).hexdigest()[:20]
    return rule_name(_PATH_RULE_PREFIX + digest)


def _is_path_rule(name):
    return str(name).casefold().startswith(
        (_PREFIX + _PATH_RULE_PREFIX).casefold()
    )


def add_block(program_path, display_name):
    """Add an outbound block rule for an executable. Returns (ok, message)."""
    exe = program_path.strip()
    if not exe.lower().endswith(".exe"):
        return False, "not an .exe file: {}".format(exe)
    name = rule_name(display_name)
    # Delete old rule with same name before creating to avoid duplication
    rc, _, _ = common.run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name])
    rc, out, err = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         "name=" + name,
         "dir=out", "action=block", "enable=yes",
         "program=" + exe,
         "profile=any"]
    )
    if rc == 0:
        return True, "outbound blocked: {}".format(exe)
    return False, (err or out or "netsh error").strip()


def remove_block(display_name):
    """Remove block rule by display name. Returns (ok, message)."""
    name = rule_name(display_name)
    return remove_block_by_full_name(name)


def remove_block_by_full_name(rule_name_full):
    """Remove block rule by its full rule name (already includes prefix).
    Returns (ok, message). Used by uninstall to iterate list_blocked() output.
    """
    rc, out, err = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + rule_name_full]
    )
    if rc == 0:
        return True, "unblocked: {}".format(rule_name_full)
    return False, (err or out or "netsh error").strip()


def set_enabled(rule_name_full, enabled):
    """Enable or disable one existing KDQN rule without deleting it."""
    if not rule_name_full or not rule_name_full.startswith(_PREFIX):
        return False, "refusing non-KDQN firewall rule"
    value = "yes" if enabled else "no"
    rc, out, err = common.run_cmd([
        "netsh", "advfirewall", "firewall", "set", "rule",
        "name=" + rule_name_full, "new", "enable=" + value,
    ])
    if rc == 0:
        return True, "{}: {}".format(rule_name_full, "enabled" if enabled else "disabled")
    return False, (err or out or "netsh error").strip()


def list_blocked():
    """List existing KDQN-TimeShield rule NAMES (not program paths).

    Note: 'netsh advfirewall firewall show rule name=<prefix>all' is NOT a
    wildcard match — it looks for a rule literally named '<prefix>all', which
    does not exist. We must show ALL rules and filter by Name prefix.
    Returns a list of rule names (e.g. ['KDQN-TimeShield-Steam', ...]).
    """
    rc, out, _ = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
        timeout=20,
    )
    if rc != 0:
        return []
    rule_names = []
    for line in out.splitlines():
        line = line.strip()
        if line.lower().startswith("rule name:"):
            name = line.split(":", 1)[1].strip()
            if name.startswith(_PREFIX):
                rule_names.append(name)
    return rule_names


def list_rules():
    """Return all existing KDQN-prefixed rule names.

    The name is intentionally neutral because disabled rules are retained so
    an administrator can toggle blocking without losing configured firewall
    paths.
    """
    return list_blocked()


def list_rules_status(prefixes=None):
    """Return ``(ok, names, message)`` for read-only rule discovery.

    ``prefixes`` is useful to the recovery path, which must also remove rules
    created by the former ``KDQN-`` release.
    """
    if prefixes is None:
        prefixes = (_PREFIX,)
    elif isinstance(prefixes, str):
        prefixes = (prefixes,)
    else:
        prefixes = tuple(str(prefix) for prefix in prefixes if prefix)
    prefixes = tuple(prefix.casefold() for prefix in prefixes)
    rc, out, err = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
        timeout=20,
    )
    if rc != 0:
        return False, [], (err or out or "cannot list firewall rules").strip()
    names = []
    for line in out.splitlines():
        line = line.strip()
        if line.lower().startswith("rule name:"):
            name = line.split(":", 1)[1].strip()
            if any(name.casefold().startswith(prefix) for prefix in prefixes):
                names.append(name)
    return True, names, "{} KDQN firewall rule(s) found".format(len(names))


def reconcile(enabled, program_paths=None):
    """Converge managed firewall rules to the desired state.

    ``program_paths`` contains user-selected executable paths. Their rules are
    created lazily so an administrator can add a game after installation.
    Existing basename rules remain managed for backward compatibility.
    """
    listed, names, list_message = list_rules_status()
    if not listed:
        return False, {"rules": [], "changed": 0, "failed": 1, "message": list_message}

    desired_paths = []
    desired_names = set()
    failures = []
    seen_paths = set()
    for raw_path in program_paths or []:
        path = normalize_program_path(raw_path)
        if not path or not path.lower().endswith(".exe"):
            failures.append("invalid executable path: {}".format(raw_path))
            continue
        folded = path.casefold()
        if folded in seen_paths:
            continue
        seen_paths.add(folded)
        desired_paths.append(path)
        desired_names.add(path_rule_name(path))

    current_names = set(names)
    removed = []
    for name in names:
        if not _is_path_rule(name) or name in desired_names:
            continue
        ok, message = remove_block_by_full_name(name)
        if ok:
            current_names.discard(name)
            removed.append(name)
        else:
            failures.append("{}: {}".format(name, message))

    created = []
    for path in desired_paths:
        expected_name = path_rule_name(path)
        if expected_name in current_names:
            continue
        if not os.path.isfile(path):
            failures.append("executable not found: {}".format(path))
            continue
        display_name = expected_name[len(_PREFIX):]
        ok, message = add_block(path, display_name)
        if ok:
            current_names.add(expected_name)
            created.append(expected_name)
        else:
            failures.append("{}: {}".format(path, message))

    details = []
    for name in sorted(current_names):
        ok, message = set_enabled(name, enabled)
        details.append((name, ok, message))
    failed_set_enabled = sum(1 for _name, ok, _message in details if not ok)
    failures.extend(
        "{}: {}".format(name, message)
        for name, ok, message in details
        if not ok
    )
    failed = len(failures)
    return failed == 0, {
        "rules": details,
        "changed": len(details) - failed_set_enabled,
        "failed": failed,
        "created": created,
        "removed": removed,
        "failures": failures,
        "message": "{} rule(s) reconciled".format(len(details) - failed_set_enabled),
    }
