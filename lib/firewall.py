# -*- coding: utf-8 -*-
"""Block game apps at network level: outbound firewall by executable path.

netsh advfirewall creates an outbound block rule per .exe file. Rules exist
independently of processes so they can't be bypassed by renaming; only requires
elevated rights.
"""
import re

import lib.common as common

_PREFIX = common.FIREWALL_PREFIX  # "KDQN-TimeShield-"


def rule_name(name):
    """Rule name = KDQN-TimeShield-<name>. Strip characters unsafe for netsh."""
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return "{}{}".format(_PREFIX, clean)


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


def list_blocked(prefix=None):
    """List existing KDQN rule NAMES (not program paths).

    prefix controls which names match — default is the current FIREWALL_PREFIX
    ("KDQN-TimeShield-"); pass prefix="KDQN-" to also catch legacy "KDQN
    Security" rules (M11), which the modern prefix never matches and which a
    rebranded machine otherwise keeps forever.

    Note: 'netsh advfirewall firewall show rule name=<prefix>all' is NOT a
    wildcard match — it looks for a rule literally named '<prefix>all', which
    does not exist. We must show ALL rules and filter by Name prefix.
    Returns a list of rule names (e.g. ['KDQN-TimeShield-Steam', ...]).
    """
    prefix = prefix or _PREFIX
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
            if name.lower().startswith(prefix.lower()):
                rule_names.append(name)
    return rule_names
