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
    rc, out, err = common.run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name])
    if rc == 0:
        return True, "unblocked: {}".format(display_name)
    return False, (err or out or "netsh error").strip()


def list_blocked():
    """List existing KDQN-TimeShield rules (program paths)."""
    rc, out, _ = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=" + _PREFIX + "all", "verbose"]
    )
    if rc != 0:
        return []
    programs = []
    for line in out.splitlines():
        m = re.match(r"\s*Program:\s+(.+)$", line)
        if m:
            programs.append(m.group(1).strip())
    return programs
