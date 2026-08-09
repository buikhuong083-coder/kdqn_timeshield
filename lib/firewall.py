# -*- coding: utf-8 -*-
"""Chặn app game tầng mạng: firewall outbound theo đường dẫn executable.

netsh advfirewall tạo rule block ra ngoài cho từng file .exe. Rule tồn tại độc
lập với tiến trình nên không bị qua mặt bằng cách tên khác; chỉ cần chạy elevated.
"""
import re

import lib.common as common

_PREFIX = common.FIREWALL_PREFIX  # "KDQN-"


def rule_name(name):
    """Tên rule = KDQN-<tên>. Loại bỏ ký tự nguy hiểm cho netsh."""
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return "{}{}".format(_PREFIX, clean)


def add_block(program_path, display_name):
    """Thêm rule chặn outbound cho một executable. Trả về (ok, message)."""
    exe = program_path.strip()
    if not exe.lower().endswith(".exe"):
        return False, "không phải file .exe: {}".format(exe)
    name = rule_name(display_name)
    # Xóa rule cũ cùng tên trước khi tạo mới để tránh trùng
    rc, _, _ = common.run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name])
    rc, out, err = common.run_cmd(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         "name=" + name,
         "dir=out", "action=block", "enable=yes",
         "program=" + exe,
         "profile=any"]
    )
    if rc == 0:
        return True, "đã chặn outbound: {}".format(exe)
    return False, (err or out or "netsh lỗi").strip()


def remove_block(display_name):
    """Xóa rule chặn theo tên hiển thị. Trả về (ok, message)."""
    name = rule_name(display_name)
    rc, out, err = common.run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name])
    if rc == 0:
        return True, "đã bỏ chặn: {}".format(display_name)
    return False, (err or out or "netsh lỗi").strip()


def list_blocked():
    """Liệt kê các rule KDQN đang tồn tại (đường dẫn chương trình)."""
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
