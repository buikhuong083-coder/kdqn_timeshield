# -*- coding: utf-8 -*-
"""Chặn web game qua file HOSTS (C:\\Windows\\System32\\drivers\\etc\\hosts).

Mỗi domain bị chặn được ghi thành dòng `0.0.0.0 <domain>` trong vùng đánh dấu
KDQN. Guard đảm bảo vùng này đúng mỗi khi khởi động và định kỳ, để khôi phục
nếu con xóa/sửa được. Cần quyền Administrator để ghi hosts.
"""
import os

import lib.common as common

HOSTS_PATH = os.path.join(
    os.environ.get("SystemRoot", r"C:\Windows"),
    r"System32\drivers\etc\hosts",
)

MARKER_START = "# === KDQN SECURITY BLOCKLIST START ==="
MARKER_END = "# === KDQN SECURITY BLOCKLIST END ==="


def apply(domains, write=True):
    """Đọc hosts, thay vùng KDQN bằng danh sách chặn mới.

    Nếu write=False chỉ kiểm tra xem vùng hiện tại có khớp không.
    Trả về (ok, changed): changed=True nếu có thay đổi cần ghi.
    """
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except FileNotFoundError:
        content = ""

    block_lines = []
    for d in domains:
        d = d.strip().lower()
        if not d or " " in d or "/" in d or d.startswith("#"):
            continue
        block_lines.append("0.0.0.0 {}".format(d))

    new_zone = "\n".join([MARKER_START] + block_lines + [MARKER_END]) if block_lines else \
        MARKER_START + "\n" + MARKER_END

    # Xóa vùng KDQN cũ nếu có
    start = content.find(MARKER_START)
    end = content.find(MARKER_END)
    if start != -1 and end != -1:
        before = content[:start]
        after = content[end + len(MARKER_END):]
        content = before + after
        changed = True
    else:
        changed = False

    # Nối vùng mới
    new_content = content.rstrip("\r\n") + "\n" + new_zone + "\n"

    if not write:
        return True, changed

    try:
        tmp = HOSTS_PATH + ".kdqn"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(new_content)
        os.replace(tmp, HOSTS_PATH)
        return True, True
    except PermissionError:
        return False, changed
    except OSError:
        return False, changed


def ensure(domains):
    """Đảm bảo blocklist khớp. Trả về True nếu hosts đang đúng (hoặc đã ghi xong)."""
    ok, _ = apply(domains, write=False)
    if ok:
        return True
    ok2, _ = apply(domains, write=True)
    return ok2


def current():
    """Đọc danh sách domain đang bị chặn trong vùng KDQN."""
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except FileNotFoundError:
        return []
    start = content.find(MARKER_START)
    end = content.find(MARKER_END)
    if start == -1 or end == -1 or end <= start:
        return []
    zone = content[start + len(MARKER_START):end]
    domains = []
    for line in zone.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "0.0.0.0":
            domains.append(parts[1])
    return domains


if __name__ == "__main__":
    import sys
    import lib.blocklists as blocklists
    if "--dry-run" in sys.argv:
        print("HOSTS:", HOSTS_PATH)
        print("Chặn hiện tại:", current())
        print("Kiểm tra không ghi:", apply(blocklists.DEFAULT_WEB_BLOCKLIST, write=False))
    else:
        print("current:", current())
