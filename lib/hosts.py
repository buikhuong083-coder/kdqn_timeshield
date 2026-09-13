# -*- coding: utf-8 -*-
"""Block web games via the HOSTS file (C:\\Windows\\System32\\drivers\\etc\\hosts).

Each blocked domain is written as a line `0.0.0.0 <domain>` in the marked
KDQN TimeShield zone. Guard ensures this zone is correct on startup and
periodically, to restore it if the child removes/modifies it. Requires
Administrator rights to write the hosts file.
"""
import os

import lib.common as common

HOSTS_PATH = os.path.join(
    os.environ.get("SystemRoot", r"C:\Windows"),
    r"System32\drivers\etc\hosts",
)

MARKER_START = "# === KDQN TIMESHIELD BLOCKLIST START ==="
MARKER_END = "# === KDQN TIMESHIELD BLOCKLIST END ==="


def apply(domains, write=True):
    """Read hosts, replace the KDQN TimeShield zone with the new blocklist.

    If write=False, only checks whether the current zone matches.
    Returns (ok, changed): changed=True means a write is needed.
    """
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except FileNotFoundError:
        content = ""
    content_orig = content

    block_lines = []
    for d in domains:
        d = d.strip().lower()
        # Reject anything that isn't a bare hostname — this both filters
        # garbage and blocks host-file injection (paths/ports/base64 payloads
        # like "foo/../../something" or "evil.com:80"). A hosts entry with a
        # "/", ":", "@", "\", whitespace, or leading "#" would be a comment
        # or a malformed/injected line, never a real block.
        if not d or any(c in d for c in ("/", ":", "@", "\\", " ", "#")):
            continue
        # M6: block BOTH IPv4 and IPv6. A hosts entry of "0.0.0.0 domain" alone
        # lets IPv6-only (AAAA) resolution through (the browser tries AAAA then
        # falls back to the real IPv6). Mapping to "::" too null-routes the AAAA
        # path so the block holds on dual-stack networks.
        block_lines.append("0.0.0.0 {}".format(d))
        block_lines.append(":: {}".format(d))

    new_zone = "\n".join([MARKER_START] + block_lines + [MARKER_END]) if block_lines else \
        MARKER_START + "\n" + MARKER_END

    # Remove old KDQN TimeShield zone if present
    start = content.find(MARKER_START)
    end = content.find(MARKER_END)
    if start != -1 and end != -1:
        before = content[:start]
        after = content[end + len(MARKER_END):]
        content = before + after
    else:
        start = -1

    # Append new zone
    new_content = content.rstrip("\r\n") + "\n" + new_zone + "\n"

    # changed=True only when new content DIFFERS from current.
    # Previously returned changed=True whenever an old zone existed — causing
    # false positives when hosts already matched but verify_hosts reported error.
    changed = start == -1 or new_content != content_orig

    if not write:
        return True, changed

    try:
        # Write DIRECTLY via open(w), NOT os.replace.
        # os.replace (rename/delete target file) is blocked by Windows on the
        # system hosts file even when elevated — direct overwrite is allowed.
        # (Verified via elevated probe: APPEND OK, OS.REPLACE FAIL,
        #  OPEN-W DIRECT WRITE OK.)
        with open(HOSTS_PATH, "w", encoding="utf-8") as f:
            f.write(new_content)
        return True, changed
    except PermissionError:
        return False, changed
    except OSError:
        return False, changed


def ensure(domains):
    """Ensure blocklist matches. Rewrite hosts if needed. Returns True if hosts are correct or were fixed."""
    ok, changed = apply(domains, write=False)
    if ok and not changed:
        return True
    ok2, _ = apply(domains, write=True)
    return ok2


def current():
    """Read the list of domains currently blocked in the KDQN TimeShield zone."""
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
        # Accept both the IPv4 ("0.0.0.0 domain") and IPv6 (":: domain") forms
        # written by apply(); dedupe on the domain so each appears once.
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "::"):
            d = parts[1]
            if d not in domains:
                domains.append(d)
    return domains


if __name__ == "__main__":
    import sys
    import lib.blocklists as blocklists
    if "--dry-run" in sys.argv:
        print("HOSTS:", HOSTS_PATH)
        print("Currently blocked:", current())
        print("Read-only check:", apply(blocklists.DEFAULT_WEB_BLOCKLIST, write=False))
    else:
        print("current:", current())
