# -*- coding: utf-8 -*-
"""Block web games via the HOSTS file (C:\\Windows\\System32\\drivers\\etc\\hosts).

Each blocked domain is written for both IPv4 and IPv6 in the marked KDQN
TimeShield zone. Guard ensures this zone is correct on startup and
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
LEGACY_MARKER_START = "# === KDQN SECURITY BLOCKLIST START ==="
LEGACY_MARKER_END = "# === KDQN SECURITY BLOCKLIST END ==="

_MANAGED_MARKERS = (
    (MARKER_START, MARKER_END),
    (LEGACY_MARKER_START, LEGACY_MARKER_END),
)


def _expand_domains(domains):
    """Return stable hostnames, including the common www alias."""
    expanded = []
    seen = set()
    for raw in domains or []:
        domain = str(raw).strip().lower().rstrip(".")
        if not domain or " " in domain or "/" in domain or domain.startswith("#"):
            continue
        candidates = [domain]
        if not domain.startswith("www.") and "." in domain:
            candidates.append("www." + domain)
        for candidate in candidates:
            if candidate not in seen:
                seen.add(candidate)
                expanded.append(candidate)
    return expanded


def flush_dns_cache():
    """Flush the Windows DNS client cache after changing the hosts zone."""
    rc, out, err = common.run_cmd(["ipconfig", "/flushdns"], timeout=30)
    if rc != 0:
        common.log(
            "DNS cache flush failed: {}".format((err or out or "command failed").strip()),
            tag="HOSTS",
        )
        return False
    return True


def _strip_managed_zones(content):
    """Remove current and legacy KDQN zones from hosts content."""
    changed = False
    for marker_start, marker_end in _MANAGED_MARKERS:
        while True:
            start = content.find(marker_start)
            end = content.find(marker_end, start + len(marker_start)) if start != -1 else -1
            if start == -1 or end == -1 or end < start:
                break
            remove_start = content.rfind("\n", 0, start) + 1
            zone_end = end + len(marker_end)
            remove_end = content.find("\n", zone_end)
            if remove_end == -1:
                remove_end = len(content)
            else:
                remove_end += 1
            content = content[:remove_start] + content[remove_end:]
            changed = True
    return content, changed


def _write_content(content):
    try:
        # Direct overwrite is required for the Windows hosts file; replacing it
        # with os.replace is rejected even from an elevated process.
        with open(HOSTS_PATH, "w", encoding="utf-8") as stream:
            stream.write(content)
        flush_dns_cache()
        return True
    except (PermissionError, OSError):
        return False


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
    for domain in _expand_domains(domains):
        block_lines.append("0.0.0.0 {}".format(domain))
        block_lines.append(":: {}".format(domain))

    new_zone = "\n".join([MARKER_START] + block_lines + [MARKER_END]) if block_lines else \
        MARKER_START + "\n" + MARKER_END

    # Remove both the current zone and the old KDQN Security zone during every
    # reconciliation so an upgrade cannot leave the old blocklist active.
    content, _removed = _strip_managed_zones(content)

    # Append new zone
    new_content = content.rstrip("\r\n") + "\n" + new_zone + "\n"

    # changed=True only when new content DIFFERS from current.
    # Previously returned changed=True whenever an old zone existed — causing
    # false positives when hosts already matched but verify_hosts reported error.
    changed = new_content != content_orig

    if not write or not changed:
        return True, changed

    return _write_content(new_content), changed


def remove_managed_zones(write=True):
    """Remove current and legacy KDQN zones without adding an empty marker."""
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as stream:
            original = stream.read()
    except FileNotFoundError:
        return True, False
    except (PermissionError, OSError):
        return False, False

    cleaned, changed = _strip_managed_zones(original)
    if not write or not changed:
        return True, changed
    return _write_content(cleaned), changed


def ensure(domains):
    """Ensure blocklist matches. Rewrite hosts if needed. Returns True if hosts are correct or were fixed."""
    # Keep one write-capable adapter call so callers can observe and report the
    # exact mutation boundary; apply() itself skips the write when unchanged.
    ok, _changed = apply(domains, write=True)
    return ok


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
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "::"):
            if parts[1] not in domains:
                domains.append(parts[1])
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
