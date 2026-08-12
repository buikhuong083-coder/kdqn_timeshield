# -*- coding: utf-8 -*-
"""KDQN TimeShield config: HMAC-signed JSON + ACL-protected read/write.

Two-layer security:
1. ACL (icacls): the ProgramData\\KDQN-TimeShield directory and config.json
   are writable only by SYSTEM; Administrators have read-only access. The child
   (same admin account, non-elevated) cannot write.
2. HMAC signature: even if someone writes the file (e.g. while guard temporarily
   grants write access), guard verifies the signature on every read. Unauthorized
   modification → signature mismatch → safe mode (lock + block everything) until
   admin resets via GUI.

Admin GUI when writing: temporarily grants write access (icacls /grant),
writes atomically, then restores ACL.
"""
import json
import os
import shutil
import tempfile

import lib.blocklists as blocklists
import lib.common as common
import lib.crypto as crypto


def _icacls(args):
    return common.run_cmd(["icacls"] + args)


def make_secure(update_acl=True):
    """Create data directory with secure ACL: SYSTEM full, Administrators read.

    If update_acl=False, only ensures the directory exists (keeps current ACL).
    """
    os.makedirs(common.BASE_DIR, exist_ok=True)
    os.makedirs(common.LOG_DIR, exist_ok=True)
    if not update_acl:
        return
    # Remove all inherited permissions, then grant SYSTEM full +
    # Administrators read-only. Note: /grant only ADDS ACEs, does not replace.
    # If a partial prior install already granted Modify to Administrators, that
    # ACE must be /removed first, otherwise Admins still have Modify despite
    # the subsequent grant (R).
    for d in (common.BASE_DIR, common.LOG_DIR):
        _icacls([d, "/inheritance:r"])
        _icacls([d, "/remove", "*S-1-5-32-544"])
        _icacls([d, "/remove", "*S-1-1-0"])
        _icacls([d, "/grant", "*S-1-5-18:(OI)(CI)F",
                      "/grant", "*S-1-5-32-544:(OI)(CI)M",
                      "/grant", "*S-1-1-0:(OI)(CI)RX"])
    # Config not yet created will also need the secret key (already exists).


def open_write():
    """Unlock for writing: temporarily grant write to Administrators (elevated only)."""
    _icacls([common.BASE_DIR, "/grant", "*S-1-5-32-544:(OI)(CI)M"])
    _icacls([common.CONFIG_PATH, "/grant", "*S-1-5-32-544:M"])


def close_write():
    """Restore ACL after writing."""
    _icacls([common.BASE_DIR, "/remove", "*S-1-5-32-544"])
    _icacls([common.BASE_DIR, "/remove", "*S-1-1-0"])
    _icacls([common.BASE_DIR, "/grant", "*S-1-5-32-544:(OI)(CI)M", "/grant", "*S-1-1-0:(OI)(CI)RX"])
    _icacls([common.CONFIG_PATH, "/remove", "*S-1-5-32-544"])
    _icacls([common.CONFIG_PATH, "/remove", "*S-1-1-0"])
    _icacls([common.CONFIG_PATH, "/grant", "*S-1-5-32-544:M", "/grant", "*S-1-1-0:R"])


def default_config():
    """Default config used at install time — works even if config file is deleted."""
    return {
        "remaining_seconds": 0,          # frozen time when paused
        "deadline_epoch": 0,             # wall-clock deadline (0 = no session)
        "session_started_epoch": 0,
        "paused": True,                  # default paused until admin sets time
        "show_countdown": True,
        "discord_blocked": True,         # default block Discord (process + web)
        "blocklist": list(blocklists.DEFAULT_BLOCKED_PROCESSES),
        "web_blocklist": list(blocklists.DEFAULT_WEB_BLOCKLIST),
        "block_everything_when_unsigned": True,
        "signature": None,
    }


def load_config(path=None):
    """Read config (with or without signature). Never throws — returns None on error."""
    path = path or common.CONFIG_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def load_validated(path=None):
    """Read config and verify signature.

    Returns (config, ok). ok=True means signature is valid. When file is
    missing/corrupt/invalid, still returns a config structure (empty) with
    ok=False so guard can enter safe mode.
    """
    path = path or common.CONFIG_PATH
    cfg = load_config(path)
    if cfg is None or not isinstance(cfg, dict):
        return default_config(), False
    try:
        key = crypto.load_secret()
    except (PermissionError, OSError):
        key = None
    if key is None or not crypto.verify(cfg, key):
        # File may be tampered — return a safe copy (block everything, no session).
        safe = default_config()
        safe["discord_blocked"] = cfg.get("discord_blocked", True)
        safe["blocklist"] = cfg.get("blocklist", list(blocklists.DEFAULT_BLOCKED_PROCESSES))
        safe["web_blocklist"] = cfg.get("web_blocklist", list(blocklists.DEFAULT_WEB_BLOCKLIST))
        safe["block_everything_when_unsigned"] = True
        return safe, False
    # Ensure default fields exist in valid configs (backward-compat).
    # Old configs (created before this field existed) lack discord_blocked —
    # default True (block Discord, fail-safe).
    if "discord_blocked" not in cfg:
        cfg["discord_blocked"] = True
    return cfg, True


def save_config(cfg, path=None, acl=True):
    """Write signed config. ACL: grant write → atomic write → restore.

    If acl=False, skip ACL open/restore (used during install when directory
    is not yet locked).
    """
    path = path or common.CONFIG_PATH
    key = crypto.load_secret()
    cfg = dict(cfg)
    cfg.pop("signature", None)  # ensure signed payload doesn't contain signature field
    cfg["signature"] = crypto.sign(cfg, key)

    try:
        if acl:
            open_write()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            shutil.move(tmp, path)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    finally:
        if acl:
            close_write()


def set_password_admin(password, path=None):
    """Write admin password hash. Swallows ACL errors (fallback: new file = unlocked)."""
    path = path or common.PASSWORD_PATH
    try:
        if not os.path.exists(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(crypto.hash_password(password))
        return True
    except PermissionError:
        return False


def check_password(password, path=None):
    """Verify admin password. No hash file → any password accepted (default)."""
    path = path or common.PASSWORD_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            stored = f.read().strip()
        if not stored:
            return True
        return crypto.verify_password(password, stored)
    except FileNotFoundError:
        return True
