# -*- coding: utf-8 -*-
"""KDQN TimeShield config: HMAC-signed JSON + ACL-protected read/write.

Two-layer security:
1. ACL (icacls): the ProgramData\\KDQN-TimeShield directory and config.json
   are writable only by SYSTEM; elevated Administrators can maintain the DACL
   but have no data-write access while the protection is locked. The child
   (same admin account, non-elevated) cannot write.
2. HMAC signature: even if someone writes the file (e.g. while guard temporarily
   grants write access), guard verifies the signature on every read. Unauthorized
   modification → signature mismatch → safe mode (lock + block everything) until
   admin resets via GUI.

Admin GUI when writing: temporarily grants write access (icacls /grant),
writes atomically, then restores ACL.
"""
import json
import math
import ntpath
import os
import tempfile
import time
from contextlib import contextmanager

import lib.blocklists as blocklists
import lib.common as common
import lib.crypto as crypto


def _icacls(args):
    return common.run_cmd(["icacls"] + args)


def _checked_icacls(args):
    rc, out, err = _icacls(args)
    if rc != 0:
        raise RuntimeError("icacls failed: {}".format((err or out or "unknown error").strip()))
    return out


def _sensitive_paths():
    # guard.pid owns a separate ACL lifecycle in windows.write_guard_pid().
    # Do not let config writes try to replace that diagnostic-file ACL.
    return (
        common.CONFIG_PATH,
        common.SECRET_PATH,
        common.PASSWORD_PATH,
    )


def _ensure_admin_acl_control(path):
    """Ensure elevated administrators can maintain the file DACL."""
    admin_sid = "*S-1-5-32-544"
    try:
        _checked_icacls([path, "/grant", "{}:(WDAC)".format(admin_sid)])
        return
    except Exception as initial_error:
        rc, out, err = common.run_cmd(
            ["takeown", "/F", path, "/A"], timeout=30,
        )
        if rc != 0:
            detail = (err or out or str(initial_error)).strip()
            raise RuntimeError("could not take ownership of {}: {}".format(path, detail))
        try:
            _checked_icacls([path, "/grant", "{}:(WDAC)".format(admin_sid)])
        except Exception as acl_error:
            raise RuntimeError(
                "could not grant ACL maintenance for {}: {}".format(path, acl_error)
            )


def _restore_sensitive_file_acl(path):
    """Apply explicit file ACLs instead of relying on parent inheritance."""
    _ensure_admin_acl_control(path)
    _checked_icacls([path, "/inheritance:r"])
    _checked_icacls([path, "/remove", "*S-1-5-32-544"])
    _checked_icacls([path, "/remove", "*S-1-1-0"])
    _checked_icacls([path, "/grant", "*S-1-5-18:F",
                     "/grant", "*S-1-5-32-544:R",
                     "/grant", "*S-1-5-32-544:(WDAC)",
                     "/grant", "*S-1-1-0:R"])


@contextmanager
def _config_mutex(path):
    """Serialize real config writers so expiry state cannot race GUI saves."""
    if os.path.abspath(path) != os.path.abspath(common.CONFIG_PATH):
        yield
        return
    try:
        import lib.windows as windows
        result = windows.acquire_global_mutex(common.CONFIG_MUTEX_NAME, timeout_ms=5000)
    except Exception as exc:
        raise RuntimeError("config mutex unavailable: {}".format(exc))
    if not isinstance(result, dict):
        raise RuntimeError("config mutex unavailable: invalid acquisition result")
    if not result.get("ok") or not result.get("acquired"):
        raise RuntimeError("config mutex unavailable: {}".format(result.get("message", "not acquired")))
    handle = result.get("handle")
    try:
        yield
    finally:
        try:
            # The Windows adapter treats a missing handle as a safe no-op on
            # non-Windows test hosts; always balance a successful acquisition.
            released = windows.release_guard_mutex(handle)
            if not released:
                common.log("config mutex release could not be confirmed", tag="CONFIG")
        except Exception as exc:
            # A failed release must not hide the original write result.
            common.log("config mutex release failed: {}".format(exc), tag="CONFIG")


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
        _checked_icacls([d, "/inheritance:r"])
        _checked_icacls([d, "/remove", "*S-1-5-32-544"])
        _checked_icacls([d, "/remove", "*S-1-1-0"])
        _checked_icacls([d, "/grant", "*S-1-5-18:(OI)(CI)F",
                         "/grant", "*S-1-5-32-544:(OI)(CI)RX",
                         "/grant", "*S-1-1-0:(OI)(CI)RX"])
    for path in _sensitive_paths():
        if os.path.exists(path):
            _restore_sensitive_file_acl(path)


def open_write():
    """Unlock for writing: temporarily grant write to Administrators (elevated only)."""
    try:
        _checked_icacls([common.BASE_DIR, "/grant", "*S-1-5-32-544:(OI)(CI)M"])
        for path in (common.CONFIG_PATH, common.PASSWORD_PATH):
            if os.path.exists(path):
                try:
                    _checked_icacls([path, "/grant", "*S-1-5-32-544:M"])
                except Exception:
                    _ensure_admin_acl_control(path)
                    _checked_icacls([path, "/grant", "*S-1-5-32-544:M"])
    except Exception:
        try:
            close_write()
        except Exception as rollback_exc:
            common.log("config ACL rollback failed: {}".format(rollback_exc), tag="CONFIG")
        raise


def close_write():
    """Restore ACL after writing."""
    commands = (
        [common.BASE_DIR, "/remove", "*S-1-5-32-544"],
        [common.BASE_DIR, "/remove", "*S-1-1-0"],
        [common.BASE_DIR, "/grant", "*S-1-5-18:(OI)(CI)F",
         "/grant", "*S-1-5-32-544:(OI)(CI)RX",
         "/grant", "*S-1-1-0:(OI)(CI)RX"],
    )
    failures = []
    for args in commands:
        try:
            _checked_icacls(args)
        except Exception as exc:
            failures.append(str(exc))
            common.log("config ACL restoration step failed: {}".format(exc), tag="CONFIG")
    for path in _sensitive_paths():
        if not os.path.exists(path):
            continue
        try:
            _restore_sensitive_file_acl(path)
        except Exception as exc:
            failures.append(str(exc))
            common.log("sensitive file ACL restoration failed: {}".format(exc), tag="CONFIG")
    if failures:
        raise RuntimeError("config ACL restoration failed: {}".format("; ".join(failures)))


def default_config():
    """Default config used at install time — works even if config file is deleted."""
    return {
        "remaining_seconds": 0,          # frozen time when paused
        "deadline_epoch": 0,             # wall-clock deadline (0 = no session)
        "session_started_epoch": 0,
        "paused": True,                  # default paused until admin sets time
        "blocking_enabled": True,        # configured process/domain protection
        "expiry_lock_state": "none",    # none -> pending -> locked
        "show_countdown": True,
        "discord_blocked": True,         # default block Discord (process + web)
        "blocklist": list(blocklists.DEFAULT_BLOCKED_PROCESSES),
        "blocked_exe_paths": [],         # user-selected executable paths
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


def _safe_config():
    """Return trusted fail-safe values without copying fields from a file."""
    safe = default_config()
    # A missing/invalid config is itself a lock-worthy event.  Keep the
    # trusted blocklists enabled while the guard handles that event once.
    safe["expiry_lock_state"] = "pending"
    return safe


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(float(value))


def _valid_list(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _valid_executable_paths(value):
    """Validate user-selected executable paths without requiring files to exist."""
    if not isinstance(value, list):
        return False
    for item in value:
        if not isinstance(item, str):
            return False
        path = item.strip()
        if not path or not path.lower().endswith(".exe"):
            return False
        if not (os.path.isabs(path) or ntpath.isabs(path)):
            return False
    return True


def _valid_shape(cfg):
    """Validate fields whose wrong type could weaken lifecycle decisions."""
    bool_fields = (
        "paused", "show_countdown", "discord_blocked",
        "block_everything_when_unsigned", "blocking_enabled",
    )
    for field in bool_fields:
        if field in cfg and not isinstance(cfg[field], bool):
            return False

    for field in ("remaining_seconds", "deadline_epoch", "session_started_epoch"):
        if field in cfg and (not _is_number(cfg[field]) or cfg[field] < 0):
            return False

    if "blocklist" in cfg and not _valid_list(cfg["blocklist"]):
        return False
    if "blocked_exe_paths" in cfg and not _valid_executable_paths(cfg["blocked_exe_paths"]):
        return False
    if "web_blocklist" in cfg and not _valid_list(cfg["web_blocklist"]):
        return False

    if ("expiry_lock_state" in cfg
            and cfg["expiry_lock_state"] not in ("none", "pending", "locked")):
        return False

    state = cfg.get("expiry_lock_state", "none")
    if state == "pending":
        # Pending is written immediately before a lock request and must be a
        # terminal timer state so a restart can safely retry it.
        terminal_fields = (
            cfg.get("paused", True),
            cfg.get("remaining_seconds", 0),
            cfg.get("deadline_epoch", 0),
            cfg.get("session_started_epoch", 0),
        )
        if (terminal_fields[0] is not True
                or any(value != 0 for value in terminal_fields[1:])):
            return False
    elif state == "locked":
        # A legacy file may retain an already-expired deadline when its
        # lifecycle field is first migrated. Reject only a still-live timer;
        # the normal guard path writes the fully terminal zeroed form.
        if (cfg.get("paused", True) is False
                and (cfg.get("deadline_epoch", 0) or 0) > 0):
            return False
    return True


def _normalize_valid_config(cfg, now=None):
    """Add lifecycle defaults to a config whose original signature is valid."""
    normalized = dict(cfg)
    defaults = default_config()
    for field in (
        "remaining_seconds", "deadline_epoch", "session_started_epoch",
        "paused", "show_countdown", "discord_blocked", "blocklist",
        "blocked_exe_paths", "web_blocklist", "block_everything_when_unsigned",
    ):
        if field not in normalized:
            value = defaults[field]
            normalized[field] = list(value) if isinstance(value, list) else value

    if "blocking_enabled" not in normalized:
        normalized["blocking_enabled"] = True

    if "expiry_lock_state" not in normalized:
        if now is None:
            now = time.time()
        deadline = normalized.get("deadline_epoch", 0) or 0
        if (not normalized.get("paused", True) and deadline > 0
                and deadline <= now):
            normalized["expiry_lock_state"] = "locked"
            common.log("expired legacy timer treated as already handled", tag="CONFIG")
        else:
            normalized["expiry_lock_state"] = "none"
    return normalized


def load_validated(path=None, now=None):
    """Read config and verify signature.

    Returns (config, ok). ok=True means signature and field types are valid.
    Missing, corrupt, or invalid files return trusted safe defaults with
    ok=False so the guard can enter safe mode without trusting file content.
    """
    path = path or common.CONFIG_PATH
    cfg = load_config(path)
    if cfg is None or not isinstance(cfg, dict):
        return _safe_config(), False
    try:
        key = crypto.load_secret()
    except (PermissionError, OSError):
        key = None
    if key is None or not crypto.verify(cfg, key) or not _valid_shape(cfg):
        return _safe_config(), False

    return _normalize_valid_config(cfg, now=now), True


def save_config(cfg, path=None, acl=True, preserve_runtime_state=False):
    """Write signed config. ACL: grant write → atomic write → restore.

    If acl=False, skip ACL open/restore (used during install when directory
    is not yet locked).
    """
    path = path or common.CONFIG_PATH
    key = crypto.load_secret()
    candidate = dict(cfg)
    candidate.pop("signature", None)

    with _config_mutex(path):
        if preserve_runtime_state and os.path.abspath(path) == os.path.abspath(common.CONFIG_PATH):
            current, current_ok = load_validated(path)
            if current_ok:
                for field in (
                    "remaining_seconds", "deadline_epoch", "session_started_epoch",
                    "paused", "expiry_lock_state",
                ):
                    if field in current:
                        candidate[field] = current[field]
        candidate["signature"] = crypto.sign(candidate, key)
        opened = False
        write_error = None
        try:
            if acl:
                open_write()
                opened = True
            directory = os.path.dirname(os.path.abspath(path))
            os.makedirs(directory, exist_ok=True)
            tmp = None
            fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(candidate, f, ensure_ascii=False, indent=2)
                os.replace(tmp, path)
            finally:
                if tmp and os.path.exists(tmp):
                    try:
                        os.remove(tmp)
                    except OSError as exc:
                        common.log("temporary config cleanup failed: {}".format(exc), tag="CONFIG")
        except BaseException as exc:
            write_error = exc
            raise
        finally:
            if opened:
                try:
                    close_write()
                except Exception as acl_exc:
                    if write_error is None:
                        raise
                    common.log(
                        "config ACL restoration failed after write error: {}".format(acl_exc),
                        tag="CONFIG",
                    )


def persist_guard_state(cfg, path=None):
    """Atomically persist guard state and preserve admin ACL maintenance.

    The SYSTEM guard already has access to the protected directory, so it must
    not grant administrator data-write access just to update expiry state. An
    atomic replacement creates a new file owned by SYSTEM, so restore the
    protected file ACL and retain only WRITE_DAC for elevated administrators.
    """
    target = path or common.CONFIG_PATH
    try:
        save_config(cfg, path=target, acl=False)
        if os.name == "nt" and os.path.abspath(target) == os.path.abspath(common.CONFIG_PATH):
            _restore_sensitive_file_acl(target)
        return True, "guard state persisted"
    except Exception as exc:
        common.log("guard state persistence failed: {}".format(exc), tag="CONFIG")
        return False, "guard state persistence failed: {}".format(exc)


def set_password_admin(password, path=None):
    """Create the admin password hash when no password file exists."""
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
    """Verify admin password and fail closed for every invalid input."""
    path = path or common.PASSWORD_PATH
    if not isinstance(password, str) or not password:
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            stored = f.read().strip()
        if not stored or "$" not in stored:
            return False
        return crypto.verify_password(password, stored)
    except Exception:
        return False
