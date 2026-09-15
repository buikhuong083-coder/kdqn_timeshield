# -*- coding: utf-8 -*-
"""Persistent KDQN TimeShield guard.

The guard is started by one protected Task Scheduler task and stays alive
without a timer. Blocking is controlled by the signed ``blocking_enabled``
field; timer expiry only adds the durable workstation-lock transition.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.firewall as firewall
import lib.hosts as hosts
import lib.network as network
import lib.windows as windows


LOOP_SECONDS = 2
RECONCILE_SECONDS = 60
MAX_LOCK_ATTEMPTS = 3
LOCK_RETRY_INTERVAL_SECONDS = 5.0
SAFE_MODE_LOCK_RETRY_INTERVAL_SECONDS = 5.0
POLICY_RETRY_INTERVAL_SECONDS = 2.0
POLICY_RETRY_MAX_INTERVAL_SECONDS = 30.0
CLOCK_DRIFT_THRESHOLD = 30.0


def log(msg):
    common.log(msg, tag="GUARD")


def _is_clock_drift_suspicious(wall0, mono0, wall1, mono1):
    """Return True only when the wall clock rolls back beyond the threshold."""
    drift = (wall1 - wall0) - (mono1 - mono0)
    return drift < -CLOCK_DRIFT_THRESHOLD


def write_pid(pid):
    """Claim the diagnostic PID file after the global mutex is acquired."""
    ok, message = windows.write_guard_pid(pid, common.GUARD_PID_FILE)
    if not ok:
        log("could not write guard PID: {}".format(message))
    return ok


def remove_pid(expected_pid=None):
    """Remove the PID file only when it is still owned by this guard."""
    ok, message = windows.remove_guard_pid_if_owner(
        expected_pid, common.GUARD_PID_FILE,
    )
    if not ok and message:
        log("could not remove owned guard PID: {}".format(message))
    return ok


def compute_enforcement(cfg, ok, now=None):
    """Return whether configured process/domain/firewall blocking is desired."""
    del now
    if not ok:
        return True
    return cfg.get("blocking_enabled", True) is not False


def derive_timer_state(cfg, now=None):
    """Derive timer state without modifying the input config."""
    if now is None:
        now = time.time()

    expiry_state = cfg.get("expiry_lock_state", "none")
    if expiry_state == "locked":
        return "expired-locked"
    if expiry_state == "pending":
        return "expired-pending"
    if expiry_state not in ("none",):
        return "expired-pending"

    paused = bool(cfg.get("paused", True))
    remaining = cfg.get("remaining_seconds", 0) or 0
    deadline = cfg.get("deadline_epoch", 0) or 0
    if not paused and deadline > 0:
        return "expired-pending" if deadline <= now else "running"
    if paused and remaining > 0:
        return "paused"
    return "unset"


def prepare_expiry_state(cfg):
    """Create terminal timer state before requesting the workstation lock."""
    terminal = dict(cfg)
    terminal.update({
        "remaining_seconds": 0,
        "deadline_epoch": 0,
        "session_started_epoch": 0,
        "paused": True,
        "expiry_lock_state": "pending",
    })
    return terminal


def with_blocking_enabled(cfg, enabled):
    """Return a toggle result without changing any timer or expiry field."""
    changed = dict(cfg)
    changed["blocking_enabled"] = bool(enabled)
    return changed


def refresh_safe_mode_latch(config_ok, lock_latched):
    """Allow a later config repair to trigger safe-mode locking again."""
    return False if config_ok else bool(lock_latched)


def record_safe_mode_lock(lock_succeeded, lock_latched):
    """Latch safe-mode locking only after Windows accepts the request."""
    return bool(lock_latched or lock_succeeded)


def safe_mode_lock_due(now, last_attempt):
    """Return whether a safe-mode lock attempt may run now."""
    return last_attempt is None or now - last_attempt >= SAFE_MODE_LOCK_RETRY_INTERVAL_SECONDS


def compute_guard_policy(cfg, ok, now=None, lock_attempts=0,
                         last_lock_attempt=None, lock_latched=False,
                         safe_mode_lock_latched=False):
    """Return deterministic blocking, timer, and lock decisions."""
    if now is None:
        now = time.time()
    safe_mode = not ok
    timer_state = derive_timer_state(cfg, now=now)
    attempts = max(0, int(lock_attempts or 0))
    policy = {
        "safe_mode": safe_mode,
        "timer_state": timer_state,
        "enforce_blocking": compute_enforcement(cfg, ok, now=now),
        "lock_required": False,
        "persistence_action": None,
        "lock_attempts_remaining": max(0, MAX_LOCK_ATTEMPTS - attempts),
        "retry_exhausted": False,
        "failure": None,
    }

    if safe_mode:
        policy["lock_required"] = not safe_mode_lock_latched
        return policy
    if timer_state != "expired-pending" or lock_latched:
        return policy

    if cfg.get("expiry_lock_state", "none") != "pending":
        policy["persistence_action"] = "pending"
    if attempts >= MAX_LOCK_ATTEMPTS:
        policy["retry_exhausted"] = True
        policy["failure"] = "lock retry limit exhausted"
        return policy
    if (attempts > 0 and last_lock_attempt is not None
            and now - last_lock_attempt < LOCK_RETRY_INTERVAL_SECONDS):
        return policy
    policy["lock_required"] = True
    return policy


def record_expiry_lock(cfg, lock_succeeded, persistence_succeeded):
    """Apply one lock request result to an in-memory lifecycle state."""
    result_cfg = dict(cfg)
    if result_cfg.get("expiry_lock_state", "none") not in ("pending", "locked"):
        result_cfg = prepare_expiry_state(result_cfg)
    result_cfg["expiry_lock_state"] = "pending"
    result = {"config": result_cfg, "lock_latched": False, "failure": None}
    if not lock_succeeded:
        result["failure"] = "LockWorkStation request failed"
        return result
    result["lock_latched"] = True
    if persistence_succeeded:
        result_cfg["expiry_lock_state"] = "locked"
    else:
        result["failure"] = "persist locked state failed"
    return result


def _trusted_enforcement_cfg(cfg, config_ok):
    if config_ok:
        return cfg
    # Never copy lists or timer values from an invalid file into enforcement.
    return config.default_config()


def _reconcile_processes(cfg, config_ok=True):
    """Kill configured running processes and return a channel result."""
    desired = _trusted_enforcement_cfg(cfg, config_ok)
    processes, _domains = blocklists.get_effective_blocklists(desired)
    try:
        running = windows.get_running_processes()
    except Exception as exc:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "blocked": [],
            "killed": [],
            "message": str(exc),
        }
    if running is None:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "blocked": [],
            "killed": [],
            "message": "could not verify running processes",
        }

    killed = []
    failures = []
    running_lower = {str(name).lower().replace(".exe", "") for name in running}
    for name in processes:
        normalized = str(name).strip().lower().replace(".exe", "")
        if not normalized or normalized not in running_lower:
            continue
        image = normalized + ".exe"
        try:
            ok, message = windows.kill_process(image)
        except Exception as exc:
            ok, message = False, str(exc)
        if ok:
            killed.append(normalized)
        else:
            failures.append("{}: {}".format(image, message))
    if failures:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "blocked": killed,
            "killed": killed,
            "message": "; ".join(failures),
        }
    return True, {
        "ok": True,
        "status": "applied",
        "attempted": True,
        "blocked": killed,
        "killed": killed,
        "message": "{} process rule(s) checked".format(len(processes)),
    }


def _reconcile_hosts(cfg, config_ok=True):
    desired = _trusted_enforcement_cfg(cfg, config_ok)
    enabled = compute_enforcement(desired, config_ok)
    _processes, domains = blocklists.get_effective_blocklists(desired)
    expected = domains if enabled else []
    try:
        ok = hosts.ensure(expected)
    except Exception as exc:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "blocked": expected,
            "message": str(exc),
        }
    if not ok:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "blocked": expected,
            "message": "hosts file could not be reconciled",
        }
    return True, {
        "ok": True,
        "status": "applied",
        "attempted": True,
        "blocked": expected,
        "message": "{} domain(s) {}".format(len(expected), "blocked" if enabled else "cleared"),
    }


def _reconcile_firewall(enabled, program_paths=None):
    try:
        if program_paths:
            ok, details = firewall.reconcile(enabled, program_paths=program_paths)
        else:
            ok, details = firewall.reconcile(enabled)
    except Exception as exc:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "message": str(exc),
        }
    if not ok:
        return False, {
            "ok": False,
            "status": "failed",
            "attempted": True,
            "message": str(details),
            "details": details,
        }
    return True, {
        "ok": True,
        "status": "applied",
        "attempted": True,
        "message": str(details),
        "details": details,
    }


def _normalize_channel_detail(detail, ok, attempted=True):
    """Keep adapter results uniform even when a legacy adapter omits fields."""
    normalized = dict(detail or {})
    normalized["ok"] = bool(ok)
    normalized.setdefault("status", "applied" if ok else "failed")
    normalized.setdefault("attempted", attempted)
    normalized.setdefault("message", "")
    if "blocked" not in normalized:
        normalized["blocked"] = list(normalized.get("killed", []))
    return normalized


def reconcile_blocking(cfg, config_ok=True, include_doh=False):
    """Apply desired process, hosts, and firewall state immediately."""
    desired = _trusted_enforcement_cfg(cfg, config_ok)
    enabled = compute_enforcement(desired, config_ok)
    channels = {}
    if enabled:
        process_ok, process_detail = _reconcile_processes(desired, config_ok=config_ok)
    else:
        process_ok, process_detail = True, {
            "ok": True,
            "status": "disabled",
            "attempted": False,
            "blocked": [],
            "killed": [],
            "message": "process killing disabled",
        }
    process_detail = _normalize_channel_detail(process_detail, process_ok, attempted=enabled)
    channels["process"] = process_detail

    hosts_ok, hosts_detail = _reconcile_hosts(desired, config_ok=config_ok)
    hosts_detail = _normalize_channel_detail(hosts_detail, hosts_ok)
    channels["hosts"] = hosts_detail

    firewall_ok, firewall_detail = _reconcile_firewall(
        enabled, program_paths=desired.get("blocked_exe_paths", [])
    )
    firewall_detail = _normalize_channel_detail(firewall_detail, firewall_ok)
    channels["firewall"] = firewall_detail

    # DoH is a separate administrator policy. Re-assert it when enabled, but
    # keep its failure separate from the three blocking-channel result.
    doh_detail = {"ok": True, "status": "not-needed", "message": "not applied"}
    if include_doh and enabled:
        try:
            doh_ok, doh_message = network.apply_doh_policies()
            doh_detail = {
                "ok": bool(doh_ok),
                "status": "applied" if doh_ok else "failed",
                "message": doh_message,
            }
        except Exception as exc:
            doh_detail = {"ok": False, "status": "failed", "message": str(exc)}
    channels["doh"] = doh_detail

    # DoH failure is reported separately; it must not hide process/hosts/
    # firewall results or make the three-channel contract silently false.
    required_ok = process_ok and hosts_ok and firewall_ok
    return {
        "ok": required_ok,
        "safe_mode": not config_ok,
        "blocking_enabled": enabled,
        "enabled": enabled,
        "process": process_detail,
        "hosts": hosts_detail,
        "firewall": firewall_detail,
        "channels": channels,
    }


def _log_reconcile(result):
    for channel, detail in result.get("channels", {}).items():
        if detail.get("status") == "failed":
            log("blocking {} failed: {}".format(channel, detail.get("message", "unknown error")))


def _persist_pending(cfg):
    terminal = prepare_expiry_state(cfg)
    ok, message = config.persist_guard_state(terminal)
    if not ok:
        log("expiry pending state could not be persisted: {}".format(message))
    return terminal, ok


def request_expiry_lock(cfg):
    """Persist terminal expiry, request a lock, then persist completion."""
    if cfg.get("expiry_lock_state", "none") == "locked":
        return {
            "config": dict(cfg),
            "lock_latched": True,
            "pending_persisted": True,
            "locked_persisted": True,
            "failure": None,
        }

    terminal = prepare_expiry_state(cfg)
    failures = []
    try:
        pending_persisted, pending_message = config.persist_guard_state(terminal)
    except Exception as exc:
        pending_persisted, pending_message = False, str(exc)
    if not pending_persisted:
        failure = "persist pending state failed: {}".format(pending_message)
        return {
            "config": terminal,
            "lock_latched": False,
            "pending_persisted": False,
            "locked_persisted": False,
            "failure": failure,
        }

    try:
        lock_succeeded = bool(windows.lock_workstation())
    except Exception as exc:
        lock_succeeded = False
        failures.append("LockWorkStation exception: {}".format(exc))

    if not lock_succeeded:
        result = record_expiry_lock(terminal, False, False)
        failures.append(result["failure"])
        result["pending_persisted"] = bool(pending_persisted)
        result["locked_persisted"] = False
        result["failure"] = "; ".join(item for item in failures if item)
        return result

    locked_cfg = dict(terminal)
    locked_cfg["expiry_lock_state"] = "locked"
    try:
        locked_persisted, locked_message = config.persist_guard_state(locked_cfg)
    except Exception as exc:
        locked_persisted, locked_message = False, str(exc)
    if not locked_persisted:
        failures.append("persist locked state failed: {}".format(locked_message))

    result = record_expiry_lock(terminal, True, bool(locked_persisted))
    if result.get("failure") and result["failure"] not in failures:
        failures.append(result["failure"])
    result["pending_persisted"] = bool(pending_persisted)
    result["locked_persisted"] = bool(locked_persisted)
    result["failure"] = "; ".join(item for item in failures if item) or None
    return result


def _advance_expiry(cfg, config_ok, now, lock_attempts, last_lock_attempt,
                    lock_latched):
    """Advance expiry once and return updated state/latches."""
    policy = compute_guard_policy(
        cfg, config_ok, now=now, lock_attempts=lock_attempts,
        last_lock_attempt=last_lock_attempt, lock_latched=lock_latched,
    )
    if policy["safe_mode"] or not policy["lock_required"]:
        if policy.get("retry_exhausted"):
            log("LockWorkStation retry limit exhausted; blocking remains active")
        return cfg, lock_attempts, last_lock_attempt, lock_latched, policy

    lock_attempts += 1
    last_lock_attempt = now
    result = request_expiry_lock(cfg)
    if result.get("lock_latched"):
        log("LockWorkStation request accepted (attempt {}/{})".format(
            lock_attempts, MAX_LOCK_ATTEMPTS,
        ))
    if result.get("failure"):
        log("{} (attempt {}/{})".format(result["failure"], lock_attempts, MAX_LOCK_ATTEMPTS))
    return result["config"], lock_attempts, last_lock_attempt, result["lock_latched"], policy


def cleanup_and_exit(code=0, reason="normal", mutex_handle=None, pid=None):
    """Release this guard's ownership; never clear persistent blocking."""
    log("Guard exiting (pid={}, reason={})".format(pid or os.getpid(), reason))
    if reason in ("normal", "interrupted", "stop-request"):
        try:
            windows.set_taskmanager_disabled(False)
        except Exception:
            pass
    remove_pid(expected_pid=pid or os.getpid())
    windows.release_guard_mutex(mutex_handle)
    return code


def main():
    pid = os.getpid()
    mutex_result = windows.acquire_global_mutex(common.GUARD_MUTEX_NAME)
    if not mutex_result.get("ok"):
        log("global guard mutex failed: {}".format(mutex_result.get("message", "unknown error")))
        return 1
    if not mutex_result.get("acquired"):
        if mutex_result.get("duplicate"):
            log("duplicate guard refused by global mutex")
        else:
            log("global guard mutex was not acquired")
        return 0
    mutex_handle = mutex_result.get("handle")
    stop_channel_ok, stop_channel_message = windows.ensure_guard_stop_channel()
    if not stop_channel_ok:
        log("Guard stop channel unavailable: {}".format(stop_channel_message))
    if not write_pid(pid):
        windows.release_guard_mutex(mutex_handle)
        return 1

    safe_mode_lock_latched = False
    last_safe_mode_lock_attempt = None
    clock_lock_latched = False
    lock_attempts = 0
    last_lock_attempt = None
    lock_latched = False
    last_reconcile = 0.0
    last_process_reconcile = 0.0
    last_policy = None
    pending_policy = None
    policy_attempts = 0
    next_policy_retry = 0.0
    anchor = [time.time(), time.monotonic()]
    guard_started_at = anchor[0]
    log("Guard started (pid={}, persistent)".format(pid))

    if not common.is_elevated():
        log("WARNING: guard running without elevation; system enforcement may fail")

    try:
        while True:
            if windows.guard_stop_requested(pid, guard_started_at):
                log("Guard stop request accepted (pid={})".format(pid))
                code = cleanup_and_exit(
                    0,
                    reason="stop-request",
                    mutex_handle=mutex_handle,
                    pid=pid,
                )
                mutex_handle = None
                return code
            now = time.time()
            cfg, config_ok = config.load_validated(now=now)
            safe_mode_lock_latched = refresh_safe_mode_latch(
                config_ok, safe_mode_lock_latched,
            )

            policy = compute_guard_policy(
                cfg, config_ok, now=now, lock_attempts=lock_attempts,
                last_lock_attempt=last_lock_attempt, lock_latched=lock_latched,
                safe_mode_lock_latched=safe_mode_lock_latched,
            )
            if policy["timer_state"] not in ("expired-pending", "expired-locked"):
                # A newly started timer gets a fresh bounded lock budget. The
                # completed lock of an older timer must not consume it.
                lock_attempts = 0
                last_lock_attempt = None
                lock_latched = False
            if policy["safe_mode"] and policy["lock_required"]:
                if safe_mode_lock_due(now, last_safe_mode_lock_attempt):
                    last_safe_mode_lock_attempt = now
                    try:
                        lock_succeeded = bool(windows.lock_workstation())
                    except Exception as exc:
                        lock_succeeded = False
                        log("safe-mode LockWorkStation exception: {}".format(exc))
                    safe_mode_lock_latched = record_safe_mode_lock(
                        lock_succeeded, safe_mode_lock_latched,
                    )
                    if not lock_succeeded:
                        log("safe-mode LockWorkStation request failed; will retry")

            enforce = policy["enforce_blocking"]
            if enforce != last_policy and enforce != pending_policy:
                pending_policy = enforce
                policy_attempts = 0
                next_policy_retry = 0.0
            if pending_policy is not None and now >= next_policy_retry:
                try:
                    policy_ok = bool(windows.set_taskmanager_disabled(pending_policy))
                except Exception as exc:
                    policy_ok = False
                    log("session policy update exception: {}".format(exc))
                if policy_ok:
                    last_policy = pending_policy
                    pending_policy = None
                    policy_attempts = 0
                else:
                    policy_attempts += 1
                    delay = min(
                        POLICY_RETRY_MAX_INTERVAL_SECONDS,
                        POLICY_RETRY_INTERVAL_SECONDS * (
                            2 ** min(max(0, policy_attempts - 1), 4)
                        ),
                    )
                    next_policy_retry = now + delay
                    log(
                        "session policy update failed; retry {} in {:.1f}s".format(
                            policy_attempts, delay,
                        )
                    )

            if now - last_process_reconcile >= LOOP_SECONDS:
                process_ok, process_detail = _reconcile_processes(cfg, config_ok=config_ok) if enforce else (True, {
                    "status": "disabled", "message": "process killing disabled", "killed": [],
                })
                if not process_ok:
                    log("blocking process channel failed: {}".format(process_detail.get("message", "unknown error")))
                last_process_reconcile = now

            if now - last_reconcile >= RECONCILE_SECONDS:
                result = reconcile_blocking(
                    cfg, config_ok=config_ok, include_doh=True,
                )
                _log_reconcile(result)
                last_reconcile = now

            if config_ok:
                cfg, lock_attempts, last_lock_attempt, lock_latched, _expiry_policy = _advance_expiry(
                    cfg, config_ok, now, lock_attempts, last_lock_attempt, lock_latched,
                )

            wall0, mono0 = anchor
            mono_now = time.monotonic()
            if _is_clock_drift_suspicious(wall0, mono0, now, mono_now):
                drift = (now - wall0) - (mono_now - mono0)
                if not clock_lock_latched:
                    clock_lock_latched = True
                    log("WARNING: system clock rolled back (drift={:.1f}s)".format(drift))
                    try:
                        if not windows.lock_workstation():
                            log("clock rollback LockWorkStation request failed")
                    except Exception as exc:
                        log("clock rollback LockWorkStation exception: {}".format(exc))
            anchor[0], anchor[1] = now, mono_now
            time.sleep(LOOP_SECONDS)
    except KeyboardInterrupt:
        code = cleanup_and_exit(0, reason="interrupted", mutex_handle=mutex_handle, pid=pid)
        mutex_handle = None
        return code
    except Exception as exc:
        log("Guard fatal error: {}".format(exc))
        code = cleanup_and_exit(1, reason="fatal", mutex_handle=mutex_handle, pid=pid)
        mutex_handle = None
        return code
    finally:
        remove_pid(expected_pid=pid)
        if mutex_handle:
            windows.release_guard_mutex(mutex_handle)


def _test_compute_enforcement():
    cases = [
        ("invalid-config", compute_enforcement({}, False, now=1000.0), True),
        ("unset", compute_enforcement({"paused": True}, True, now=1000.0), True),
        ("paused", compute_enforcement({"paused": True, "remaining_seconds": 300}, True, now=1000.0), True),
        ("running", compute_enforcement({"paused": False, "deadline_epoch": 1100}, True, now=1000.0), True),
        ("expired", compute_enforcement({"paused": False, "deadline_epoch": 900}, True, now=1000.0), True),
        ("disabled", compute_enforcement({"blocking_enabled": False}, True, now=1000.0), False),
    ]
    for name, actual, expected in cases:
        print("selftest compute_enforcement: {:<22} {}".format(name, "PASS" if actual is expected else "FAIL"))
    return all(actual is expected for _name, actual, expected in cases)


def _test_lifecycle_policy():
    cfg = {
        "blocking_enabled": True,
        "expiry_lock_state": "none",
        "remaining_seconds": 1,
        "deadline_epoch": 1000.0,
        "session_started_epoch": 900.0,
        "paused": False,
    }
    pending = prepare_expiry_state(cfg)
    first = compute_guard_policy(cfg, True, now=1000.0)
    completed = record_expiry_lock(pending, True, True)
    after_login = compute_guard_policy(completed["config"], True, now=1000.0)
    checks = [
        first["lock_required"] and first["persistence_action"] == "pending",
        pending["paused"] and pending["deadline_epoch"] == 0,
        completed["config"]["expiry_lock_state"] == "locked",
        not after_login["lock_required"] and after_login["enforce_blocking"],
    ]
    for index, passed in enumerate(checks, 1):
        print("selftest lifecycle {:02d}: {}".format(index, "PASS" if passed else "FAIL"))
    return all(checks)


def _test_clock_drift():
    cases = [
        (_is_clock_drift_suspicious(1000, 1000, 1100, 1100), False),
        (_is_clock_drift_suspicious(1000, 1000, 1105, 1100), False),
        (_is_clock_drift_suspicious(1000, 1000, 1040, 1100), True),
        (_is_clock_drift_suspicious(1000, 1000, 1070, 1100), False),
    ]
    for index, (actual, expected) in enumerate(cases, 1):
        print("selftest clock {:02d}: {}".format(index, "PASS" if actual is expected else "FAIL"))
    return all(actual is expected for actual, expected in cases)


def _test_blocklists():
    processes, web = blocklists.get_effective_blocklists({
        "blocklist": ["robloxplayer"],
        "web_blocklist": ["roblox.com"],
        "discord_blocked": True,
    })
    filtered_processes, filtered_web = blocklists.get_effective_blocklists({
        "blocklist": ["discord", "robloxplayer"],
        "web_blocklist": ["discord.com"],
        "discord_blocked": False,
    })
    checks = [
        "discord" in processes and "discord.com" in web,
        "discord" not in filtered_processes and "discord.com" not in filtered_web,
        "robloxplayer" in filtered_processes,
    ]
    for index, passed in enumerate(checks, 1):
        print("selftest blocklists {:02d}: {}".format(index, "PASS" if passed else "FAIL"))
    return all(checks)


def _test_hosts_filter():
    checks = []
    for domains in (
        ["roblox.com", "poki.com"],
        ["has space.com", "has/slash.com", "#comment", ""],
        [],
    ):
        try:
            ok, _changed = hosts.apply(domains, write=False)
            checks.append(ok is True)
        except Exception:
            checks.append(False)
    for index, passed in enumerate(checks, 1):
        print("selftest hosts {:02d}: {}".format(index, "PASS" if passed else "FAIL"))
    return all(checks)


def _selftest():
    print("=== KDQN TimeShield self-test ===")
    checks = [
        _test_compute_enforcement(),
        _test_lifecycle_policy(),
        _test_clock_drift(),
        _test_blocklists(),
        _test_hosts_filter(),
    ]
    if all(checks):
        print("selftest: ALL PASSED")
        return
    print("selftest: FAILURES DETECTED")
    raise SystemExit(1)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    elif "--lock-once" in sys.argv:
        raise SystemExit(0 if windows.lock_workstation_direct() else 1)
    else:
        if "--debug" in sys.argv:
            log("DEBUG MODE: persistent guard running in foreground")
        raise SystemExit(main())
