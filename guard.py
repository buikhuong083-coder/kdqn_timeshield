# -*- coding: utf-8 -*-
"""Guard — KDQN TimeShield monitoring process (per-session, on-demand).

Spawned by the admin GUI (elevated) when parent clicks "Start". Responsibilities:
- Block game apps (taskkill by process name) + restore web blocklist (hosts).
- Show countdown overlay (tkinter, always-on-top).
- Lock workstation EXACTLY ONCE when time expires or config is tampered, then exit.
- Cross-check clock (time vs monotonic) to detect system clock changes.
- Disable Task Manager during session; re-enable on exit.

Does NOT run permanently — only exists while an active session is in progress.
No watchdog, no Task Scheduler.
"""
import os
import sys
import threading
import time

try:
    import tkinter as tk
except Exception:
    tk = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.hosts as hosts
import lib.network as network
import lib.windows as windows

LOOP_SECONDS = 2

# Module-level flag: set True when guard is exiting so blocking_worker stops
# touching hosts file before main thread unblocks.
_exiting = False

# Clock-drift threshold: below -30s means clock was rolled back (cheating).
# Standby/hibernate and NTP corrections typically drift <15s in either
# direction; 30s leaves a 2x safety margin so normal sleep doesn't false-lock.
CLOCK_DRIFT_THRESHOLD = 30.0


def log(msg):
    common.log(msg, tag="GUARD")


def _is_clock_drift_suspicious(wall0, mono0, wall1, mono1):
    """Pure function: True if clock was rolled back beyond the threshold.

    drift = (wall1 - wall0) - (mono1 - mono0)
      drift > 0  -> wall clock moved faster than monotonic (clock moved forward,
                    e.g. NTP correction or user moved clock ahead). This does
                    NOT benefit the child (deadline arrives sooner), so we
                    ignore it.
      drift < 0  -> wall clock moved slower than monotonic (clock rolled back).
                    This DOES benefit the child (deadline arrives later) — only
                    suspicious case.
    Returns True only when drift < -CLOCK_DRIFT_THRESHOLD (clock rolled back
    more than 30s).
    """
    drift = (wall1 - wall0) - (mono1 - mono0)
    return drift < -CLOCK_DRIFT_THRESHOLD


def write_pid(pid):
    try:
        os.makedirs(os.path.dirname(common.GUARD_PID_FILE), exist_ok=True)
        with open(common.GUARD_PID_FILE, "w") as f:
            f.write(str(pid))
    except Exception:
        pass


def remove_pid():
    try:
        if os.path.exists(common.GUARD_PID_FILE):
            os.remove(common.GUARD_PID_FILE)
    except Exception:
        pass


def _unblock_hosts():
    try:
        hosts.apply([], write=True)
        log("web blocking removed (hosts restored to normal)")
    except Exception as e:
        log("web unblock error: {}".format(e))


def compute_enforcement(cfg, ok, now=None):
    """Pure function: should guard actively block games/hosts right now?

    Active enforcement = config valid, session running (not paused), and the
    deadline is still in the future. This drives the normal session window.
    """
    if now is None:
        now = time.time()
    if not ok:
        return False
    deadline = cfg.get("deadline_epoch", 0) or 0
    paused = cfg.get("paused", True)
    if paused:
        return False
    if deadline <= 0:
        return False
    return deadline > now


def compute_persist_after_expiry(cfg, ok, now=None):
    """Pure function: should guard keep blocking AFTER the deadline passed?

    With C1 (READ BEFORE this change was written as "one-shot"): a guard that
    hits expiry should NOT exit — the child could unlock (auto-login / session
    restore) and play unblocked forever. Instead the guard keeps enforcing
    (block games + hosts) and the main thread re-locks the workstation every
    tick until the parent clears the session from the GUI.

    Returns True when:
    - config is INVALID (tampered) → treat as "keep blocking everything" (M9):
      a tampered config must not give the child an unblocked window.
    - OR a deadline was set, session is NOT paused, and now >= deadline.
    """
    if now is None:
        now = time.time()
    if not ok:
        # M9: "block_everything_when_unsigned" — a tampered/invalid config must
        # keep games+hosts blocked (fail-closed), in addition to the main
        # thread re-locking the workstation until the parent resets.
        return True
    deadline = cfg.get("deadline_epoch", 0) or 0
    paused = cfg.get("paused", True)
    if paused:
        return False
    if deadline <= 0:
        return False
    return now >= deadline


def blocking_worker():
    """Daemon thread: block games + enforce hosts. Reads config each tick to
    know whether a session is active — when session ends, unblock; when session
    is active, enforce. Dies with the process when guard exits.

    Checks _exiting flag at the top of each iteration so the main thread can
    signal a clean shutdown before unblocking hosts — prevents two threads
    writing the hosts file at the same time."""
    last_hosts_check = 0.0
    last_doh_check = 0.0
    while True:
        if _exiting:
            return
        try:
            cfg, ok = config.load_validated()
            now = time.time()

            # C1: after expiry (deadline passed, not paused) the guard must
            # KEEP enforcing — not unblock hosts — until the parent resets.
            active = compute_enforcement(cfg, ok)
            expired_persist = compute_persist_after_expiry(cfg, ok)

            if active or expired_persist:
                if _exiting:
                    return
                processes_to_block, web_to_block = blocklists.get_effective_blocklists(cfg)
                blocklist = [b.lower() for b in processes_to_block if b]
                running, enum_ok = windows.get_running_processes()
                if not enum_ok:
                    # M7: enumeration failed (tasklist hijacked/blocked) — do
                    # NOT silently pass through as "nothing running". Log it so
                    # the admin (reading logs / diagnostics) can see process
                    # blocking is degraded, rather than thinking it works.
                    log("WARNING: could not enumerate processes (tasklist failed) — process blocking disabled this tick")
                for name in blocklist:
                    if enum_ok and name in running:
                        okk, msg = windows.kill_process(name + ".exe")
                        if okk:
                            log("blocked game: " + msg)

                if now - last_hosts_check > 60:
                    last_hosts_check = now
                    if not _exiting:
                        hosts.ensure(web_to_block)
                    if now - last_doh_check > 300:
                        last_doh_check = now
                        if not _exiting:
                            network.apply_doh_policies()
            else:
                if now - last_hosts_check > 60:
                    last_hosts_check = now
                    if not _exiting:
                        _unblock_hosts()
        except Exception as e:
            log("blocking_worker error: {}".format(e))
        time.sleep(LOOP_SECONDS)


class CountdownOverlay:
    """Small corner window showing remaining time.
    overrideredirect = no border/close button; topmost = always on top."""

    def __init__(self, root):
        self.root = root
        self.root.withdraw()
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        try:
            self.root.attributes("-toolwindow", True)
        except Exception:
            pass
        try:
            self.root.attributes("-alpha", 0.9)
        except Exception:
            pass
        try:
            self.root.wm_attributes("-class", "KDQN-TimeShield")
        except Exception:
            pass

        self.label = tk.Label(
            root, text="", bg="#1a1a2e", fg="#ffffff",
            font=("Consolas", 13, "bold"), padx=10, pady=5,
        )
        self.label.pack()
        self._show = False
        self._place()

    def _place(self):
        self.root.update_idletasks()
        w = self.root.winfo_reqwidth()
        sw = self.root.winfo_screenwidth()
        x = sw - w - 16
        self.root.geometry("+{}+10".format(x))

    def update(self, remaining, paused):
        mins, secs = divmod(int(remaining), 60)
        if paused:
            text = "KDQN TimeShield - paused - {:02d}:{:02d} left".format(mins, secs)
        elif remaining > 0:
            text = "KDQN TimeShield - {:02d}:{:02d} left".format(mins, secs)
        else:
            text = "KDQN TimeShield - time's up"
        self.label.config(text=text)
        if bool(text):
            self._place()
            self.root.deiconify()
        else:
            self.root.withdraw()


def cleanup_and_exit(code, reason="normal"):
    """Exit guard. reason controls whether hosts block zone is cleared.

    reason="normal"/"paused": unblock hosts (admin ended the session cleanly).
    reason="tamper": keep the block zone — machine is in safe mode. With C1 the
        guard no longer EXITS on expiry (it locks persistently until parent
        reset), so "expired" is no longer a cleanup reason here; when the parent
        resets, reason="normal" applies and hosts are unblocked.
    """
    global _exiting
    _exiting = True
    log("Guard exiting (pid={}, reason={})".format(os.getpid(), reason))
    # Give blocking_worker a moment to observe _exiting and stop touching hosts
    time.sleep(0.5)
    if reason in ("normal", "paused"):
        try:
            _unblock_hosts()
        except Exception:
            pass
    else:
        log("Keeping hosts block zone (reason={})".format(reason))
    try:
        windows.set_taskmanager_disabled(False)
    except Exception:
        pass
    remove_pid()
    sys.exit(code)


def main():
    pid = os.getpid()
    write_pid(pid)
    log("Guard started (pid={})".format(pid))

    if not common.is_elevated():
        log("WARNING: guard running without elevation")

    cfg, ok = config.load_validated()
    now = time.time()
    deadline = cfg.get("deadline_epoch", 0) or 0
    paused = cfg.get("paused", True)
    frozen = cfg.get("remaining_seconds", 0) or 0

    if not ok:
        log("WARNING: config signature invalid or missing — locking machine")
        windows.lock_workstation()
        cleanup_and_exit(0, reason="tamper")

    active = not paused and deadline > 0 and deadline > now
    paused_session = paused and frozen > 0

    if not active and not paused_session:
        log("No session — guard exiting")
        cleanup_and_exit(0, reason="normal")
    if active:
        log("Session started: {} seconds remaining".format(int(deadline - now)))
    else:
        log("Session paused — {} seconds frozen".format(frozen))
    windows.set_taskmanager_disabled(True)

    threading.Thread(target=blocking_worker, daemon=True).start()

    overlay_root = None
    overlay = None
    if tk is not None:
        try:
            overlay_root = tk.Tk()
            overlay = CountdownOverlay(overlay_root)
        except Exception:
            log("Error creating overlay — running without overlay")

    anchor = [time.time(), time.monotonic()]
    exit_reason = None

    try:
        while True:
            cfg, ok = config.load_validated()
            now = time.time()
            deadline = cfg.get("deadline_epoch", 0) or 0
            paused = cfg.get("paused", True)
            frozen = cfg.get("remaining_seconds", 0) or 0

            # 1) Invalid config signature → SAFE MODE: keep the machine locked and keep
            #    blocking. Previously the guard locked once and exited; combined
            #    with C1 (one-shot) that meant a tampered config ended all
            #    enforcement once the desktop was re-unlocked. Now we stay up:
            #    the worker keeps games+hosts blocked (compute_persist_after_expiry
            #    returns True for ok=False) and we re-lock every tick until the
            #    admin resets/config is restored.
            if not ok:
                if exit_reason is None:
                    exit_reason = "tamper"
                    log("WARNING: config signature invalid — SAFE MODE (locked, blocking)")
                windows.lock_workstation()
                time.sleep(LOOP_SECONDS)
                continue

            # 2) No session → exit
            if not paused and deadline <= 0:
                log("Session cancelled — guard exiting")
                if exit_reason is None:
                    exit_reason = "normal"
                break
            if paused and frozen <= 0:
                log("Paused session cleared — guard exiting")
                if exit_reason is None:
                    exit_reason = "normal"
                break

            # 3) Paused → overlay only, no enforcement
            if paused:
                remaining = frozen
                if overlay is not None and overlay_root is not None:
                    try:
                        overlay.update(int(remaining), paused)
                        overlay_root.update()
                    except Exception:
                        overlay_root = None
                        overlay = None
                time.sleep(LOOP_SECONDS)
                continue

            # 4) Active — enforcement. When time expires, we DON'T exit:
            #     C1 (guard was one-shot) meant a reboot/lock-dismiss ended
            #     enforcement forever. Instead, keep the loop alive and
            #     re-lock every tick until the parent clears the session.
            remaining = deadline - now
            if remaining <= 0:
                if not paused:
                    log("TIME'S UP — locking machine ({}s past deadline)".format(int(-remaining)))
                    windows.lock_workstation()
                    # Keep enforcing: blocking_worker holds games+hosts blocked
                    # via compute_persist_after_expiry. Only a GUI Reset (which
                    # writes paused=True + deadline=0) ends this loop.
                time.sleep(LOOP_SECONDS)
                continue

            # 5) Clock drift detection — lock only on clock rollback > 30s
            # (clock moved forward does not benefit the child: deadline arrives
            # sooner. Standby/hibernate and NTP corrections drift <30s.)
            wall0, mono0 = anchor
            wall1, mono1 = now, time.monotonic()
            if _is_clock_drift_suspicious(wall0, mono0, wall1, mono1):
                drift = (wall1 - wall0) - (mono1 - mono0)
                log("WARNING: system clock rolled back (drift={:.1f}s) — locking machine".format(drift))
                windows.lock_workstation()
                # H4: lock once, then EXIT. Previously this branch called
                # lock_workstation() every tick and never broke the loop — the
                # guard hung forever, Task Manager stayed disabled, and
                # guard.pid was never removed. Exiting (via finally →
                # cleanup_and_exit) re-enables Task Manager and removes the pid.
                if exit_reason is None:
                    exit_reason = "tamper"
                break
            anchor[0], anchor[1] = wall1, mono1

            # 6) Update overlay
            if overlay is not None and overlay_root is not None:
                try:
                    overlay.update(int(remaining), paused)
                    overlay_root.update()
                except Exception:
                    overlay_root = None
                    overlay = None
                    log("Overlay closed — continuing enforcement without overlay")

            time.sleep(LOOP_SECONDS)
    finally:
        cleanup_and_exit(0, reason=exit_reason or "normal")


def _test_compute_enforcement():
    """Pure-logic lifecycle tests for compute_enforcement. No machine mutation."""
    ok = True
    now = 1000.0
    past = 900.0
    future = 1100.0

    results = []

    # Case 1: invalid config → no enforcement
    r = compute_enforcement({"deadline_epoch": future, "paused": False}, False, now=now)
    ok = ok and (r is False)
    results.append(("invalid-config", not r))

    # Case 2: paused → no enforcement
    r = compute_enforcement({"deadline_epoch": future, "paused": True}, True, now=now)
    ok = ok and (r is False)
    results.append(("paused", not r))

    # Case 3: no deadline → no enforcement
    r = compute_enforcement({"deadline_epoch": 0, "paused": False}, True, now=now)
    ok = ok and (r is False)
    results.append(("no-deadline", not r))

    # Case 4: active session → enforce
    r = compute_enforcement({"deadline_epoch": future, "paused": False}, True, now=now)
    ok = ok and (r is True)
    results.append(("active-enforce", r is True))

    # Case 5: expired → no enforcement
    r = compute_enforcement({"deadline_epoch": past, "paused": False}, True, now=now)
    ok = ok and (r is False)
    results.append(("expired", not r))

    # Case 6: paused with frozen time → no enforcement (align with main)
    r = compute_enforcement({"deadline_epoch": 0, "paused": True, "remaining_seconds": 300}, True, now=now)
    ok = ok and (r is False)
    results.append(("paused-frozen", not r))

    # Case 7: cancelled (paused→unpaused with deadline in past) → no enforcement
    r = compute_enforcement({"deadline_epoch": past, "paused": False}, True, now=now)
    ok = ok and (r is False)
    results.append(("cancelled", not r))

    # Case 8: float deadline (not int) → comparison must still work
    r = compute_enforcement({"deadline_epoch": 1100.5, "paused": False}, True, now=1000.0)
    ok = ok and (r is True)
    results.append(("float-deadline", r is True))

    # Case 9: deadline exactly equal to now → expired (deadline > now is False)
    r = compute_enforcement({"deadline_epoch": now, "paused": False}, True, now=now)
    ok = ok and (r is False)
    results.append(("deadline=now", not r))

    # Case 10: large remaining_seconds when paused → still no enforcement
    r = compute_enforcement({"deadline_epoch": 0, "paused": True, "remaining_seconds": 99999}, True, now=now)
    ok = ok and (r is False)
    results.append(("paused-large-frozen", not r))

    for name, passed in results:
        print("selftest compute_enforcement: {:<22} {}".format(name, "PASS" if passed else "FAIL"))
    return ok


def _test_clock_drift():
    """Test _is_clock_drift_suspicious: only large rollback (>30s) triggers."""
    ok = True
    results = []

    # No drift → not suspicious
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1100.0, 1100.0)
    ok = ok and (r is False)
    results.append(("drift-0", not r))

    # Drift +5s (clock moved forward, like standby) → NOT suspicious
    # wall: +105s, mono: +100s → drift=+5
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1105.0, 1100.0)
    ok = ok and (r is False)
    results.append(("drift+5s-standby", not r))

    # Drift +60s (clock moved forward a lot) → NOT suspicious (no benefit)
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1160.0, 1100.0)
    ok = ok and (r is False)
    results.append(("drift+60s-forward", not r))

    # Drift -5s (NTP correction) → NOT suspicious (below threshold)
    # wall: +95s, mono: +100s → drift=-5
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1095.0, 1100.0)
    ok = ok and (r is False)
    results.append(("drift-5s-ntp", not r))

    # Drift -60s (clock rolled back, cheating) → SUSPICIOUS
    # wall: +40s, mono: +100s → drift=-60
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1040.0, 1100.0)
    ok = ok and (r is True)
    results.append(("drift-60s-rollback", r is True))

    # Drift exactly -30s (threshold boundary) → NOT suspicious (uses <)
    # wall: +70s, mono: +100s → drift=-30
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1070.0, 1100.0)
    ok = ok and (r is False)
    results.append(("drift-30s-boundary", not r))

    # Drift -31s (just over threshold) → SUSPICIOUS
    r = _is_clock_drift_suspicious(1000.0, 1000.0, 1069.0, 1100.0)
    ok = ok and (r is True)
    results.append(("drift-31s-over", r is True))

    for name, passed in results:
        print("selftest clock_drift: {:<22} {}".format(name, "PASS" if passed else "FAIL"))
    return ok


def _test_blocklists():
    """Test blocklists.get_effective_blocklists Discord merge/filter logic."""
    import lib.blocklists as blk
    ok = True
    results = []

    # discord_blocked=True → Discord processes/web merged in
    processes, web = blk.get_effective_blocklists({
        "blocklist": ["robloxplayer"],
        "web_blocklist": ["roblox.com"],
        "discord_blocked": True,
    })
    c1 = "discord" in processes and "discord.com" in web and "robloxplayer" in processes
    ok = ok and c1
    results.append(("discord-merged", c1))

    # discord_blocked=False → Discord filtered out even if user had manually added it
    processes2, web2 = blk.get_effective_blocklists({
        "blocklist": ["discord", "robloxplayer"],
        "web_blocklist": ["discord.com"],
        "discord_blocked": False,
    })
    c2 = "discord" not in processes2 and "discord.com" not in web2 and "robloxplayer" in processes2
    ok = ok and c2
    results.append(("discord-filtered", c2))

    # Field missing → defaults fail-safe (discord_blocked defaults True via cfg.get default)
    processes3, web3 = blk.get_effective_blocklists({
        "blocklist": ["robloxplayer"],
        "web_blocklist": [],
    })
    c3 = "discord" in processes3
    ok = ok and c3
    results.append(("discord-default-blocked", c3))

    # No duplicates when input has duplicate "discord" + discord_blocked=True
    processes4, _ = blk.get_effective_blocklists({
        "blocklist": ["discord", "discord"],
        "web_blocklist": [],
        "discord_blocked": True,
    })
    c4 = processes4.count("discord") == 1
    ok = ok and c4
    results.append(("no-duplicate-after-merge", c4))

    # Empty inputs → only Discord (default blocked) is returned
    processes5, web5 = blk.get_effective_blocklists({
        "blocklist": [],
        "web_blocklist": [],
        "discord_blocked": True,
    })
    c5 = processes5 == list(blk.BLOCKED_DISCORD["processes"]) and web5 == list(blk.BLOCKED_DISCORD["web"])
    ok = ok and c5
    results.append(("empty-input-discord-only", c5))

    for name, passed in results:
        print("selftest blocklists: {:<24} {}".format(name, "PASS" if passed else "FAIL"))
    return ok


def _test_hosts_filter():
    """Test hosts.apply domain filtering (write=False — no machine mutation)."""
    ok = True
    results = []

    # Valid domains pass through without crash
    try:
        ok_h, _ = hosts.apply(["roblox.com", "poki.com"], write=False)
        c1 = ok_h is True
    except Exception:
        c1 = False
    ok = ok and c1
    results.append(("valid-domains", c1))

    # Invalid domains are filtered, no crash
    try:
        ok_h, _ = hosts.apply(["has space.com", "has/slash.com", "#comment", "", "  "], write=False)
        c2 = ok_h is True
    except Exception:
        c2 = False
    ok = ok and c2
    results.append(("invalid-filtered", c2))

    # Empty list → empty zone (no crash)
    try:
        ok_h, _ = hosts.apply([], write=False)
        c3 = ok_h is True
    except Exception:
        c3 = False
    ok = ok and c3
    results.append(("empty-list", c3))

    # Mixed valid + invalid → valid kept, invalid dropped, no crash
    try:
        ok_h, _ = hosts.apply(["roblox.com", "bad domain", "good.com"], write=False)
        c4 = ok_h is True
    except Exception:
        c4 = False
    ok = ok and c4
    results.append(("mixed-valid-invalid", c4))

    # BOM-prefixed domain (edge) should be treated as non-comment, non-empty
    try:
        ok_h, _ = hosts.apply(["\ufeffroblox.com"], write=False)
        c5 = ok_h is True
    except Exception:
        c5 = False
    ok = ok and c5
    results.append(("bom-domain-no-crash", c5))

    for name, passed in results:
        print("selftest hosts_filter: {:<24} {}".format(name, "PASS" if passed else "FAIL"))
    return ok


def _test_persist_after_expiry():
    """Test compute_persist_after_expiry: guard must KEEP blocking after expiry
    and on tampered config (C1/M9) — never hand an unblocked window to the child."""
    ok = True
    results = []
    now = 1000.0

    # Expired (deadline in past, not paused) → keep blocking
    r = compute_persist_after_expiry({"deadline_epoch": 900, "paused": False}, True, now=now)
    ok = ok and (r is True)
    results.append(("expired-persist", r is True))

    # Not expired (deadline in future) → do NOT persist-block
    r = compute_persist_after_expiry({"deadline_epoch": 1100, "paused": False}, True, now=now)
    ok = ok and (r is False)
    results.append(("active-no-persist", r is False))

    # Paused → do NOT keep blocking (parent using machine)
    r = compute_persist_after_expiry({"deadline_epoch": 900, "paused": True}, True, now=now)
    ok = ok and (r is False)
    results.append(("paused-no-persist", r is False))

    # No deadline ever set → do NOT persist-block
    r = compute_persist_after_expiry({"deadline_epoch": 0, "paused": False}, True, now=now)
    ok = ok and (r is False)
    results.append(("no-deadline-no-persist", r is False))

    # Tampered config (ok=False) → KEEP blocking (M9 fail-closed)
    r = compute_persist_after_expiry({}, False, now=now)
    ok = ok and (r is True)
    results.append(("tampered-persist", r is True))

    # Tampered even if deadline in future → still keep blocking (fail-closed)
    r = compute_persist_after_expiry({"deadline_epoch": 1100, "paused": False}, False, now=now)
    ok = ok and (r is True)
    results.append(("tampered-future-deadline-persist", r is True))

    # Deadline exactly at now → expired, keep blocking
    r = compute_persist_after_expiry({"deadline_epoch": 1000, "paused": False}, True, now=now)
    ok = ok and (r is True)
    results.append(("deadline==now-persist", r is True))

    for name, passed in results:
        print("selftest persist_after_expiry: {:<31} {}".format(name, "PASS" if passed else "FAIL"))
    return ok


def _selftest():
    """Run all pure-logic tests. No machine mutation. Exit 0 on pass, 1 on fail."""
    print("=== KDQN TimeShield self-test ===")
    all_ok = True

    all_ok = _test_compute_enforcement() and all_ok
    print()
    all_ok = _test_persist_after_expiry() and all_ok
    print()
    all_ok = _test_clock_drift() and all_ok
    print()
    all_ok = _test_blocklists() and all_ok
    print()
    all_ok = _test_hosts_filter() and all_ok

    print()
    if all_ok:
        print("selftest: ALL PASSED")
    else:
        print("selftest: FAILURES DETECTED")
        sys.exit(1)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        # --debug: keep the python.exe console window visible so the admin
        # can see logs and tracebacks in real time (useful when testing on a
        # new machine). Without --debug, GUI launches guard via pythonw.exe
        # (no console) for stealth.
        if "--debug" in sys.argv:
            log("DEBUG MODE: console window will stay open. Run guard_admin.py "
                "and use pythonw.exe for normal (no-console) operation.")
        try:
            main()
        except Exception as e:
            common.log("Guard fatal error: {}".format(e), tag="GUARD")
            remove_pid()
            if "--debug" in sys.argv:
                # In debug mode, surface the traceback so the admin can see it
                # instead of the window closing instantly.
                import traceback
                traceback.print_exc()
                input("Press Enter to close...")
