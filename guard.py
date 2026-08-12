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


def log(msg):
    common.log(msg, tag="GUARD")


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
    """Pure function: should guard enforce (block games/hosts) right now?

    Returns True only when config is valid, session is active (not paused),
    and deadline is still in the future.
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


def blocking_worker():
    """Daemon thread: block games + enforce hosts. Reads config each tick to
    know whether a session is active — when session ends, unblock; when session
    is active, enforce. Dies with the process when guard exits."""
    last_hosts_check = 0.0
    last_doh_check = 0.0
    while True:
        try:
            cfg, ok = config.load_validated()
            now = time.time()

            enforce = compute_enforcement(cfg, ok)

            if enforce:
                processes_to_block, web_to_block = blocklists.get_effective_blocklists(cfg)
                blocklist = [b.lower() for b in processes_to_block if b]
                running = windows.get_running_processes()
                for name in blocklist:
                    if name in running:
                        okk, msg = windows.kill_process(name + ".exe")
                        if okk:
                            log("blocked game: " + msg)

                if now - last_hosts_check > 60:
                    last_hosts_check = now
                    hosts.ensure(web_to_block)
                    if now - last_doh_check > 300:
                        last_doh_check = now
                        network.apply_doh_policies()
            else:
                if now - last_hosts_check > 60:
                    last_hosts_check = now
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


def cleanup_and_exit(code):
    log("Guard exiting (pid={})".format(os.getpid()))
    try:
        _unblock_hosts()
    except Exception:
        pass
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
        cleanup_and_exit(0)

    active = not paused and deadline > 0 and deadline > now
    paused_session = paused and frozen > 0

    if not active and not paused_session:
        log("No session — guard exiting")
        cleanup_and_exit(0)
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

            # 1) Invalid config signature → lock once → exit
            if not ok:
                if exit_reason is None:
                    exit_reason = "tamper"
                    log("WARNING: config signature invalid — locking machine")
                    windows.lock_workstation()
                break

            # 2) No session → exit
            if not paused and deadline <= 0:
                log("Session cancelled — guard exiting")
                break
            if paused and frozen <= 0:
                log("Paused session cleared — guard exiting")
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

            # 4) Active — enforcement
            remaining = deadline - now
            if remaining <= 0:
                if exit_reason is None:
                    exit_reason = "expired"
                    log("TIME'S UP — locking machine")
                    windows.lock_workstation()
                break

            # 5) Clock drift detection
            wall0, mono0 = anchor
            wall1, mono1 = now, time.monotonic()
            drift = (wall1 - wall0) - (mono1 - mono0)
            if abs(drift) > 2:
                log("WARNING: system clock changed (drift={:.1f}s) — locking machine".format(drift))
                windows.lock_workstation()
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
        cleanup_and_exit(0)


def _selftest():
    """Run pure-logic lifecycle tests. No machine mutation. Exit 0 on pass, 1 on fail."""
    ok = True

    # Mock time
    now = 1000.0
    past = 900.0
    future = 1100.0

    # Case 1: invalid config → no enforcement
    r = compute_enforcement({"deadline_epoch": future, "paused": False}, False, now=now)
    ok = ok and (r is False)
    print("selftest: invalid-config     {}".format("PASS" if not r else "FAIL"))

    # Case 2: paused → no enforcement
    r = compute_enforcement({"deadline_epoch": future, "paused": True}, True, now=now)
    ok = ok and (r is False)
    print("selftest: paused             {}".format("PASS" if not r else "FAIL"))

    # Case 3: no deadline → no enforcement
    r = compute_enforcement({"deadline_epoch": 0, "paused": False}, True, now=now)
    ok = ok and (r is False)
    print("selftest: no-deadline        {}".format("PASS" if not r else "FAIL"))

    # Case 4: active session → enforce
    r = compute_enforcement({"deadline_epoch": future, "paused": False}, True, now=now)
    ok = ok and (r is True)
    print("selftest: active-enforce     {}".format("PASS" if r else "FAIL"))

    # Case 5: expired → no enforcement
    r = compute_enforcement({"deadline_epoch": past, "paused": False}, True, now=now)
    ok = ok and (r is False)
    print("selftest: expired            {}".format("PASS" if not r else "FAIL"))

    # Case 6: paused with frozen time → no enforcement (align with main)
    r = compute_enforcement({"deadline_epoch": 0, "paused": True, "remaining_seconds": 300}, True, now=now)
    ok = ok and (r is False)
    print("selftest: paused-frozen      {}".format("PASS" if not r else "FAIL"))

    # Case 7: cancelling (paused→unpaused with deadline in past) → no enforcement
    r = compute_enforcement({"deadline_epoch": past, "paused": False}, True, now=now)
    ok = ok and (r is False)
    print("selftest: cancelled          {}".format("PASS" if not r else "FAIL"))

    if ok:
        print("selftest: ALL PASSED")
    else:
        print("selftest: FAILURES DETECTED")
        sys.exit(1)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        try:
            main()
        except Exception as e:
            common.log("Guard fatal error: {}".format(e), tag="GUARD")
            remove_pid()
