# -*- coding: utf-8 -*-
"""KDQN TimeShield admin GUI.

Elevated-only (UAC required). Features:
- Login with admin password (required).
- Set screen time (minutes) for child; spawn guard; Reset.
- Pause / resume enforcement (password-gated).
- Add/remove game processes and web game domains.
- View logs.
- Change password / uninstall.
- Auto-lock after ~3 minutes of inactivity.

All config writes go through config.save_config() (HMAC-signed + ACL-protected).
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

import tkinter as tk
from tkinter import messagebox, ttk

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.windows as windows


def require_elevated():
    """Ensure running elevated. If not, auto-elevate via UAC (relaunch_elevated).

    Previously printed an error then exited — causing a flash-and-close cmd window
    on double-click (python.exe error) or silent failure under pythonw.exe.
    Now auto-requests UAC like the install flow.
    """
    if common.is_elevated():
        return True
    relaunch_target = [] if common.is_frozen() else [common.get_script("guard_admin.py")]
    ok = common.relaunch_elevated(relaunch_target)
    if not ok:
        print("Could not elevate to Administrator. Right-click guard_admin.py -> Run as administrator.")
    sys.exit(0 if ok else 1)


def read_log_tail(lines=200):
    """Read the tail of the most recent log file."""
    try:
        files = sorted(
            f for f in os.listdir(common.LOG_DIR)
            if f.startswith("kdqntimeshield-") and f.endswith(".log")
        )
    except OSError:
        return "(no logs yet)"
    if not files:
        return "(no logs yet)"
    path = os.path.join(common.LOG_DIR, files[-1])
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        lines_list = content.splitlines()
        return "\n".join(lines_list[-lines:])
    except Exception as e:
        return "Error reading log: {}".format(e)


def _find_pythonw():
    exe = sys.executable
    if exe.lower().endswith("python.exe"):
        pw = exe[:-10] + "pythonw.exe"
        if os.path.exists(pw):
            return pw
    pw2 = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(pw2):
        return pw2
    return None


class AdminApp:
    def __init__(self, root):
        self.root = root
        self.root.title("KDQN TimeShield — Setup")
        self.root.geometry("760x560")
        self.root.resizable(True, True)

        self.cfg = {}
        self.cfg_ok = False
        self.status_var = tk.StringVar(value="")
        self._idle_timer_id = None
        self._time_timer_id = None
        self._last_activity = 0.0

        self._build_login()
        self._refresh_cfg()

    # ---------- Login screen ----------
    def _build_login(self):
        frame = tk.Frame(self.root, padx=40, pady=40)
        frame.pack(expand=True)
        tk.Label(frame, text="KDQN TimeShield", font=("Segoe UI", 20, "bold")).pack()
        tk.Label(frame, text="Admin password", font=("Segoe UI", 11)).pack(pady=(10, 6))
        self.pw = tk.Entry(frame, show="*", font=("Consolas", 12), width=24)
        self.pw.pack()
        self.pw.bind("<Return>", lambda e: self._do_login())
        self.login_btn = tk.Button(frame, text="Login", command=self._do_login, width=18)
        self.login_btn.pack(pady=12)
        self.err_var = tk.StringVar(value="")
        tk.Label(frame, textvariable=self.err_var, fg="#c0392b").pack()
        self.pw.focus_set()

    def _do_login(self):
        try:
            if config.check_password(self.pw.get()):
                # C2: warn if UAC is disabled — the whole threat model assumes
                # the child cannot elevate. Surface it once at login.
                uac = common.uac_enabled()
                if uac is False:
                    messagebox.showwarning(
                        "UAC disabled",
                        "User Account Control appears DISABLED. A child in the "
                        "Administrators group can grant itself admin rights and "
                        "defeat the screen-time limit. Enable UAC or use a "
                        "Standard account for the child.",
                    )
                self._destroy_all_children()
                self._refresh_cfg()
                self._build_tabs()
                self._start_idle_timer()
            else:
                self.err_var.set("Wrong password!")
        except Exception as e:
            messagebox.showerror("Login error", str(e))

    def _destroy_all_children(self):
        self._stop_idle_timer()
        for child in self.root.winfo_children():
            child.destroy()

    # ---------- Auto-lock on inactivity (B) ----------
    def _start_idle_timer(self):
        self._last_activity = time.time()
        self.root.bind_all("<Key>", self._on_activity)
        self.root.bind_all("<Button>", self._on_activity)
        self.root.bind_all("<Motion>", self._on_activity)
        self._schedule_idle_check()

    def _on_activity(self, event=None):
        self._last_activity = time.time()

    def _schedule_idle_check(self):
        if self._idle_timer_id:
            self.root.after_cancel(self._idle_timer_id)
        self._idle_timer_id = self.root.after(30000, self._check_idle)

    def _check_idle(self):
        try:
            if time.time() - self._last_activity > 180:
                self.status_var.set("Auto-locked due to inactivity")
                self._destroy_all_children()
                self._build_login()
                return
            self._schedule_idle_check()
        except tk.TclError:
            pass

    def _stop_idle_timer(self):
        if self._idle_timer_id:
            self.root.after_cancel(self._idle_timer_id)
        self._idle_timer_id = None
        if self._time_timer_id:
            self.root.after_cancel(self._time_timer_id)
            self._time_timer_id = None
        try:
            self.root.unbind_all("<Key>")
            self.root.unbind_all("<Button>")
            self.root.unbind_all("<Motion>")
        except Exception:
            pass

    def _start_time_timer(self):
        if self._time_timer_id:
            self.root.after_cancel(self._time_timer_id)
        self._time_timer_id = self.root.after(5000, self._tick_time)

    def _tick_time(self):
        try:
            self._update_time_state()
            self._time_timer_id = self.root.after(5000, self._tick_time)
        except tk.TclError:
            pass

    # ---------- Password gate for sensitive buttons (A) ----------
    def _ask_password(self, callback, *args):
        top = tk.Toplevel(self.root)
        top.title("Confirm password")
        top.transient(self.root)
        top.grab_set()
        top.resizable(False, False)

        tk.Label(top, text="Admin password:", font=("Segoe UI", 11)).pack(padx=20, pady=(16, 6))
        pw_var = tk.StringVar()
        e = tk.Entry(top, show="*", textvariable=pw_var, font=("Consolas", 12), width=20)
        e.pack(padx=20, pady=4)
        e.focus_set()
        err_var = tk.StringVar(value="")
        tk.Label(top, textvariable=err_var, fg="#c0392b").pack(pady=(4, 0))

        def verify():
            if config.check_password(pw_var.get()):
                top.destroy()
                callback(*args)
            else:
                err_var.set("Wrong password!")

        e.bind("<Return>", lambda ev: verify())
        tk.Button(top, text="Confirm", command=verify, width=14).pack(pady=(8, 16))

    # ---------- Spawn / kill guard ----------
    def _spawn_guard(self, debug=False):
        if common.is_frozen():
            guard_exe = common.get_guard_executable()
            if not guard_exe or not os.path.exists(guard_exe):
                messagebox.showerror("Error", "Frozen Guard executable not found:\n{}".format(common.get_frozen_guard_path()))
                return
            cmd = [guard_exe]
            if debug:
                cmd.append("--debug")
            # Guard is built as a console app (so --debug output is visible);
            # hide the console in production or the child can see and close
            # it — closing the console kills the guard.
            flags = 0 if debug else subprocess.CREATE_NO_WINDOW
        elif debug:
            # Debug mode: use python.exe (visible console) + --debug flag so
            # the admin can see logs/tracebacks live when diagnosing.
            python_exe = sys.executable
            if not python_exe.lower().endswith("python.exe"):
                python_exe = python_exe[:-10] + "python.exe" if python_exe.lower().endswith("pythonw.exe") else python_exe
            cmd = [python_exe, common.get_script("guard.py"), "--debug"]
            flags = 0  # leave console visible
        else:
            pythonw = _find_pythonw()
            if pythonw is None:
                messagebox.showerror("Error", "pythonw.exe not found — cannot start guard.")
                return
            cmd = [pythonw, common.get_script("guard.py")]
            flags = subprocess.CREATE_NO_WINDOW
        try:
            subprocess.Popen(cmd, creationflags=flags)
            self.status_var.set("Guard started" + (" (debug)" if debug else ""))
        except Exception as e:
            messagebox.showerror("Error", "Could not start guard: {}".format(e))

    def _kill_guard(self):
        # Stale-PID guard: only taskkill if the PID is still alive AND its
        # command line contains guard.py. After a crash or reboot the OS may
        # recycle the PID for an unrelated process — never kill that.
        killed = False
        try:
            if os.path.exists(common.GUARD_PID_FILE):
                with open(common.GUARD_PID_FILE, "r") as f:
                    pid = f.read().strip()
                if pid:
                    killed = windows.kill_guard_pid(pid)
                # else: no pid — nothing to kill
        except Exception:
            pass
        try:
            if os.path.exists(common.GUARD_PID_FILE):
                os.remove(common.GUARD_PID_FILE)
        except Exception:
            pass
        # H3: killing guard with /F is TerminateProcess — the guard's own
        # cleanup_and_exit (which re-enables Task Manager) NEVER runs. So the
        # admin-side kill is the place to restore session policies.
        if killed:
            try:
                windows.set_taskmanager_disabled(False)
            except Exception:
                pass

    # ---------- Config ----------
    def _refresh_cfg(self):
        self.cfg, self.cfg_ok = config.load_validated()
        self._sync_discord_checkbox()

    def _save(self, **updates):
        """Update config, sign, write. Returns True on success."""
        cfg = dict(self.cfg)
        cfg.update(updates)
        config.save_config(cfg)
        self._refresh_cfg()
        self.status_var.set("Saved " + common.now_str())
        self.root.after(4000, lambda: self.status_var.set(""))
        return True

    # ---------- Tabs ----------
    def _build_tabs(self):
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.tab_time = ttk.Frame(nb)
        self.tab_games = ttk.Frame(nb)
        self.tab_web = ttk.Frame(nb)
        self.tab_log = ttk.Frame(nb)
        self.tab_sys = ttk.Frame(nb)

        nb.add(self.tab_time, text="⏱ Time")
        nb.add(self.tab_games, text="\U0001f3ae Block Games")
        nb.add(self.tab_web, text="\U0001f310 Block Web Games")
        nb.add(self.tab_log, text="\U0001f4cb Log")
        nb.add(self.tab_sys, text="⚙ System")

        self._build_time_tab()
        self._build_games_tab()
        self._build_web_tab()
        self._build_log_tab()
        self._build_sys_tab()

        status = tk.Label(self.root, textvariable=self.status_var, anchor="w", padx=10, pady=4)
        status.pack(fill="x")

    def _build_time_tab(self):
        t = self.tab_time
        pad = 20
        info = tk.Frame(t, padx=pad, pady=pad)
        info.pack(anchor="w")
        self.time_state = tk.StringVar()
        tk.Label(info, textvariable=self.time_state, font=("Segoe UI", 12)).pack(anchor="w")

        setf = tk.LabelFrame(t, text=" Set screen time ", padx=pad, pady=pad)
        setf.pack(fill="x", padx=pad, pady=4)
        row = tk.Frame(setf)
        row.pack(anchor="w")
        tk.Label(row, text="Minutes for child:").pack(side="left")
        self.minutes_var = tk.StringVar(value="60")
        tk.Entry(row, textvariable=self.minutes_var, width=8, font=("Consolas", 11)).pack(
            side="left", padx=6
        )
        self.start_btn = tk.Button(row, text="Start", command=self._start_session, width=14)
        self.start_btn.pack(side="left", padx=4)
        self.reset_btn = tk.Button(row, text="Reset", command=self._reset_session, width=10)
        self.reset_btn.pack(side="left", padx=4)

        pf = tk.LabelFrame(t, text=" Pause ", padx=pad, pady=pad)
        pf.pack(fill="x", padx=pad, pady=4)
        prow = tk.Frame(pf)
        prow.pack(anchor="w")
        self.pause_btn = tk.Button(prow, text="Pause running timer", command=self._pause, width=22)
        self.pause_btn.pack(side="left")
        self.resume_btn = tk.Button(prow, text="Resume timer", command=self._resume, width=18)
        self.resume_btn.pack(side="left", padx=6)

        self._update_time_state()
        self._start_time_timer()

    def _update_time_state(self):
        cfg = self.cfg
        paused = cfg.get("paused", True)
        deadline = cfg.get("deadline_epoch", 0) or 0
        frozen = cfg.get("remaining_seconds", 0) or 0
        session_active = self._is_session_active()

        if paused and frozen > 0:
            m, s = divmod(frozen, 60)
            self.time_state.set("Paused: {:02d}:{:02d} remaining".format(m, s))
        elif deadline > 0:
            remaining = max(0, int(deadline - time.time()))
            m, s = divmod(remaining, 60)
            state = "Session: {:02d}:{:02d} remaining (paused)" if paused else "Session: {:02d}:{:02d} remaining"
            self.time_state.set(state.format(m, s))
        else:
            self.time_state.set("No time set. Child cannot use the computer during restricted hours.")

        # Update button states
        if not hasattr(self, "start_btn"):
            return  # tabs not built yet
        if session_active:
            self.start_btn.config(state="disabled")
            self.reset_btn.config(state="normal")
            self.pause_btn.config(state="disabled" if paused else "normal")
            self.resume_btn.config(state="normal" if paused else "disabled")
        else:
            self.start_btn.config(state="normal")
            self.reset_btn.config(state="disabled")
            self.pause_btn.config(state="disabled")
            self.resume_btn.config(state="disabled")

        # Lock game + web edit controls while a session is active. The "Apply hosts
        # now" button stays ENABLED during a session so the parent can push a
        # block update immediately (M8) — previously it was disabled when active,
        # making it dead.
        if hasattr(self, "add_game_btn"):
            st = "disabled" if session_active else "normal"
            self.add_game_btn.config(state=st)
            self.remove_game_btn.config(state=st)
            self.game_new.config(state=st)
            self.discord_cb.config(state=st)
            self.add_web_btn.config(state=st)
            self.remove_web_btn.config(state=st)
            self.web_new.config(state=st)
            self.apply_hosts_btn.config(state="normal")

    def _start_session(self):
        try:
            minutes = int(self.minutes_var.get().strip())
        except ValueError:
            messagebox.showerror("Error", "Enter a valid number of minutes (e.g. 60).")
            return
        if minutes <= 0:
            messagebox.showerror("Error", "Minutes must be greater than 0.")
            return
        self._ask_password(self._do_start, minutes)

    def _do_start(self, minutes):
        self._kill_guard()
        now = int(time.time())
        self._save(
            remaining_seconds=minutes * 60,
            deadline_epoch=now + minutes * 60,
            session_started_epoch=now,
            paused=False,
        )
        self._update_time_state()
        self._spawn_guard()
        messagebox.showinfo("Session started", "Child can use the computer for {} minutes. The machine will lock when time is up.".format(minutes))

    def _reset_session(self):
        self._ask_password(self._do_reset)

    def _do_reset(self):
        self._kill_guard()
        self._save(remaining_seconds=0, deadline_epoch=0, session_started_epoch=0, paused=True)
        # Unblock hosts directly — guard may have been killed (SIGKILL equivalent)
        # and never ran cleanup_and_exit, leaving the hosts block zone in place.
        try:
            import lib.hosts as _hosts
            _hosts.apply([], write=True)
        except Exception:
            pass
        self._update_time_state()
        messagebox.showinfo("Reset", "Session cleared.")

    def _pause(self):
        self._ask_password(self._do_pause)

    def _do_pause(self):
        remaining = max(0, int((self.cfg.get("deadline_epoch", 0) or 0) - time.time()))
        self._save(paused=True, remaining_seconds=remaining, deadline_epoch=0)
        # Paused = admin uses the machine: unblock web immediately so the
        # parent can browse. Don't rely on guard's blocking_worker, which
        # only re-reads config every 2s and may lag.
        try:
            import lib.hosts as _hosts
            _hosts.apply([], write=True)
        except Exception:
            pass
        self._update_time_state()
        messagebox.showinfo("Paused", "Timer is paused.")

    def _resume(self):
        self._ask_password(self._do_resume)

    def _do_resume(self):
        frozen = self.cfg.get("remaining_seconds", 0) or 0
        if frozen > 0:
            self._save(paused=False, deadline_epoch=int(time.time()) + frozen)
            # M1: after Resume, re-apply the web block NOW instead of waiting up
            # to 60s for the guard's periodic hosts re-assert. _do_pause already
            # emptied the hosts zone instantly; leaving a 60s window after
            # Resume would let the child load web games immediately.
            try:
                self._apply_hosts()
            except Exception:
                pass
            self._update_time_state()
            messagebox.showinfo("Resumed", "Timer is running.")
        else:
            messagebox.showwarning("No session", "Set screen time before resuming.")

    def _build_games_tab(self):
        t = self.tab_games
        pad = 20

        left = tk.LabelFrame(t, text=" Blocked game apps ", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=pad, pady=pad)
        self.game_list = tk.Listbox(left, height=14, width=30)
        self.game_list.pack(fill="both", expand=True)
        self._reload_game_list()

        right_frame = tk.Frame(t)
        right_frame.pack(side="left", fill="y", padx=(0, pad), pady=pad)

        right = tk.LabelFrame(right_frame, text=" Actions ", padx=10, pady=10)
        right.pack(fill="y")
        tk.Label(right, text="Add game app (process name):").pack(anchor="w")
        self.game_new = tk.Entry(right, width=24, font=("Consolas", 10))
        self.game_new.pack(fill="x", pady=(2, 6))
        self.add_game_btn = tk.Button(right, text="Add", command=self._add_game, width=18)
        self.add_game_btn.pack(pady=2)
        self.remove_game_btn = tk.Button(right, text="Remove selected", command=self._remove_game, width=18)
        self.remove_game_btn.pack(pady=2)

        # Discord toggle
        discord_frame = tk.LabelFrame(right_frame, text=" Discord (app + web) ", padx=10, pady=10)
        discord_frame.pack(fill="x", pady=(8, 0))
        self.discord_var = tk.BooleanVar()
        self.discord_cb = tk.Checkbutton(
            discord_frame,
            text="Allow child to use Discord",
            variable=self.discord_var,
            command=self._toggle_discord,
        )
        self.discord_cb.pack(anchor="w")
        self._sync_discord_checkbox()

    def _reload_game_list(self):
        self.game_list.delete(0, tk.END)
        for name in sorted(self.cfg.get("blocklist", [])):
            self.game_list.insert(tk.END, name)

    def _add_game(self):
        self._ask_password(self._do_add_game)

    def _do_add_game(self):
        name = self.game_new.get().strip().lower().replace(".exe", "")
        if not name:
            messagebox.showerror("Error", "Enter a process name, e.g.: robloxplayer")
            return
        cur = list(self.cfg.get("blocklist", []))
        if name in cur:
            messagebox.showinfo("Already exists", "This app is already in the block list.")
            return
        cur.append(name)
        self._save(blocklist=cur)
        self._reload_game_list()
        self.status_var.set("Added {}".format(name))

    def _remove_game(self):
        self._ask_password(self._do_remove_game)

    def _do_remove_game(self):
        sel = self.game_list.curselection()
        if not sel:
            messagebox.showwarning("Nothing selected", "Select an app from the list.")
            return
        name = self.game_list.get(sel[0])
        cur = [x for x in self.cfg.get("blocklist", []) if x != name]
        self._save(blocklist=cur)
        self._reload_game_list()

    def _sync_discord_checkbox(self):
        """Sync Discord checkbox state from config."""
        if not hasattr(self, "discord_var"):
            return
        discord_blocked = self.cfg.get("discord_blocked", True)
        # checked = allow = NOT blocked
        self.discord_var.set(not discord_blocked)

    def _toggle_discord(self):
        self._ask_password(self._do_toggle_discord)

    def _do_toggle_discord(self):
        """Toggle Discord blocking: checked = allow = not blocked."""
        if not hasattr(self, "discord_var"):
            return
        checked = self.discord_var.get()
        discord_blocked = not checked
        self._save(discord_blocked=discord_blocked)
        self._apply_hosts()
        if discord_blocked:
            self.status_var.set("Discord: blocked (app + web)")
        else:
            self.status_var.set("Discord: allowed for child")

    def _build_web_tab(self):
        t = self.tab_web
        pad = 20
        left = tk.LabelFrame(t, text=" Blocked web games (hosts) ", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=pad, pady=pad)
        self.web_list = tk.Listbox(left, height=14, width=34)
        self.web_list.pack(fill="both", expand=True)
        for d in sorted(self.cfg.get("web_blocklist", [])):
            self.web_list.insert(tk.END, d)

        right = tk.LabelFrame(t, text=" Actions ", padx=10, pady=10)
        right.pack(side="left", fill="y", padx=(0, pad), pady=pad)
        tk.Label(right, text="Add web game (domain):").pack(anchor="w")
        self.web_new = tk.Entry(right, width=24, font=("Consolas", 10))
        self.web_new.pack(fill="x", pady=(2, 6))
        self.add_web_btn = tk.Button(right, text="Add", command=self._add_web, width=18)
        self.add_web_btn.pack(pady=2)
        self.remove_web_btn = tk.Button(right, text="Remove selected", command=self._remove_web, width=18)
        self.remove_web_btn.pack(pady=2)
        self.apply_hosts_btn = tk.Button(right, text="Apply hosts now", command=self._apply_hosts, width=18)
        self.apply_hosts_btn.pack(pady=6)

    def _add_web(self):
        self._ask_password(self._do_add_web)

    def _do_add_web(self):
        d = self.web_new.get().strip().lower()
        if not d or " " in d or "/" in d or d.startswith("#"):
            messagebox.showerror("Error", "Enter a valid domain, e.g.: roblox.com")
            return
        cur = list(self.cfg.get("web_blocklist", []))
        if d in cur:
            messagebox.showinfo("Already exists", "This domain is already blocked.")
            return
        cur.append(d)
        self._save(web_blocklist=cur)
        self.web_list.insert(tk.END, d)
        self._apply_hosts()
        self.status_var.set("Blocked web {}".format(d))

    def _remove_web(self):
        self._ask_password(self._do_remove_web)

    def _do_remove_web(self):
        sel = self.web_list.curselection()
        if not sel:
            messagebox.showwarning("Nothing selected", "Select a domain from the list.")
            return
        d = self.web_list.get(sel[0])
        cur = [x for x in self.cfg.get("web_blocklist", []) if x != d]
        self._save(web_blocklist=cur)
        self.web_list.delete(sel[0])
        self._apply_hosts()

    def _is_session_active(self):
        paused = self.cfg.get("paused", True)
        deadline = self.cfg.get("deadline_epoch", 0) or 0
        frozen = self.cfg.get("remaining_seconds", 0) or 0
        return (not paused and deadline > time.time()) or (paused and frozen > 0)

    def _apply_hosts(self):
        import lib.hosts as hosts
        _, effective_web = blocklists.get_effective_blocklists(self.cfg)
        active = self._is_session_active()
        paused = self.cfg.get("paused", True) and (self.cfg.get("remaining_seconds", 0) or 0) > 0
        if active and not paused:
            # M8: actually write the block zone now. Previously the button was
            # disabled exactly when active, so it could never apply anything.
            ok = hosts.apply(effective_web, write=True)
            self.status_var.set("Hosts updated (ok={})".format(ok))
        elif paused:
            # Parent is using the machine — do NOT re-block web now; the guard
            # already empties the zone on pause.
            self.status_var.set("Session paused — hosts left open (will block on resume)")
        else:
            # No session — nothing to enforce yet; guard applies on Start.
            self.status_var.set("No active session — hosts will be applied when the session starts")

    def _build_log_tab(self):
        t = self.tab_log
        pad = 20
        txt = tk.Text(t, wrap="word", font=("Consolas", 9), height=22)
        txt.pack(fill="both", expand=True, padx=pad, pady=pad)
        txt.insert("1.0", read_log_tail())
        txt.config(state="disabled")
        tk.Button(t, text="Refresh log", command=lambda: self._reload_log(txt)).pack(pady=(0, pad))

    def _reload_log(self, txt):
        txt.config(state="normal")
        txt.delete("1.0", tk.END)
        txt.insert("1.0", read_log_tail())
        txt.config(state="disabled")

    def _build_sys_tab(self):
        t = self.tab_sys
        pad = 20
        f = tk.LabelFrame(t, text=" System ", padx=pad, pady=pad)
        f.pack(fill="both", expand=True, padx=pad, pady=pad)
        guard_running = os.path.exists(common.GUARD_PID_FILE)
        info = "Data directory: {}\n".format(common.BASE_DIR)
        info += "Config valid: {}\n".format("yes" if self.cfg_ok else "NO (safe mode)")
        info += "Guard: {}\n".format("running" if guard_running else "not running")
        info += "Model: on-demand (no Task Scheduler, no watchdog)"
        tk.Label(f, text=info, justify="left", font=("Consolas", 10)).pack(anchor="w")

        btns = tk.Frame(f)
        btns.pack(anchor="w", pady=10)
        tk.Button(btns, text="Change password", command=self._change_password, width=18).pack(side="left", padx=4)
        tk.Button(btns, text="Diagnostics", command=self._diagnostics, width=18).pack(side="left", padx=4)
        tk.Button(btns, text="Start in debug", command=self._start_debug, width=18).pack(side="left", padx=4)
        tk.Button(btns, text="Uninstall", command=self._uninstall, width=18).pack(side="left", padx=4)

    def _diagnostics(self):
        """Run verify.run_all() and show results in a dialog so the admin can
        self-diagnose when reporting problems (no need to read install.log).
        Password-gated because verify output reveals paths/config state."""
        self._ask_password(self._do_diagnostics)

    def _do_diagnostics(self):
        try:
            import lib.verify as verify
            results = verify.run_all()
            lines = ["=== KDQN TimeShield Diagnostics ===", ""]
            order = ["preflight", "config", "hosts", "tasks", "acl", "firewall", "shortcut", "taskmgr", "guard_pid", "packaged"]
            for key in order:
                if key not in results:
                    continue
                val = results[key]
                if key == "tasks":
                    for name, ok, msg in val:
                        lines.append("[{}] Task {}: {}".format("OK" if ok else "WARN", name, msg))
                else:
                    ok, msg = val
                    lines.append("[{}] {}: {}".format("OK" if ok else "WARN", key, msg))
            text = "\n".join(lines)
        except Exception as e:
            text = "Diagnostics error: {}".format(e)
        top = tk.Toplevel(self.root)
        top.title("Diagnostics")
        top.transient(self.root)
        top.geometry("700x500")
        txt = tk.Text(top, wrap="word", font=("Consolas", 10))
        txt.pack(fill="both", expand=True, padx=10, pady=10)
        txt.insert("1.0", text)
        txt.config(state="disabled")
        tk.Button(top, text="Close", command=top.destroy).pack(pady=8)

    def _start_debug(self):
        """Start a guard session in debug mode (visible console). Useful when
        diagnosing why guard does not start or lock on a new machine."""
        if not messagebox.askyesno("Start in debug", "Start guard with a visible console window?\n\nUse this only when diagnosing. The console will show live logs and will keep running after guard exits so you can read tracebacks."):
            return
        self._spawn_guard(debug=True)

    def _change_password(self):
        self._ask_password(self._show_change_password_dialog)

    def _show_change_password_dialog(self):
        import lib.crypto as crypto
        top = tk.Toplevel(self.root)
        top.title("Change password")
        top.transient(self.root)
        top.grab_set()
        tk.Label(top, text="New password:").pack(padx=12, pady=6)
        e = tk.Entry(top, show="*")
        e.pack(padx=12, pady=4)
        e.focus_set()
        err_var = tk.StringVar()
        tk.Label(top, textvariable=err_var, fg="#c0392b").pack()
        def do():
            p = e.get()
            if not p.strip():
                err_var.set("Password cannot be empty!")
                return
            if len(p) < 8:
                err_var.set("Password must be at least 8 characters long!")
                return
            path = common.PASSWORD_PATH
            import os as _os
            _os.makedirs(_os.path.dirname(path), exist_ok=True)
            try:
                config.open_write()
                with open(path, "w", encoding="utf-8") as f:
                    f.write(crypto.hash_password(p))
            finally:
                config.close_write()
            self.status_var.set("Password changed")
            top.destroy()
        e.bind("<Return>", lambda ev: do())
        tk.Button(top, text="Save", command=do).pack(pady=8)

    def _uninstall(self):
        self._ask_password(self._do_uninstall)

    def _do_uninstall(self):
        if messagebox.askyesno("Confirm", "Uninstall KDQN TimeShield? Data folder, firewall rules, and hosts will be cleaned up."):
            self._kill_guard()
            if common.is_frozen():
                # H2b: when the user uninstalls from the GUI there is NO Inno
                # process afterward to delete the app payload — Uninstaller.exe
                # --keep-app would leave app/ (4 exe + _internal) forever. So
                # the GUI-driven uninstall must NOT pass --keep-app; the
                # uninstaller then deletes APP_DIR itself.
                uninstall_target = common.get_frozen_uninstaller_path()
                uninstall_cmd = [uninstall_target]
            else:
                uninstall_target = common.get_script("uninstall.py")
                uninstall_cmd = [sys.executable, uninstall_target]
            rc = common.run_cmd(uninstall_cmd)[0]
            messagebox.showinfo("Done", "Uninstall complete (exit code {}).".format(rc))
            self.root.destroy()


def main():
    require_elevated()
    root = tk.Tk()
    AdminApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
