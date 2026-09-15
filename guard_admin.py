# -*- coding: utf-8 -*-
"""KDQN TimeShield administrator interface.

The GUI edits signed state and asks the protected scheduler task to reconcile
it. It never owns, spawns, or terminates the persistent guard process.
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
from tkinter import filedialog, messagebox, ttk

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.tasks as tasks
import lib.windows as windows


def require_elevated():
    """Relaunch through UAC when the GUI is not elevated."""
    if common.is_elevated():
        return True
    relaunch_target = [] if common.is_frozen() else [common.get_script("guard_admin.py")]
    ok = common.relaunch_elevated(relaunch_target)
    if not ok:
        print("Could not elevate to Administrator. Run the admin GUI as administrator.")
    raise SystemExit(0 if ok else 1)


def read_log_tail(lines=200):
    """Read the tail of the most recent log file."""
    try:
        files = sorted(
            name for name in os.listdir(common.LOG_DIR)
            if name.startswith("kdqntimeshield-") and name.endswith(".log")
        )
    except OSError:
        return "(no logs yet)"
    if not files:
        return "(no logs yet)"
    path = os.path.join(common.LOG_DIR, files[-1])
    try:
        with open(path, "r", encoding="utf-8") as stream:
            return "\n".join(stream.read().splitlines()[-lines:])
    except Exception as exc:
        return "Error reading log: {}".format(exc)


class AdminApp:
    def __init__(self, root):
        self.root = root
        self.root.title("KDQN TimeShield - Setup")
        self.root.geometry("780x610")
        self.root.resizable(True, True)

        self.cfg = {}
        self.cfg_ok = False
        self.status_var = tk.StringVar(value="")
        self._idle_timer_id = None
        self._time_timer_id = None
        self._last_activity = 0.0
        self._last_reconcile = None

        self._build_login()
        self._refresh_cfg()

    def _build_login(self):
        frame = tk.Frame(self.root, padx=40, pady=40)
        frame.pack(expand=True)
        tk.Label(frame, text="KDQN TimeShield", font=("Segoe UI", 20, "bold")).pack()
        tk.Label(frame, text="Admin password", font=("Segoe UI", 11)).pack(pady=(10, 6))
        self.pw = tk.Entry(frame, show="*", font=("Consolas", 12), width=24)
        self.pw.pack()
        self.pw.bind("<Return>", lambda _event: self._do_login())
        self.login_btn = tk.Button(frame, text="Login", command=self._do_login, width=18)
        self.login_btn.pack(pady=12)
        self.err_var = tk.StringVar(value="")
        tk.Label(frame, textvariable=self.err_var, fg="#c0392b").pack()
        self.pw.focus_set()

    def _do_login(self):
        if config.check_password(self.pw.get()):
            self._destroy_all_children()
            try:
                self._refresh_cfg()
                self._build_tabs()
                self._start_idle_timer()
            except Exception as exc:
                common.log("admin screen build failed after login: {}".format(exc), tag="ADMIN")
                self._destroy_all_children()
                self._build_login()
                self.err_var.set("Could not open the admin screen. Check the log.")
        else:
            self.err_var.set("Wrong password or password file unavailable.")

    def _destroy_all_children(self):
        self._stop_idle_timer()
        for child in self.root.winfo_children():
            child.destroy()
        # Do not reuse Tk widgets that were destroyed during relogin.
        for name in (
                "blocking_var", "blocking_toggle", "discord_var", "discord_cb",
                "countdown_var", "countdown_toggle",
        ):
            self.__dict__.pop(name, None)

    def _start_idle_timer(self):
        self._last_activity = time.time()
        self.root.bind_all("<Key>", self._on_activity)
        self.root.bind_all("<Button>", self._on_activity)
        self.root.bind_all("<Motion>", self._on_activity)
        self._schedule_idle_check()

    def _on_activity(self, _event=None):
        self._last_activity = time.time()

    def _schedule_idle_check(self):
        if self._idle_timer_id:
            self.root.after_cancel(self._idle_timer_id)
        self._idle_timer_id = self.root.after(30000, self._check_idle)

    def _check_idle(self):
        try:
            if time.time() - self._last_activity > 180:
                self._destroy_all_children()
                self._build_login()
                return
            self._schedule_idle_check()
        except tk.TclError:
            pass

    def _stop_idle_timer(self):
        if self._idle_timer_id:
            try:
                self.root.after_cancel(self._idle_timer_id)
            except tk.TclError:
                pass
        self._idle_timer_id = None
        if self._time_timer_id:
            try:
                self.root.after_cancel(self._time_timer_id)
            except tk.TclError:
                pass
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

    def _ask_password(self, callback, *args, pass_password=False):
        """Run a sensitive callback only after a valid admin password."""
        top = tk.Toplevel(self.root)
        top.title("Confirm password")
        top.transient(self.root)
        top.grab_set()
        top.resizable(False, False)

        tk.Label(top, text="Admin password:", font=("Segoe UI", 11)).pack(padx=20, pady=(16, 6))
        pw_var = tk.StringVar()
        entry = tk.Entry(top, show="*", textvariable=pw_var, font=("Consolas", 12), width=20)
        entry.pack(padx=20, pady=4)
        entry.focus_set()
        error = tk.StringVar(value="")
        tk.Label(top, textvariable=error, fg="#c0392b").pack(pady=(4, 0))

        def verify():
            password = pw_var.get()
            if not password:
                error.set("Enter the admin password.")
                return
            if config.check_password(password):
                top.destroy()
                if pass_password:
                    callback(password, *args)
                else:
                    callback(*args)
            else:
                error.set("Change was not applied.")

        entry.bind("<Return>", lambda _event: verify())
        top.bind("<Escape>", lambda _event: top.destroy())
        buttons = tk.Frame(top)
        buttons.pack(pady=(8, 16))
        tk.Button(buttons, text="Confirm", command=verify, width=12).pack(side="left", padx=4)
        tk.Button(buttons, text="Cancel", command=top.destroy, width=12).pack(side="left", padx=4)

    def _refresh_cfg(self):
        self.cfg, self.cfg_ok = config.load_validated()
        self._sync_discord_checkbox()
        self._sync_blocking_state()
        self._sync_countdown_checkbox()

    def _save(self, timer_update=False, **updates):
        """Sign and atomically save config; return False on any failure."""
        candidate = dict(self.cfg)
        candidate.update(updates)
        try:
            config.save_config(
                candidate,
                preserve_runtime_state=not timer_update,
            )
        except Exception as exc:
            self.status_var.set("Save failed: {}".format(exc))
            messagebox.showerror("Save error", "Could not save the signed configuration:\n{}".format(exc))
            return False
        self._refresh_cfg()
        self.status_var.set("Saved " + common.now_str())
        try:
            self.root.after(4000, lambda: self.status_var.set(""))
        except Exception:
            pass
        return True

    def _run_guard_now(self):
        """Request the existing protected task to run; never spawn a process."""
        try:
            ok, message = tasks.run_task()
        except Exception as exc:
            ok, message = False, str(exc)
        if ok:
            self.status_var.set("Guard task requested")
        else:
            self.status_var.set("Guard task error: {}".format(message))
        return ok, message

    def _reconcile_blocking(self):
        try:
            import guard
            result = guard.reconcile_blocking(self.cfg, config_ok=self.cfg_ok)
        except Exception as exc:
            result = {"ok": False, "channels": {"guard": {"status": "failed", "message": str(exc)}}}
        self._last_reconcile = result
        return bool(result.get("ok", False)), result

    @staticmethod
    def _format_reconcile(result):
        lines = []
        for name, detail in result.get("channels", {}).items():
            status = str(detail.get("status", "unknown")).upper()
            message = detail.get("message", "")
            lines.append("{}: {}{}".format(name.capitalize(), status, " - " + str(message) if message else ""))
        return "\n".join(lines) or "No channel result returned."

    def _reconcile_and_report(self, action="updated"):
        ok, result = self._reconcile_blocking()
        if ok:
            self.status_var.set("Blocking {}".format(action))
            return True
        self.status_var.set("Blocking {} - attention required".format(action))
        messagebox.showwarning(
            "Blocking requires attention",
            "The desired setting was saved, but enforcement is not fully confirmed.\n\n{}".format(
                self._format_reconcile(result),
            ),
        )
        return False

    def _build_tabs(self):
        self._build_protection_strip()
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=8, pady=8)

        self.tab_time = ttk.Frame(notebook)
        self.tab_games = ttk.Frame(notebook)
        self.tab_web = ttk.Frame(notebook)
        self.tab_log = ttk.Frame(notebook)
        self.tab_sys = ttk.Frame(notebook)
        notebook.add(self.tab_time, text="Time")
        notebook.add(self.tab_games, text="Block Games")
        notebook.add(self.tab_web, text="Block Web Games")
        notebook.add(self.tab_log, text="Log")
        notebook.add(self.tab_sys, text="System")

        self._build_time_tab()
        self._build_games_tab()
        self._build_web_tab()
        self._build_log_tab()
        self._build_sys_tab()
        tk.Label(self.root, textvariable=self.status_var, anchor="w", padx=10, pady=4).pack(fill="x")

    def _build_protection_strip(self):
        frame = tk.LabelFrame(self.root, text=" Protection ", padx=12, pady=8)
        frame.pack(fill="x", padx=8, pady=(8, 0))
        self.block_state = tk.StringVar()
        self.block_detail = tk.StringVar(value="Configured apps, web domains, and KDQN firewall rules")
        tk.Label(frame, textvariable=self.block_state, font=("Segoe UI", 12, "bold"), anchor="w").pack(side="left")
        tk.Label(frame, textvariable=self.block_detail, anchor="w").pack(side="left", padx=14)
        self.blocking_var = tk.BooleanVar(value=True)
        self.blocking_toggle = tk.Checkbutton(
            frame, text="Blocking enabled", variable=self.blocking_var,
            command=self._toggle_blocking,
        )
        self.blocking_toggle.pack(side="right")
        self._sync_blocking_state()

    def _sync_blocking_state(self):
        variable = getattr(self, "blocking_var", None)
        toggle = getattr(self, "blocking_toggle", None)
        if variable is None or toggle is None:
            return
        enabled = bool(self.cfg.get("blocking_enabled", True)) if self.cfg_ok else True
        try:
            variable.set(enabled)
            if not self.cfg_ok:
                self.block_state.set("SAFE MODE - BLOCKING ENFORCED")
                self.block_detail.set("Configuration is invalid; trusted built-in lists are active")
                toggle.config(state="disabled")
            else:
                self.block_state.set("Blocking: ENABLED" if enabled else "Blocking: DISABLED")
                self.block_detail.set("Configured apps, web domains, and KDQN firewall rules")
                toggle.config(state="normal")
        except tk.TclError:
            self.__dict__.pop("blocking_var", None)
            self.__dict__.pop("blocking_toggle", None)

    def _toggle_blocking(self):
        requested = bool(self.blocking_var.get())
        current = bool(self.cfg.get("blocking_enabled", True))
        self.blocking_var.set(current)
        if not self.cfg_ok:
            self.status_var.set("Safe mode keeps blocking enabled")
            return
        self._ask_password(self._do_toggle_blocking, requested)

    def _do_toggle_blocking(self, enabled):
        if not self._save(blocking_enabled=bool(enabled)):
            return
        self._sync_blocking_state()
        self._reconcile_and_report("enabled" if enabled else "disabled")

    def _sync_countdown_checkbox(self):
        variable = getattr(self, "countdown_var", None)
        toggle = getattr(self, "countdown_toggle", None)
        if variable is None or toggle is None:
            return
        enabled = bool(self.cfg.get("show_countdown", True)) if self.cfg_ok else True
        try:
            variable.set(enabled)
            toggle.config(state="normal" if self.cfg_ok else "disabled")
        except tk.TclError:
            self.__dict__.pop("countdown_var", None)
            self.__dict__.pop("countdown_toggle", None)

    def _toggle_countdown(self):
        requested = bool(self.countdown_var.get())
        current = bool(self.cfg.get("show_countdown", True))
        self.countdown_var.set(current)
        if not self.cfg_ok:
            self.status_var.set("Safe mode keeps countdown visible")
            return
        self._ask_password(self._do_toggle_countdown, requested)

    def _do_toggle_countdown(self, enabled):
        if self._save(show_countdown=bool(enabled)):
            self._sync_countdown_checkbox()

    def _build_time_tab(self):
        pad = 20
        info = tk.Frame(self.tab_time, padx=pad, pady=pad)
        info.pack(anchor="w")
        self.time_state = tk.StringVar()
        tk.Label(info, textvariable=self.time_state, font=("Segoe UI", 12)).pack(anchor="w")

        set_frame = tk.LabelFrame(self.tab_time, text=" Set screen time ", padx=pad, pady=pad)
        set_frame.pack(fill="x", padx=pad, pady=4)
        row = tk.Frame(set_frame)
        row.pack(anchor="w")
        tk.Label(row, text="Minutes for child:").pack(side="left")
        self.minutes_var = tk.StringVar(value="60")
        tk.Entry(row, textvariable=self.minutes_var, width=8, font=("Consolas", 11)).pack(side="left", padx=6)
        self.start_btn = tk.Button(row, text="Start", command=self._start_session, width=14)
        self.start_btn.pack(side="left", padx=4)
        self.reset_btn = tk.Button(row, text="Reset", command=self._reset_session, width=10)
        self.reset_btn.pack(side="left", padx=4)

        pause_frame = tk.LabelFrame(self.tab_time, text=" Timer controls ", padx=pad, pady=pad)
        pause_frame.pack(fill="x", padx=pad, pady=4)
        self.pause_btn = tk.Button(pause_frame, text="Pause running timer", command=self._pause, width=22)
        self.pause_btn.pack(side="left")
        self.resume_btn = tk.Button(pause_frame, text="Resume timer", command=self._resume, width=18)
        self.resume_btn.pack(side="left", padx=6)

        display_frame = tk.LabelFrame(self.tab_time, text=" Countdown overlay ", padx=pad, pady=pad)
        display_frame.pack(fill="x", padx=pad, pady=4)
        self.countdown_var = tk.BooleanVar(value=True)
        self.countdown_toggle = tk.Checkbutton(
            display_frame, text="Show countdown overlay", variable=self.countdown_var,
            command=self._toggle_countdown,
        )
        self.countdown_toggle.pack(anchor="w")
        self._sync_countdown_checkbox()

        self._update_time_state()
        self._start_time_timer()

    def _update_time_state(self):
        cfg = self.cfg
        paused = cfg.get("paused", True)
        deadline = cfg.get("deadline_epoch", 0) or 0
        frozen = cfg.get("remaining_seconds", 0) or 0
        if paused and frozen > 0:
            minutes, seconds = divmod(int(frozen), 60)
            self.time_state.set("Paused: {:02d}:{:02d} remaining".format(minutes, seconds))
        elif not paused and deadline > 0:
            remaining = max(0, int(deadline - time.time()))
            minutes, seconds = divmod(remaining, 60)
            self.time_state.set("Session: {:02d}:{:02d} remaining".format(minutes, seconds))
        else:
            self.time_state.set("No active timer. Blocking remains controlled separately above.")

        if not hasattr(self, "start_btn"):
            return
        active = (not paused and deadline > time.time()) or (paused and frozen > 0)
        self.start_btn.config(state="disabled" if active else "normal")
        self.reset_btn.config(state="normal" if active else "disabled")
        self.pause_btn.config(state="normal" if not paused and deadline > time.time() else "disabled")
        self.resume_btn.config(state="normal" if paused and frozen > 0 else "disabled")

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
        now = int(time.time())
        if not self._save(
                timer_update=True,
                remaining_seconds=minutes * 60,
                deadline_epoch=now + minutes * 60,
                session_started_epoch=now,
                paused=False,
                expiry_lock_state="none",
        ):
            return
        self._update_time_state()
        ok, message = self._run_guard_now()
        if not ok:
            messagebox.showwarning("Guard task", "Timer saved, but the guard task was not started:\n{}".format(message))
        else:
            messagebox.showinfo("Session started", "The timer is running for {} minutes. The workstation will lock at expiry.".format(minutes))

    def _reset_session(self):
        self._ask_password(self._do_reset)

    def _do_reset(self):
        if not self._save(
                timer_update=True,
                remaining_seconds=0,
                deadline_epoch=0,
                session_started_epoch=0,
                paused=True,
                expiry_lock_state="none",
        ):
            return
        self._update_time_state()
        messagebox.showinfo("Reset", "Timer cleared. Blocking state was not changed.")

    def _pause(self):
        self._ask_password(self._do_pause)

    def _do_pause(self):
        remaining = max(0, int((self.cfg.get("deadline_epoch", 0) or 0) - time.time()))
        if not self._save(
                timer_update=True,
                paused=True,
                remaining_seconds=remaining,
                deadline_epoch=0,
                expiry_lock_state="none",
        ):
            return
        self._update_time_state()
        messagebox.showinfo("Paused", "Timer paused. Blocking state was not changed.")

    def _resume(self):
        self._ask_password(self._do_resume)

    def _do_resume(self):
        frozen = self.cfg.get("remaining_seconds", 0) or 0
        if frozen <= 0:
            messagebox.showwarning("No session", "Set screen time before resuming.")
            return
        if self._save(
                timer_update=True,
                paused=False,
                deadline_epoch=int(time.time()) + int(frozen),
                expiry_lock_state="none",
        ):
            self._update_time_state()
            messagebox.showinfo("Resumed", "Timer is running.")

    def _build_games_tab(self):
        pad = 20
        left = tk.LabelFrame(self.tab_games, text=" Blocked game apps ", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=pad, pady=pad)
        self.game_list = tk.Listbox(left, height=14, width=30)
        self.game_list.pack(fill="both", expand=True)
        exe_frame = tk.LabelFrame(left, text=" Blocked executable paths ", padx=6, pady=6)
        exe_frame.pack(fill="x", pady=(8, 0))
        self.exe_list = tk.Listbox(exe_frame, height=5, width=54)
        self.exe_list.pack(fill="x")

        right_frame = tk.Frame(self.tab_games)
        right_frame.pack(side="left", fill="y", padx=(0, pad), pady=pad)
        right = tk.LabelFrame(right_frame, text=" Actions ", padx=10, pady=10)
        right.pack(fill="y")
        tk.Label(right, text="Add game app (process name or .exe):").pack(anchor="w")
        entry_row = tk.Frame(right)
        entry_row.pack(fill="x", pady=(2, 6))
        self.game_new = tk.Entry(entry_row, width=24, font=("Consolas", 10))
        self.game_new.pack(side="left", fill="x", expand=True)
        self.browse_game_btn = tk.Button(entry_row, text="Browse...", command=self._browse_game, width=10)
        self.browse_game_btn.pack(side="left", padx=(6, 0))
        self.add_game_btn = tk.Button(right, text="Add", command=self._add_game, width=18)
        self.add_game_btn.pack(pady=2)
        self.remove_game_btn = tk.Button(right, text="Remove selected", command=self._remove_game, width=18)
        self.remove_game_btn.pack(pady=2)
        self.remove_exe_btn = tk.Button(
            right, text="Remove executable", command=self._remove_executable, width=18,
        )
        self.remove_exe_btn.pack(pady=2)

        self._reload_game_list()

        discord_frame = tk.LabelFrame(right_frame, text=" Discord (app + web) ", padx=10, pady=10)
        discord_frame.pack(fill="x", pady=(8, 0))
        self.discord_var = tk.BooleanVar()
        self.discord_cb = tk.Checkbutton(
            discord_frame, text="Allow child to use Discord", variable=self.discord_var,
            command=self._toggle_discord,
        )
        self.discord_cb.pack(anchor="w")
        self._sync_discord_checkbox()

    def _reload_game_list(self):
        self.game_list.delete(0, tk.END)
        for name in sorted(self.cfg.get("blocklist", []), key=str.casefold):
            self.game_list.insert(tk.END, name)
        if hasattr(self, "exe_list"):
            self.exe_list.delete(0, tk.END)
            for path in sorted(self.cfg.get("blocked_exe_paths", []), key=str.casefold):
                self.exe_list.insert(tk.END, path)

    def _browse_game(self):
        selected = filedialog.askopenfilename(
            parent=self.root,
            title="Select a game executable",
            filetypes=[("Executable files", "*.exe"), ("All files", "*.*")],
        )
        if not selected:
            return
        self.game_new.delete(0, tk.END)
        self.game_new.insert(0, selected)

    @staticmethod
    def _looks_like_executable_path(value):
        return os.path.isabs(value) or "\\" in value or "/" in value

    @staticmethod
    def _normalize_executable_path(value):
        return os.path.normcase(os.path.abspath(os.path.normpath(value)))

    def _add_game(self):
        self._ask_password(self._do_add_game)

    def _do_add_game(self):
        raw = self.game_new.get().strip()
        if not raw:
            messagebox.showerror("Error", "Enter a process name or select an .exe file.")
            return
        current = list(self.cfg.get("blocklist", []))
        if self._looks_like_executable_path(raw):
            if not raw.lower().endswith(".exe"):
                messagebox.showerror("Error", "Select a valid .exe file.")
                return
            if not os.path.isabs(raw):
                messagebox.showerror("Error", "Select an absolute path to an .exe file.")
                return
            path = self._normalize_executable_path(raw)
            if not os.path.isfile(path):
                messagebox.showerror("Error", "The selected .exe file does not exist.")
                return
            name = os.path.splitext(os.path.basename(path))[0].strip().casefold()
            paths = list(self.cfg.get("blocked_exe_paths", []))
            path_keys = {self._normalize_executable_path(item).casefold() for item in paths}
            if path.casefold() not in path_keys:
                paths.append(path)
            if name and name not in current:
                current.append(name)
            if self._save(blocklist=current, blocked_exe_paths=paths):
                self.game_new.delete(0, tk.END)
                self._reload_game_list()
                self._reconcile_and_report("updated")
            return

        name = raw.casefold()
        if name.endswith(".exe"):
            name = name[:-4]
        if not name:
            messagebox.showerror("Error", "Enter a process name, e.g. robloxplayer")
            return
        if name in current:
            messagebox.showinfo("Already exists", "This app is already in the block list.")
            return
        current.append(name)
        if self._save(blocklist=current):
            self.game_new.delete(0, tk.END)
            self._reload_game_list()
            self._reconcile_and_report("updated")

    def _remove_game(self):
        self._ask_password(self._do_remove_game)

    def _do_remove_game(self):
        selected = self.game_list.curselection()
        if not selected:
            messagebox.showwarning("Nothing selected", "Select an app from the list.")
            return
        name = self.game_list.get(selected[0])
        current = [item for item in self.cfg.get("blocklist", []) if item != name]
        if self._save(blocklist=current):
            self._reload_game_list()
            self._reconcile_and_report("updated")

    def _remove_executable(self):
        selected = self.exe_list.curselection()
        if not selected:
            messagebox.showwarning("Nothing selected", "Select an executable path from the list.")
            return
        selected_path = self.exe_list.get(selected[0])
        selected_key = self._normalize_executable_path(selected_path).casefold()
        current = [
            item for item in self.cfg.get("blocked_exe_paths", [])
            if self._normalize_executable_path(item).casefold() != selected_key
        ]
        if self._save(blocked_exe_paths=current):
            self._reload_game_list()
            self._reconcile_and_report("updated")

    def _sync_discord_checkbox(self):
        variable = getattr(self, "discord_var", None)
        if variable is None:
            return
        try:
            variable.set(not self.cfg.get("discord_blocked", True))
        except tk.TclError:
            self.__dict__.pop("discord_var", None)

    def _toggle_discord(self):
        requested_blocked = not bool(self.discord_var.get())
        self._sync_discord_checkbox()
        self._ask_password(self._do_toggle_discord, requested_blocked)

    def _do_toggle_discord(self, discord_blocked):
        if self._save(discord_blocked=bool(discord_blocked)):
            self._sync_discord_checkbox()
            self._reconcile_and_report("updated")

    def _build_web_tab(self):
        pad = 20
        left = tk.LabelFrame(self.tab_web, text=" Blocked web games (hosts) ", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=pad, pady=pad)
        self.web_list = tk.Listbox(left, height=14, width=34)
        self.web_list.pack(fill="both", expand=True)
        for domain in sorted(self.cfg.get("web_blocklist", [])):
            self.web_list.insert(tk.END, domain)

        right = tk.LabelFrame(self.tab_web, text=" Actions ", padx=10, pady=10)
        right.pack(side="left", fill="y", padx=(0, pad), pady=pad)
        tk.Label(right, text="Add web game (domain):").pack(anchor="w")
        self.web_new = tk.Entry(right, width=24, font=("Consolas", 10))
        self.web_new.pack(fill="x", pady=(2, 6))
        self.add_web_btn = tk.Button(right, text="Add", command=self._add_web, width=18)
        self.add_web_btn.pack(pady=2)
        self.remove_web_btn = tk.Button(right, text="Remove selected", command=self._remove_web, width=18)
        self.remove_web_btn.pack(pady=2)
        self.apply_hosts_btn = tk.Button(right, text="Reconcile blocking now", command=self._apply_hosts, width=22)
        self.apply_hosts_btn.pack(pady=6)

    def _add_web(self):
        self._ask_password(self._do_add_web)

    def _do_add_web(self):
        domain = self.web_new.get().strip().lower()
        if not domain or " " in domain or "/" in domain or domain.startswith("#"):
            messagebox.showerror("Error", "Enter a valid domain, e.g. roblox.com")
            return
        current = list(self.cfg.get("web_blocklist", []))
        if domain in current:
            messagebox.showinfo("Already exists", "This domain is already blocked.")
            return
        current.append(domain)
        if self._save(web_blocklist=current):
            self.web_list.insert(tk.END, domain)
            self._reconcile_and_report("updated")

    def _remove_web(self):
        self._ask_password(self._do_remove_web)

    def _do_remove_web(self):
        selected = self.web_list.curselection()
        if not selected:
            messagebox.showwarning("Nothing selected", "Select a domain from the list.")
            return
        domain = self.web_list.get(selected[0])
        current = [item for item in self.cfg.get("web_blocklist", []) if item != domain]
        if self._save(web_blocklist=current):
            self.web_list.delete(selected[0])
            self._reconcile_and_report("updated")

    def _apply_hosts(self):
        self._reconcile_and_report("reconciled")

    def _build_log_tab(self):
        pad = 20
        text = tk.Text(self.tab_log, wrap="word", font=("Consolas", 9), height=22)
        text.pack(fill="both", expand=True, padx=pad, pady=pad)
        text.insert("1.0", read_log_tail())
        text.config(state="disabled")
        tk.Button(self.tab_log, text="Refresh log", command=lambda: self._reload_log(text)).pack(pady=(0, pad))

    def _reload_log(self, text):
        text.config(state="normal")
        text.delete("1.0", tk.END)
        text.insert("1.0", read_log_tail())
        text.config(state="disabled")

    def _build_sys_tab(self):
        pad = 20
        frame = tk.LabelFrame(self.tab_sys, text=" Protection diagnostics ", padx=pad, pady=pad)
        frame.pack(fill="both", expand=True, padx=pad, pady=pad)
        self.system_info = tk.StringVar()
        tk.Label(frame, textvariable=self.system_info, justify="left", anchor="w", font=("Consolas", 10)).pack(anchor="w")
        buttons = tk.Frame(frame)
        buttons.pack(anchor="w", pady=12)
        tk.Button(buttons, text="Refresh status", command=self._update_system_state, width=18).pack(side="left", padx=4)
        tk.Button(buttons, text="Run guard task now", command=self._run_guard_now, width=20).pack(side="left", padx=4)
        tk.Button(buttons, text="Diagnostics...", command=self._diagnostics, width=18).pack(side="left", padx=4)
        tk.Button(buttons, text="Change password", command=self._change_password, width=18).pack(side="left", padx=4)
        tk.Button(buttons, text="Uninstall", command=self._uninstall, width=18).pack(side="left", padx=4)
        self._update_system_state()

    def _update_system_state(self):
        if not hasattr(self, "system_info"):
            return
        enabled = "ENABLED" if self.cfg.get("blocking_enabled", True) else "DISABLED"
        config_state = "VALID" if self.cfg_ok else "INVALID - SAFE MODE"
        task_state = "UNKNOWN"
        contract = "UNAVAILABLE"
        try:
            task_ok, _xml, task_message = tasks.query_xml()
            task_state = "PRESENT" if task_ok else "MISSING"
            if task_ok:
                packaged = common.is_frozen()
                action = tasks.resolve_guard_action(packaged=packaged)
                contract_ok, contract_message = tasks.verify_registered(
                    packaged=packaged, action=action,
                )
                contract = "VERIFIED" if contract_ok else "MISMATCH: {}".format(contract_message)
        except Exception as exc:
            task_state = "ERROR: {}".format(exc)
        guard_state = "PID file present" if os.path.exists(common.GUARD_PID_FILE) else "PID file absent"
        expiry = self.cfg.get("expiry_lock_state", "none")
        reconciliation = "NOT CONFIRMED"
        if self._last_reconcile is not None:
            reconciliation = "APPLIED" if self._last_reconcile.get("ok") else "PARTIAL"
        self.system_info.set(
            "Configuration       {}\n"
            "Blocking desired     {}\n"
            "Expiry lock          {}\n"
            "Enforcement          {}\n\n"
            "Task                 {}\n"
            "Task contract        {}\n"
            "Guard diagnostics    {}\n"
            "Data directory       {}".format(
                config_state, enabled, expiry.upper(), reconciliation,
                task_state, contract, guard_state, common.BASE_DIR,
            )
        )

    def _diagnostics(self):
        self._ask_password(self._do_diagnostics)

    def _do_diagnostics(self):
        try:
            import lib.verify as verify
            results = verify.run_all(packaged=common.is_frozen())
            lines = ["=== KDQN TimeShield Diagnostics ===", ""]
            for key in ("preflight", "config", "hosts", "tasks", "acl", "firewall", "shortcut", "taskmgr", "guard_pid", "packaged"):
                if key not in results:
                    continue
                value = results[key]
                if key == "tasks":
                    if isinstance(value, dict):
                        for name, detail in value.items():
                            lines.append("[{}] Task {}: {}".format("OK" if detail[0] else "WARN", name, detail[1]))
                    else:
                        for item in value:
                            if len(item) == 3:
                                name, ok, message = item
                                lines.append("[{}] Task {}: {}".format("OK" if ok else "WARN", name, message))
                else:
                    ok, message = value
                    lines.append("[{}] {}: {}".format("OK" if ok else "WARN", key, message))
            text = "\n".join(lines)
        except Exception as exc:
            text = "Diagnostics error: {}".format(exc)
        top = tk.Toplevel(self.root)
        top.title("Diagnostics")
        top.transient(self.root)
        top.geometry("760x520")
        output = tk.Text(top, wrap="word", font=("Consolas", 10))
        output.pack(fill="both", expand=True, padx=10, pady=10)
        output.insert("1.0", text)
        output.config(state="disabled")
        tk.Button(top, text="Close", command=top.destroy).pack(pady=8)

    def _change_password(self):
        self._ask_password(self._show_change_password_dialog)

    def _show_change_password_dialog(self):
        import lib.crypto as crypto
        top = tk.Toplevel(self.root)
        top.title("Change password")
        top.transient(self.root)
        top.grab_set()
        tk.Label(top, text="New password:").pack(padx=12, pady=6)
        entry = tk.Entry(top, show="*")
        entry.pack(padx=12, pady=4)
        entry.focus_set()
        error = tk.StringVar(value="")
        tk.Label(top, textvariable=error, fg="#c0392b").pack()

        def save_password():
            password = entry.get()
            if not password.strip():
                error.set("Password cannot be empty.")
                return
            try:
                config.open_write()
                with open(common.PASSWORD_PATH, "w", encoding="utf-8") as stream:
                    stream.write(crypto.hash_password(password))
            except Exception as exc:
                error.set("Could not save password: {}".format(exc))
                return
            finally:
                try:
                    config.close_write()
                except Exception:
                    pass
            top.destroy()
            self.status_var.set("Password changed")

        entry.bind("<Return>", lambda _event: save_password())
        tk.Button(top, text="Save", command=save_password).pack(pady=8)

    def _uninstall(self):
        self._ask_password(self._do_uninstall, pass_password=True)

    def _do_uninstall(self, password):
        if not messagebox.askyesno(
                "Confirm",
                "Uninstall KDQN TimeShield? The current scheduler task will be stopped before cleanup."):
            return
        target = common.get_frozen_uninstaller_path() if common.is_frozen() else common.get_script("uninstall.py")
        command = ([target, "--keep-app"] if common.is_frozen()
                   else [sys.executable, target]) + ["--password-stdin"]
        try:
            completed = subprocess.run(
                command,
                input=password + "\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
            )
            rc = completed.returncode
            output = completed.stdout or ""
            error = completed.stderr or ""
        except subprocess.TimeoutExpired:
            rc, output, error = 124, "", "uninstaller timed out"
        except OSError as exc:
            rc, output, error = 1, "", str(exc)
        if rc == 0:
            messagebox.showinfo("Done", "Uninstall complete.")
            self.root.destroy()
        else:
            messagebox.showerror("Uninstall failed", (error or output or "exit code {}".format(rc)).strip())


def main():
    require_elevated()
    overlay_ok, overlay_message = windows.launch_overlay(packaged=common.is_frozen())
    if not overlay_ok:
        common.log("Admin could not start timer overlay: {}".format(overlay_message), tag="ADMIN")
    root = tk.Tk()
    AdminApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
