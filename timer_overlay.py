# -*- coding: utf-8 -*-
"""KDQN TimeShield - Interactive Countdown Timer Overlay.

Runs as a lightweight user-session process (interactive desktop).
Displays an always-on-top countdown widget in the top-right corner of the screen.
Draggable by left-clicking and dragging.
Locks the workstation immediately when countdown expires.
"""
import os
import sys
import time

# Ensure TCL_LIBRARY / TK_LIBRARY are set properly in frozen / source modes
if getattr(sys, "frozen", False):
    _base = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    _tcl = os.path.join(_base, "_tcl_data")
    _tk = os.path.join(_base, "_tk_data")
    if os.path.isdir(_tcl):
        os.environ["TCL_LIBRARY"] = _tcl
    if os.path.isdir(_tk):
        os.environ["TK_LIBRARY"] = _tk
else:
    # Source mode
    _proj = os.path.dirname(os.path.abspath(__file__))
    _tcl_tmp = os.path.join(_proj, ".tmp-tcl-runtime-20260829", "tcl")
    if os.path.isdir(_tcl_tmp):
        _tcl = os.path.join(_tcl_tmp, "tcl8.6")
        _tk = os.path.join(_tcl_tmp, "tk8.6")
        if os.path.isdir(_tcl):
            os.environ["TCL_LIBRARY"] = _tcl
        if os.path.isdir(_tk):
            os.environ["TK_LIBRARY"] = _tk
    else:
        _tcl_base = os.path.join(sys.base_prefix, "tcl")
        if os.path.isdir(_tcl_base):
            for _name in os.listdir(_tcl_base):
                if _name.startswith("tcl8."):
                    os.environ["TCL_LIBRARY"] = os.path.join(_tcl_base, _name)
                elif _name.startswith("tk8."):
                    os.environ["TK_LIBRARY"] = os.path.join(_tcl_base, _name)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

import lib.common as common
import lib.config as config
import lib.windows as windows

try:
    import tkinter as tk
except Exception as _exc:
    common.log("Timer overlay could not load tkinter: {}".format(_exc), tag="OVERLAY")
    sys.exit(0)


POLL_INTERVAL_MS = 500


class CountdownOverlay:
    """Always-on-top countdown widget displayed on the user's desktop."""

    def __init__(self, root):
        self.root = root
        self.root.title("KDQN TimeShield Timer")
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)

        try:
            self.root.attributes("-toolwindow", True)
        except Exception:
            pass
        try:
            self.root.attributes("-alpha", 0.92)
        except Exception:
            pass

        try:
            self.root.wm_attributes("-class", "KDQNTimeShieldOverlay")
        except Exception:
            pass

        # Outer container frame for pill border
        self.frame = tk.Frame(
            root,
            bg="#16192b",
            highlightbackground="#4a69bd",
            highlightthickness=1,
            padx=14,
            pady=8,
            cursor="fleur",
        )
        self.frame.pack(fill="both", expand=True)

        self.label = tk.Label(
            self.frame,
            text="KDQN TimeShield · Đang hoạt động",
            bg="#16192b",
            fg="#00d2d3",
            font=("Segoe UI", 11, "bold"),
            cursor="fleur",
        )
        self.label.pack()

        # Drag support
        self._drag_start_x = 0
        self._drag_start_y = 0
        for widget in (self.frame, self.label):
            widget.bind("<Button-1>", self._on_drag_start)
            widget.bind("<B1-Motion>", self._on_drag_motion)

        self._visible = False
        self._user_moved = False
        self._last_text = ""
        self._last_fg = "#00d2d3"
        self._lock_requested = False
        self._place_default()
        self.root.withdraw()

    def _on_drag_start(self, event):
        self._drag_start_x = event.x_root - self.root.winfo_x()
        self._drag_start_y = event.y_root - self.root.winfo_y()

    def _on_drag_motion(self, event):
        self._user_moved = True
        new_x = event.x_root - self._drag_start_x
        new_y = event.y_root - self._drag_start_y
        self.root.geometry("+{}+{}".format(new_x, new_y))

    def _place_default(self):
        self.root.update_idletasks()
        w = self.root.winfo_reqwidth()
        sw = self.root.winfo_screenwidth()
        x = max(10, sw - w - 24)
        y = 20
        self.root.geometry("+{}+{}".format(x, y))

    def set_content(self, text, fg="#00d2d3", should_show=True):
        if text != self._last_text or fg != self._last_fg:
            self.label.config(text=text, fg=fg)
            self._last_text = text
            self._last_fg = fg
            self.root.update_idletasks()

        if should_show and not self._visible:
            if not self._user_moved:
                self._place_default()
            self.root.deiconify()
            self.root.lift()
            self.root.attributes("-topmost", True)
            self._visible = True
        elif not should_show and self._visible:
            self.root.withdraw()
            self._visible = False

    def update_state(self):
        """Poll validated config, update display, and lock when time expires."""
        try:
            cfg, ok = config.load_validated()
        except Exception:
            cfg, ok = {}, False

        if not ok:
            # Fallback if config is unsigned or tampering detected
            self.set_content("KDQN TimeShield · Đang bảo vệ", fg="#00d2d3", should_show=True)
            return

        deadline = cfg.get("deadline_epoch", 0) or 0
        paused = bool(cfg.get("paused", False))
        remaining_frozen = cfg.get("remaining_seconds", 0) or 0
        display_enabled = bool(cfg.get("show_countdown", True))

        now = time.time()

        if paused and remaining_frozen > 0:
            self._lock_requested = False
            mins = remaining_frozen // 60
            secs = remaining_frozen % 60
            if mins > 0:
                text = "KDQN · Tạm dừng (còn {}p)".format(mins)
            else:
                text = "KDQN · Tạm dừng (còn {}s)".format(secs)
            self.set_content(text, fg="#ffa502", should_show=display_enabled)
            return

        if deadline > 0:
            rem = int(deadline - now)
            if rem <= 0:
                self.set_content("KDQN · Hết giờ", fg="#ff4757", should_show=display_enabled)
                if not self._lock_requested:
                    self._lock_requested = True
                    common.log("Overlay time expired -> locking workstation", tag="OVERLAY")
                    try:
                        windows.lock_workstation()
                    except Exception as exc:
                        common.log("Overlay lock_workstation exception: {}".format(exc), tag="OVERLAY")
            elif rem < 60:
                self._lock_requested = False
                self.set_content("KDQN · còn {} giây".format(rem), fg="#ff6b81", should_show=display_enabled)
            elif rem < 300:
                self._lock_requested = False
                mins = rem // 60
                secs = rem % 60
                self.set_content("KDQN · còn {}:{:02d}".format(mins, secs), fg="#eccc68", should_show=display_enabled)
            elif rem < 3600:
                self._lock_requested = False
                mins = (rem + 59) // 60
                self.set_content("KDQN · còn {} phút".format(mins), fg="#70a1ff", should_show=display_enabled)
            else:
                self._lock_requested = False
                hrs = rem // 3600
                mins = (rem % 3600) // 60
                self.set_content("KDQN · còn {}h {}p".format(hrs, mins), fg="#7bed9f", should_show=display_enabled)
            return

        # No active timer countdown
        self._lock_requested = False
        self.set_content("KDQN TimeShield · Đang hoạt động", fg="#00d2d3", should_show=display_enabled)


def main():
    common.log("Overlay process starting", tag="OVERLAY")
    mutex_name = r"Local\KDQN-TimeShield-Overlay"
    mutex_result = windows.acquire_global_mutex(mutex_name, timeout_ms=100)
    if not mutex_result.get("ok") or not mutex_result.get("acquired"):
        common.log("Another overlay instance is already running in this user session.", tag="OVERLAY")
        return 0

    try:
        root = tk.Tk()
    except Exception as exc:
        common.log("Overlay window creation failed: {}".format(exc), tag="OVERLAY")
        return 1
    overlay = CountdownOverlay(root)

    def tick():
        try:
            overlay.update_state()
        except Exception as exc:
            common.log("overlay tick error: {}".format(exc), tag="OVERLAY")
        root.after(POLL_INTERVAL_MS, tick)

    # Initial update
    tick()

    try:
        root.mainloop()
    finally:
        handle = mutex_result.get("handle")
        if handle:
            windows.release_guard_mutex(handle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
