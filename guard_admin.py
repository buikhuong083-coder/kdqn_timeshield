# -*- coding: utf-8 -*-
"""GUI quản trị KDQN (tiếng Việt).

Chỉ mở được khi chạy elevated (cần UAC password của admin). Các chức năng:
- Đặt thời gian sử dụng (số phút) cho con; Reset.
- Tạm dừng / tiếp tục chặn.
- Thêm/xóa game (process) và web game (domain).
- Xem nhật ký.
- Cài lại Task Scheduler / gỡ cài đặt.

Mọi thao tác ghi config đều đi qua config.save_config() (ký HMAC + ACL).
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import tkinter as tk
from tkinter import messagebox, ttk

import lib.common as common
import lib.config as config
import lib.firewall as firewall
import lib.windows as windows


def require_elevated():
    """Nếu chưa elevated, tự nâng quyền (UAC) rồi thoát tiến trình hiện tại."""
    if common.is_elevated():
        return
    common.log("GUI cần quyền admin — xin nâng quyền", tag="ADMIN")
    # chạy lại với UAC
    ret = common.relaunch_elevated([common.ADMIN_SCRIPT], wait=True)
    sys.exit(0 if ret else 1)


def read_log_tail(lines=200):
    """Đọc cuối file nhật ký mới nhất."""
    try:
        files = sorted(
            f for f in os.listdir(common.LOG_DIR)
            if f.startswith("kdqn-") and f.endswith(".log")
        )
    except OSError:
        return "(chưa có nhật ký)"
    if not files:
        return "(chưa có nhật ký)"
    path = os.path.join(common.LOG_DIR, files[-1])
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        lines = content.splitlines()
        return "\n".join(lines[-lines:])
    except Exception as e:
        return "Lỗi đọc nhật ký: {}".format(e)


class AdminApp:
    def __init__(self, root):
        self.root = root
        self.root.title("KDQN Security — Cài đặt")
        self.root.geometry("760x560")
        self.root.resizable(True, True)

        self.cfg = {}
        self.cfg_ok = False
        self.status_var = tk.StringVar(value="")

        self._build_login()
        self._refresh_cfg()

    # ---------- Màn hình đăng nhập ----------
    def _build_login(self):
        frame = tk.Frame(self.root, padx=40, pady=40)
        frame.pack(expand=True)
        tk.Label(frame, text="KDQN Security", font=("Segoe UI", 20, "bold")).pack()
        tk.Label(frame, text="Nhập mật khẩu quản trị", font=("Segoe UI", 11)).pack(pady=(10, 6))
        self.pw = tk.Entry(frame, show="*", font=("Consolas", 12), width=24)
        self.pw.pack()
        self.pw.bind("<Return>", lambda e: self._do_login())
        self.login_btn = tk.Button(frame, text="Đăng nhập", command=self._do_login, width=18)
        self.login_btn.pack(pady=12)
        self.err_var = tk.StringVar(value="")
        tk.Label(frame, textvariable=self.err_var, fg="#c0392b").pack()
        self.pw.focus_set()

    def _do_login(self):
        if config.check_password(self.pw.get()):
            self._destroy_login()
            self._build_tabs()
        else:
            self.err_var.set("Sai mật khẩu!")

    def _destroy_login(self):
        for child in self.root.winfo_children():
            child.destroy()

    # ---------- Cấu hình ----------
    def _refresh_cfg(self):
        self.cfg, self.cfg_ok = config.load_validated()

    def _save(self, **updates):
        """Cập nhật config, ký, ghi. Trả về True nếu thành công."""
        cfg = dict(self.cfg)
        cfg.update(updates)
        config.save_config(cfg)
        self._refresh_cfg()
        self.status_var.set("Đã lưu " + common.now_str())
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

        nb.add(self.tab_time, text="⏱ Thời gian")
        nb.add(self.tab_games, text="🎮 Chặn game")
        nb.add(self.tab_web, text="🌐 Chặn web game")
        nb.add(self.tab_log, text="📋 Nhật ký")
        nb.add(self.tab_sys, text="⚙ Hệ thống")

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
        self._update_time_state()

        setf = tk.LabelFrame(t, text=" Đặt thời gian sử dụng ", padx=pad, pady=pad)
        setf.pack(fill="x", padx=pad, pady=4)
        row = tk.Frame(setf)
        row.pack(anchor="w")
        tk.Label(row, text="Số phút cho con:").pack(side="left")
        self.minutes_var = tk.StringVar(value="60")
        tk.Entry(row, textvariable=self.minutes_var, width=8, font=("Consolas", 11)).pack(
            side="left", padx=6
        )
        tk.Button(row, text="Bắt đầu", command=self._start_session, width=14).pack(side="left", padx=4)
        tk.Button(row, text="Reset", command=self._reset_session, width=10).pack(side="left", padx=4)

        pf = tk.LabelFrame(t, text=" Tạm dừng ", padx=pad, pady=pad)
        pf.pack(fill="x", padx=pad, pady=4)
        prow = tk.Frame(pf)
        prow.pack(anchor="w")
        tk.Button(prow, text="Tạm dừng giờ đang chạy", command=self._pause, width=22).pack(side="left")
        tk.Button(prow, text="Tiếp tục đếm giờ", command=self._resume, width=18).pack(side="left", padx=6)

    def _update_time_state(self):
        cfg = self.cfg
        paused = cfg.get("paused", True)
        deadline = cfg.get("deadline_epoch", 0) or 0
        if deadline > 0:
            remaining = max(0, int(deadline - __import__("time").time()))
            m, s = divmod(remaining, 60)
            state = "Đang có phiên: còn {:02d}:{:02d} (tạm dừng)" if paused else "Đang có phiên: còn {:02d}:{:02d}"
            self.time_state.set(state.format(m, s))
        else:
            self.time_state.set("Chưa đặt thời gian. Con chưa được dùng máy trong giờ giới hạn.")

    def _start_session(self):
        try:
            minutes = int(self.minutes_var.get().strip())
        except ValueError:
            messagebox.showerror("Lỗi", "Nhập số phút hợp lệ (ví dụ 60).")
            return
        if minutes <= 0:
            messagebox.showerror("Lỗi", "Số phút phải lớn hơn 0.")
            return
        import time
        now = int(time.time())
        self._save(
            remaining_seconds=minutes * 60,
            deadline_epoch=now + minutes * 60,
            session_started_epoch=now,
            paused=False,
        )
        self._update_time_state()
        messagebox.showinfo("Đã đặt", "Con được dùng máy {} phút. Hết giờ máy sẽ tự khóa.".format(minutes))

    def _reset_session(self):
        import time
        self._save(remaining_seconds=0, deadline_epoch=0, session_started_epoch=0, paused=True)
        self._update_time_state()
        messagebox.showinfo("Đã reset", "Đã xóa phiên hiện tại. Con sẽ bị khóa khi có phiên mới.")

    def _pause(self):
        self._save(paused=True)
        self._update_time_state()
        messagebox.showinfo("Đã tạm dừng", "Bộ đếm thời gian đang tạm dừng.")

    def _resume(self):
        if self.cfg.get("deadline_epoch", 0):
            self._save(paused=False)
            self._update_time_state()
            messagebox.showinfo("Đã tiếp tục", "Bộ đếm thời gian đang chạy.")
        else:
            messagebox.showwarning("Chưa có phiên", "Hãy đặt thời gian trước khi tiếp tục.")

    def _build_games_tab(self):
        t = self.tab_games
        pad = 20

        left = tk.LabelFrame(t, text=" Danh sách app game bị chặn ", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=pad, pady=pad)
        self.game_list = tk.Listbox(left, height=14, width=30)
        self.game_list.pack(fill="both", expand=True)
        self._reload_game_list()

        right = tk.LabelFrame(t, text=" Thao tác ", padx=10, pady=10)
        right.pack(side="left", fill="y", padx=(0, pad), pady=pad)
        tk.Label(right, text="Thêm app game (tên process):").pack(anchor="w")
        self.game_new = tk.Entry(right, width=24, font=("Consolas", 10))
        self.game_new.pack(fill="x", pady=(2, 6))
        tk.Button(right, text="Thêm", command=self._add_game, width=18).pack(pady=2)
        tk.Button(right, text="Xóa đã chọn", command=self._remove_game, width=18).pack(pady=2)

    def _reload_game_list(self):
        self.game_list.delete(0, tk.END)
        for name in sorted(self.cfg.get("blocklist", [])):
            self.game_list.insert(tk.END, name)

    def _add_game(self):
        name = self.game_new.get().strip().lower().replace(".exe", "")
        if not name:
            messagebox.showerror("Lỗi", "Nhập tên process, ví dụ: robloxplayer")
            return
        cur = list(self.cfg.get("blocklist", []))
        if name in cur:
            messagebox.showinfo("Đã có", "App này đã nằm trong danh sách chặn.")
            return
        cur.append(name)
        self._save(blocklist=cur)
        self._reload_game_list()
        self.status_var.set("Đã thêm {}".format(name))

    def _remove_game(self):
        sel = self.game_list.curselection()
        if not sel:
            messagebox.showwarning("Chưa chọn", "Chọn một app trong danh sách.")
            return
        name = self.game_list.get(sel[0])
        cur = [x for x in self.cfg.get("blocklist", []) if x != name]
        self._save(blocklist=cur)
        self._reload_game_list()

    def _build_web_tab(self):
        t = self.tab_web
        pad = 20
        left = tk.LabelFrame(t, text=" Danh sách web game bị chặn (hosts) ", padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=pad, pady=pad)
        self.web_list = tk.Listbox(left, height=14, width=34)
        self.web_list.pack(fill="both", expand=True)
        for d in sorted(self.cfg.get("web_blocklist", [])):
            self.web_list.insert(tk.END, d)

        right = tk.LabelFrame(t, text=" Thao tác ", padx=10, pady=10)
        right.pack(side="left", fill="y", padx=(0, pad), pady=pad)
        tk.Label(right, text="Thêm web game (domain):").pack(anchor="w")
        self.web_new = tk.Entry(right, width=24, font=("Consolas", 10))
        self.web_new.pack(fill="x", pady=(2, 6))
        tk.Button(right, text="Thêm", command=self._add_web, width=18).pack(pady=2)
        tk.Button(right, text="Xóa đã chọn", command=self._remove_web, width=18).pack(pady=2)
        tk.Button(right, text="Áp dụng hosts ngay", command=self._apply_hosts, width=18).pack(pady=6)

    def _add_web(self):
        d = self.web_new.get().strip().lower()
        if not d or " " in d or "/" in d or d.startswith("#"):
            messagebox.showerror("Lỗi", "Nhập domain hợp lệ, ví dụ: roblox.com")
            return
        cur = list(self.cfg.get("web_blocklist", []))
        if d in cur:
            messagebox.showinfo("Đã có", "Domain này đã bị chặn.")
            return
        cur.append(d)
        self._save(web_blocklist=cur)
        self.web_list.insert(tk.END, d)
        self._apply_hosts()
        self.status_var.set("Đã chặn web {}".format(d))

    def _remove_web(self):
        sel = self.web_list.curselection()
        if not sel:
            messagebox.showwarning("Chưa chọn", "Chọn một domain trong danh sách.")
            return
        d = self.web_list.get(sel[0])
        cur = [x for x in self.cfg.get("web_blocklist", []) if x != d]
        self._save(web_blocklist=cur)
        self.web_list.delete(sel[0])
        self._apply_hosts()

    def _apply_hosts(self):
        import lib.hosts as hosts
        ok = hosts.apply(self.cfg.get("web_blocklist", []), write=True)
        self.status_var.set("Đã cập nhật hosts (ok={})".format(ok))

    def _build_log_tab(self):
        t = self.tab_log
        pad = 20
        txt = tk.Text(t, wrap="word", font=("Consolas", 9), height=22)
        txt.pack(fill="both", expand=True, padx=pad, pady=pad)
        txt.insert("1.0", read_log_tail())
        txt.config(state="disabled")
        tk.Button(t, text="Làm mới nhật ký", command=lambda: self._reload_log(txt)).pack(pady=(0, pad))

    def _reload_log(self, txt):
        txt.config(state="normal")
        txt.delete("1.0", tk.END)
        txt.insert("1.0", read_log_tail())
        txt.config(state="disabled")

    def _build_sys_tab(self):
        t = self.tab_sys
        pad = 20
        f = tk.LabelFrame(t, text=" Hệ thống ", padx=pad, pady=pad)
        f.pack(fill="both", expand=True, padx=pad, pady=pad)
        info = "Thư mục dữ liệu: {}\n".format(common.BASE_DIR)
        info += "Config hợp lệ: {}\n".format("có" if self.cfg_ok else "KHÔNG (chế độ an toàn)")
        info += "Guard task: {}\n".format(common.TASK_GUARD)
        info += "Watchdog task: {}".format(common.TASK_WATCHDOG)
        tk.Label(f, text=info, justify="left", font=("Consolas", 10)).pack(anchor="w")

        btns = tk.Frame(f)
        btns.pack(anchor="w", pady=10)
        tk.Button(btns, text="Đặt lại mật khẩu", command=self._change_password, width=18).pack(side="left", padx=4)
        tk.Button(btns, text="Gỡ cài đặt", command=self._uninstall, width=18).pack(side="left", padx=4)

    def _change_password(self):
        import lib.crypto as crypto
        top = tk.Toplevel(self.root)
        top.title("Đặt lại mật khẩu")
        tk.Label(top, text="Mật khẩu mới (bỏ trống = mặc định):").pack(padx=12, pady=6)
        e = tk.Entry(top, show="*")
        e.pack(padx=12)
        def do():
            p = e.get()
            if p.strip():
                path = common.PASSWORD_PATH
                import os as _os
                _os.makedirs(_os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(crypto.hash_password(p))
                self.status_var.set("Đã đặt mật khẩu mới")
                top.destroy()
        tk.Button(top, text="Lưu", command=do).pack(pady=8)

    def _uninstall(self):
        if messagebox.askyesno("Xác nhận", "Gỡ cài đặt KDQN? Các task, firewall rule, hosts sẽ được dọn."):
            rc = common.run_cmd([sys.executable, common.PROJECT_DIR + "\\uninstall.py"])[0]
            messagebox.showinfo("Xong", "Đã chạy gỡ cài đặt (mã lệnh {}).".format(rc))
            self.root.destroy()


def main():
    require_elevated()
    root = tk.Tk()
    AdminApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
