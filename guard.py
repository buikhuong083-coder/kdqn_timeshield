# -*- coding: utf-8 -*-
"""Guard — tiến trình giám sát chính của KDQN.

Chạy elevated (qua Task Scheduler, At Logon + highest privileges). Đảm nhận:
- Hiển thị overlay đếm ngược thời gian còn lại (tkinter, luôn ở trên cùng).
- Chặn app game (taskkill theo tên tiến trình) + khôi phục blocklist web (hosts).
- Khóa màn hình khi hết thời gian cho phép.
- So chéo đồng hồ (time vs monotonic) để chống đổi giờ hệ thống.
- Ghi nhật ký, vào chế độ an toàn khi config bị chỉnh sửa trái phép.

Nếu không chạy elevated, tiến trình vẫn tồn tại nhưng chỉ hiển thị cảnh báo
và thoát sau vài giây (watchdog sẽ báo cáo).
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

import lib.common as common
import lib.config as config
import lib.hosts as hosts
import lib.windows as windows

LOOP_SECONDS = 2

# Theo dõi trạng thái để log đúng một lần khi thay đổi
_last = {"session_active": None, "paused": None, "tamper": None}


def log(msg):
    common.log(msg, tag="GUARD")


def running_snapshot():
    """Trả về (cfg, ok, session_active, remaining)."""
    cfg, ok = config.load_validated()
    deadline = cfg.get("deadline_epoch", 0) or 0
    session_active = deadline > 0
    if session_active:
        remaining = max(0, int(deadline - time.time()))
    else:
        remaining = 0
    return cfg, ok, session_active, remaining


def _state_changed(key, value):
    if _last.get(key) != value:
        _last[key] = value
        return True
    return False


class CountdownOverlay:
    """Cửa sổ nhỏ ở góc màn hình hiển thị thời gian còn lại.

    overrideredirect = không viền/không nút đóng; topmost = luôn trên cùng;
    không xuất hiện trong taskbar. Không có nút tắt.
    """

    def __init__(self, root):
        self.root = root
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

        # Nhận diện bằng class name KDQN
        try:
            self.root.wm_attributes("-class", "KDQN")
        except Exception:
            pass

        self.label = tk.Label(
            root,
            text="",
            bg="#1a1a2e",
            fg="#ffffff",
            font=("Consolas", 13, "bold"),
            padx=10,
            pady=5,
        )
        self.label.pack()
        self._show = False
        self._minutes = 0
        self._paused = False
        self._place()

    def _place(self):
        self.root.update_idletasks()
        w = self.root.winfo_reqwidth()
        sw = self.root.winfo_screenwidth()
        x = sw - w - 16
        self.root.geometry("+{}+10".format(x))

    def update(self, remaining, paused):
        """Cập nhật nội dung. Ẩn overlay khi paused hoặc không còn giờ."""
        self._paused = paused
        mins, secs = divmod(int(remaining), 60)
        if not paused and mins > 0:
            text = "KDQN · còn {:d} phút".format(mins)
        elif not paused:
            text = "KDQN · hết giờ"
        else:
            text = ""
        self.label.config(text=text)
        should_show = bool(text) and mins >= 0 and not paused
        if should_show != self._show:
            if should_show:
                self._place()
                self.root.deiconify()
            else:
                self.root.withdraw()
            self._show = should_show

    def run(self):
        self.root.mainloop()


def block_loop():
    """Chặn tiến trình game + đảm bảo hosts. Chạy trong thread riêng."""
    last_hosts_check = 0.0
    while True:
        try:
            cfg, ok = config.load_validated()
            if not ok:
                time.sleep(LOOP_SECONDS)
                continue
            blocklist = [b.lower() for b in cfg.get("blocklist", []) if b]
            running = windows.get_running_processes()
            for name in blocklist:
                if name in running:
                    okkill, msg = windows.kill_process(name + ".exe")
                    if okkill and _state_changed("block_" + name, 1):
                        log("chặn game: " + msg)

            # Kiểm tra hosts định kỳ (khôi phục nếu bị xóa/sửa)
            now = time.time()
            if now - last_hosts_check > 60:
                last_hosts_check = now
                hosts.ensure(cfg.get("web_blocklist", []))
        except Exception as e:
            log("block_loop lỗi: {}".format(e))
        time.sleep(LOOP_SECONDS)


def main():
    log("Guard khởi động (pid={})".format(os.getpid()))

    if not common.is_elevated():
        # Không elevated: vẫn chạy giám sát nhưng không ghi hosts / không khóa được
        # mạnh. Giữ nguyên để watchdog hoạt động. Cảnh báo 1 lần.
        log("CẢNH BÁO: guard chạy không elevated")

    # Đảm bảo Task Manager bị vô hiệu (cho người dùng thường)
    windows.set_taskmanager_disabled(True)

    # Đảm bảo hosts đúng ngay khi khởi động
    try:
        cfg0, _ = config.load_validated()
        hosts.ensure(cfg0.get("web_blocklist", []))
    except Exception:
        pass

    threading.Thread(target=block_loop, daemon=True).start()

    if tk is None:
        log("Không có tkinter — chạy không overlay")
        while True:
            _enforce()
            time.sleep(LOOP_SECONDS)
        return

    root = tk.Tk()
    overlay = CountdownOverlay(root)
    anchor = [time.time(), time.monotonic()]

    def tick():
        try:
            _enforce(anchor)
        except Exception as e:
            log("tick lỗi: {}".format(e))
        root.after(LOOP_SECONDS * 1000, tick)

    tick()
    root.mainloop()


def _enforce(anchor):
    """Chu kỳ chính: xác thực config, so đồng hồ, khóa khi hết giờ, cập nhật overlay."""
    cfg, ok = config.load_validated()

    # 1) Phát hiện chỉnh sửa trái phép -> chế độ an toàn
    if not ok:
        if _state_changed("tamper", 1):
            log("CẢNH BÁO: config sai chữ ký hoặc thiếu — chế độ an toàn, khóa máy")
        windows.lock_workstation()
        return

    # 2) So chéo đồng hồ: nếu giờ hệ thống nhảy ngược/tiến bất thường giữa 2 lần check
    wall0, mono0 = anchor
    wall1, mono1 = time.time(), time.monotonic()
    drift = (wall1 - wall0) - (mono1 - mono0)
    # Đổi giờ đáng ngờ khi lệch > 2 giây so với monotonic
    if abs(drift) > 2:
        log("CẢNH BÁO: đồng hồ hệ thống bị đổi (drift={:.1f}s) — khóa máy".format(drift))
        windows.lock_workstation()
    anchor[0], anchor[1] = wall1, mono1

    # 3) Trạng thái phiên
    deadline = cfg.get("deadline_epoch", 0) or 0
    paused = cfg.get("paused", True)
    session_active = deadline > 0

    if _state_changed("session_active", session_active):
        log("Phiên hoạt động: " + ("BẬT (deadline={})".format(deadline) if session_active else "TẮT"))
    if _state_changed("paused", paused):
        log("Trạng thái tạm dừng: " + ("có" if paused else "không"))

    # 4) Hết giờ -> khóa máy
    if session_active and not paused:
        remaining = deadline - time.time()
        if remaining <= 0:
            if _state_changed("locked", 1):
                log("HẾT GIỜ — khóa máy")
            windows.lock_workstation()

    # 5) Cập nhật overlay
    if tk is not None:
        try:
            remaining = max(0, int(deadline - time.time())) if session_active else 0
            overlay.update(remaining, paused)
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        common.log("Guard lỗi nghiêm trọng: {}".format(e), tag="GUARD")
