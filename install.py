# -*- coding: utf-8 -*-
"""Cài đặt KDQN Security (chạy một lần, cần quyền admin).

Thực hiện:
1. Tạo C:\\ProgramData\\KDQN (logs), ACL an toàn.
2. Sinh khóa bí mật + config mặc định (ký HMAC) + hash password admin.
3. Tạo Task Scheduler: KDQN-Guard (At Logon) + KDQN-Watchdog (Startup + lặp).
4. Tạo firewall rules chặn outbound cho các game mặc định.
5. Ghi blocklist web game vào file HOSTS.
6. Vô hiệu Task Manager cho người dùng thường.
7. Tạo shortcut "KDQN — Cài đặt" (chạy elevated) trên Desktop.
"""
import ctypes
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.crypto as crypto
import lib.firewall as firewall
import lib.hosts as hosts
import lib.windows as windows


def ensure_elevated():
    """Đảm bảo chạy elevated. Nếu chưa, nâng quyền (UAC) rồi THOÁT ngay
    để bản elevated tiếp tục — nếu không, tiến trình gốc chạy thiếu quyền
    và mọi lệnh admin đều bị 'Access is denied'."""
    if common.is_elevated():
        return True
    print("Cần quyền admin — xin nâng quyền...")
    params = '"{}" "{}"'.format(sys.executable, __file__)
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, common.PROJECT_DIR, 1)
    if ret > 32:
        sys.exit(0)  # tiến trình gốc thoát; bản elevated làm việc thật
    print("Không nâng quyền được — cài đặt bị hủy (UAC bị từ chối?).")
    sys.exit(1)


def create_tasks():
    pythonw = _pythonw()
    results = []
    # Guard: At Logon, chạy dưới người dùng đăng nhập (để hiện overlay trên desktop),
    # highest privileges để có thể khóa màn hình + ghi hosts.
    rc, out, err = common.run_cmd(
        ["schtasks", "/Create", "/F",
         "/TN", common.TASK_GUARD,
         "/TR", '"{}" "{}"'.format(pythonw, common.GUARD_SCRIPT),
         "/SC", "ONLOGON",
         "/RL", "HIGHEST"]
    )
    results.append(("Guard", rc, out, err))

    # Watchdog: At System Startup + repeat mỗi 1 phút, chạy dưới người dùng.
    rc, out, err = common.run_cmd(
        ["schtasks", "/Create", "/F",
         "/TN", common.TASK_WATCHDOG,
         "/TR", '"{}" "{}"'.format(pythonw, common.WATCHDOG_SCRIPT),
         "/SC", "MINUTE", "/MO", "1",
         "/RL", "HIGHEST"]
    )
    results.append(("Watchdog", rc, out, err))
    return results


def _pythonw():
    exe = sys.executable
    if exe.lower().endswith("python.exe"):
        pw = exe[:-10] + "pythonw.exe"  # "python.exe" -> "pythonw.exe"
        if os.path.exists(pw):
            return pw
    # Fallback: nhánh scripts
    pw2 = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return pw2 if os.path.exists(pw2) else exe


def create_firewall_rules():
    """Chặn outbound cho các game có đường dẫn mặc định. Không lỗi nếu thiếu."""
    created, skipped = 0, 0
    for path in blocklists.DEFAULT_GAME_EXE_PATHS:
        if os.path.exists(path):
            ok, _ = firewall.add_block(path, os.path.splitext(os.path.basename(path))[0])
            created += 1 if ok else 0
            skipped += 0 if ok else 1
    return created, skipped


def make_shortcut():
    """Tạo shortcut Desktop mở GUI admin (elevated qua runas). Dùng COM trực tiếp."""
    try:
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        os.makedirs(desktop, exist_ok=True)
        lnk = os.path.join(desktop, "KDQN - Cai dat.lnk")
        pythonw = _pythonw()
        shell = win32com.client.Dispatch("WScript.Shell")
        sc = shell.CreateShortcut(lnk)
        sc.TargetPath = pythonw
        sc.Arguments = '"{}"'.format(common.ADMIN_SCRIPT)
        sc.WorkingDirectory = common.PROJECT_DIR
        sc.IconLocation = "%SystemRoot%\\System32\\imageres.dll,68"
        sc.Description = "KDQN Security - cai dat (can quyen admin)"
        sc.Save()
        return True
    except Exception:
        return False


def make_shortcut_manual():
    """Fallback tạo shortcut khi không có pywin32 — dùng .vbs để gọi ShellExecute runas."""
    try:
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        os.makedirs(desktop, exist_ok=True)
        vbs_path = os.path.join(common.BASE_DIR, "make_shortcut.vbs")
        pythonw = _pythonw()
        with open(vbs_path, "w", encoding="utf-8") as f:
            f.write("""
Set oWS = CreateObject("WScript.Shell")
Set sc = oWS.CreateShortcut(oWS.SpecialFolders("Desktop") & "\\KDQN - Cai dat.lnk")
sc.TargetPath = "{pythonw}"
sc.Arguments = "{script}"
sc.WorkingDirectory = "{wd}"
sc.Description = "KDQN Security - cai dat"
sc.Save
""".format(pythonw=pythonw, script=common.ADMIN_SCRIPT, wd=common.PROJECT_DIR))
        rc, out, err = common.run_cmd(["cscript", "//nologo", vbs_path])
        if rc == 0:
            return True
        return False
    except Exception:
        return False


def main():
    ensure_elevated()

    print("=== Cài đặt KDQN Security ===")

    # 1) Thư mục + ACL
    config.make_secure(update_acl=False)
    print("[1/7] Đã tạo thư mục dữ liệu:", common.BASE_DIR)

    # 2) Khóa bí mật + config mặc định + password
    key = crypto.load_secret()
    print("[2/7] Khóa bí mật:", "OK" if len(key) == 32 else "LỖI")
    if not os.path.exists(common.CONFIG_PATH):
        config.save_config(config.default_config(), acl=False)
    cfg, ok = config.load_validated()
    print("[2/7] Config mặc định: ", "OK" if ok else "LỖI")

    # Password admin (hỏi nếu chưa có file hash)
    if not os.path.exists(common.PASSWORD_PATH):
        print("[2/7] Đặt mật khẩu quản trị.")
        pw1 = input("Mật khẩu (để trống = mặc định, không yêu cầu nhập khi mở GUI): ").strip()
        if pw1:
            pw2 = input("Nhập lại để xác nhận: ").strip()
            if pw1 != pw2:
                print("Mật khẩu không khớp — dùng mật khẩu mặc định (bỏ trống khi mở GUI).")
                pw1 = ""
        if pw1:
            with open(common.PASSWORD_PATH, "w", encoding="utf-8") as f:
                f.write(crypto.hash_password(pw1))
            print("[2/7] Đã lưu mật khẩu quản trị.")
        else:
            print("[2/7] Dùng mật khẩu mặc định (không cần nhập).")

    # 3) Task Scheduler
    print("[3/7] Tạo Task Scheduler...")
    for name, rc, out, err in create_tasks():
        print("   ", name, "->", "OK" if rc == 0 else ("LỖI: " + (err or out).strip()[:120]))

    # 4) Firewall rules
    print("[4/7] Tạo firewall rules...")
    created, skipped = create_firewall_rules()
    print("    Đã tạo {} rule, bỏ qua {} (game chưa cài).".format(created, skipped))

    # 5) Hosts
    print("[5/7] Ghi blocklist web game vào hosts...")
    ok_h, changed = hosts.apply(cfg.get("web_blocklist", []), write=True)
    print("    hosts:", "OK" if ok_h else "LỖI (cần quyền admin)")

    # 6) Task Manager
    windows.set_taskmanager_disabled(True)
    print("[6/7] Đã vô hiệu Task Manager cho người dùng thường.")

    # 7) Shortcut
    print("[7/7] Tạo shortcut trên Desktop...")
    made = make_shortcut()
    if not made:
        made = make_shortcut_manual()
    print("    Shortcut:", "OK" if made else "LỖI — mở GUI bằng cách: chạy 'guard_admin.py' với quyền admin")

    # Khôi phục ACL đúng (config đã ghi rồi thì khóa luôn)
    config.make_secure(update_acl=True)

    print()
    print("Cài đặt hoàn tất.")
    print("- Mở shortcut 'KDQN — Cài đặt' trên Desktop để đặt thời gian cho con.")
    print("- Thời gian được bảo vệ: config ký HMAC, chỉ ghi được bằng GUI (cần admin).")
    print("- Guard sẽ tự chạy mỗi lần con đăng nhập; watchdog hồi sinh nếu bị tắt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
