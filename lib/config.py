# -*- coding: utf-8 -*-
"""Quản lý cấu hình KDQN: đọc/ghi file JSON được ký HMAC + ACL bảo vệ.

Bảo mật theo hai lớp:
1. ACL (icacls): thư mục ProgramData\\KDQN và config.json chỉ được ghi bởi
   SYSTEM; Administrators chỉ có quyền đọc. Con (cùng tài khoản admin non-elevated)
   không ghi được.
2. Chữ ký HMAC: ngay cả khi ai đó ghi được file (vd khi guard tạm mở quyền),
   guard xác thực chữ ký mỗi lần đọc. File bị sửa trái phép -> không khớp ->
   chế độ an toàn (khóa máy + chặn hết) cho đến khi admin reset qua GUI.

GUI admin khi ghi: tạm cấp quyền ghi (icacls /grant), ghi xong khôi phục.
"""
import json
import os
import shutil
import tempfile

import lib.blocklists as blocklists
import lib.common as common
import lib.crypto as crypto


def _icacls(args):
    return common.run_cmd(["icacls"] + args)


def make_secure(update_acl=True):
    """Tạo thư mục dữ liệu với ACL an toàn: SYSTEM full, Administrators read.

    Nếu update_acl=False chỉ đảm bảo thư mục tồn tại (giữ ACL hiện tại).
    """
    os.makedirs(common.BASE_DIR, exist_ok=True)
    os.makedirs(common.LOG_DIR, exist_ok=True)
    if not update_acl:
        return
    # Xóa mọi quyền thừa hưởng rồi gán SYSTEM full + Administrators read-only.
    for d in (common.BASE_DIR, common.LOG_DIR):
        _icacls([d, "/inheritance:r"])
        _icacls([d, "/grant", "*S-1-5-18:(OI)(CI)F", "/grant", "*S-1-5-32-544:(OI)(CI)R"])
    # Config ghi chưa tồn tại cũng cần sinh sẵn (khóa đã có).


def open_write():
    """Mở khóa ghi: cấp quyền ghi tạm thời cho Administrators (chỉ khi elevated)."""
    _icacls([common.BASE_DIR, "/grant", "*S-1-5-32-544:(OI)(CI)M"])
    _icacls([common.CONFIG_PATH, "/grant", "*S-1-5-32-544:M"])


def close_write():
    """Khôi phục ACL sau khi ghi."""
    _icacls([common.BASE_DIR, "/grant", "*S-1-5-32-544:(OI)(CI)R"])
    _icacls([common.CONFIG_PATH, "/grant", "*S-1-5-32-544:R"])


def default_config():
    """Cấu hình mặc định dùng lúc cài đặt — hoạt động ngay cả khi file bị xóa."""
    return {
        "remaining_seconds": 0,          # thời lượng đang chạy
        "deadline_epoch": 0,             # mốc hết giờ (0 = không có phiên)
        "session_started_epoch": 0,
        "paused": True,                  # mặc định tạm dừng cho tới khi admin set
        "show_countdown": True,
        "blocklist": list(blocklists.DEFAULT_BLOCKED_PROCESSES),
        "web_blocklist": list(blocklists.DEFAULT_WEB_BLOCKLIST),
        "block_everything_when_unsigned": True,
        "signature": None,
    }


def load_config(path=None):
    """Đọc config (có hoặc không chữ ký). Không throw — trả None nếu lỗi."""
    path = path or common.CONFIG_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def load_validated(path=None):
    """Đọc config và xác thực chữ ký.

    Trả về (config, ok). ok=True nếu chữ ký đúng. Khi file thiếu/hỏng/sai chữ ký
    vẫn trả về cấu trúc config (rỗng) với ok=False để guard chuyển chế độ an toàn.
    """
    path = path or common.CONFIG_PATH
    cfg = load_config(path)
    if cfg is None or not isinstance(cfg, dict):
        return default_config(), False
    key = crypto.load_secret()
    if not crypto.verify(cfg, key):
        # Có thể file bị chỉnh sửa — trả về bản an toàn (chặn hết, không phiên).
        safe = default_config()
        safe["blocklist"] = cfg.get("blocklist", list(blocklists.DEFAULT_BLOCKED_PROCESSES))
        safe["web_blocklist"] = cfg.get("web_blocklist", list(blocklists.DEFAULT_WEB_BLOCKLIST))
        safe["block_everything_when_unsigned"] = True
        return safe, False
    return cfg, True


def save_config(cfg, path=None, acl=True):
    """Ghi config đã ký. ACL: mở quyền ghi -> ghi atomic -> khôi phục.

    Nếu acl=False bỏ qua bước mở/khôi phục (dùng lúc cài đặt, thư mục chưa khoá).
    """
    path = path or common.CONFIG_PATH
    key = crypto.load_secret()
    cfg = dict(cfg)
    cfg.pop("signature", None)  # đảm bảo payload ký không chứa trường chữ ký
    cfg["signature"] = crypto.sign(cfg, key)

    try:
        if acl:
            open_write()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            shutil.move(tmp, path)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    finally:
        if acl:
            close_write()


def set_password_admin(password, path=None):
    """Ghi hash password admin. Bỏ qua lỗi ACL (fallback: file không tồn tại = mở tự do)."""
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
    """Xác thực password admin. Không có file hash -> mọi password đều đúng (mặc định)."""
    path = path or common.PASSWORD_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            stored = f.read().strip()
        if not stored:
            return True
        return crypto.verify_password(password, stored)
    except FileNotFoundError:
        return True
