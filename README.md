# KDQN Security — Kiểm soát thời gian sử dụng máy tính cho con

Ứng dụng parental control chạy trên Windows (Python 3.x), giúp bạn:
- Đặt **thời gian cho phép** con dùng máy (tính bằng phút). Hết giờ → máy **tự khóa màn hình**.
- **Chặn app game** (Roblox, Minecraft, Steam, Valorant, ...) và **web game** theo danh sách đen.
- Bảo vệ chống con **tắt chương trình**, **sửa/reset thời gian**, **cản trở ứng dụng**.
- Hiển thị đếm ngược nhỏ ở góc màn hình để con biết còn bao lâu.

> **Quan trọng:** Phần mềm này bảo vệ tốt nhất khi con **không biết mật khẩu admin**
> (không thể nâng quyền qua UAC). Nếu con dùng chung tài khoản admin của bạn và
> không biết mật khẩu → đây là mức bảo vệ mạnh nhất khả thi. Một người dùng admin
> có kỹ năng kỹ thuật cao (boot USB, cài lại Windows) thì **không phần mềm nào**
> chống được, kể cả Microsoft Family Safety.

---

## Yêu cầu

- Windows 10/11
- Python 3.8+ (cài tại: <https://www.python.org/downloads/>)
  - Khi cài Python nhớ tick **"Add Python to PATH"**.

---

## Cài đặt (một lần, cần quyền admin)

1. Mở thư mục dự án.
2. **Double-click `install.bat`**.
   - Windows hỏi UAC → bấm **Có** (cần mật khẩu admin của bạn).
3. Làm theo hướng dẫn trên màn hình (đặt mật khẩu quản trị nếu muốn — bỏ trống = mặc định).
4. Xong → trên Desktop xuất hiện shortcut **"KDQN - Cai dat"**.

Chương trình bảo vệ sẽ **tự chạy** mỗi lần con đăng nhập (Task Scheduler), và
**tự hồi sinh** nếu bị tắt (watchdog chạy mỗi phút).

---

## Sử dụng hằng ngày

### Cho con dùng máy
1. Bạn mở shortcut **"KDQN - Cai dat"** trên Desktop → UAC → nhập mật khẩu (nếu có đặt).
2. Tab **"⏱ Thời gian"** → nhập **số phút** (ví dụ 60) → bấm **"Bắt đầu"**.
3. Con dùng máy. Góc màn hình hiện **đếm ngược** "KDQN · còn 58 phút".
4. Hết giờ → máy **tự khóa màn hình**. Con không vào lại được (không biết password).

### Bạn muốn dùng máy sau khi hết giờ
- Mở GUI → tab **"⏱ Thời gian"** → bấm **"Tạm dừng giờ đang chạy"**.
- Khi cho con dùng tiếp → bấm **"Tiếp tục đếm giờ"** hoặc **"Reset"** rồi đặt mới.

### Chặn thêm/bớt game
- Tab **"🎮 Chặn game"**: thêm **tên process** (ví dụ `tiktok`) hoặc chọn rồi xóa.
- Tab **"🌐 Chặn web game"**: thêm **domain** (ví dụ `fnafworld.com`), bấm **"Áp dụng hosts ngay"**.

---

## Cách bảo vệ hoạt động (vì sao con không tắt được)

| Yêu cầu | Cách đạt được |
|---|---|
| Không tắt được chương trình | Guard chạy **elevated** (Task Scheduler /RL HIGHEST) → `taskkill` của con (không elevated) bị từ chối. Task Manager bị vô hiệu. Watchdog tự hồi sinh trong ≤1 phút. |
| Không sửa / reset thời gian | Cấu hình ký **HMAC-SHA256** bằng khóa bí mật. Sửa trái phép → guard vào **chế độ an toàn** (khóa máy + chặn hết) cho tới khi bạn reset qua GUI. File cấu hình bị **ACL** chặn ghi. |
| Không đổi giờ để né deadline | Guard so chéo `time.time()` với `time.monotonic()`. Giờ nhảy bất thường → khóa máy + ghi nhật ký. (Đổi giờ cũng cần quyền admin.) |
| Không mở GUI / tạm dừng | GUI chỉ chạy **elevated** (cần UAC + password admin). |
| Không vào lại sau khi hết giờ | Deadline lưu trong config; mỗi lần con đăng nhập guard thấy hết giờ → khóa ngay. |

---

## Kiểm tra hệ thống

- **Còn sống?** Mở Task Manager (chế độ xem chi tiết) → tìm `pythonw.exe` chạy `guard.py`.
- **Nhật ký:** GUI → tab **"📋 Nhật ký"**. File log tại `C:\ProgramData\KDQN\logs\`.
- **Hết giờ thử:** đặt 1–2 phút rồi ngồi chờ. Giữ sẵn mật khẩu để mở lại.

---

## Gỡ cài đặt

- Mở GUI → tab **"⚙ Hệ thống"** → **"Gỡ cài đặt"** (hoặc chạy `uninstall.py` với quyền admin).
- Sẽ dọn: 2 Task Scheduler, firewall rules, vùng chặn trong hosts, thư mục `ProgramData\KDQN`, shortcut, và bật lại Task Manager.

---

## Lưu ý / giới hạn

- **Đóng gói .exe** (PyInstaller) là tùy chọn sau này nếu muốn chạy trên máy khác không cần cài Python.
- **DNS-over-HTTPS** (DoH) trong trình duyệt có thể né chặn web qua hosts — hầu hết trẻ không bật; guard vẫn khôi phục hosts mỗi khi khởi động.
- Guard cần Python trong `PATH`; nếu không chạy, kiểm tra bằng cách chạy `python guard.py` elevated xem log.

---

## Cấu trúc mã nguồn

```
kdqn_security/
  install.bat / install.py   # cài đặt một lần
  uninstall.py               # gỡ cài đặt
  guard.py                   # tiến trình giám sát chính (overlay + chặn + khóa)
  watchdog.py                # hồi sinh guard nếu bị tắt
  guard_admin.py             # GUI quản trị
  lib/
    common.py                # đường dẫn, nhật ký, quyền
    crypto.py                # HMAC + khóa bí mật + hash password
    config.py                # config ký HMAC + ACL
    blocklists.py            # danh sách đen mặc định
    windows.py               # lock màn hình, taskkill, policy
    hosts.py                 # chặn web qua file hosts
    firewall.py              # chặn outbound qua netsh
```
