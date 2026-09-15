# Kiểm chứng trên Windows (test/debug runbook)

> **Current status (2026-09-15):** This runbook is retained as the Windows test procedure. The approved workstation recovery/reinstall check has passed: both current and legacy layouts were cleaned with the current password, reinstall completed, and elevated `KDQN-TimeShield-Installer.exe --check` returned `All required checks: OK`. A clean-VM run is still pending.

> Mục đích: môi trường dev hiện tại là Linux → logic thuần được verify bằng
> `guard.py --selftest` + `py_compile`, nhưng các nhánh Windows-native
> (icacls, winreg, netsh, taskkill, tkinter, Inno/PyInstaller) **chưa chạy
> thật**. Chạy các bước dưới đây trên máy Windows 10/11 **trước khi** dùng cho
> con. Mỗi bước có "PASS nếu / FAIL nếu" — dừng lại và báo khi gặp FAIL.

## Chuẩn bị
- Máy Windows 10/11, tài khoản **Administrator**. (Lý tưởng: một VM sạch để
  test, không phải máy thật của con.)
- Python 3.12+ (từ python.org, "Install for all users").
- Source: folder này chứa `guard.py`, `install.bat`, `lib/`, `packaging/`.

## Lộ trình (theo thứ tự)

### 1. Selftest logic (không cần admin)
```
python guard.py --selftest
```
- **PASS nếu:** `selftest: ALL PASSED`.
- Ghi chú: chạy được trên Windows là do các module quan trọng (config/hosts/crypto/
  blocklists) không đòi winreg khi chạy logic thuần.

### 2. Cài đặt source (admin) — chạy `install.bat` bình thường
```
install.bat
```
- Bị UAC → Yes. Set admin password ≥ 8 ký tự.
- **PASS nếu:** cuối in `Installation complete. All required steps: OK`;
  không có `[ERROR]`.
- **FAIL nếu:** có `[ERROR]` ở `Preflight`, `Config`, `Hosts`, hoặc `firewall`/
  `acl` warning mà bạn nghi ngờ. Chụp lại output kèm lệnh bên dưới.

### 3. Kiểm tra ACL (quan trọng nhất — C3/C4 fix)
Mở cmd (admin), chạy:
```
icacls "C:\ProgramData\KDQN-TimeShield"
icacls "C:\ProgramData\KDQN-TimeShield\secret.key"
icacls "C:\ProgramData\KDQN-TimeShield\admin.hash"
icacls "C:\ProgramData\KDQN-TimeShield\config.json"
```
- **PASS nếu:**
  - `secret.key`: chỉ `SYSTEM:(F)` + `Administrators:(R)` — **KHÔNG có**
    `Users` / `Everyone` / `ALL APPLICATION PACKAGES`.
  - `admin.hash`: `SYSTEM:(F)` + `Administrators:(M)` (mong muốn Admins được
    phép ghi-vì đổi mật khẩu) — **KHÔNG có** `Users`/`Everyone`.
  - `config.json`: có `Everyone:(R)` (guard đọc) — OK, không phải lỗi.
- **FAIL nếu:** secret.key còn `Everyone`/`Users` — nếu vậy `harden_file()`
  chưa có hiệu lực trên file; báo để xem lại cú pháp icacls file-level.

### 4. Chạy GUI + Start session
- Mở "KDQN TimeShield" shortcut (hoặc `guard_admin.py`). Login.
- Nếu thấy cảnh báo **"UAC disabled"** → đó là cảnh báo C2; nếu UAC thật sự bật
  thì bỏ qua, không phải lỗi.
- Tab Time → bấm hộp minutes đặt **1** → **Start**.
- Nhìn góc màn hình: overlay *"KDQN TimeShield · 00:59 left"* (hoặc tương tự).
- Mở một app bị block (vd Steam) → **PASS nếu** nó bị đóng và log ghi
  `blocked game: ...`.
- Kiểm tra Task Manager bị khoá (policy đã set) — **PASS nếu** Ctrl+Shift+Esc
  báo bị admin chặn.

### 5. Hết giờ → lock 1 lần rồi guard thoát (đúng thiết kế)
- Đợi đủ 1 phút. **PASS nếu:** máy **lock đúng 1 lần**; sau khi login lại bằng
  tài khoản admin, kiểm tra `C:\ProgramData\KDQN-TimeShield\guard.pid` **không
  còn** (guard đã thoát), và Task Manager đã **bật lại** (Ctrl+Shift+Esc mở
  được).
- **Fail nếu:** máy kẹt lock lặp lại, hoặc Task Manager vẫn bị khoá sau đó —
  báo vì H3 fix chưa đủ.

### 6. Pause/Resume + Apply hosts (M1/M8)
- Vào GUI → Pause → **PASS nếu** hosts được nới ngay (mở web game thử).
- Resume → **PASS nếu** web block được áp lại **ngay** (không đợi 60s). Đây là
  fix M1 — nếu thấy chậm ~60s mới chặn lại thì là bug.

### 7. Đổi mật khẩu (kiểm tra open_write/close_write)
- System tab → Change password → nhập mật khẩu mới ≥8 ký tự.
- **PASS nếu** đổi thành công; sau đó **logout và login GUI lại bằng mật khẩu
  mới** (kiểm tra fail-closed đúng, không vô tình mở).

### 8. (Tùy chọn) Packaging end-to-end
```
packaging\build.ps1 -Clean
```
- Cần PyInstaller + Inno Setup cài sẵn. Sinh `build_output\dist\KDQN-TimeShield-Setup.exe`.
- Cài Setup.exe lên **máy sạch** → set password ≥8 → chạy GUI → Start 1 phút.
- **Quan trọng:** kiểm tra đường Inno không còn lỗi `input()` password (fix H2a:
  nếu không có env `KDQN_TS_ADMIN_PASSWORD`, installer phải **báo lỗi rõ** thay
  vì treo), và **Uninstall từ GUI xoá sạch** `C:\ProgramData\KDQN-TimeShield`
  (fix H2b — phải không còn `app\`).

## Khi gặp FAIL
- Chụp output console + `icacls` output + dòng liên quan trong
  `C:\ProgramData\KDQN-TimeShield\logs\kdqntimeshield-YYYYMMDD.log`.
- Báo cho Claude cùng các thông tin trên để sửa tiếp.

---
*Lưu ý:* các dòng "PASS nếu / FAIL nếu" phản ánh hành vi **mong muốn** của code
hiện tại (sau 5 commits sửa). Nếu Windows báo khác — đó chính là bug cần sửa.
