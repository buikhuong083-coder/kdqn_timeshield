# KDQN TimeShield — Full Codebase Review

Ngày review: 2026-09-13 · Commit HEAD lúc review: `28f662f`
Phương pháp: 5-lens independent review (threat-model, bugs/logic, git-history, cross-reference, contracts) + verified từng điểm quan trọng trên mã nguồn.

> **Follow-up status (2026-09-15):** The historical findings below were reviewed against commit `28f662f`. The current working tree has since added the Task Scheduler guard, countdown overlay, recovery migration, and packaged install flow. Approved-workstation recovery/reinstall acceptance passed, and elevated installer diagnostics returned `All required checks: OK`; clean-VM acceptance remains pending. See `packaging/README.md` and `TESTING_WINDOWS.md` for the current evidence.

> **Trạng thái sửa (5 commits: `1a15cce` `c99db30` `f311b95` `4a05928` `b7d1833`):**
> - C3/C4/H1 (khóa bí mật, ACL RX, fail-closed) — đã sửa.
> - C1 **đã revert** về thiết kế gốc (lock 1 lần rồi exit) theo clarif của user:
>   đứa trẻ không biết password login, nên không cần persistent lock/autostart.
> - C2 (cảnh báo UAC) — đã thêm cảnh báo; giới hạn mô hình đúng nghĩa là trẻ
>   phải ở tài khoản Standard (xem README threat model).
> - H1–H4, M1–M4, M6–M9, M11 — đã sửa/xử lý. M5, M10 là known-limit/false-positive.
> - **Chưa verify runtime trên Windows** — xem `TESTING_WINDOWS.md`. Môi trường
>   dev là Linux; logic thuần PASS selftest nhưng icacls/winreg/netsh/taskkill/
>   tkinter/Inno chưa chạy thật.

## Bối cảnh / Threat model

Adversary là **đứa trẻ hostile** dùng chung máy, thuộc nhóm Administrators nhưng **không elevated**, **không biết admin password**, và kỹ thuật khá giỏi. Một người lớn am hiểu (boot USB, cài lại Windows) nằm ngoài phạm vi (README đã công nhận).

---

## 🔴 CRITICAL

### C1. Guard là *one-shot*, không bền vững — reboot là hết hiệu lực
- Files: `guard.py:335-341, 219-245, 368` · `install.py:431-433` · `README.md:40-41`
- Guard hết giờ → `LockWorkStation()` **một lần** → `cleanup_and_exit()` → `sys.exit()`. Không watchdog, không Task Scheduler (toàn repo chỉ có `schtasks` **xóa** task), không autostart khi đăng nhập.
- Mở khóa lại (session restore / auto-login — phổ biến trên PC gia đình) → **không còn tiến trình nào lock lại hoặc block game**. `deadline_epoch` thành dữ liệu chết. Đứa trẻ nhấn **Restart** (không cần elevation) là xong.
- Cần: chế độ "expired → giữ block + chặn game đến khi parent reset", và autostart (elevated) để tái lập sau reboot.

### C2. Giả định "trẻ không nâng quyền qua UAC" sai với UAC mặc định
- Files: `README.md:10-14, 77-78` · `lib/common.py:113-118`
- Với tài khoản trong nhóm Administrators (đúng tình huống README khuyên dùng), UAC mặc định hiện prompt **consent (Yes/No), không hỏi mật khẩu**. Credential prompt chỉ có khi trẻ là *standard user*. App không bao giờ kiểm tra `EnableLUA`/`ConsentPromptBehaviorAdmin`.
- Trẻ: Run as administrator → **Yes** → token đầy đủ: đọc/ghi `secret.key`, sửa config, `taskkill /F` guard, xóa HKLM policies.

### C3. `secret.key` đọc được bởi mọi user — HMAC thành vô nghĩa
- Files: `lib/config.py:50` (`/grant *S-1-1-0:(OI)(CI)RX`) · `lib/crypto.py:31-35` (tạo key bằng ACL mặc định) · `lib/config.py:44-50` (không `/T`)
- `secret.key`, `admin.hash`, `config.json` giữ ACL kế thừa ProgramData: `Administrators:F`, `Users:RX`. Trẻ copy 32 bytes key → khi có bất kỳ vector ghi config nào, tự ký config giả hợp lệ.
- Lớp "HMAC: even if someone writes the file, signature won't match" (`lib/config.py:8-9`) chỉ đúng khi key bí mật.

### C4. `admin.hash` đọc được + không chính sách mật khẩu + fail-open khi thiếu file
- Files: `lib/config.py:172-182` · `lib/crypto.py:53-57` · `install.py:327-336` · `guard_admin.py:719-724`
- Copy hash → crack offline (PBKDF2 120k iter, không pepper). Password "1" được chấp nhận.
- `check_password()` trả `True` khi file **thiếu hoặc rỗng** → ghi `"w"` bị mất điện giữa chừng → mọi password vào được GUI admin.

---

## 🟠 HIGH

### H1. ACL nói "Admins read-only" nhưng cấp **Modify (M)**; `verify_acl` coi đó là OK
- Files: `lib/config.py:6-7, 48-50, 60-67` · `install.py:390-393` · `lib/verify.py:242-247, 260`
- Trạng thái bền vững: `BASE_DIR` = `SYSTEM:(OI)(CI)F`, **`Admins:(OI)(CI)M`**, `Everyone:RX`. `close_write()` "restore" = /remove rồi re-grant cùng ACE M. Docstring "writable only by SYSTEM" sai.
- `verify_acl` coi `M` = "has access OK" → diagnostics luôn xanh, lỗi tự che giấu.
- Nuance: token non-elevated chứa Admins dạng **deny-only** nên không dùng được ACE allow `M` — nhưng toàn bộ phòng thủ đứng trên "UAC bật + deny-only giữ vững", và C2 làm sụp giả định đó.

### H2. Đường cài đặt packaged (end-user) chưa từng chạy end-to-end
- Files: `pyinstaller_install.spec:58` · `kdqn-timeshield.iss:60` · `install.py:149, 322-338, 276-287` · `guard_admin.py:736-738` · `uninstall.py:64-99` · `lib/verify.py:63-90` · `packaging/README.md:104-115`
- **(a)** Installer là console app, Inno chạy `runhidden waituntilterminated` + `CREATE_NO_WINDOW`, stdin không nối → `input("Password: ")` fail → **không cài được qua Inno** trên máy sạch (password REQUIRED).
- **(b)** GUI **Uninstall** chạy `Uninstaller.exe --keep-app` → chỉ xóa data files, **`APP_DIR` (4 exe + onedir) còn lại vĩnh viễn**; Inno chỉ dọn APP_DIR khi nó điều phối (Add/Remove Programs).
- **(c)** `verify_preflight` frozen yêu cầu `BASE_DIR` đã tồn tại → chạy `Installer.exe` standalone ngoài Inno fail trước khi tạo được thư mục nó than thiếu.

### H3. Sau Reset / force-kill / crash: Task Manager (+regedit/Control Panel/Display) kẹt khóa vĩnh viễn
- Files: `guard_admin.py:414-425` · `lib/windows.py:101-106` · `guard.py:241`
- `taskkill /F` = TerminateProcess → **không chạy `finally`/`cleanup_and_exit`** → `set_taskmanager_disabled(False)` không bao giờ được gọi. HKLM policies giữ = 1 cho cả parent lẫn trẻ đến session clean-exit tiếp theo (hoặc uninstall). Tương tự khi guard crash (`guard.py:631-641` thoát mà không cleanup).

### H4. Clock-drift path: lock lặp lại mỗi tick và **không bao giờ exit**
- File: `guard.py:346-354`
- Khi rollback: gọi `lock_workstation()` vô điều kiện mỗi vòng, set `exit_reason="tamper"` (lần đầu) rồi **không `break`** → guard treo, Task Manager không được bật lại, `guard.pid` không xóa, vẫn chặn khi đã mở khóa.

---

## 🟡 MEDIUM

| # | Finding | Vị trí |
|---|---------|--------|
| M1 | Sau **Resume**, web games mở khóa trong tối đa 60s (guard chỉ re-assert hosts mỗi 60s) | `guard_admin.py:447-454` + `guard.py:148-155` |
| M2 | `DisableControlPanel` ghi **sai registry key** (`Policies\System` thay vì `Policies\Explorer`) → vô hiệu | `lib/windows.py:101-106` |
| M3 | `uninstall.py:34-40` `taskkill /F /PID` **không kiểm tra identity** (ngược `is_pid_guard`) → giết nhầm tiến trình PID tái sử dụng | `uninstall.py:34-40` |
| M4 | `verify_config` → `crypto.load_secret()` **tự tạo key mới nếu thiếu** — vi phạm "NEVER call load_secret" và "READ ONLY" → `--check` có thể vô hiệu vĩnh viễn signature | `lib/verify.py:146` + `lib/config.py:108` |
| M5 | Block game theo tên (rename exe qua); firewall rules chỉ ~5 đường dẫn **có tại thời điểm cài**; GUI không thêm sau | `lib/windows.py:35-41` + `install.py:97-105` |
| M6 | Web block chỉ IPv4, DoH policy chỉ 4 browser, re-assert ≥5 phút → IPv6/AAA, browser portable/Brave, proxy/VPN qua được | `lib/hosts.py:37-43` + `lib/network.py:12-25` |
| M7 | Source-mode: PATH hijack `tasklist/taskkill`; `get_running_processes` nuốt lỗi im lặng | `lib/windows.py:20-32` + `lib/common.py:141-160` |
| M8 | Nút "Apply hosts now" **không password-gated** + không bao giờ apply được (disable khi session active; ngoài session chỉ in thông báo) | `guard_admin.py:570, 611-618` |
| M9 | Safe-mode "block everything" không tồn tại: `block_everything_when_unsigned` là config chết; safe copy copy blocklist từ config giả | `lib/config.py:114-116` |
| M10 | `run_cmd` (`CREATE_NO_WINDOW`+`capture_output`) với child console >64KB stdout nguy cơ deadlock | `lib/common.py:141-162` |
| M11 | `get_script()` ưu tiên bản APP_DIR → dev chỉnh guard.py trong repo lại chạy bản cũ; nhánh debug source đưa `.exe` vào `python.exe` sau khi từng cài packaged; legacy firewall rules `KDQN-*` không bao giờ bị gỡ | `lib/common.py:70-98` + `guard_admin.py:234` |

---

## ⚪ LOW / cosmetic
- Clock **drip**: lùi ~25s mỗi 2s → drift luôn < 30s, không kích hoạt lock (cần elevation nên thực dụng thấp) — `guard.py:346-354`.
- `_unblock_hosts` worker có thể xóa zone *đúng lúc* hết giờ → mất bảo đảm "expired → giữ zone" — `guard.py:156-160`.
- `install.py --check` báo ERROR required sai sau session đã hết giờ (zone bị giữ) — `install.py:254` + `verify.py:321-332`.
- Entry mặc định `"agent"` giết mọi `agent.exe` của hãng khác — `lib/blocklists.py:50`.
- Pause rơi vào khe 2s giữa hết giờ và lock → hủy session không lock — `guard.py:315-319`.
- `hosts.apply` không xử lý zone "nửa marker" → marker mồ côi; `_unblock_hosts` để lại zone rỗng.
- Docstring/message nói dối: `make_secure` "read-only" nhưng cấp M; installer in "Installation complete" kể cả khi required fail; `_icacls_grant_admin_write` nói "no inheritance" nhưng dùng `(OI)(CI)`.
- Code chết: `monotonic_secs()`, `get_process_path()`, `set_password_admin()`, `hosts.current()`, `verify_firewall(expected_names=...)`, `_meipass/get_frozen_exe_dir`.

## ✅ Đã xác nhận ổn
Password PBKDF2 (khoá đúng), atomic write config (mkstemp+move), `is_pid_guard` xử lý đúng source + frozen, legacy tasks xóa đúng, `hosts.apply` giữ nội dung ngoài zone, race 2 thread ghi hosts chỉ rủi ro hẹp.

---

## Ưu tiên sửa
1. **Persistence** (C1) — guard không thoát khi hết giờ; giữ block đến khi parent reset; autostart elevated sau reboot.
2. **Khóa bí mật** (C3/C4/H1) — `secret.key`/`admin.hash` chỉ SYSTEM + elevated-admin; `verify_acl` kiểm tra đúng.
3. **Xác thực môi trường UAC** (C2) — kiểm tra + cảnh báo, khuyến nghị standard-user account.
4. **Logic guard/GUI** (H3/H4/M1/M2/M3) — restore policies, break sau lock, re-apply hosts, đúng registry key, PID identity.
5. **Packaged path** (H2) — xử lý `input()` password, GUI-uninstall dọn APP_DIR, clean-VM test.

---

## Trạng thái sau khi sửa (commit `b7d1833` + follow-up)

| Mục | Trạng thái | Ghi chú |
|-----|-----------|---------|
| C1, C2, C3, C4 | ✅ Đã sửa | persistence, UAC warning, secret hardened, fail-closed password |
| H1, H2a/b/c, H3, H4 | ✅ Đã sửa | ACL RX, Inno password env, GUI-uninstall payload, preflight BASE_DIR, policy restore, clock-drift break |
| M1, M2, M3, M4 | ✅ Đã sửa | resume hosts, Explorer key, kill_guard_pid, no auto-create key |
| M7, M8, M9, M11 | ✅ Đã sửa | System32 paths + enumeration log, apply-hosts active, fail-closed block, get_script/legacy rules |
| M6 | 🔶 Một phần | thêm IPv6 `::` + Brave; còn portable-browser/VPN (vượt khả năng app) |
| M5 | ❌ Không sửa | rename-bypass = known limitation (README thừa nhận); firewall-path chỉ install-time |
| M10 | ❌ Không sửa | false positive — `subprocess.run(capture_output=True)` = communicate(), không deadlock |
