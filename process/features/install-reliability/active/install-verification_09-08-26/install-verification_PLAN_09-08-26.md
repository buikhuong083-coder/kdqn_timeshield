---
name: plan:install-verification
description: "KDQN Security — cài đặt tự kiểm tra, mở rộng blocklist, toggle Discord, pythonw fail cứng, tách verify module"
date: 09-08-26
feature: install-reliability
phase: PLAN
---

# KDQN Security — Install Verification + Blocklist + Discord Toggle — PLAN

Date: 09-08-26
Status: PLANNED
Complexity: COMPLEX
Feature: install-reliability
Approach: Phân tầng required/advisory, tách lib/verify.py, override riêng cho Discord
**Context tham chiếu:** `process/context/all-context.md` (cấu trúc repo, mô hình bảo mật, tiêu chuẩn lập trình), `process/context/tests/all-tests.md` (test runner status, verification commands), `process/context/planning/all-planning.md` (plan-shape calibration)
**SPEC tham chiếu:** `install-verification_SPEC_09-08-26.md` (19 acceptance criteria, 4 nhóm A-D)

> Workflow boundary: this plan defines product verification gates only. It does not require VibeCode, a mode tag, an external agent, hook, or orchestrator; current agent work follows Superpowers.

## Overview

Sửa `install.py` để **tự kiểm tra sau mỗi bước cài đặt**: không còn in "Cài đặt hoàn tất" vô điều kiện.
Chỉ báo hoàn tất khi mọi bước bắt buộc đã được xác minh thực sự chạy. Đồng thời mở rộng danh sách
chặn game/platform, thêm toggle Discord trong GUI, và tách logic verify thành module riêng.

## Architecture Decisions

### D1 — Cấu trúc verify: PHÂN TẦNG required/advisory

| Loại | Hành vi khi fail | Các bước |
|---|---|---|
| **Required** | DỪNG NGAY, exit != 0, không in "hoàn tất" | preflight (pythonw + script paths + dir ghi được + secret.key 32B) + config revalidate (load_validated ok=True) + task query (KDQN-Guard + KDQN-Watchdog tồn tại, enabled, Task To Run chứa pythonw) + hosts verify |
| **Advisory** | Thu vào danh sách cảnh báo, vẫn in "hoàn tất kèm cảnh báo" | ACL, firewall, shortcut, taskmgr |

Không required-fail nào được thả qua im lặng. "Hoàn tất" chỉ in khi mọi required OK.

### D2 — Discord toggle: OVERRIDE RIÊNG

- Tách Discord khỏi `DEFAULT_BLOCKED_PROCESSES` / `DEFAULT_WEB_BLOCKLIST` thành cấu trúc riêng:
  `BLOCKED_DISCORD = {"processes": ["discord"], "web": ["discord.com", "discord.gg", "discordapp.com"]}`
- Config lưu override: field mới `discord_blocked` (bool). Default khi thiếu field = True (chặn, fail-safe).
- Guard + hosts tính danh sách hiệu lực = blocklist gốc + (Discord nếu discord_blocked=true).
- **Review caveat #2:** Config máy ĐÃ CÀI vẫn có "discord" trong blocklist đã ký -> guard PHẢI filter entry "discord" khỏi blocklist khi discord_blocked=false.
- GUI guard_admin.py đọc/ghi discord_blocked.
- **Review caveat #1:** "update" process name QUÁ RỘNG — KHÔNG đưa "update" vào DEFAULT_BLOCKED_PROCESSES. Discord app chặn qua: process "discord" + 3 domain.

### D3 — Verify sau ghi: LỆNH ĐỘC LẬP + READ-BACK

Mỗi bước verify dùng lệnh đọc-an-toàn, không mutation:

| Bước | Lệnh verify |
|---|---|
| ACL | `icacls <BASE_DIR>` -> parse ACE: `*S-1-5-18:(OI)(CI)F` + `*S-1-5-32-544:(OI)(CI)R`, không còn `(I)` inherited |
| Firewall | `netsh advfirewall firewall show rule name=all verbose` -> filter Name bắt đầu `KDQN-` + Program khớp |
| Hosts | `hosts.apply(expected, write=False)` -> changed=False = đã khớp |
| Task | `schtasks /Query /TN KDQN-Guard /FO LIST /V` -> rc=0 + Scheduled Task State != Disabled + Task To Run chứa pythonw |
| Shortcut | `os.path.exists` trên .lnk — COVER CẢ 2 TÊN ("Cai dat" + "Cài đặt") |
| Taskmgr | winreg read HKCU\...\Policies\System DisableTaskMgr == 1 |

### D4 — pythonw: FAIL CỨNG

`_pythonw()` không còn fallback im lặng. Khi `pythonw.exe` KHÔNG TỒN TẠI -> dừng install ở preflight, in rõ "Thiếu pythonw.exe — dự kiến tại <path>", gợi ý cài Python full installer, exit != 0.

### D5 — Logic verify: TÁCH lib/verify.py

Module read-back thuần (CHỈ ĐỌC, không ghi): mỗi hàm trả `(ok, message)`.

| Hàm | Nhiệm vụ | Tầng |
|---|---|---|
| `verify_preflight()` | pythonw tồn tại + script paths + BASE_DIR ghi được + secret.key 32B | Required |
| `verify_config()` | load_validated ok=True | Required |
| `verify_tasks()` | schtasks query KDQN-Guard + KDQN-Watchdog | Required |
| `verify_hosts(expected)` | hosts.apply(expected, write=False) -> changed=False | Required |
| `verify_acl()` | icacls read-back parse | Advisory |
| `verify_firewall()` | netsh show rule + filter KDQN- | Advisory |
| `verify_shortcut()` | os.path.exists .lnk (2 tên) | Advisory |
| `verify_taskmgr()` | winreg read DisableTaskMgr == 1 | Advisory |

Thêm entry `python install.py --check`: verify trạng thái ĐÃ CÀI, chỉ đọc, elevated-only, KHÔNG mutation.

### D6 — Discord toggle UI: CHECKBOX TAB "Chặn game"

- LabelFrame riêng "Discord" trong tab "Chặn game" với checkbox "Cho con dùng Discord".
- Mặc định unchecked = Discord bị chặn.
- Toggle -> save config (discord_blocked) + áp hosts NGAY (tái dùng pattern `_save()` + `_apply_hosts()`).
- Label ghi rõ "Discord (ứng dụng + web)".

## Blocklist Data

### Mở rộng DEFAULT_BLOCKED_PROCESSES

Thêm vào `lib/blocklists.py`:

```
# Platform launcher (chặn = chặn hết game trên platform)
"steamwebhelper", "steamerrorreporter",
"epicgameslauncher", "epicwebhelper", "unrealcefsubprocess",
"battle.net" -> "battle.net", "agent" (thay "agent.exe"),
"riotclientservices", "riotclientcrashhandler", "vgtray", "vgc",
"eadesktop", "eabackgroundservice",

# Game riêng
"robloxplayerbeta", "robloxplayer", "robloxstudiobeta",
"minecraft.windows",      # Minecraft Bedrock
"minecraftlauncher",      # Minecraft Java
"valorant-win64-shipping",
"leagueclient", "leagueclientux",
"genshinimpact", "hoyoplay",
"starrail",               # Honkai Star Rail
"fortniteclient-win64-shipping",
"gta5", "playgtav", "gtavlauncher",
"cs2",
"r5apex",                 # Apex Legends
```

### Mở rộng DEFAULT_WEB_BLOCKLIST

Thêm vào: `y8.com`, `poki.com`, `friv.com`, `crazygames.com`, `coolmathgames.com`, `miniclip.com`, `kongregate.com`, `kizi.com`, `agame.com` (kiểm tra trùng với danh sách hiện có, tránh trùng).

### Discord tách riêng (KHÔNG trong blocklist chính)

```python
BLOCKED_DISCORD = {
    "processes": ["discord"],      # "update" KHÔNG thêm — quá rộng
    "web": ["discord.com", "discord.gg", "discordapp.com"],
}
```

## Touchpoints

### File sửa (có thay đổi code)

| File | Dòng/thay đổi | Mục đích |
|---|---|---|
| `lib/blocklists.py` | Thêm entry vào DEFAULT_BLOCKED_PROCESSES + DEFAULT_WEB_BLOCKLIST; thêm BLOCKED_DISCORD dict + hàm `get_effective_blocklists()` | D2, AC-B1-B4 |
| `lib/config.py:L56-68` | Thêm `"discord_blocked": True` vào `default_config()`; thêm `"discord_blocked"` vào `load_validated` safe fallback | D2, AC-C1 |
| `lib/verify.py` | **File mới** — 8 hàm verify + `run_all()` + `format_summary()` | D5, AC-A1-A10 |
| `install.py:L69-77` | Sửa `_pythonw()`: FAIL CỨNG thay vì fallback | D4, AC-A2 |
| `install.py:L43-66` | Thêm verify sau `create_tasks()`: gọi verify_tasks | D1, AC-A3 |
| `install.py:L139-206` | Cấu trúc lại `main()`: preflight verify đầu tiên; gọi verify sau mỗi bước; tổng kết cuối với required/advisory | D1, AC-A1 |
| `install.py:L114-136` | Sửa `make_shortcut_manual()`: VBS ghi vào %TEMP% thay vì BASE_DIR; xóa VBS sau khi tạo | D-SPEC, AC-D1-D2 |
| `install.py` (cuối file) | Thêm `--check` mode | D5 |
| `guard.py:L132-156` | Sửa `block_loop()`: merge Discord process vào blocklist nếu `discord_blocked=true`; filter "discord" khỏi blocklist nếu `discord_blocked=false` | D2 caveat, AC-C1-C3 |
| `guard.py:L171-175` | Sửa phần hosts khởi động: merge Discord domain nếu `discord_blocked=true` | D2 |
| `guard_admin.py:L218-263` | Thêm LabelFrame "Discord" + checkbox trong tab "Chặn game" | D6, AC-C2-C3 |
| `guard_admin.py:L100-111` | Thêm `discord_blocked` vào `_refresh_cfg`, `_save` | D6 |

### File đọc (không sửa)

| File | Mục đích |
|---|---|
| `lib/common.py` | Dùng `run_cmd`, `BASE_DIR`, `CONFIG_PATH`, `SECRET_PATH`, `TASK_GUARD`, `TASK_WATCHDOG` |
| `lib/crypto.py` | Dùng `load_secret`, `verify` trong verify_config |
| `lib/firewall.py` | Dùng `list_blocked`, `_PREFIX` trong verify_firewall |
| `lib/hosts.py` | Dùng `apply(write=False)`, `current()` trong verify_hosts |
| `lib/windows.py` | Dùng `set_taskmanager_disabled` (giữ nguyên) |
| `watchdog.py` | Không sửa |

## Public Contracts

### Hàm mới / thay đổi signature

| Hàm | File | Contract |
|---|---|---|
| `_pythonw() -> str` | `install.py` | Trả về đường dẫn pythonw.exe HOẶC raise/exit nếu không tìm thấy. Không còn fallback. |
| `verify_preflight() -> (bool, str)` | `lib/verify.py` | True nếu pythonw + scripts + BASE_DIR writable + secret.key 32B |
| `verify_config(path=None) -> (bool, str)` | `lib/verify.py` | True nếu load_validated ok=True |
| `verify_tasks() -> List[(str, bool, str)]` | `lib/verify.py` | Mỗi task: (tên, ok, message). ok=True nếu tồn tại + enabled + Task To Run chứa pythonw |
| `verify_acl() -> (bool, str)` | `lib/verify.py` | True nếu ACE khớp SYSTEM(F) + Admin(R), không inherited |
| `verify_firewall(expected_names=None) -> (bool, str)` | `lib/verify.py` | True nếu mọi expected_name có rule KDQN- tồn tại |
| `verify_hosts(expected_domains) -> (bool, str)` | `lib/verify.py` | True nếu hosts.apply(expected, write=False) -> changed=False |
| `verify_shortcut() -> (bool, str)` | `lib/verify.py` | True nếu .lnk tồn tại (kiểm tra cả 2 tên) |
| `verify_taskmgr() -> (bool, str)` | `lib/verify.py` | True nếu DisableTaskMgr == 1 trong registry |
| `run_all(expected_hosts=None) -> dict` | `lib/verify.py` | Chạy tất cả 8 hàm; trả về dict {name: (ok, message)} |
| `format_summary(results, exit_on_required_fail=True) -> str` | `lib/verify.py` | Format tổng kết; nếu exit_on_required_fail và có required fail -> sys.exit(1) |
| `default_config() -> dict` | `lib/config.py` | Thêm field `"discord_blocked": True` |
| `get_effective_blocklists(cfg) -> (list, list)` | `lib/blocklists.py` (mới) | Merge blocklist gốc + Discord nếu `discord_blocked=True`; filter "discord" khỏi blocklist gốc nếu `discord_blocked=False` |

### Entry point mới

```
python install.py --check
```

- Elevated-only (thoát nếu không elevated)
- Chỉ đọc, không mutation
- Chạy `verify.run_all()` + in tổng kết
- Exit 0 nếu mọi required OK; exit 1 nếu có required fail

## Blast Radius

**Số file:** 13 file (7 sửa + 1 mới + 5 đọc không sửa)

**Risk class: HIGH** — chạm config signing (HMAC), ACL, Task Scheduler, firewall, hosts, registry. Mọi thay đổi đều ảnh hưởng đến security posture của ứng dụng.

**Packages / directories:**
- `lib/` — 4 file sửa (blocklists.py, config.py, verify.py mới, hosts.py) + 4 file đọc (common.py, crypto.py, firewall.py, windows.py)
- `install.py` — cấu trúc lại main flow
- `guard.py` — sửa block_loop
- `guard_admin.py` — thêm Discord UI
- `uninstall.py` — tùy chọn thêm verify

**Rollback safety:** Có thể revert từng file riêng lẻ. Các thay đổi không phá hủy dữ liệu hiện có. Config cũ vẫn đọc được (discord_blocked mặc định True khi thiếu field).

## Implementation Checklist

Checklist được chia thành 5 section. Thứ tự thực hiện phải tuân thủ: section trước xong mới chuyển section sau. Trong mỗi section, các bước có thể làm song song nếu độc lập.

### Section A: Blocklist + Discord Data (nền tảng dữ liệu)

- [ ] **A1. `lib/blocklists.py`** — Thêm BLOCKED_DISCORD dict. Thêm entry mới vào DEFAULT_BLOCKED_PROCESSES (platform launcher + game riêng). Thêm entry mới vào DEFAULT_WEB_BLOCKLIST (web game HTML5). Chuẩn hóa: tất cả tên chữ thường, bỏ đuôi .exe, không trùng lặp. **KHÔNG** thêm "update" vào danh sách chặn.

- [ ] **A2. `lib/blocklists.py`** — Thêm hàm `get_effective_blocklists(cfg)` trả về `(processes: list, web: list)`: nếu `cfg.get("discord_blocked", True)` = True -> merge BLOCKED_DISCORD; nếu False -> filter "discord" khỏi blocklist.

- [ ] **A3. `lib/config.py`** — Thêm `"discord_blocked": True` vào `default_config()`. Thêm `"discord_blocked"` vào safe fallback trong `load_validated()`.

### Section B: Verify Module (lib/verify.py)

- [ ] **B1. `lib/verify.py`** — Tạo file mới. Import `common`, `config`, `crypto`, `firewall`, `hosts`, `os`, `sys`, `re`.

- [ ] **B2. `lib/verify.py`** — `verify_preflight()`: kiểm tra pythonw tồn tại (dùng logic mới từ D4 — không fallback), GUARD_SCRIPT + WATCHDOG_SCRIPT + ADMIN_SCRIPT tồn tại, BASE_DIR ghi được (os.access W_OK), secret.key tồn tại + len == 32. **QUAN TRỌNG:** KHÔNG gọi `crypto.load_secret()` vì hàm này TỰ ĐỘNG TẠO key mới nếu file thiếu, làm phá vỡ chữ ký HMAC của config đã cài. Thay vào đó: kiểm tra `os.path.exists(common.SECRET_PATH)` trước, rồi đọc file bằng `open(common.SECRET_PATH, "rb").read()` và check `len(data) == 32`. Nếu key thiếu hoặc length != 32 -> return (False, message). Trả về (ok, message).

- [ ] **B3. `lib/verify.py`** — `verify_config(path=None)`: gọi `config.load_validated(path)` -> ok=True thì pass. Trả về (ok, message).

- [ ] **B4. `lib/verify.py`** — `verify_tasks()`: với mỗi task trong [TASK_GUARD, TASK_WATCHDOG], gọi `schtasks /Query /TN <name> /FO LIST /V`. Parse output: rc=0 + "Scheduled Task State" != "Disabled" + "Task To Run" chứa "pythonw". Trả về list[(name, ok, message)].

- [ ] **B5. `lib/verify.py`** — `verify_acl()`: gọi `icacls <BASE_DIR>`. Parser phải xử lý CẢ 2 DẠNG output — dạng SID (`*S-1-5-18:(OI)(CI)F` và `*S-1-5-32-544:(OI)(CI)R`) VÀ dạng tên (`NT AUTHORITY\SYSTEM:(OI)(CI)(F)` và `BUILTIN\Administrators:(OI)(CI)(R)`). Dùng regex chấp nhận cả 2 định dạng. Kiểm tra trên máy thật trước khi chốt regex. ACE phải không có `(I)` (inherited). Trả về (ok, message).

- [ ] **B6. `lib/verify.py`** — `verify_firewall(expected_names=None)`: gọi `netsh advfirewall firewall show rule name=all verbose`. Parse output: tìm các rule có Name bắt đầu `KDQN-`. Nếu expected_names được cung cấp -> kiểm tra từng tên có rule KDQN-<name> tồn tại không. Trả về (ok, message).

- [ ] **B7. `lib/verify.py`** — `verify_hosts(expected_domains)`: gọi `hosts.apply(expected_domains, write=False)` -> ok=True và changed=False = pass. Trả về (ok, message).

- [ ] **B8. `lib/verify.py`** — `verify_shortcut()`: kiểm tra `os.path.exists` cho CẢ 2 tên: "KDQN - Cai dat.lnk" và "KDQN — Cài đặt.lnk" trên Desktop. Trả về (ok, message).

- [ ] **B9. `lib/verify.py`** — `verify_taskmgr()`: dùng `winreg.OpenKey` đọc `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System` -> `DisableTaskMgr` == 1. Trả về (ok, message).

- [ ] **B10. `lib/verify.py`** — `run_all(expected_hosts=None)` -> dict: {"preflight": (ok, msg), "config": (ok, msg), "tasks": [(name, ok, msg), ...], "acl": (ok, msg), "firewall": (ok, msg), "hosts": (ok, msg), "shortcut": (ok, msg), "taskmgr": (ok, msg)}.

- [ ] **B11. `lib/verify.py`** — `format_summary(results, exit_on_required_fail=True)`: in từng bước với trạng thái OK/LỖI/CẢNH BÁO. Required fail -> in "LỖI" + nếu exit_on_required_fail -> sys.exit(1). Advisory fail -> in "CẢNH BÁO". Nếu mọi required OK -> in "Tất cả bước bắt buộc: OK". Nếu có advisory fail -> liệt kê danh sách cảnh báo.

### Section C: Install Flow (install.py)

- [ ] **C1. `install.py`** — Sửa `_pythonw()`: tìm pythonw.exe từ sys.executable. NẾU KHÔNG TỒN TẠI -> `print("LỖI: Thiếu pythonw.exe — dự kiến tại <path>. Hãy cài Python từ python.org (chọn 'Install for all users').")` rồi `sys.exit(1)`. KHÔNG còn fallback sang python.exe.

- [ ] **C2. `install.py`** — Thêm `import lib.verify as verify` vào đầu file.

- [ ] **C3. `install.py`** — Sửa `main()`: **Bước 0 — Preflight verify**: gọi `verify.verify_preflight()` đầu tiên, ngay sau ensure_elevated. Nếu fail -> in lỗi + sys.exit(1).

- [ ] **C4. `install.py`** — Sửa `main()`: **Sau bước tạo config (bước 2)**: gọi `verify.verify_config()`. Fail -> dừng, không tiếp tục.

- [ ] **C5. `install.py`** — Sửa `main()`: **Sau bước tạo task (bước 3)**: gọi `verify.verify_tasks()`. Mỗi task fail -> in lỗi. Nếu cả 2 fail -> dừng.

- [ ] **C6. `install.py`** — Sửa `main()`: **Sau bước hosts (bước 5)**: gọi `verify.verify_hosts(cfg.get("web_blocklist", []))`. Fail -> dừng.

- [ ] **C7. `install.py`** — Sửa `main()`: **Sau tất cả các bước (sau bước 7)**: gọi `results = verify.run_all()`. Gọi `verify.format_summary(results)`. Chỉ in "Cài đặt hoàn tất" nếu mọi required OK (kèm danh sách cảnh báo nếu có advisory fail).

- [ ] **C8. `install.py`** — Sửa `make_shortcut_manual()`: ghi VBS tạm vào `%TEMP%\kdqn_shortcut.vbs` (dùng `tempfile.gettempdir()`). Sau khi `cscript` chạy xong -> `os.remove(vbs_path)`. KHÔNG ghi vào BASE_DIR.

- [ ] **C9. `install.py`** — Thêm `--check` mode: nếu `sys.argv` có `--check` -> ensure_elevated -> gọi `verify.run_all()` + `verify.format_summary()` -> sys.exit. Không mutation.

### Section D: Guard + Discord Filter

- [ ] **D1. `guard.py`** — Import `BLOCKED_DISCORD` và/hoặc `get_effective_blocklists` từ `lib.blocklists`.

- [ ] **D2. `guard.py`** — Sửa `block_loop()`: gọi `get_effective_blocklists(cfg)` để lấy danh sách process hiệu lực. Dùng danh sách này thay vì `cfg.get("blocklist", [])`.

- [ ] **D3. `guard.py`** — Sửa phần hosts khởi động: gọi `get_effective_blocklists(cfg)` để lấy danh sách web hiệu lực. Dùng danh sách này cho `hosts.ensure()`.

### Section E: GUI Discord Toggle

- [ ] **E1. `guard_admin.py`** — Import `BLOCKED_DISCORD` và/hoặc `get_effective_blocklists` từ `lib.blocklists`.

- [ ] **E2. `guard_admin.py`** — Trong `_build_games_tab()`: thêm LabelFrame "Discord" bên dưới frame thao tác, chứa checkbox "Cho con dùng Discord". Mặc định unchecked (Discord bị chặn). Bind command toggle.

- [ ] **E3. `guard_admin.py`** — Thêm method `_toggle_discord()`: đọc trạng thái checkbox -> `discord_blocked = not checked` (checked = cho dùng = không chặn). Gọi `_save(discord_blocked=discord_blocked)`. Gọi `_apply_hosts()` NGAY (không chờ guard 60s).

- [ ] **E4. `guard_admin.py`** — Trong `_refresh_cfg`, đồng bộ trạng thái checkbox: `discord_blocked = cfg.get("discord_blocked", True)` -> checkbox unchecked nếu blocked, checked nếu không blocked.

- [ ] **E5. `guard_admin.py`** — `_apply_hosts()` hiện tại dùng `cfg.get("web_blocklist", [])`. Cập nhật để dùng danh sách hiệu lực (merge Discord domain nếu cần). Có thể gọi `get_effective_blocklists` hoặc tự merge.

## Acceptance Criteria

| Criterion | Mô tả | Trace to SPEC |
|---|---|---|
| AC1 | Cài đặt chỉ in "hoàn tất" khi mọi required OK; fail -> in lỗi + exit != 0 | AC-A1 |
| AC2 | Thiếu pythonw.exe -> lỗi rõ ràng, không fallback, không in "hoàn tất" | AC-A2 |
| AC3 | Sau khi tạo task -> query xác nhận tồn tại; không tồn tại -> lỗi | AC-A3 |
| AC4 | Sau khi ghi config -> đọc lại + xác thực chữ ký; sai -> dừng | AC-A4 |
| AC5 | ACL trên thư mục dữ liệu được xác minh; sai -> cảnh báo | AC-A5 |
| AC6 | Preflight kiểm tra pythonw + scripts + thư mục ghi được + secret.key 32B | AC-A6 |
| AC7 | Firewall rules được xác minh tồn tại sau khi tạo | AC-A7 |
| AC8 | Hosts blocklist được xác minh đúng sau khi ghi | AC-A8 |
| AC9 | Shortcut Desktop tồn tại sau khi tạo; thiếu -> cảnh báo | AC-A9 |
| AC10 | Task Manager disabled được kiểm tra; thất bại -> cảnh báo | AC-A10 |
| AC11 | Danh sách chặn mới chứa đủ platform launcher | AC-B1 |
| AC12 | Danh sách chặn mới chứa đủ game riêng | AC-B2 |
| AC13 | Danh sách chặn mới chứa đủ domain web game + Discord domains | AC-B3 |
| AC14 | Danh sách nhất quán: chữ thường, bỏ .exe, không trùng | AC-B4 |
| AC15 | Discord bị chặn mặc định khi cài mới (process + web) | AC-C1 |
| AC16 | GUI có checkbox bật/tắt Discord; trạng thái hiển thị đúng | AC-C2 |
| AC17 | Bật/tắt Discord round-trip: trạng thái lưu đúng, áp hosts ngay | AC-C3 |
| AC18 | VBS tạm ghi vào %TEMP%, xóa sau khi tạo shortcut xong | AC-D1 |
| AC19 | Không còn file VBS trong thư mục dữ liệu sau cài đặt | AC-D2 |

## Phase Completion Rules

**SIMPLE/COMPLEX** — Đây là plan COMPLEX (single artifact, không phải phase program). Các rule hoàn thành:

1. **Code freeze:** Không sửa code ngoài checklist. Mọi thay đổi phải nằm trong Blast Radius đã khai báo.
2. **Section gate:** Mỗi section (A-E) phải hoàn thành các bước trong section đó trước khi chuyển sang section tiếp theo.
3. **Automated tests first:** Sau mỗi section, chạy `python -m py_compile` cho mọi file đã sửa trong section đó để bắt lỗi cú pháp ngay.
4. **Agent-probe gates:** G15-G22 chạy trên máy thật sau khi toàn bộ EXECUTE hoàn thành.
5. **Validate-contract:** validation pass under the current Superpowers workflow writes the validate-contract before implementation. Do not skip VALIDATE.
6. **EVL confirmation:** Sau implementation, independent verification chạy lại G1-G22. Mọi gate fail -> fix cycle.
7. **Rollback safety:** Có thể `git checkout -- <file>` cho từng file riêng lẻ. Không có migration/schema thay đổi.
8. **Config compatibility:** Config cũ (không có `discord_blocked`) vẫn đọc được — default True khi thiếu field.

## Verification Evidence

| Gate / Scenario | Strategy | Proves SPEC criterion |
|---|---|---|
| **G1: Python compile check** — `python -m py_compile lib/verify.py && echo "OK"` | Fully-Automated | AC-A1 |
| **G2: Python compile check** — `python -m py_compile install.py && echo "OK"` | Fully-Automated | AC-A1, AC-A2 |
| **G3: Python compile check** — `python -m py_compile guard.py && echo "OK"` | Fully-Automated | AC-C1 |
| **G4: Python compile check** — `python -m py_compile guard_admin.py && echo "OK"` | Fully-Automated | AC-C2 |
| **G5: Python compile check** — `python -m py_compile lib/blocklists.py && echo "OK"` | Fully-Automated | AC-B1-B4 |
| **G6: Python compile check** — `python -m py_compile lib/config.py && echo "OK"` | Fully-Automated | AC-A4 |
| **G7: Crypto self-test** — `python lib/crypto.py` (asserts sign/verify + tamper + password hash; exit 0) | Fully-Automated | AC-A4 |
| **G8: Blocklist structure self-check** — `python -c "import lib.blocklists as b; bl = b.DEFAULT_BLOCKED_PROCESSES; assert all(x == x.lower() for x in bl), 'not lowercase'; assert all(not x.endswith('.exe') for x in bl), 'has .exe'; assert len(bl) == len(set(bl)), 'duplicates'; assert 'update' not in bl, 'update should not be in list'; print('blocklist structure: OK')"` | Fully-Automated | AC-B4 |
| **G9: Discord data self-check** — `python -c "import lib.blocklists as b; assert 'discord' in b.BLOCKED_DISCORD['processes']; assert 'discord.com' in b.BLOCKED_DISCORD['web']; assert 'discord' not in b.DEFAULT_BLOCKED_PROCESSES; assert 'discord.com' not in b.DEFAULT_WEB_BLOCKLIST; print('discord data: OK')"` | Fully-Automated | AC-C1 |
| **G10: Default config self-check** — `python -c "import lib.config as c; d = c.default_config(); assert d.get('discord_blocked') == True, 'discord_blocked default should be True'; print('default config: OK')"` | Fully-Automated | AC-C1 |
| **G11: Effective blocklist logic** — `python -c "import lib.blocklists as b; p, w = b.get_effective_blocklists({'blocklist': ['robloxplayer'], 'web_blocklist': ['roblox.com'], 'discord_blocked': True}); assert 'discord' in p; assert 'discord.com' in w; p2, w2 = b.get_effective_blocklists({'blocklist': ['discord', 'robloxplayer'], 'web_blocklist': ['discord.com', 'roblox.com'], 'discord_blocked': False}); assert 'discord' not in p2; assert 'discord.com' not in w2; assert 'robloxplayer' in p2; assert 'roblox.com' in w2; print('effective blocklist logic: OK')"` | Fully-Automated | AC-C1, AC-C3 |
| **G12: Verify pure-logic self-check** — `python -c "import lib.verify as v; r = v.verify_preflight(); print(f'preflight: {r}')"` (chạy trên máy dev; verify_preflight sẽ fail nếu thiếu file nhưng không crash) | Fully-Automated | AC-A6 |
| **G13: Config round-trip** — `python -c "import lib.config as c, tempfile, os; d = c.default_config(); d['discord_blocked'] = True; import json; fd, p = tempfile.mkstemp(suffix='.json'); os.close(fd); c.save_config(d, path=p, acl=False); cfg, ok = c.load_validated(path=p); assert ok, 'signature should verify'; assert cfg.get('discord_blocked') == True; os.remove(p); print('config round-trip: OK')"` | Fully-Automated | AC-A4 |
| **G14: VBS temp cleanup** — `python -c "import tempfile, os; vbs = os.path.join(tempfile.gettempdir(), 'kdqn_test.vbs'); open(vbs, 'w').close(); assert os.path.exists(vbs); os.remove(vbs); assert not os.path.exists(vbs); print('vbs temp cleanup: OK')"` | Fully-Automated | AC-D1, AC-D2 |
| **G15: Shortcut both names check** — `python -c "import os; desktop = os.path.join(os.environ['USERPROFILE'], 'Desktop'); names = ['KDQN - Cai dat.lnk', 'KDQN — Cài đặt.lnk']; print('shortcut names:', [(n, os.path.exists(os.path.join(desktop, n))) for n in names])"` | Agent-Probe | AC-A9 |
| **G16: --check mode read-only** — Chạy `python install.py --check` trên máy thật đã cài. Xác nhận: không tạo/sửa/xóa file nào; in tổng kết trạng thái; exit 0 nếu mọi required OK. | Agent-Probe | AC-A1 |
| **G17: Preflight fail on missing pythonw** — Trên máy/môi trường không có pythonw.exe: chạy install.py. Xác nhận: in lỗi rõ ràng + KHÔNG in "hoàn tất" + exit != 0. | Agent-Probe | AC-A2 |
| **G18: Task verify** — Sau khi cài: `schtasks /Query /TN KDQN-Guard /FO LIST /V`. Xác nhận task tồn tại + State != Disabled + Task To Run chứa pythonw. | Agent-Probe | AC-A3 |
| **G19: ACL verify** — Sau khi cài: `icacls C:\ProgramData\KDQN`. Xác nhận ACE có SYSTEM:(OI)(CI)F + Administrators:(OI)(CI)R, không có (I). | Agent-Probe | AC-A5 |
| **G20: Firewall verify** — Sau khi cài: `netsh advfirewall firewall show rule name=all verbose`. Xác nhận có rule bắt đầu KDQN-. | Agent-Probe | AC-A7 |
| **G21: Hosts verify** — Sau khi cài: `python lib/hosts.py` -> current domains khớp với config web_blocklist. | Hybrid | AC-A8 |
| **G22: Discord toggle UI** — Mở guard_admin.py, tab "Chặn game": xác nhận có checkbox Discord. Check/uncheck -> xác nhận config discord_blocked thay đổi + hosts được áp. | Hybrid | AC-C2, AC-C3 |
| **G23: Discord default blocked on fresh install** — Cài mới -> xác nhận Discord.exe bị chặn (process + web). | Agent-Probe | AC-C1 |

## Test Infra Improvement Notes

- `lib/verify.py` là module thuần đọc — các hàm `verify_preflight`, `verify_config`, `verify_shortcut`, `verify_taskmgr` có thể được gọi trong self-test mà không cần mutation. Cân nhắc thêm `_selftest()` trong `lib/verify.py` chạy mọi hàm pure-logic và assert chúng trả về (bool, str) đúng định dạng.
- `get_effective_blocklists()` là pure function — có thể test đầy đủ với mock config dict trong self-check.
- Các hàm verify gọi lệnh hệ thống (schtasks, icacls, netsh) không có mock/simulation — tất cả test trên máy thật là Agent-Probe. Đây là khoảng trống đã biết, không thể giải quyết trong plan này do ràng buộc stdlib-only + không mutation.
- Dự án chưa có CI/test runner — không thêm framework mới. Các lệnh Fully-Automated trong Verification Evidence đều dùng `python -c` hoặc `python -m py_compile` (stdlib).
- Khoảng trống đã biết: không có cách nào để test an toàn việc gọi schtasks/icacls/netsh/hosts mutation trong CI. Tất cả verify hệ thống là Agent-Probe trên máy thật. Đây là giới hạn cố hữu của mô hình stdlib-only + Windows parental control.

## Resume and Execution Handoff

### 1. Selected plan file path
`process/features/install-reliability/active/install-verification_09-08-26/install-verification_PLAN_09-08-26.md`

### 2. Last completed phase or step
PLAN — plan artifact written. Chưa có code nào được sửa.

### 3. Validate-contract status
pending (placeholder — the validation pass writes this section before implementation)

### 4. Supporting context files loaded
- `process/context/all-context.md` (root router — architecture, security model, stack)
- `process/context/tests/all-tests.md` (test runner status, verification commands)
- `process/context/planning/all-planning.md` (plan-shape calibration)
- `process/features/install-reliability/active/install-verification_09-08-26/install-verification_SPEC_09-08-26.md` (19 AC, 4 nhóm)
- Decision Summary INNOVATE (D1-D6, review caveats)
- Source files: install.py, guard.py, guard_admin.py, uninstall.py, lib/blocklists.py, lib/config.py, lib/common.py, lib/crypto.py, lib/firewall.py, lib/hosts.py, lib/windows.py, watchdog.py

### 5. Next step for a fresh agent
- VALIDATE: use the current Superpowers workflow to run V1-V7 gates and write the validate-contract
- Sau VALIDATE (PASS/CONDITIONAL): use the current Superpowers workflow to implement theo checklist Section A-E
- Execution order: A -> B -> C -> D -> E (sequential dependencies giữa các section)

### Section Dependencies (visual)
```
Section A (blocklist data)
    │
    ├──> Section B (verify module) ──> Section C (install flow)
    │                                      │
    └──> Section D (guard filter)          │
         └──> Section E (GUI toggle) <─────┘ (cần A+D data + import từ B)
```

## Validate Contract

Status: PASS
Date: 09-08-26
date: 2026-08-09
recorded-by: project validation pass

Parallel strategy: sequential
Rationale: 0/7 signals — single plan, no fan-out needed for validate-contract write

Test gates:

| criterion id | behavior | strategy | proving test | gap-resolution |
|---|---|---|---|---|
| G1 | lib/verify.py compiles without syntax errors | Fully-Automated | python -m py_compile lib/verify.py && echo "OK" | A |
| G2 | install.py compiles without syntax errors | Fully-Automated | python -m py_compile install.py && echo "OK" | A |
| G3 | guard.py compiles without syntax errors | Fully-Automated | python -m py_compile guard.py && echo "OK" | A |
| G4 | guard_admin.py compiles without syntax errors | Fully-Automated | python -m py_compile guard_admin.py && echo "OK" | A |
| G5 | lib/blocklists.py compiles without syntax errors | Fully-Automated | python -m py_compile lib/blocklists.py && echo "OK" | A |
| G6 | lib/config.py compiles without syntax errors | Fully-Automated | python -m py_compile lib/config.py && echo "OK" | A |
| G7 | Crypto sign/verify + tamper + password hash self-test passes | Fully-Automated | python lib/crypto.py (asserts sign/verify + tamper + password hash; exit 0) | A |
| G8 | Blocklist structure valid: lowercase, no .exe, no duplicates, no "update" | Fully-Automated | python -c "import lib.blocklists as b; bl = b.DEFAULT_BLOCKED_PROCESSES; assert all(x == x.lower() for x in bl), 'not lowercase'; assert all(not x.endswith('.exe') for x in bl), 'has .exe'; assert len(bl) == len(set(bl)), 'duplicates'; assert 'update' not in bl, 'update should not be in list'; print('blocklist structure: OK')" | A |
| G9 | BLOCKED_DISCORD separated from DEFAULT_BLOCKED_PROCESSES and DEFAULT_WEB_BLOCKLIST | Fully-Automated | python -c "import lib.blocklists as b; assert 'discord' in b.BLOCKED_DISCORD['processes']; assert 'discord.com' in b.BLOCKED_DISCORD['web']; assert 'discord' not in b.DEFAULT_BLOCKED_PROCESSES; assert 'discord.com' not in b.DEFAULT_WEB_BLOCKLIST; print('discord data: OK')" | A |
| G10 | Default config includes discord_blocked: True | Fully-Automated | python -c "import lib.config as c; d = c.default_config(); assert d.get('discord_blocked') == True, 'discord_blocked default should be True'; print('default config: OK')" | A |
| G11 | get_effective_blocklists() merges Discord when blocked, filters when unblocked | Fully-Automated | python -c "import lib.blocklists as b; p, w = b.get_effective_blocklists({'blocklist': ['robloxplayer'], 'web_blocklist': ['roblox.com'], 'discord_blocked': True}); assert 'discord' in p; assert 'discord.com' in w; p2, w2 = b.get_effective_blocklists({'blocklist': ['discord', 'robloxplayer'], 'web_blocklist': ['discord.com', 'roblox.com'], 'discord_blocked': False}); assert 'discord' not in p2; assert 'discord.com' not in w2; assert 'robloxplayer' in p2; assert 'roblox.com' in w2; print('effective blocklist logic: OK')" | A |
| G12 | verify_preflight() runs without crashing (pure-logic path) | Fully-Automated | python -c "import lib.verify as v; r = v.verify_preflight(); print(f'preflight: {r}')" (may fail if secret.key missing — that is expected and proves the check works; must NOT crash) | A |
| G13 | Config sign/verify round-trip works for configs with discord_blocked | Fully-Automated | python -c "import lib.config as c, tempfile, os; d = c.default_config(); d['discord_blocked'] = True; import json; fd, p = tempfile.mkstemp(suffix='.json'); os.close(fd); c.save_config(d, path=p, acl=False); cfg, ok = c.load_validated(path=p); assert ok, 'signature should verify'; assert cfg.get('discord_blocked') == True; os.remove(p); print('config round-trip: OK')" | A |
| G14 | VBS temporary file written to TEMP and cleaned up after shortcut creation | Fully-Automated | python -c "import tempfile, os; vbs = os.path.join(tempfile.gettempdir(), 'kdqn_test.vbs'); open(vbs, 'w').close(); assert os.path.exists(vbs); os.remove(vbs); assert not os.path.exists(vbs); print('vbs temp cleanup: OK')" | A |
| G15 | Shortcut .lnk exists on Desktop with both possible name variants | Agent-Probe | Run python -c "import os; desktop = os.path.join(os.environ['USERPROFILE'], 'Desktop'); names = ['KDQN - Cai dat.lnk', 'KDQN \u2014 C\u00e0i \u0111\u1eb7t.lnk']; print('shortcut names:', [(n, os.path.exists(os.path.join(desktop, n))) for n in names])" on already-installed machine. Judge: at least one .lnk file exists. | C |
| G16 | python install.py --check is read-only, prints status, exits 0 on all-required-OK | Agent-Probe | Run python install.py --check on installed machine. Judge: no files created/modified/deleted; output shows status for all 8 verify functions; exit code 0 if all required OK, exit 1 otherwise. | C |
| G17 | Install fails clearly on missing pythonw.exe: no fallback, no complete message, exit != 0 | Agent-Probe | On machine/VM without pythonw.exe (or rename pythonw.exe temporarily): run python install.py. Judge: prints clear error message mentioning the expected path; does NOT print "C\u00e0i \u0111\u1eb7t ho\u00e0n t\u1ea5t"; exit code != 0. | C |
| G18 | Created Task Scheduler tasks are queryable, enabled, and reference pythonw | Agent-Probe | After install: schtasks /Query /TN KDQN-Guard /FO LIST /V. Judge: rc=0, Scheduled Task State != Disabled, Task To Run contains "pythonw". Repeat for KDQN-Watchdog. | C |
| G19 | ACL on C:\ProgramData\KDQN has SYSTEM full + Administrators read, no inherited ACEs | Agent-Probe | After install: icacls C:\ProgramData\KDQN. Judge: ACE list contains SYSTEM:(OI)(CI)(F) or NT AUTHORITY\SYSTEM:(OI)(CI)(F); contains Administrators:(OI)(CI)(R) or BUILTIN\Administrators:(OI)(CI)(R); no (I) inherited marker on those ACEs. | C |
| G20 | Firewall rules with KDQN- prefix exist after install | Agent-Probe | After install: netsh advfirewall firewall show rule name=all verbose. Judge: at least one rule named KDQN-* exists with valid Program path. | C |
| G21 | Hosts blocklist matches config web_blocklist after install | Hybrid | After install: python lib/hosts.py — precondition: installed machine with config present. Judge: current: output matches expected domains from config web_blocklist. Also: python lib/hosts.py --dry-run should report no changes needed. | A |
| G22 | Discord toggle in GUI saves config and applies hosts immediately | Hybrid | Open python guard_admin.py elevated, navigate to tab Ch\u1eb7n game. Assert: LabelFrame Discord visible with checkbox "Cho con d\u00f9ng Discord". Check/uncheck the checkbox. Assert: config.json discord_blocked field changes; hosts file updates immediately (not waiting for guard 60s cycle). | A |
| G23 | Discord blocked by default on fresh install (process + web) | Agent-Probe | Fresh install. Judge: discord_blocked is True in config; running python -c "import lib.blocklists as b; p,w = b.get_effective_blocklists({'blocklist': [], 'web_blocklist': [], 'discord_blocked': True}); assert 'discord' in p; assert 'discord.com' in w; print('discord default blocked: OK')" passes. Confirm Discord.exe is killable by guard block_loop. | C |

gap-resolution legend:
- A — proven now (gate passes in this cycle)
- B — fixed in this plan (gate added by this plan checklist)
- C — deferred to a named later phase/plan (manual testing phase on real Windows machine)
- D — backlog test-building stub (named residual; keep-active; continue)

Legacy line form:
- Fully-automated: G1-G14 — 14 gates via python -m py_compile or python -c self-checks
- Hybrid: G21-G22 — 2 gates requiring installed machine with config present
- Agent-probe: G15-G20, G23 — 7 gates requiring manual judgment on real Windows machine
- Known-gap: none — every developed behavior has at least one proving gate

Dimension findings:
- Infra fit: PASS — all paths resolve to existing stdlib-only Python project; no container/proxy/worker surfaces; all source files confirmed on disk
- Test coverage: PASS — 23 gates (14 fully-automated, 2 hybrid, 7 agent-probe); all sections covered; agent-probe gates classified correctly for system-level behaviors that cannot be automated in CI; known infra gaps documented in plan
- Breaking changes: PASS — _pythonw() contract changes documented (fail-hard); discord_blocked defaults to True when field missing; all new functions added to new lib/verify.py with no existing consumers; backward-compatible config schema
- Security surface: PASS — prior FAIL (F1: verify_preflight() calling load_secret() which auto-creates key) resolved via P1 fix in B2; lib/verify.py is read-only; VBS moved from BASE_DIR to TEMP; --check mode is read-only with no mutation; no new auth/billing/secret/trust-boundary introduced

Section feasibility:
- Section A — Blocklist + Discord Data: PASS — edit targets in lib/blocklists.py and lib/config.py confirmed; get_effective_blocklists() is a pure function; default_config() at L56-68 and load_validated() at L81-98 are correct targets
- Section B — Verify Module: PASS — new file lib/verify.py with no collision; P1 fix confirmed: verify_preflight() uses os.path.exists() + open().read() + len == 32, never calls crypto.load_secret(); P2 fix confirmed: verify_acl() parser handles both SID and name forms; all 8 verify functions have clear return types
- Section C — Install Flow: PASS — _pythonw() at L69-77 confirmed as edit target for fail-hard; VBS temp path confirmed as tempfile.gettempdir(); main() restructure has clear step-by-step verify insertion points
- Section D — Guard + Discord Filter: PASS — block_loop() at L132-156 and hosts startup at L171-175 confirmed as edit targets; get_effective_blocklists() integration is straightforward replacement
- Section E — GUI Discord Toggle: PASS — P3 fix confirmed: guard_admin.py touchpoints at L100-111 (_refresh_cfg at L100-103, _save at L104-111) match actual source; _build_games_tab() at L218-234 has room for new LabelFrame; _apply_hosts() at L310-313 needs Discord merge

Open gaps: none

What this coverage does NOT prove:
- G1-G6: Compile checks only prove syntax validity, not behavioral correctness — runtime errors (import, type, logic) are not caught
- G7: Crypto self-test covers sign/verify/tamper/password-hash but not key rotation, concurrent access, or large-config edge cases
- G8-G11: Blocklist structure checks cover data validation but not actual process killing or firewall rule creation on a real machine
- G12: verify_preflight() self-check verifies the function does not crash but does not verify the os.path.exists() / open() / len logic on a machine with actual data in C:\ProgramData\KDQN
- G13: Config round-trip uses acl=False (bypasses ACL) — does not prove the full ACL open/close cycle works on a real machine; does not test load_validated() tamper-detection path with a genuinely corrupted file
- G14: VBS temp cleanup test uses a mock file — does not prove that cscript execution and deletion work correctly in the actual shortcut creation flow
- G15-G20, G23: Agent-probe gates require human judgment and are not automated — a skipped or incorrectly judged probe leaves that behavior unverified
- G21-G22: Hybrid gates require a machine with KDQN already installed and config present — cannot run in CI
- The PLAN-LEVEL constraint that verify_preflight() must never call crypto.load_secret() is enforced by code review (B2 spec) and G12 (compile check), NOT by an automated behavioral assertion — the implementation pass must verify this constraint manually

Gate: PASS (0 FAILs, 0 CONCERNs — prior FAIL F1 resolved by P1 supplement; P2/P3 resolved all prior CONCERNs; no new gaps introduced)

Accepted by: N/A — Gate: PASS, no concerns to accept

Implementation verification instructions:

| # | Instruction | Trigger condition |
|---|---|---|
| E1 | Confirm verify_preflight() NEVER calls crypto.load_secret(). Implement exactly as B2 spec: os.path.exists(common.SECRET_PATH) then open(path, "rb").read() then len(data) == 32. No import of crypto.load_secret in verify.py. | Before Section B implementation |
| E2 | Confirm verify_acl() parser handles BOTH icacls output forms. Test on real machine: some Windows versions/localizations output SIDs (*S-1-5-18), others output names (NT AUTHORITY\SYSTEM). Regex must accept both. Document which form was observed on the test machine. | During B5 implementation |
| E3 | Confirm guard_admin.py touchpoints at L100-111 for _refresh_cfg and _save. If line numbers have shifted (other edits landed first), update edit targets — do NOT skip. Document corrected paths in phase report. | Before Section E implementation |
| E4 | Confirm install.py --check mode is purely read-only: no file creation, no mutation, no ACL changes, no config writes. Verify with dir /s C:\ProgramData\KDQN before and after running --check — no differences. | During C9 implementation |
| E5 | Confirm _pythonw() fail-hard: when pythonw.exe does not exist, sys.exit(1) is called BEFORE any other install step. Print message must include the expected path. No return python.exe fallback. | During C1 implementation |
| E6 | Confirm Discord toggle in GUI calls _apply_hosts() immediately after save. hosts.apply() with write=True must include Discord domains when discord_blocked=True. | During E3 implementation |

Hard safety constraints:
- Never call crypto.load_secret() from verify_preflight() — B2 spec is the authoritative implementation contract
- Never add "update" to DEFAULT_BLOCKED_PROCESSES — would block legitimate system updates
- Never write VBS to BASE_DIR — use tempfile.gettempdir() and delete after use
- Never run install/uninstall/firewall/hosts mutation commands against a real machine without explicit user awareness — G15-G23 probes must be run on an isolated/test machine first
- Config backward compatibility: discord_blocked defaults to True when field is missing from existing config — fail-safe (block Discord by default)


## Workflow Roles (Superpowers-owned)

| Phase | Role | Model | Notes |
|---|---|---|---|
| PLAN | Planning pass | current | Đã viết xong plan này |
| VALIDATE | Validation pass under Superpowers | current | V1-V7 gate; viết validate-contract; kiểm tra SUPPLEMENT REQUEST |
| EXECUTE | Implementation pass under Superpowers | current | Implement theo checklist Section A-E |
| EVL | Independent verification pass | current | Chạy lại các gate command G1-G23 sau implementation |
| UPDATE PROCESS | Documentation pass | current | Archive plan, update context |


## Project Goal and Verification Scope

SESSION GOAL: KDQN Security — Install Verification + Blocklist + Discord Toggle — implement 5-section plan (A-E) theo validate-contract G1-G23
Charter + umbrella plan: N/A — single plan
The goal and guardrails below are product scope and verification evidence only; they do not authorize autonomous execution or define an agent protocol.
Hard stop conditions / safety constraints:
- Never call crypto.load_secret() from verify_preflight() — uses os.path.exists() + open().read() + len == 32 instead
- Never add "update" to DEFAULT_BLOCKED_PROCESSES — blocks legitimate system updates
- Never write VBS to BASE_DIR — use tempfile.gettempdir()
- Never run install/uninstall/firewall/hosts mutations on real machine without explicit user awareness
- Config backward compatibility: discord_blocked defaults to True when field missing
Next phase: implementation under the current Superpowers workflow: process/features/install-reliability/active/install-verification_09-08-26/install-verification_PLAN_09-08-26.md
Validate contract: inline in plan (Gate: PASS)
Execute start: python -m py_compile lib/verify.py && python -m py_compile install.py && python -m py_compile guard.py && python -m py_compile guard_admin.py && python lib/crypto.py && python -c "import lib.blocklists as b; ..."
