---
name: plan:guard-on-demand
description: "KDQN Security — guard on-demand lifecycle, anti-kill, GUI protection, fix tamper loop, fix hosts ensure, protected app dir"
date: 10-08-26
feature: guard-lifecycle
phase: PLAN
---

# guard-on-demand_PLAN_10-08-26

**Date**: 10-08-26
**Status**: SUPERSEDED — core guard on-demand refactor, compute_enforcement, and watchdog removal implemented by `process/general-plans/completed/timeshield-release_11-08-26/timeshield-release_PLAN_11-08-26.md`
**Complexity**: COMPLEX
**Feature**: guard-lifecycle
**Context tham chiếu:** `process/context/all-context.md` (cấu trúc repo, mô hình bảo mật, tiêu chuẩn), `process/context/tests/all-tests.md` (test runner status, verification commands)

> Legacy/opt-in process record only. Any `vc-*`, RIPER-5, mode, or agent-handoff references below describe the retired workflow and are not runtime instructions; current agent work follows Superpowers.

## Supersede Note (12-08-26)

This plan was written on 10-08-26 for the Vietnamese-language KDQN Security codebase. The `timeshield-release_11-08-26` plan executed the core foundation this plan envisioned:

**Implemented:**
- Guard on-demand lifecycle (`compute_enforcement(cfg, ok, now)` pure function in `guard.py`) — RFC-001 core
- Anti-kill via elevated guard + Task Manager lock — RFC-001 core
- Watchdog removal (watchdog.py deleted, no task Scheduler dependency) — RFC-001
- `guard.py --selftest` with 7 assertion cases for `compute_enforcement` — RFC-001/004
- Hosts enforcement in guard's loop — RFC-004 partial

**NOT implemented (backlog candidates):**
- GUI auto-lock after 3 minutes idle (RFC-002, requirement B) — password challenge on Pause/Resume/Reset/Uninstall (RFC-002, requirement A)
- Protected app dir (`C:\ProgramData\KDQN-TimeShield\app`, ACL read-only) (RFC-003)
- Install forced-password enforcement (RFC-003)
- PID file for GUI-guard communication (RFC-001 detail)
- Separate `compute_policy` from tkinter overlay (RFC-001 detail — overlay is still coupled to guard process)
- `hosts.ensure()` write-back on change (RFC-004 — ensure() now uses `changed` flag and writes back)

Remaining items should be scoped as follow-up feature plans in a new `guard-hardening` or similar feature folder. This plan is archived as SUPERSEDED with the note that the timeshield-release plan code is the canonical starting point.

## Overview

Refactor lõi KDQN sang mô hình **guard on-demand**: guard chỉ chạy khi có phiên (bố bấm "Bắt đầu"), hết giờ → khóa đúng 1 lần → guard tự thoát. Bỏ watchdog + Task Scheduler. Bảo vệ GUI thật sự (bắt buộc mật khẩu, tự khóa khi không dùng, hỏi mật khẩu khi bấm nút nhạy cảm). Vá các bug đã xác định (tamper loop, `hosts.ensure()` no-op, đóng overlay giết guard).

## Context and Goals

**Vấn đề:** guard chạy vĩnh viễn (task At-Logon + watchdog), lock-once lưu trong RAM (`_last` dict), nhánh tamper khóa mỗi 2s → loop khóa, phải vào Safe Mode để gỡ. GUI chỉ bảo vệ "cửa vào" (login), nút trong GUI không hỏi mật khẩu, mật khẩu để trống được phép.

**Mục tiêu (đã chốt với user):**
1. Guard on-demand: GUI "Bắt đầu" spawn guard; hết giờ → khóa 1 lần → guard thoát. Không watchdog, không task Scheduler.
2. Con không tắt được guard trong phiên (elevated + khóa Task Manager).
3. GUI bảo vệ: bắt buộc mật khẩu khi cài + tự khóa sau 3 phút không thao tác (B) + hỏi mật khẩu cho Pause/Resume/Reset/Uninstall (A).
4. Chống sửa code: chạy từ `C:\ProgramData\KDQN\app` (ACL chỉ đọc cho Admins).
5. Sửa bug: tamper → khóa 1 lần rồi thoát (hết loop), `hosts.ensure()` no-op, đóng overlay không giết guard.
6. **Chấp nhận:** con run-as-admin (UAC Yes) là thoát toàn bộ — giới hạn cố hữu mô hình admin chung.

## Phase Completion Rules

A phase is NOT complete until:
1. **Integration Test** — Works with other system pieces
2. **Manual Test** — User can perform the action
3. **Data Verification** — Database/state changes confirmed
4. **Error Handling** — Failure cases handled gracefully
5. **User Confirmation** — User says "it works"

Status meanings:
- ⏳ PLANNED — Not started
- 🔨 CODE DONE — Written but not E2E tested
- 🧪 TESTING — Currently being tested
- ✅ VERIFIED — Tested AND confirmed working
- 🚧 BLOCKED — Has issues

## Execution Brief

### RFC-001 — Guard core: on-demand lifecycle + anti-kill SUPERSEDED

**What happens:** Refactor `guard.py`. Tách `compute_policy(cfg, ok, now, anchor)` thuần túy (không chạm Windows) để test được. Enforcement loop chạy độc lập tkinter (đóng cửa sổ không giết guard; overlay tự tái tạo hoặc tiếp tục headless). Logic: không có phiên → thoát; phiên còn giờ → enforce (chặn game, hosts, khóa Task Manager, overlay); hết giờ → khóa 1 lần → bật lại Task Manager → thoát; tamper → khóa 1 lần → thoát. PID file để GUI theo dõi. Bỏ mọi tham chiếu watchdog.

**Integration points:** Đọc config từ `lib/config.py`, dùng `lib/windows.py` cho taskkill/lock, `lib/hosts.py` cho hosts, `lib/blocklists.py` cho blocklists, `lib/common.py` cho paths/elevation.

**Test:**
- `python _test_guard_logic.py` (mô phỏng lifecycle qua `compute_policy`)
- Probe đóng overlay bằng WM_CLOSE → guard còn sống (máy thật)

**Verify:** Log cho thấy "khóa 1 lần"; Task Manager khóa trong phiên, mở khi guard thoát; hết giờ → guard process biến mất.

**Done when:** User chạy guard, chờ hết giờ, login lại không bị khóa lần 2, guard đã thoát, Task Manager mở lại.

**Files touched:** `guard.py`, `lib/common.py`, `lib/windows.py`

---

### RFC-002 — GUI protection (bắt buộc mật khẩu + A/B) ⏳

**What happens:** `guard_admin.py`: login giữ nguyên (hash đã bắt buộc từ RFC-003). **B**: track last-activity (bind key/mouse) + `root.after` ~30s → quá 3 phút → về màn hình login. **A**: `_pause`, `_resume`, `_reset_session`, `_uninstall` → hộp thoại nhập mật khẩu trước khi chạy. "Bắt đầu" → set config + spawn guard (Popen detached, CREATE_NO_WINDOW, ghi PID). "Reset" → kill guard theo PID + reset config.

**Test:** Manual — để GUI mở 3 phút → tự khóa; bấm Reset → hỏi mật khẩu; sai → từ chối; đúng → chạy.

**Verify:** Sau 3 phút GUI về login; action bị chặn khi mật khẩu sai.

**Done when:** User xác nhận đúng cả A và B.

**Files touched:** `guard_admin.py`

---

### RFC-003 — Install/Uninstall + protected app dir ⏳

**What happens:** `install.py`: **ép đặt mật khẩu** (trống → lỗi + dừng); copy `guard.py`, `lib/`, `guard_admin.py` vào `C:\ProgramData\KDQN\app`; ACL app dir: SYSTEM full, Admins read-only; **bỏ tạo task** KDQN-Guard/KDQN-Watchdog; shortcut trỏ tới `INSTALL_DIR\guard_admin.py`. `uninstall.py`: kill guard theo PID, xóa app dir + data dir, bật lại Task Manager, dọn hosts/firewall, dọn task cũ (legacy).

**Test:** `python install.py --check` (nếu giữ); manual cài máy thật.

**Verify:** App dir tồn tại + ACL đúng; không còn task KDQN-; sửa code trong repo không ảnh hưởng bản đã cài.

**Done when:** User cài đặt thành công với mật khẩu bắt buộc, guard chạy từ app dir.

**Files touched:** `install.py`, `uninstall.py`, `install.bat`, `lib/common.py`

---

### RFC-004 — hosts.ensure fix + tests tổng ⏳

**What happens:** Fix `lib/hosts.py:ensure()` — ghi lại hosts khi `changed=True`. Mở rộng `_test_guard_logic.py` (lifecycle đầy đủ: ACTIVE → EXPIRED → TAMPERED). Giữ `crypto._selftest()`.

**Test:** Xóa vùng KDQN trong hosts → `ensure()` ghi lại; `python _test_guard_logic.py` xanh.

**Verify:** Hosts khôi phục; test không mutation lên máy thật (dùng dry-run/giả lập).

**Done when:** Cả 4 RFC ✅.

**Files touched:** `lib/hosts.py`, `_test_guard_logic.py`

---

## Phased Execution Workflow

This plan uses a phase-by-phase execution model with built-in verification gates. For each RFC:

- **Step 1: Pre-Phase Research** — Đọc code hiện tại, xác định patterns, phát hiện blockers, trình bày với user. **DỪNG, chờ user duyệt trước khi sang bước 2.**
- **Step 2: Implementation** — Triển khai theo kế hoạch đã duyệt.
- **Step 3: Testing & Verification** — Chạy test scenarios, kiểm tra trạng thái.
- **Step 4: User Confirmation** — Trình bày kết quả: what's functional, what was tested, what user can test.

**CRITICAL: Do NOT proceed to next RFC until current RFC is ✅ VERIFIED.**

---

## Expected Outcome

- Không còn task Scheduler KDQN-*; watchdog không còn trong flow.
- Guard chạy từ `C:\ProgramData\KDQN\app` với ACL chỉ đọc.
- Bố bấm "Bắt đầu" → guard chạy (overlay hiện, Task Manager khóa). Hết giờ → khóa 1 lần → guard thoát. Login lại không bị khóa lại.
- Tamper → khóa 1 lần → guard thoát.
- GUI tự khóa sau 3 phút; Pause/Resume/Reset/Uninstall hỏi mật khẩu.
- Hosts tự khôi phục khi bị xóa.
- Đóng overlay không giết guard.

## Touchpoints

`guard.py`, `guard_admin.py`, `install.py`, `install.bat`, `uninstall.py`, `lib/common.py`, `lib/windows.py`, `lib/hosts.py`, `lib/config.py`, `lib/crypto.py`, `lib/verify.py` (paths update), `watchdog.py` (loại bỏ), `_test_guard_logic.py`, README (cập nhật mô tả), `process/context/all-context.md` (cập nhật UDP).

## Public Contracts

- `compute_policy(...)` — hàm thuần túy mới trong `guard.py`, là hợp đồng nội bộ để test (mô phỏng lifecycle không chạm Windows).
- PID file guard (`{BASE_DIR}\guard.pid`) — giao diện giữa GUI và guard (GUI đọc PID để kill khi Reset).
- Đường dẫn chạy: `INSTALL_DIR` (đã cài) / `PROJECT_DIR` (dev) — mọi script chạy từ cả 2 nơi.
- Config schema KHÔNG đổi (giữ các field hiện có: `remaining_seconds`, `deadline_epoch`, `session_started_epoch`, `paused`, `show_countdown`, `discord_blocked`, `blocklist`, `web_blocklist`, `signature`).
- Task names bị gỡ bỏ khỏi public contract (không còn task Scheduler).

## Blast Radius

| Category | Count | Risk |
|---|---|---|
| App source files modified | 8 (`guard.py`, `guard_admin.py`, `install.py`, `uninstall.py`, `install.bat`, `common.py`, `windows.py`, `hosts.py`) | 🔴 Core |
| New files / removed | `watchdog.py` loại bỏ; `_test_guard_logic.py` mở rộng | 🟡 Medium |
| Config schema | Không đổi (`config.py`, `crypto.py` giữ nguyên logic ký/verify) | 🟢 Safe |
| Dependencies | Không thêm pip dep; stdlib-only | 🟢 Safe |
| External commands | Bỏ `schtasks` create/delete queries; giữ `taskkill`, `icacls`, `netsh` | 🟡 Medium |

## Verification Evidence

| Gate / Scenario | Strategy | Proves SPEC criterion |
|---|---|---|
| G1 lifecycle sim `_test_guard_logic.py` | Fully-Automated (giả lập `compute_policy`) | Phiên → enforce → hết giờ → khóa 1 lần → thoát |
| G2 tamper sim | Fully-Automated | Tamper → khóa 1 lần → thoát (không loop) |
| G3 `python lib/crypto.py` | Fully-Automated | Ký/verify vẫn OK sau refactor |
| G4 `python lib/hosts.py --dry-run` | Fully-Automated | Hosts đọc không mutation, logic `ensure()` đúng |
| G5 Probe WM_CLOSE lên guard overlay | Agent-Probe (máy thật) | Đóng overlay không giết guard process |
| G6 Manual install + ép mật khẩu | Hybrid | Install tạo app dir + ACL đúng + không task; mật khẩu bắt buộc |
| G7 Manual hết giờ → login lại sau &le;2s | Hybrid | Không khóa lần 2; guard đã thoát; Task Manager đã mở lại |
| G8 Manual GUI tự khóa + hỏi mật khẩu khi Tạm dừng/Reset | Hybrid | A/B hoạt động (3 phút tự khóa; action hỏi mật khẩu) |
| G9 Manual hosts bị xóa vùng KDQN → guard sửa lại | Hybrid | `hosts.ensure()` ghi lại đúng |
| G10 App chạy từ app dir, sửa repo không ảnh hưởng | Agent-Probe (máy thật) | Chống sửa code |

## Test Infra Improvement Notes

(placeholder — cập nhật trong EVL)
- Dự kiến: trừu tượng hóa command layer (stub `taskkill`, `icacls`, `netsh`) để test mutation mà không chạm máy thật.
- Giữ nguyên quy tắc: KHÔNG chạy mutation lên máy thật trong test tự động.

## Resume and Execution Handoff

1. **Selected plan file path:** `process/features/guard-lifecycle/active/guard-on-demand_10-08-26/guard-on-demand_PLAN_10-08-26.md`
2. **Last completed phase or step:** (chưa — ⏳ PLANNED, bắt đầu RFC-001)
3. **Validate-contract status:** skipped (plan approved directly by user after extensive PLAN-mode discussion; layer-1 design gates reviewed inline)
4. **Supporting context files loaded:** `process/context/all-context.md`, `process/context/tests/all-tests.md`, `process/context/planning/all-planning.md`, `process/development-protocols/all-development-protocols.md`
5. **Next step for a fresh agent picking up mid-execution:** đọc plan này, load `guard.py` + `lib/common.py` + `lib/windows.py`, triển khai RFC-001, xác minh bằng `_test_guard_logic.py` + probe `WM_CLOSE`; dừng, báo cáo kết quả.

## Validate Contract

(placeholder — the historical validation step writes this section before implementation)

## Non-Goals and Constraints

- Không đổi schema config (field `block_everything_when_unsigned` để dead — không thêm/sửa/xóa, dọn riêng trong follow-up).
- Không thêm Windows Service (session 0 không hiện overlay).
- Không thêm pip dependency (giữ stdlib-only).
- Không chạy test tự động nào mutation lên máy thật (install/uninstall/firewall/hosts).
- Không xóa `watchdog.py` khỏi repo (chỉ loại khỏi flow; file để legacy).

## Architecture Decisions

1. **On-demand lifecycle thay vì always-on:** Guard chỉ chạy dưới dạng process riêng khi có phiên. Hết giờ → khóa + thoát. Lý do: loại bỏ Task Scheduler + watchdog phức tạp; giảm rủi ro loop khóa; triết lý "bố điều khiển, phần mềm thực thi". Đánh đổi: guard crash giữa phiên không tự hồi sinh (user chấp nhận).

2. **Enforcement loop tách khỏi tkinter:** `compute_policy` chạy độc lập với vòng đời cửa sổ overlay. Đóng cửa sổ không giết guard. Lý do: chống bypass WM_CLOSE; vòng lặp enforcement không phụ thuộc UI. Đánh đổi: phức tạp hơn so với "overlay = guard".

3. **PID file thay vì process management phức tạp:** Guard ghi PID vào file cố định (`{BASE_DIR}\guard.pid`). GUI đọc để kill guard cũ trước khi spawn mới, và kill khi Reset. Lý do: đơn giản hơn mutex/process-group. Đánh đổi: PID file có thể bị stale (xử lý: kiểm tra process còn sống trước khi tin PID).

4. **Task Manager HKCU thay vì HKLM:** Giữ `DisableTaskMgr` ở `HKEY_CURRENT_USER` (không cần admin ngoài elevated guard). Lý do: guard elevated ghi HKCU được; con non-elevated đảo lại được nhưng realism thấp + elevation đã chặn kill guard; dễ dọn khi guard thoát. Đánh đổi: yếu hơn HKLM (nhưng mô hình admin chung không chặn được child elevated anyway).

5. **Protected app dir thay vì chạy từ repo:** Install copy code vào `C:\ProgramData\KDQN\app` với ACL chỉ đọc. Lý do: chống con sửa code trong repo (D:\ user-writable). Đánh đổi: cần thêm bước trong install; code duplicate giữa repo và app dir trong lúc dev.

## Security Posture

- **Elevation:** guard chạy elevated (spawn từ GUI elevated) → con non-elevated không `taskkill`/suspend được.
- **Task Manager:** khóa HKCU trong phiên; bật lại khi guard thoát.
- **GUI:** bắt buộc mật khẩu khi cài; tự khóa sau 3 phút; Pause/Resume/Reset/Uninstall hỏi mật khẩu.
- **Code integrity:** app chạy từ thư mục Admins read-only.
- **Config integrity:** giữ nguyên HMAC + ACL (không đổi).
- **Tamper:** khóa 1 lần → guard thoát (không loop).
- **Accepted residual:** con run-as-admin → elevated → taskkill/disable mọi thứ; guard crash giữa phiên → không watchdog → không ai báo.

## Rules (for this project)

- **Stdlib-only:** không thêm pip dependency. Mọi system call qua `common.run_cmd`.
- **Vietnamese-first:** toàn bộ text hướng người dùng (GUI, log, message) tiếng Việt.
- **`(ok, message)` pattern:** hàm tương tác hệ thống trả tuple, không raise.
- **Atomic writes:** config qua tempfile + os.replace; hosts qua direct write (đã probe: ghi đè OK, os.replace FAIL trên file hệ thống).
- **No mutation in automated tests:** KHÔNG chạy `netsh`/`icacls`/`schtasks`/hosts-write trong test tự động. Simulation-only trừ khi người dùng biết và đồng ý.
- **Error handling:** `try/except` ở ranh giới hàm; log lỗi qua `common.log()`; không crash âm thầm.

## Acceptance Criteria (versioned)

1. [ ] Bố bấm "Bắt đầu" → guard spawn, overlay hiện đếm giờ, Task Manager bị khóa.
2. [ ] Hết giờ → `LockWorkStation` 1 lần → guard process thoát → Task Manager mở lại.
3. [ ] Login sau khi hết giờ → **không bị khóa lần 2**.
4. [ ] Tamper (config sai chữ ký) → khóa 1 lần → guard thoát.
5. [ ] Đóng overlay (WM_CLOSE) → guard **không thoát**, vẫn chặn.
6. [ ] Không còn task `KDQN-Guard` / `KDQN-Watchdog` trong Task Scheduler.
7. [ ] Watchdog không còn trong flow (không được spawn, không được copy vào app dir).
8. [ ] Install yêu cầu mật khẩu (không cho để trống).
9. [ ] GUI tự khóa về màn hình login sau ~3 phút không thao tác.
10. [ ] Pause, Resume, Reset, Uninstall trong GUI → hộp thoại mật khẩu trước khi chạy.
11. [ ] App chạy từ `C:\ProgramData\KDQN\app` (ACL: Admins read-only).
12. [ ] `hosts.ensure()` ghi lại hosts khi vùng KDQN bị xóa/sửa.
13. [ ] `python _test_guard_logic.py` — tất cả simulation lifecycle pass.
14. [ ] `python lib/crypto.py` — crypto self-test vẫn OK.

## Change Management

**Mid-flight changes:** Nếu scope thay đổi trong lúc triển khai:
- Classification: New / Modify / Remove / Scope / Technical / Timeline
- Impact analysis: components, timeline, dependencies, UX
- Strategy: implement immediately / schedule for next RFC / defer to backlog
- Document: cập nhật plan này, log trạng thái revert

## Legacy/Opt-in Next Step (RIPER-5)

> Historical planning record only. This RIPER-5 step is not a runtime instruction or a mandatory workflow; Superpowers owns current agent workflow.

EXECUTE RFC-001: Guard core refactor. Sau RFC-001 → dừng, verify G1–G5, user xác nhận → tiếp tục RFC-002.
