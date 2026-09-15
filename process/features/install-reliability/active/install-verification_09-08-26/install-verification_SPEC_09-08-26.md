# KDQN Security — Install Verification + Blocklist — SPEC

**Ngày:** 09-08-26
**Feature:** install-reliability
**Trạng thái:** CHỜ BỐ REVIEW

## Summary

Khi bố cài KDQN Security, bố cần chắc chắn rằng "cài xong" nghĩa là mọi lớp bảo vệ thực sự đang chạy. Hiện nay chương trình cài đặt in **"Cài đặt hoàn tất"** vô điều kiện, ngay cả khi các bước quan trọng (task bảo vệ, pythonw, config, tường lửa, hosts...) đã thất bại âm thầm — bố tưởng máy được bảo vệ nhưng thực tế không phải. Bản này làm cho cài đặt **tự kiểm tra sau mỗi bước**, chỉ báo hoàn tất khi thật sự xong, và nói rõ bước nào hỏng. Đồng thời mở rộng danh sách chặn game/platform phổ biến và cho phép bố **bật/tắt chặn Discord** trong màn hình quản trị.

## User Stories / Jobs To Be Done

- **Khi** cài xong app, **tôi muốn** chắc chắn mọi thứ đã được cài đúng và bảo vệ sẽ tự chạy, **để** không phải vài ngày sau mới phát hiện con chơi game không bị chặn.
- **Khi** một bước cài đặt thất bại, **tôi muốn** biết chính xác bước nào và lý do, **để** tự khắc phục hoặc biết mình đang thiếu gì thay vì nhận một câu "hoàn tất" giả.
- **Khi** cài trên máy thiếu pythonw, **tôi muốn** cài đặt dừng lại với lỗi rõ ràng, **để** guard không chạy trong cửa sổ console mà con có thể đóng được.
- **Khi** cài xong, **tôi muốn** các game và platform phổ biến (Steam, Epic, Battle.net, Riot, EA, Roblox, Minecraft...) bị chặn luôn, **để** không phải tự tìm tên từng game.
- **Khi** con cần dùng Discord để học/nhắn tin, **tôi muốn** bật lại Discord trong màn hình quản trị và chặn lại khi cần, **để** kiểm soát linh hoạt mà vẫn an toàn mặc định.
- **Khi** cài đặt xong, **tôi muốn** không có file tạm rác để lại trong thư mục dữ liệu, **để** hệ thống gọn gàng và an toàn.

## What The User Wants (Behavioral Outcomes)

### A. Cài đặt tự kiểm tra (install verification)

- Chương trình cài đặt in **"Cài đặt hoàn tất" chỉ khi mọi bước bắt buộc đã được xác minh thành công**. Nếu có bước bắt buộc hỏng, cài đặt in rõ tên bước + lý do, **không** in "Cài đặt hoàn tất", và kết thúc với mã lỗi khác 0.
- Khi **thiếu pythonw.exe**, cài đặt dừng với lỗi rõ ràng (kèm tên file) thay vì lặng lẽ chuyển sang chạy cửa sổ console thường.
- Sau khi **tạo task**, cài đặt truy vấn lại để xác nhận task thực sự tồn tại; task không tồn tại → báo lỗi đúng tên task.
- Sau khi **ghi config**, cài đặt đọc lại và xác thực chữ ký; config hỏng → dừng, không tiếp tục (tránh tình trạng khóa máy ngay sau khi cài).
- Các trạng thái hệ thống sau cài được **kiểm tra và nói rõ**: quyền truy cập thư mục dữ liệu, khóa bí mật, luật chặn mạng, vùng chặn web, shortcut, kết quả tắt Task Manager. Thất bại → cảnh báo/lỗi kèm tên bước, không im lặng.
- Bố nhìn thấy một **bản tổng kết sau cài đặt**: bước nào OK, bước nào lỗi hoặc cảnh báo.

### B. Mở rộng danh sách chặn (blocklist)

- Cài đặt mới chặn đầy đủ các **platform launcher** phổ biến: Steam, Epic Games, Battle.net, Riot, EA.
- Chặn đầy đủ các **game riêng** phổ biến: Roblox, Minecraft (Bedrock + Java), Valorant, Liên Minh, Genshin Impact, Honkai Star Rail, Fortnite, GTA V, CS2, Apex Legends.
- Chặn **web game HTML5** theo danh sách domain đã thu thập (y8, poki, friv, crazygames, coolmathgames, miniclip, kongregate, kizi, agame...).
- Danh sách mới giữ quy ước nhất quán (tên chữ thường, bỏ đuôi .exe, không trùng lặp) để màn hình quản trị thêm/xóa không bị vỡ.

### C. Toggle Discord

- **Discord bị chặn mặc định** khi cài mới — cả ứng dụng (Discord.exe, Update.exe) lẫn web (discord.com, discord.gg, discordapp.com).
- Màn hình quản trị có **nút bật/tắt rõ ràng**: bố bật → con dùng được Discord; bố tắt → chặn lại đầy đủ. Trạng thái bật/tắt hiển thị đúng trên màn hình.
- Cấu trúc dữ liệu danh sách chặn **hỗ trợ entry có thể bật/tắt** (Discord trước; các mục khác dùng được về sau).

### D. VBS an toàn (shortcut)

- File VBS tạm dùng để tạo shortcut được ghi vào **thư mục tạm** và bị **xóa ngay sau khi tạo xong**.
- **Không để lại** file VBS trong thư mục dữ liệu KDQN sau cài đặt.

## Flow / State Diagram

### Sơ đồ 1 — Cài đặt tự kiểm tra (lồng quyết định thành công/thất bại)

```
[Cài đặt bắt đầu]
        │
        ▼
[Kiểm tra trước: pythonw + script bắt buộc + thư mục dữ liệu ghi được]
        │
  ┌─────┴──────┐
 FAIL│         │OK
  ▼           ▼
[In lỗi rõ]  [Tạo config + ký → đọc lại, xác thực chữ ký]
  │          │
  │     FAIL │ OK
  │          ▼
  │     [Tạo task KDQN-Guard / KDQN-Watchdog]
  │          │
  │     FAIL │ OK
  │          ▼
  │     [Truy vấn lại: task tồn tại?]
  │          │
  │     FAIL │ OK
  │          ▼
  │     [Khóa ACL + firewall + hosts + tắt Task Manager + shortcut]
  │          │
  │          ▼
  │     [Xác minh đọc lại từng bước hệ thống]
  │          │
  │   ┌──────┼──────────────┐
  │  FAIL   OK            WARN
  │   │      │              │
  │   ▼      ▼              ▼
  │  [In   [In "Cài đặt   [In "Hoàn tất" kèm
  │   lỗi]  hoàn tất" +     danh sách cảnh báo]
  │         tổng kết OK]
  │
  └────────► [Kết thúc: mã lỗi ≠ 0 nếu có lỗi bắt buộc]
```

### Sơ đồ 2 — Toggle Discord

```
        [Discord: MẶC ĐỊNH BỊ CHẶN khi cài mới]
                    │
                    ▼  (bố bật "Cho con dùng Discord" trong màn hình quản trị)
        [KHÔNG chặn Discord (app + web)]
                    ▲
                    │  (bố tắt lại trong màn hình quản trị)
        [Chặn Discord đầy đủ trở lại]
                    │
                    ▼
  [Trạng thái lưu trong config ký; guard + chặn web áp dụng lại mỗi lần]
```

## Acceptance Criteria (Testable Outcomes)

> **Ghi chú về chiến lược kiểm chứng (grounded in `all-tests.md`):** dự án chưa có test runner/CI và **nghiêm cấm** chạy mutation hệ thống (cài đặt, firewall, hosts, icacls) trên máy thật trong kiểm tra tự động. Vì vậy: hành vi là logic thuần (cấu trúc danh sách chặn, quyết định báo lỗi, kiểm tra file, round-trip config) dùng **self-check kiểu stdlib** (`python script --check` / assert — cùng mẫu `crypto._selftest` sẵn có, không cần runner) → **Fully-Automated**. Hành vi cần trạng thái hệ thống Windows thật (schtasks, icacls, netsh) → **Agent-Probe chỉ đọc** (truy vấn đọc an toàn trên máy thật) — đây là phần dư được chứng minh là không thể tự động hóa an toàn trong ràng buộc hiện tại.

### A. Cài đặt tự kiểm tra

- **AC-A1:** Cài đặt in "Cài đặt hoàn tất" **chỉ khi** mọi bước bắt buộc đã xác minh thành công; bất kỳ bước bắt buộc nào thất bại → cài đặt in rõ tên bước + lý do, không in "Cài đặt hoàn tất", và kết thúc với mã lỗi khác 0.
  - proven by: install-gate-decision self-check (chạy bộ quyết định với trạng thái từng bước giả lập: mọi bước OK → báo hoàn tất; có bước hỏng → không báo, mã lỗi ≠ 0)
  - strategy: Fully-Automated

- **AC-A2:** Khi thiếu pythonw.exe, cài đặt hiển thị lỗi rõ ràng (nêu tên file thiếu) và KHÔNG in "Cài đặt hoàn tất"; không còn fallback âm thầm sang cửa sổ console thường.
  - proven by: install-pythonw-missing scenario (máy/môi trường thiếu pythonw; xác nhận thông báo lỗi + không có "Cài đặt hoàn tất")
  - strategy: Agent-Probe

- **AC-A3:** Sau khi tạo, cài đặt truy vấn lại và xác nhận task "KDQN-Guard" và "KDQN-Watchdog" tồn tại; task không tồn tại → cài đặt báo lỗi đúng tên task và không coi là hoàn tất.
  - proven by: install-task-query scenario (schtasks /Query đọc — an toàn, chỉ đọc)
  - strategy: Agent-Probe

- **AC-A4:** Sau khi ghi, cài đặt đọc lại config và xác thực chữ ký; config sai chữ ký/hỏng → dừng với lỗi, không tiếp tục cài (tránh khóa máy ngay sau cài).
  - proven by: install-config-revalidate self-check (ghi → đọc lại → xác thực chữ ký round-trip trên đường dẫn tạm)
  - strategy: Fully-Automated

- **AC-A5:** Cài đặt xác minh quyền truy cập (ACL) trên thư mục dữ liệu đã được áp đặt đúng sau khi khóa; sai lệch → cảnh báo kèm bước cần kiểm tra.
  - proven by: install-acl-readback scenario (icacls đọc — an toàn, chỉ đọc)
  - strategy: Agent-Probe

- **AC-A6:** Cài đặt xác minh khóa bí mật tồn tại và đủ 32 byte, các script bắt buộc tồn tại trước khi tạo task, và thư mục nhật ký ghi được; thiếu/sai → lỗi rõ ràng, không tiếp tục.
  - proven by: install-preflight-file-checks self-check (kiểm tra tồn tại/độ dài/quyền ghi — logic thuần)
  - strategy: Fully-Automated

- **AC-A7:** Cài đặt xác minh các luật chặn mạng được tạo và liệt kê luật nào tạo thất bại; không còn coi việc tạo tường lửa là xong chỉ dựa trên mã trả về.
  - proven by: install-firewall-verify scenario (netsh advfirewall show rule đọc — an toàn, chỉ đọc)
  - strategy: Agent-Probe

- **AC-A8:** Cài đặt xác minh vùng chặn web được ghi đúng trong file hosts (đọc lại); ghi không được → báo lỗi rõ ràng.
  - proven by: install-hosts-verify scenario (đọc lại hosts + hosts round-trip dry-run)
  - strategy: Hybrid

- **AC-A9:** Cài đặt xác minh shortcut trên Desktop tồn tại sau khi tạo; thiếu → cảnh báo kèm hướng dẫn mở thủ công.
  - proven by: install-shortcut-verify self-check (kiểm tra tồn tại file — logic thuần)
  - strategy: Fully-Automated

- **AC-A10:** Kết quả tắt Task Manager được kiểm tra; thất bại → cảnh báo, không im lặng bỏ qua.
  - proven by: install-taskmgr-verify scenario (kiểm tra trạng thái policy — chỉ đọc)
  - strategy: Agent-Probe

### B. Mở rộng danh sách chặn

- **AC-B1:** Cài đặt mới chặn đầy đủ các platform launcher: Steam, Epic Games, Battle.net, Riot, EA.
  - proven by: blocklist-platform-coverage self-check (danh sách mặc định chứa đủ entry của từng platform theo dữ liệu research)
  - strategy: Fully-Automated

- **AC-B2:** Cài đặt mới chặn đầy đủ các game riêng: Roblox, Minecraft (Bedrock + Java), Valorant, Liên Minh, Genshin Impact, Honkai Star Rail, Fortnite, GTA V, CS2, Apex Legends.
  - proven by: blocklist-game-coverage self-check (danh sách mặc định chứa đủ entry của từng game theo dữ liệu research)
  - strategy: Fully-Automated

- **AC-B3:** Cài đặt mới chặn đầy đủ các domain web game HTML5 (y8, poki, friv, crazygames, coolmathgames, miniclip, kongregate, kizi, agame...) và các domain Discord (discord.com, discord.gg, discordapp.com).
  - proven by: blocklist-web-coverage self-check (danh sách domain chứa đủ entry theo dữ liệu research)
  - strategy: Fully-Automated

- **AC-B4:** Toàn bộ entry trong danh sách chặn mặc định nhất quán: tên chữ thường, không đuôi .exe, không trùng lặp — để màn hình quản trị thêm/xóa hoạt động bình thường.
  - proven by: blocklist-structure self-check (xác nhận chữ thường / bỏ .exe / không trùng lặp trên toàn danh sách)
  - strategy: Fully-Automated

### C. Toggle Discord

- **AC-C1:** Discord bị chặn MẶC ĐỊNH khi cài mới — cả ứng dụng (Discord.exe, Update.exe) lẫn web (discord.com, discord.gg, discordapp.com).
  - proven by: discord-default-blocked self-check (config mặc định chứa entry Discord ở cả hai danh sách)
  - strategy: Fully-Automated

- **AC-C2:** Màn hình quản trị có nút bật/tắt chặn Discord; bố bật → trạng thái lưu lại và con dùng được Discord (app + web), trạng thái hiển thị đúng trên màn hình.
  - proven by: discord-toggle-enable scenario (thao tác GUI + xác minh config ghi lại đúng trạng thái)
  - strategy: Hybrid

- **AC-C3:** Bố tắt lại chặn Discord → chặn lại đầy đủ (app + web) và trạng thái hiển thị đúng; cấu trúc danh sách chặn cho phép entry bật/tắt (Discord trước, mở rộng sau).
  - proven by: discord-toggle-roundtrip scenario (bật → tắt → bật; mỗi lần xác minh config + trạng thái GUI)
  - strategy: Hybrid

### D. VBS an toàn

- **AC-D1:** Khi tạo shortcut bằng cách dự phòng, file VBS tạm được ghi trong thư mục tạm và bị XÓA ngay sau khi tạo shortcut xong.
  - proven by: vbs-temp-cleanup self-check (logic: đường dẫn VBS trong thư mục tạm, xóa trong khối kết thúc)
  - strategy: Fully-Automated

- **AC-D2:** Sau cài đặt không còn file VBS tạm trong thư mục dữ liệu KDQN.
  - proven by: vbs-no-residue self-check (kiểm tra không tồn tại file trong thư mục dữ liệu)
  - strategy: Fully-Automated

## Out Of Scope

- **Bộ test tự động / CI runner** — dự án chưa có runner; để backlog. Chỉ dùng self-check kiểu stdlib sẵn có (không thêm framework, không thêm pip dependency).
- **Thay đổi mô hình đe dọa đã chốt** (Q2) — con dùng chung tài khoản admin, không biết mật khẩu, không nâng quyền; tắt Task Manager ở mức người dùng (HKCU) giữ nguyên vì là đúng thiết kế.
- **Hỗ trợ Python Windows Store**.
- **Chặn ở tầng kernel / anti-cheat / driver mạng**.
- **Chặn Discord nâng cao** (ví dụ chặn tính năng streaming/chat trong ứng dụng) — chỉ chặn app + domain như hiện tại.
- **Thay đổi cơ chế chặn web (hosts) hiện tại** — chỉ mở rộng danh sách domain, không đổi cách chặn.
- **Thêm nút toggle cho từng game/nhóm khác ngoài Discord trong màn hình quản trị lần này** — cấu trúc dữ liệu hỗ trợ sẵn, nhưng GUI chỉ thêm nút Discord.

## Constraints

- **Ngôn ngữ:** mọi văn bản hướng người dùng (GUI, thông báo lỗi, log) bằng tiếng Việt.
- **Chỉ dùng Python stdlib** — tuyệt đối không thêm pip dependency.
- **Chỉ Windows 10/11**, chạy elevated (cần quyền admin).
- **Quyết định user đã chốt (bắt buộc tôn trọng):**
  - (Q2) Con dùng chung tài khoản → tắt Task Manager ở HKCU là ĐÚNG, không phải bug, không sửa.
  - (Q5) File VBS tạm phải ghi vào thư mục tạm và bị xóa sau khi tạo shortcut — không để lại file trong thư mục dữ liệu.
  - (Q4) Mở rộng danh sách chặn theo dữ liệu research (knowledge base).
  - Discord mặc định chặn + có nút bật/tắt trong màn hình quản trị.
- **Quy ước danh sách chặn hiện tại:** tên process chữ thường, bỏ đuôi .exe, không trùng lặp — màn hình quản trị thêm/xóa dựa trên quy ước này, không được phá vỡ.
- **Ràng buộc kiểm chứng:** không chạy mutation (cài đặt, firewall, hosts, icacls, schtasks tạo/xóa) trên máy thật trong kiểm tra tự động; chỉ self-check đọc thuần + probe chỉ đọc + xác minh thủ công trên máy thật.
- **Không đổi thiết kế ký/ACL hiện có** — xác thực chữ ký (config.load_validated) vẫn là điểm kiểm tra duy nhất; các bước verify mới không tạo lỗ hổng.
- **Cài đặt chạy lại an toàn** trên máy đã cài — không ghi đè config đã ký khi không cần.

## Open Questions

**None — không có câu hỏi chặn intent.** Mọi quyết định intent đã được chốt trong phiên research (Q2, Q4, Q5, Discord). Các mục cần xác nhận thực địa — tên executable chính xác trên máy thật (WebSearch bị lỗi nên dữ liệu từ knowledge base), đường dẫn WindowsApps của Minecraft Bedrock, pythonw có thể thiếu trên máy người dùng cuối — được ghi ở **Rủi ro/Giả định** (phần Constraints/Background) và sẽ được xác nhận trong INNOVATE/PLAN, không chặn SPEC.

## Background / Research Findings

### 11 khoảng trống xác minh cài đặt (research)

**Nghiêm trọng (fix bắt buộc):**
- **G1:** `_pythonw()` fallback âm thầm sang python.exe khi thiếu pythonw.exe → guard chạy console visible, trẻ đóng được → giết guard.
- **G2:** `schtasks /Create` chỉ kiểm tra mã trả về, không `/Query` xác nhận task tồn tại → task hỏng thì guard không bao giờ chạy.
- **G3:** `config.load_validated()` trả ok=False nhưng cài đặt vẫn tiếp tục → config sai chữ ký → guard vào safe mode (khóa máy).

**Cao:**
- **G4:** không xác minh ACL sau `icacls` (`make_secure(update_acl=True)`).
- **G11:** không xác minh secret.key tồn tại + đủ 32 bytes sau khi tạo.

**Trung bình:**
- **G5:** luật firewall không được xác minh tồn tại sau khi tạo.
- **G6:** vùng hosts không được xác minh sau khi ghi.

**Thấp:**
- **G7:** bỏ qua giá trị trả về của `set_taskmanager_disabled()`.
- **G8:** không xác minh shortcut .lnk tồn tại.
- **G9:** không xác minh đường dẫn script (guard/watchdog) tồn tại.
- **G10:** không xác minh thư mục nhật ký ghi được.

### Quyết định user đã chốt

1. **Q2 (threat model):** child dùng chung MỘT tài khoản → DisableTaskMgr ghi HKCU là ĐÚNG. App tự khóa khi hết giờ. → không phải bug, giữ nguyên thiết kế.
2. **Q5 (VBS safe):** `make_shortcut_manual()` phải ghi VBS tạm ra thư mục tạm và XÓA sau khi tạo shortcut — không để lại file trong thư mục dữ liệu.
3. **Q4 (blocklist toàn diện):** mở rộng `lib/blocklists.py` cho game/platform phổ biến. Dữ liệu từ knowledge base (WebSearch lỗi nên tên executable cần xác nhận thực địa).
4. **Discord:** mặc định CHẶN nhưng có nút tắt/bật trong màn hình quản trị → cấu trúc danh sách chặn hỗ trợ entry toggle-able.

### Dữ liệu blocklist (từ research, đưa vào phạm vi)

- **Platform launcher** (chặn = chặn hết game trên platform): Steam (`steam.exe`, `steamwebhelper.exe`, `steamerrorreporter.exe`), Epic (`EpicGamesLauncher.exe`, `EpicWebHelper.exe`, `UnrealCEFSubProcess.exe`), Battle.net (`Battle.net.exe`, `Agent.exe`), Riot (`RiotClientServices.exe`, `RiotClientCrashHandler.exe`, `vgtray.exe`, `vgc.exe`), EA (`EADesktop.exe`, `EABackgroundService.exe`).
- **Game riêng:** Roblox (`RobloxPlayerBeta.exe`, `RobloxPlayer.exe`, `RobloxStudioBeta.exe`), Minecraft Bedrock (`Minecraft.Windows.exe`), Minecraft Java (`javaw.exe`, `MinecraftLauncher.exe`), Valorant (`VALORANT-Win64-Shipping.exe`), LoL (`LeagueClient.exe`, `LeagueClientUx.exe`), Genshin (`GenshinImpact.exe`, `HoYoPlay.exe`), Honkai Star Rail (`StarRail.exe`), Fortnite (`FortniteClient-Win64-Shipping.exe`), GTA V (`GTA5.exe`, `PlayGTAV.exe`, `GTAVLauncher.exe`), CS2 (`cs2.exe`), Apex (`r5apex.exe`).
- **Web game HTML5:** y8.com, poki.com, friv.com, crazygames.com, coolmathgames.com, miniclip.com, kongregate.com, kizi.com, agame.com.
- **Discord:** `Discord.exe`, `Update.exe` + domain discord.com, discord.gg, discordapp.com (mặc định chặn, toggle trong GUI).

### Rủi ro / Giả định

- **Tên executable từ knowledge base cần xác nhận trên máy thật** — WebSearch bị lỗi; tên có thể lệch (vd tên launcher Riot/EA). Xác nhận thực địa trước/trong EXECUTE.
- **pythonw có thể thiếu trên máy người dùng cuối** — đây chính là lý do phải báo lỗi to thay vì fallback âm thầm.
- **Minecraft Bedrock nằm trong WindowsApps** — đường dẫn không cố định, không đặt được luật firewall tĩnh; chặn bằng tên tiến trình là lớp khả thi.
- **Trạng thái test hiện tại (từ all-tests.md):** không có runner/CI; chỉ có `crypto._selftest()`; các lệnh đọc an toàn gồm `python lib/hosts.py --dry-run`, `python lib/crypto.py`; **nghiêm cấm** chạy mutation install/firewall/hosts/icacls trên máy thật trong test. Khoảng trống đã biết: chưa có chế độ `--check` cho cài đặt (đã đề xuất trong tài liệu) — bản SPEC này đưa nhu cầu verify thành yêu cầu, phù hợp với hướng đề xuất đó.

---
**Status:** DONE
**Summary:** Đã viết SPEC cho feature install-reliability: cài đặt tự kiểm tra sau mỗi bước (không báo "hoàn tất" khi còn lỗi bắt buộc), mở rộng blocklist game/platform, toggle Discord trong GUI, và VBS tạm an toàn. 19 tiêu chí chấp nhận có proven-by + strategy, phạm vi trong/ngoài, ràng buộc và rủi ro đầy đủ.
