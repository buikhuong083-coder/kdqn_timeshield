# KDQN TimeShield — Screen time control for your child

A parental control app for Windows that helps you:

- Set an **allowed screen time** for your child (in minutes). When time runs out → the machine **locks automatically**.
- **Block game apps** (Roblox, Minecraft, Steam, Valorant, ...) and **web games** via a blocklist.
- Prevent the child from **killing the program**, **editing/resetting the timer**, or **interfering with the app**.
- Show a small countdown overlay in the corner so the child knows how much time is left.

> **Important:** This software works best when your child **does not know the admin password**
> (cannot elevate through UAC). If you share your admin account with your child and
> they do not know the password → this is the strongest protection possible. A technically
> skilled admin (boot USB, reinstall Windows) **cannot be stopped by any software**,
> including Microsoft Family Safety.

---

## Packaged installation (recommended for end users)

Download and run `KDQN-TimeShield-Setup.exe` as an administrator. The installer installs the four frozen entrypoints under `C:\ProgramData\KDQN-TimeShield\app` and creates the Desktop shortcut. A packaged target requires **no Python installation and no source `.py` files**. The installer generates the machine secret at install time; no secret is embedded in the build.

The packaged binary is not present in this source workspace. Build prerequisites and conditional CI/clean-VM verification are documented in [`packaging/README.md`](packaging/README.md).

## Developer/source installation

For development or debugging, use Windows 10/11 with Python 3.8+, then run `install.bat` or `python install.py`. Source uninstall remains `uninstall.bat` or `python uninstall.py`.

---

## Installation (one-time, admin rights required)

1. Open the project folder.
2. **Double-click `install.bat`**.
   - Windows will show a UAC prompt → click **Yes** (requires your admin password).
3. Follow the on-screen instructions (set an admin password — required, cannot be blank).
4. Done → a shortcut **"KDQN TimeShield"** appears on the Desktop.

> **If you had KDQN Security (old version) installed:** uninstall it first with `uninstall.bat` or `uninstall.py` (run as admin), then install this version. The installer will warn you if it detects an old installation.

The guard runs **on-demand**: it is spawned by clicking **Start** in the admin GUI and exits when
the session ends. No Task Scheduler, no watchdog — on-demand only.

---

## Daily use

### Giving your child screen time
1. Open the **"KDQN TimeShield"** shortcut on the Desktop → UAC → enter your admin password.
2. Tab **"⏱ Time"** → enter **minutes** (e.g. 60) → click **"Start"**.
3. Your child uses the computer. A countdown **"KDQN TimeShield · 58 min left"** appears in the corner.
4. When time runs out → the machine **locks**. The child cannot log back in (doesn't know your password).

### Using the computer after time is up
- Open the GUI → tab **"⏱ Time"** → click **"Pause running timer"** (or "Reset" → set new time).
- To resume for your child → click **"Resume timer"**.

### Blocking/unblocking games
- Tab **"\U0001f3ae Block Games"**: add **process names** (e.g. `tiktok`) or select and remove.
- Tab **"\U0001f310 Block Web Games"**: add **domains** (e.g. `fnafworld.com`), click **"Apply hosts now"**.

---

## How protection works (why your child can't disable it)

| Requirement | How it's achieved |
|---|---|
| Can't kill the guard | Guard runs **elevated** (spawned by admin GUI via UAC) → child's `taskkill` (non-elevated) is denied. Task Manager is disabled during sessions. |
| Can't edit / reset the timer | Config is **HMAC-SHA256-signed** with a secret key. Unauthorized edits → guard enters **safe mode** (lock + block everything) until you reset via GUI. Config file is **ACL-protected** against writes. |
| Can't change the clock to bypass the deadline | Guard cross-checks `time.time()` with `time.monotonic()`. Abnormal clock jumps → lock + log. (Changing the clock also requires admin rights.) |
| Can't open the GUI / pause | GUI only runs **elevated** (UAC + admin password). Sensitive buttons (Pause, Resume, Reset, Uninstall, game/web edits) require **password re-entry**. GUI auto-locks after 3 minutes of inactivity. |
| Can't re-enter after time expires | Deadline is persisted in config. When time is up the guard locks the workstation once and ends the session — the child (who doesn't know the Windows login password) cannot get back in. |

---

## Safety & threat model

KDQN TimeShield assumes the child **does not know the admin password** and therefore **cannot elevate through UAC**. Under this model:

- **Process blocking:** `taskkill` kills blacklisted processes every 2 seconds. Optional **firewall outbound-block rules** exist only for game executables present at install time; they block a specific file path (renaming the `.exe`, or installing the game later/elsewhere, bypasses them too).
- **Web blocking:** domains are null-routed via the `hosts` file (both `0.0.0.0` and `::` for IPv6). Guard re-enforces the block zone periodically.
- **DNS-over-HTTPS off:** DoH in Chrome/Edge/Firefox/Opera/Brave is disabled via registry policy to ensure `hosts` takes effect.
- **Anti-tamper:** `C:\ProgramData\KDQN-TimeShield\config.json` is ACL + HMAC double-protected. Tampered config → the guard locks the workstation and ends the session (fail-closed).

**Known limits (stated honestly):**

- Process-name blocking (`taskkill /IM`) is trivially bypassed by renaming the game `.exe`. Firewall path rules are **not** a reliable fix: they target a specific executable path, so renaming the file (or a launcher installing to a different path) bypasses them the same way — and rules are only created for games installed at the time KDQN TimeShield was installed.
- `hosts` only blocks plain DNS. The child could switch to a custom DNS, use DoH (if policy is removed), or use a VPN/direct IP to bypass.
- A child with admin knowledge (knowing the password, booting from USB, reinstalling Windows) cannot be stopped by any software. This is a physical access limitation, not a KDQN TimeShield limitation.
- Guard crash mid-session, or a **reboot/shutdown**: no watchdog and no auto-restart (on-demand design). Once the guard process is gone (crash, reboot, user logging out with the guard killed), nothing re-arms enforcement until the parent starts a new session from the GUI. A child who reboots the machine removes the guard for that boot.

---

## Checking the system

- **Is guard running?** Open Task Manager (detail view) → look for `pythonw.exe` running `guard.py`.
- **Logs:** GUI → tab **"\U0001f4cb Log"**. Log files are at `C:\ProgramData\KDQN-TimeShield\logs\`.
- **Test the timer:** set 1–2 minutes and watch. Keep your admin password ready to log back in.

---

## Uninstall

- Open the GUI → tab **"⚙ System"** → **"Uninstall"** (or run `uninstall.bat` / `uninstall.py` with admin rights).
- Cleans up: running guard, data dir, app dir, firewall rules, hosts block zone, legacy Task Scheduler tasks (if any), shortcut, and re-enables Task Manager.
- **If you had the old KDQN Security installed:** the old install's `C:\ProgramData\KDQN` is NOT automatically removed — delete it manually or run the old `uninstall.py` first.

---

## Repository structure

```
kdqn_timeshield/
  install.bat / install.py   # one-time installation
  uninstall.bat / uninstall.py  # uninstall
  guard.py                   # main monitoring process (overlay + blocking + lock)
  guard_admin.py             # admin GUI
  README.md
  lib/
    common.py                # paths, logging, permissions
    crypto.py                # HMAC + secret key + password hashing
    config.py                # HMAC-signed config + ACL
    blocklists.py            # default blocklists
    windows.py               # lock screen, taskkill, policy
    hosts.py                 # web blocking via hosts file
    firewall.py              # outbound blocking via netsh
    network.py               # DNS-over-HTTPS suppression
    verify.py                # read-only install verification
```

## Notes

- **Python only** — no pip dependencies, no packaging. Runs directly from source on any Windows machine with Python 3.8+.
- **No Windows Service** — session 0 cannot show the overlay or lock the interactive desktop. Guard runs as a desktop process.
- The config is **HMAC-signed with a 32-byte secret key** generated at install time. Both the secret key and config sit in `C:\ProgramData\KDQN-TimeShield\` — the ACL blocks writes; the HMAC detects tampering.
