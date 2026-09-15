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

Download and run `KDQN-TimeShield-Setup.exe` as an administrator. If an older or partial `KDQN-TimeShield` installation or the former `KDQN` installation is detected, Setup first runs its protected recovery component, asks for the relevant existing admin password when available, removes the old protection state, and only then copies the new payload. The installer installs the five runtime entrypoints under `C:\ProgramData\KDQN-TimeShield\app`, including the separate always-on-top countdown overlay, and creates the Desktop shortcut. A packaged target requires **no Python installation and no source `.py` files**. The installer generates the machine secret at install time; no secret is embedded in the build.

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

> **If you had KDQN Security (old version) installed:** this installer detects the old
`C:\ProgramData\KDQN` installation, asks for its existing admin password, removes its
tasks, firewall rules, hosts block, policies, and protected files, then installs this version.

After installation, blocking is enabled immediately and the protected
`KDQN-TimeShield-Guard` Task Scheduler task keeps the headless guard running.
The GUI changes signed state; it does not own, spawn, or kill the guard.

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
- Tab **"\U0001f3ae Block Games"**: add **process names** (e.g. `tiktok`) or use **"Browse..."** to select a specific `.exe`; selected paths get a stronger firewall rule and can be removed separately.
- Tab **"\U0001f310 Block Web Games"**: add **domains** (e.g. `fnafworld.com`), click **"Apply hosts now"**.
- The System tab shows **Blocking: ON/OFF**. Turning it off requires the admin password and disables
  configured process, hosts, and KDQN firewall enforcement without changing the timer. Turning it on
  restores the same configured blocklists.

---

## How protection works (why your child can't disable it)

| Requirement | How it's achieved |
|---|---|
| Can't kill the guard | Guard runs as **SYSTEM** from the protected `KDQN-TimeShield-Guard` Task Scheduler task, restarts after eligible failures, and uses a global singleton lock. Task Manager is hardened by the guard. |
| Can't edit / reset the timer | Config is **HMAC-SHA256-signed** with a secret key. Unauthorized edits → guard enters **safe mode** (lock + block everything) until you reset via GUI. Config file is **ACL-protected** against writes. |
| Can't change the clock to bypass the deadline | Guard cross-checks `time.time()` with `time.monotonic()`. Abnormal clock jumps → lock + log. (Changing the clock also requires admin rights.) |
| Can't open the GUI / pause | GUI only runs **elevated** (UAC + admin password). Sensitive buttons (Pause, Resume, Reset, Uninstall, game/web edits) require **password re-entry**. GUI auto-locks after 3 minutes of inactivity. |
| Can't re-enter after time expires | Deadline and expiry state are persisted. At expiry the guard locks the workstation; after login the completed expiry state prevents a repeat lock for the same timer while blocking remains active. |

---

## Safety & threat model

KDQN TimeShield assumes the child **does not know the admin password** and therefore **cannot elevate through UAC**. Under this model:

- **Process blocking:** `taskkill` stops configured blacklisted processes every 2 seconds. Prefer **firewall path rules** (stronger — rename-resistant).
- **Web blocking:** configured domains (including their common `www` alias) are routed to IPv4 and IPv6 sink addresses via the `hosts` file. The persistent guard re-enforces the selected state on startup and periodically.
- **DNS-over-HTTPS off:** DoH in Chrome/Edge/Firefox/Opera is disabled via registry policy to ensure `hosts` takes effect.
- **Anti-tamper:** `C:\ProgramData\KDQN-TimeShield\config.json` is ACL + HMAC double-protected. Tampered config → safe mode (lock + block everything).

**Known limits (stated honestly):**

- Process-name blocking (`taskkill /IM`) is trivially bypassed by renaming the game `.exe`. **Firewall path rules** are the stronger layer.
- `hosts` only blocks plain DNS. The child could switch to a custom DNS, use DoH (if policy is removed), or use a VPN/direct IP to bypass.
- A child with admin knowledge (knowing the password, booting from USB, reinstalling Windows) cannot be stopped by any software. This is a physical access limitation, not a KDQN TimeShield limitation.
- The Task Scheduler task restarts the guard after eligible failures. If an OS boundary still fails (for example a disabled/missing task or denied hosts write), diagnostics and logs report the affected channel; software cannot stop a fully privileged administrator.

---

## Checking the system

- **Is guard running?** Open the GUI → **System** → **Diagnostics**, or query the `KDQN-TimeShield-Guard` task. The guard is headless and is not started by the GUI.
- **Logs:** GUI → tab **"\U0001f4cb Log"**. Runtime logs are at `C:\ProgramData\KDQN-TimeShield\logs\`. Upgrade and uninstall diagnostics are kept outside removable data at `C:\ProgramData\KDQN-TimeShield-setup.log` and `C:\ProgramData\KDQN-TimeShield-uninstall.log`; Setup and bootstrap diagnostics are also copied to `%TEMP%` so a failed recovery remains visible even when the old payload is locked or removed. Bootstrap failures use names with a `-bootstrap` suffix.
- **Test the timer:** set 1–2 minutes and watch. Keep your admin password ready to log back in.

---

## Uninstall

- Open the GUI → tab **"⚙ System"** → **"Uninstall"** (or run `uninstall.bat` / `uninstall.py` with admin rights).
- Cleans up: the current Task Scheduler task (disabled/ended/deleted first), running Guard/Admin/Overlay processes, data dir, app dir, firewall rules, hosts block zone, legacy task names, shortcut, and re-enables Task Manager. If a managed process cannot be stopped safely, uninstall aborts before deleting the payload.
- **If you had the old KDQN Security installed:** the recovery step also removes its
`C:\ProgramData\KDQN` data and payload after validating the old admin password.

---

## Repository structure

```
kdqn_timeshield/
  install.bat / install.py   # one-time installation
  uninstall.bat / uninstall.py  # uninstall
  guard.py                   # persistent headless guard (blocking + lock)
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
    tasks.py                 # current Task Scheduler authority
    network.py               # DNS-over-HTTPS suppression
    verify.py                # read-only install verification
```

## Notes

- **Python only** — no pip dependencies. Source mode needs Python 3.8+; packaged mode needs no Python at runtime.
- **No Windows Service** — the guard uses one protected Task Scheduler task so it can run in the interactive desktop context and call `LockWorkStation`.
- The config is **HMAC-signed with a 32-byte secret key** generated at install time. Both the secret key and config sit in `C:\ProgramData\KDQN-TimeShield\` — the ACL blocks ordinary data writes while allowing only an elevated Administrator to maintain the ACL for GUI saves; the HMAC detects tampering.
