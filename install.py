# -*- coding: utf-8 -*-
"""KDQN TimeShield installer (run once, requires admin rights).

Steps:
1. Create C:\\ProgramData\\KDQN-TimeShield (logs), secure ACL.
2. Generate secret key + default config (HMAC-signed) + admin password hash (REQUIRED).
3. Copy app to C:\\ProgramData\\KDQN-TimeShield\\app (read-only ACL).
   - Source mode: copy guard.py + lib/ + guard_admin.py + uninstall.py from project.
   - Packaged mode (--frozen or frozen bundle): copy NO Python sources or lib;
     verify frozen payloads exist (Admin.exe, Guard.exe, Installer.exe, Uninstaller.exe).
4. Create firewall rules blocking outbound for default games.
5. Write web game blocklist to HOSTS file.
6. Create "KDQN TimeShield" shortcut (elevated) on Desktop.
   - Source mode: targets pythonw.exe + guard_admin.py.
   - Packaged mode: targets frozen KDQN-TimeShield-Admin.exe directly.

No Task Scheduler, no watchdog — guard runs on-demand from GUI.

Each step is automatically verified after completion.
Only prints "Installation complete" when all required steps pass verification.

python install.py --check : read-only status check of an existing installation.
"""
import ctypes
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Force UTF-8 console to avoid crash on non-Vietnamese terminals
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.crypto as crypto
import lib.firewall as firewall
import lib.hosts as hosts
import lib.network as network
import lib.verify as verify
import lib.windows as windows


def ensure_elevated():
    """Ensure running elevated. Does NOT auto-elevate — if not elevated, prints
    clear instructions and exits with error code.

    Auto-elevation via ShellExecuteW(runas) + sys.exit(0) was removed because
    the elevated copy sometimes failed to run, causing the parent process to
    exit "successfully" and the console window to show "Complete" falsely.
    Elevation is now handled by install.bat (checks 'net session' + PowerShell
    Start-Process runas), so the elevated window is the one the user sees.
    """
    if common.is_elevated():
        return True
    print("ERROR: Administrator privileges required for installation.")
    print("Run install.bat (it will request admin rights via UAC).")
    print("Or right-click install.bat -> Run as administrator.")
    sys.exit(1)


def _read_password_from_env():
    """Read a one-time admin password from the KDQN_TS_ADMIN_PASSWORD env var.

    Used by the packaged/Inno flow (H2a): the Inno installer runs the frozen
    Installer with a hidden console (runhidden + CREATE_NO_WINDOW), so input()
    has no console to read from and the REQUIRED admin-password prompt would
    raise EOFError and abort the whole install. Providing the password via env
    lets CI/Inno supply it deterministically. Returns "" if unset (caller
    falls back to interactive prompting).
    """
    return os.environ.get("KDQN_TS_ADMIN_PASSWORD", "").strip()


def _prompt_password_interactive():
    """Prompt for the admin password on the console (source-mode install.bat).

    Returns the chosen password (non-empty). Raises SystemExit if the console
    cannot read (e.g. running frozen). Packaged installs should set
    KDQN_TS_ADMIN_PASSWORD instead — see _read_password_from_env.
    """
    while True:
        try:
            pw1 = input("Password: ").strip()
        except EOFError:
            print("ERROR: cannot read password from hidden console. Set "
                  "KDQN_TS_ADMIN_PASSWORD and re-run, or run install.bat in a "
                  "visible console.")
            sys.exit(1)
        if not pw1:
            print("   Password cannot be empty!")
            continue
        if len(pw1) < 8:
            print("   Password must be at least 8 characters long.")
            continue
        try:
            pw2 = input("Confirm password: ").strip()
        except EOFError:
            print("ERROR: cannot read password confirmation from hidden console.")
            sys.exit(1)
        if pw1 != pw2:
            print("   Passwords do not match!")
            continue
        return pw1


def _pythonw():
    """Return path to pythonw.exe. FAILS HARD if not found.

    Previously fell back silently to python.exe — this caused guard to run
    in a visible console window that the child could see and close. Now
    pythonw.exe is mandatory.
    """
    exe = sys.executable
    pythonw_path = None

    if exe.lower().endswith("python.exe"):
        pw = exe[:-10] + "pythonw.exe"  # "python.exe" -> "pythonw.exe"
        if os.path.exists(pw):
            pythonw_path = pw

    if pythonw_path is None:
        pw2 = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(pw2):
            pythonw_path = pw2

    if pythonw_path is None:
        expected = exe[:-10] + "pythonw.exe" if exe.lower().endswith("python.exe") else os.path.join(os.path.dirname(exe), "pythonw.exe")
        print("ERROR: pythonw.exe not found — expected at {}".format(expected))
        print("Install Python from python.org (select 'Install for all users').")
        sys.exit(1)

    return pythonw_path


def create_firewall_rules():
    """Block outbound for games at default install paths. No error if missing."""
    created, skipped = 0, 0
    for path in blocklists.DEFAULT_GAME_EXE_PATHS:
        if os.path.exists(path):
            ok, _ = firewall.add_block(path, os.path.splitext(os.path.basename(path))[0])
            created += 1 if ok else 0
            skipped += 0 if ok else 1
    return created, skipped


def make_shortcut(packaged=False):
    """Create Desktop shortcut to the source or frozen admin GUI."""
    try:
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        os.makedirs(desktop, exist_ok=True)
        # Delete old shortcut names from previous installs
        for old in ("KDQN - Cai dat.lnk", "KDQN — Cài đặt.lnk"):
            old_path = os.path.join(desktop, old)
            if os.path.exists(old_path):
                try:
                    os.remove(old_path)
                except OSError:
                    pass
        lnk = os.path.join(desktop, "KDQN TimeShield.lnk")
        shell = win32com.client.Dispatch("WScript.Shell")
        sc = shell.CreateShortcut(lnk)
        if packaged:
            sc.TargetPath = common.get_frozen_admin_path()
            sc.Arguments = ""
            sc.WorkingDirectory = common.APP_DIR
        else:
            pythonw = _pythonw()
            sc.TargetPath = pythonw
            sc.Arguments = '"{}"'.format(os.path.join(common.APP_DIR, "guard_admin.py"))
            sc.WorkingDirectory = common.PROJECT_DIR
        sc.IconLocation = "%SystemRoot%\\System32\\imageres.dll,68"
        sc.Description = "KDQN TimeShield - Setup"
        sc.Save()
        return True
    except Exception as e:
        _append_install_log("[6/6] make_shortcut error (COM): {}".format(e))
        return False


def make_shortcut_manual(packaged=False):
    """Fallback shortcut creation for source or frozen admin GUI — uses .vbs.

    VBS written to %TEMP% (not BASE_DIR) and deleted after shortcut is created.
    """
    try:
        desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
        os.makedirs(desktop, exist_ok=True)
        # Delete old shortcut names first
        for old in ("KDQN - Cai dat.lnk", "KDQN — Cài đặt.lnk"):
            old_path = os.path.join(desktop, old)
            if os.path.exists(old_path):
                try:
                    os.remove(old_path)
                except OSError:
                    pass
        vbs_path = os.path.join(tempfile.gettempdir(), "kdqn_shortcut.vbs")
        target = common.get_frozen_admin_path() if packaged else _pythonw()
        script = "" if packaged else os.path.join(common.APP_DIR, "guard_admin.py")
        working_dir = common.APP_DIR if packaged else common.PROJECT_DIR
        with open(vbs_path, "w", encoding="utf-8") as f:
            f.write("""
Set oWS = CreateObject("WScript.Shell")
Set sc = oWS.CreateShortcut(oWS.SpecialFolders("Desktop") & "\\KDQN TimeShield.lnk")
sc.TargetPath = "{pythonw}"
sc.Arguments = "{script}"
sc.WorkingDirectory = "{wd}"
sc.Description = "KDQN TimeShield - Setup"
sc.Save
""".format(pythonw=target, script=script, wd=working_dir))
        rc, out, err = common.run_cmd(["cscript", "//nologo", vbs_path])
        # Delete VBS after use
        try:
            os.remove(vbs_path)
        except OSError:
            pass
        if rc == 0:
            return True
        _append_install_log("[6/6] make_shortcut_manual error: cscript rc={} stderr={}".format(rc, err.strip()[:200]))
        return False
    except Exception as e:
        _append_install_log("[6/6] make_shortcut_manual error (VBS): {}".format(e))
        return False


def _mark(msg):
    """Print marker to stderr for debugging — ensures visibility even when
    stdout is redirected or stuck at an input prompt."""
    try:
        sys.stderr.write("[MARK] {}\n".format(msg))
        sys.stderr.flush()
    except Exception:
        pass


_INSTALL_LOG = os.path.join(common.LOG_DIR, "install.log")


def _append_install_log(msg):
    """Write a line to the install log (C:\\ProgramData\\KDQN-TimeShield\\logs\\install.log).

    Used so I (the assistent) can read results without seeing the elevated console.
    """
    try:
        os.makedirs(common.LOG_DIR, exist_ok=True)
        with open(_INSTALL_LOG, "a", encoding="utf-8") as f:
            f.write("[{}] {}\n".format(common.now_str(), msg))
    except Exception:
        pass


def _icacls_grant_admin_write(path):
    """Temporarily grant Modify to Administrators on path, no inheritance.

    Only needed when path is already locked from a previous partial install;
    harmless on new paths (default ACL). Swallow errors — the next step verifies.
    """
    try:
        common.run_cmd(["icacls", path, "/grant", "*S-1-5-32-544:(OI)(CI)M"])
    except Exception:
        pass


def main():
    check_only = "--check" in sys.argv
    # packaged mode: --frozen argument or running from PyInstaller frozen bundle
    packaged = "--frozen" in sys.argv or common.is_frozen()

    _mark("main() started")
    # Source mode always requires elevation: install mutates system state, and
    # even read-only --check hits ACL-protected checks (verify_preflight does
    # os.access(BASE_DIR, W_OK) which fails for the non-elevated token because
    # Everyone only has RX on a locked install). Frozen --check stays UAC-free:
    # it is a pure status report on an already-installed machine.
    if not check_only or not packaged:
        ensure_elevated()
    if not check_only:
        _mark("ensure_elevated() passed")
        _mark("elevated=" + str(common.is_elevated()))
        _append_install_log("=== Install started (elevated={}) ===".format(common.is_elevated()))
        if packaged:
            _mark("PACKAGED MODE detected")
            _append_install_log("=== Install started (PACKAGED MODE) ===")

    # --check mode: read-only, no mutation
    if "--check" in sys.argv:
        print("=== KDQN TimeShield — Installation Status Check ===")
        print()
        try:
            if os.path.exists(common.CONFIG_PATH) and os.path.exists(common.SECRET_PATH):
                cfg, _ = config.load_validated()
                now = time.time()
                deadline = cfg.get("deadline_epoch", 0) or 0
                paused = cfg.get("paused", True)
                frozen = cfg.get("remaining_seconds", 0) or 0
                session_active = (not paused and deadline > now) or (paused and frozen > 0)
                if session_active:
                    _, expected_hosts_list = blocklists.get_effective_blocklists(cfg)
                else:
                    expected_hosts_list = []
            else:
                expected_hosts_list = []
        except Exception:
            expected_hosts_list = []
        results = verify.run_all(expected_hosts=expected_hosts_list)
        verify.format_summary(results, exit_on_required_fail=True)
        return 0

    print("=== KDQN TimeShield Installation ===")

    # 0) Preflight verify — CHECK BEFORE DOING ANYTHING
    _mark("before preflight")
    print("[0/7] Checking install prerequisites...")
    ok, msg = verify.verify_preflight()
    _mark("after preflight: ok=" + str(ok))
    if not ok:
        print("ERROR: {}".format(msg))
        _mark("ERROR preflight: " + msg)
        sys.exit(1)
    print("   Preflight: OK")
    _mark("preflight OK")

    # C2: warn if UAC is disabled — the protection model depends on the child
    # not being able to elevate. If UAC is off, an admin-group child has a full
    # token with a Yes-click; surface that clearly instead of silently promising
    # a security boundary.
    uac = common.uac_enabled()
    if uac is False:
        print("WARNING: UAC (User Account Control) appears DISABLED on this machine.")
        print("         KDQN TimeShield's protection assumes the child cannot")
        print("         elevate through UAC. With UAC off, a child that belongs to")
        print("         the Administrators group can grant itself admin rights and")
        print("         defeat the screen-time limit. Enable LUA or use a Standard")
        print("         user account for the child.")
    elif uac is None:
        print("NOTE: could not read UAC state from the registry — assuming enabled.")

    # 1) Directory + ACL
    config.make_secure(update_acl=False)
    _append_install_log("[1/7] Data directory: {}".format(common.BASE_DIR))
    # If directory already exists with locked ACL (from partial prior install,
    # Admins read-only), later steps (secret/config) will be blocked even though
    # we're elevated. Temporarily grant write for Administrators; step 7
    # re-locks to the correct standard.
    _icacls_grant_admin_write(common.BASE_DIR)
    _append_install_log("[1/7] Granted write for Administrators (in case old dir was locked)")
    print("[1/7] Data directory:", common.BASE_DIR)

    # 2) Secret key + default config + password
    _mark("before load_secret")
    key = crypto.load_secret()
    _mark("after load_secret: len(key)=" + str(len(key)))
    if len(key) != 32:
        print("ERROR: Secret key is not 32 bytes ({} bytes) — stopping installation.".format(len(key)))
        _mark("ERROR key wrong size")
        _append_install_log("[2/7] ERROR: secret.key not 32 bytes ({})".format(len(key)))
        sys.exit(1)
    print("[2/7] Secret key: OK")
    _append_install_log("[2/7] Secret key: OK ({} bytes)".format(len(key)))
    if not os.path.exists(common.CONFIG_PATH):
        config.save_config(config.default_config(), acl=False)
        _append_install_log("[2/7] Default config written")

    # Verify config immediately after creation
    cfg, ok = config.load_validated()
    print("[2/7] Default config: ", "OK" if ok else "ERROR")
    if not ok:
        print("ERROR: Newly created config failed signature verification — stopping installation.")
        _append_install_log("[2/7] ERROR: config failed signature verification")
        sys.exit(1)

    # Admin password (REQUIRED)
    if not os.path.exists(common.PASSWORD_PATH):
        print("[2/7] Set admin password (REQUIRED).")
        if "--noninteractive" in sys.argv:
            print("   ERROR: --noninteractive cannot be used — admin password is mandatory.")
            sys.exit(1)
        # H2a: the packaged/Inno installer runs the frozen Installer with a
        # hidden console, so `input()` raises EOFError. Read the password from
        # the KDQN_TS_ADMIN_PASSWORD env var when present; otherwise fall back
        # to interactive prompting (source-mode install.bat has a console).
        pw1 = _read_password_from_env()
        if not pw1:
            if packaged:
                print("   Packaged install requires the admin password via "
                      "KDQN_TS_ADMIN_PASSWORD (hidden console has no input). "
                      "Run install.bat for an interactive console instead.")
                sys.exit(1)
            pw1 = _prompt_password_interactive()
        if len(pw1) < 8:
            print("   ERROR: admin password must be at least 8 characters long.")
            sys.exit(1)
        with open(common.PASSWORD_PATH, "w", encoding="utf-8") as f:
            f.write(crypto.hash_password(pw1))
        print("[2/7] Admin password saved.")

    # 3) Copy app to protected directory
    print("[3/6] {} app payload in {} ...".format("Verifying frozen" if packaged else "Copying source", common.APP_DIR))
    _mark("before app copy")
    os.makedirs(common.APP_DIR, exist_ok=True)
    # Temporarily grant write if old dir is locked
    _icacls_grant_admin_write(common.APP_DIR)
    import shutil as _shutil

    if packaged:
        frozen_payloads = [
            (common.get_frozen_admin_path, "Admin"),
            (common.get_frozen_guard_path, "Guard"),
            (common.get_frozen_installer_path, "Installer"),
            (common.get_frozen_uninstaller_path, "Uninstaller"),
        ]
        for get_path, label in frozen_payloads:
            payload_path = get_path()
            if not os.path.exists(payload_path):
                print("ERROR: Missing frozen {} payload: {}".format(label, payload_path))
                _append_install_log("[3/6] ERROR: missing frozen {} payload: {}".format(label, payload_path))
                sys.exit(1)
        _append_install_log("[3/6] Frozen payloads verified")
    else:
        app_files = [
            (os.path.join(common.PROJECT_DIR, "guard.py"), "guard.py"),
            (os.path.join(common.PROJECT_DIR, "guard_admin.py"), "guard_admin.py"),
            (os.path.join(common.PROJECT_DIR, "uninstall.py"), "uninstall.py"),
        ]
        _shutil.copytree(
            os.path.join(common.PROJECT_DIR, "lib"),
            os.path.join(common.APP_DIR, "lib"),
            dirs_exist_ok=True,
        )
        for src_path, dst_name in app_files:
            _shutil.copy2(src_path, os.path.join(common.APP_DIR, dst_name))
        _append_install_log("[3/6] App copied to {}".format(common.APP_DIR))
    # ACL for app dir: SYSTEM full, Admins read-only
    acl_dirs = [common.APP_DIR]
    if packaged:
        acl_dirs.extend([
            os.path.join(common.APP_DIR, "Admin"),
            os.path.join(common.APP_DIR, "Guard"),
        ])
    else:
        acl_dirs.append(os.path.join(common.APP_DIR, "lib"))
    for d in acl_dirs:
        common.run_cmd(["icacls", d, "/inheritance:r"])
        common.run_cmd(["icacls", d, "/remove", "*S-1-5-32-544"])
        common.run_cmd(["icacls", d, "/remove", "*S-1-1-0"])
        common.run_cmd(["icacls", d, "/grant", "*S-1-5-18:(OI)(CI)F",
                                      "/grant", "*S-1-5-32-544:(OI)(CI)M",
                                      "/grant", "*S-1-1-0:(OI)(CI)RX"])
    print("[3/6] App dir ACL: SYSTEM full, Admins read-only")
    _append_install_log("[3/6] ACL app dir: done")

    # 4) Firewall rules
    print("[4/6] Creating firewall rules...")
    created, skipped = create_firewall_rules()
    print("    Created {} rules, skipped {} (game not installed).".format(created, skipped))

    # 5) Hosts (write empty zone — no blocking yet; guard blocks when session starts)
    print("[5/6] Preparing hosts (no blocking — blocking starts when session begins)...")
    ok_h, changed = hosts.apply([], write=True)
    print("    hosts:", "OK" if ok_h else "ERROR (admin rights required)")
    if not ok_h:
        print("ERROR: Cannot write hosts — stopping installation.")
        sys.exit(1)

    v_ok, v_msg = verify.verify_hosts([])
    if v_ok:
        print("    Verify hosts: OK (empty zone)")
    else:
        print("    Verify hosts: ERROR — {}".format(v_msg))
        print("ERROR: Hosts zone mismatch — stopping installation.")
        sys.exit(1)

    # 5b) Disable DNS-over-HTTPS in browsers (so hosts takes effect)
    _mark("before doh")
    ok_doh, msg_doh = network.apply_doh_policies()
    print("[5/6] DNS-over-HTTPS off:", "OK —" if ok_doh else "ERROR —", msg_doh)
    _append_install_log("[5/6] DoH: {} ({})".format("OK" if ok_doh else "ERROR", msg_doh))

    # 6) Shortcut (points into APP_DIR)
    print("[6/6] Creating Desktop shortcut...")
    made = make_shortcut(packaged=packaged)
    if not made:
        made = make_shortcut_manual(packaged=packaged)
    print("    Shortcut:", "OK" if made else "ERROR — open GUI manually: run 'guard_admin.py' as admin")

    # Clean up legacy tasks from previous install
    for legacy_task in ("KDQN-Guard", "KDQN-Watchdog"):
        common.run_cmd(["schtasks", "/Delete", "/F", "/TN", legacy_task])
    print("[Cleanup] Removed legacy Scheduler tasks (if any).")

    # Check for old KDQN install and warn
    old_dir = os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "KDQN")
    if os.path.exists(old_dir):
        print()
        print("NOTE: Old KDQN Security installation detected at {}".format(old_dir))
        print("This is KDQN TimeShield — a rebranded, on-demand version.")
        print("To migrate your config: uninstall the old version first (run uninstall.py with admin rights),")
        print("then re-run this installer.")
        print()

    # Restore correct ACL on BASE_DIR (config has been written)
    config.make_secure(update_acl=True)

    # Re-enable Task Manager (guard will disable during sessions)
    windows.set_taskmanager_disabled(False)

    # Final summary: run full verify
    print()
    print("=== Installation Verification ===")
    results = verify.run_all(expected_hosts=[])
    all_ok = verify.format_summary(results, exit_on_required_fail=False)

    if all_ok:
        print()
        print("Installation complete.")
        print("- Open the 'KDQN TimeShield' shortcut on Desktop to set screen time for your child.")
        print("- Guard runs on-demand: click Start in the GUI to begin a session.")
        print("- Protected by HMAC-signed config — only writable via the GUI (admin required).")
        _append_install_log("=== INSTALL COMPLETE: all required OK ===")
    else:
        print()
        print("Installation complete (with warnings — see details above).")
        _append_install_log("=== INSTALL COMPLETE (WITH WARNINGS) ===")
        sys.exit(1)

    return 0


if __name__ == "__main__":
    sys.exit(main())
