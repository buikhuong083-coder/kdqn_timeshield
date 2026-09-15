"""RFC-001 state and pure guard lifecycle tests.

All filesystem tests use temporary files and patch the signing-key adapter.
No test invokes hosts, firewall, registry, Task Scheduler, or LockWorkStation.
"""
import base64
import ctypes
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import guard
import lib.blocklists as blocklists
import lib.common as common
import lib.config as config
import lib.crypto as crypto
import lib.firewall as firewall
import lib.tasks as tasks
import install
import uninstall
import lib.hosts as hosts
import lib.windows as windows
import guard_admin


class InstallerBatchTests(unittest.TestCase):
    def _run_batch_fragment(self, directory, programfiles, localappdata=None):
        with open(os.path.join(ROOT, "install.bat"), "r", encoding="utf-8") as stream:
            source = stream.read()
        run_section = source[source.index("\n:run") + 1:]
        run_section = run_section.replace("%PROGRAMFILES(X86)%", "%TEST_PROGRAMFILES_X86%")
        run_section = run_section.replace("%PROGRAMW6432%", "%TEST_PROGRAMW6432%")
        run_section = run_section.replace("%PROGRAMFILES%", "%TEST_PROGRAMFILES%")
        run_section = run_section.replace("pause >nul", "rem pause")
        run_section = run_section.replace("pause", "rem pause")
        batch_path = os.path.join(directory, "install-fixture.bat")
        with open(batch_path, "w", encoding="utf-8", newline="") as stream:
            stream.write("@echo off\r\n")
            stream.write(run_section.replace("\n", "\r\n"))

        with open(os.path.join(directory, "install.py"), "w", encoding="ascii") as stream:
            stream.write("import sys\nprint('fixture installer: ' + sys.executable)\nsys.exit(1)\n")

        environment = os.environ.copy()
        environment.update({
            "ERRORLEVEL": ".",
            "TEST_PROGRAMFILES": programfiles,
            "TEST_PROGRAMW6432": os.path.join(directory, "Program Files W6432"),
            "TEST_PROGRAMFILES_X86": os.path.join(directory, "Program Files (x86)"),
            "PYTHONHOME": getattr(sys, "base_prefix", sys.prefix),
        })
        if localappdata is not None:
            environment["LOCALAPPDATA"] = localappdata
        environment["PATH"] = os.path.dirname(sys.executable) + os.pathsep + environment.get("PATH", "")

        command = [
            os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe"),
            "/d",
            "/c",
            "call",
            batch_path,
        ]
        return subprocess.run(
            command,
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="oem",
            errors="replace",
        )

    def _copy_python(self, candidate_dir):
        os.makedirs(candidate_dir)
        try:
            shutil.copy2(sys.executable, os.path.join(candidate_dir, "python.exe"))
            shutil.copy2(
                os.path.join(os.path.dirname(sys.executable), "pythonw.exe"),
                os.path.join(candidate_dir, "pythonw.exe"),
            )
            for name in os.listdir(os.path.dirname(sys.executable)):
                if name.lower().startswith("python") and name.lower().endswith(".dll"):
                    shutil.copy2(
                        os.path.join(os.path.dirname(sys.executable), name),
                        os.path.join(candidate_dir, name),
                    )
            pth_name = "python{}{}._pth".format(
                sys.version_info.major,
                sys.version_info.minor,
            )
            with open(os.path.join(candidate_dir, pth_name), "w", encoding="ascii") as stream:
                stream.write(os.path.join(sys.base_prefix, pth_name[:-5] + ".zip") + "\n")
                stream.write(os.path.join(sys.base_prefix, "Lib") + "\n")
                stream.write(os.path.join(sys.base_prefix, "DLLs") + "\n")
                stream.write("import site\n")
        except OSError as exc:
            self.skipTest("Python executable fixture cannot be copied: {}".format(exc))

    def _copy_python_candidate(self, directory, version):
        candidate_dir = os.path.join(directory, "Program Files", "Python{}".format(version))
        self._copy_python(candidate_dir)
        return os.path.join(directory, "Program Files")

    def test_batch_runs_all_users_python_and_handles_shadowed_errorlevel(self):
        if os.name != "nt":
            self.skipTest("install.bat requires Windows cmd.exe")
        with tempfile.TemporaryDirectory() as directory:
            programfiles = self._copy_python_candidate(directory, "311")
            result = self._run_batch_fragment(directory, programfiles)
            selected = os.path.join(programfiles, "Python311", "python.exe")

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("fixture installer: {}".format(selected), result.stdout)
        self.assertIn("ERROR: Installer failed. See details above.", result.stdout)
        self.assertNotIn(". was unexpected at this time.", result.stdout)

    def test_batch_skips_broken_protected_python(self):
        if os.name != "nt":
            self.skipTest("install.bat requires Windows cmd.exe")
        with tempfile.TemporaryDirectory() as directory:
            programfiles = os.path.join(directory, "Program Files")
            broken_dir = os.path.join(programfiles, "Python312")
            self._copy_python(broken_dir)
            with open(
                os.path.join(
                    broken_dir,
                    "python{}{}._pth".format(
                        sys.version_info.major,
                        sys.version_info.minor,
                    ),
                ),
                "w",
                encoding="ascii",
            ) as stream:
                stream.write("# deliberately missing stdlib\n.\n")
            self._copy_python_candidate(directory, "313")
            result = self._run_batch_fragment(directory, programfiles)
            selected = os.path.join(programfiles, "Python313", "python.exe")

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("fixture installer: {}".format(selected), result.stdout)
        self.assertNotIn(". was unexpected at this time.", result.stdout)

    def test_batch_does_not_fallback_to_appdata_python(self):
        if os.name != "nt":
            self.skipTest("install.bat requires Windows cmd.exe")
        with tempfile.TemporaryDirectory() as directory:
            appdata = os.path.join(directory, "AppData", "Programs", "Python")
            appdata_python = os.path.join(appdata, "Python312")
            self._copy_python(appdata_python)
            result = self._run_batch_fragment(
                directory,
                os.path.join(directory, "No protected Python"),
                localappdata=appdata,
            )

        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("PYTHON NOT FOUND. Install Python 3.x for all users under Program Files with Tkinter.", result.stdout)
        self.assertNotIn("fixture installer:", result.stdout)
        self.assertNotIn(". was unexpected at this time.", result.stdout)


class LoggingFallbackTests(unittest.TestCase):
    def test_common_log_falls_back_when_programdata_log_is_unwritable(self):
        with tempfile.TemporaryDirectory() as directory:
            blocked_log_dir = os.path.join(directory, "not-a-directory")
            with open(blocked_log_dir, "w", encoding="ascii") as stream:
                stream.write("block")
            with mock.patch.object(common, "LOG_DIR", blocked_log_dir), \
                    mock.patch.object(common.tempfile, "gettempdir", return_value=directory), \
                    mock.patch.object(common.sys, "stderr", io.StringIO()):
                common.log("fallback evidence", tag="TEST")
            fallback_dir = os.path.join(directory, "KDQN-TimeShield")
            fallback_files = os.listdir(fallback_dir)
            self.assertEqual(len(fallback_files), 1)
            with open(os.path.join(fallback_dir, fallback_files[0]), "r", encoding="utf-8") as stream:
                self.assertIn("fallback evidence", stream.read())

    def test_uninstall_logs_before_elevation_and_keeps_external_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(uninstall.common, "PROGRAMDATA", directory), \
                    mock.patch.object(uninstall.tempfile, "gettempdir", return_value=directory), \
                    mock.patch.object(uninstall.common, "log"), \
                    mock.patch.object(uninstall, "ensure_elevated", side_effect=SystemExit(1)):
                self.assertEqual(uninstall.main(), 1)

            path = os.path.join(directory, "KDQN-TimeShield-uninstall.log")
            with open(path, "r", encoding="utf-8") as stream:
                content = stream.read()
            self.assertIn("uninstaller entry", content)
            self.assertIn("uninstaller stopped with SystemExit(1)", content)

    def test_uninstall_main_normalizes_exit_contract(self):
        with mock.patch.object(uninstall, "_main_impl", return_value=None):
            self.assertEqual(uninstall.main(), 0)
        with mock.patch.object(uninstall, "_main_impl", return_value="invalid"):
            self.assertEqual(uninstall.main(), 1)
        with mock.patch.object(uninstall, "_main_impl", side_effect=SystemExit(7)):
            self.assertEqual(uninstall.main(), 7)

    def test_recovery_writes_machine_readable_failure_result(self):
        original_argv = uninstall.sys.argv[:]
        try:
            with tempfile.TemporaryDirectory() as directory:
                result_path = os.path.join(directory, "recovery-result.txt")
                uninstall.sys.argv = [
                    "recovery_bootstrap.py",
                    "--recovery",
                    "--result-file",
                    result_path,
                ]
                with mock.patch.object(uninstall, "_main_impl", return_value=1), \
                        mock.patch.object(uninstall, "_write_external_uninstall_log"):
                    self.assertEqual(uninstall.main(), 1)
                with open(result_path, "r", encoding="utf-8") as stream:
                    content = stream.read()
                self.assertIn("status=failed", content)
                self.assertIn("stage=startup", content)
                self.assertIn("exit_code=1", content)
                self.assertIn("pid_role=uninstaller", content)
                self.assertIn("recovery_pid=", content)
        finally:
            uninstall.sys.argv = original_argv

    def test_recovery_writes_exception_stage_and_detail(self):
        original_argv = uninstall.sys.argv[:]
        try:
            with tempfile.TemporaryDirectory() as directory:
                result_path = os.path.join(directory, "recovery-result.txt")
                uninstall.sys.argv = [
                    "recovery_bootstrap.py",
                    "--recovery",
                    "--result-file={}".format(result_path),
                ]
                def fail_after_stage():
                    uninstall._set_recovery_stage("process-stop", "tasklist inspection")
                    raise RuntimeError("diagnostic failure")

                with mock.patch.object(
                    uninstall, "_main_impl", side_effect=fail_after_stage
                ), mock.patch.object(uninstall, "_write_external_uninstall_log"):
                    self.assertEqual(uninstall.main(), 1)
                with open(result_path, "r", encoding="utf-8") as stream:
                    content = stream.read()
                self.assertIn("status=failed", content)
                self.assertIn("stage=process-stop", content)
                self.assertIn("detail=RuntimeError: diagnostic failure", content)
                self.assertIn("diagnostic failure", content)
        finally:
            uninstall.sys.argv = original_argv

    def test_recovery_and_uninstall_bootstraps_catch_base_exceptions(self):
        for name in ("recovery_bootstrap.py", "uninstall_bootstrap.py"):
            with open(os.path.join(ROOT, "packaging", name), "r", encoding="utf-8") as stream:
                source = stream.read()
            self.assertIn("except BaseException as exc", source)
            self.assertIn("exit_code = 1", source)

    def test_inno_recovery_reports_result_file_details(self):
        with open(os.path.join(ROOT, "packaging", "kdqn-timeshield.iss"), "r", encoding="utf-8") as stream:
            source = stream.read()
        self.assertIn("RecoveryResultPath", source)
        self.assertIn("--result-file", source)
        self.assertIn("RecoveryFailureDetail", source)
        self.assertIn("SysErrorMessage", source)
        self.assertIn("ShowErrorWithCopy", source)
        self.assertIn("CopySetupErrorClick", source)
        self.assertIn("WM_COPY", source)
        self.assertIn("SetupErrorMemo.SelectAll", source)

    def test_uninstall_task_missing_accepts_vietnamese_error_text(self):
        self.assertTrue(uninstall._task_missing("LỖI: không tìm thấy tác vụ đã chỉ định"))

    def test_uninstall_external_log_writes_programdata_and_temp_copies(self):
        with tempfile.TemporaryDirectory() as directory:
            programdata = os.path.join(directory, "programdata")
            temp_dir = os.path.join(directory, "temp")
            with mock.patch.object(uninstall.common, "PROGRAMDATA", programdata), \
                    mock.patch.object(uninstall.tempfile, "gettempdir", return_value=temp_dir):
                uninstall._write_external_uninstall_log("redundant log evidence\n")

            programdata_log = os.path.join(programdata, "KDQN-TimeShield-uninstall.log")
            temp_log = os.path.join(temp_dir, "KDQN-TimeShield-uninstall.log")
            with open(programdata_log, "r", encoding="utf-8") as stream:
                self.assertIn("redundant log evidence", stream.read())
            with open(temp_log, "r", encoding="utf-8") as stream:
                self.assertIn("redundant log evidence", stream.read())

    def test_uninstall_external_only_log_does_not_recreate_payload_log_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(uninstall.common, "log") as install_log, \
                    mock.patch.object(uninstall, "_write_external_uninstall_log"):
                uninstall._log_uninstall("after payload removal", external_only=True)
        install_log.assert_not_called()

    def test_legacy_only_cleanup_never_writes_internal_log_after_payload_phase(self):
        original_argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--legacy"]
        late_logs = []
        cleanup_started = [False]

        def record_log(message, tag="KDQN-TS"):
            if cleanup_started[0]:
                late_logs.append((tag, message))

        def remove_payload(*_args, **_kwargs):
            cleanup_started[0] = True
            return True, "payload"

        try:
            with mock.patch.object(uninstall, "ensure_elevated"), \
                    mock.patch.object(uninstall, "authorize_uninstall", return_value=True), \
                    mock.patch.object(uninstall, "_cleanup_legacy_tasks", return_value=(True, "legacy")), \
                    mock.patch.object(uninstall, "stop_current_task", return_value=(True, "stopped")), \
                    mock.patch.object(uninstall, "delete_current_task", return_value=(True, "deleted")), \
                    mock.patch.object(uninstall.hosts, "remove_managed_zones", return_value=(True, False)), \
                    mock.patch.object(uninstall, "_remove_legacy_firewall_rules", return_value=(True, "legacy firewall")), \
                    mock.patch.object(uninstall.windows, "set_taskmanager_disabled"), \
                    mock.patch.object(uninstall.windows, "set_legacy_taskmanager_disabled"), \
                    mock.patch.object(uninstall.network, "remove_doh_policies"), \
                    mock.patch.object(uninstall.windows, "unregister_overlay_autostart"), \
                    mock.patch.object(uninstall, "_remove_payload", side_effect=remove_payload), \
                    mock.patch.object(uninstall, "_remove_data", return_value=(True, "data")), \
                    mock.patch.object(uninstall, "_remove_shortcut", return_value=(True, "shortcut")), \
                    mock.patch.object(uninstall.common, "log", side_effect=record_log), \
                    mock.patch.object(uninstall, "_write_external_uninstall_log"):
                self.assertEqual(uninstall.main(), 0)
        finally:
            uninstall.sys.argv = original_argv

        self.assertEqual(late_logs, [])


class HostsAdapterTests(unittest.TestCase):
    def test_apply_writes_ipv4_ipv6_and_www_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "hosts")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("127.0.0.1 localhost\n")

            with mock.patch.object(hosts, "HOSTS_PATH", path), \
                    mock.patch.object(hosts.common, "run_cmd", return_value=(0, "", "")) as run_cmd:
                ok, changed = hosts.apply(["gamevui.vn"], write=True)

            self.assertTrue(ok)
            self.assertTrue(changed)
            with open(path, "r", encoding="utf-8") as stream:
                content = stream.read()
            self.assertIn("0.0.0.0 gamevui.vn", content)
            self.assertIn(":: gamevui.vn", content)
            self.assertIn("0.0.0.0 www.gamevui.vn", content)
            self.assertIn(":: www.gamevui.vn", content)
            run_cmd.assert_called_once_with(["ipconfig", "/flushdns"], timeout=30)

    def test_read_only_detects_old_ipv4_only_zone(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "hosts")
            old_zone = (
                hosts.MARKER_START + "\n"
                + "0.0.0.0 gamevui.vn\n"
                + hosts.MARKER_END + "\n"
            )
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(old_zone)

            with mock.patch.object(hosts, "HOSTS_PATH", path):
                ok, changed = hosts.apply(["gamevui.vn"], write=False)

            self.assertTrue(ok)
            self.assertTrue(changed)

    def test_current_deduplicates_ipv4_and_ipv6_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "hosts")
            content = (
                hosts.MARKER_START + "\n"
                + "0.0.0.0 gamevui.vn\n"
                + ":: gamevui.vn\n"
                + hosts.MARKER_END + "\n"
            )
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(content)

            with mock.patch.object(hosts, "HOSTS_PATH", path):
                self.assertEqual(hosts.current(), ["gamevui.vn"])


class ConfigFixtureMixin:
    def setUp(self):
        self.key = b"k" * 32

    def signed(self, values=None):
        cfg = config.default_config()
        if values:
            cfg.update(values)
        cfg.pop("signature", None)
        cfg["signature"] = crypto.sign(cfg, self.key)
        return cfg

    def write_json(self, directory, cfg, name="config.json"):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(cfg, stream)
        return path


class ConfigLifecycleTests(ConfigFixtureMixin, unittest.TestCase):
    def test_default_config_has_enabled_blocking_and_no_expiry(self):
        cfg = config.default_config()

        self.assertIs(cfg["blocking_enabled"], True)
        self.assertEqual(cfg["expiry_lock_state"], "none")

    def test_valid_legacy_config_is_normalized_without_losing_custom_state(self):
        legacy = self.signed({
            "blocklist": ["custom-game"],
            "web_blocklist": ["custom.example"],
            "discord_blocked": False,
            "remaining_seconds": 42,
            "deadline_epoch": 100,
            "session_started_epoch": 50,
            "paused": False,
        })
        legacy.pop("blocking_enabled")
        legacy.pop("expiry_lock_state")
        legacy.pop("signature")
        legacy["signature"] = crypto.sign(legacy, self.key)

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_json(directory, legacy)
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key), \
                    mock.patch.object(config.common, "log") as log:
                normalized, ok = config.load_validated(path, now=100)

        self.assertTrue(ok)
        self.assertIs(normalized["blocking_enabled"], True)
        self.assertEqual(normalized["expiry_lock_state"], "locked")
        self.assertEqual(normalized["blocklist"], ["custom-game"])
        self.assertEqual(normalized["web_blocklist"], ["custom.example"])
        self.assertIs(normalized["discord_blocked"], False)
        self.assertEqual(normalized["remaining_seconds"], 42)
        self.assertEqual(normalized["session_started_epoch"], 50)
        log.assert_called_once()
        self.assertIn("expired legacy timer", log.call_args.args[0])

    def test_valid_legacy_running_and_paused_timers_get_no_expiry_lock(self):
        cases = [
            {"paused": False, "deadline_epoch": 200, "remaining_seconds": 100},
            {"paused": True, "deadline_epoch": 0, "remaining_seconds": 100},
            {"paused": True, "deadline_epoch": 0, "remaining_seconds": 0},
        ]

        with tempfile.TemporaryDirectory() as directory:
            for index, timer in enumerate(cases):
                path = self.write_json(directory, self.signed(timer), "config-{}.json".format(index))
                with mock.patch.object(config.crypto, "load_secret", return_value=self.key):
                    normalized, ok = config.load_validated(path, now=100)
                self.assertTrue(ok)
                self.assertEqual(normalized["expiry_lock_state"], "none")

    def test_invalid_signature_uses_only_trusted_builtin_defaults(self):
        tampered = self.signed({
            "blocking_enabled": False,
            "expiry_lock_state": "locked",
            "blocklist": ["attacker-process"],
            "web_blocklist": ["attacker.example"],
            "discord_blocked": False,
            "remaining_seconds": 9999,
            "deadline_epoch": 9999,
            "paused": False,
        })
        tampered["blocklist"] = ["attacker-process-changed"]

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_json(directory, tampered)
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key):
                safe, ok = config.load_validated(path, now=100)

        self.assertFalse(ok)
        self.assertIs(safe["blocking_enabled"], True)
        self.assertEqual(safe["expiry_lock_state"], "pending")
        self.assertEqual(safe["blocklist"], list(blocklists.DEFAULT_BLOCKED_PROCESSES))
        self.assertEqual(safe["web_blocklist"], list(blocklists.DEFAULT_WEB_BLOCKLIST))
        self.assertIs(safe["discord_blocked"], True)
        self.assertNotIn("attacker-process", safe["blocklist"])
        self.assertNotIn("attacker.example", safe["web_blocklist"])
        self.assertEqual(safe["remaining_seconds"], 0)
        self.assertEqual(safe["deadline_epoch"], 0)

    def test_signed_malformed_lifecycle_config_fails_safe(self):
        malformed = self.signed({
            "blocking_enabled": "false",
            "expiry_lock_state": "mystery",
            "blocklist": "not-a-list",
        })

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_json(directory, malformed)
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key):
                safe, ok = config.load_validated(path)

        self.assertFalse(ok)
        self.assertEqual(safe["blocklist"], list(blocklists.DEFAULT_BLOCKED_PROCESSES))
        self.assertEqual(safe["web_blocklist"], list(blocklists.DEFAULT_WEB_BLOCKLIST))
        self.assertIs(safe["blocking_enabled"], True)
        self.assertEqual(safe["expiry_lock_state"], "pending")

    def test_explicit_null_lifecycle_state_fails_safe(self):
        malformed = self.signed({"expiry_lock_state": None})

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_json(directory, malformed)
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key):
                safe, ok = config.load_validated(path)

        self.assertFalse(ok)
        self.assertIs(safe["blocking_enabled"], True)
        self.assertEqual(safe["expiry_lock_state"], "pending")

    def test_terminal_lifecycle_state_cannot_keep_a_live_timer(self):
        malformed = self.signed({
            "expiry_lock_state": "locked",
            "paused": False,
            "deadline_epoch": 500,
            "remaining_seconds": 400,
        })

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_json(directory, malformed)
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key):
                safe, ok = config.load_validated(path, now=100)

        self.assertFalse(ok)
        self.assertIs(safe["blocking_enabled"], True)
        self.assertEqual(safe["expiry_lock_state"], "pending")

    def test_missing_or_invalid_config_is_safe_mode_without_file_rewrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "missing.json")
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key):
                safe, ok = config.load_validated(path)

            self.assertFalse(ok)
            self.assertEqual(safe["expiry_lock_state"], "pending")
            self.assertFalse(os.path.exists(path))

    def test_password_check_fails_closed_for_all_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = os.path.join(directory, "missing.hash")
            self.assertFalse(config.check_password("anything", missing))
            self.assertFalse(config.check_password("", missing))

            empty = os.path.join(directory, "empty.hash")
            with open(empty, "w", encoding="utf-8") as stream:
                stream.write("\n")
            self.assertFalse(config.check_password("anything", empty))

            malformed = os.path.join(directory, "malformed.hash")
            with open(malformed, "w", encoding="utf-8") as stream:
                stream.write("not-a-password-hash")
            self.assertFalse(config.check_password("anything", malformed))

            valid = os.path.join(directory, "valid.hash")
            with open(valid, "w", encoding="utf-8") as stream:
                stream.write(crypto.hash_password("correct horse"))
            self.assertFalse(config.check_password("", valid))
            self.assertFalse(config.check_password("wrong", valid))
            self.assertTrue(config.check_password("correct horse", valid))

    def test_guard_state_persistence_is_atomic_and_does_not_open_acl(self):
        cfg = config.default_config()
        cfg["expiry_lock_state"] = "pending"

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key), \
                    mock.patch.object(config, "open_write") as open_write, \
                    mock.patch.object(config, "close_write") as close_write:
                ok, message = config.persist_guard_state(cfg, path)

            self.assertTrue(ok, message)
            open_write.assert_not_called()
            close_write.assert_not_called()
            with open(path, "r", encoding="utf-8") as stream:
                written = json.load(stream)
            self.assertTrue(crypto.verify(written, self.key))
            self.assertEqual(written["expiry_lock_state"], "pending")

    def test_guard_state_persistence_restores_admin_acl_maintenance_after_replace(self):
        cfg = config.default_config()
        cfg["expiry_lock_state"] = "pending"

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            with mock.patch.object(config.common, "CONFIG_PATH", path), \
                    mock.patch.object(config.crypto, "load_secret", return_value=self.key), \
                    mock.patch.object(config, "_restore_sensitive_file_acl") as restore:
                ok, message = config.persist_guard_state(cfg, path)

        self.assertTrue(ok, message)
        restore.assert_called_once_with(path)

    def test_guard_state_persistence_reports_atomic_write_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            with mock.patch.object(config.crypto, "load_secret", return_value=self.key), \
                    mock.patch.object(config.os, "replace", side_effect=OSError("disk full")):
                ok, message = config.persist_guard_state(config.default_config(), path)

        self.assertFalse(ok)
        self.assertIn("disk full", message)

    def test_close_write_does_not_restore_guard_pid_acl(self):
        with mock.patch.object(config, "_checked_icacls"), \
                mock.patch.object(config.os.path, "exists", return_value=True), \
                mock.patch.object(config, "_restore_sensitive_file_acl") as restore:
            config.close_write()

        restored_paths = [call.args[0] for call in restore.call_args_list]
        self.assertNotIn(common.GUARD_PID_FILE, restored_paths)

    def test_acl_control_repairs_system_owned_file_with_takeown(self):
        path = r"C:\ProgramData\KDQN-TimeShield\config.json"
        calls = []

        def checked(args):
            calls.append(args)
            if args[-1] == "*S-1-5-32-544:(WDAC)" and len(calls) == 1:
                raise RuntimeError("Access is denied")

        with mock.patch.object(config, "_checked_icacls", side_effect=checked), \
                mock.patch.object(config.common, "run_cmd", return_value=(0, "SUCCESS", "")) as run_cmd:
            config._ensure_admin_acl_control(path)

        self.assertEqual(run_cmd.call_args.args[0], ["takeown", "/F", path, "/A"])
        self.assertEqual(calls, [
            [path, "/grant", "*S-1-5-32-544:(WDAC)"],
            [path, "/grant", "*S-1-5-32-544:(WDAC)"],
        ])

    def test_sensitive_file_acl_keeps_elevated_admin_acl_maintenance(self):
        with mock.patch.object(config, "_checked_icacls") as checked:
            config._restore_sensitive_file_acl(common.CONFIG_PATH)

        grant_calls = [call.args[0] for call in checked.call_args_list if "/grant" in call.args[0]]
        self.assertTrue(any("*S-1-5-32-544:(WDAC)" in args for args in grant_calls))

    def test_sensitive_file_acl_uses_icacls_special_permission_syntax(self):
        with mock.patch.object(config, "_checked_icacls") as checked:
            config._restore_sensitive_file_acl(common.CONFIG_PATH)

        command_args = [argument for call in checked.call_args_list for argument in call.args[0]]
        self.assertIn("*S-1-5-32-544:(WDAC)", command_args)
        self.assertNotIn("*S-1-5-32-544:WDAC", command_args)


class GuardPolicyTests(unittest.TestCase):
    def base_cfg(self):
        return {
            "blocking_enabled": True,
            "expiry_lock_state": "none",
            "remaining_seconds": 0,
            "deadline_epoch": 0,
            "session_started_epoch": 0,
            "paused": True,
        }

    def test_configured_blocking_is_independent_of_timer_state(self):
        for timer in (
            {"paused": True, "remaining_seconds": 0, "deadline_epoch": 0},
            {"paused": True, "remaining_seconds": 120, "deadline_epoch": 0},
            {"paused": False, "remaining_seconds": 120, "deadline_epoch": 200},
            {"paused": False, "remaining_seconds": 0, "deadline_epoch": 100},
        ):
            cfg = self.base_cfg()
            cfg.update(timer)
            self.assertTrue(guard.compute_enforcement(cfg, True, now=100))

        disabled = self.base_cfg()
        disabled["blocking_enabled"] = False
        disabled.update({"paused": False, "deadline_epoch": 200})
        self.assertFalse(guard.compute_enforcement(disabled, True, now=100))

    def test_invalid_config_keeps_trusted_blocking_active(self):
        self.assertTrue(guard.compute_enforcement({}, False, now=100))

    def test_timer_state_and_deadline_boundary_are_deterministic(self):
        running = self.base_cfg()
        running.update({"paused": False, "deadline_epoch": 101})
        self.assertEqual(guard.derive_timer_state(running, now=100), "running")

        expired = dict(running, deadline_epoch=100)
        self.assertEqual(guard.derive_timer_state(expired, now=100), "expired-pending")
        self.assertEqual(guard.derive_timer_state(dict(expired, expiry_lock_state="locked"), now=100), "expired-locked")

        paused = self.base_cfg()
        paused["remaining_seconds"] = 60
        self.assertEqual(guard.derive_timer_state(paused, now=100), "paused")
        self.assertEqual(guard.derive_timer_state(self.base_cfg(), now=100), "unset")

    def test_expiry_terminalization_sets_pending_without_changing_blocking(self):
        cfg = self.base_cfg()
        cfg.update({
            "paused": False,
            "remaining_seconds": 1,
            "deadline_epoch": 100,
            "session_started_epoch": 50,
        })
        terminal = guard.prepare_expiry_state(cfg)

        self.assertIsNot(terminal, cfg)
        self.assertIs(terminal["blocking_enabled"], True)
        self.assertEqual(terminal["expiry_lock_state"], "pending")
        self.assertEqual(terminal["remaining_seconds"], 0)
        self.assertEqual(terminal["deadline_epoch"], 0)
        self.assertEqual(terminal["session_started_epoch"], 0)
        self.assertTrue(terminal["paused"])

    def test_expiry_policy_requests_lock_once_then_stops_when_locked(self):
        cfg = self.base_cfg()
        cfg.update({"paused": False, "deadline_epoch": 100})
        first = guard.compute_guard_policy(cfg, True, now=100)
        self.assertEqual(first["timer_state"], "expired-pending")
        self.assertTrue(first["lock_required"])
        self.assertEqual(first["persistence_action"], "pending")

        pending = guard.prepare_expiry_state(cfg)
        after_success = guard.record_expiry_lock(pending, lock_succeeded=True, persistence_succeeded=True)
        self.assertTrue(after_success["lock_latched"])
        self.assertEqual(after_success["config"]["expiry_lock_state"], "locked")

        after_restart = guard.compute_guard_policy(after_success["config"], True, now=100)
        self.assertEqual(after_restart["timer_state"], "expired-locked")
        self.assertFalse(after_restart["lock_required"])
        self.assertTrue(after_restart["enforce_blocking"])

    def test_failed_lock_has_bounded_backoff_and_failure_report(self):
        cfg = guard.prepare_expiry_state(self.base_cfg())
        immediate = guard.compute_guard_policy(cfg, True, now=100, lock_attempts=1, last_lock_attempt=100)
        self.assertFalse(immediate["lock_required"])
        self.assertEqual(immediate["lock_attempts_remaining"], guard.MAX_LOCK_ATTEMPTS - 1)

        retry = guard.compute_guard_policy(
            cfg,
            True,
            now=100 + guard.LOCK_RETRY_INTERVAL_SECONDS,
            lock_attempts=1,
            last_lock_attempt=100,
        )
        self.assertTrue(retry["lock_required"])

        exhausted = guard.compute_guard_policy(
            cfg,
            True,
            now=1000,
            lock_attempts=guard.MAX_LOCK_ATTEMPTS,
            last_lock_attempt=100,
        )
        self.assertFalse(exhausted["lock_required"])
        self.assertTrue(exhausted["retry_exhausted"])
        self.assertIn("retry limit", exhausted["failure"])

    def test_completion_persistence_failure_latches_in_memory_without_repeat_lock(self):
        cfg = guard.prepare_expiry_state(self.base_cfg())
        result = guard.record_expiry_lock(cfg, lock_succeeded=True, persistence_succeeded=False)

        self.assertTrue(result["lock_latched"])
        self.assertEqual(result["config"]["expiry_lock_state"], "pending")
        self.assertIn("persist locked", result["failure"])
        policy = guard.compute_guard_policy(
            result["config"],
            True,
            now=100,
            lock_latched=result["lock_latched"],
        )
        self.assertFalse(policy["lock_required"])

    def test_safe_mode_requests_one_lock_but_keeps_blocking(self):
        policy = guard.compute_guard_policy(config.default_config(), False, now=100)
        self.assertTrue(policy["safe_mode"])
        self.assertTrue(policy["enforce_blocking"])
        self.assertTrue(policy["lock_required"])

        second = guard.compute_guard_policy(
            config.default_config(), False, now=100, safe_mode_lock_latched=True
        )
        self.assertFalse(second["lock_required"])
        self.assertTrue(second["enforce_blocking"])

    def test_safe_mode_lock_can_trigger_again_after_config_recovery(self):
        self.assertTrue(guard.refresh_safe_mode_latch(False, False) is False)
        self.assertTrue(guard.refresh_safe_mode_latch(False, True))
        self.assertFalse(guard.refresh_safe_mode_latch(True, True))
        self.assertTrue(guard.compute_guard_policy(
            config.default_config(), False, now=100,
            safe_mode_lock_latched=guard.refresh_safe_mode_latch(True, True),
        )["lock_required"])

    def test_safe_mode_lock_latch_changes_only_after_success(self):
        self.assertFalse(guard.record_safe_mode_lock(False, False))
        self.assertTrue(guard.record_safe_mode_lock(True, False))
        self.assertTrue(guard.record_safe_mode_lock(False, True))

    def test_safe_mode_lock_retries_after_retry_interval(self):
        self.assertTrue(guard.safe_mode_lock_due(100, None))
        self.assertFalse(guard.safe_mode_lock_due(104, 100))
        self.assertTrue(guard.safe_mode_lock_due(105, 100))

    def test_blocking_toggle_preserves_all_timer_fields(self):
        cfg = self.base_cfg()
        cfg.update({
            "remaining_seconds": 91,
            "deadline_epoch": 500,
            "session_started_epoch": 410,
            "paused": False,
            "expiry_lock_state": "pending",
        })
        changed = guard.with_blocking_enabled(cfg, False)

        for field in ("remaining_seconds", "deadline_epoch", "session_started_epoch", "paused", "expiry_lock_state"):
            self.assertEqual(changed[field], cfg[field])
        self.assertIs(changed["blocking_enabled"], False)
        self.assertIs(cfg["blocking_enabled"], True)

    def test_effective_blocklists_preserve_discord_compatibility(self):
        processes, domains = blocklists.get_effective_blocklists({
            "blocklist": ["custom-game"],
            "web_blocklist": ["custom.example"],
            "discord_blocked": True,
        })
        self.assertIn("custom-game", processes)
        self.assertIn("custom.example", domains)
        self.assertIn("discord", processes)
        self.assertIn("discord.com", domains)

        filtered_processes, filtered_domains = blocklists.get_effective_blocklists({
            "blocklist": ["discord", "custom-game"],
            "web_blocklist": ["discord.com", "custom.example"],
            "discord_blocked": False,
        })
        self.assertNotIn("discord", filtered_processes)
        self.assertNotIn("discord.com", filtered_domains)
        self.assertIn("custom-game", filtered_processes)
        self.assertIn("custom.example", filtered_domains)


class SchedulerContractTests(unittest.TestCase):
    def test_task_xml_has_one_protected_system_action(self):
        action = {
            "command": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
            "arguments": "",
            "working_directory": r"C:\ProgramData\KDQN-TimeShield\app\Guard",
        }
        xml = tasks.build_task_xml(action)
        self.assertTrue(xml.startswith('<?xml version="1.0" encoding="UTF-16"?>'))
        self.assertNotIn("<LogonType>", xml)
        ok, message, values = tasks.verify_task_xml(xml, expected_action=action)
        self.assertTrue(ok, message)
        self.assertEqual(values["PrincipalId"], tasks.SYSTEM_PRINCIPAL_ID)
        self.assertEqual(values["UserId"], tasks.SYSTEM_SID)
        self.assertEqual(values["MultipleInstancesPolicy"], "IgnoreNew")
        self.assertEqual(values["ExecutionTimeLimit"], "PT0S")

    def test_task_xml_accepts_scheduler_omitted_default_enabled_nodes(self):
        action = {
            "command": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
            "arguments": "",
            "working_directory": r"C:\ProgramData\KDQN-TimeShield\app\Guard",
        }
        # Task Scheduler omits optional Enabled=true nodes when it saves a task.
        xml = tasks.build_task_xml(action).replace("<Enabled>true</Enabled>", "")
        ok, message, values = tasks.verify_task_xml(xml, expected_action=action)
        self.assertTrue(ok, message)
        self.assertEqual(values["LogonTriggerPresent"], "true")
        self.assertEqual(values["LogonTriggerEnabled"], "true")
        self.assertEqual(values["TaskEnabled"], "true")

    def test_task_xml_staging_writes_utf16_with_bom(self):
        action = {
            "command": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
            "arguments": "",
            "frozen": True,
        }
        captured = {}

        def fake_run(args, timeout=30):
            xml_path = args[args.index("/XML") + 1]
            with open(xml_path, "rb") as stream:
                captured["xml"] = stream.read()
            return 0, "created", ""

        with mock.patch.object(tasks.common, "run_cmd", side_effect=fake_run):
            ok, message = tasks.create_or_update(action, packaged=True)

        self.assertTrue(ok, message)
        self.assertEqual(captured["xml"][:2], b"\xff\xfe")
        decoded = captured["xml"].decode("utf-16")
        self.assertTrue(decoded.startswith('<?xml version="1.0" encoding="UTF-16"?>'))

    def test_firewall_reconcile_toggles_existing_rules_without_deleting(self):
        with mock.patch.object(firewall, "list_rules_status", return_value=(True, ["KDQN-TimeShield-Steam"], "one")), \
                mock.patch.object(firewall, "set_enabled", return_value=(True, "enabled")) as set_enabled:
            ok, details = firewall.reconcile(True)
        self.assertTrue(ok)
        self.assertEqual(details["failed"], 0)
        set_enabled.assert_called_once_with("KDQN-TimeShield-Steam", True)

    def test_firewall_listing_can_include_legacy_prefix_for_recovery(self):
        output = (
            "Rule Name: KDQN-Steam\n"
            "Rule Name: KDQN-TimeShield-Steam\n"
            "Rule Name: Unrelated\n"
        )
        with mock.patch.object(firewall.common, "run_cmd", return_value=(0, output, "")):
            ok, names, _message = firewall.list_rules_status(prefixes="KDQN-")
        self.assertTrue(ok)
        self.assertEqual(names, ["KDQN-Steam", "KDQN-TimeShield-Steam"])

    def test_packaged_shortcut_uses_native_fallback_without_com(self):
        with mock.patch.object(install, "make_shortcut_manual", return_value=True) as fallback:
            self.assertTrue(install.make_shortcut(packaged=True))
        fallback.assert_called_once_with(packaged=True)


class RuntimeAdapterTests(unittest.TestCase):
    def test_reconcile_blocking_uses_all_channels_when_enabled(self):
        cfg = config.default_config()
        with mock.patch.object(guard, "_reconcile_processes", return_value=(True, {"status": "applied", "message": "p"})), \
                mock.patch.object(guard.hosts, "ensure", return_value=True), \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {"rules": []})), \
                mock.patch.object(guard.network, "apply_doh_policies", return_value=(True, "doh")):
            result = guard.reconcile_blocking(cfg, config_ok=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["channels"]["process"]["status"], "applied")
        self.assertEqual(result["channels"]["hosts"]["status"], "applied")
        self.assertEqual(result["channels"]["firewall"]["status"], "applied")

    def test_reconcile_blocking_disabled_clears_hosts_and_disables_firewall(self):
        cfg = config.default_config()
        cfg["blocking_enabled"] = False
        with mock.patch.object(guard, "_reconcile_processes") as processes, \
                mock.patch.object(guard.hosts, "ensure", return_value=True) as ensure_hosts, \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {"rules": []})) as reconcile_fw, \
                mock.patch.object(guard.network, "apply_doh_policies") as apply_doh:
            result = guard.reconcile_blocking(cfg, config_ok=True)
        self.assertTrue(result["ok"])
        processes.assert_not_called()
        ensure_hosts.assert_called_once_with([])
        reconcile_fw.assert_called_once_with(False)
        apply_doh.assert_not_called()

    def test_expiry_persists_pending_before_lock_and_locked_after_success(self):
        cfg = config.default_config()
        cfg.update({"paused": False, "remaining_seconds": 1, "deadline_epoch": 100})
        persisted_states = []

        def persist(candidate):
            persisted_states.append(candidate["expiry_lock_state"])
            return True, "persisted"

        with mock.patch.object(guard.config, "persist_guard_state", side_effect=persist), \
                mock.patch.object(guard.windows, "lock_workstation", return_value=True):
            updated, attempts, last_attempt, latched, _policy = guard._advance_expiry(
                cfg, True, 100, 0, None, False,
            )
        self.assertEqual(persisted_states, ["pending", "locked"])
        self.assertEqual(updated["expiry_lock_state"], "locked")
        self.assertTrue(latched)
        self.assertEqual(attempts, 1)
        self.assertIsNotNone(last_attempt)
        after_login = guard.compute_guard_policy(updated, True, now=100)
        self.assertFalse(after_login["lock_required"])
        self.assertTrue(after_login["enforce_blocking"])

    def test_invalid_config_reconcile_ignores_untrusted_lists(self):
        safe = config.default_config()
        with mock.patch.object(guard, "_reconcile_processes", return_value=(True, {"status": "applied", "message": "safe"})) as processes, \
                mock.patch.object(guard.hosts, "ensure", return_value=True), \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {})), \
                mock.patch.object(guard.network, "apply_doh_policies", return_value=(True, "doh")):
            result = guard.reconcile_blocking({"blocking_enabled": False, "blocklist": ["attacker"]}, config_ok=False)
        self.assertTrue(result["enabled"])
        processes.assert_called_once()


class LifecycleOrderingTests(unittest.TestCase):
    def test_uninstall_stops_before_deleting_current_task(self):
        with mock.patch.object(uninstall, "_capture_guard_identities", return_value=[]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", return_value=[]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", return_value=[]), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                mock.patch.object(uninstall, "_guard_absent", return_value=True), \
                mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "delete_task", return_value=(True, "deleted")), \
                mock.patch.object(uninstall.tasks, "query_state", return_value=(False, "", "task not found")):
            stopped, _ = uninstall.stop_current_task(timeout=0)
            deleted, _ = uninstall.delete_current_task()
        self.assertTrue(stopped)
        self.assertTrue(deleted)


class UninstallAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--keep-app"]

    def tearDown(self):
        uninstall.sys.argv = self.argv

    def test_wrong_password_stops_before_cleanup(self):
        with mock.patch.object(uninstall, "ensure_elevated"), \
                mock.patch.object(uninstall.getpass, "getpass", return_value="wrong"), \
                mock.patch.object(uninstall.config, "check_password", return_value=False), \
                mock.patch.object(uninstall.common, "log"), \
                mock.patch.object(uninstall, "_cleanup_legacy_tasks") as cleanup:
            self.assertEqual(uninstall.main(), 1)
        cleanup.assert_not_called()

    def test_empty_or_cancelled_password_fails_closed(self):
        with mock.patch.object(uninstall.getpass, "getpass", return_value=""), \
                mock.patch.object(uninstall.config, "check_password") as check_password:
            self.assertFalse(uninstall.authorize_uninstall())
        check_password.assert_not_called()

    def test_password_stdin_still_requires_password_verification(self):
        original_argv = uninstall.sys.argv[:]
        original_stdin = uninstall.sys.stdin
        try:
            uninstall.sys.argv = ["uninstall.py", "--password-stdin"]
            uninstall.sys.stdin = io.StringIO("correct\n")
            with mock.patch.object(uninstall.config, "check_password", return_value=True) as check_password:
                self.assertTrue(uninstall.authorize_uninstall())
            check_password.assert_called_once_with("correct")
        finally:
            uninstall.sys.argv = original_argv
            uninstall.sys.stdin = original_stdin

        with mock.patch.object(
            uninstall.getpass, "getpass", side_effect=KeyboardInterrupt,
        ), mock.patch.object(uninstall.config, "check_password") as check_password:
            self.assertFalse(uninstall.authorize_uninstall())
        check_password.assert_not_called()

    def test_correct_password_allows_normal_flow(self):
        with mock.patch.object(uninstall, "ensure_elevated"), \
                mock.patch.object(uninstall.getpass, "getpass", return_value="correct"), \
                mock.patch.object(uninstall.config, "check_password", return_value=True), \
                mock.patch.object(uninstall.common, "log"), \
                mock.patch.object(uninstall, "_cleanup_legacy_tasks", return_value=(True, "legacy")) as legacy, \
                mock.patch.object(uninstall, "stop_current_task", return_value=(True, "stopped")) as stop, \
                mock.patch.object(uninstall, "delete_current_task", return_value=(True, "deleted")) as delete, \
                mock.patch.object(uninstall.hosts, "remove_managed_zones", return_value=(True, False)) as hosts_apply, \
                mock.patch.object(uninstall, "_remove_firewall_rules", return_value=(True, "firewall")) as firewall_remove, \
                mock.patch.object(uninstall.windows, "set_taskmanager_disabled") as taskmanager, \
                mock.patch.object(uninstall.network, "remove_doh_policies") as doh, \
                mock.patch.object(uninstall, "_remove_payload", return_value=(True, "payload")) as payload, \
                mock.patch.object(uninstall, "_remove_packaged_data", return_value=(True, "data")) as data, \
                mock.patch.object(uninstall, "_remove_shortcut", return_value=(True, "shortcut")) as shortcut:
            self.assertEqual(uninstall.main(), 0)

        legacy.assert_called_once_with()
        stop.assert_called_once_with()
        delete.assert_called_once_with()
        hosts_apply.assert_called_once_with(write=True)
        firewall_remove.assert_called_once_with()
        taskmanager.assert_called_once_with(False)
        doh.assert_called_once_with()
        payload.assert_called_once_with(True)
        data.assert_called_once_with()
        shortcut.assert_called_once_with()

    def test_recovery_without_password_allows_partial_install_cleanup(self):
        original_argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--recovery"]
        try:
            with mock.patch.object(uninstall.os.path, "exists", return_value=False):
                self.assertTrue(uninstall.authorize_uninstall())
        finally:
            uninstall.sys.argv = original_argv

    def test_recovery_removes_payload_and_data(self):
        original_argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--recovery"]
        try:
            with mock.patch.object(uninstall, "ensure_elevated"), \
                    mock.patch.object(uninstall, "authorize_uninstall", return_value=True), \
                    mock.patch.object(uninstall, "_cleanup_legacy_tasks", return_value=(True, "legacy")), \
                    mock.patch.object(uninstall, "stop_current_task", return_value=(True, "stopped")), \
                    mock.patch.object(uninstall, "delete_current_task", return_value=(True, "deleted")), \
                    mock.patch.object(uninstall.hosts, "remove_managed_zones", return_value=(True, False)), \
                    mock.patch.object(uninstall, "_remove_firewall_rules", return_value=(True, "firewall")), \
                    mock.patch.object(uninstall, "_remove_legacy_firewall_rules", return_value=(True, "legacy firewall")), \
                    mock.patch.object(uninstall.windows, "set_taskmanager_disabled"), \
                    mock.patch.object(uninstall.windows, "set_legacy_taskmanager_disabled"), \
                    mock.patch.object(uninstall.network, "remove_doh_policies"), \
                    mock.patch.object(uninstall.common, "log"), \
                    mock.patch.object(uninstall, "_remove_payload", return_value=(True, "payload")) as payload, \
                    mock.patch.object(uninstall, "_remove_data", return_value=(True, "data")) as data, \
                    mock.patch.object(uninstall, "_remove_shortcut", return_value=(True, "shortcut")):
                self.assertEqual(uninstall.main(), 0)
        finally:
            uninstall.sys.argv = original_argv
        payload.assert_called()
        data.assert_called()

    def test_recovery_uses_current_password_for_current_and_legacy_targets(self):
        original_argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--recovery"]
        try:
            with mock.patch.object(uninstall, "ensure_elevated"), \
                    mock.patch.object(uninstall, "_recovery_targets", return_value=[False, True]), \
                    mock.patch.object(uninstall.os.path, "exists", return_value=True), \
                    mock.patch.object(uninstall, "authorize_uninstall", return_value=True) as authorize, \
                    mock.patch.object(uninstall, "_cleanup_legacy_tasks", return_value=(True, "legacy")), \
                    mock.patch.object(uninstall, "stop_current_task", return_value=(True, "stopped")), \
                    mock.patch.object(uninstall, "delete_current_task", return_value=(True, "deleted")), \
                    mock.patch.object(uninstall.hosts, "remove_managed_zones", return_value=(True, False)), \
                    mock.patch.object(uninstall, "_remove_firewall_rules", return_value=(True, "firewall")), \
                    mock.patch.object(uninstall, "_remove_legacy_firewall_rules", return_value=(True, "legacy firewall")), \
                    mock.patch.object(uninstall.windows, "set_taskmanager_disabled"), \
                    mock.patch.object(uninstall.windows, "set_legacy_taskmanager_disabled"), \
                    mock.patch.object(uninstall.network, "remove_doh_policies"), \
                    mock.patch.object(uninstall.common, "log"), \
                    mock.patch.object(uninstall, "_remove_payload", return_value=(True, "payload")), \
                    mock.patch.object(uninstall, "_remove_data", return_value=(True, "data")), \
                    mock.patch.object(uninstall, "_remove_shortcut", return_value=(True, "shortcut")):
                self.assertEqual(uninstall.main(), 0)
        finally:
            uninstall.sys.argv = original_argv
        authorize.assert_called_once_with(legacy=False)


class LegacyRecoveryTests(unittest.TestCase):
    def test_recovery_detects_legacy_kdqn_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy_dir = os.path.join(directory, "KDQN")
            os.makedirs(os.path.join(legacy_dir, "app"))
            with open(os.path.join(legacy_dir, "admin.hash"), "w", encoding="ascii") as stream:
                stream.write("legacy-password-hash")

            with mock.patch.object(uninstall.common, "LEGACY_BASE_DIR", legacy_dir):
                self.assertTrue(uninstall.installation_present(legacy_dir))

    def test_recovery_uses_legacy_password_file(self):
        original_argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--recovery", "--legacy"]
        try:
            with mock.patch.object(uninstall.common, "LEGACY_PASSWORD_PATH", "legacy.hash"), \
                    mock.patch.object(uninstall.os.path, "exists", return_value=True), \
                    mock.patch.object(uninstall.getpass, "getpass", return_value="legacy"), \
                    mock.patch.object(uninstall.config, "check_password", return_value=True) as check:
                self.assertTrue(uninstall.authorize_uninstall(legacy=True))
            check.assert_called_once_with("legacy", path="legacy.hash")
        finally:
            uninstall.sys.argv = original_argv

    def test_recovery_current_target_does_not_check_legacy_password(self):
        original_argv = uninstall.sys.argv[:]
        uninstall.sys.argv = ["uninstall.py", "--recovery"]
        try:
            with mock.patch.object(uninstall.common, "PASSWORD_PATH", "current.hash"), \
                    mock.patch.object(uninstall.os.path, "exists", return_value=True), \
                    mock.patch.object(uninstall.getpass, "getpass", return_value="current"), \
                    mock.patch.object(uninstall.config, "check_password", return_value=True) as check:
                self.assertTrue(uninstall.authorize_uninstall(legacy=False))
            check.assert_called_once_with("current")
        finally:
            uninstall.sys.argv = original_argv

    def test_setup_script_detects_legacy_layout_and_passes_recovery_mode(self):
        with open(os.path.join(ROOT, "packaging", "kdqn-timeshield.iss"), "r", encoding="utf-8") as stream:
            script = stream.read()
        self.assertIn("{commonappdata}\\KDQN", script)
        self.assertIn("KDQN-TimeShield-Recovery.exe", script)
        self.assertIn("'--recovery --result-file \"'", script)
        self.assertIn("'--deferred-cleanup --cleanup-path \"'", script)
        self.assertIn(r"ExpandConstant('{commonappdata}\KDQN-TimeShield\logs')", script)
        self.assertIn("procedure WriteSetupDiagnostic(const Message: String); forward;", script)

    def test_protected_tree_removal_is_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            nested = os.path.join(directory, "app", "nested")
            os.makedirs(nested)
            with open(os.path.join(nested, "old.txt"), "w", encoding="ascii") as stream:
                stream.write("old")
            removed, message = uninstall._remove_tree(os.path.join(directory, "app"))
        self.assertTrue(removed, message)


class CleanupRemovalTests(unittest.TestCase):
    class SharingViolation(OSError):
        def __init__(self):
            super().__init__(13, "The process cannot access the file because it is being used by another process")
            self.winerror = 32

    def test_protected_tree_removal_retries_sharing_violation(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)
            with open(os.path.join(target, "old.log"), "w", encoding="ascii") as stream:
                stream.write("old")
            original_rmtree = uninstall.shutil.rmtree
            calls = []

            def flaky_rmtree(path, onerror=None):
                calls.append(path)
                if len(calls) == 1:
                    raise self.SharingViolation()
                return original_rmtree(path, onerror=onerror)

            with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")), \
                    mock.patch.object(uninstall.shutil, "rmtree", side_effect=flaky_rmtree), \
                    mock.patch.object(uninstall.time, "sleep") as sleep:
                removed, message = uninstall._remove_tree(target)

        self.assertTrue(removed, message)
        self.assertEqual(len(calls), 2)
        sleep.assert_called_once_with(0.25)
        self.assertIn("after 2 attempts", message)

    def test_protected_tree_removal_reports_lock_diagnostic_after_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)
            calls = []

            def locked_rmtree(path, onerror=None):
                calls.append(path)
                raise self.SharingViolation()

            with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")), \
                    mock.patch.object(uninstall.shutil, "rmtree", side_effect=locked_rmtree), \
                    mock.patch.object(
                        uninstall.windows,
                        "get_file_lock_diagnostic",
                        return_value="pid=777,app=holder.exe",
                    ) as diagnostic, \
                    mock.patch.object(uninstall.time, "sleep"):
                removed, message = uninstall._remove_tree(target)

        self.assertFalse(removed)
        self.assertEqual(len(calls), len(uninstall._REMOVE_RETRY_DELAYS))
        self.assertIn("failed_path=", message)
        self.assertIn("winerror=32", message)
        self.assertIn("lock_diagnostic=pid=777,app=holder.exe", message)
        diagnostic.assert_called()

    def test_locked_empty_tree_is_safe_to_retain_after_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)

            def locked_rmtree(_path, onerror=None):
                raise self.SharingViolation()

            with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")), \
                    mock.patch.object(uninstall.shutil, "rmtree", side_effect=locked_rmtree), \
                    mock.patch.object(uninstall.time, "sleep"):
                removed, message = uninstall._remove_tree(target, allow_empty_residue=True)
            self.assertTrue(os.path.isdir(target))

        self.assertTrue(removed, message)
        self.assertIn("empty directory retained", message)

    def test_locked_tree_with_file_still_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)
            with open(os.path.join(target, "protected.log"), "w", encoding="ascii") as stream:
                stream.write("keep")

            def locked_rmtree(_path, onerror=None):
                raise self.SharingViolation()

            with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")), \
                    mock.patch.object(uninstall.shutil, "rmtree", side_effect=locked_rmtree), \
                    mock.patch.object(uninstall.windows, "get_file_lock_diagnostic", return_value="pid=888"), \
                    mock.patch.object(uninstall.time, "sleep"):
                removed, message = uninstall._remove_tree(target, allow_empty_residue=True)

        self.assertFalse(removed)
        self.assertIn("file remains", message)

    def test_data_cleanup_removes_sensitive_files_before_locked_empty_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in uninstall._SENSITIVE_DATA_NAMES:
                with open(os.path.join(directory, name), "w", encoding="ascii") as stream:
                    stream.write(name)
            os.makedirs(os.path.join(directory, "logs"))

            def locked_rmtree(_path, onerror=None):
                raise self.SharingViolation()

            with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")), \
                    mock.patch.object(uninstall.shutil, "rmtree", side_effect=locked_rmtree), \
                    mock.patch.object(uninstall.time, "sleep"):
                removed, message = uninstall._remove_data(base_dir=directory)

            self.assertTrue(removed, message)
            self.assertIn("empty directory retained", message)
            self.assertFalse(any(
                os.path.lexists(os.path.join(directory, name))
                for name in uninstall._SENSITIVE_DATA_NAMES
            ))

    def test_data_cleanup_never_leaves_sensitive_files_when_log_file_is_locked(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in uninstall._SENSITIVE_DATA_NAMES:
                with open(os.path.join(directory, name), "w", encoding="ascii") as stream:
                    stream.write(name)
            logs = os.path.join(directory, "logs")
            os.makedirs(logs)
            with open(os.path.join(logs, "protected.log"), "w", encoding="ascii") as stream:
                stream.write("keep")

            def locked_rmtree(_path, onerror=None):
                raise self.SharingViolation()

            with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")), \
                    mock.patch.object(uninstall.shutil, "rmtree", side_effect=locked_rmtree), \
                    mock.patch.object(
                        uninstall.windows,
                        "get_file_lock_diagnostic",
                        return_value="diagnostic_pid=777",
                    ), \
                    mock.patch.object(uninstall.time, "sleep"):
                removed, message = uninstall._remove_data(base_dir=directory)

            self.assertFalse(removed)
            self.assertIn("file remains", message)
            self.assertFalse(any(
                os.path.lexists(os.path.join(directory, name))
                for name in uninstall._SENSITIVE_DATA_NAMES
            ))

    def test_protected_tree_removal_moves_working_directory_before_delete(self):
        original_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)
            os.chdir(target)
            try:
                with mock.patch.object(uninstall.common, "run_cmd", return_value=(0, "", "")):
                    removed, message = uninstall._remove_tree(target)
                current_cwd = os.getcwd()
            finally:
                os.chdir(original_cwd)

        self.assertTrue(removed, message)
        self.assertFalse(uninstall._path_is_within(current_cwd, target))


class DeferredCleanupTests(unittest.TestCase):
    def setUp(self):
        self.original_argv = uninstall.sys.argv[:]

    def tearDown(self):
        uninstall.sys.argv = self.original_argv

    def test_deferred_cleanup_rejects_unapproved_path(self):
        with tempfile.TemporaryDirectory() as directory:
            result_path = os.path.join(directory, "recovery-result.txt")
            cleanup_path = os.path.join(directory, "logs")
            uninstall.sys.argv = [
                "recovery_bootstrap.py",
                "--deferred-cleanup",
                "--cleanup-path",
                cleanup_path,
                "--result-file",
                result_path,
            ]
            with mock.patch.object(uninstall, "_write_external_uninstall_log"):
                self.assertEqual(uninstall.main(), 1)
            with open(result_path, "r", encoding="utf-8") as stream:
                content = stream.read()
            self.assertIn("status=failed", content)
            self.assertIn("stage=deferred-cleanup", content)
            self.assertIn("unapproved path", content)

    def test_deferred_cleanup_retries_then_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)
            result_path = os.path.join(directory, "recovery-result.txt")
            uninstall.sys.argv = [
                "recovery_bootstrap.py",
                "--deferred-cleanup",
                "--cleanup-path",
                target,
                "--result-file",
                result_path,
            ]
            with mock.patch.object(uninstall.common, "LOG_DIR", target), \
                    mock.patch.object(uninstall, "_remove_tree", side_effect=[
                        (False, "sharing violation"),
                        (True, "removed"),
                    ]) as remove_tree, \
                    mock.patch.object(uninstall, "_tree_has_residue", side_effect=[
                        (True, "file remains"),
                        (False, "path absent"),
                    ]), \
                    mock.patch.object(uninstall.time, "sleep") as sleep, \
                    mock.patch.object(uninstall, "_write_external_uninstall_log"):
                self.assertEqual(uninstall.main(), 0)

            self.assertEqual(remove_tree.call_count, 2)
            sleep.assert_called_once_with(1.0)
            with open(result_path, "r", encoding="utf-8") as stream:
                content = stream.read()
            self.assertIn("status=success", content)
            self.assertIn("stage=deferred-cleanup", content)

    def test_deferred_cleanup_dispatch_exception_returns_failure_result(self):
        with tempfile.TemporaryDirectory() as directory:
            result_path = os.path.join(directory, "recovery-result.txt")
            uninstall.sys.argv = [
                "recovery_bootstrap.py",
                "--deferred-cleanup",
                "--result-file",
                result_path,
            ]
            with mock.patch.object(
                uninstall,
                "_run_deferred_cleanup",
                side_effect=RuntimeError("cleanup helper failed to start"),
            ), mock.patch.object(uninstall, "_write_external_uninstall_log"):
                self.assertEqual(uninstall.main(), 1)
            with open(result_path, "r", encoding="utf-8") as stream:
                content = stream.read()
            self.assertIn("status=failed", content)
            self.assertIn("stage=deferred-cleanup", content)
            self.assertIn("cleanup helper failed to start", content)


class FileLockDiagnosticTests(unittest.TestCase):
    def test_file_lock_diagnostic_reports_process_context_and_registered_files(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "logs")
            os.makedirs(target)
            with open(os.path.join(target, "today.log"), "w", encoding="ascii") as stream:
                stream.write("log")
            with mock.patch.object(
                windows,
                "_restart_manager_lockers",
                return_value="pid=777,app=holder.exe",
            ) as restart_manager:
                detail = windows.get_file_lock_diagnostic([target])

        self.assertIn("pid=", detail)
        self.assertIn("cwd_in_target=False", detail)
        self.assertIn("registered_resources=1", detail)
        self.assertIn("restart_manager=pid=777,app=holder.exe", detail)
        restart_manager.assert_called_once()


class HostsCleanupTests(unittest.TestCase):
    def test_remove_managed_zones_removes_current_and_legacy_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "hosts")
            content = (
                "127.0.0.1 localhost\n"
                + hosts.MARKER_START + "\n"
                + "0.0.0.0 gamevui.vn\n"
                + hosts.MARKER_END + "\n"
                + hosts.LEGACY_MARKER_START + "\n"
                + "0.0.0.0 old-game.example\n"
                + hosts.LEGACY_MARKER_END + "\n"
            )
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(content)

            with mock.patch.object(hosts, "HOSTS_PATH", path), \
                    mock.patch.object(hosts.common, "run_cmd", return_value=(0, "", "")):
                ok, changed = hosts.remove_managed_zones()

            self.assertTrue(ok)
            self.assertTrue(changed)
            with open(path, "r", encoding="utf-8") as stream:
                cleaned = stream.read()
            self.assertEqual(cleaned, "127.0.0.1 localhost\n")

class WindowsOwnershipTests(unittest.TestCase):
    def test_create_lock_helper_pipe_makes_only_write_end_inheritable(self):
        fake_kernel32 = mock.Mock()
        calls = []

        def create_pipe(read_pointer, write_pointer, _security_attributes, _size):
            ctypes.cast(
                read_pointer, ctypes.POINTER(windows.wintypes.HANDLE),
            )[0] = windows.wintypes.HANDLE(333)
            ctypes.cast(
                write_pointer, ctypes.POINTER(windows.wintypes.HANDLE),
            )[0] = windows.wintypes.HANDLE(444)
            return 1

        def set_handle_information(handle, mask, flags):
            calls.append((handle.value, mask, flags))
            return 1

        fake_kernel32.CreatePipe.side_effect = create_pipe
        fake_kernel32.SetHandleInformation.side_effect = set_handle_information
        fake_kernel32.CloseHandle.return_value = 1

        handles, message = windows._create_lock_helper_pipe(fake_kernel32)

        self.assertIsNone(message)
        self.assertEqual([handle.value for handle in handles], [333, 444])
        self.assertEqual(
            calls,
            [(333, windows.HANDLE_FLAG_INHERIT, 0)],
        )

    def test_lock_helper_command_uses_powershell_bridge_not_guard(self):
        target = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        with mock.patch.dict(windows.os.environ, {"SystemRoot": r"C:\Windows"}, clear=False), \
                mock.patch.object(
                    windows.os.path,
                    "isfile",
                    side_effect=lambda path: path == target,
                ):
            application, command_line, working_directory = windows._lock_helper_command()

        self.assertEqual(application, target)
        self.assertEqual(working_directory, windows.common.APP_DIR)
        self.assertIn('"{}" -NoLogo -NoProfile -NonInteractive'.format(target), command_line)
        self.assertNotIn("--lock-once", command_line)
        encoded = command_line.rsplit(" ", 1)[-1]
        script = base64.b64decode(encoded).decode("utf-16le")
        self.assertIn("Add-Type", script)
        self.assertIn("LockWorkStation", script)
        self.assertIn("KDQN_LOCK_REQUESTED", script)
        self.assertIn("KDQN_LOCK_FAILED", script)
        self.assertIn("$errorCode", script)
        self.assertIn("[Console]::Out.Flush()", script)
        self.assertIn("exit 1", script)
        self.assertNotIn("Guard.exe", application)

    def test_lock_helper_command_overrides_user_temp_directory(self):
        target = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        temp_directory = r"C:\Users\Child\AppData\Local\Temp"
        with mock.patch.dict(windows.os.environ, {"SystemRoot": r"C:\Windows"}, clear=False), \
                mock.patch.object(
                    windows.os.path,
                    "isfile",
                    side_effect=lambda path: path == target,
                ):
            application, command_line, _working_directory = windows._lock_helper_command(
                temp_directory,
            )

        self.assertEqual(application, target)
        encoded = command_line.rsplit(" ", 1)[-1]
        script = base64.b64decode(encoded).decode("utf-16le")
        self.assertIn(
            "$env:TEMP = '{}'; $env:TMP = '{}'; ".format(
                temp_directory, temp_directory,
            ),
            script,
        )

    def test_user_temp_directory_uses_profile_from_token(self):
        fake_kernel32 = mock.Mock()
        fake_userenv = mock.Mock()

        def get_profile(_token, buffer, size_pointer):
            profile = r"C:\Users\Child"
            buffer.value = profile
            ctypes.cast(
                size_pointer,
                ctypes.POINTER(windows.wintypes.DWORD),
            ).contents.value = len(profile) + 1
            return 1

        fake_userenv.GetUserProfileDirectoryW.side_effect = get_profile
        with mock.patch.object(windows.os.path, "isdir", return_value=True):
            temp_directory, message = windows._user_temp_directory(
                windows.wintypes.HANDLE(1),
                fake_kernel32,
                fake_userenv,
            )

        self.assertIsNone(message)
        self.assertEqual(
            temp_directory,
            r"C:\Users\Child\AppData\Local\Temp",
        )
        fake_userenv.GetUserProfileDirectoryW.assert_called_once()

    def test_lock_helper_command_reports_missing_system_helper(self):
        with mock.patch.dict(windows.os.environ, {"SystemRoot": r"C:\Windows", "WINDIR": r"C:\Windows"}, clear=False), \
                mock.patch.object(windows.os.path, "isfile", return_value=False):
            application, command_line, detail = windows._lock_helper_command()

        self.assertIsNone(application)
        self.assertIsNone(command_line)
        self.assertIn("PowerShell", detail)

    def test_launch_lock_helper_uses_user_environment_block(self):
        fake_kernel32 = mock.Mock()
        fake_advapi32 = mock.Mock()
        fake_userenv = mock.Mock()

        def create_environment(pointer, _token, _inherit):
            ctypes.cast(pointer, ctypes.POINTER(ctypes.c_void_p)).contents.value = 555
            return 1

        def create_process(_token, _application, _command_line, _security, _thread_security,
                           _inherit, _flags, environment, _cwd, _startup, info_pointer):
            self.assertIsNotNone(environment)
            self.assertEqual(environment.value, 555)
            info = ctypes.cast(
                info_pointer,
                ctypes.POINTER(windows._ProcessInformation),
            ).contents
            info.hProcess = 111
            info.hThread = 222
            return 1

        fake_userenv.CreateEnvironmentBlock = mock.Mock(side_effect=create_environment)
        fake_userenv.DestroyEnvironmentBlock = mock.Mock(return_value=1)
        fake_advapi32.CreateProcessAsUserW.side_effect = create_process
        fake_kernel32.WaitForSingleObject.return_value = windows.WAIT_TIMEOUT
        fake_kernel32.TerminateProcess.return_value = 1
        fake_kernel32.CloseHandle.return_value = 1

        with mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(
                kernel32=fake_kernel32,
                advapi32=fake_advapi32,
                userenv=fake_userenv,
            ),
            create=True,
        ), mock.patch.object(
            windows,
            "_create_lock_helper_pipe",
            return_value=(
                (windows.wintypes.HANDLE(333), windows.wintypes.HANDLE(444)),
                None,
            ),
        ), mock.patch.object(
            windows,
            "_read_lock_helper_pipe",
            return_value=(
                "KDQN_LOCK_HELPER_STARTED\r\nKDQN_LOCK_REQUESTED\r\n",
                True,
            ),
        ):
            ok, message = windows._launch_lock_helper(
                windows.wintypes.HANDLE(1),
                "powershell.exe",
                '"powershell.exe" -EncodedCommand test',
                "C:\\app",
            )

        self.assertTrue(ok, message)
        fake_userenv.CreateEnvironmentBlock.assert_called_once()
        fake_userenv.DestroyEnvironmentBlock.assert_called_once()

    def test_helper_exit_code_includes_signed_and_hex_forms(self):
        self.assertEqual(
            windows._format_process_exit_code(0xFFFFFFFF),
            "-1 (0xFFFFFFFF)",
        )

    def test_launch_lock_helper_preserves_signed_failure_exit_code(self):
        fake_kernel32 = mock.Mock()
        fake_advapi32 = mock.Mock()

        def create_process(_token, _application, _command_line, _security, _thread_security,
                           _inherit, _flags, _environment, _cwd, _startup, info_pointer):
            info = ctypes.cast(
                info_pointer,
                ctypes.POINTER(windows._ProcessInformation),
            ).contents
            info.hProcess = 111
            info.hThread = 222
            return 1

        def get_exit_code(_handle, pointer):
            ctypes.cast(pointer, ctypes.POINTER(windows.wintypes.DWORD))[0] = 0xFFFFFFFF
            return 1

        fake_advapi32.CreateProcessAsUserW.side_effect = create_process
        fake_kernel32.WaitForSingleObject.return_value = windows.WAIT_OBJECT_0
        fake_kernel32.GetExitCodeProcess.side_effect = get_exit_code
        fake_kernel32.CloseHandle.return_value = 1

        with mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(kernel32=fake_kernel32, advapi32=fake_advapi32),
            create=True,
        ), mock.patch.object(
            windows,
            "_create_lock_helper_pipe",
            return_value=(
                (windows.wintypes.HANDLE(333), windows.wintypes.HANDLE(444)),
                None,
            ),
        ), mock.patch.object(
            windows,
            "_read_lock_helper_pipe",
            return_value=("", True),
        ):
            ok, message = windows._launch_lock_helper(
                windows.wintypes.HANDLE(1),
                "powershell.exe",
                '"powershell.exe" -EncodedCommand test',
                "C:\\app",
            )

        self.assertFalse(ok)
        self.assertIn("-1 (0xFFFFFFFF)", message)

    def test_launch_lock_helper_accepts_success_signal_before_process_exit(self):
        fake_kernel32 = mock.Mock()
        fake_advapi32 = mock.Mock()

        def create_process(_token, _application, _command_line, _security, _thread_security,
                           inherit_handles, _flags, _environment, _cwd, startup_pointer, info_pointer):
            startup = ctypes.cast(
                startup_pointer,
                ctypes.POINTER(windows._StartupInfo),
            ).contents
            info = ctypes.cast(
                info_pointer,
                ctypes.POINTER(windows._ProcessInformation),
            ).contents
            self.assertTrue(inherit_handles)
            self.assertTrue(startup.dwFlags & windows.STARTF_USESTDHANDLES)
            self.assertEqual(int(startup.hStdOutput), 444)
            info.hProcess = 111
            info.hThread = 222
            return 1

        fake_advapi32.CreateProcessAsUserW.side_effect = create_process
        fake_kernel32.WaitForSingleObject.return_value = windows.WAIT_TIMEOUT
        fake_kernel32.TerminateProcess.return_value = 1
        fake_kernel32.CloseHandle.return_value = 1

        with mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(kernel32=fake_kernel32, advapi32=fake_advapi32),
            create=True,
        ), mock.patch.object(
            windows,
            "_create_lock_helper_pipe",
            return_value=(
                (windows.wintypes.HANDLE(333), windows.wintypes.HANDLE(444)),
                None,
            ),
        ), mock.patch.object(
            windows,
            "_read_lock_helper_pipe",
            return_value=(
                "KDQN_LOCK_HELPER_STARTED\r\nKDQN_LOCK_REQUESTED\r\n",
                True,
            ),
        ):
            ok, message = windows._launch_lock_helper(
                windows.wintypes.HANDLE(1),
                "powershell.exe",
                '"powershell.exe" -EncodedCommand test',
                "C:\\app",
            )

        self.assertTrue(ok, message)
        self.assertIn("reported LockWorkStation success", message)

    def test_launch_lock_helper_timeout_without_success_signal_is_failure(self):
        fake_kernel32 = mock.Mock()
        fake_advapi32 = mock.Mock()

        def create_process(_token, _application, _command_line, _security, _thread_security,
                           _inherit_handles, _flags, _environment, _cwd, _startup, info_pointer):
            info = ctypes.cast(
                info_pointer,
                ctypes.POINTER(windows._ProcessInformation),
            ).contents
            info.hProcess = 111
            info.hThread = 222
            return 1

        fake_advapi32.CreateProcessAsUserW.side_effect = create_process
        fake_kernel32.WaitForSingleObject.return_value = windows.WAIT_TIMEOUT
        fake_kernel32.CloseHandle.return_value = 1

        with mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(kernel32=fake_kernel32, advapi32=fake_advapi32),
            create=True,
        ), mock.patch.object(
            windows,
            "_create_lock_helper_pipe",
            return_value=(
                (windows.wintypes.HANDLE(333), windows.wintypes.HANDLE(444)),
                None,
            ),
        ), mock.patch.object(
            windows,
            "_read_lock_helper_pipe",
            return_value=("KDQN_LOCK_HELPER_STARTED\r\n", True),
        ), mock.patch.object(
            windows,
            "LOCK_HELPER_TIMEOUT_MS",
            0,
        ):
            ok, message = windows._launch_lock_helper(
                windows.wintypes.HANDLE(1),
                "powershell.exe",
                '"powershell.exe" -EncodedCommand test',
                "C:\\app",
            )

        self.assertFalse(ok)
        self.assertIn("timed out without LockWorkStation success signal", message)
        fake_kernel32.TerminateProcess.assert_called_once_with(111, 1)

    def test_launch_lock_helper_reports_helper_failure_signal(self):
        fake_kernel32 = mock.Mock()
        fake_advapi32 = mock.Mock()

        def create_process(_token, _application, _command_line, _security, _thread_security,
                           _inherit_handles, _flags, _environment, _cwd, _startup, info_pointer):
            info = ctypes.cast(
                info_pointer,
                ctypes.POINTER(windows._ProcessInformation),
            ).contents
            info.hProcess = 111
            info.hThread = 222
            return 1

        fake_advapi32.CreateProcessAsUserW.side_effect = create_process
        fake_kernel32.WaitForSingleObject.return_value = windows.WAIT_OBJECT_0
        fake_kernel32.CloseHandle.return_value = 1

        with mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(kernel32=fake_kernel32, advapi32=fake_advapi32),
            create=True,
        ), mock.patch.object(
            windows,
            "_create_lock_helper_pipe",
            return_value=(
                (windows.wintypes.HANDLE(333), windows.wintypes.HANDLE(444)),
                None,
            ),
        ), mock.patch.object(
            windows,
            "_read_lock_helper_pipe",
            return_value=("KDQN_LOCK_FAILED\r\n", True),
        ):
            ok, message = windows._launch_lock_helper(
                windows.wintypes.HANDLE(1),
                "powershell.exe",
                '"powershell.exe" -EncodedCommand test',
                "C:\\app",
            )

        self.assertFalse(ok)
        self.assertIn("reported LockWorkStation returned FALSE", message)

    def test_lock_helper_signal_preserves_win32_error(self):
        signal, message = windows._lock_helper_signal(
            "KDQN_LOCK_HELPER_STARTED\r\nKDQN_LOCK_FAILED:5\r\n",
        )

        self.assertEqual(signal, "failed")
        self.assertIn("Win32 error 5", message)

    def test_elevated_installer_launches_overlay_in_current_session_directly(self):
        import subprocess

        target = r"C:\ProgramData\KDQN-TimeShield\app\Overlay\KDQN-TimeShield-Overlay.exe"
        fake_windll = mock.Mock(
            kernel32=mock.Mock(),
            wtsapi32=mock.Mock(),
            advapi32=mock.Mock(),
        )
        with mock.patch.object(windows.os, "name", "nt"), \
                mock.patch.object(windows.common, "is_elevated", return_value=True), \
                mock.patch.object(windows.common, "get_frozen_overlay_path", return_value=target), \
                mock.patch.object(windows, "_active_user_session_ids", return_value=([3], "")), \
                mock.patch.object(windows, "_current_process_session_id", return_value=3), \
                mock.patch.object(windows.os.path, "isdir", return_value=True), \
                mock.patch.object(windows.ctypes, "windll", fake_windll, create=True), \
                mock.patch.object(subprocess, "Popen") as popen:
            ok, message = windows.launch_overlay(packaged=True)

        self.assertTrue(ok, message)
        self.assertEqual(message, "launched directly")
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0], [target])

    def test_lock_workstation_bridges_to_active_session_after_direct_failure(self):
        fake_user32 = mock.Mock()
        fake_user32.LockWorkStation.return_value = 0
        fake_kernel32 = mock.Mock()
        fake_kernel32.GetLastError.return_value = 5
        with mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(user32=fake_user32, kernel32=fake_kernel32),
            create=True,
        ), mock.patch.object(
            windows,
            "_lock_workstation_in_active_session",
            return_value=(True, "interactive helper completed"),
            create=True,
        ) as bridge:
            self.assertTrue(windows.lock_workstation())
        bridge.assert_called_once_with()

    def test_interactive_bridge_uses_primary_token_and_closes_both_handles(self):
        fake_kernel32 = mock.Mock()
        fake_wtsapi32 = mock.Mock()
        fake_advapi32 = mock.Mock()
        closed_handles = []
        launched_tokens = []

        def assign_handle(pointer, value):
            ctypes.cast(
                pointer, ctypes.POINTER(windows.wintypes.HANDLE),
            )[0] = windows.wintypes.HANDLE(value)

        def query_user_token(_session_id, pointer):
            assign_handle(pointer, 111)
            return 1

        def duplicate_token(_token, _access, _attributes, _level, _type, pointer):
            assign_handle(pointer, 222)
            return 1

        def close_handle(handle):
            closed_handles.append(handle.value)
            return 1

        fake_wtsapi32.WTSQueryUserToken.side_effect = query_user_token
        fake_advapi32.DuplicateTokenEx.side_effect = duplicate_token
        fake_kernel32.CloseHandle.side_effect = close_handle

        def launch(token, _application, _command_line, _working_directory):
            launched_tokens.append(token.value)
            return True, "interactive lock helper completed"

        with mock.patch.object(
            windows,
            "_active_user_session_ids",
            return_value=([7], ""),
        ), mock.patch.object(
            windows,
            "_lock_helper_command",
            return_value=("guard.exe", '"guard.exe" --lock-once', "C:\\app"),
        ), mock.patch.object(
            windows,
            "_user_temp_directory",
            return_value=(r"C:\Users\Child\AppData\Local\Temp", None),
        ), mock.patch.object(
            windows,
            "_launch_lock_helper",
            side_effect=launch,
        ), mock.patch.object(
            windows.ctypes,
            "windll",
            mock.Mock(
                kernel32=fake_kernel32,
                wtsapi32=fake_wtsapi32,
                advapi32=fake_advapi32,
            ),
            create=True,
        ):
            ok, message = windows._lock_workstation_in_active_session()

        self.assertTrue(ok, message)
        self.assertEqual(launched_tokens, [222])
        self.assertEqual(closed_handles, [222, 111])
        duplicate_args = fake_advapi32.DuplicateTokenEx.call_args.args
        self.assertEqual(duplicate_args[0].value, 111)
        self.assertEqual(duplicate_args[1], windows.MAXIMUM_ALLOWED)
        self.assertEqual(duplicate_args[3], windows.SECURITY_IMPERSONATION)
        self.assertEqual(duplicate_args[4], windows.TOKEN_PRIMARY)

    def test_pid_cleanup_requires_the_current_process_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "guard.pid")

            written, message = windows.write_guard_pid(1234, path)
            self.assertTrue(written, message)
            self.assertFalse(windows.remove_guard_pid_if_owner(5678, path)[0])
            self.assertTrue(os.path.exists(path))

            removed, message = windows.remove_guard_pid_if_owner(1234, path)
            self.assertTrue(removed, message)
            self.assertFalse(os.path.exists(path))

    def test_mutex_adapter_distinguishes_duplicate_from_api_failure(self):
        class FakeKernel32:
            def __init__(self, last_error):
                self.last_error = last_error
                self.closed = []

            def CreateMutexW(self, _attrs, _initial_owner, _name):
                return 42

            def GetLastError(self):
                return self.last_error

            def CloseHandle(self, handle):
                self.closed.append(handle)
                return 1

        duplicate_kernel = FakeKernel32(183)
        with mock.patch.object(windows.ctypes, "windll", mock.Mock(kernel32=duplicate_kernel), create=True):
            duplicate = windows.acquire_global_mutex("Global\\KDQN-Test")

        self.assertTrue(duplicate["ok"])
        self.assertFalse(duplicate["acquired"])
        self.assertTrue(duplicate["duplicate"])
        self.assertIsNone(duplicate["handle"])
        self.assertEqual(duplicate_kernel.closed, [42])

        failing_kernel = FakeKernel32(0)
        failing_kernel.CreateMutexW = lambda *_args: 0
        with mock.patch.object(windows.ctypes, "windll", mock.Mock(kernel32=failing_kernel), create=True):
            failed = windows.acquire_global_mutex("Global\\KDQN-Test")

        self.assertFalse(failed["ok"])
        self.assertFalse(failed["acquired"])
        self.assertFalse(failed["duplicate"])
        self.assertIsNone(failed["handle"])


class AdminScreenLifecycleTests(unittest.TestCase):
    def test_destroying_admin_screen_clears_widget_references_for_relogin(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.root = mock.Mock()
        app.root.winfo_children.return_value = [mock.Mock()]
        app._idle_timer_id = None
        app._time_timer_id = None
        app.blocking_var = mock.Mock()
        app.blocking_toggle = mock.Mock()
        app.discord_var = mock.Mock()
        app.discord_cb = mock.Mock()
        app.countdown_var = mock.Mock()
        app.countdown_toggle = mock.Mock()

        app._destroy_all_children()

        self.assertFalse(hasattr(app, "blocking_var"))
        self.assertFalse(hasattr(app, "blocking_toggle"))
        self.assertFalse(hasattr(app, "discord_var"))
        self.assertFalse(hasattr(app, "discord_cb"))
        self.assertFalse(hasattr(app, "countdown_var"))
        self.assertFalse(hasattr(app, "countdown_toggle"))

    def test_countdown_preference_is_saved(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.cfg = {"show_countdown": True}
        app._save = mock.Mock(return_value=True)
        app._sync_countdown_checkbox = mock.Mock()

        with mock.patch.object(
            guard_admin.windows, "restart_overlay", return_value=(True, "restarted"),
        ) as restart:
            app._do_toggle_countdown(False)

        app._save.assert_called_once_with(show_countdown=False)
        app._sync_countdown_checkbox.assert_called_once_with()
        restart.assert_not_called()

    def test_countdown_checkbox_reflects_saved_preference(self):
        class FakeBooleanVar:
            def __init__(self):
                self.value = None

            def set(self, value):
                self.value = value

        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.cfg = {"show_countdown": False}
        app.cfg_ok = True
        app.countdown_var = FakeBooleanVar()
        app.countdown_toggle = mock.Mock()

        app._sync_countdown_checkbox()

        self.assertFalse(app.countdown_var.value)
        app.countdown_toggle.config.assert_called_once_with(state="normal")

    def test_countdown_toggle_reverts_until_password_is_confirmed(self):
        class FakeBooleanVar:
            def __init__(self, value):
                self.value = value

            def get(self):
                return self.value

            def set(self, value):
                self.value = value

        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.cfg = {"show_countdown": True}
        app.cfg_ok = True
        app.countdown_var = FakeBooleanVar(False)
        app._ask_password = mock.Mock()

        app._toggle_countdown()

        self.assertTrue(app.countdown_var.value)
        app._ask_password.assert_called_once_with(app._do_toggle_countdown, False)


class ProcessTerminationTests(unittest.TestCase):
    @staticmethod
    def _tasklist_row(image, pid="1234"):
        return '"{}","{}","Console","1","10 K"\n'.format(image, pid)

    def test_kill_process_accepts_process_that_exits_during_taskkill(self):
        taskkill_error = (
            "ERROR: The process with PID 1234 could not be terminated.\n"
            "Reason: There is no running instance of the task."
        )
        with mock.patch.object(
            windows.common,
            "run_cmd",
            side_effect=[
                (128, "", taskkill_error),
                (0, self._tasklist_row("explorer.exe"), ""),
            ],
        ):
            ok, message = windows.kill_process("steamwebhelper.exe")

        self.assertTrue(ok)
        self.assertIn("already exited", message)

    def test_kill_process_keeps_real_failure_when_process_remains(self):
        taskkill_error = "ERROR: Access is denied."
        with mock.patch.object(
            windows.common,
            "run_cmd",
            side_effect=[
                (5, "", taskkill_error),
                (0, self._tasklist_row("steamwebhelper.exe"), ""),
            ],
        ):
            ok, message = windows.kill_process("steamwebhelper.exe")

        self.assertFalse(ok)
        self.assertEqual(message, taskkill_error)

    def test_admin_overlay_identity_matches_frozen_and_installed_source_processes(self):
        frozen = {
            "pid": 101,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "executable_path": (
                "C:\\ProgramData\\KDQN-TimeShield\\app\\Overlay\\"
                "KDQN-TimeShield-Overlay.exe"
            ),
        }
        source = {
            "pid": 102,
            "image": "pythonw.exe",
            "command_line": (
                '"C:\\Python\\pythonw.exe" '
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\timer_overlay.py"'
            ).casefold(),
        }
        unrelated = {
            "pid": 103,
            "image": "pythonw.exe",
            "command_line": '"C:\\Other\\timer_overlay.py"'.casefold(),
        }

        self.assertTrue(windows.is_admin_overlay_process_identity(frozen))
        self.assertTrue(windows.is_admin_overlay_process_identity(source))
        self.assertFalse(windows.is_admin_overlay_process_identity(unrelated))

    def test_watchdog_identity_matches_frozen_and_installed_source_processes(self):
        frozen = {
            "pid": 108,
            "image": "kdqn-watchdog.exe",
            "command_line": "",
            "executable_path": (
                "C:\\ProgramData\\KDQN-TimeShield\\app\\Watchdog\\"
                "KDQN-Watchdog.exe"
            ),
        }
        source = {
            "pid": 109,
            "image": "pythonw.exe",
            "command_line": (
                '"C:\\Python\\pythonw.exe" '
                '"C:\\ProgramData\\KDQN\\app\\watchdog.py"'
            ).casefold(),
        }

        self.assertTrue(windows.is_watchdog_process_identity(frozen))
        self.assertTrue(windows.is_watchdog_process_identity(source))

    def test_merge_process_identities_prefers_new_creation_for_reused_pid(self):
        old = {"pid": 110, "creation_time": 1, "image": "old.exe"}
        new = {"pid": 110, "creation_time": 2, "image": "new.exe"}

        merged = uninstall._merge_process_identities([old], [new])

        self.assertEqual(merged, [new])

    def test_source_identity_requires_an_exact_script_argument(self):
        identity = {
            "pid": 104,
            "image": "pythonw.exe",
            "command_line": (
                '"C:\\Python\\pythonw.exe" '
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\timer_overlay.py.bak"'
            ).casefold(),
        }

        self.assertFalse(windows.is_admin_overlay_process_identity(identity))

    def test_source_identity_does_not_match_a_later_argument(self):
        identity = {
            "pid": 105,
            "image": "pythonw.exe",
            "command_line": (
                '"C:\\Python\\pythonw.exe" "C:\\Other\\worker.py" '
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\timer_overlay.py"'
            ).casefold(),
        }

        self.assertFalse(windows.is_admin_overlay_process_identity(identity))

    def test_frozen_identity_requires_an_installed_executable_path(self):
        identity = {
            "pid": 106,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "executable_path": r"C:\Other\KDQN-TimeShield-Overlay.exe",
        }

        self.assertFalse(windows.is_admin_overlay_process_identity(identity))

    def test_frozen_identity_uses_command_line_when_process_path_is_unavailable(self):
        identity = {
            "pid": 107,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ).casefold(),
            "creation_time": None,
            "executable_path": None,
        }

        self.assertTrue(windows.is_guard_process_identity(identity))

    def test_process_scan_fails_closed_when_python_command_line_is_unavailable(self):
        tasklist = self._tasklist_row("pythonw.exe", 105)
        with mock.patch.object(
            windows.common,
            "run_cmd",
            side_effect=[
                (0, tasklist, ""),
                (5, "", "Access is denied."),
            ],
        ):
            identities = windows.get_admin_overlay_process_identities()

        self.assertIsNone(identities)

    def test_stale_live_guard_pid_is_not_reported_as_a_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_path = os.path.join(directory, "guard.pid")
            with open(pid_path, "w", encoding="ascii") as stream:
                stream.write("321")
            unrelated = {
                "pid": 321,
                "image": "explorer.exe",
                "command_line": "C:\\Windows\\explorer.exe",
                "creation_time": 321,
                "executable_path": r"C:\Windows\explorer.exe",
            }
            with mock.patch.object(uninstall.windows, "get_guard_process_identities", return_value=[]), \
                    mock.patch.object(uninstall.windows, "probe_pid_alive", return_value=True), \
                    mock.patch.object(uninstall.windows, "inspect_process_identity", return_value=(True, unrelated)), \
                    mock.patch.object(uninstall.windows, "is_guard_process_identity", return_value=False), \
                    mock.patch.object(uninstall.windows, "is_timeshield_process_identity", return_value=False), \
                    mock.patch.object(uninstall, "_capture_guard_identities", return_value=[]), \
                    mock.patch.object(uninstall, "_capture_admin_overlay_identities", return_value=[]), \
                    mock.patch.object(uninstall, "_capture_watchdog_identities", return_value=[]), \
                    mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                    mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                    mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                    mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                    mock.patch.object(uninstall.windows, "terminate_process_identity") as terminate:
                stopped, message = uninstall.stop_current_task(timeout=0, pid_path=pid_path)

        self.assertTrue(stopped, message)
        self.assertIn("absent after task stop", message)
        terminate.assert_not_called()

    def test_live_guard_pid_with_unverifiable_identity_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_path = os.path.join(directory, "guard.pid")
            with open(pid_path, "w", encoding="ascii") as stream:
                stream.write("322")
            with mock.patch.object(uninstall.windows, "get_guard_process_identities", return_value=[]), \
                    mock.patch.object(uninstall.windows, "probe_pid_alive", return_value=True), \
                    mock.patch.object(uninstall.windows, "inspect_process_identity", return_value=(False, None)), \
                    mock.patch.object(uninstall.windows, "get_process_diagnostic", return_value="access denied"), \
                    mock.patch.object(uninstall, "_capture_guard_identities", return_value=[]), \
                    mock.patch.object(uninstall, "_capture_admin_overlay_identities", return_value=[]), \
                    mock.patch.object(uninstall, "_capture_watchdog_identities", return_value=[]), \
                    mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                    mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                    mock.patch.object(uninstall.tasks, "query_state", return_value=(True, "running", "state")), \
                    mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                    mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")):
                stopped, message = uninstall.stop_current_task(timeout=0, pid_path=pid_path)

        self.assertFalse(stopped)
        self.assertIn("guard_pid", message)
        self.assertIn("inspect_error=access denied", message)

    def test_new_guard_seen_after_task_stop_is_terminated(self):
        identity = {
            "pid": 323,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
            "creation_time": 323,
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(uninstall, "_capture_guard_identities", side_effect=[[], [identity]]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_guard_absent", side_effect=[None, True]), \
                mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                mock.patch.object(uninstall.windows, "is_process_identity_alive", return_value=True), \
                mock.patch.object(uninstall.windows, "terminate_process_identity", return_value=(True, "terminated")) as terminate:
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertTrue(stopped, message)
        terminate.assert_called_once_with(identity)

    def test_termination_failure_reports_identity_and_attempt(self):
        identity = {
            "pid": 324,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "C:\\ProgramData\\KDQN-TimeShield\\app\\Overlay\\KDQN-TimeShield-Overlay.exe",
            "creation_time": 324,
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Overlay\KDQN-TimeShield-Overlay.exe",
        }
        with mock.patch.object(uninstall, "_capture_guard_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", side_effect=[[identity], [identity]]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_guard_absent", return_value=True), \
                mock.patch.object(uninstall, "_admin_overlay_absent", return_value=False), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "query_state", return_value=(True, "running", "state")), \
                mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                mock.patch.object(uninstall.windows, "is_timeshield_process_identity_alive", return_value=True), \
                mock.patch.object(uninstall.windows, "terminate_process_identity", return_value=(False, "TerminateProcess failed for PID 324 (Win32 error 5)")):
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertFalse(stopped)
        self.assertIn("termination_attempts", message)
        self.assertIn("pid=324", message)
        self.assertIn(r"path=C:\ProgramData\KDQN-TimeShield\app\Overlay\KDQN-TimeShield-Overlay.exe", message)
        self.assertIn("Win32 error 5", message)

    def test_terminate_process_identity_rejects_reused_pid(self):
        class FakeKernel32:
            def __init__(self):
                self.terminated = 0

            def OpenProcess(self, _access, _inherit, _pid):
                return 77

            def GetProcessTimes(self, _handle, creation, _exit, _kernel, _user):
                creation._obj.dwLowDateTime = 2
                creation._obj.dwHighDateTime = 3
                return 1

            def TerminateProcess(self, _handle, _code):
                self.terminated += 1
                return 1

            def WaitForSingleObject(self, _handle, _timeout):
                return windows.WAIT_OBJECT_0

            def CloseHandle(self, _handle):
                return 1

        fake_kernel32 = FakeKernel32()
        identity = {
            "pid": 106,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "creation_time": (4 << 32) | 2,
        }
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32):
            terminated, message = windows.terminate_process_identity(identity)

        self.assertFalse(terminated)
        self.assertIn("replaced", message)
        self.assertEqual(fake_kernel32.terminated, 0)

    def test_terminate_process_identity_uses_handle_for_matching_process(self):
        class FakeKernel32:
            def __init__(self):
                self.terminated = 0

            def OpenProcess(self, _access, _inherit, _pid):
                return 78

            def GetProcessTimes(self, _handle, creation, _exit, _kernel, _user):
                creation._obj.dwLowDateTime = 2
                creation._obj.dwHighDateTime = 3
                return 1

            def TerminateProcess(self, _handle, _code):
                self.terminated += 1
                return 1

            def WaitForSingleObject(self, _handle, _timeout):
                return windows.WAIT_OBJECT_0

            def CloseHandle(self, _handle):
                return 1

        fake_kernel32 = FakeKernel32()
        identity = {
            "pid": 107,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "creation_time": (3 << 32) | 2,
        }
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32):
            terminated, message = windows.terminate_process_identity(identity)

        self.assertTrue(terminated, message)
        self.assertEqual(fake_kernel32.terminated, 1)

    def test_open_process_failure_records_win32_error_and_access_mask(self):
        class FakeKernel32:
            def OpenProcess(self, _access, _inherit, _pid):
                return 0

            def GetLastError(self):
                return windows.ERROR_ACCESS_DENIED

        fake_kernel32 = FakeKernel32()
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32), \
                mock.patch.object(windows.common, "log"):
            handle = windows._open_process_handle(
                10144, windows.PROCESS_TERMINATION_ACCESS,
            )
            diagnostic = windows.get_process_diagnostic()

        self.assertIsNone(handle)
        self.assertIn("PID 10144", diagnostic)
        self.assertIn("access=0x00100401", diagnostic)
        self.assertIn("Win32 error 5", diagnostic)

    def test_inspection_open_process_denials_are_quiet_but_diagnostic_is_retained(self):
        class FakeKernel32:
            def OpenProcess(self, _access, _inherit, _pid):
                return 0

            def GetLastError(self):
                return windows.ERROR_ACCESS_DENIED

        fake_kernel32 = FakeKernel32()
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32), \
                mock.patch.object(windows.common, "log") as log:
            windows._clear_process_diagnostic()
            self.assertIsNone(windows.get_process_creation_time(10145, log_failure=False))
            self.assertIsNone(windows.get_process_image_path(10145, log_failure=False))
            diagnostic = windows.get_process_diagnostic()

        log.assert_not_called()
        self.assertIn("PID 10145", diagnostic)
        self.assertIn("access=0x00001000", diagnostic)
        self.assertIn("Win32 error 5", diagnostic)

    def test_cim_identity_probe_avoids_openprocess_for_system_guard(self):
        tasklist = self._tasklist_row("KDQN-TimeShield-Guard.exe", 10158)
        cim_record = json.dumps({
            "Name": "KDQN-TimeShield-Guard.exe",
            "ProcessId": 10158,
            "CommandLine": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ),
            "ExecutablePath": (
                "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\"
                "KDQN-TimeShield-Guard.exe"
            ),
            "CreationTime": 132456789,
        })
        with mock.patch.object(
            windows.common,
            "run_cmd",
            side_effect=[(0, tasklist, ""), (0, cim_record, "")],
        ), mock.patch.object(
            windows,
            "get_process_creation_time",
        ) as creation_time, mock.patch.object(
            windows,
            "get_process_image_path",
        ) as image_path:
            inspection_ok, identity = windows.inspect_process_identity(10158)

        self.assertTrue(inspection_ok)
        self.assertEqual(identity["pid"], 10158)
        self.assertEqual(identity["image"], "kdqn-timeshield-guard.exe")
        self.assertEqual(identity["creation_time"], 132456789)
        self.assertIn("KDQN-TimeShield-Guard.exe", identity["executable_path"])
        creation_time.assert_not_called()
        image_path.assert_not_called()

    def test_cim_identity_probe_rejects_pid_mismatch(self):
        tasklist = self._tasklist_row("KDQN-TimeShield-Guard.exe", 10159)
        cim_record = json.dumps({
            "Name": "KDQN-TimeShield-Guard.exe",
            "ProcessId": 10160,
            "CommandLine": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
            "ExecutablePath": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
        })
        with mock.patch.object(
            windows.common,
            "run_cmd",
            side_effect=[(0, tasklist, ""), (0, cim_record, "")],
        ):
            inspection_ok, identity = windows.inspect_process_identity(10159)

        self.assertFalse(inspection_ok)
        self.assertIsNone(identity)
        self.assertIn("returned PID 10160", windows.get_process_diagnostic())

    def test_guard_stop_request_is_identity_scoped(self):
        identity = {"pid": 10146, "creation_time": 456}
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "guard.stop")
            with mock.patch.object(windows.os, "name", "posix"):
                written, write_message = windows.write_guard_stop_request([identity], path=path)
                self.assertTrue(written, write_message)

                with mock.patch.object(windows, "get_process_creation_time", return_value=456):
                    self.assertTrue(windows.guard_stop_requested(10146, 100, path=path))
                    self.assertFalse(windows.guard_stop_requested(10147, 100, path=path))

                removed, remove_message = windows.remove_guard_stop_request(path=path)
                self.assertTrue(removed, remove_message)

    def test_guard_stop_request_fails_closed_when_creation_time_is_unavailable(self):
        identity = {"pid": 10153, "creation_time": 456}
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "guard.stop")
            with mock.patch.object(windows.os, "name", "posix"):
                written, write_message = windows.write_guard_stop_request([identity], path=path)
                self.assertTrue(written, write_message)

                with mock.patch.object(windows, "get_process_creation_time", return_value=None):
                    self.assertFalse(windows.guard_stop_requested(10153, 100, path=path))

    def test_capture_guard_identities_uses_pid_identity_when_scan_is_uncertain(self):
        identity = {
            "pid": 10161,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
            "creation_time": 10161,
            "executable_path": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(
            uninstall.windows,
            "get_guard_process_identities",
            return_value=None,
        ), mock.patch.object(
            uninstall,
            "_capture_guard_identity",
            return_value=identity,
        ):
            captured = uninstall._capture_guard_identities()

        self.assertEqual(captured, [identity])

    def test_guard_absent_uses_captured_identity_when_scan_is_uncertain(self):
        identity = {
            "pid": 10162,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
            "creation_time": 10162,
            "executable_path": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(
            uninstall.windows,
            "get_guard_process_identities",
            return_value=None,
        ), mock.patch.object(
            uninstall.windows,
            "is_process_identity_alive",
            return_value=False,
        ):
            absent = uninstall._guard_absent([identity])

        self.assertTrue(absent)

    def test_stop_uses_captured_guard_when_refresh_scan_is_uncertain(self):
        identity = {
            "pid": 10163,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
            "creation_time": 10163,
            "executable_path": "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(
            uninstall,
            "_capture_guard_identities",
            side_effect=[[identity], None],
        ), mock.patch.object(
            uninstall,
            "_capture_admin_overlay_identities",
            side_effect=[[], []],
        ), mock.patch.object(
            uninstall,
            "_capture_watchdog_identities",
            side_effect=[[], []],
        ), mock.patch.object(
            uninstall,
            "_guard_absent",
            side_effect=[False, True],
        ), mock.patch.object(
            uninstall,
            "_admin_overlay_absent",
            return_value=True,
        ), mock.patch.object(
            uninstall,
            "_watchdog_absent",
            return_value=True,
        ), mock.patch.object(
            uninstall.tasks,
            "disable_task",
            return_value=(True, "disabled"),
        ), mock.patch.object(
            uninstall.tasks,
            "end_task",
            return_value=(True, "ended"),
        ), mock.patch.object(
            uninstall,
            "_request_guard_stop",
            return_value=(True, "stop requested"),
        ), mock.patch.object(
            uninstall.windows,
            "is_process_identity_alive",
            return_value=True,
        ), mock.patch.object(
            uninstall.windows,
            "terminate_process_identity",
            return_value=(True, "CIM terminated"),
        ) as terminate:
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertTrue(stopped, message)
        terminate.assert_called_once_with(identity)

    def test_uninstaller_stop_request_does_not_require_payload_directory(self):
        identity = {"pid": 10147, "creation_time": 457}
        with mock.patch.object(
            uninstall.common,
            "APP_DIR",
            os.path.join(tempfile.gettempdir(), "missing-kdqn-payload"),
        ), mock.patch.object(
            uninstall.windows,
            "write_guard_stop_request",
            return_value=(True, "Guard stop request written"),
        ) as write_request:
            requested, request_message = uninstall._request_guard_stop([identity])

        self.assertTrue(requested, request_message)
        write_request.assert_called_once_with([identity])

    def test_uninstall_requests_guard_stop_before_task_end(self):
        identity = {
            "pid": 10148,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "",
            "creation_time": 10148,
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
        }
        events = []

        def disable_task():
            events.append("disable")
            return True, "disabled"

        def end_task():
            events.append("end")
            return True, "ended"

        def request_stop(identities):
            events.append("request")
            self.assertEqual(identities, [identity])
            return True, "Guard stop request written"

        with mock.patch.object(uninstall, "_capture_guard_identities", return_value=[identity]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", return_value=[]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", return_value=[]), \
                mock.patch.object(uninstall.tasks, "disable_task", side_effect=disable_task), \
                mock.patch.object(uninstall.tasks, "end_task", side_effect=end_task), \
                mock.patch.object(uninstall, "_request_guard_stop", side_effect=request_stop), \
                mock.patch.object(uninstall, "_guard_absent", return_value=True), \
                mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(
                    uninstall.windows,
                    "remove_guard_stop_request",
                    return_value=(True, "Guard stop request already absent"),
                ) as remove_request:
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertTrue(stopped, message)
        self.assertEqual(events, ["disable", "request", "end"])
        self.assertIn("stop_request=ok=True", message)
        remove_request.assert_called_once_with()

    def test_graceful_stop_failure_keeps_verified_termination_fallback(self):
        identity = {
            "pid": 10149,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "",
            "creation_time": 10149,
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(uninstall, "_capture_guard_identities", side_effect=[[identity], [identity]]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_guard_absent", side_effect=[False, True]), \
                mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                mock.patch.object(
                    uninstall,
                    "_request_guard_stop",
                    return_value=(False, "Guard stop request unavailable"),
                ), \
                mock.patch.object(uninstall.windows, "is_process_identity_alive", return_value=True), \
                mock.patch.object(
                    uninstall.windows,
                    "terminate_process_identity",
                    return_value=(True, "terminated"),
                ) as terminate, \
                mock.patch.object(
                    uninstall.windows,
                    "remove_guard_stop_request",
                    return_value=(True, "Guard stop request already absent"),
                ):
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertTrue(stopped, message)
        terminate.assert_called_once_with(identity)
        self.assertIn("stop_request=ok=False", message)
        self.assertIn("Guard stop request unavailable", message)

    def test_guard_unknown_liveness_uses_identity_safe_termination_fallback(self):
        identity = {
            "pid": 10154,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": "",
            "creation_time": 10154,
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(uninstall, "_capture_guard_identities", side_effect=[[identity], [identity]]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", side_effect=[[], []]), \
                mock.patch.object(uninstall, "_guard_absent", side_effect=[False, True]), \
                mock.patch.object(uninstall, "_admin_overlay_absent", return_value=True), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                mock.patch.object(uninstall, "_request_guard_stop", return_value=(True, "written")), \
                mock.patch.object(uninstall.windows, "is_process_identity_alive", return_value=None), \
                mock.patch.object(
                    uninstall.windows,
                    "terminate_process_identity",
                    return_value=(True, "CIM terminated"),
                ) as terminate, \
                mock.patch.object(
                    uninstall.windows,
                    "remove_guard_stop_request",
                    return_value=(True, "removed"),
                ):
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertTrue(stopped, message)
        terminate.assert_called_once_with(identity)

    def test_termination_probe_does_not_log_expected_access_denials(self):
        class FakeKernel32:
            def OpenProcess(self, _access, _inherit, _pid):
                return 0

            def GetLastError(self):
                return windows.ERROR_ACCESS_DENIED

        with mock.patch.object(windows, "_kernel32", return_value=FakeKernel32()), \
                mock.patch.object(
                    windows,
                    "_enable_debug_privilege",
                    return_value=(False, "debug privilege unavailable"),
                ), \
                mock.patch.object(windows.common, "log") as log:
            handle, attempts = windows._open_process_for_termination(
                10155, [windows.PROCESS_TERMINATION_ACCESS],
            )

        self.assertIsNone(handle)
        self.assertTrue(attempts)
        log.assert_not_called()

    def test_cim_guard_termination_treats_absent_process_as_success(self):
        identity = {
            "pid": 10156,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ),
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(windows.os, "name", "nt"), \
                mock.patch.object(
                    windows.common,
                    "run_cmd",
                    return_value=(0, "ABSENT\n", ""),
                ) as run_cmd:
            terminated, message = windows._terminate_guard_via_cim(identity)

        self.assertTrue(terminated, message)
        self.assertIn("already absent", message)
        run_cmd.assert_called_once()

    def test_cim_guard_termination_rejects_identity_mismatch(self):
        identity = {
            "pid": 10157,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ),
            "executable_path": r"C:\ProgramData\KDQN-TimeShield\app\Guard\KDQN-TimeShield-Guard.exe",
        }
        with mock.patch.object(windows.os, "name", "nt"), \
                mock.patch.object(
                    windows.common,
                    "run_cmd",
                    return_value=(2, "IDENTITY_MISMATCH\n", ""),
                ):
            terminated, message = windows._terminate_guard_via_cim(identity)

        self.assertFalse(terminated)
        self.assertIn("IDENTITY_MISMATCH", message)

    def test_guard_termination_uses_verified_taskkill_fallback(self):
        class FakeKernel32:
            def OpenProcess(self, _access, _inherit, _pid):
                return 0

            def GetLastError(self):
                return windows.ERROR_ACCESS_DENIED

        identity = {
            "pid": 10164,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ).casefold(),
            "creation_time": 123,
            "executable_path": (
                "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\"
                "KDQN-TimeShield-Guard.exe"
            ),
        }
        with mock.patch.object(windows, "_kernel32", return_value=FakeKernel32()), \
                mock.patch.object(
                    windows,
                    "_enable_debug_privilege",
                    return_value=(False, "debug privilege unavailable"),
                ), mock.patch.object(
                    windows,
                    "_terminate_guard_via_cim",
                    return_value=(False, "CIM provider unavailable"),
                ), mock.patch.object(
                    windows,
                    "inspect_process_identity",
                    side_effect=[(True, dict(identity)), (True, None)],
                ), mock.patch.object(
                    windows.common,
                    "run_cmd",
                    return_value=(0, "SUCCESS", ""),
                ) as run_cmd:
            terminated, message = windows.terminate_process_identity(identity)

        self.assertTrue(terminated, message)
        self.assertIn("taskkill terminated verified Guard PID 10164", message)
        run_cmd.assert_called_once_with(
            ["taskkill", "/F", "/PID", "10164"], timeout=20,
        )

    def test_enable_debug_privilege_updates_token_and_closes_handle(self):
        class FakeKernel32:
            def __init__(self):
                self.closed = []

            def GetCurrentProcess(self):
                return 111

            def GetLastError(self):
                return 0

            def CloseHandle(self, handle):
                self.closed.append(handle.value)
                return 1

        class FakeAdvapi32:
            def __init__(self):
                self.adjusted = None

            @staticmethod
            def _assign_handle(pointer, value):
                ctypes.cast(
                    pointer, ctypes.POINTER(windows.wintypes.HANDLE),
                )[0] = windows.wintypes.HANDLE(value)

            def OpenProcessToken(self, _process, _access, pointer):
                self._assign_handle(pointer, 222)
                return 1

            @staticmethod
            def LookupPrivilegeValueW(_system, _name, pointer):
                luid = pointer._obj
                luid.LowPart = 7
                luid.HighPart = 8
                return 1

            def AdjustTokenPrivileges(self, _token, _disable, privileges, *_args):
                self.adjusted = privileges._obj
                return 1

        fake_kernel32 = FakeKernel32()
        fake_advapi32 = FakeAdvapi32()
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32), \
                mock.patch.object(windows, "_advapi32", return_value=fake_advapi32), \
                mock.patch.object(windows.common, "log"):
            enabled, message = windows._enable_debug_privilege()

        self.assertTrue(enabled, message)
        self.assertEqual(message, "SeDebugPrivilege enabled")
        self.assertEqual(fake_kernel32.closed, [222])
        self.assertIsNotNone(fake_advapi32.adjusted)
        self.assertEqual(fake_advapi32.adjusted.PrivilegeCount, 1)
        self.assertEqual(
            fake_advapi32.adjusted.Privileges[0].Attributes,
            windows.SE_PRIVILEGE_ENABLED,
        )

    def test_enable_debug_privilege_reports_unassigned_privilege(self):
        class FakeKernel32:
            def __init__(self):
                self.last_error = 0

            def GetCurrentProcess(self):
                return 111

            def GetLastError(self):
                return self.last_error

            def SetLastError(self, value):
                self.last_error = value

            def CloseHandle(self, _handle):
                return 1

        class FakeAdvapi32:
            @staticmethod
            def _assign_handle(pointer, value):
                ctypes.cast(
                    pointer, ctypes.POINTER(windows.wintypes.HANDLE),
                )[0] = windows.wintypes.HANDLE(value)

            def OpenProcessToken(self, _process, _access, pointer):
                self._assign_handle(pointer, 222)
                return 1

            @staticmethod
            def LookupPrivilegeValueW(_system, _name, pointer):
                luid = pointer._obj
                luid.LowPart = 7
                luid.HighPart = 8
                return 1

            def AdjustTokenPrivileges(self, *_args):
                kernel32.last_error = windows.ERROR_NOT_ALL_ASSIGNED
                return 1

        kernel32 = FakeKernel32()
        advapi32 = FakeAdvapi32()
        with mock.patch.object(windows, "_kernel32", return_value=kernel32), \
                mock.patch.object(windows, "_advapi32", return_value=advapi32), \
                mock.patch.object(windows.common, "log"):
            enabled, message = windows._enable_debug_privilege()

        self.assertFalse(enabled)
        self.assertIn("not assigned", message)
        self.assertIn("Win32 error 1300", message)

    def test_terminate_process_identity_does_not_enable_debug_for_other_open_error(self):
        class FakeKernel32:
            def OpenProcess(self, _access, _inherit, _pid):
                return 0

            def GetLastError(self):
                return 87

        identity = {
            "pid": 109,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "creation_time": 109,
        }
        with mock.patch.object(windows, "_kernel32", return_value=FakeKernel32()), \
                mock.patch.object(windows, "_enable_debug_privilege") as enable, \
                mock.patch.object(windows.common, "log"):
            terminated, message = windows.terminate_process_identity(identity)

        self.assertFalse(terminated)
        enable.assert_not_called()
        self.assertIn("Win32 error 87", message)

    def test_terminate_process_identity_fails_closed_when_debug_privilege_cannot_enable(self):
        class FakeKernel32:
            def OpenProcess(self, _access, _inherit, _pid):
                return 0

            def GetLastError(self):
                return windows.ERROR_ACCESS_DENIED

        identity = {
            "pid": 110,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "creation_time": 110,
        }
        with mock.patch.object(windows, "_kernel32", return_value=FakeKernel32()), \
                mock.patch.object(
                    windows,
                    "_enable_debug_privilege",
                    return_value=(False, "SeDebugPrivilege is not assigned"),
                ) as enable, \
                mock.patch.object(windows.common, "log"):
            terminated, message = windows.terminate_process_identity(identity)

        self.assertFalse(terminated)
        enable.assert_called_once_with()
        self.assertIn("SeDebugPrivilege is not assigned", message)

    def test_terminate_process_identity_retries_after_access_denied(self):
        class FakeKernel32:
            def __init__(self):
                self.open_calls = []
                self.terminated = 0
                self.last_error = 0
                self.closed = []

            def GetCurrentProcess(self):
                return 111

            def OpenProcess(self, access, _inherit, _pid):
                self.open_calls.append(access)
                if len(self.open_calls) == 1:
                    self.last_error = windows.ERROR_ACCESS_DENIED
                    return 0
                self.last_error = 0
                return 444

            def GetLastError(self):
                return self.last_error

            def GetProcessTimes(self, _handle, creation, _exit, _kernel, _user):
                creation._obj.dwLowDateTime = 123
                creation._obj.dwHighDateTime = 0
                return 1

            def TerminateProcess(self, _handle, _code):
                self.terminated += 1
                return 1

            def WaitForSingleObject(self, _handle, _timeout):
                return windows.WAIT_OBJECT_0

            def CloseHandle(self, handle):
                self.closed.append(handle.value if hasattr(handle, "value") else handle)
                return 1

        class FakeAdvapi32:
            @staticmethod
            def _assign_handle(pointer, value):
                ctypes.cast(
                    pointer, ctypes.POINTER(windows.wintypes.HANDLE),
                )[0] = windows.wintypes.HANDLE(value)

            def OpenProcessToken(self, _process, _access, pointer):
                self._assign_handle(pointer, 222)
                return 1

            @staticmethod
            def LookupPrivilegeValueW(_system, _name, pointer):
                luid = pointer._obj
                luid.LowPart = 7
                luid.HighPart = 8
                return 1

            @staticmethod
            def AdjustTokenPrivileges(*_args):
                return 1

        fake_kernel32 = FakeKernel32()
        fake_advapi32 = FakeAdvapi32()
        identity = {
            "pid": 10144,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ).casefold(),
            "creation_time": 123,
            "executable_path": (
                "C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\"
                "KDQN-TimeShield-Guard.exe"
            ),
        }
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32), \
                mock.patch.object(windows, "_advapi32", return_value=fake_advapi32), \
                mock.patch.object(windows.common, "log"):
            terminated, message = windows.terminate_process_identity(identity)

        self.assertTrue(terminated, message)
        self.assertEqual(fake_kernel32.open_calls, [
            windows.PROCESS_TERMINATION_ACCESS,
            windows.PROCESS_TERMINATION_ACCESS,
        ])
        self.assertEqual(fake_kernel32.terminated, 1)

    def test_terminate_process_identity_uses_command_line_when_creation_time_is_unavailable(self):
        class FakeKernel32:
            def __init__(self):
                self.terminated = 0

            def OpenProcess(self, _access, _inherit, _pid):
                return 79

            def GetProcessTimes(self, _handle, _creation, _exit, _kernel, _user):
                return 0

            def TerminateProcess(self, _handle, _exit_code):
                self.terminated += 1
                return 1

            def WaitForSingleObject(self, _handle, _wait_ms):
                return windows.WAIT_OBJECT_0

            def CloseHandle(self, _handle):
                return 1

        identity = {
            "pid": 108,
            "image": "kdqn-timeshield-guard.exe",
            "command_line": (
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\Guard\\'
                'KDQN-TimeShield-Guard.exe"'
            ).casefold(),
            "creation_time": None,
            "executable_path": None,
        }
        fake_kernel32 = FakeKernel32()
        with mock.patch.object(windows, "_kernel32", return_value=fake_kernel32), \
                mock.patch.object(windows, "inspect_process_identity", return_value=(True, dict(identity))):
            terminated, message = windows.terminate_process_identity(identity)

        self.assertTrue(terminated, message)
        self.assertEqual(fake_kernel32.terminated, 1)

    def test_admin_overlay_scan_ignores_unrelated_python_processes(self):
        def row(image, pid):
            return '"{}","{}","Console","1","10 K"\n'.format(image, pid)

        with mock.patch.object(
            windows.common,
            "run_cmd",
            side_effect=[
                (
                    0,
                    row("KDQN-TimeShield-Admin.exe", 101)
                    + row("pythonw.exe", 102)
                    + row("pythonw.exe", 103),
                    "",
                ),
                (0, row("KDQN-TimeShield-Admin.exe", 101), ""),
                (0, "", ""),
                (0, row("pythonw.exe", 102), ""),
                (
                    0,
                    r'"C:\Python\pythonw.exe" "C:\ProgramData\KDQN-TimeShield\app\timer_overlay.py"',
                    "",
                ),
                (0, row("pythonw.exe", 103), ""),
                (0, r"C:\Other\worker.py", ""),
            ],
        ), mock.patch.object(
            windows,
            "get_process_image_path",
            side_effect=[
                r"C:\ProgramData\KDQN-TimeShield\app\Admin\KDQN-TimeShield-Admin.exe",
                r"C:\Python\pythonw.exe",
                r"C:\Python\pythonw.exe",
            ],
        ):
            identities = windows.get_admin_overlay_process_identities()

        self.assertEqual([item["pid"] for item in identities], [101, 102])

    def test_uninstall_stops_captured_overlay_before_payload_cleanup(self):
        identity = {
            "pid": 42,
            "image": "kdqn-timeshield-overlay.exe",
            "command_line": "",
            "creation_time": 42,
        }
        with mock.patch.object(uninstall, "_capture_guard_identities", return_value=[]), \
                mock.patch.object(uninstall, "_capture_admin_overlay_identities", return_value=[identity]), \
                mock.patch.object(uninstall, "_capture_watchdog_identities", return_value=[]), \
                mock.patch.object(uninstall, "_watchdog_absent", return_value=True), \
                mock.patch.object(uninstall.tasks, "disable_task", return_value=(True, "disabled")), \
                mock.patch.object(uninstall.tasks, "end_task", return_value=(True, "ended")), \
                mock.patch.object(uninstall, "_guard_absent", return_value=True), \
                mock.patch.object(uninstall, "_admin_overlay_absent", side_effect=[False, True]), \
                mock.patch.object(uninstall.windows, "is_timeshield_process_identity_alive", return_value=True), \
                mock.patch.object(uninstall.windows, "terminate_process_identity", return_value=(True, "terminated")) as terminate:
            stopped, message = uninstall.stop_current_task(timeout=0)

        self.assertTrue(stopped, message)
        terminate.assert_called_once_with(identity)


class GuardReconciliationTests(unittest.TestCase):
    def configured(self, enabled=True):
        cfg = config.default_config()
        cfg.update({
            "blocking_enabled": enabled,
            "blocklist": ["game"],
            "web_blocklist": ["game.example"],
            "discord_blocked": False,
        })
        return cfg

    def test_reconcile_blocking_reports_all_channels(self):
        with mock.patch.object(guard.windows, "get_running_processes", return_value={"game"}), \
                mock.patch.object(guard.windows, "kill_process", return_value=(True, "blocked game.exe")) as kill, \
                mock.patch.object(guard.hosts, "apply", return_value=(True, True)) as apply_hosts, \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {"rules": [], "changed": 1, "failed": 0})) as reconcile_fw:
            result = guard.reconcile_blocking(self.configured(), config_ok=True)

        self.assertTrue(result["ok"])
        self.assertTrue(result["blocking_enabled"])
        self.assertTrue(result["process"]["ok"])
        self.assertEqual(result["process"]["blocked"], ["game"])
        self.assertTrue(result["hosts"]["ok"])
        self.assertTrue(result["firewall"]["ok"])
        kill.assert_called_once_with("game.exe")
        apply_hosts.assert_called_once_with(["game.example"], write=True)
        reconcile_fw.assert_called_once_with(True)

    def test_disabled_reconciliation_clears_hosts_without_querying_processes(self):
        with mock.patch.object(guard.windows, "get_running_processes") as running, \
                mock.patch.object(guard.hosts, "apply", return_value=(True, True)) as apply_hosts, \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {"rules": [], "changed": 1, "failed": 0})) as reconcile_fw:
            result = guard.reconcile_blocking(self.configured(False), config_ok=True)

        self.assertTrue(result["ok"])
        self.assertFalse(result["blocking_enabled"])
        self.assertTrue(result["process"]["ok"])
        self.assertFalse(result["process"]["attempted"])
        running.assert_not_called()
        apply_hosts.assert_called_once_with([], write=True)
        reconcile_fw.assert_called_once_with(False)

    def test_invalid_config_uses_trusted_defaults_for_reconciliation(self):
        attacker_cfg = self.configured(False)
        attacker_cfg.update({
            "blocklist": ["attacker-process"],
            "web_blocklist": ["attacker.example"],
            "discord_blocked": False,
        })
        with mock.patch.object(guard.windows, "get_running_processes", return_value=set()), \
                mock.patch.object(guard.hosts, "apply", return_value=(True, False)) as apply_hosts, \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {})):
            result = guard.reconcile_blocking(attacker_cfg, config_ok=False)

        self.assertTrue(result["ok"])
        self.assertTrue(result["safe_mode"])
        self.assertTrue(result["blocking_enabled"])
        applied_domains = apply_hosts.call_args.args[0]
        self.assertNotIn("attacker.example", applied_domains)
        self.assertIn("roblox.com", applied_domains)

    def test_reconciliation_surfaces_channel_failures(self):
        with mock.patch.object(guard.windows, "get_running_processes", side_effect=RuntimeError("tasklist unavailable")), \
                mock.patch.object(guard.hosts, "apply", return_value=(False, True)), \
                mock.patch.object(guard.firewall, "reconcile", return_value=(False, {"failed": 1})):
            result = guard.reconcile_blocking(self.configured(), config_ok=True)

        self.assertFalse(result["ok"])
        self.assertFalse(result["process"]["ok"])
        self.assertFalse(result["hosts"]["ok"])
        self.assertFalse(result["firewall"]["ok"])


class GuardRuntimeTests(unittest.TestCase):
    def test_duplicate_guard_does_not_remove_winner_pid(self):
        duplicate = {
            "ok": True,
            "acquired": False,
            "duplicate": True,
            "handle": None,
            "message": "mutex already exists",
        }
        with mock.patch.object(guard.windows, "acquire_global_mutex", return_value=duplicate), \
                mock.patch.object(guard.windows, "remove_guard_pid_if_owner") as remove_pid:
            self.assertEqual(guard.main(), 0)
        remove_pid.assert_not_called()

    def test_guard_accepts_identity_scoped_stop_request_before_enforcement(self):
        mutex = {
            "ok": True,
            "acquired": True,
            "duplicate": False,
            "handle": 77,
            "message": "mutex acquired",
        }
        with mock.patch.object(guard.windows, "acquire_global_mutex", return_value=mutex), \
                mock.patch.object(
                    guard.windows,
                    "ensure_guard_stop_channel",
                    return_value=(True, "Guard stop channel ready"),
                ) as ensure_channel, \
                mock.patch.object(guard, "write_pid", return_value=True), \
                mock.patch.object(guard.common, "is_elevated", return_value=True), \
                mock.patch.object(guard.windows, "guard_stop_requested", return_value=True) as requested, \
                mock.patch.object(guard, "cleanup_and_exit", return_value=0) as cleanup, \
                mock.patch.object(guard, "remove_pid"):
            result = guard.main()

        self.assertEqual(result, 0)
        ensure_channel.assert_called_once_with()
        requested.assert_called_once()
        cleanup.assert_called_once_with(
            0,
            reason="stop-request",
            mutex_handle=77,
            pid=mock.ANY,
        )

    def test_expiry_lock_persistence_happens_before_lock_request(self):
        cfg = guard.prepare_expiry_state(self._running_cfg())
        calls = []

        def persist(value, path=None):
            calls.append(("persist", value["expiry_lock_state"]))
            return True, "persisted"

        def lock():
            calls.append(("lock", None))
            return True

        with mock.patch.object(guard.config, "persist_guard_state", side_effect=persist), \
                mock.patch.object(guard.windows, "lock_workstation", side_effect=lock):
            result = guard.request_expiry_lock(cfg)

        self.assertTrue(result["lock_latched"])
        self.assertEqual(calls, [("persist", "pending"), ("lock", None), ("persist", "locked")])

    @staticmethod
    def _running_cfg():
        cfg = config.default_config()
        cfg.update({"paused": False, "deadline_epoch": 100, "remaining_seconds": 1})
        return cfg


if __name__ == "__main__":
    unittest.main()


class OverlayUnitTests(unittest.TestCase):
    def test_overlay_active_session_content(self):
        import timer_overlay
        overlay = timer_overlay.CountdownOverlay.__new__(timer_overlay.CountdownOverlay)
        overlay.label = mock.Mock()
        overlay.root = mock.Mock()
        overlay.root.winfo_reqwidth.return_value = 200
        overlay.root.winfo_screenwidth.return_value = 1920
        overlay._last_text = ""
        overlay._last_fg = ""
        overlay._visible = False
        overlay._user_moved = False

        # Session with 15 minutes remaining
        now = 1000.0
        cfg = {"deadline_epoch": now + 900, "paused": False, "remaining_seconds": 900, "blocking_enabled": True}
        with mock.patch.object(timer_overlay.config, "load_validated", return_value=(cfg, True)), \
                mock.patch.object(timer_overlay.time, "time", return_value=now):
            overlay.update_state()

        self.assertIn("còn 15 phút", overlay._last_text)
        self.assertTrue(overlay._visible)

    def test_overlay_hides_when_countdown_is_disabled(self):
        import timer_overlay
        overlay = timer_overlay.CountdownOverlay.__new__(timer_overlay.CountdownOverlay)
        overlay.label = mock.Mock()
        overlay.root = mock.Mock()
        overlay.root.winfo_reqwidth.return_value = 200
        overlay.root.winfo_screenwidth.return_value = 1920
        overlay._last_text = ""
        overlay._last_fg = ""
        overlay._visible = True
        overlay._user_moved = False

        now = 1000.0
        cfg = {
            "deadline_epoch": now + 900,
            "paused": False,
            "remaining_seconds": 900,
            "show_countdown": False,
        }
        with mock.patch.object(timer_overlay.config, "load_validated", return_value=(cfg, True)), \
                mock.patch.object(timer_overlay.time, "time", return_value=now):
            overlay.update_state()

        self.assertFalse(overlay._visible)
        overlay.root.withdraw.assert_called_once_with()

    def test_restart_overlay_replaces_overlay_without_closing_admin(self):
        overlay_identity = {
            "pid": 201,
            "image": "pythonw.exe",
            "command_line": (
                '"C:\\Python\\pythonw.exe" '
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\timer_overlay.py"'
            ).casefold(),
        }
        admin_identity = {
            "pid": 202,
            "image": "pythonw.exe",
            "command_line": (
                '"C:\\Python\\pythonw.exe" '
                '"C:\\ProgramData\\KDQN-TimeShield\\app\\guard_admin.py"'
            ).casefold(),
        }
        with mock.patch.object(
            windows,
            "get_admin_overlay_process_identities",
            side_effect=([admin_identity, overlay_identity], [admin_identity]),
        ), mock.patch.object(
            windows, "is_timeshield_process_identity_alive", return_value=True,
        ), mock.patch.object(
            windows,
            "terminate_process_identity",
            return_value=(True, "terminated"),
        ) as terminate, mock.patch.object(
            windows, "launch_overlay", return_value=(True, "launched"),
        ) as launch:
            ok, message = windows.restart_overlay(packaged=False)

        self.assertTrue(ok, message)
        terminate.assert_called_once_with(overlay_identity)
        launch.assert_called_once_with(packaged=False)

    def test_overlay_paused_session_content(self):
        import timer_overlay
        overlay = timer_overlay.CountdownOverlay.__new__(timer_overlay.CountdownOverlay)
        overlay.label = mock.Mock()
        overlay.root = mock.Mock()
        overlay.root.winfo_reqwidth.return_value = 200
        overlay.root.winfo_screenwidth.return_value = 1920
        overlay._last_text = ""
        overlay._last_fg = ""
        overlay._visible = False
        overlay._user_moved = False

        now = 1000.0
        cfg = {"deadline_epoch": 0, "paused": True, "remaining_seconds": 300, "blocking_enabled": True}
        with mock.patch.object(timer_overlay.config, "load_validated", return_value=(cfg, True)), \
                mock.patch.object(timer_overlay.time, "time", return_value=now):
            overlay.update_state()

        self.assertIn("Tạm dừng", overlay._last_text)
        self.assertTrue(overlay._visible)

    def test_overlay_no_session_hides(self):
        import timer_overlay
        overlay = timer_overlay.CountdownOverlay.__new__(timer_overlay.CountdownOverlay)
        overlay.label = mock.Mock()
        overlay.root = mock.Mock()
        overlay.root.winfo_reqwidth.return_value = 200
        overlay.root.winfo_screenwidth.return_value = 1920
        overlay._last_text = "some text"
        overlay._last_fg = ""
        overlay._visible = True
        overlay._user_moved = False

        now = 1000.0
        cfg = {"deadline_epoch": 0, "paused": False, "remaining_seconds": 0, "blocking_enabled": True}
        with mock.patch.object(timer_overlay.config, "load_validated", return_value=(cfg, True)), \
                mock.patch.object(timer_overlay.time, "time", return_value=now):
            overlay.update_state()

        self.assertIn("Đang hoạt động", overlay._last_text)

    def test_overlay_tamper_warning(self):
        import timer_overlay
        overlay = timer_overlay.CountdownOverlay.__new__(timer_overlay.CountdownOverlay)
        overlay.label = mock.Mock()
        overlay.root = mock.Mock()
        overlay.root.winfo_reqwidth.return_value = 200
        overlay.root.winfo_screenwidth.return_value = 1920
        overlay._last_text = ""
        overlay._last_fg = ""
        overlay._visible = False
        overlay._user_moved = False

        with mock.patch.object(timer_overlay.config, "load_validated", return_value=({}, False)):
            overlay.update_state()

        self.assertIn("Đang bảo vệ", overlay._last_text)
        self.assertTrue(overlay._visible)

    def test_verify_packaged_install_includes_overlay(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            admin_exe = os.path.join(temp_dir, "KDQN-TimeShield-Admin.exe")
            guard_exe = os.path.join(temp_dir, "KDQN-TimeShield-Guard.exe")
            overlay_exe = os.path.join(temp_dir, "KDQN-TimeShield-Overlay.exe")
            inst_exe = os.path.join(temp_dir, "KDQN-TimeShield-Installer.exe")
            uninst_exe = os.path.join(temp_dir, "KDQN-TimeShield-Uninstaller.exe")
            for p in (admin_exe, guard_exe, overlay_exe, inst_exe, uninst_exe):
                with open(p, "w") as f:
                    f.write("bin")
            with mock.patch.object(common, "get_frozen_admin_path", return_value=admin_exe), \
                    mock.patch.object(common, "get_frozen_guard_path", return_value=guard_exe), \
                    mock.patch.object(common, "get_frozen_overlay_path", return_value=overlay_exe), \
                    mock.patch.object(common, "get_frozen_installer_path", return_value=inst_exe), \
                    mock.patch.object(common, "get_frozen_uninstaller_path", return_value=uninst_exe):
                import lib.verify as verify
                ok, msg = verify.verify_packaged_install()
                self.assertTrue(ok)

    def test_admin_main_restarts_overlay_before_opening_gui(self):
        root = mock.Mock()
        with mock.patch.object(guard_admin, "require_elevated"), \
                mock.patch.object(guard_admin.common, "is_frozen", return_value=True), \
                mock.patch.object(
                    guard_admin.windows,
                    "launch_overlay",
                    return_value=(True, "launched directly"),
                ) as launch_overlay, \
                mock.patch.object(guard_admin.tk, "Tk", return_value=root), \
                mock.patch.object(guard_admin, "AdminApp") as admin_app:
            guard_admin.main()

        launch_overlay.assert_called_once_with(packaged=True)
        admin_app.assert_called_once_with(root)
        root.mainloop.assert_called_once_with()
