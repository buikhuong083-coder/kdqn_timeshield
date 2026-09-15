import os
import tempfile
import unittest
from unittest import mock


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in os.sys.path:
    os.sys.path.insert(0, ROOT)

import guard
import guard_admin
import lib.config as config
import lib.crypto as crypto
import lib.firewall as firewall


class FakeEntry:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def delete(self, _start, _end):
        self.value = ""

    def insert(self, _index, value):
        self.value = value


class GameBrowseUiTests(unittest.TestCase):
    def test_browse_fills_entry_with_selected_executable(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.root = mock.Mock()
        app.game_new = FakeEntry()
        selected = os.path.join(os.path.abspath(os.sep), "Games", "Example.exe")

        with mock.patch.object(
                guard_admin.filedialog,
                "askopenfilename",
                return_value=selected,
        ) as browse:
            app._browse_game()

        browse.assert_called_once()
        self.assertEqual(app.game_new.get(), selected)

    def test_add_executable_saves_path_and_process_name(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.root = mock.Mock()
        app.cfg = {"blocklist": [], "blocked_exe_paths": []}
        app.game_new = FakeEntry()
        app._save = mock.Mock(return_value=True)
        app._reload_game_list = mock.Mock()
        app._reconcile_and_report = mock.Mock()

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "MyGame.exe")
            with open(path, "wb"):
                pass
            app.game_new.value = path
            app._do_add_game()

        canonical_path = os.path.normcase(os.path.abspath(path))
        app._save.assert_called_once_with(
            blocklist=["mygame"],
            blocked_exe_paths=[canonical_path],
        )
        app._reconcile_and_report.assert_called_once_with("updated")

    def test_add_rejects_missing_executable_path_without_saving(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.root = mock.Mock()
        app.cfg = {"blocklist": [], "blocked_exe_paths": []}
        missing = os.path.join(tempfile.gettempdir(), "does-not-exist-kdqn.exe")
        app.game_new = FakeEntry(missing)
        app._save = mock.Mock()

        with mock.patch.object(guard_admin.messagebox, "showerror") as showerror:
            app._do_add_game()

        app._save.assert_not_called()
        showerror.assert_called_once()
        self.assertIn("does not exist", showerror.call_args.args[1])

    def test_add_rejects_relative_executable_path_without_saving(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.root = mock.Mock()
        app.cfg = {"blocklist": [], "blocked_exe_paths": []}
        app.game_new = FakeEntry(os.path.join("Games", "MyGame.exe"))
        app._save = mock.Mock()

        with mock.patch.object(guard_admin.messagebox, "showerror") as showerror:
            app._do_add_game()

        app._save.assert_not_called()
        showerror.assert_called_once()
        self.assertIn("absolute path", showerror.call_args.args[1])

    def test_remove_executable_only_removes_path_entry(self):
        app = guard_admin.AdminApp.__new__(guard_admin.AdminApp)
        app.root = mock.Mock()
        app.cfg = {
            "blocklist": ["mygame"],
            "blocked_exe_paths": [r"C:\Games\MyGame.exe"],
        }
        app.exe_list = mock.Mock()
        app.exe_list.curselection.return_value = (0,)
        app.exe_list.get.return_value = r"C:\Games\MyGame.exe"
        app._save = mock.Mock(return_value=True)
        app._reload_game_list = mock.Mock()
        app._reconcile_and_report = mock.Mock()

        app._remove_executable()

        app._save.assert_called_once_with(blocked_exe_paths=[])
        self.assertEqual(app.cfg["blocklist"], ["mygame"])


class GameBrowseConfigTests(unittest.TestCase):
    def test_legacy_signed_config_gets_empty_executable_paths(self):
        key = b"k" * 32
        legacy = config.default_config()
        legacy.pop("blocked_exe_paths")
        legacy.pop("signature", None)
        legacy["signature"] = crypto.sign(legacy, key)

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            with open(path, "w", encoding="utf-8") as stream:
                import json
                json.dump(legacy, stream)
            with mock.patch.object(config.crypto, "load_secret", return_value=key):
                normalized, valid = config.load_validated(path)

        self.assertTrue(valid)
        self.assertEqual(normalized["blocked_exe_paths"], [])

    def test_relative_or_non_executable_path_list_is_invalid(self):
        self.assertFalse(config._valid_shape({"blocked_exe_paths": ["game.exe"]}))
        self.assertFalse(config._valid_shape({"blocked_exe_paths": [r"C:\Games\game.dll"]}))
        self.assertTrue(config._valid_shape({"blocked_exe_paths": [r"C:\Games\game.exe"]}))


class GameBrowseFirewallTests(unittest.TestCase):
    def test_path_rule_name_is_stable_and_path_specific(self):
        first = firewall.path_rule_name(r"C:\Games\MyGame.exe")
        second = firewall.path_rule_name(r"C:\Games\MyGame.exe")
        other = firewall.path_rule_name(r"C:\Other\MyGame.exe")

        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        self.assertTrue(first.startswith("KDQN-TimeShield-Path-"))

    def test_reconcile_creates_desired_path_and_removes_stale_path_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "MyGame.exe")
            with open(path, "wb"):
                pass
            desired_name = firewall.path_rule_name(path)
            stale_name = firewall.path_rule_name(os.path.join(directory, "OldGame.exe"))
            existing = ["KDQN-TimeShield-Steam", stale_name]
            with mock.patch.object(
                    firewall,
                    "list_rules_status",
                    return_value=(True, existing, "two rules"),
            ), mock.patch.object(
                    firewall,
                    "add_block",
                    return_value=(True, "created"),
            ) as add_block, mock.patch.object(
                    firewall,
                    "remove_block_by_full_name",
                    return_value=(True, "removed"),
            ) as remove_rule, mock.patch.object(
                    firewall,
                    "set_enabled",
                    return_value=(True, "enabled"),
            ) as set_enabled:
                ok, details = firewall.reconcile(True, [path])

        self.assertTrue(ok, details)
        canonical_path = os.path.normcase(os.path.abspath(path))
        add_block.assert_called_once_with(canonical_path, desired_name[len("KDQN-TimeShield-"):])
        remove_rule.assert_called_once_with(stale_name)
        self.assertEqual(
            {call.args[0] for call in set_enabled.call_args_list},
            {"KDQN-TimeShield-Steam", desired_name},
        )
        self.assertEqual(details["created"], [desired_name])
        self.assertEqual(details["removed"], [stale_name])

    def test_reconcile_without_configured_paths_removes_custom_rules(self):
        stale_name = firewall.path_rule_name(r"C:\Games\OldGame.exe")
        with mock.patch.object(
                firewall,
                "list_rules_status",
                return_value=(True, [stale_name], "one rule"),
        ), mock.patch.object(
                firewall,
                "remove_block_by_full_name",
                return_value=(True, "removed"),
        ) as remove_rule, mock.patch.object(
                firewall,
                "set_enabled",
                return_value=(True, "enabled"),
        ) as set_enabled:
            ok, details = firewall.reconcile(True)

        self.assertTrue(ok, details)
        remove_rule.assert_called_once_with(stale_name)
        set_enabled.assert_not_called()
        self.assertEqual(details["removed"], [stale_name])

    def test_guard_passes_configured_paths_to_firewall(self):
        cfg = config.default_config()
        cfg["blocked_exe_paths"] = [r"C:\Games\MyGame.exe"]
        with mock.patch.object(guard, "_reconcile_processes", return_value=(True, {})), \
                mock.patch.object(guard.hosts, "ensure", return_value=True), \
                mock.patch.object(guard.firewall, "reconcile", return_value=(True, {})) as reconcile_fw:
            result = guard.reconcile_blocking(cfg, config_ok=True)

        self.assertTrue(result["ok"])
        reconcile_fw.assert_called_once_with(
            True,
            program_paths=[r"C:\Games\MyGame.exe"],
        )


if __name__ == "__main__":
    unittest.main()
