import ast
import copy
import ctypes
import ctypes.wintypes
import logging
import os
from pathlib import Path
import sys
import threading
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from PYAS_Popup import build_popup_rule, normalized_path, popup_rule_matches, signature_matches


def window(hwnd, width=420, height=280, main=False, **extra):
    result = {
        "hwnd": hwnd,
        "pid": 100,
        "exe": "app.exe",
        "path": r"C:\App\app.exe",
        "title": "random-01",
        "modal": False,
        "fingerprint": {
            "class": "SharedWidget",
            "style": 0x00CF0000 if main else 0x80C80000,
            "exstyle": 0,
            "width": width,
            "height": height,
            "children": [["WebContent", 1]],
            "owner": None,
        },
    }
    result.update(extra)
    return result


def extracted_mixin():
    tree = ast.parse((ROOT / "PYAS_Popup.py").read_text(encoding="utf-8-sig"))
    cls = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "PopupWindowMixin"
    )
    selected = {
        "add_popup_rule",
        "remove_popup_rules",
        "_hide_popup_window",
        "_restore_popup_windows",
        "_init_popup_api",
        "_popup_window_snapshot",
        "_popup_windows",
        "_popup_matches",
        "capture_popup_window",
        "popup_intercept_thread",
    }
    cls.body = [
        node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name in selected
    ]
    from PYAS_Diagnostics import log_exception

    namespace = dict(
        log_exception=log_exception,
        copy=copy,
        ctypes=ctypes,
        time=time,
        build_popup_rule=build_popup_rule,
        normalized_path=normalized_path,
        popup_rule_matches=popup_rule_matches,
        RECT=ctypes.wintypes.RECT,
        POINT=ctypes.wintypes.POINT,
    )
    exec(compile(ast.Module(body=[cls], type_ignores=[]), "PYAS_Protect.py", "exec"), namespace)
    return namespace["PopupWindowMixin"]


class PopupMatchingTests(unittest.TestCase):
    def setUp(self):
        self.ad = window(1)
        self.main = window(2, 1000, 700, main=True, title="Application")
        self.rule = build_popup_rule(self.ad, [self.ad, self.main])
        self.assertIsNotNone(self.rule)

    def test_random_titles_and_restarted_process_still_match(self):
        target = window(3, title="a9e17c28284af", pid=300)
        main = window(4, 1000, 700, main=True, title="Renamed main", pid=300)
        self.assertTrue(popup_rule_matches(self.rule, target, [target, main]))

    def test_same_class_or_title_does_not_match_main(self):
        self.main["title"] = self.ad["title"]
        self.assertFalse(popup_rule_matches(self.rule, self.main, [self.ad, self.main]))

    def test_resized_main_does_not_become_popup(self):
        main = window(2, 420, 280, main=True)
        bigger_main = window(4, 1000, 700, main=True)
        self.assertFalse(popup_rule_matches(self.rule, main, [main, bigger_main]))

    def test_same_exe_name_in_different_folder_does_not_match(self):
        target = window(3, path=r"C:\Other\app.exe")
        anchor = window(4, 1000, 700, main=True, path=r"C:\Other\app.exe")
        self.assertFalse(popup_rule_matches(self.rule, target, [target, anchor]))

    def test_case_insensitive_executable_path(self):
        target = window(3, path=r"c:\app\APP.EXE")
        self.assertTrue(popup_rule_matches(self.rule, target, [target, self.main]))

    def test_small_dpi_rounding_or_size_variation_is_allowed(self):
        target = window(3, 425, 285)
        self.assertTrue(popup_rule_matches(self.rule, target, [target, self.main]))

    def test_size_class_styles_controls_or_owner_change_rejects(self):
        changes = {
            "width": 900,
            "class": "OtherClass",
            "style": 0x00CF0000,
            "exstyle": 8,
            "children": [["Edit", 1]],
            "owner": {"path": "other", "class": "Other"},
        }
        for key, value in changes.items():
            with self.subTest(key=key):
                target = copy.deepcopy(self.ad)
                target["fingerprint"][key] = value
                self.assertFalse(popup_rule_matches(self.rule, target, [target, self.main]))

    def test_modal_dialog_can_be_added_in_fallback_mode(self):
        target = window(3, modal=True)
        self.assertEqual(build_popup_rule(target, [target, self.main])["match_mode"], "title")
        self.assertFalse(popup_rule_matches(self.rule, target, [target, self.main]))

    def test_main_anchor_is_not_required_after_capture(self):
        self.assertTrue(popup_rule_matches(self.rule, self.ad, [self.ad]))
        wrong = copy.deepcopy(self.main)
        wrong["fingerprint"]["class"] = "OtherMain"
        self.assertTrue(popup_rule_matches(self.rule, self.ad, [self.ad, wrong]))

    def test_hidden_main_still_identifies_its_popup(self):
        main = copy.deepcopy(self.main)
        main.update(visible=False, minimized=False)
        self.assertTrue(popup_rule_matches(self.rule, self.ad, [self.ad, main]))

    def test_minimized_main_still_identifies_its_popup(self):
        main = copy.deepcopy(self.main)
        main.update(visible=True, minimized=True)
        self.assertTrue(popup_rule_matches(self.rule, self.ad, [self.ad, main]))

    def test_identical_windows_use_title_fallback_instead_of_disabling(self):
        other = window(3, title="legitimate")
        windows = [self.ad, other, self.main]
        rule = build_popup_rule(self.ad, windows)
        self.assertEqual(rule["match_mode"], "title")
        self.assertTrue(popup_rule_matches(rule, self.ad, windows))
        self.assertFalse(popup_rule_matches(rule, other, windows))
        self.assertTrue(popup_rule_matches(self.rule, self.ad, windows))

    def test_window_without_main_can_be_added_and_matched(self):
        rule = build_popup_rule(self.ad, [self.ad])
        self.assertEqual(rule["match_mode"], "adaptive")
        self.assertTrue(popup_rule_matches(rule, self.ad, [self.ad]))

    def test_explicit_selection_can_add_any_application_window(self):
        self.assertIsNotNone(build_popup_rule(self.main, [self.main, self.ad]))

    def test_legacy_rules_keep_exact_window_matching(self):
        legacy = {"exe": "app.exe", "class": "SharedWidget", "title": "random-01"}
        self.assertTrue(popup_rule_matches(legacy, self.ad, [self.ad, self.main]))
        self.assertFalse(popup_rule_matches(legacy, self.main, [self.ad, self.main]))
        for rule in (
            {"exe": "app.exe", "class": "SharedWidget"},
            {},
            {"schema_version": 2, "id": "x"},
        ):
            self.assertFalse(popup_rule_matches(rule, self.ad, [self.ad, self.main]))

    def test_invalid_dimensions_fail_closed(self):
        for size in (0, -1, float("nan"), float("inf"), None):
            bad = copy.deepcopy(self.ad["fingerprint"])
            bad["width"] = size
            self.assertFalse(signature_matches(bad, bad))

    def test_owned_popup_requires_same_owner_signature(self):
        owned = copy.deepcopy(self.ad)
        owned["fingerprint"]["owner"] = {
            "path": normalized_path(self.main["path"]),
            "class": "SharedWidget",
        }
        rule = build_popup_rule(owned, [owned, self.main])
        owned["title"] = "random-next"
        self.assertTrue(popup_rule_matches(rule, owned, [owned, self.main]))


class PopupActionTests(unittest.TestCase):
    def setUp(self):
        self.mixin = extracted_mixin()()
        self.mixin.lock_config = threading.RLock()
        self.mixin.pyas_config = {"block_list": []}
        self.mixin.write_log = mock.Mock()
        self.mixin.save_config = mock.Mock()
        self.mixin.user32 = mock.Mock()
        self.mixin.kill_process = mock.Mock(
            side_effect=AssertionError("Must not terminate the process")
        )
        self.ad = window(1)
        self.main = window(2, 1000, 700, main=True)
        self.rule = build_popup_rule(self.ad, [self.ad, self.main])
        self.mixin._popup_window_snapshot = mock.Mock(return_value=self.ad)

    def test_only_hides_selected_hwnd_without_messages_or_process_kill(self):
        hidden = {}
        self.assertTrue(
            self.mixin._hide_popup_window(self.rule, self.ad, [self.ad, self.main], hidden)
        )
        self.mixin.user32.ShowWindowAsync.assert_called_once_with(1, 0)
        self.mixin.user32.SendMessageW.assert_not_called()
        self.mixin.kill_process.assert_not_called()

    def test_reused_handle_is_revalidated_before_action(self):
        self.mixin._popup_window_snapshot.return_value = window(1, pid=400)
        self.assertFalse(
            self.mixin._hide_popup_window(self.rule, self.ad, [self.ad, self.main], {})
        )
        self.mixin.user32.ShowWindowAsync.assert_not_called()

    def test_hidden_window_is_restored_when_rule_removed(self):
        hidden = {1: {"token": 123, "rule_id": self.rule["id"]}}
        self.mixin.user32.GetPropW.return_value = 123
        self.mixin._restore_popup_windows(hidden, set())
        self.mixin.user32.ShowWindowAsync.assert_called_once_with(1, 4)
        self.assertFalse(hidden)

    def test_reused_handle_is_not_restored(self):
        hidden = {1: {"token": 123, "rule_id": self.rule["id"]}}
        self.mixin.user32.GetPropW.return_value = None
        self.mixin._restore_popup_windows(hidden, set())
        self.mixin.user32.ShowWindowAsync.assert_not_called()
        self.assertFalse(hidden)

    def test_failed_hide_does_not_leave_tracking(self):
        hidden = {}
        self.mixin.user32.ShowWindowAsync.return_value = False
        self.assertFalse(
            self.mixin._hide_popup_window(self.rule, self.ad, [self.ad, self.main], hidden)
        )
        self.assertFalse(hidden)

    def test_only_captured_rules_can_be_added(self):
        self.assertFalse(self.mixin.add_popup_rule(self.rule))
        self.mixin._captured_popup_rules = {self.rule["id"]: copy.deepcopy(self.rule)}
        self.assertTrue(self.mixin.add_popup_rule(self.rule))
        self.assertTrue(self.mixin.add_popup_rule(self.rule))

    def test_removes_one_rule_not_all_windows_for_exe(self):
        other = copy.deepcopy(self.rule)
        other["id"] = "other"
        self.mixin.pyas_config["block_list"] = [self.rule, other]
        self.assertTrue(self.mixin.remove_popup_rules([self.rule["id"]]))
        self.assertEqual(self.mixin.pyas_config["block_list"], [other])

    def test_legacy_rule_can_be_removed(self):
        self.mixin.pyas_config["block_list"] = [{"exe": "app.exe"}, self.rule]
        self.assertTrue(self.mixin.remove_popup_rules(["legacy:0"]))
        self.assertEqual(self.mixin.pyas_config["block_list"], [self.rule])


if __name__ == "__main__":
    unittest.main()
