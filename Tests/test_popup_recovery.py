import copy
import ctypes
import ctypes.wintypes
import unittest
from unittest import mock
import test_popup_matching as popup_tests
from test_popup_matching import build_popup_rule, popup_rule_matches, window
import time


class PopupRecoveryTests(unittest.TestCase):
    setUp = popup_tests.PopupActionTests.setUp

    def test_ambiguous_blank_title_selected_instance_matches(self):
        ad = window(1, title="")
        other = window(3, title="")
        rule = build_popup_rule(ad, [ad, other])
        self.assertIsNotNone(rule)
        self.assertFalse(popup_rule_matches(rule, ad, [ad, other]))
        self.mixin._popup_selected = {rule["id"]: {"hwnd": 1, "pid": 100, "token": 123}}
        self.mixin.user32.GetPropW.return_value = 123
        self.mixin._popup_window_snapshot.return_value = ad
        self.assertTrue(self.mixin._hide_popup_window(rule, ad, [ad, other], {}))
        self.mixin.user32.ShowWindowAsync.assert_called_once_with(1, 0)
        self.assertFalse(self.mixin._popup_matches(rule, other, [ad, other]))

    def test_selected_handle_property_prevents_reuse(self):
        ad = window(1, title="")
        other = window(3, title="")
        rule = build_popup_rule(ad, [ad, other])
        self.mixin._popup_selected = {rule["id"]: {"hwnd": 1, "pid": 100, "token": 123}}
        self.mixin.user32.GetPropW.return_value = None
        self.assertFalse(self.mixin._popup_matches(rule, ad, [ad, other]))

    def test_identical_titles_still_allow_selected_instance(self):
        other = window(3)
        rule = build_popup_rule(self.ad, [self.ad, other])
        self.assertFalse(popup_rule_matches(rule, self.ad, [self.ad, other]))
        self.mixin._popup_selected = {rule["id"]: {"hwnd": 1, "pid": 100, "token": 123}}
        self.mixin.user32.GetPropW.return_value = 123
        self.assertTrue(self.mixin._popup_matches(rule, self.ad, [self.ad, other]))
        self.assertFalse(self.mixin._popup_matches(rule, other, [self.ad, other]))

    def test_duplicate_capture_is_success_and_rebinds_selected_window(self):
        self.mixin.pyas_config["block_list"] = [copy.deepcopy(self.rule)]
        duplicate = copy.deepcopy(self.rule)
        duplicate["id"] = "duplicate"
        self.mixin._captured_popup_rules = {duplicate["id"]: duplicate}
        record = {"hwnd": 5, "pid": 200, "token": 123}
        self.mixin._popup_selected = {duplicate["id"]: record}
        self.assertTrue(self.mixin.add_popup_rule(duplicate))
        self.assertEqual(len(self.mixin.pyas_config["block_list"]), 1)
        self.assertEqual(self.mixin._popup_selected[self.rule["id"]], record)

    def test_forged_rule_does_not_consume_pending_capture(self):
        self.mixin._captured_popup_rules = {self.rule["id"]: copy.deepcopy(self.rule)}
        forged = dict(self.rule, path=r"C:\Other\app.exe")
        self.assertFalse(self.mixin.add_popup_rule(forged))
        self.assertTrue(self.mixin.add_popup_rule(self.rule))

    def test_incomplete_children_still_create_title_fallback(self):
        ad = copy.deepcopy(self.ad)
        ad["fingerprint"]["children"] = None
        rule = build_popup_rule(ad, [ad, self.main])
        self.assertEqual(rule["match_mode"], "title")
        self.assertTrue(popup_rule_matches(rule, ad, [ad, self.main]))

    def test_capture_without_main_adds_rule_and_binds_identity(self):
        self.mixin._init_popup_api = mock.Mock()
        self.mixin.pid_pyas = 999
        self.mixin.pass_windows = []
        self.mixin.user32.CreateWindowExW.return_value = 90
        self.mixin.user32.WindowFromPoint.return_value = 1
        self.mixin.user32.GetAncestor.return_value = 1
        self.mixin.user32.GetAsyncKeyState.side_effect = [0, 0, 0x8000]
        self.mixin.user32.PeekMessageW.return_value = False
        self.mixin.user32.GetWindowTextLengthW.return_value = 5
        self.mixin.user32.GetWindowThreadProcessId.side_effect = lambda hwnd, ptr: setattr(
            ptr._obj, "value", 100
        )
        self.mixin.get_exe_info = mock.Mock(return_value=("app.exe", self.ad["path"]))
        self.mixin._popup_windows = mock.Mock(return_value=[self.ad])
        rule = self.mixin.capture_popup_window()
        self.assertEqual(rule["match_mode"], "adaptive")
        self.assertTrue(self.mixin.add_popup_rule(rule))
        self.assertEqual(self.mixin._popup_selected[rule["id"]]["hwnd"], 1)
        style = self.mixin.user32.CreateWindowExW.call_args.args[3]
        self.assertTrue(style & 0x08000000)
        self.mixin.user32.DestroyWindow.assert_called_once_with(90)

    def test_capture_permission_failure_returns_visible_error(self):
        self.mixin._init_popup_api = mock.Mock()
        self.mixin.pid_pyas = 999
        self.mixin.pass_windows = []
        self.mixin.user32.CreateWindowExW.return_value = 90
        self.mixin.user32.WindowFromPoint.return_value = 1
        self.mixin.user32.GetAncestor.return_value = 1
        self.mixin.user32.GetAsyncKeyState.side_effect = [0, 0, 0x8000]
        self.mixin.user32.GetWindowTextLengthW.return_value = 5
        self.mixin.user32.GetWindowThreadProcessId.side_effect = lambda hwnd, ptr: setattr(
            ptr._obj, "value", 100
        )
        self.mixin.get_exe_info = mock.Mock(return_value=("app.exe", self.ad["path"]))
        self.mixin._popup_windows = mock.Mock(return_value=[self.ad])
        self.mixin.user32.SetPropW.return_value = False
        self.assertEqual(self.mixin.capture_popup_window(), {"error": "popup_capture_failed"})
        self.assertEqual(self.mixin.pyas_config["block_list"], [])

    def test_api_message_parameters_use_pointer_sized_types(self):
        self.mixin._init_popup_api()
        self.assertEqual(self.mixin.user32.PeekMessageW.argtypes[1], ctypes.wintypes.HWND)
        self.assertEqual(self.mixin.user32.DispatchMessageW.restype, ctypes.wintypes.LPARAM)

    def test_size_only_difference_uses_fallback_and_protects_resized_main(self):
        main = window(2, 1000, 700, title="Application")
        rule = build_popup_rule(self.ad, [self.ad, main])
        self.assertEqual(rule["match_mode"], "title")
        resized = window(2, title="Application")
        self.assertFalse(popup_rule_matches(rule, resized, [resized]))

    def test_random_titles_work_without_main_window(self):
        rule = build_popup_rule(self.ad, [self.ad])
        ad = window(3, title="random-new-0987")
        self.assertTrue(popup_rule_matches(rule, ad, [ad]))

    def test_worker_continues_after_initialization_error(self):
        self.mixin._init_popup_api = mock.Mock(
            side_effect=[RuntimeError("temporary failure"), None]
        )
        self.mixin.pyas_config["block_list"] = [self.rule]
        self.ad.update(visible=True, minimized=False)
        self.mixin._popup_windows = mock.Mock(return_value=[self.ad, self.main])
        self.mixin._hide_popup_window = mock.Mock(return_value=True)
        self.mixin._restore_popup_windows = mock.Mock()
        with (
            mock.patch.object(time, "sleep", side_effect=[None, None, SystemExit]),
            self.assertRaises(SystemExit),
        ):
            self.mixin.popup_intercept_thread()
        self.mixin._hide_popup_window.assert_called_once()
        self.assertEqual(self.mixin._init_popup_api.call_count, 2)

    def test_worker_keeps_legacy_rules_active(self):
        self.mixin._init_popup_api = mock.Mock()
        self.mixin.pyas_config["block_list"] = [
            {"exe": "app.exe", "class": "SharedWidget", "title": "random-01"}
        ]
        self.ad.update(visible=True, minimized=False)
        self.mixin._popup_windows = mock.Mock(return_value=[self.ad, self.main])
        self.mixin._hide_popup_window = mock.Mock(return_value=True)
        self.mixin._restore_popup_windows = mock.Mock()
        with (
            mock.patch.object(time, "sleep", side_effect=[None, SystemExit]),
            self.assertRaises(SystemExit),
        ):
            self.mixin.popup_intercept_thread()
        self.mixin._hide_popup_window.assert_called_once()
        self.assertEqual(self.mixin._hide_popup_window.call_args.args[0]["id"], "legacy:0")


if __name__ == "__main__":
    unittest.main()
