import ast
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import itertools
import os
from pathlib import Path
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import PYAS_Bootstrap as guard


class OnefileParentGuardTests(unittest.TestCase):
    def environment(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(sys, "frozen", True, create=True))
        stack.enter_context(mock.patch.object(sys, "_MEIPASS", r"C:\Temp\_MEItest", create=True))
        stack.enter_context(mock.patch.object(sys, "platform", "win32"))
        stack.enter_context(mock.patch.dict(os.environ, {"_PYI_APPLICATION_HOME_DIR": r"C:\Temp\_MEItest"}))
        stack.enter_context(mock.patch.object(guard.os, "getppid", return_value=41))
        stack.enter_context(mock.patch.object(guard.os, "getpid", return_value=42))
        stack.enter_context(mock.patch.object(guard.time, "sleep"))
        stack.enter_context(mock.patch.object(guard.time, "monotonic", side_effect=itertools.count(0, 0.01)))
        factory = stack.enter_context(mock.patch.object(guard, "_ParentWindowAPI"))
        api = factory.return_value
        api.validate_parent.return_value = True
        api.parent_alive.return_value = True
        api.find_windows.return_value = [(77, 12)]
        api.matches.side_effect = [True, False]
        return api, factory

    def test_source_run_never_opens_native_api(self):
        with mock.patch.object(sys, "frozen", False, create=True), \
                mock.patch.object(guard, "_ParentWindowAPI") as factory:
            self.assertEqual(guard.neutralize_onefile_parent()["status"], "not_applicable")
            factory.assert_not_called()

    def test_no_extraction_context_never_opens_native_api(self):
        api, factory = self.environment()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(guard.neutralize_onefile_parent()["status"], "not_applicable")
        factory.assert_not_called()

    def test_extraction_mismatch_never_opens_native_api(self):
        api, factory = self.environment()
        with mock.patch.dict(os.environ, {"_PYI_APPLICATION_HOME_DIR": r"C:\Other"}):
            self.assertEqual(guard.neutralize_onefile_parent()["status"], "validation_failed")
        factory.assert_not_called()

    def test_only_own_validated_parent_window_is_closed(self):
        api, factory = self.environment()
        result = guard.neutralize_onefile_parent()
        self.assertEqual(result, {"status": "closed", "parent_pid": 41})
        api.open_parent.assert_called_once_with(41)
        api.find_windows.assert_called_once_with(41)
        api.request_close.assert_called_once()
        self.assertEqual(api.request_close.call_args.args[0], 77)
        self.assertGreater(api.request_close.call_args.args[1], 0)
        self.assertLessEqual(api.request_close.call_args.args[1], 2000)
        api.release.assert_called_once()

    def test_onedir_with_different_parent_image_is_unchanged(self):
        api, factory = self.environment()
        api.validate_parent.return_value = False
        self.assertEqual(guard.neutralize_onefile_parent()["status"], "not_applicable")
        api.find_windows.assert_not_called()
        api.request_close.assert_not_called()
        api.release.assert_called_once()

    def test_parent_window_can_appear_after_child_python_starts(self):
        api, factory = self.environment()
        api.find_windows.side_effect = [[], [(77, 12)]]
        self.assertEqual(guard.neutralize_onefile_parent()["status"], "closed")
        self.assertEqual(api.find_windows.call_count, 2)

    def test_changed_ownership_is_not_closed(self):
        api, factory = self.environment()
        api.matches.side_effect = None
        api.matches.return_value = False
        self.assertEqual(guard.neutralize_onefile_parent()["status"], "validation_failed")
        api.request_close.assert_not_called()

    def test_ambiguous_parent_windows_are_not_closed(self):
        api, factory = self.environment()
        api.find_windows.return_value = [(77, 12), (78, 12)]
        self.assertEqual(guard.neutralize_onefile_parent()["status"], "validation_failed")
        api.request_close.assert_not_called()

    def test_missing_or_unresponsive_window_times_out(self):
        for missing in (True, False):
            with self.subTest(missing=missing):
                api, factory = self.environment()
                if missing:
                    api.find_windows.return_value = []
                api.matches.side_effect = None
                api.matches.return_value = True
                self.assertEqual(guard.neutralize_onefile_parent(timeout=0.05)["status"], "timeout")
                api.release.assert_called_once()

    def test_api_failure_releases_parent_and_returns_error(self):
        api, factory = self.environment()
        api.validate_parent.side_effect = OSError("query denied")
        result = guard.neutralize_onefile_parent()
        self.assertEqual(result["status"], "error")
        self.assertIn("query denied", result["reason"])
        api.request_close.assert_not_called()
        api.release.assert_called_once()

    def test_success_does_not_depend_on_send_result(self):
        api, factory = self.environment()
        api.request_close.return_value = 0
        self.assertEqual(guard.neutralize_onefile_parent()["status"], "closed")

    def test_newer_parent_pid_is_rejected(self):
        api = object.__new__(guard._ParentWindowAPI)
        api.parent = 1
        api.kernel32 = mock.Mock()
        api.kernel32.GetCurrentProcess.return_value = 2
        api._created = mock.Mock(side_effect=[200, 100])
        api._image = mock.Mock()
        with self.assertRaisesRegex(RuntimeError, "newer process"):
            api.validate_parent()
        api._image.assert_not_called()

    def test_window_enumeration_filters_pid_class_and_thread(self):
        api = object.__new__(guard._ParentWindowAPI)
        api.callback_type = lambda callback: callback
        api.user32 = mock.Mock()
        owners = {1: (41, 11), 2: (42, 22), 3: (41, 33), 4: (41, 0)}

        def identify(hwnd, pointer):
            pid, thread = owners[hwnd]
            if pointer is not None:
                ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD))[0] = pid
            return thread

        def classname(hwnd, buffer, length):
            buffer.value = "OtherWindow" if hwnd == 3 else guard.PARENT_WINDOW_CLASS
            return len(buffer.value)

        def enumerate_windows(callback, unused):
            for hwnd in owners:
                callback(hwnd, 0)
            return True

        api.user32.GetWindowThreadProcessId.side_effect = identify
        api.user32.GetClassNameW.side_effect = classname
        api.user32.EnumWindows.side_effect = enumerate_windows
        self.assertEqual(api.find_windows(41), [(1, 11)])
        self.assertFalse(api.matches(1, 41, 99))

    def test_guard_runs_before_diagnostics_ui_and_engine_imports(self):
        tree = ast.parse((ROOT / "PYAS.py").read_text(encoding="utf-8-sig"))
        first = tree.body[0]
        self.assertIsInstance(first, ast.If)
        self.assertTrue(any(isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id == "neutralize_onefile_parent"
                            for node in ast.walk(first)))
        self.assertIsInstance(tree.body[1], ast.ImportFrom)
        self.assertEqual(tree.body[1].module, "PYAS_Diagnostics")


if __name__ == "__main__":
    unittest.main()
