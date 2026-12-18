import ast
import ctypes
import ctypes.wintypes
import os
from pathlib import Path
import sys
import threading
import types
import unittest
from unittest import mock

from source_helpers import extract_class


ROOT = Path(__file__).resolve().parents[1]
namespace = dict(ctypes=ctypes, os=os, threading=threading, log_exception=mock.Mock())
tree = ast.parse((ROOT / "PYAS.py").read_text(encoding="utf-8-sig"))
for node in tree.body:
    if isinstance(node, ast.Assign) and all(
        isinstance(target, ast.Name)
        and target.id.startswith(("PYAS_", "WM_", "SMTO_", "MSGFLT_"))
        for target in node.targets
    ):
        exec(compile(ast.Module(body=[node], type_ignores=[]), "PYAS.py", "exec"), namespace)

namespace["RECT"] = ctypes.wintypes.RECT
WindowHook = extract_class(ROOT, "PYAS.py", "WindowHook", None, namespace)


class WindowSessionGuardTests(unittest.TestCase):
    def setUp(self):
        self.api = types.SimpleNamespace(closing=False, hide_window=mock.Mock())
        self.hook = WindowHook("PYAS isolated test", self.api)

    def test_session_messages_never_reach_framework_for_any_flags(self):
        self.hook.call_default = mock.Mock(return_value=77)
        for closing in (False, True):
            self.api.closing = closing
            for flags in (None, 0, 1, 0x40000000, 0x80000000, 0xC0000001, -1):
                for ending in (None, 0, 1):
                    with self.subTest(closing=closing, flags=flags, ending=ending):
                        self.assertEqual(self.hook.wndproc(123, 0x0011, ending, flags), 1)
                        self.assertEqual(self.hook.wndproc(123, 0x0016, ending, flags), 0)
        self.hook.call_default.assert_not_called()

    def test_normal_close_hides_but_controlled_close_reaches_framework(self):
        self.hook.call_default = mock.Mock(return_value=77)
        with mock.patch.object(threading, "Thread") as thread:
            self.assertEqual(self.hook.wndproc(123, 0x0010, 0, 0), 0)
            self.assertEqual(self.hook.wndproc(123, 0x0112, 0xF063, 0), 0)
            self.assertEqual(thread.call_count, 2)
            self.api.closing = True
            self.assertEqual(self.hook.wndproc(123, 0x0010, 0, 0), 77)
            self.assertEqual(self.hook.wndproc(123, 0x0112, 0xF060, 0), 77)
        self.assertEqual(self.hook.call_default.call_count, 2)

    def test_unrelated_messages_are_forwarded(self):
        self.hook.call_default = mock.Mock(return_value=77)
        self.assertEqual(self.hook.wndproc(123, 0x000F, 0, 0), 77)
        self.hook.call_default.assert_called_once_with(123, 0x000F, 0, 0)

    def test_native_callback_preserves_signed_lresult(self):
        self.hook.call_default = mock.Mock(return_value=-1)
        self.assertEqual(self.hook.new_wndproc_cb(123, 0x000F, 0, 0), -1)
        self.assertIs(self.hook.user32.CallWindowProcW.restype, ctypes.c_ssize_t)
        self.assertIs(self.hook.user32.DefWindowProcW.restype, ctypes.c_ssize_t)

    def native(self, hwnd):
        native = mock.Mock()
        native.Handle.ToInt64.return_value = hwnd
        native.HandleCreated = mock.MagicMock()
        return native

    def mock_native_api(self):
        self.hook.user32 = mock.Mock()

        def identify(hwnd, pid):
            ctypes.cast(pid, ctypes.POINTER(ctypes.wintypes.DWORD))[0] = os.getpid()
            return 1

        self.hook.user32.GetWindowThreadProcessId.side_effect = identify
        self.hook.SetWindowLong = mock.Mock(return_value=456)

    def test_binding_uses_actual_handle_not_title_and_is_idempotent(self):
        self.mock_native_api()
        native = self.native(123)
        created_event = native.HandleCreated
        window = types.SimpleNamespace(native=native)
        self.hook.bind_window(window)
        self.hook.bind_window(window)
        self.hook.user32.FindWindowW.assert_not_called()
        self.hook.SetWindowLong.assert_called_once()
        created_event.__iadd__.assert_called_once()
        self.assertEqual(self.hook._wndprocs, {123: 456})

    def test_failed_subclass_does_not_record_protection_and_can_retry(self):
        self.mock_native_api()
        self.hook.native_window = self.native(123)
        self.hook.SetWindowLong.return_value = 0
        with self.assertRaises(OSError):
            self.hook.hook()
        self.assertIsNone(self.hook.old_wndproc)
        self.assertEqual(self.hook._wndprocs, {})
        self.hook.SetWindowLong.return_value = 456
        self.hook.hook()
        self.assertEqual(self.hook.old_wndproc, 456)

    def test_foreign_handle_is_rejected(self):
        self.mock_native_api()
        self.hook.native_window = self.native(123)

        def foreign(hwnd, pid):
            ctypes.cast(pid, ctypes.POINTER(ctypes.wintypes.DWORD))[0] = os.getpid() + 1
            return 1

        self.hook.user32.GetWindowThreadProcessId.side_effect = foreign
        with self.assertRaisesRegex(RuntimeError, "another process"):
            self.hook.hook()
        self.hook.SetWindowLong.assert_not_called()

    def test_recreated_handle_preserves_each_original_proc(self):
        self.mock_native_api()
        native = self.native(123)
        self.hook.native_window = native
        self.hook.SetWindowLong.side_effect = [456, 789]
        self.hook.hook()
        native.Handle.ToInt64.return_value = 124
        self.hook._on_handle_created(native, None)
        self.hook.call_default(123, 0x000F, 0, 0)
        self.hook.user32.CallWindowProcW.assert_called_with(456, 123, 0x000F, 0, 0)
        self.hook.call_default(124, 0x000F, 0, 0)
        self.hook.user32.CallWindowProcW.assert_called_with(789, 124, 0x000F, 0, 0)
        self.hook.wndproc(123, 0x0082, 0, 0)
        self.assertEqual(self.hook._wndprocs, {124: 789})
        self.assertEqual(self.hook.old_wndproc, 789)
        self.hook.wndproc(124, 0x0082, 0, 0)
        self.assertEqual(self.hook._wndprocs, {})
        self.assertIsNone(self.hook.old_wndproc)

    def test_startup_installs_synchronously_before_show(self):
        source = (ROOT / "PYAS.py").read_text(encoding="utf-8-sig")
        self.assertIn("window.events.before_show += install_window_hook", source)
        self.assertNotIn("window.events.shown += window_hook.hook", source)
        self.assertLess(source.index("window.events.before_show += install_window_hook"),
                        source.index('webview.start(gui="edgechromium"'))

    @unittest.skipUnless(sys.platform == "win32", "Windows native API")
    def test_hidden_native_window_consumes_sent_and_posted_session_messages(self):
        user32 = self.hook.user32
        create = user32.CreateWindowExW
        create.argtypes = [ctypes.wintypes.DWORD, ctypes.c_wchar_p, ctypes.c_wchar_p,
                           ctypes.wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                           ctypes.c_int, ctypes.wintypes.HWND, ctypes.wintypes.HMENU,
                           ctypes.wintypes.HINSTANCE, ctypes.c_void_p]
        create.restype = ctypes.wintypes.HWND
        destroy = user32.DestroyWindow
        destroy.argtypes = [ctypes.wintypes.HWND]
        destroy.restype = ctypes.wintypes.BOOL
        send = user32.SendMessageTimeoutW
        send.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.UINT,
                         ctypes.wintypes.WPARAM, ctypes.wintypes.LPARAM,
                         ctypes.wintypes.UINT, ctypes.wintypes.UINT,
                         ctypes.POINTER(ctypes.c_size_t)]
        send.restype = ctypes.c_ssize_t
        user32.PostMessageW.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.UINT,
                                        ctypes.wintypes.WPARAM, ctypes.wintypes.LPARAM]
        user32.PeekMessageW.argtypes = [ctypes.POINTER(ctypes.wintypes.MSG),
                                        ctypes.wintypes.HWND, ctypes.wintypes.UINT,
                                        ctypes.wintypes.UINT, ctypes.wintypes.UINT]
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(ctypes.wintypes.MSG)]
        user32.DispatchMessageW.restype = ctypes.c_ssize_t
        user32.IsWindow.argtypes = [ctypes.wintypes.HWND]
        hwnd = create(0, "STATIC", "PYAS isolated native guard test", 0,
                      0, 0, 1, 1, None, None, None, None)
        self.assertTrue(hwnd)
        try:
            self.hook.bind_window(types.SimpleNamespace(native=self.native(hwnd)))
            with mock.patch.object(self.hook, "call_default", wraps=self.hook.call_default) as default:
                for flags in (0, 1, 0x40000000, 0x80000000, 0xC0000001):
                    for message, expected in ((0x0011, 1), (0x0016, 0)):
                        result = ctypes.c_size_t()
                        self.assertTrue(send(hwnd, message, 1, flags, 2, 1000,
                                             ctypes.byref(result)))
                        self.assertEqual(result.value, expected)
                        self.assertTrue(user32.PostMessageW(hwnd, message, 1, flags))
                msg = ctypes.wintypes.MSG()
                while user32.PeekMessageW(ctypes.byref(msg), hwnd, 0x0011, 0x0016, 1):
                    user32.DispatchMessageW(ctypes.byref(msg))
                self.assertFalse(any(call.args[1] in (0x0011, 0x0016)
                                     for call in default.call_args_list))
            self.assertTrue(user32.IsWindow(hwnd))
        finally:
            destroy(hwnd)
        self.assertIsNone(self.hook.old_wndproc)


if __name__ == "__main__":
    unittest.main()
