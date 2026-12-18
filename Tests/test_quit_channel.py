import ctypes
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import PYAS


class QuitChannelTests(unittest.TestCase):
    def hook(self, process_allowed=True, window_allowed=True):
        hook = object.__new__(PYAS.WindowHook)
        hook.old_wndproc = None
        hook.title = PYAS.PYAS_WINDOW_TITLE
        hook.user32 = mock.Mock()
        hook.user32.FindWindowW.return_value = 123
        hook.user32.ChangeWindowMessageFilter.side_effect = (
            lambda message, operation: process_allowed and operation == 2
        )
        hook.user32.ChangeWindowMessageFilterEx.return_value = window_allowed
        hook.GetWindowLong = mock.Mock(return_value=456)
        hook.SetWindowLong = mock.Mock(return_value=456)
        hook.GWLP_WNDPROC = -4
        hook.new_wndproc_cb = mock.Mock()
        hook.WM_COPYDATA = PYAS.WM_COPYDATA
        hook.api_ref = mock.Mock()
        return hook

    def test_initialization_and_quit_dispatch_share_the_real_receiver(self):
        hook = self.hook()
        hook.hook()
        self.assertTrue(hook.maintenance_channel_ready)
        self.assertTrue(hook.scan_channel_ready)
        self.assertEqual(
            hook.user32.ChangeWindowMessageFilter.call_args_list,
            [
                mock.call(PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.MSGFLT_REMOVE),
                mock.call(PYAS.WM_COPYDATA, PYAS.MSGFLT_REMOVE),
            ],
        )
        self.assertEqual(
            [call.args[:3] for call in hook.user32.ChangeWindowMessageFilterEx.call_args_list],
            [
                (123, PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.MSGFLT_DISALLOW),
                (123, PYAS.PYAS_SHOW_MESSAGE, PYAS.MSGFLT_ALLOW),
                (123, PYAS.WM_COPYDATA, PYAS.MSGFLT_DISALLOW),
            ],
        )
        with mock.patch.object(PYAS.threading, "Thread") as thread:
            self.assertEqual(
                hook.wndproc(123, PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.PYAS_MESSAGE_QUIT, 0),
                1,
            )
            thread.assert_called_once_with(
                target=hook.api_ref.close, kwargs={"uninstall_driver": True}, daemon=True
            )
            thread.return_value.start.assert_called_once()

    def test_security_setup_failure_never_enables_quit_channel(self):
        for process_allowed, window_allowed in ((False, False), (True, False)):
            with self.subTest(process_allowed=process_allowed, window_allowed=window_allowed):
                hook = self.hook(process_allowed, window_allowed)
                hook.maintenance_channel_ready = True
                hook.hook()
                self.assertFalse(hook.maintenance_channel_ready)
                with mock.patch.object(PYAS.threading, "Thread") as thread:
                    self.assertEqual(
                        hook.wndproc(
                            123, PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.PYAS_MESSAGE_QUIT, 0
                        ),
                        0,
                    )
                    thread.assert_not_called()

    def test_legacy_remove_failure_does_not_disable_a_protected_window(self):
        hook = self.hook(process_allowed=False)
        hook.hook()
        self.assertTrue(hook.maintenance_channel_ready)

    def test_process_wide_allowance_never_enables_quit_channel(self):
        hook = self.hook(process_allowed=False)

        def wider_allowance(hwnd, message, action, pointer):
            ctypes.cast(pointer, ctypes.POINTER(ctypes.wintypes.DWORD))[1] = 3
            return True

        hook.user32.ChangeWindowMessageFilterEx.side_effect = wider_allowance
        hook.hook()
        self.assertFalse(hook.maintenance_channel_ready)

    def test_process_wide_copydata_allowance_disables_scan_only(self):
        hook = self.hook()

        def filter_window(hwnd, message, action, pointer):
            if message == PYAS.WM_COPYDATA:
                ctypes.cast(pointer, ctypes.POINTER(ctypes.wintypes.DWORD))[1] = 3
            return True

        hook.user32.ChangeWindowMessageFilterEx.side_effect = filter_window
        hook.hook()
        self.assertTrue(hook.maintenance_channel_ready)
        self.assertFalse(hook.scan_channel_ready)

        buffer = ctypes.create_string_buffer(b"test.txt")
        data = PYAS.COPYDATASTRUCT(PYAS.PYAS_MESSAGE_SCAN, len(buffer), ctypes.addressof(buffer))
        with mock.patch.object(PYAS.threading, "Thread") as thread:
            self.assertEqual(hook.wndproc(123, PYAS.WM_COPYDATA, 0, ctypes.addressof(data)), 0)
            thread.assert_not_called()
            self.assertEqual(hook.wndproc(123, PYAS.PYAS_SHOW_MESSAGE, 0, 0), 1)
            thread.assert_called_once_with(target=hook.api_ref.restore_from_tray, daemon=True)

    def test_native_window_filter_confirms_no_wider_allowance(self):
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        function = user32.ChangeWindowMessageFilter
        function.argtypes = [ctypes.c_uint, ctypes.c_uint]
        function.restype = ctypes.wintypes.BOOL
        function(PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.MSGFLT_REMOVE)
        if ctypes.get_last_error() == 5:
            self.skipTest("Low integrity sandbox cannot modify its own UIPI filter")
        create = user32.CreateWindowExW
        create.argtypes = [ctypes.c_ulong, ctypes.c_wchar_p, ctypes.c_wchar_p,
                           ctypes.c_ulong, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                           ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                           ctypes.c_void_p, ctypes.c_void_p]
        create.restype = ctypes.c_void_p
        hwnd = create(0, "STATIC", "PYAS isolated test", 0, 0, 0, 1, 1,
                      None, None, None, None)
        self.assertTrue(hwnd)
        try:
            protect = user32.ChangeWindowMessageFilterEx
            protect.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p]
            protect.restype = ctypes.wintypes.BOOL
            for message in (PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.WM_COPYDATA):
                status = (ctypes.wintypes.DWORD * 2)(8, 0)
                self.assertTrue(protect(hwnd, message, PYAS.MSGFLT_DISALLOW, ctypes.byref(status)))
                self.assertNotEqual(status[1], 3)
        finally:
            user32.DestroyWindow.argtypes = [ctypes.c_void_p]
            user32.DestroyWindow(hwnd)

    def test_privileged_quit_is_not_enabled_on_public_copydata_channel(self):
        hook = self.hook()
        hook.hook()
        data = PYAS.COPYDATASTRUCT(PYAS.PYAS_MESSAGE_QUIT, 0, None)
        with mock.patch.object(PYAS.threading, "Thread") as thread:
            self.assertEqual(hook.wndproc(123, PYAS.WM_COPYDATA, 0, ctypes.addressof(data)), 0)
            thread.assert_not_called()


if __name__ == "__main__":
    unittest.main()
