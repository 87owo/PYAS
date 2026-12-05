from concurrent.futures import ThreadPoolExecutor
import ctypes
from pathlib import Path
import sys
import threading
import unittest
from unittest import mock

from source_helpers import extract_class


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import PYAS_Tray as tray


class TrayRetryTests(unittest.TestCase):
    def icon(self):
        with mock.patch.object(tray.RetryingTrayIcon, "_register_class", return_value=1):
            icon = tray.RetryingTrayIcon("isolated tray")
        icon._hwnd = 123
        icon._icon = object()
        icon._icon_valid = True
        icon._icon_handle = 456
        icon._assert_icon_handle = mock.Mock()
        icon.RETRY_DELAYS = (0.01,)
        self.addCleanup(lambda: setattr(icon, "_icon_handle", None))
        self.addCleanup(icon._retry_stop.set)
        self.addCleanup(icon._retry_wake.set)
        return icon

    def test_failed_add_is_not_recorded_as_visible(self):
        icon = self.icon()
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=False) as notify:
            with self.assertRaises(OSError):
                icon.visible = True
        self.assertFalse(icon.visible)
        self.assertFalse(icon._registered.is_set())
        self.assertEqual([call.args[0] for call in notify.call_args_list],
                         [tray.win32.NIM_ADD, tray.win32.NIM_MODIFY])

    def test_existing_identity_is_modified_instead_of_creating_another_icon(self):
        icon = self.icon()
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", side_effect=[False, True]) as notify:
            icon.visible = True
        self.assertTrue(icon.visible)
        self.assertTrue(icon._registered.is_set())
        self.assertIs(notify.call_args_list[0].args[1], notify.call_args_list[1].args[1])

    def test_retry_recovers_using_one_hwnd_and_identifier(self):
        icon = self.icon()
        worker = threading.Thread(target=icon._retry_registration, args=(icon,))
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", side_effect=[False, False, True]) as notify, \
                mock.patch.object(tray, "logger"):
            worker.start()
            try:
                self.assertTrue(icon._registered.wait(1))
            finally:
                icon._retry_stop.set()
                icon._retry_wake.set()
                worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(notify.call_count, 3)
        identities = {(call.args[1].hWnd, call.args[1].hID) for call in notify.call_args_list}
        self.assertEqual(len(identities), 1)

    def test_backoff_is_capped_and_does_not_busy_loop(self):
        icon = self.icon()
        icon.RETRY_DELAYS = (0.5, 1.0, 2.0)
        waits = []

        def wait(delay):
            waits.append(delay)
            if len(waits) == 5:
                icon._retry_stop.set()

        icon._retry_wake = mock.Mock()
        icon._retry_wake.wait.side_effect = wait
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=False), \
                mock.patch.object(tray, "logger"):
            icon._retry_registration(icon)
        self.assertEqual(waits, [0.5, 1.0, 2.0, 2.0, 2.0])

    def test_taskbar_and_display_refresh_do_not_delete_or_create_windows(self):
        icon = self.icon()
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=True) as notify:
            icon.visible = True
            for handler in (icon._on_taskbarcreated, icon._on_display_change):
                handler(0, 0)
                self.assertFalse(icon._registered.is_set())
                self.assertTrue(icon._retry_wake.is_set())
                icon.visible = True
        self.assertEqual(notify.call_count, 3)
        self.assertFalse(any(call.args[0] == tray.win32.NIM_DELETE for call in notify.call_args_list))
        self.assertEqual({call.args[1].hWnd for call in notify.call_args_list}, {123})

    def test_modify_failure_requests_repair(self):
        icon = self.icon()
        icon._registered.set()
        icon._visible = True
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=False):
            icon._message(tray.win32.NIM_MODIFY, tray.win32.NIF_TIP, szTip="test")
        self.assertFalse(icon._registered.is_set())
        self.assertFalse(icon.visible)
        self.assertTrue(icon._retry_wake.is_set())

    def test_initial_modify_failure_does_not_schedule_an_immediate_retry(self):
        icon = self.icon()
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=False):
            icon._message(tray.win32.NIM_MODIFY, tray.win32.NIF_ICON, hIcon=456)
        self.assertFalse(icon._retry_wake.is_set())

    def test_run_detached_is_started_only_once(self):
        icon = self.icon()
        with mock.patch.object(tray.pystray.Icon, "run_detached") as start:
            icon.run_detached()
            icon.run_detached()
            icon.run_detached()
        start.assert_called_once()

    def test_stop_deletes_synchronously_and_never_registers_again(self):
        icon = self.icon()
        icon._registered.set()
        icon._visible = True
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=True) as notify:
            icon.stop()
            icon.stop()
            icon._on_taskbarcreated(0, 0)
            with self.assertRaises(OSError):
                icon.visible = True
            icon.run_detached()
        self.assertTrue(icon._retry_stop.is_set())
        self.assertFalse(icon._registered.is_set())
        self.assertFalse(icon.visible)
        self.assertEqual([call.args[0] for call in notify.call_args_list], [tray.win32.NIM_DELETE])

    def test_stop_before_native_ready_posts_stop_after_initialization(self):
        icon = self.icon()
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=True), \
                mock.patch.object(icon, "update_menu"), mock.patch.object(icon, "_stop") as stop:
            icon.stop()
            icon._mark_ready()
            stop.assert_called_once()
        icon._running = False

    def test_missing_image_is_reloaded_on_the_retry_worker(self):
        icon = self.icon()
        icon._icon = None
        icon._icon_loader = mock.Mock(return_value=object())
        icon._update_icon = mock.Mock()
        icon._retry_wake = mock.Mock()
        icon._retry_wake.wait.side_effect = lambda delay: icon._retry_stop.set()
        with mock.patch.object(tray.win32, "Shell_NotifyIcon", return_value=True), \
                mock.patch.object(tray, "logger"):
            icon._retry_registration(icon)
        icon._icon_loader.assert_called_once()
        self.assertTrue(icon._registered.is_set())

    def test_concurrent_show_tray_calls_create_only_one_instance(self):
        factory = mock.Mock()
        Main = extract_class(ROOT, "PYAS.py", "_MainMixin", {"show_tray"},
                             dict(pystray=mock.Mock(), RetryingTrayIcon=factory))
        instance = Main()
        instance.lock_config = threading.RLock()
        instance.tray_icon = None
        instance.closing = False
        instance.get_app_icon = mock.Mock()
        instance.restore_from_tray = mock.Mock()
        instance.optimize_memory = mock.Mock()
        instance.tray_check_update = mock.Mock()
        instance.close = mock.Mock()
        with ThreadPoolExecutor(max_workers=8) as workers:
            list(workers.map(lambda unused: instance.show_tray(), range(40)))
        factory.assert_called_once()
        factory.return_value.run_detached.assert_called_once()
        instance.closing = True
        instance.tray_icon = None
        instance.show_tray()
        factory.assert_called_once()


if __name__ == "__main__":
    unittest.main()
