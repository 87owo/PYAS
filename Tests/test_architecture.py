import ast
import copy
import ctypes
import datetime
import gc
import hashlib
import io
import json
import logging
import math
import os
from pathlib import Path
import queue
import re
import sys
import struct
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import numpy
import pefile
import PYAS
import PYAS_Diagnostics as diagnostics
import PYAS_Storage as storage
from PYAS_Config import ConfigMixin
from PYAS_Logs import LogMixin
from PYAS_Runtime import RuntimeMixin
from PYAS_Process import ProcessMixin
from PYAS_Scanner import ScannerMixin
from PYAS_Scheduler import TaskScheduler
from PYAS_PE import PEScanner
from PYAS_Cloud import CloudScanner
from PYAS_WinAPI import (
    PROCESS_BASIC_INFORMATION,
    UNICODE_STRING,
    COPYDATASTRUCT,
    INVALID_HANDLE_VALUE,
)
from PYAS_WinAPI import iter_file_notifications
from concurrent.futures import Future


def wait_until(predicate, timeout=2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return False


def api(config):
    instance = object.__new__(PYAS.WindowAPI)
    instance.pyas_config = dict(config)
    instance.pyas_default = dict(config)
    for name in ("lock_update", "lock_config", "lock_file_ops", "lock_proc", "lock_logs"):
        setattr(instance, name, threading.RLock())
    instance._window = mock.Mock()
    instance.tray_icon = None
    instance.write_log = mock.Mock()
    instance.save_config = mock.Mock(return_value=True)
    instance.start_feature_thread = mock.Mock()
    instance.install_system_driver = mock.Mock(return_value=True)
    instance.start_driver_listener = mock.Mock(return_value=True)
    instance.stop_system_driver = mock.Mock(return_value=True)
    instance.check_system_driver = mock.Mock(return_value=False)
    instance.manage_autostart = mock.Mock(return_value=True)
    instance.register_context_menu = mock.Mock(return_value=True)
    instance._cancel_pending_file_scans = mock.Mock()
    instance.cloud_cancel_event = threading.Event()
    instance.hash_cache = {}
    instance.suspended_procs = set()
    instance.h_dir_file = None
    return instance


class SwitchTransactionTests(unittest.TestCase):
    def test_driver_enable_persists_only_after_listener_ready(self):
        instance = api({"driver_switch": False})
        events = []
        instance.install_system_driver.side_effect = lambda: events.append("install") or True
        instance.start_driver_listener.side_effect = lambda **kwargs: events.append("ready") or True
        instance.save_config.side_effect = lambda: events.append("save") or True
        self.assertTrue(instance.update_config("driver_switch", True))
        self.assertEqual(events, ["install", "ready", "save"])

    def test_background_save_keeps_previous_switch_until_driver_is_ready(self):
        for listener_ready in (True, False):
            with self.subTest(listener_ready=listener_ready):
                instance = api({"driver_switch": False, "white_list": []})
                instance.file_config = "fixture.json"
                instance.save_config = lambda: ConfigMixin.save_config(instance)
                written = []

                def save_while_driver_is_starting(**kwargs):
                    self.assertTrue(instance.pyas_config["driver_switch"])
                    instance.pyas_config["white_list"] = ["example"]
                    return instance.save_config() and listener_ready

                def capture_config(path, config):
                    written.append(copy.deepcopy(config))

                instance.start_driver_listener.side_effect = save_while_driver_is_starting

                with mock.patch("PYAS_Config.atomic_write_json", side_effect=capture_config):
                    self.assertEqual(instance.update_config("driver_switch", True), listener_ready)

                expected = [{"driver_switch": False, "white_list": ["example"]}]
                if listener_ready:
                    expected.append({"driver_switch": True, "white_list": ["example"]})
                self.assertEqual(written, expected)
                self.assertIsNone(instance._pending_config_update)

    def test_bridge_rejects_unexposed_keys_and_non_boolean_switch_values(self):
        instance = api({"autostart_switch": False, "api_host": "https://example.invalid"})
        self.assertIsNone(instance.update_config("api_host", "https://other.invalid"))
        self.assertIsNone(instance.update_config("autostart_switch", "false"))
        self.assertEqual(instance.pyas_config["api_host"], "https://example.invalid")
        self.assertFalse(instance.pyas_config["autostart_switch"])
        instance.manage_autostart.assert_not_called()
        instance.save_config.assert_not_called()

    def test_failed_listener_rolls_back_without_persisting(self):
        instance = api({"driver_switch": False})
        instance.start_driver_listener.return_value = False
        self.assertFalse(instance.update_config("driver_switch", True))
        instance.save_config.assert_not_called()
        instance.stop_system_driver.assert_called_once()
        self.assertFalse(instance.pyas_config["driver_switch"])
        instance._window.evaluate_js.assert_called_once()

    def test_failed_driver_unload_keeps_runtime_on_and_disk_unchanged(self):
        instance = api({"driver_switch": True})
        instance.stop_system_driver.side_effect = (
            lambda: self.assertTrue(instance.pyas_config["driver_switch"]) or False
        )
        self.assertTrue(instance.update_config("driver_switch", False))
        instance.save_config.assert_not_called()

    def test_enable_write_failure_unloads_new_driver(self):
        instance = api({"driver_switch": False})
        instance.save_config.return_value = False
        self.assertFalse(instance.update_config("driver_switch", True))
        instance.stop_system_driver.assert_called_once()
        self.assertFalse(instance.pyas_config["driver_switch"])

    def test_disable_write_failure_restores_listener(self):
        instance = api({"driver_switch": True})
        instance.save_config.return_value = False
        self.assertTrue(instance.update_config("driver_switch", False))
        instance.install_system_driver.assert_called_once()
        instance.start_driver_listener.assert_called_once_with(wait_ready=True)

    def test_disable_exception_rolls_back_and_notifies_ui(self):
        instance = api({"autostart_switch": True})
        instance.manage_autostart.side_effect = OSError("permission")
        self.assertTrue(instance.update_config("autostart_switch", False))
        instance.save_config.assert_not_called()
        instance._window.evaluate_js.assert_called_once()

    def test_ui_rollback_error_does_not_escape(self):
        instance = api({"autostart_switch": False})
        instance.manage_autostart.return_value = False
        instance._window.evaluate_js.side_effect = RuntimeError("webview unavailable")
        self.assertFalse(instance.update_config("autostart_switch", True))

    def test_tray_error_does_not_undo_committed_setting(self):
        instance = api({"language": "english_switch"})
        instance.tray_icon = mock.Mock()
        instance.tray_icon.update_menu.side_effect = RuntimeError("tray")
        self.assertEqual(
            instance.update_config("language", "traditional_switch"), "traditional_switch"
        )
        self.assertEqual(instance.pyas_config["language"], "traditional_switch")

    def test_process_start_exception_does_not_persist(self):
        instance = api({"process_switch": False})
        instance.start_feature_thread.side_effect = RuntimeError("thread unavailable")
        self.assertFalse(instance.update_config("process_switch", True))
        instance.save_config.assert_not_called()

    def test_cloud_failed_persist_replaces_cancelled_generation(self):
        instance = api({"cloud_switch": True})
        before = instance.cloud_cancel_event
        instance.save_config.return_value = False
        self.assertTrue(instance.update_config("cloud_switch", False))
        self.assertTrue(before.is_set())
        self.assertIsNot(instance.cloud_cancel_event, before)
        self.assertFalse(instance.cloud_cancel_event.is_set())

    def test_reset_persistence_failure_preserves_existing_config(self):
        instance = api({"cloud_switch": True})
        instance.pyas_default = {"cloud_switch": False}
        instance.save_config.return_value = False
        self.assertFalse(instance.reset_config())
        self.assertTrue(instance.pyas_config["cloud_switch"])


class ExistingOperationBoundaryTests(unittest.TestCase):
    def test_update_uses_the_official_release_page_and_preserves_version_comparison(self):
        instance = api({"version": "3.7.5"})
        response = {
            "tag_name": "v3.7.6",
            "html_url": "https://example.invalid/another-release",
        }

        with mock.patch("PYAS_Tools.requests.get") as request:
            request.return_value.json.return_value = response
            result = instance.check_update()

        self.assertEqual(result, {
            "has_update": True,
            "latest": "v3.7.6",
            "current": "3.7.5",
            "url": "https://github.com/87owo/PYAS/releases/tag/v3.7.6",
        })

    def test_junk_cleanup_preserves_selected_files_inside_its_existing_roots(self):
        instance = api({})
        instance.path_system = r"C:\Windows"
        instance.path_systemp = r"C:\Windows\Temp"
        instance.path_temp = r"C:\Users\Example\Temp"
        user_junk = r"C:\Users\Example\Temp\old.txt"
        windows_log = r"C:\Windows\Logs\Setup\old.log"

        with mock.patch("PYAS_Maintenance.remove_checked_local_path", return_value=5) as remove:
            self.assertEqual(instance.clean_system_junk([
                user_junk, windows_log, r"C:\Users\Example\Elsewhere\keep.txt",
                r"C:\Users\Example\Temp-other\keep.txt",
                r"C:\Windows\Logs\keep.txt", r"C:\Windows\Temp\keep.sys",
            ]), 10)

        self.assertEqual(remove.call_args_list, [mock.call(user_junk), mock.call(windows_log)])

    def test_whitelist_keeps_file_and_directory_entries_distinct(self):
        instance = api({
            "white_list": [
                {"file": r"C:\fixture\file.exe", "is_dir": False},
                {"file": r"C:\fixture\allowed", "is_dir": True},
                {"file": r"C:\fixture\legacy"},
            ],
        })
        instance.norm_path = mock.Mock(side_effect=lambda path, **kwargs: str(Path(path)))

        with mock.patch("PYAS_Protect.os.path.isdir", return_value=True):
            self.assertTrue(instance.is_in_whitelist(r"C:\fixture\file.exe"))
            self.assertFalse(instance.is_in_whitelist(r"C:\fixture\file.exe\nested.exe"))
            self.assertTrue(instance.is_in_whitelist(r"C:\fixture\allowed\nested.exe"))
            self.assertFalse(instance.is_in_whitelist(r"C:\fixture\allowed-other\nested.exe"))
            self.assertTrue(instance.is_in_whitelist(r"C:\fixture\legacy\nested.exe"))

        with mock.patch("PYAS_Protect.os.path.isdir", return_value=False):
            self.assertFalse(instance.is_in_whitelist(r"C:\fixture\legacy\nested.exe"))
            self.assertTrue(instance.is_in_whitelist(r"C:\fixture\legacy"))


class AtomicStorageTests(unittest.TestCase):
    def test_replacement_and_json_format(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "nested/config.json"
            storage.atomic_write_json(path, {"value": "測試"})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"value": "測試"})
            self.assertIn("測試", path.read_text(encoding="utf-8"))
            self.assertEqual(list(path.parent.glob(".pyas-*")), [])

    def test_serialization_failure_preserves_previous_bytes(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "config.json"
            path.write_bytes(b'{"old":true}')
            with self.assertRaises(TypeError):
                storage.atomic_write_json(path, {"invalid": object()})
            self.assertEqual(path.read_bytes(), b'{"old":true}')
            self.assertEqual(list(path.parent.glob(".pyas-*")), [])

    def test_replace_failure_cleans_temp_and_preserves_old(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "config.json"
            path.write_bytes(b"old")
            with mock.patch.object(storage.os, "replace", side_effect=PermissionError("locked")):
                with self.assertRaises(PermissionError):
                    storage.atomic_write_json(path, {"new": 1})
            self.assertEqual(path.read_bytes(), b"old")
            self.assertEqual(list(path.parent.glob(".pyas-*")), [])

    def test_failed_report_flush_keeps_dirty_state(self):
        instance = LogMixin()
        instance.lock_logs = threading.RLock()
        instance.logs_dirty = True
        instance.logs_data = [{"id": "old"}]
        instance.file_log = "unused"
        with mock.patch("PYAS_Logs.atomic_write_json", side_effect=OSError("disk full")):
            self.assertFalse(instance.flush_logs_now())
        self.assertTrue(instance.logs_dirty)

    def test_log_ring_keeps_schema_and_existing_list(self):
        instance = LogMixin()
        instance.lock_logs = threading.RLock()
        instance.logs_data = []
        instance._window = instance.tray_icon = None
        initial = instance.logs_data
        for index in range(10100):
            instance.write_log("INFO", "sample", detail=str(index))
        self.assertIs(instance.logs_data, initial)
        self.assertEqual(len(instance.logs_data), 10000)
        self.assertEqual(instance.logs_data[0]["detail"], "100")
        self.assertEqual(
            set(instance.logs_data[0]),
            {
                "id",
                "timestamp",
                "time_str",
                "version",
                "level",
                "action",
                "detail",
                "code",
                "pid",
                "hash",
                "source",
                "target",
                "operate",
                "success",
            },
        )


class NativeCommandLineTests(unittest.TestCase):
    def instance(self, length, max_length=None, short_read=False):
        instance = ProcessMixin()
        instance.ntdll = mock.Mock()
        instance.kernel32 = mock.Mock()
        payload = "test😀".encode("utf-16-le")
        calls = []

        def query(handle, kind, destination, size, returned):
            ctypes.cast(
                destination, ctypes.POINTER(PROCESS_BASIC_INFORMATION)
            ).contents.PebBaseAddress = 0x10000
            ctypes.cast(returned, ctypes.POINTER(ctypes.wintypes.ULONG)).contents.value = size
            return 0

        def read(handle, address, destination, size, returned):
            calls.append(size)
            if len(calls) == 1:
                ctypes.cast(destination, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x20000
            elif len(calls) == 2:
                descriptor = ctypes.cast(destination, ctypes.POINTER(UNICODE_STRING)).contents
                descriptor.Length = length
                descriptor.MaximumLength = length if max_length is None else max_length
                descriptor.Buffer = 0x30000
            else:
                self.assertEqual(size, length)
                ctypes.memmove(destination, payload, size)
            ctypes.cast(returned, ctypes.POINTER(ctypes.c_size_t)).contents.value = size - int(
                short_read
            )
            return True

        instance.ntdll.NtQueryInformationProcess.side_effect = query
        instance.kernel32.ReadProcessMemory.side_effect = read
        return instance, calls, payload

    def test_valid_utf16_including_surrogate_pair(self):
        instance, calls, payload = self.instance(12)
        self.assertEqual(instance.get_process_cmdline(1), payload.decode("utf-16-le"))
        self.assertEqual(len(calls), 3)

    def test_odd_length_never_reaches_native_payload_read(self):
        instance, calls, _ = self.instance(11)
        self.assertEqual(instance.get_process_cmdline(1), "")
        self.assertEqual(len(calls), 2)

    def test_length_exceeding_maximum_rejected(self):
        instance, calls, _ = self.instance(12, 10)
        self.assertEqual(instance.get_process_cmdline(1), "")
        self.assertEqual(len(calls), 2)

    def test_partial_pointer_read_rejected(self):
        instance, calls, _ = self.instance(12, short_read=True)
        self.assertEqual(instance.get_process_cmdline(1), "")
        self.assertEqual(len(calls), 1)


class StableScanTests(unittest.TestCase):
    def instance(self):
        instance = ScannerMixin()
        instance.norm_path = lambda path: path
        instance._acquire_file_scan_gate = mock.Mock(return_value=(99, 0))
        instance.kernel32 = mock.Mock()
        instance.pyas_config = {"extension_switch": False, "sensitive_switch": False}
        instance.lock_config = threading.RLock()
        instance.lock_file_ops = threading.RLock()
        instance.hash_cache = {}
        instance.scan_events = {}
        instance.calc_file_hash = mock.Mock(return_value="hash")
        instance.scan_engine = mock.Mock(return_value="malware")
        instance.write_log = mock.Mock()
        instance._schedule_file_task = mock.Mock()
        return instance

    def test_gate_covers_hash_and_classification_and_always_closes(self):
        instance = self.instance()
        instance.calc_file_hash.side_effect = (
            lambda path: self.assertFalse(instance.kernel32.CloseHandle.called) or "hash"
        )
        instance.scan_engine.side_effect = (
            lambda path: self.assertFalse(instance.kernel32.CloseHandle.called) or "malware"
        )
        self.assertEqual(instance.safe_scan_engine("path"), "malware")
        instance.kernel32.CloseHandle.assert_called_once_with(99)
        self.assertEqual(instance.scan_events, {})

    def test_repeated_identical_content_uses_cached_verdict(self):
        instance = self.instance()
        self.assertEqual(instance.safe_scan_engine("one"), "malware")
        self.assertEqual(instance.safe_scan_engine("two"), "malware")
        instance.scan_engine.assert_called_once()
        self.assertEqual(instance.kernel32.CloseHandle.call_count, 2)

    def test_unstable_file_is_classified_without_caching_and_retried(self):
        instance = self.instance()
        instance._acquire_file_scan_gate.return_value = (None, 32)
        self.assertEqual(instance.safe_scan_engine("path"), "malware")
        self.assertFalse(instance.hash_cache)
        instance._schedule_file_task.assert_called_once()
        instance.kernel32.CloseHandle.assert_not_called()

    def test_real_windows_read_gate_denies_writer_until_closed(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.argtypes = [
            ctypes.wintypes.LPCWSTR,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.HANDLE,
        ]
        kernel.CreateFileW.restype = ctypes.wintypes.HANDLE
        kernel.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
        kernel.CloseHandle.restype = ctypes.wintypes.BOOL
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "fixture.bin"
            path.write_bytes(b"fixture")
            reader = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x80, None)
            self.assertNotIn(reader, (None, INVALID_HANDLE_VALUE))
            try:
                writer = kernel.CreateFileW(str(path), 0x40000000, 7, None, 3, 0x80, None)
                self.assertEqual(writer, INVALID_HANDLE_VALUE)
                self.assertEqual(ctypes.get_last_error(), 32)
            finally:
                kernel.CloseHandle(reader)
            writer = kernel.CreateFileW(str(path), 0x40000000, 7, None, 3, 0x80, None)
            self.assertNotIn(writer, (None, INVALID_HANDLE_VALUE))
            kernel.CloseHandle(writer)

    def test_scanner_exception_releases_gate_and_wakes_waiters(self):
        instance = self.instance()
        instance.scan_engine.side_effect = RuntimeError("failure")
        with self.assertRaises(RuntimeError):
            instance.safe_scan_engine("path")
        self.assertFalse(instance.hash_cache)
        self.assertFalse(instance.scan_events)
        instance.kernel32.CloseHandle.assert_called_once_with(99)

    def test_handled_engine_failure_is_not_cached_as_clean(self):
        instance = self.instance()

        def failed(path):
            try:
                raise OSError("parser failed")
            except OSError:
                diagnostics.log_exception("test.engine.failure")
            return False

        instance.scan_engine.side_effect = failed
        self.assertFalse(instance.safe_scan_engine("path"))
        self.assertFalse(instance.hash_cache)

    def test_policy_change_during_scan_prevents_stale_publication(self):
        instance = self.instance()

        def scan(path):
            instance.pyas_config["sensitive_switch"] = True
            return False

        instance.scan_engine.side_effect = scan
        self.assertFalse(instance.safe_scan_engine("path"))
        self.assertFalse(instance.hash_cache)

    def test_digest_failure_is_not_cached_by_path(self):
        instance = self.instance()
        instance.calc_file_hash.return_value = None
        self.assertEqual(instance.safe_scan_engine("path"), "malware")
        self.assertFalse(instance.hash_cache)


class BoundedSchedulerTests(unittest.TestCase):
    def test_distinct_events_are_bounded_without_per_event_threads(self):
        scheduler = TaskScheduler(lambda: None, max_pending=32, max_workers=2)
        try:
            before = threading.active_count()
            accepted = sum(
                scheduler.schedule(("scan", str(index)), 60, lambda: None) for index in range(3000)
            )
            self.assertEqual(accepted, 32)
            self.assertEqual(len(scheduler.pending), 32)
            self.assertLessEqual(threading.active_count(), before + 2)
        finally:
            scheduler.close(wait=True)

    def test_same_path_debounce_retains_only_latest_callback(self):
        called = []
        scheduler = TaskScheduler(lambda: None, max_pending=8, max_workers=1)
        try:
            for value in range(1000):
                scheduler.schedule(("scan", "same"), 0.1, called.append, (value,))
            self.assertTrue(wait_until(lambda: called))
            self.assertEqual(called, [999])
            self.assertLessEqual(len(scheduler.heap), 64)
        finally:
            scheduler.close(wait=True)

    def test_cancelled_task_never_runs(self):
        called = mock.Mock()
        scheduler = TaskScheduler(lambda: None)
        try:
            scheduler.schedule(("scan", "file"), 0.1, called)
            scheduler.cancel(lambda key: key[0] == "scan")
            time.sleep(0.15)
            called.assert_not_called()
        finally:
            scheduler.close(wait=True)

    def test_overflow_requests_recovery_after_queue_drains(self):
        recovered = threading.Event()
        scheduler = TaskScheduler(recovered.set, max_pending=8, max_workers=2)
        try:
            for index in range(8):
                scheduler.schedule(("scan", index), 0.1, lambda: None)
            self.assertFalse(scheduler.schedule(("scan", "excess"), 0.1, lambda: None))
            self.assertTrue(recovered.wait(2))
        finally:
            scheduler.close(wait=True)

    def test_critical_operation_waits_for_space_instead_of_disappearing(self):
        called = threading.Event()
        scheduler = TaskScheduler(lambda: None, max_pending=4, max_workers=1)
        try:
            for index in range(4):
                scheduler.schedule(("scan", index), 0.1, lambda: None)
            result = []
            thread = threading.Thread(
                target=lambda: result.append(
                    scheduler.schedule(("delete", "critical"), 0, called.set, critical=True)
                )
            )
            thread.start()
            thread.join(2)
            self.assertEqual(result, [True])
            self.assertTrue(called.wait(2))
        finally:
            scheduler.close(wait=True)

    def test_running_task_can_reschedule_with_capacity_reserved(self):
        scheduler = TaskScheduler(lambda: None, max_pending=4, max_workers=1)
        rescheduled = threading.Event()
        result = []
        try:

            def callback():
                for index in range(4):
                    scheduler.schedule(("scan", index), 0.2, lambda: None)
                result.append(
                    scheduler.schedule(("delete", "retry"), 0.05, rescheduled.set, critical=True)
                )

            scheduler.schedule(("delete", "first"), 0, callback, critical=True)
            self.assertTrue(rescheduled.wait(2))
            self.assertEqual(result, [True])
        finally:
            scheduler.close(wait=True)

    def test_callback_failure_does_not_stop_other_tasks(self):
        finished = threading.Event()
        scheduler = TaskScheduler(lambda: None, max_pending=8, max_workers=1)
        try:
            scheduler.schedule(("scan", "fail"), 0, lambda: 1 / 0)
            scheduler.schedule(("scan", "after"), 0, finished.set)
            self.assertTrue(finished.wait(2))
        finally:
            scheduler.close(wait=True)


class IpcBoundaryTests(unittest.TestCase):
    def hook(self):
        hook = object.__new__(PYAS.WindowHook)
        hook.WM_COPYDATA = PYAS.WM_COPYDATA
        hook.api_ref = mock.Mock()
        hook.maintenance_channel_ready = True
        return hook

    def test_copydata_rejects_all_privileged_commands(self):
        for command in PYAS.PYAS_MAINTENANCE_COMMANDS:
            hook = self.hook()
            data = COPYDATASTRUCT(command, 0, None)
            with mock.patch.object(PYAS.threading, "Thread") as thread:
                self.assertEqual(hook.wndproc(1, PYAS.WM_COPYDATA, 0, ctypes.addressof(data)), 0)
                thread.assert_not_called()

    def test_show_keeps_public_forwarding(self):
        hook = self.hook()
        data = COPYDATASTRUCT(PYAS.PYAS_MESSAGE_SHOW, 0, None)
        with mock.patch.object(PYAS.threading, "Thread") as thread:
            self.assertEqual(hook.wndproc(1, PYAS.WM_COPYDATA, 0, ctypes.addressof(data)), 1)
            thread.assert_called_once_with(target=hook.api_ref.restore_from_tray, daemon=True)

    def test_dedicated_maintenance_channel_keeps_authorized_command(self):
        hook = self.hook()
        with mock.patch.object(PYAS.threading, "Thread") as thread:
            self.assertEqual(
                hook.wndproc(
                    1, PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.PYAS_MESSAGE_DRIVER_UNINSTALL, 0
                ),
                1,
            )
            thread.assert_called_once_with(
                target=hook.api_ref.close, kwargs={"uninstall_driver": True}, daemon=True
            )

    def test_unprotected_maintenance_channel_fails_closed(self):
        hook = self.hook()
        hook.maintenance_channel_ready = False
        with mock.patch.object(PYAS.threading, "Thread") as thread:
            self.assertEqual(
                hook.wndproc(1, PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.PYAS_MESSAGE_QUIT, 0), 0
            )
            thread.assert_not_called()

    def test_null_or_oversized_scan_payload_is_rejected(self):
        hook = self.hook()
        for size in (0, 131073):
            data = COPYDATASTRUCT(PYAS.PYAS_MESSAGE_SCAN, size, 1 if size else None)
            self.assertEqual(hook.wndproc(1, PYAS.WM_COPYDATA, 0, ctypes.addressof(data)), 0)

    def test_sender_routes_maintenance_to_uipi_filtered_message(self):
        instance = api({})
        instance.user32 = mock.Mock()
        self.assertTrue(instance.send_existing_window_message(1, PYAS.PYAS_MESSAGE_DRIVER_UNLOAD))
        self.assertEqual(
            instance.user32.SendMessageTimeoutW.call_args.args[1:3],
            (PYAS.PYAS_MAINTENANCE_MESSAGE, PYAS.PYAS_MESSAGE_DRIVER_UNLOAD),
        )


class RuntimeRecoveryTests(unittest.TestCase):
    def test_feature_worker_is_unique_and_recovers_early_exit(self):
        instance = RuntimeMixin()
        instance.lock_workers = threading.RLock()
        instance.lock_config = threading.RLock()
        instance.feature_workers = {}
        instance.feature_restarts = set()
        instance.pyas_config = {"process_switch": True}
        instance.closing = False
        instance.write_log = mock.Mock()
        calls = []

        def target():
            calls.append(1)
            if len(calls) == 2:
                instance.pyas_config["process_switch"] = False

        thread = instance.start_feature_thread(target, "process_switch")
        self.assertIs(instance.start_feature_thread(target, "process_switch"), thread)
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(calls), 2)
        self.assertFalse(instance.feature_workers)

    def test_ui_failure_completes_all_batch_queue_tasks(self):
        instance = RuntimeMixin()
        instance.closing = False
        instance.ui_queue = queue.Queue()
        instance.ui_queue.put("one")
        instance.ui_queue.put("two")

        def fail(script):
            instance.closing = True
            raise RuntimeError("renderer unavailable")

        instance._window = mock.Mock()
        instance._window.evaluate_js.side_effect = fail
        instance.ui_dispatcher_thread()
        self.assertEqual(instance.ui_queue.unfinished_tasks, 0)


class CloudSessionTests(unittest.TestCase):
    def test_host_or_key_change_replaces_and_closes_session(self):
        instance = CloudScanner()
        with mock.patch(
            "PYAS_Cloud.requests.Session", side_effect=[mock.Mock(), mock.Mock()]
        ) as factory:
            first = instance._get_session("host", "first-key")
            self.assertIs(instance._get_session("host", "first-key"), first)
            second = instance._get_session("host", "second-key")
            first.close.assert_called_once()
            self.assertIsNot(first, second)
            self.assertEqual(factory.call_count, 2)


class ExceptionLoggingTests(unittest.TestCase):
    def test_swallowed_exception_records_context_and_trace(self):
        with self.assertLogs("PYAS.Exception", level="WARNING") as captured:
            try:
                raise RuntimeError("example failure")
            except RuntimeError:
                diagnostics.log_exception("test.trace.uniqueness")
        self.assertIn("context=test.trace.uniqueness", captured.output[0])
        self.assertIn("Traceback", captured.output[0])

    def test_repeat_suppression_and_context_storage_are_bounded(self):
        with diagnostics._lock:
            diagnostics._recent.clear()
        with mock.patch.object(diagnostics.logging, "getLogger") as logger:
            for index in range(300):
                try:
                    raise ValueError("repeat")
                except ValueError:
                    diagnostics.log_exception("repeat.context")
            self.assertEqual(logger.return_value.log.call_count, 1)
        self.assertLessEqual(len(diagnostics._recent), 128)

    def test_unobserved_pool_exception_records_trace(self):
        result = Future()
        diagnostics.observe_future(result, "test.future.failure")
        with self.assertLogs("PYAS.Exception", level="WARNING") as captured:
            result.set_exception(RuntimeError("pool failure"))
        self.assertIn("pool failure", captured.output[0])

    def test_cancelled_future_is_not_logged_as_failure(self):
        result = Future()
        with mock.patch.object(diagnostics, "log_exception") as logger:
            diagnostics.observe_future(result, "cancelled")
            result.cancel()
            logger.assert_not_called()


class NotificationDecoderTests(unittest.TestCase):
    def record(self, name, action=1, next_offset=0):
        data = name.encode("utf-16-le", errors="surrogatepass")
        return struct.pack("<III", next_offset, action, len(data)) + data

    def test_long_file_name_is_not_truncated_to_fixed_field(self):
        name = "directory\\" + "檔" * 1800 + ".exe"
        data = self.record(name)
        self.assertEqual(list(iter_file_notifications(data, len(data))), [(1, name)])

    def test_multiple_aligned_notifications_and_surrogate_pair(self):
        first = self.record("a.exe", 1, 24) + b"\x00\x00"
        second = self.record("😀.dll", 3)
        data = first + second
        self.assertEqual(
            list(iter_file_notifications(data, len(data))), [(1, "a.exe"), (3, "😀.dll")]
        )

    def test_invalid_header_length_or_offset_is_rejected(self):
        for data in (b"bad", struct.pack("<III", 0, 1, 3) + b"abc", struct.pack("<III", 1, 1, 0)):
            with self.assertRaises(ValueError):
                list(iter_file_notifications(data, len(data)))


class ModelContractTests(unittest.TestCase):
    def scanner(self):
        instance = PEScanner()
        instance.feature_order = [
            "A",
            "Dll_kernel32.dll",
            "Api_ReadFile",
            "DllHash_511",
            "ApiHash_4095",
        ]
        instance._parse_hash_dims()
        instance.input_name = "input"
        instance.extract_features = mock.Mock(
            return_value={"Base": {"A": 2.5}, "DLLs": ["kernel32.dll"], "APIs": ["ReadFile"]}
        )
        return instance

    def test_detection_thresholds_and_float32_input_contract(self):
        instance = self.scanner()
        for probability, enhanced, expected in (
            (0.49, True, False),
            (0.50, False, False),
            (0.50, True, "Suspicious:WinPE/General.50!ml"),
            (0.80, False, "Malware:WinPE/General.80!ml"),
        ):
            model = mock.Mock()
            model.run.return_value = [None, [{1: probability}]]
            instance.model = model
            label, score = instance.pe_scan("path", enhanced)
            self.assertEqual(label, expected)
            vector = model.run.call_args.args[1]["input"]
            self.assertEqual(vector.dtype, numpy.float32)
            self.assertEqual(vector.shape, (1, 5))
            numpy.testing.assert_array_equal(vector[0, :3], [2.5, 1, 1])

    def test_failed_model_feature_load_preserves_working_model(self):
        instance = self.scanner()
        previous = object()
        instance.model = previous
        feature_order = instance.feature_order
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            model_path = Path(directory) / "model.onnx"
            model_path.write_bytes(b"fixture")
            (Path(directory) / "features.json").write_text("{broken", encoding="utf-8")
            with mock.patch("onnxruntime.InferenceSession", return_value=mock.Mock()):
                instance.load_model(str(model_path))
        self.assertIs(instance.model, previous)
        self.assertIs(instance.feature_order, feature_order)


if __name__ == "__main__":
    unittest.main()
