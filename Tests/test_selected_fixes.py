import ast
import ctypes
import http.server
import io
import json
import logging
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from urllib.request import build_opener, ProxyHandler
import winreg
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import PYAS_Startup as startup
import PYAS_WindowsPaths as windows_paths
from source_helpers import extract_class
from PYAS_Cloud import CloudScanner as Cloud
from PYAS_Diagnostics import log_exception, observe_future
from PYAS_Storage import atomic_write_json


def extract(name, class_name, selected=None, **extra):
    namespace = dict(
        os=os,
        sys=sys,
        ctypes=ctypes,
        subprocess=subprocess,
        json=json,
        threading=threading,
        winreg=winreg,
        ThreadPoolExecutor=ThreadPoolExecutor,
        logging=logging,
        log_exception=log_exception,
        observe_future=observe_future,
        atomic_write_json=atomic_write_json,
        machine_state_path=lambda name, **options: "C:/Protected/" + name,
        **extra,
    )
    return extract_class(ROOT, name, class_name, selected, namespace)


Tools = extract("PYAS_Tools.py", "ToolsMixin")
Scanner = extract("PYAS_Scanner.py", "ScannerMixin")
Main = extract("PYAS.py", "_MainMixin", selected={"update_config", "get_config"})


class StartupTaskTests(unittest.TestCase):
    def setUp(self):
        self.tools = Tools()
        self.tools.file_pyas = r"C:\Program Files\PYAS\PYAS.exe"
        self.tools._get_autostart_user_sid = mock.Mock(return_value="S-1-5-21-123-456-789-1001")
        self.tools.write_log = mock.Mock()
        self.tools._set_registry_autostart = mock.Mock(return_value=True)
        self.tools._run_powershell = mock.Mock()

    def response(self, enabled=True, **changes):
        state = dict(
            verified=True,
            userSid=self.tools._get_autostart_user_sid.return_value,
            enabled=enabled,
            taskName="PYAS_Security_ATS_S-1-5-21-123-456-789-1001",
        )
        state.update(changes)
        return subprocess.CompletedProcess([], 0, json.dumps(state), "")

    def test_success_requires_verified_task_and_enables_task_launcher(self):
        self.tools._run_powershell.return_value = self.response()
        with mock.patch.object(sys, "frozen", True, create=True):
            self.assertTrue(self.tools.manage_autostart(True))
        self.assertEqual(self.tools.autostart_mode, "task")
        self.assertEqual(self.tools._set_registry_autostart.call_args_list, [mock.call(False), mock.call(True)])
        self.assertEqual(self.tools._run_powershell.call_args.kwargs["timeout"], 30)

    def test_failed_task_does_not_create_registry_fallback(self):
        self.tools._run_powershell.return_value = subprocess.CompletedProcess(
            [], 1, "", "Access denied"
        )
        self.assertFalse(self.tools.manage_autostart(True))
        self.tools._set_registry_autostart.assert_called_once_with(False)
        self.assertEqual(self.tools.autostart_mode, "unavailable")

    def test_readback_rejects_wrong_user_or_enabled_state(self):
        for state in (
            self.response(userSid="S-1-5-18"),
            self.response(enabled=False),
            self.response(verified=False),
        ):
            with self.subTest(state=state.stdout):
                self.tools._run_powershell.return_value = state
                self.assertFalse(self.tools.manage_autostart(True))
        self.assertEqual(self.tools._set_registry_autostart.call_args_list, [mock.call(False)] * 3)

    def test_timeout_is_a_reported_failure(self):
        self.tools._run_powershell.side_effect = subprocess.TimeoutExpired("PowerShell", 30)
        self.assertFalse(self.tools.manage_autostart(True))
        self.tools.write_log.assert_called_once()

    def test_disable_requires_readback(self):
        self.tools._run_powershell.return_value = self.response(enabled=False)
        self.assertTrue(self.tools.manage_autostart(False))
        self.assertEqual(self.tools.autostart_mode, "disabled")
        self.tools._set_registry_autostart.assert_called_once_with(False)

    def test_run_cleanup_failure_is_reported(self):
        self.tools._run_powershell.return_value = self.response()
        self.tools._set_registry_autostart.return_value = False
        self.assertFalse(self.tools.manage_autostart(True))

    def test_task_script_escapes_paths_and_targets_interactive_sid(self):
        self.tools.file_pyas = r"C:\Owner's Folder\PYAS\PYAS.exe"
        with mock.patch.object(sys, "frozen", True, create=True):
            script = self.tools._autostart_task_script(True, "S-1-5-21-1001")
        self.assertIn("C:\\Owner''s Folder\\PYAS\\PYAS.exe", script)
        self.assertIn("$Definition.Principal.LogonType = 3", script)
        self.assertIn("$Definition.Principal.RunLevel = 1", script)
        self.assertIn("$Definition.Settings.ExecutionTimeLimit = 'PT0S'", script)
        self.assertIn("$Definition.Settings.DisallowStartIfOnBatteries = $false", script)
        self.assertIn("$Definition.Settings.StopIfGoingOnBatteries = $false", script)
        self.assertIn("$ExistingXml", script)
        self.assertIn("Test-Task (Find-Task $TaskName)", script)


class RegistryTypeTests(unittest.TestCase):
    def test_enable_and_disable_preserve_type_and_empty_value(self):
        for action, path in (
            ("disable", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            ("enable", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run_Disabled"),
        ):
            for value, kind in ((r"%TEMP%\app.exe", winreg.REG_EXPAND_SZ), ("", winreg.REG_SZ)):
                with self.subTest(action=action, kind=kind, value=value):
                    tools = Tools()
                    tools._reg_write = mock.Mock(return_value=True)
                    tools._reg_delete = mock.Mock(return_value=True)
                    tools.write_log = mock.Mock()
                    key = mock.MagicMock()
                    item_id = f"reg|{winreg.HKEY_CURRENT_USER}|{path}|Example"
                    tools.get_startup_list = mock.Mock(return_value=[{"id": item_id}])
                    with (
                        mock.patch.object(winreg, "OpenKey", return_value=key),
                        mock.patch.object(winreg, "QueryValueEx", return_value=(value, kind)),
                    ):
                        self.assertTrue(
                            tools.manage_startup([item_id], action)
                        )
                    self.assertEqual(tools._reg_write.call_args.args[3:], (kind, value))
                    tools._reg_delete.assert_called_once()

    def test_failed_destination_write_keeps_source(self):
        tools = Tools()
        tools._reg_write = mock.Mock(return_value=False)
        tools._reg_delete = mock.Mock()
        tools.write_log = mock.Mock()
        item_id = (
            f"reg|{winreg.HKEY_CURRENT_USER}|"
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Example"
        )
        tools.get_startup_list = mock.Mock(return_value=[{"id": item_id}])
        with (
            mock.patch.object(winreg, "OpenKey", return_value=mock.MagicMock()),
            mock.patch.object(
                winreg, "QueryValueEx", return_value=(r"%TEMP%\app.exe", winreg.REG_EXPAND_SZ)
            ),
        ):
            self.assertFalse(tools.manage_startup([item_id], "disable"))
        tools._reg_delete.assert_not_called()

    def test_unlisted_startup_items_and_unknown_actions_are_rejected(self):
        tools = Tools()
        tools.get_startup_list = mock.Mock(return_value=[{"id": "srv|Listed"}])
        tools.write_log = mock.Mock()
        tools._reg_delete = mock.Mock()
        tools._run_windows_tool = mock.Mock()
        tools._manage_scheduled_task = mock.Mock()

        self.assertFalse(tools.manage_startup(["srv|Listed"], "unknown"))
        self.assertFalse(tools.manage_startup([
            "srv|Unlisted",
            "tsk|Unlisted",
            f"reg|{winreg.HKEY_CURRENT_USER}|Software|Unlisted",
        ], "delete"))

        tools._reg_delete.assert_not_called()
        tools._run_windows_tool.assert_not_called()
        tools._manage_scheduled_task.assert_not_called()


class CloudSwitchTests(unittest.TestCase):
    def scanner(self, config):
        scanner = Scanner()
        scanner.pyas_config = config
        scanner.lock_config = threading.RLock()
        scanner.lock_file_ops = threading.RLock()
        scanner.cloud_cancel_event = threading.Event()
        scanner.cloud_pending = set()
        scanner.cloud_queue = queue.Queue()
        scanner.norm_path = lambda value: value
        scanner.write_log = mock.Mock()
        return scanner

    def test_missing_or_disabled_cloud_does_not_enqueue(self):
        for config in ({}, {"cloud_switch": False}):
            scanner = self.scanner(config)
            scanner.cloud_check(r"C:\sample.exe")
            self.assertTrue(scanner.cloud_queue.empty())
            self.assertFalse(scanner.cloud_pending)
            self.assertFalse(scanner.perform_cloud_scan(r"C:\sample.exe"))

    def test_enqueue_deduplicates_within_generation(self):
        scanner = self.scanner({"cloud_switch": True})
        scanner.cloud_check(r"C:\sample.exe")
        scanner.cloud_check(r"C:\sample.exe")
        self.assertEqual(scanner.cloud_queue.qsize(), 1)
        old_event = scanner.cloud_cancel_event
        old_event.set()
        scanner.cloud_cancel_event = threading.Event()
        scanner.cloud_check(r"C:\sample.exe")
        self.assertEqual(scanner.cloud_queue.qsize(), 2)

    def test_disable_cancels_old_generation_and_enable_creates_new_one(self):
        main = Main()
        main.pyas_config = {"cloud_switch": True}
        main.lock_update = threading.RLock()
        main.lock_config = threading.RLock()
        main.cloud_cancel_event = threading.Event()
        old_event = main.cloud_cancel_event
        main._window = main.tray_icon = None
        main.save_config = mock.Mock()
        main.write_log = mock.Mock()
        self.assertFalse(main.update_config("cloud_switch", False))
        self.assertTrue(old_event.is_set())
        self.assertTrue(main.update_config("cloud_switch", True))
        self.assertIsNot(main.cloud_cancel_event, old_event)
        self.assertFalse(main.cloud_cancel_event.is_set())

    def test_canceled_queue_item_never_reaches_upload(self):
        scanner = self.scanner({"cloud_switch": True})
        canceled = threading.Event()
        canceled.set()
        scanner.cloud = mock.Mock()
        self.assertFalse(scanner.perform_cloud_scan(r"C:\sample.exe", canceled))
        scanner.cloud.upload_file.assert_not_called()

    def test_upload_stops_after_inflight_chunk_when_disabled(self):
        cloud = Cloud()
        event = threading.Event()
        success = mock.Mock()
        success.json.return_value = {}
        calls = []

        def request(method, *args, **kwargs):
            calls.append(method)
            if method == "POST":
                event.set()
                return success
            return None

        cloud._request = request
        with (
            mock.patch.object(os.path, "getsize", return_value=8),
            mock.patch("builtins.open", return_value=io.BytesIO(b"abcdefgh")),
        ):
            self.assertEqual(
                cloud.upload_file(
                    "sample.exe", "https://pyas-security.com/", "key",
                    chunk_size=4, file_hash="a" * 64, cancel_event=event
                ),
                (False, "a" * 64),
            )
        self.assertEqual(calls, ["GET", "POST"])

    def test_canceled_upload_makes_no_network_request(self):
        cloud = Cloud()
        cloud._request = mock.Mock()
        event = threading.Event()
        event.set()
        self.assertEqual(
            cloud.upload_file("sample.exe", "host", "key", file_hash="hash", cancel_event=event),
            (False, None),
        )
        cloud._request.assert_not_called()

    def test_cloud_defaults_and_html_are_off(self):
        tree = ast.parse((ROOT / "PYAS_Runtime.py").read_text(encoding="utf-8-sig"))
        config = next(
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Attribute) and target.attr == "pyas_default"
                for target in node.targets
            )
        )
        cloud_default = next(
            value
            for key, value in zip(config.keys, config.values)
            if isinstance(key, ast.Constant) and key.value == "cloud_switch"
        )
        self.assertFalse(ast.literal_eval(cloud_default))
        html = (ROOT / "Interface/templates/index.html").read_text(encoding="utf-8-sig")
        import re

        toggle = re.search(r'<input[^>]+data-config-key="cloud_switch"[^>]*>', html).group()
        self.assertNotIn("checked", toggle)



class WebviewStartupTests(unittest.TestCase):
    def test_real_http_request_works_without_stderr(self):
        Handler = extract(
            "PYAS.py",
            "NoCacheRequestHandler",
            SimpleHTTPRequestHandler=http.server.SimpleHTTPRequestHandler,
            get_base_path=lambda: str(ROOT),
        )
        Server = extract(
            "PYAS.py",
            "StartupHTTPServer",
            ThreadingTCPServer=__import__("socketserver").ThreadingTCPServer,
        )
        with Server(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with mock.patch.object(sys, "stderr", None):
                    response = build_opener(ProxyHandler({})).open(
                        f"http://127.0.0.1:{server.server_address[1]}/", timeout=3
                    )
                    with response:
                        self.assertEqual(response.status, 200)
                        self.assertIn(b"PYAS", response.read())
                        self.assertIn("no-store", response.headers["Cache-Control"])
            finally:
                server.shutdown()
                thread.join(3)

    def test_profile_read_write_probe_and_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            blocked = Path(directory) / "blocked"
            blocked.write_bytes(b"file")
            fallback = Path(directory) / "PYAS/WebView2"
            with mock.patch.object(startup, "webview_fallback_profile", return_value=str(fallback)):
                path = startup.prepare_webview_profile(str(blocked))
            self.assertEqual(path, str(Path(directory) / "PYAS/WebView2"))
            self.assertFalse(list(Path(path).iterdir()))

    def test_no_writable_profile_fails_explicitly(self):
        with mock.patch.object(os, "makedirs", side_effect=PermissionError("Denied")):
            with self.assertRaisesRegex(OSError, "No writable"):
                startup.prepare_webview_profile("blocked")

    def test_recovery_starts_only_one_child_and_preserves_original(self):
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(startup, "prepare_webview_profile", side_effect=lambda path: path),
            mock.patch.object(subprocess, "Popen") as popen,
            mock.patch.object(sys, "argv", ["PYAS.py", "-hide"]),
            mock.patch.object(sys, "frozen", True, create=True),
        ):
            self.assertTrue(startup.restart_with_new_webview_profile("original", __file__))
            environment = popen.call_args.kwargs["env"]
            self.assertTrue(environment["PYAS_WEBVIEW_PROFILE"].startswith("original-Recovery-"))
            self.assertEqual(environment["PYINSTALLER_RESET_ENVIRONMENT"], "1")
            self.assertIn("-hide", popen.call_args.args[0])
            os.environ["PYAS_WEBVIEW_RECOVERY"] = "1"
            self.assertFalse(startup.restart_with_new_webview_profile("original", __file__))
            self.assertEqual(popen.call_count, 1)

    def test_failed_recovery_is_reported(self):
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(startup, "prepare_webview_profile", return_value="new"),
            mock.patch.object(subprocess, "Popen", side_effect=OSError("Cannot launch")),
        ):
            self.assertFalse(startup.restart_with_new_webview_profile("original", __file__))

    def test_runtime_missing_produces_hresult(self):
        loader = mock.Mock()
        loader.GetAvailableCoreWebView2BrowserVersionString.return_value = -2147024894
        util = types.ModuleType("webview.util")
        util.interop_dll_path = lambda name: "mock-path"
        with (
            mock.patch.dict(sys.modules, {"webview.util": util}),
            mock.patch.object(ctypes, "WinDLL", return_value=loader),
        ):
            with self.assertRaisesRegex(RuntimeError, "0x80070002"):
                startup.check_webview_dependencies(types.SimpleNamespace(settings={}))

    def test_early_logging_stays_on_protected_state_when_environment_is_changed(self):
        loggers = [logging.getLogger(name) for name in ("PYAS", "pywebview")]
        originals = [(list(logger.handlers), logger.level, logger.propagate) for logger in loggers]
        try:
            with tempfile.TemporaryDirectory(dir=ROOT) as directory:
                protected = Path(directory) / "Report.json"
                with (
                    mock.patch.dict(os.environ, {"ALLUSERSPROFILE": str(Path(directory) / "ignored")}),
                    mock.patch("PYAS_Diagnostics.machine_state_path", return_value=str(protected)),
                ):
                    log_path = startup.configure_startup_logging()
                self.assertEqual(log_path, str(protected))
                loggers[0].info("test diagnostic")
                for handler in loggers[0].handlers:
                    handler.flush()
                self.assertIn("test diagnostic", Path(log_path).read_text(encoding="utf-8"))
                for logger, (handlers, _, _) in zip(loggers, originals):
                    for handler in logger.handlers:
                        if handler not in handlers:
                            handler.close()
        finally:
            for logger, (handlers, level, propagate) in zip(loggers, originals):
                logger.handlers = handlers
                logger.setLevel(level)
                logger.propagate = propagate


class WindowsTrustBoundaryTests(unittest.TestCase):
    def test_system_tools_use_windows_api_and_do_not_search_the_environment(self):
        with mock.patch.dict(os.environ, {
            "SystemRoot": "Q:/Ignored", "WINDIR": "Q:/Ignored", "PATH": "Q:/Ignored",
        }):
            expected = Path(windows_paths.windows_directory(system=True)) / "wscript.exe"
            self.assertEqual(Path(windows_paths.find_windows_tool("wscript.exe", logon=True)), expected)
            self.assertIsNone(windows_paths.find_windows_tool("pyas-missing-system-tool.exe"))

    def test_webview_flags_and_external_urls_remain_restricted(self):
        with mock.patch.dict(os.environ, {
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS": "--untrusted-test-option",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER": "Q:/Ignored",
            "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER": "ignored",
            "PYAS_OWN_SETTING": "retained",
        }, clear=True):
            startup.configure_webview_environment()
            self.assertEqual(dict(os.environ), {
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS": "--proxy-bypass-list=localhost;127.0.0.1",
                "PYAS_OWN_SETTING": "retained",
            })
        self.assertTrue(startup.is_web_url("https://example.invalid/download?a=1"))
        self.assertTrue(startup.is_web_url("http://127.0.0.1:8000/"))
        self.assertFalse(startup.is_web_url("file:///local-document"))
        self.assertFalse(startup.is_web_url("https://"))

    def test_existing_custom_temp_and_webview_profile_stay_in_use(self):
        root = Path("C:/Users/Example")
        custom = root / "Custom"
        with (
            mock.patch.object(windows_paths, "known_folder", return_value=str(root)),
            mock.patch.object(windows_paths, "_WindowsFileSecurity") as security,
            mock.patch.dict(os.environ, {"TEMP": str(custom), "PYAS_WEBVIEW_PROFILE": str(custom)}),
        ):
            self.assertEqual(windows_paths.user_temp_directory(), str(custom))
            self.assertEqual(startup.select_webview_profile("default"), str(custom))
            self.assertIsNone(windows_paths.existing_directory_in_profile("C:/Windows"))
            security.return_value.open_checked.side_effect = PermissionError("redirected path")
            self.assertEqual(startup.select_webview_profile("default"), "default")

    def test_legacy_state_stays_in_place_without_importing_another_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "PYAS"
            original.mkdir()
            path = original / "Config.json"
            saved = '{"autostart_switch": false}'
            path.write_text(saved, encoding="utf-8")

            def check(target, forbidden, **options):
                if target == original and not options.get("repair_directory"):
                    raise PermissionError("Legacy directory permissions")
                if not target.exists():
                    raise FileNotFoundError(target)

            with (
                mock.patch.object(windows_paths, "known_folder", return_value=str(root)),
                mock.patch.object(windows_paths, "_WindowsFileSecurity") as security,
            ):
                security.return_value.open_checked.side_effect = check
                self.assertEqual(Path(windows_paths.machine_state_path("Config.json")), path)
                self.assertEqual(path.read_text(encoding="utf-8"), saved)
                self.assertEqual(set(original.iterdir()), {path})
                self.assertEqual(set(root.iterdir()), {original})


if __name__ == "__main__":
    logging.getLogger("PYAS.Startup").addHandler(logging.NullHandler())
    unittest.main()
