import json
import logging
from pathlib import Path
import queue
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PYAS_Diagnostics import ReportHandler, create_log_entry, is_ui_log_entry
from PYAS_Logs import LogMixin


class UIDiagnosticTests(unittest.TestCase):
    def application(self, path):
        app = LogMixin()
        app.lock_logs = threading.RLock()
        app.logs_data = []
        app.logs_dirty = False
        app.file_log = str(path)
        app._window = mock.Mock()
        app.tray_icon = None
        app.ui_queue = queue.Queue()
        return app

    def test_background_failures_and_legacy_exceptions_are_hidden(self):
        for action in (
            "Exception",
            "Diagnostic",
            "Scan Engine",
            "Scan Deferred",
            "Cloud API",
            "perform_cloud_scan",
            "repair_system_image",
            "repair_system_wallpaper",
            "protect_system_thread",
            "show_notification",
        ):
            with self.subTest(action=action):
                self.assertFalse(is_ui_log_entry(create_log_entry("WARN", action)))

    def test_protection_and_user_operation_failures_remain_visible(self):
        for action in (
            "Driver Protection",
            "Driver Service",
            "init_engine_thread",
            "Config Update",
            "Config Rollback",
            "save_config",
            "manage_startup",
            "execute_system_repair",
            "kill_process",
            "extract_list_items",
            "Popup Blocker",
        ):
            with self.subTest(action=action):
                self.assertTrue(is_ui_log_entry(create_log_entry("WARN", action)))
        self.assertTrue(is_ui_log_entry(create_log_entry("WARN", "Scan Engine", operate=True)))

    def test_critical_diagnostics_and_threat_records_remain_visible(self):
        for level in ("ERROR", "CRITICAL", "FATAL", "BLOCK", "SCAN"):
            with self.subTest(level=level):
                self.assertTrue(is_ui_log_entry(create_log_entry(level, "Exception")))
        self.assertTrue(is_ui_log_entry({"id": "old", "action": "unknown"}))

    def test_explicit_visibility_overrides_default_classification(self):
        self.assertTrue(is_ui_log_entry(create_log_entry("WARN", "Exception", ui_visible=True)))
        self.assertFalse(is_ui_log_entry(create_log_entry("WARN", "custom", ui_visible=False)))

    def test_hidden_diagnostics_are_saved_but_not_pushed_or_listed(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            app = self.application(path)
            handler = ReportHandler(path)
            try:
                handler.bind(app)
                try:
                    raise PermissionError("repair denied")
                except PermissionError:
                    record = logging.LogRecord(
                        "PYAS.Exception",
                        logging.WARNING,
                        __file__,
                        1,
                        "repair warning",
                        (),
                        sys.exc_info(),
                    )
                handler.handle(record)
                app.write_log("WARN", "repair_system_image", detail="denied", success=False)
                app.write_log("SCAN", "Virus Detected", source="sample.exe")
                handler.flush()
                rows = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(len(rows), 3)
                self.assertIn("PermissionError", rows[0]["detail"])
                self.assertFalse(rows[0]["ui_visible"])
                self.assertEqual([row["action"] for row in app.get_logs()], ["Virus Detected"])
                self.assertEqual(app.ui_queue.qsize(), 1)
                self.assertIn("Virus Detected", app.ui_queue.get_nowait())
            finally:
                handler.close()

    def test_reload_filters_old_diagnostics_without_deleting_them(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            rows = [
                create_log_entry("WARN", "Exception"),
                create_log_entry("BLOCK", "Process Block"),
            ]
            path.write_text(json.dumps(rows), encoding="utf-8")
            app = self.application(path)
            app.load_logs()
            self.assertEqual(len(app.logs_data), 2)
            self.assertEqual([row["action"] for row in app.get_logs()], ["Process Block"])
            self.assertEqual(len(json.loads(path.read_text(encoding="utf-8"))), 2)

    def test_exports_match_visible_records_and_selection(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            app = self.application(Path(directory) / "Report.json")
            destination = Path(directory) / "export.json"
            app._window.create_file_dialog.return_value = [str(destination)]
            app.write_log("WARN", "Scan Engine", detail="unsupported file")
            app.write_log("WARN", "Config Update", detail="update failed", success=False)
            hidden, visible = app.logs_data
            for selection in (None, [hidden["id"], visible["id"]]):
                self.assertTrue(app.export_logs(selection))
                self.assertEqual(json.loads(destination.read_text(encoding="utf-8")), [visible])

    def test_pending_pywebview_warning_stays_hidden_after_binding(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            handler = ReportHandler(path)
            try:
                handler.handle(
                    logging.LogRecord(
                        "pywebview",
                        logging.WARNING,
                        __file__,
                        1,
                        "FOLDER_DIALOG is deprecated",
                        (),
                        None,
                    )
                )
                app = self.application(path)
                handler.bind(app)
                handler.flush()
                self.assertEqual(app.get_logs(), [])
                self.assertTrue(app.ui_queue.empty())
                self.assertEqual(len(json.loads(path.read_text(encoding="utf-8"))), 1)
            finally:
                handler.close()

    def test_error_diagnostic_is_still_pushed_and_saved_immediately(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            handler = ReportHandler(path)
            try:
                app = self.application(path)
                handler.bind(app)
                handler.handle(
                    logging.LogRecord(
                        "PYAS.Startup",
                        logging.ERROR,
                        __file__,
                        1,
                        "startup failed",
                        (),
                        None,
                    )
                )
                self.assertEqual(len(app.get_logs()), 1)
                self.assertEqual(app.ui_queue.qsize(), 1)
                self.assertTrue(json.loads(path.read_text(encoding="utf-8"))[0]["ui_visible"])
            finally:
                handler.close()


if __name__ == "__main__":
    unittest.main()
