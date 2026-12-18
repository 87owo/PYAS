import ast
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

import PYAS_Diagnostics as diagnostics
from PYAS_Diagnostics import MAX_LOG_ENTRIES, ReportHandler
from PYAS_Logs import LogMixin
from PYAS_Version import VERSION


class UnifiedReportTests(unittest.TestCase):
    def application(self, path):
        app = LogMixin()
        app.lock_logs = threading.RLock()
        app.logs_data = []
        app.logs_dirty = False
        app.file_log = str(path)
        app._window = app.tray_icon = None
        app.ui_queue = queue.Queue()
        return app

    def test_invalid_rows_do_not_drop_valid_history_or_new_events(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            path.write_text(json.dumps([
                {"id": "old", "version": "3.6.0"}, {"id": []}, [],
                {"id": "bad-level", "level": {}}, {"id": "poison", "detail": ["nest"]},
                {"id": "newest", "level": "WARN"},
            ]), encoding="utf-8")
            app = self.application(path)
            app.load_logs()
            self.assertEqual([row["id"] for row in app.get_logs()], ["old", "newest"])
            handler = ReportHandler(path)
            try:
                handler.handle(logging.LogRecord("PYAS", logging.ERROR, "", 1, "new", (), None))
                rows = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual([row["id"] for row in rows[:2]], ["old", "newest"])
                self.assertEqual(rows[2]["detail"], "new")
            finally:
                handler.close()

    def test_corrupt_or_oversized_report_is_preserved_and_logging_resumes(self):
        for original, limit in (
            (b"{}" * 30, 50),
            (b"{}", 1024),
            (b"[" * 2000 + b"]" * 2000, 4096),
        ):
            with self.subTest(limit=limit), tempfile.TemporaryDirectory(dir=ROOT) as directory:
                path = Path(directory) / "Report.json"
                path.write_bytes(original)
                handler = ReportHandler(path)
                try:
                    with mock.patch.object(diagnostics, "MAX_REPORT_BYTES", limit):
                        handler.handle(logging.LogRecord("PYAS", logging.ERROR, "", 1, "new", (), None))
                    self.assertEqual(json.loads(path.read_text(encoding="utf-8"))[0]["detail"], "new")
                    archives = list(Path(directory).glob("Report.json.invalid-*"))
                    self.assertEqual(len(archives), 1)
                    self.assertEqual(archives[0].read_bytes(), original)
                finally:
                    handler.close()

    def test_load_permission_failure_does_not_overwrite_existing_report(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            path.write_text('[{"id":"old"}]', encoding="utf-8")
            app = self.application(path)
            with mock.patch("PYAS_Logs.read_report", side_effect=PermissionError("blocked")):
                app.load_logs()
                app.write_log("INFO", "New")
                self.assertFalse(app.flush_logs_now())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), [{"id": "old"}])
            self.assertTrue(app.flush_logs_now())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))[0]["id"], "old")

    def test_entry_version_and_business_schema(self):
        entry = diagnostics.create_log_entry("BLOCK", "Process Block", pid=123)
        self.assertEqual(entry["version"], VERSION)
        self.assertEqual(entry["pid"], 123)
        self.assertEqual(len(entry), 14)

    def test_early_exception_is_saved_with_traceback_before_ui_exists(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            handler = ReportHandler(path)
            try:
                try:
                    raise RuntimeError("engine failed")
                except RuntimeError:
                    record = logging.LogRecord(
                        "PYAS.Startup",
                        logging.ERROR,
                        __file__,
                        1,
                        "startup failure",
                        (),
                        sys.exc_info(),
                    )
                handler.handle(record)
                rows = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["version"], VERSION)
                self.assertEqual(rows[0]["action"], "Exception")
                self.assertIn("Traceback", rows[0]["detail"])
                self.assertIn("engine failed", rows[0]["detail"])
                self.assertFalse(rows[0]["success"])
                self.assertFalse((Path(directory) / "WebView2.log").exists())
            finally:
                handler.close()

    def test_binding_preserves_early_records_without_duplicate_disk_entries(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            handler = ReportHandler(path)
            try:
                handler.handle(
                    logging.LogRecord("PYAS", logging.ERROR, __file__, 1, "early error", (), None)
                )
                app = self.application(path)
                app.load_logs()
                handler.bind(app)
                handler.handle(
                    logging.LogRecord(
                        "pywebview", logging.WARNING, __file__, 1, "renderer warning", (), None
                    )
                )
                handler.flush()
                rows = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(len(rows), 2)
                self.assertEqual(len({row["id"] for row in rows}), 2)
                self.assertEqual(rows[-1]["level"], "WARN")
                self.assertTrue(all(row["version"] == VERSION for row in rows))
            finally:
                handler.close()

    def test_pending_messages_are_bounded_and_flushed_on_shutdown(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            handler = ReportHandler(path)
            try:
                for index in range(MAX_LOG_ENTRIES + 5):
                    handler.handle(
                        logging.LogRecord(
                            "PYAS", logging.INFO, __file__, 1, "message %s", (index,), None
                        )
                    )
                self.assertFalse(path.exists())
                self.assertEqual(len(handler.pending), MAX_LOG_ENTRIES)
                handler.flush()
                rows = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(len(rows), MAX_LOG_ENTRIES)
                self.assertEqual(rows[0]["detail"], "message 5")
            finally:
                handler.close()

    def test_legacy_version_is_not_falsely_rewritten(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            path.write_text(json.dumps([{"id": "old", "version": "3.6.0"}]), encoding="utf-8")
            handler = ReportHandler(path)
            try:
                handler.handle(
                    logging.LogRecord("PYAS", logging.ERROR, __file__, 1, "new record", (), None)
                )
                rows = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(rows[0]["version"], "3.6.0")
                self.assertEqual(rows[1]["version"], VERSION)
            finally:
                handler.close()

    def test_write_failure_retains_pending_records(self):
        handler = ReportHandler("unused")
        try:
            with mock.patch.object(
                diagnostics, "atomic_write_json", side_effect=OSError("disk full")
            ):
                handler.handle(
                    logging.LogRecord("PYAS", logging.ERROR, __file__, 1, "error", (), None)
                )
            self.assertEqual(len(handler.pending), 1)
        finally:
            handler.close()

    def test_concurrent_logging_does_not_invert_application_lock_order(self):
        app = self.application("unused")
        handler = ReportHandler("unused")
        handler.bind(app)
        waiting = threading.Event()
        finished = threading.Event()
        append = app._append_log_entry

        def observed(entry):
            if threading.current_thread().name == "test-report-worker":
                waiting.set()
            append(entry)

        app._append_log_entry = observed

        def worker():
            handler.handle(logging.LogRecord("PYAS", logging.INFO, __file__, 1, "worker", (), None))
            finished.set()

        thread = threading.Thread(target=worker, name="test-report-worker", daemon=True)
        try:
            with app.lock_logs:
                thread.start()
                self.assertTrue(waiting.wait(1))
                handler.handle(
                    logging.LogRecord("PYAS", logging.INFO, __file__, 1, "owner", (), None)
                )

            self.assertTrue(finished.wait(1))
            self.assertEqual(len(app.logs_data), 2)
        finally:
            thread.join(timeout=1)
            handler.close()

    def test_recursive_write_failure_does_not_recurse_or_drop_dirty_state(self):
        app = self.application("unused")
        handler = ReportHandler("unused")
        handler.bind(app)
        logger = logging.getLogger("PYAS")
        original = (logger.handlers, logger.level, logger.propagate)
        logger.handlers = [handler]
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        try:
            with mock.patch(
                "PYAS_Logs.atomic_write_json", side_effect=OSError("disk full")
            ) as writer:
                logger.error("primary failure")
            self.assertEqual(writer.call_count, 1)
            self.assertTrue(app.logs_dirty)
            self.assertEqual(len(app.logs_data), 1)
        finally:
            logger.handlers, logger.level, logger.propagate = original
            handler.close()

    def test_load_and_export_keep_ten_thousand_records(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "Report.json"
            target = Path(directory) / "export.json"
            path.write_text(json.dumps([{"id": str(i)} for i in range(10005)]), encoding="utf-8")
            app = self.application(path)
            app.load_logs()
            self.assertEqual(len(app.get_logs()), 10000)
            self.assertEqual(app.logs_data[0]["id"], "5")
            app._window = mock.Mock()
            app._window.create_file_dialog.return_value = [str(target)]
            self.assertTrue(app.export_logs())
            self.assertEqual(len(json.loads(target.read_text(encoding="utf-8"))), 10000)

    def test_cache_retains_one_hundred_thousand_and_evicts_ten_thousand(self):
        from PYAS_Scanner import ScannerMixin

        app = ScannerMixin()
        app.norm_path = lambda path: path
        app._acquire_file_scan_gate = mock.Mock(return_value=(99, 0))
        app.kernel32 = mock.Mock()
        app.calc_file_hash = mock.Mock(return_value="new")
        app.scan_engine = mock.Mock(return_value=False)
        app.lock_config = threading.RLock()
        app.lock_file_ops = threading.RLock()
        app.pyas_config = {}
        policy = (False, False)
        app.hash_cache = {("old" + str(i), policy): False for i in range(99999)}
        app.scan_events = {}

        self.assertFalse(app.safe_scan_engine("first"))
        self.assertEqual(len(app.hash_cache), 100000)
        self.assertIn(("old0", policy), app.hash_cache)

        app.calc_file_hash.return_value = "next"
        self.assertFalse(app.safe_scan_engine("second"))
        self.assertEqual(len(app.hash_cache), 90001)
        self.assertNotIn(("old0", policy), app.hash_cache)
        self.assertIn(("old10000", policy), app.hash_cache)
        self.assertIn(("next", policy), app.hash_cache)


if __name__ == "__main__":
    unittest.main()
