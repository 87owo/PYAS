import ctypes
import queue
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

import sys

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PYAS_PE import PEScanner
from PYAS_Scanner import ScannerMixin


def make_scanner_app():
    app = ScannerMixin()
    app.kernel32 = mock.Mock()
    app.kernel32.GetCurrentThread.return_value = 4321
    app.kernel32.SetThreadPriority.return_value = 1
    app.lock_virus = threading.RLock()
    app.lock_file_ops = threading.RLock()
    app.lock_config = threading.RLock()
    app.scan_running = True
    app.scan_preparing = False
    app.scan_finished = False
    app.scan_stop_requested = False
    app.scan_count = 0
    app.scan_start = time.time()
    app.virus_results = []
    app.ui_queue = queue.Queue()
    app._window = None
    app.write_log = mock.Mock()
    app.yield_files = mock.Mock(return_value=iter([("C:/sample.exe", True)]))
    app.virus_lock = set()
    app.norm_path = mock.Mock(side_effect=lambda path: path)
    app.is_in_whitelist = mock.Mock(return_value=False)
    app.safe_scan_engine = mock.Mock(return_value=False)
    app.cloud_check = mock.Mock()
    app.pyas_config = {"suffix_switch": False, "suffix": []}
    app._scan_result_messages = mock.Mock(return_value={})
    return app


class PeSessionOptionsTests(unittest.TestCase):
    def test_session_uses_bounded_threads_and_sequential_mode(self):
        app = PEScanner()
        fake_options = mock.Mock()
        fake_session = mock.Mock()

        with mock.patch("onnxruntime.SessionOptions", return_value=fake_options) as opt_cls, \
            mock.patch("onnxruntime.InferenceSession", return_value=fake_session) as sess_cls:
            result = app._create_model_session("model.onnx")

        self.assertIs(result, fake_session)
        opt_cls.assert_called_once_with()
        self.assertEqual(fake_options.intra_op_num_threads, 1)
        self.assertEqual(fake_options.inter_op_num_threads, 1)
        self.assertIs(fake_options.execution_mode, __import__("onnxruntime").ExecutionMode.ORT_SEQUENTIAL)
        fake_options.add_session_config_entry.assert_any_call("session.intra_op.allow_spinning", "0")
        fake_options.add_session_config_entry.assert_any_call("session.inter_op.allow_spinning", "0")
        sess_cls.assert_called_once_with(
            "model.onnx", sess_options=fake_options, providers=["CPUExecutionProvider"]
        )

    def test_falls_back_to_default_session_when_options_unsupported(self):
        app = PEScanner()
        fallback_session = mock.Mock()
        calls = []

        def fake_inference_session(path, **kwargs):
            calls.append(kwargs)
            if "sess_options" in kwargs:
                raise ValueError("unsupported session config entry")
            return fallback_session

        with mock.patch("onnxruntime.SessionOptions", side_effect=AttributeError("no SessionOptions")), \
            mock.patch("onnxruntime.InferenceSession", return_value=fallback_session) as sess_cls:
            result = app._create_model_session("model.onnx")
        self.assertIs(result, fallback_session)
        sess_cls.assert_called_once_with(
            "model.onnx", providers=["CPUExecutionProvider"]
        )
        # Verify InferenceSession itself rejecting sess_options also falls back.
        with mock.patch("onnxruntime.SessionOptions") as opt_cls, \
            mock.patch("onnxruntime.InferenceSession", side_effect=fake_inference_session):
            result2 = app._create_model_session("model2.onnx")
        self.assertIs(result2, fallback_session)
        self.assertIn("sess_options", calls[0])
        self.assertNotIn("sess_options", calls[1])

    def test_load_model_keeps_previous_model_when_all_session_creation_fails(self):
        app = PEScanner()
        previous = mock.Mock()
        app.model = previous
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "model.onnx"
            model_path.write_bytes(b"fixture")
            with mock.patch(
                "onnxruntime.InferenceSession",
                side_effect=[RuntimeError("custom options failed"), RuntimeError("default failed")],
            ):
                app.load_model(str(model_path))

        self.assertIs(app.model, previous)

    def test_real_onnx_model_produces_identical_outputs_with_bounded_threads(self):
        import onnxruntime as ort

        dataset = Path(ort.__file__).resolve().parent / "datasets" / "logreg_iris.onnx"
        if not dataset.is_file():
            self.skipTest("bundled onnxruntime test model not found")

        app = PEScanner()
        bounded = app._create_model_session(str(dataset))
        baseline = ort.InferenceSession(str(dataset), providers=["CPUExecutionProvider"])

        self.assertEqual(bounded.get_inputs()[0].name, baseline.get_inputs()[0].name)
        input_name = baseline.get_inputs()[0].name
        import numpy

        shape = [dim if isinstance(dim, int) else 1 for dim in baseline.get_inputs()[0].shape]
        vec = numpy.resize(numpy.array([5.1, 3.5, 1.4], dtype=numpy.float32), shape).astype(numpy.float32)
        expected = baseline.run(None, {input_name: vec})
        actual = bounded.run(None, {input_name: vec})
        self.assertEqual(len(expected), len(actual))
        for left, right in zip(expected, actual):
            if isinstance(left, (list, tuple)) and left and isinstance(left[0], dict):
                self.assertEqual(len(left), len(right))
                for row_l, row_r in zip(left, right):
                    self.assertEqual(row_l.keys(), row_r.keys())
                    for key in row_l:
                        self.assertAlmostEqual(row_l[key], row_r[key], places=5)
            else:
                numpy.testing.assert_allclose(left, right, rtol=1e-5, atol=1e-6)


class ScanThreadPriorityTests(unittest.TestCase):
    def test_scan_worker_enters_and_restores_background_priority(self):
        app = make_scanner_app()
        observed_inside = []

        def record_priority_state(path):
            observed_inside.append(list(app.kernel32.SetThreadPriority.call_args_list))
            return False

        app.safe_scan_engine.side_effect = record_priority_state
        app.scan_worker(["C:/"])

        self.assertEqual(len(observed_inside), 1)
        calls_inside = observed_inside[0]
        self.assertEqual(len(calls_inside), 1, "only BEGIN should have been called while scanning")
        handle, mode = calls_inside[0].args
        self.assertEqual(handle, 4321)
        self.assertEqual(mode, 0x00010000)

        calls_after = app.kernel32.SetThreadPriority.call_args_list
        self.assertEqual(len(calls_after), 2, "END must be called after scan completes")
        self.assertEqual(calls_after[1].args, (handle, 0x00020000))
        self.assertFalse(app.scan_running)
        self.assertTrue(app.scan_finished)

    def test_end_not_called_when_begin_fails(self):
        app = make_scanner_app()
        app.kernel32.SetThreadPriority.return_value = 0

        app.scan_worker(["C:/"])

        app.kernel32.SetThreadPriority.assert_called_once()
        self.assertTrue(app.scan_finished)

    def test_priority_api_exceptions_are_fail_open_and_still_restore(self):
        app = make_scanner_app()
        # Begin raises: scan must still run and finish without raising.
        app.kernel32.GetCurrentThread.side_effect = OSError("no thread")
        app.scan_worker(["C:/"])
        self.assertTrue(app.scan_finished)
        self.assertFalse(app.scan_running)
        app.kernel32.SetThreadPriority.assert_not_called()

        # End raises: must not escape scan_worker or corrupt summary.
        app2 = make_scanner_app()
        app2.kernel32.SetThreadPriority.side_effect = [1, OSError("end failed")]
        app2.scan_worker(["C:/"])
        self.assertTrue(app2.scan_finished)
        app2.safe_scan_engine.assert_called_once()

    def test_early_stop_still_restores_priority(self):
        app = make_scanner_app()

        def stop_after_first(path):
            app.scan_stop_requested = True
            return False

        app.safe_scan_engine.side_effect = stop_after_first
        app.scan_worker(["C:/"])

        modes = [call.args[1] for call in app.kernel32.SetThreadPriority.call_args_list]
        self.assertEqual(modes, [0x00010000, 0x00020000])
        self.assertFalse(app.scan_stop_requested)

    def test_ast_extracted_scanner_still_runs_scan_worker(self):
        from Tests.source_helpers import extract_class
        from PYAS_Diagnostics import log_exception, observe_future, exception_sequence
        from PYAS_Storage import atomic_write_json

        namespace = dict(
            os=__import__("os"),
            sys=sys,
            ctypes=ctypes,
            json=__import__("json"),
            time=time,
            threading=threading,
            log_exception=log_exception,
            observe_future=observe_future,
            exception_sequence=exception_sequence,
            atomic_write_json=atomic_write_json,
        )
        Extracted = extract_class(
            ROOT, "PYAS_Scanner.py", "ScannerMixin", None, namespace
        )
        app = Extracted()
        app.kernel32 = mock.Mock()
        app.kernel32.GetCurrentThread.return_value = 77
        app.kernel32.SetThreadPriority.return_value = 1
        app.lock_virus = threading.RLock()
        app.lock_file_ops = threading.RLock()
        app.lock_config = threading.RLock()
        app.scan_running = True
        app.scan_stop_requested = False
        app.scan_count = 0
        app.scan_start = time.time()
        app.virus_results = []
        app.ui_queue = queue.Queue()
        app._window = None
        app.write_log = mock.Mock()
        app.yield_files = mock.Mock(return_value=iter([]))
        app._scan_result_messages = mock.Mock(return_value={})

        app.scan_worker([])
        modes = [call.args[1] for call in app.kernel32.SetThreadPriority.call_args_list]
        self.assertEqual(modes, [0x00010000, 0x00020000])

    @unittest.skipUnless(__import__("os").name == "nt", "Windows thread priority API")
    def test_real_windows_thread_priority_roundtrip(self):
        app = ScannerMixin()
        app.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        app.kernel32.GetCurrentThread.restype = ctypes.wintypes.HANDLE
        state = app._begin_background_scan_priority()
        try:
            self.assertIsNotNone(state)
        finally:
            app._end_background_scan_priority(state)


if __name__ == "__main__":
    unittest.main()
