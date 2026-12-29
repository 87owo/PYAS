import json
import unittest
from pathlib import Path
from unittest import mock

from source_helpers import extract_class

ROOT = Path(__file__).resolve().parents[1]


def make_app():
    log_exception = mock.Mock()
    namespace = {
        "json": json,
        "log_exception": log_exception,
        "PYAS_WINDOW_TITLE": "PYAS",
    }
    cls = extract_class(
        ROOT,
        "PYAS.py",
        "_MainMixin",
        {"restore_from_tray", "hide_window", "_notify_window_visibility"},
        namespace,
    )
    app = object.__new__(cls)
    app._window = mock.Mock()
    app.user32 = mock.Mock()
    app.user32.FindWindowW.return_value = 0
    return app, namespace


class WindowVisibilityNotifyTests(unittest.TestCase):
    def test_hide_window_hides_first_then_notifies_js(self):
        app, _ = make_app()
        app.hide_window()
        names = [name for name, *_ in app._window.mock_calls]
        self.assertEqual(names[:2], ["hide", "evaluate_js"])
        script = app._window.evaluate_js.call_args.args[0]
        self.assertIn("window.pyasWindowHidden(true)", script)

    def test_restore_from_tray_shows_first_then_notifies_js(self):
        app, _ = make_app()
        app.restore_from_tray()
        names = [name for name, *_ in app._window.mock_calls]
        self.assertEqual(names[:3], ["restore", "show", "evaluate_js"])
        script = app._window.evaluate_js.call_args.args[0]
        self.assertIn("window.pyasWindowHidden(false)", script)

    def test_notify_failure_does_not_break_hide_or_restore(self):
        app, namespace = make_app()
        app._window.evaluate_js.side_effect = RuntimeError("webview unavailable")
        app.hide_window()
        app.restore_from_tray()
        self.assertEqual(namespace["log_exception"].call_count, 2)

    def test_no_window_is_a_no_op(self):
        app, _ = make_app()
        app._window = None
        app.hide_window()
        app.restore_from_tray()
        self.assertIsNone(app._window)


if __name__ == "__main__":
    unittest.main()