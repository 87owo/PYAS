import ast
import json
import threading
import unittest
from pathlib import Path
from unittest import mock

import PYAS
import pystray as real_pystray


ROOT = Path(__file__).resolve().parents[1]


def make_app(config=None):
    app = object.__new__(PYAS.WindowAPI)
    cfg = {"game_mode_switch": False, "game_auto_switch": False, "language": "english_switch"}
    if config:
        cfg.update(config)
    app.pyas_config = dict(cfg)
    app.pyas_default = dict(cfg)
    for name in ("lock_update", "lock_config", "lock_file_ops", "lock_proc", "lock_logs"):
        setattr(app, name, threading.RLock())
    app._window = None
    app.tray_icon = mock.Mock()
    app.write_log = mock.Mock()
    app.save_config = mock.Mock(return_value=True)
    app.autostart_mode = "task"
    app.path_rules = ""
    app.closing = False
    app.cloud_cancel_event = threading.Event()
    return app


class GameModeConfigTests(unittest.TestCase):
    def test_defaults_in_runtime_and_update_config_boolean_validation(self):
        runtime_source = (ROOT / "PYAS_Runtime.py").read_text(encoding="utf-8-sig")
        tree = ast.parse(runtime_source)
        defaults = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Attribute) and t.attr == "pyas_default" for t in node.targets
            ):
                defaults = node.value
        self.assertIsNotNone(defaults)
        for key in ("game_mode_switch", "game_auto_switch"):
            value = next(
                v for k, v in zip(defaults.keys, defaults.values)
                if isinstance(k, ast.Constant) and k.value == key
            )
            self.assertIs(ast.literal_eval(value), False)

        app = make_app()
        for key in ("game_mode_switch", "game_auto_switch"):
            self.assertIsNone(app.update_config(key, "true"))
            self.assertIsNone(app.update_config(key, 1))
            self.assertIsNone(app.update_config(key, None))
            self.assertIs(app.pyas_config[key], False)
        self.assertEqual(app.save_config.call_count, 0)

        with mock.patch.object(app, "_apply_game_mode_switches", return_value=True):
            self.assertIs(app.update_config("game_mode_switch", True), True)
            self.assertIs(app.pyas_config["game_mode_switch"], True)
            self.assertIs(app.update_config("game_auto_switch", True), True)
            self.assertIs(app.pyas_config["game_auto_switch"], True)
        self.assertEqual(app.save_config.call_count, 2)

    def test_save_failure_rolls_back_config_and_runtime_state(self):
        app = make_app({"game_mode_switch": False})
        app.save_config.return_value = False
        self.assertIs(app.update_config("game_mode_switch", True), False)
        self.assertIs(app.pyas_config["game_mode_switch"], False)
        self.assertFalse(getattr(app, "_game_mode_active", False))
        if app._game_mode_monitor_thread_obj is not None:
            app._game_mode_monitor_thread_obj.join(timeout=2.0)
            self.assertFalse(app._game_mode_monitor_thread_obj.is_alive())


class GameModeBehaviorTests(unittest.TestCase):
    def test_manual_mode_defers_block_notifications_and_summarizes_once_on_exit(self):
        app = make_app({"game_mode_switch": True})
        self.assertTrue(app._evaluate_game_mode())

        app.trigger_block_notification("Process Block", r"C:\evil.exe", "", 0)
        app.trigger_block_notification("File Block", r"C:\a.dll", "", 0)
        self.assertEqual(app.tray_icon.notify.call_count, 0)

        # User-initiated feedback is never swallowed.
        app.show_notification("Memory Boost", "Freed 3")
        self.assertEqual(app.tray_icon.notify.call_count, 1)

        app.pyas_config["game_mode_switch"] = False
        self.assertFalse(app._evaluate_game_mode())
        self.assertEqual(app.tray_icon.notify.call_count, 2)
        summary_args = app.tray_icon.notify.call_args.args
        self.assertIn("2", summary_args[0])

        # Repeated evaluations after leaving game mode do not resend.
        self.assertFalse(app._evaluate_game_mode())
        self.assertEqual(app.tray_icon.notify.call_count, 2)

    def test_no_deferred_notifications_means_no_exit_popup(self):
        app = make_app({"game_mode_switch": True})
        app._evaluate_game_mode()
        app.pyas_config["game_mode_switch"] = False
        app._evaluate_game_mode()
        app.tray_icon.notify.assert_not_called()

    def test_auto_mode_tracks_d3d_fullscreen_only(self):
        app = make_app({"game_auto_switch": True})
        with mock.patch.object(app, "_is_d3d_fullscreen", return_value=True) as query:
            self.assertTrue(app._evaluate_game_mode())
            query.assert_called()

        app.trigger_block_notification("Driver Block", r"C:\drv.sys", "", 0)
        app.tray_icon.notify.assert_not_called()

        with mock.patch.object(app, "_is_d3d_fullscreen", return_value=False):
            self.assertFalse(app._evaluate_game_mode())
        self.assertEqual(app.tray_icon.notify.call_count, 1)

    def test_manual_override_does_not_query_fullscreen_when_auto_disabled(self):
        app = make_app({"game_mode_switch": True, "game_auto_switch": False})
        with mock.patch.object(app, "_is_d3d_fullscreen", side_effect=OSError("no shell")) as query:
            self.assertTrue(app._evaluate_game_mode())
            query.assert_not_called()

    def test_closing_does_not_emit_summary_popup(self):
        app = make_app({"game_mode_switch": True})
        app._evaluate_game_mode()
        app.trigger_block_notification("Process Block", "x.exe", "", 0)
        app.closing = True
        app.pyas_config["game_mode_switch"] = False
        self.assertFalse(app._evaluate_game_mode())
        app.tray_icon.notify.assert_not_called()

    def test_deferral_fails_open_when_state_access_raises(self):
        app = make_app({"game_mode_switch": True})
        app.lock_config = mock.Mock()
        app.lock_config.__enter__ = mock.Mock(side_effect=RuntimeError("broken lock"))
        app.lock_config.__exit__ = mock.Mock(return_value=False)
        self.assertFalse(app._game_mode_notification_muted())

        app2 = make_app({"game_mode_switch": True})
        app2._game_mode_active = True
        app2._game_mode_muted_count = "corrupted"
        app2.trigger_block_notification("Process Block", "a.exe", "", 0)
        app2.tray_icon.notify.assert_called_once()

    def test_is_d3d_fullscreen_handles_quns_values_and_api_errors(self):
        import ctypes

        app = make_app()

        def fake_shell(state_value, hr=0):
            fake_dll = mock.Mock()

            def query(ptr):
                ptr._obj.value = state_value
                return hr

            fake_dll.SHQueryUserNotificationState = mock.Mock(side_effect=query)
            return fake_dll

        for value, expected in ((3, True), (4, False), (5, False), (1, False)):
            with mock.patch("ctypes.WinDLL", return_value=fake_shell(value, 0)):
                app._game_mode_shell32 = None
                self.assertIs(app._is_d3d_fullscreen(), expected, f"QUNS={value}")

        with mock.patch("ctypes.WinDLL", return_value=fake_shell(3, -2147024809)):
            app._game_mode_shell32 = None
            self.assertFalse(app._is_d3d_fullscreen())

        with mock.patch("ctypes.WinDLL", side_effect=OSError("missing shell32")):
            app._game_mode_shell32 = None
            self.assertFalse(app._is_d3d_fullscreen())

    def test_monitor_thread_stops_when_switches_disabled(self):
        app = make_app({"game_mode_switch": False, "game_auto_switch": False})
        app._game_mode_monitor_thread_obj = None
        thread = app._ensure_game_mode_monitor()
        self.assertIsNotNone(thread)
        thread.join(timeout=3.0)
        self.assertFalse(thread.is_alive())

    def test_concurrent_exit_summary_sent_at_most_once(self):
        app = make_app({"game_mode_switch": True})
        app._evaluate_game_mode()
        for _ in range(10):
            app.trigger_block_notification("Process Block", "a.exe", "", 0)

        def leave():
            app.pyas_config["game_mode_switch"] = False

        with mock.patch.object(app, "show_notification") as notify_mock:
            threads = []
            leave()
            for _ in range(8):
                t = threading.Thread(target=app._evaluate_game_mode)
                t.start()
                threads.append(t)
            for t in threads:
                t.join(timeout=2.0)
            self.assertEqual(notify_mock.call_count, 1)


class GameModeIntegrationTests(unittest.TestCase):
    def test_tray_menu_has_game_mode_toggle_and_lambdas_do_not_touch_self_at_build(self):
        from Tests.source_helpers import extract_class

        factory = mock.Mock()
        Main = extract_class(
            ROOT, "PYAS.py", "_MainMixin", {"show_tray"},
            dict(pystray=mock.Mock(), RetryingTrayIcon=factory)
        )
        instance = Main()
        instance.lock_config = threading.RLock()
        instance.tray_icon = None
        instance.closing = False
        instance.get_app_icon = mock.Mock()
        instance.restore_from_tray = mock.Mock()
        instance.optimize_memory = mock.Mock()
        instance.tray_check_update = mock.Mock()
        instance.close = mock.Mock()
        instance.show_tray()  # Must not raise AttributeError for missing methods

        # Real MenuItem signature accepts checked keyword
        sig_params = inspect_signature()
        self.assertIn("checked", sig_params)

        # Functional tray toggle through real pystray MenuItem objects
        app = make_app({"game_mode_switch": False})
        captured = {}

        class FakeTrayIcon:
            def __init__(self, name, icon, title, menu, icon_loader=None):
                captured["menu"] = menu
                self.menu = menu

            def run_detached(self):
                pass

            def update_menu(self):
                pass

        app.tray_icon = None
        app.get_app_icon = mock.Mock(return_value=None)
        app.get_tray_text = mock.Mock(side_effect=lambda k: k)
        with mock.patch("PYAS.RetryingTrayIcon", FakeTrayIcon):
            app.show_tray()

        items = list(captured["menu"])
        game_item = next(item for item in items if item.text == "game_mode")
        self.assertFalse(game_item.checked)
        game_item(None)
        self.assertIs(app.pyas_config["game_mode_switch"], True)
        self.assertTrue(game_item.checked)
        app.tray_icon.stop = mock.Mock()

    def test_tray_text_and_frontend_i18n_cover_all_12_languages(self):
        app = make_app()
        languages = (
            "traditional_switch", "simplified_switch", "english_switch", "japanese_switch",
            "korean_switch", "french_switch", "spanish_switch", "hindi_switch",
            "arabic_switch", "russian_switch", "slovenian_switch", "german_switch",
        )
        for lang in languages:
            app.pyas_config["language"] = lang
            self.assertTrue(app.get_tray_text("game_mode"), lang)

        i18n_text = (ROOT / "Interface/static/js/i18n.js").read_text(encoding="utf-8-sig")
        self.assertIsNotNone(i18n_text)
        # Use node-free check: verify every language block has all four keys with non-empty values.
        import re
        for lang in languages:
            block_match = re.search(r'"' + lang + r'"\s*:\s*\{(.*?)\n\s*\},', i18n_text, re.S)
            self.assertIsNotNone(block_match, lang)
            block = block_match.group(1)
            for key in ("mode_game", "mode_game_desc", "mode_game_auto", "mode_game_auto_desc"):
                m = re.search(r'"' + key + r'"\s*:\s*"([^"]+)"', block)
                self.assertIsNotNone(m, f"{lang}:{key}")
                self.assertTrue(m.group(1).strip())

    def test_switchmap_and_html_toggle_order_stay_aligned(self):
        import re
        js = (ROOT / "Interface/static/js/main.js").read_text(encoding="utf-8-sig")
        ps = re.search(r"const protectionSwitches = (\[.*?\]);", js)
        sm = re.search(r"const switchMap = (\[.*?\]);", js)
        self.assertIsNotNone(ps)
        self.assertIsNotNone(sm)
        self.assertIn("...protectionSwitches", sm.group(1))
        protection_keys = json.loads(ps.group(1).replace("'", '"'))
        switch_map = protection_keys + re.findall(r'"([a-z_]+)"', sm.group(1))
        expected_head = [
            "process_switch", "suspend_switch", "load_switch", "document_switch",
            "system_switch", "network_switch", "driver_switch", "sensitive_switch",
            "extension_switch", "cloud_switch", "suffix_switch", "autostart_switch",
            "context_switch",
        ]
        self.assertEqual(switch_map[:13], expected_head)
        self.assertEqual(switch_map[13:], ["game_mode_switch", "game_auto_switch"])

        html = (ROOT / "Interface/templates/index.html").read_text(encoding="utf-8-sig")
        toggles = re.findall(r'<label class="toggle-switch">.*?</label>', html, re.S)
        self.assertEqual(len(toggles), len(switch_map))
        for idx, key in enumerate(switch_map):
            # Existing items use position; our new items also declare data-config-key explicitly.
            if idx >= 13:
                self.assertIn(f'data-config-key="{key}"', toggles[idx])
        self.assertEqual(
            toggles[13].count('data-config-key="game_mode_switch"'), 1
        )
        self.assertEqual(
            toggles[14].count('data-config-key="game_auto_switch"'), 1
        )


def inspect_signature():
    import inspect
    return inspect.signature(real_pystray.MenuItem.__init__).parameters


if __name__ == "__main__":
    unittest.main()
