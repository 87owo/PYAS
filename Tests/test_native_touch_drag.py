from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from PYAS_WindowDrag import enable_native_drag


class Signal:
    def __init__(self):
        self.handlers=[]
    def __iadd__(self,handler):
        self.handlers.append(handler)
        return self
    def emit(self,sender,event):
        for handler in self.handlers:
            handler(sender,event)


class NativeDragTests(unittest.TestCase):
    def setUp(self):
        self.signal=Signal()
        self.control=types.SimpleNamespace(CoreWebView2=None,CoreWebView2InitializationCompleted=self.signal)
        self.window=types.SimpleNamespace(native=types.SimpleNamespace(webview=self.control))

    def test_first_initialization_enables_native_regions_before_navigation(self):
        enable_native_drag(self.window)
        settings=types.SimpleNamespace(IsNonClientRegionSupportEnabled=False)
        self.control.CoreWebView2=types.SimpleNamespace(Settings=settings)
        self.signal.emit(self.control,types.SimpleNamespace(IsSuccess=True))
        self.assertTrue(settings.IsNonClientRegionSupportEnabled)

    def test_already_initialized_webview_is_configured(self):
        settings=types.SimpleNamespace(IsNonClientRegionSupportEnabled=False)
        self.control.CoreWebView2=types.SimpleNamespace(Settings=settings)
        enable_native_drag(self.window)
        self.assertTrue(settings.IsNonClientRegionSupportEnabled)
        self.assertEqual(self.signal.handlers,[])

    def test_failed_initialization_does_not_access_missing_core(self):
        enable_native_drag(self.window)
        self.signal.emit(self.control,types.SimpleNamespace(IsSuccess=False))
        self.assertIsNone(self.control.CoreWebView2)

    def test_unsupported_runtime_is_logged_without_crashing_window_setup(self):
        class Unsupported:
            __slots__=()
        self.control.CoreWebView2=types.SimpleNamespace(Settings=Unsupported())
        with self.assertLogs('PYAS.UI',level='ERROR') as logs:
            enable_native_drag(self.window)
        self.assertIn('Could not enable',logs.output[0])


if __name__=='__main__':
    unittest.main()
