import ctypes
import json
from pathlib import Path
import sys
import time
from unittest import mock

from PIL import Image


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from PYAS_Tray import RetryingTrayIcon, win32


def main():
    original = win32.Shell_NotifyIcon
    calls = []
    additions = 0

    def notify(code, data):
        nonlocal additions
        calls.append((code, int(data.hWnd or 0), int(data.hID)))
        if code == win32.NIM_ADD:
            additions += 1
        if code in (win32.NIM_ADD, win32.NIM_MODIFY) and additions <= 2:
            return False
        return original(code, data)

    icon = RetryingTrayIcon("PYAS isolated tray retry", Image.new("RGBA", (32, 32), "blue"),
                            "PYAS isolated tray recovery test")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.IsWindow.argtypes = [ctypes.c_void_p]
    with mock.patch.object(win32, "Shell_NotifyIcon", side_effect=notify):
        try:
            icon.run_detached()
            if not icon._registered.wait(12):
                raise AssertionError("Tray retry did not recover after injected failures")
            hwnd = icon._hwnd
            setup = icon._setup_thread
            for unused in range(5):
                icon.run_detached()
                icon._on_taskbarcreated(0, 0)
                if not icon._registered.wait(5):
                    raise AssertionError("Tray refresh did not recover")
                if icon._hwnd != hwnd or icon._setup_thread is not setup:
                    raise AssertionError("Tray retry created another window or worker")
            identities = {(hwnd, identifier) for code, hwnd, identifier in calls
                          if code in (win32.NIM_ADD, win32.NIM_MODIFY)}
            if len(identities) != 1:
                raise AssertionError(f"Multiple notification identities: {identities}")
            icon.stop()
            icon._thread.join(3)
            if setup.is_alive() or icon._thread.is_alive() or user32.IsWindow(hwnd):
                raise AssertionError("Tray thread or native window remained after stop")
            before = additions
            icon._on_taskbarcreated(0, 0)
            time.sleep(0.1)
            if additions != before:
                raise AssertionError("Tray was registered again after stop")
            print(json.dumps({"recovered_after_initial_failures": True,
                              "refresh_events": 5, "notification_identities": len(identities),
                              "worker_stopped": True, "native_window_destroyed": True,
                              "recreated_after_stop": False}))
        finally:
            icon.stop()
            thread = getattr(icon, "_thread", None)
            if thread is not None:
                thread.join(3)


if __name__ == "__main__":
    main()
