import ctypes
import ctypes.wintypes as wt
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import threading
import time
import types

stage = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(stage / "tests"))
mode = sys.argv[1] if len(sys.argv) > 1 else "guarded"
if mode not in ("guarded", "baseline"):
    raise SystemExit("Usage: probe_window_session_guard.py [guarded|baseline]")
guarded = mode == "guarded"
test_module = runpy.run_path(str(stage / "tests" / "test_window_session_guard.py"))
Hook = test_module["WindowHook"]
import webview

ready = threading.Event()
closed = threading.Event()
done = threading.Event()
api = types.SimpleNamespace(closing=False, hide_window=lambda: None)
window = webview.create_window("PYAS isolated webview guard test", html="<p>Isolated test</p>",
                               hidden=True, js_api=None)
hook = Hook(window.title, api)
results = {"guarded": guarded, "errors": []}

def bind():
    try:
        if guarded:
            hook.bind_window(window)
        results["hwnd"] = window.native.Handle.ToInt64()
        ready.set()
    except Exception as exc:
        results["errors"].append(repr(exc))
        ready.set()

window.events.before_show += bind
window.events.closed += lambda: closed.set()

def exercise():
    try:
        if not ready.wait(12):
            raise RuntimeError("before_show timeout")
        if results["errors"]:
            return
        time.sleep(0.5)
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        enumproc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
        user32.EnumWindows.argtypes = [enumproc, wt.LPARAM]
        user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
        send = user32.SendMessageTimeoutW
        send.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM, wt.UINT, wt.UINT,
                         ctypes.POINTER(ctypes.c_size_t)]
        send.restype = ctypes.c_ssize_t
        windows = []

        def collect(hwnd, arg):
            pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value == os.getpid():
                windows.append(hwnd)
            return True

        user32.EnumWindows(enumproc(collect), 0)
        results["window_count"] = len(windows)
        main_result = ctypes.c_size_t()
        send(results["hwnd"], 0x0011, 0, 1, 2, 1000, ctypes.byref(main_result))
        results["query_result"] = main_result.value
        for flags in (1, 0, 0x80000000, 0x40000000):
            for hwnd in windows:
                reply = ctypes.c_size_t()
                send(hwnd, 0x0011, 0, flags, 2, 1000, ctypes.byref(reply))
                send(hwnd, 0x0016, 1, flags, 2, 1000, ctypes.byref(reply))
        user32.PostThreadMessageW.argtypes = [wt.DWORD, wt.UINT, wt.WPARAM, wt.LPARAM]
        class ThreadEntry(ctypes.Structure):
            _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                        ("tid", wt.DWORD), ("pid", wt.DWORD),
                        ("base", wt.LONG), ("delta", wt.LONG), ("flags", wt.DWORD)]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
        kernel32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(ThreadEntry)]
        kernel32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(ThreadEntry)]
        kernel32.CloseHandle.argtypes = [wt.HANDLE]
        snapshot = kernel32.CreateToolhelp32Snapshot(4, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        thread_count = 0
        try:
            entry = ThreadEntry()
            entry.dwSize = ctypes.sizeof(entry)
            more = kernel32.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.pid == os.getpid():
                    thread_count += 1
                    for msg in (0x0011, 0x0016):
                        user32.PostThreadMessageW(entry.tid, msg, 1, 1)
                more = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snapshot)
        results["thread_count"] = thread_count
        time.sleep(0.8)
        results["survived"] = not closed.is_set()
        if guarded and results["survived"]:
            from System import Action
            from System.Reflection import BindingFlags

            def recreate():
                method = window.native.GetType().GetMethod(
                    "RecreateHandle", BindingFlags.Instance | BindingFlags.NonPublic
                )
                method.Invoke(window.native, None)

            window.native.Invoke(Action(recreate))
            recreated = window.native.Handle.ToInt64()
            results["recreated_hwnd"] = recreated
            reply = ctypes.c_size_t()
            if not send(recreated, 0x0011, 0, 0, 2, 1000, ctypes.byref(reply)):
                raise RuntimeError("Recreated handle query failed")
            results["recreated_query_result"] = reply.value
            send(recreated, 0x0016, 1, 0, 2, 1000, ctypes.byref(reply))
            time.sleep(0.3)
            results["survived_recreation"] = not closed.is_set()
    except Exception as exc:
        results["errors"].append(repr(exc))
    finally:
        done.set()
        api.closing = True
        if not closed.is_set():
            window.destroy()

threading.Thread(target=exercise, daemon=True).start()
with tempfile.TemporaryDirectory(prefix="pyas-window-test-", ignore_cleanup_errors=True) as profile:
    webview.start(gui="edgechromium", private_mode=True, storage_path=profile)
done.wait(3)
results.setdefault("survived", False)
print(json.dumps(results), flush=True)
if results["errors"]:
    raise SystemExit(1)
if guarded and not (results["survived"] and results.get("survived_recreation")):
    raise SystemExit(1)
if not guarded and results["survived"]:
    raise SystemExit(1)
