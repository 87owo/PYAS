import argparse
import ast
import ctypes
from ctypes import wintypes
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]


def probe_source():
    tree = ast.parse((ROOT / "PYAS.py").read_text(encoding="utf-8-sig"))
    selected = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and all(
            isinstance(target, ast.Name)
            and target.id.startswith(("PYAS_", "WM_", "SMTO_", "MSGFLT_"))
            for target in node.targets
        ):
            selected.append(node)
        elif isinstance(node, ast.ClassDef) and node.name == "WindowHook":
            selected.append(node)
    definitions = ast.unparse(ast.Module(body=selected, type_ignores=[]))
    return '''import ctypes
import ctypes.wintypes
import json
import os
from pathlib import Path
import sys
import threading
import time
import types

RECT = ctypes.wintypes.RECT
def log_exception(*args, **kwargs):
    pass

''' + definitions + '''

state = Path(sys.argv[1])
stop = Path(str(state) + ".stop")
title = "PYAS isolated frozen guard " + str(os.getpid())
api = types.SimpleNamespace(closing=False, hide_window=lambda: None)
hook = WindowHook(title, api)
user32 = ctypes.WinDLL("user32", use_last_error=True)
create = user32.CreateWindowExW
create.argtypes = [ctypes.wintypes.DWORD, ctypes.c_wchar_p, ctypes.c_wchar_p,
                  ctypes.wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                  ctypes.c_int, ctypes.wintypes.HWND, ctypes.wintypes.HMENU,
                  ctypes.wintypes.HINSTANCE, ctypes.c_void_p]
create.restype = ctypes.wintypes.HWND
user32.PeekMessageW.argtypes = [ctypes.POINTER(ctypes.wintypes.MSG),
                                ctypes.wintypes.HWND, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(ctypes.wintypes.MSG)]
user32.DispatchMessageW.restype = ctypes.c_ssize_t
user32.DestroyWindow.argtypes = [ctypes.wintypes.HWND]
hwnd = create(0, "STATIC", title, 0, 0, 0, 1, 1, None, None, None, None)
if not hwnd:
    raise ctypes.WinError(ctypes.get_last_error())
hook.hook()
message = ctypes.wintypes.MSG()
deadline = time.monotonic() + 45
counter = 0
while not stop.exists() and time.monotonic() < deadline:
    while user32.PeekMessageW(ctypes.byref(message), None, 0, 0, 1):
        user32.DispatchMessageW(ctypes.byref(message))
    counter += 1
    temporary = Path(str(state) + ".tmp")
    temporary.write_text(json.dumps({"pid": os.getpid(), "ppid": os.getppid(),
                                     "hwnd": hwnd, "heartbeat": counter}), encoding="utf-8")
    os.replace(temporary, state)
    time.sleep(0.05)
api.closing = True
user32.DestroyWindow(hwnd)
'''


def gui_probe_source():
    definitions = probe_source().split("state = Path(sys.argv[1])", 1)[0]
    return definitions + '''state = Path(sys.argv[1])
sys.stdout = sys.stderr = open(str(state) + ".log", "w", encoding="utf-8", buffering=1)
import logging
logging.basicConfig(level=logging.DEBUG, stream=sys.stderr)
import webview
import pystray
from PIL import Image

stop = Path(str(state) + ".stop")
ready = threading.Event()
loaded = threading.Event()
closed = threading.Event()
api = types.SimpleNamespace(closing=False, hide_window=lambda: None)
window = webview.create_window("PYAS isolated frozen GUI " + str(os.getpid()),
                               html="<p>Isolated window guard regression</p>", hidden=True)
hook = WindowHook(window.title, api)
tray = pystray.Icon("PYASFrozenProbe", Image.new("RGBA", (16, 16), "blue"))
tray.run_detached(setup=lambda icon: None)

def bind():
    print("Binding native GUI handle", flush=True)
    hook.bind_window(window)
    ready.set()

window.events.before_show += bind
window.events.loaded += lambda: loaded.set()
window.events.closed += lambda: closed.set()

def publish():
    try:
        if not ready.wait(15):
            logging.error("Native GUI handle was not bound")
            return
        if not loaded.wait(15):
            logging.error("WebView2 document was not loaded")
            return
        time.sleep(0.7)
        counter = 0
        deadline = time.monotonic() + 45
        while not stop.exists() and not closed.is_set() and time.monotonic() < deadline:
            if window.evaluate_js("1 + 1") != 2:
                raise RuntimeError("WebView2 no longer responds")
            counter += 1
            temporary = Path(str(state) + ".tmp")
            temporary.write_text(json.dumps({"pid": os.getpid(), "ppid": os.getppid(),
                                             "hwnd": window.native.Handle.ToInt64(),
                                             "heartbeat": counter}), encoding="utf-8")
            os.replace(temporary, state)
            time.sleep(0.05)
    finally:
        api.closing = True
        if not closed.is_set():
            window.destroy()
        tray.stop()

threading.Thread(target=publish, daemon=True).start()
print("Starting isolated WebView2", flush=True)
webview.start(gui="edgechromium", private_mode=False,
              storage_path=str(state.parent / (state.stem + "-webview")))
tray.stop()
'''


def read_state(path):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80000000, 7, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    with os.fdopen(descriptor, encoding="utf-8") as stream:
        return json.load(stream)


def wait_state(path, process, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return read_state(path)
        if process.poll() is not None:
            raise RuntimeError(f"Frozen probe exited during startup: {process.returncode}")
        time.sleep(0.05)
    raise TimeoutError("Frozen probe did not publish its PID")


def windows_for(pids):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetClassNameW.argtypes = [wintypes.HWND, ctypes.c_wchar_p, ctypes.c_int]
    windows = []

    def collect(hwnd, unused):
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in pids:
            classname = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, classname, 256)
            windows.append({"hwnd": hwnd, "pid": pid.value, "class": classname.value})
        return True

    user32.EnumWindows(callback_type(collect), 0)
    return user32, windows


def post_thread_messages(pids, flags):
    class ThreadEntry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD),
                    ("tid", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("base", wintypes.LONG), ("delta", wintypes.LONG),
                    ("flags", wintypes.DWORD)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry)]
    kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT,
                                         wintypes.WPARAM, wintypes.LPARAM]
    snapshot = kernel32.CreateToolhelp32Snapshot(4, 0)
    if snapshot == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    counts = {"threads": 0, "messages_queued": 0, "failures": []}
    try:
        entry = ThreadEntry()
        entry.size = ctypes.sizeof(entry)
        more = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while more:
            if entry.pid in pids:
                counts["threads"] += 1
                for message, ending in ((0x0011, 0), (0x0016, 1)):
                    ctypes.set_last_error(0)
                    if user32.PostThreadMessageW(entry.tid, message, ending, flags):
                        counts["messages_queued"] += 1
                    else:
                        counts["failures"].append({"tid": entry.tid, "message": message,
                                                   "error": ctypes.get_last_error()})
            more = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    if not counts["messages_queued"]:
        raise AssertionError(f"No thread messages were queued: {counts}")
    if any(failure["error"] != 1444 for failure in counts["failures"]):
        raise AssertionError(f"Unexpected thread message failure: {counts}")
    return counts


def exercise(executable, directory, onefile, flags):
    state_path = directory / (executable.stem + "-" + str(flags) + ".json")
    if state_path.exists():
        raise RuntimeError("Use a fresh build-root for each frozen regression run")
    process = subprocess.Popen([str(executable), str(state_path)])
    child_handle = None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    try:
        state = wait_state(state_path, process)
        child_handle = kernel32.OpenProcess(0x00101000, False, state["pid"])
        if not child_handle:
            raise ctypes.WinError(ctypes.get_last_error())
        pids = {process.pid, state["pid"]}
        user32, windows = windows_for(pids)
        parents = [window for window in windows
                   if window["class"] == "PyInstallerOnefileHiddenWindow"]
        if onefile and not parents:
            raise AssertionError("Onefile baseline has no bootloader hidden window")
        if not onefile and (parents or process.pid != state["pid"]):
            raise AssertionError("Onedir unexpectedly created a onefile parent")
        send = user32.SendMessageTimeoutW
        send.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                         wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
        send.restype = ctypes.c_ssize_t
        deliveries = []

        def deliver(window, message, ending):
            reply = ctypes.c_size_t()
            ctypes.set_last_error(0)
            ok = send(window["hwnd"], message, ending, flags, 3, 3000, ctypes.byref(reply))
            error = ctypes.get_last_error()
            deliveries.append({"pid": window["pid"], "class": window["class"],
                               "message": message, "ending": ending, "delivered": bool(ok),
                               "error": error})
            if not ok:
                raise RuntimeError(f"Message delivery blocked or timed out: {deliveries[-1]}")

        for window in windows:
            deliver(window, 0x0016, 0)
        time.sleep(0.2)
        control = wait_state(state_path, process)
        if process.poll() is not None or control["heartbeat"] <= state["heartbeat"]:
            raise AssertionError("wParam=0 legitimate control stopped the probe")
        targets = parents if onefile else windows
        for window in targets:
            deliver(window, 0x0011, 0)
            deliver(window, 0x0016, 1)
        thread_delivery = post_thread_messages(pids, flags) if not onefile else None
        time.sleep(2.5)
        latest = read_state(state_path)
        time.sleep(0.5)
        subsequent = read_state(state_path)
        child_alive = kernel32.WaitForSingleObject(child_handle, 0) == 0x102
        alive = child_alive and subsequent["heartbeat"] > latest["heartbeat"]
        child_exit = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(child_handle, ctypes.byref(child_exit)):
            raise ctypes.WinError(ctypes.get_last_error())
        if alive == onefile:
            raise AssertionError(f"Unexpected survival={alive}, onefile={onefile}; {deliveries}")
        result = {"mode": "onefile" if onefile else "onedir", "flags": flags,
                  "launcher_pid": process.pid, "application_pid": state["pid"],
                  "windows": windows, "thread_delivery": thread_delivery,
                  "survived": alive, "child_exit_code": child_exit.value}
        Path(str(state_path) + ".stop").touch()
        if onefile and not child_alive and process.poll() is None:
            process.kill()
        process.wait(timeout=8)
        if not onefile and process.returncode != 0:
            raise AssertionError(f"Controlled exit failed: {process.returncode}")
        return result
    finally:
        if child_handle:
            kernel32.CloseHandle(child_handle)
        Path(str(state_path) + ".stop").touch()
        if process.poll() is None:
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--gui", action="store_true")
    arguments = parser.parse_args()
    directory = arguments.build_root.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / "frozen_probe.py"
    source.write_text(gui_probe_source() if arguments.gui else probe_source(), encoding="utf-8")
    executables = {}
    for mode in ("onefile", "onedir"):
        name = "PYASSessionProbe_" + mode
        command = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--windowed",
                   "--" + mode, "--name", name, "--distpath", str(directory / "dist"),
                   "--workpath", str(directory / "build"), "--specpath", str(directory),
                   str(source)]
        if arguments.gui:
            command[3:3] = ["--collect-data", "webview",
                            "--hidden-import", "webview.platforms.winforms",
                            "--hidden-import", "webview.platforms.edgechromium",
                            "--hidden-import", "pystray._win32",
                            "--hidden-import", "clr_loader.netfx"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=180)
        (directory / (mode + "-build.log")).write_text(result.stdout + result.stderr,
                                                       encoding="utf-8")
        if result.returncode:
            raise RuntimeError(result.stderr[-4000:])
        executable = directory / "dist" / (name + ".exe")
        executables[mode] = executable if mode == "onefile" else directory / "dist" / name / (name + ".exe")
    sys.path.insert(0, str(ROOT))
    from build_windows import verify_onedir_executable

    verify_onedir_executable(executables["onedir"])
    try:
        verify_onedir_executable(executables["onefile"])
    except RuntimeError as error:
        if "Unsafe onefile build" not in str(error):
            raise
    else:
        raise AssertionError("The release verifier accepted a onefile executable")
    results = []
    for mode, flags_list in (("onefile", (1, 0)), ("onedir", (1, 0, 0x80000000, 0x40000000))):
        for flags in flags_list:
            result = exercise(executables[mode], directory, mode == "onefile", flags)
            results.append(result)
            print(json.dumps(result), flush=True)
    (directory / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
