import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from probe_frozen_window_session import (
    ROOT, gui_probe_source, post_thread_messages, probe_source, read_state,
    wait_state, windows_for,
)


def exercise(executable, directory, flags):
    case = directory / str(flags)
    temporary = case / "temp"
    temporary.mkdir(parents=True)
    state_path = case / "state.json"
    environment = dict(os.environ, TEMP=str(temporary), TMP=str(temporary))
    process = subprocess.Popen([str(executable), str(state_path)], env=environment)
    try:
        initial = wait_state(state_path, process)
        if initial["ppid"] != process.pid:
            raise AssertionError("Expected the original onefile parent to remain running")
        pids = {process.pid, initial["pid"]}
        user32, windows = windows_for(pids)
        if any(window["class"] == "PyInstallerOnefileHiddenWindow" for window in windows):
            raise AssertionError("Parent window mitigation was not applied")
        send = user32.SendMessageTimeoutW
        send.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                         wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
        send.restype = ctypes.c_ssize_t
        for window in windows:
            for message, ending in ((0x0011, 0), (0x0016, 1)):
                reply = ctypes.c_size_t()
                ctypes.set_last_error(0)
                if not send(window["hwnd"], message, ending, flags, 3, 3000, ctypes.byref(reply)):
                    raise ctypes.WinError(ctypes.get_last_error())
        delivery = post_thread_messages(pids, flags)
        time.sleep(2.5)
        first = read_state(state_path)
        time.sleep(0.5)
        second = read_state(state_path)
        if process.poll() is not None or second["heartbeat"] <= first["heartbeat"]:
            raise AssertionError("Onefile application did not remain responsive")
        Path(str(state_path) + ".stop").touch()
        process.wait(timeout=10)
        if process.returncode != 0:
            raise AssertionError(f"Normal exit failed: {process.returncode}")
        if list(temporary.glob("_MEI*")):
            raise AssertionError("Normal onefile temporary cleanup failed")
        return {"flags": flags, "parent_pid": process.pid, "application_pid": initial["pid"],
                "survived": True, "normal_exit_code": 0, "temporary_cleanup": True,
                "thread_delivery": delivery}
    finally:
        Path(str(state_path) + ".stop").touch()
        if process.poll() is None:
            try:
                process.wait(timeout=5)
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
    prefix = (
        "from PYAS_Bootstrap import neutralize_onefile_parent\n"
        "_guard = neutralize_onefile_parent()\n"
        "if _guard['status'] != 'closed':\n"
        "    raise RuntimeError(str(_guard))\n"
    )
    source = directory / "probe.py"
    source.write_text(prefix + (gui_probe_source() if arguments.gui else probe_source()),
                      encoding="utf-8")
    command = [sys.executable, "-m", "PyInstaller", "--noconfirm", "-F", "-w",
               "--name", "PYASOnefileParentGuardProbe", "--paths", str(ROOT),
               "--distpath", str(directory / "dist"), "--workpath", str(directory / "build"),
               "--specpath", str(directory), str(source)]
    if arguments.gui:
        command[3:3] = ["--collect-data", "webview",
                        "--hidden-import", "webview.platforms.winforms",
                        "--hidden-import", "webview.platforms.edgechromium",
                        "--hidden-import", "pystray._win32", "--hidden-import", "clr_loader.netfx"]
    build = subprocess.run(command, capture_output=True, text=True, timeout=180)
    (directory / "build.log").write_text(build.stdout + build.stderr, encoding="utf-8")
    if build.returncode:
        raise RuntimeError(build.stderr[-4000:])
    executable = directory / "dist" / "PYASOnefileParentGuardProbe.exe"
    results = []
    for flags in (1, 0, 0x80000000, 0x40000000):
        result = exercise(executable, directory, flags)
        results.append(result)
        print(json.dumps(result), flush=True)
    (directory / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
