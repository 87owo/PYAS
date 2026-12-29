import os
import threading
import time

from PYAS_Diagnostics import log_exception


class GameMode:
    def __init__(self, app):
        self.app = app
        self.changed = threading.Event()
        self.files = frozenset()
        self.folders = ()
        self.names = frozenset()
        self.app._game_pids = frozenset()

    def configure(self):
        app = self.app
        with app.lock_config:
            entries = app.pyas_config.get("game_list", [])
            self.files = frozenset(os.path.normcase(i["file"]) for i in entries if not i["is_dir"])
            self.names = frozenset(os.path.basename(path) for path in self.files)
            self.folders = tuple(os.path.normcase(i["file"]) + os.sep for i in entries if i["is_dir"])
            self.changed.set()
            if not entries:
                self._set_running(frozenset())
                return
        app.start_feature_thread(self.watch, "game_list")

    def change(self, paths, action):
        app = self.app
        if action not in ("add", "remove") or not isinstance(paths, (list, tuple)):
            return 0
        selected = {}
        for path in paths:
            if not isinstance(path, str) or not path or not os.path.isabs(path):
                continue
            path = os.path.normpath(path)
            if action == "add":
                path = os.path.realpath(path)
                is_dir = os.path.isdir(path)
                is_exe = path.lower().endswith(".exe") and os.path.isfile(path)
                if os.path.dirname(path) == path or not (is_dir or is_exe):
                    continue
                if app.path_equal(path, app.file_pyas) or app.path_equal(path, app.path_system):
                    continue
                selected[os.path.normcase(path)] = {"file": path, "is_dir": is_dir, "time": time.time()}
            else:
                selected[os.path.normcase(path)] = None

        with app.lock_update, app.lock_config:
            previous = app.pyas_config.get("game_list", [])
            entries = {os.path.normcase(i["file"]): i for i in previous}
            if action == "add":
                for key, item in selected.items():
                    entries.setdefault(key, item)
            else:
                for key in selected:
                    entries.pop(key, None)
            count = abs(len(entries) - len(previous))
            if not count:
                return 0
            app.pyas_config["game_list"] = list(entries.values())
            if not app.save_config():
                app.pyas_config["game_list"] = previous
                return 0

        self.configure()
        app.write_log("INFO", "Config Update", detail=f"List [game_list] {action}: {count}")
        return count

    def matches(self, path):
        if not path or not path.lower().endswith(".exe"):
            return False
        image = os.path.normcase(os.path.normpath(path))
        if image in self.files:
            return True
        if not self.folders or not image.startswith(self.folders):
            return False
        return os.path.normcase(os.path.realpath(image)).startswith(self.folders)

    def _set_running(self, pids):
        app = self.app
        was_active = bool(app._game_pids)
        app._game_pids = pids
        if was_active == bool(pids):
            return
        app.ui_queue.put(("onGameMode", bool(pids)))
        if pids:
            try:
                app._resume_pending_scans()
            except OSError:
                log_exception("GameMode.resume_pending_scans")
            try:
                app.optimize_memory(quiet=True)
            except Exception:
                log_exception("GameMode.optimize_memory")

    def observe_start(self, pid, handle):
        app = self.app
        if app._game_pids or pid == app.pid_pyas or not (self.files or self.folders):
            return
        try:
            path = app.get_process_file(handle)
            if not path:
                _, path = app.get_exe_info(pid)
        except OSError:
            return
        with app.lock_config:
            if not app._game_pids and self.matches(path):
                self.changed.set()
                self._set_running(frozenset((pid,)))

    def watch(self):
        app = self.app
        while not app.closing:
            with app.lock_config:
                self.changed.clear()
                if not (self.files or self.folders):
                    return
                names, folders = self.names, self.folders

            running = set()
            try:
                for pid, name in app._enum_processes():
                    if pid <= 4 or pid == app.pid_pyas:
                        continue
                    if not folders and name.lower() not in names:
                        continue
                    try:
                        _, path = app.get_exe_info(pid)
                    except OSError:
                        continue
                    if self.matches(path):
                        running.add(pid)
            except Exception:
                log_exception("GameMode.watch")
                running.clear()

            with app.lock_config:
                if self.changed.is_set():
                    continue
                self._set_running(frozenset(running))
            self.changed.wait(1.0)
