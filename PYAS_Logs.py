from PYAS_Diagnostics import (
    log_exception,
    create_log_entry,
    is_ui_log_entry,
    read_report,
    MAX_LOG_ENTRIES,
)
import os
import time
import json
import uuid
import base64
import binascii
import io
import struct
import tempfile
from pathlib import Path
from PIL import Image
import webview
from PYAS_Storage import atomic_write_json


class LogMixin:
    def load_logs(self):
        with self.lock_logs:
            if self.file_log:
                try:
                    self._restore_report()
                except OSError:
                    self._report_load_failed = True
                    log_exception("PYAS_Logs.LogMixin.load_logs")

    def _restore_report(self):
        existing = read_report(self.file_log)
        pending_ids = {entry["id"] for entry in self.logs_data}
        previous = [entry for entry in existing if entry["id"] not in pending_ids]
        self.logs_data = (previous + self.logs_data)[-MAX_LOG_ENTRIES:]
        self._report_load_failed = False

    def log_flush_thread(self):
        while not getattr(self, "closing", False):
            time.sleep(5)
            self.flush_logs_now()

    def write_log(
        self,
        level,
        action,
        detail=None,
        code=None,
        pid=None,
        file_hash=None,
        source=None,
        target=None,
        operate=None,
        success=True,
        ui_visible=None,
        threat=None,
        block_scope=None,
    ):
        entry = create_log_entry(
            level,
            action,
            detail,
            code,
            pid,
            file_hash,
            source,
            target,
            operate,
            success,
            ui_visible=ui_visible,
        )
        if threat:
            context = json.dumps(threat, ensure_ascii=False, separators=(",", ":"))
            if len(context.encode("utf-8")) > 4096:
                context = json.dumps({
                    "actor": threat.get("actor"), "actor_image": threat.get("actor_image"), "driver": threat.get("driver"),
                    "registry_event_id": threat.get("registry_event_id"),
                    "observation": threat.get("observation"), "truncated": True,
                    "processes": [p for p in threat.get("processes", ()) if p["id"] == threat.get("actor")],
                }, ensure_ascii=False, separators=(",", ":"))
            entry["threat_context"] = context
        if block_scope in ("process", "operation"):
            entry["block_scope"] = block_scope
        self._append_log_entry(entry)

        if level == "BLOCK" and self.tray_icon:
            self.trigger_block_notification(action, source, target, code)

    def _append_log_entry(self, entry):
        with self.lock_logs:
            self.logs_data.append(entry)

            if len(self.logs_data) > MAX_LOG_ENTRIES:
                del self.logs_data[:-MAX_LOG_ENTRIES]

            self.logs_dirty = True

            if self._window and is_ui_log_entry(entry):
                js_cmd = f"if(window.updateLogs) window.updateLogs({json.dumps(entry)});"
                self.ui_queue.put(js_cmd)

    def get_logs(self):
        with self.lock_logs:
            return [entry for entry in self.logs_data if is_ui_log_entry(entry)]

    def clear_logs(self, log_ids=None):
        with self.lock_logs:
            if log_ids is None:
                self.logs_data = []
            else:
                self.logs_data = [log for log in self.logs_data if log["id"] not in log_ids]

            try:
                if not self.file_log:
                    return False
                if not self.logs_data:
                    if os.path.exists(self.file_log):
                        os.remove(self.file_log)
                else:
                    atomic_write_json(self.file_log, self.logs_data)

            except Exception:
                log_exception("PYAS_Logs.LogMixin.clear_logs:73")
                self.logs_dirty = True
                return False

            self.logs_dirty = False
            return True

    def export_logs(self, log_ids=None):
        if self._window:
            path = self._window.create_file_dialog(
                webview.FileDialog.SAVE, directory="", save_filename="PYAS_Logs.json"
            )

            if path:
                target_path = path[0] if isinstance(path, (tuple, list)) else path

                with self.lock_logs:
                    export_data = [entry for entry in self.logs_data if is_ui_log_entry(entry)]

                    if log_ids is not None:
                        export_data = [log for log in export_data if log["id"] in log_ids]

                    try:
                        with open(target_path, "w", encoding="utf-8") as f:
                            json.dump(export_data, f, indent=4, ensure_ascii=False)

                        return True
                    except Exception:
                        log_exception("PYAS_Logs.LogMixin.export_logs:95")
                        pass

        return False

    def export_threat_graphs(self, images, log_ids_by_image=None):
        if not self._window or not isinstance(images, list) or not 1 <= len(images) <= MAX_LOG_ENTRIES:
            return "error"
        if any(not isinstance(image, str) for image in images) or sum(map(len, images)) > 48 * 1024 * 1024:
            return "limit"

        try:
            reports = None
            if log_ids_by_image is not None:
                if not isinstance(log_ids_by_image, list) or len(log_ids_by_image) != len(images):
                    return "error"
                if any(not isinstance(ids, list) or not ids for ids in log_ids_by_image):
                    return "error"
                if sum(map(len, log_ids_by_image)) > MAX_LOG_ENTRIES:
                    return "limit"
                if any(type(log_id) not in (str, int) for ids in log_ids_by_image for log_id in ids):
                    return "error"
                with self.lock_logs:
                    entries = {entry["id"]: entry for entry in self.logs_data
                               if entry.get("level") == "BLOCK" and is_ui_log_entry(entry)}
                    if any(log_id not in entries for ids in log_ids_by_image for log_id in ids):
                        return "error"
                    reports = [[entries[log_id].copy() for log_id in ids] for ids in log_ids_by_image]

            validated = []
            for item in images:
                png = base64.b64decode(item, validate=True)
                if not png.startswith(b"\x89PNG\r\n\x1a\n") or len(png) < 33 or png[12:16] != b"IHDR":
                    return "error"
                width, height = struct.unpack(">II", png[16:24])
                if not 1 <= width <= 4096 or not 1 <= height <= 4096:
                    return "limit"
                with Image.open(io.BytesIO(png), formats=("PNG",)) as image:
                    image.verify()
                validated.append(png)
            selection = self._window.create_file_dialog(webview.FileDialog.FOLDER)
            if not selection:
                return "cancelled"
            directory = selection[0] if isinstance(selection, (list, tuple)) else selection
            output = Path(tempfile.mkdtemp(prefix="PYAS-Threat-Flow-", dir=directory))
            try:
                for index, png in enumerate(validated, 1):
                    name = f"Threat-{index:04d}"
                    (output / f"{name}.png").write_bytes(png)
                    if reports is not None:
                        atomic_write_json(output / f"{name}.json", reports[index - 1])
            except (OSError, ValueError, TypeError, RecursionError):
                for file in output.glob("Threat-*"):
                    file.unlink()
                output.rmdir()
                raise
            return "saved"
        except (OSError, ValueError, TypeError, RecursionError, binascii.Error, SyntaxError):
            log_exception("LogMixin.export_threat_graphs")
            return "error"

    def flush_logs_now(self):
        with self.lock_logs:
            if not getattr(self, "logs_dirty", False):
                return True
            if not self.file_log:
                return False

            try:
                if getattr(self, "_report_load_failed", False):
                    self._restore_report()
                atomic_write_json(self.file_log, self.logs_data)
                self.logs_dirty = False
                return True
            except Exception:
                log_exception("PYAS_Logs.LogMixin.flush_logs_now:107")
                return False
