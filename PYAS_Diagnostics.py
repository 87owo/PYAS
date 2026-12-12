import logging
import math
import atexit
import json
import os
import sys
import tempfile
import threading
import time
import uuid
import weakref
from collections import OrderedDict
from PYAS_Storage import atomic_write_json
from PYAS_WindowsPaths import machine_state_path
from PYAS_Version import VERSION

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
MAX_LOG_ENTRIES = 10000
MAX_REPORT_BYTES = 64 * 1024 * 1024
BACKGROUND_DIAGNOSTIC_ACTIONS = frozenset(
    {
        "Scan Engine",
        "Scan Deferred",
        "Cloud API",
        "perform_cloud_scan",
        "repair_system_image",
        "repair_system_wallpaper",
        "protect_system_thread",
        "show_notification",
    }
)

_lock = threading.Lock()
_recent = OrderedDict()
_local = threading.local()


def create_log_entry(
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
    timestamp=None,
    ui_visible=None,
):
    timestamp = time.time() if timestamp is None else timestamp

    entry = {
        "id": str(uuid.uuid4()),
        "timestamp": timestamp,
        "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp)),
        "version": VERSION,
        "level": level,
        "action": action,
        "detail": detail,
        "code": code,
        "pid": pid,
        "hash": file_hash,
        "source": source,
        "target": target,
        "operate": operate,
        "success": success,
    }

    if ui_visible is not None:
        entry["ui_visible"] = bool(ui_visible)

    return entry


def is_ui_log_entry(entry):
    visibility = entry.get("ui_visible")

    if isinstance(visibility, bool):
        return visibility

    level = entry.get("level", "")

    if level in {"ERROR", "CRITICAL", "FATAL", "BLOCK", "SCAN"}:
        return True

    action = entry.get("action")

    if action in {"Exception", "Diagnostic"}:
        return False

    return not (
        level in {"WARN", "WARNING"}
        and entry.get("operate") is not True
        and action in BACKGROUND_DIAGNOSTIC_ACTIONS
    )


def report_log_path():
    for handler in logging.getLogger("PYAS").handlers:
        if isinstance(handler, ReportHandler):
            return handler.baseFilename

    for fallback in (False, True):
        try:
            return _writable_report_path(fallback)
        except OSError:
            continue
    return None


def _writable_report_path(fallback):
    path = (
        machine_state_path("Report.json", fallback=True)
        if fallback else machine_state_path("Report.json")
    )
    descriptor, probe = tempfile.mkstemp(prefix=".pyas-log-", dir=os.path.dirname(path))
    os.close(descriptor)
    os.unlink(probe)
    return path


def read_report(path):
    try:
        with open(path, "rb") as stream:
            initial = os.fstat(stream.fileno())
            data = stream.read(MAX_REPORT_BYTES + 1) if initial.st_size <= MAX_REPORT_BYTES else None
    except FileNotFoundError:
        return []

    try:
        if data is None or len(data) > MAX_REPORT_BYTES:
            raise ValueError("Report.json exceeds the read limit")
        rows = json.loads(data.decode("utf-8-sig"))
        if not isinstance(rows, list):
            raise ValueError("Report.json must contain a list")
    except (ValueError, RecursionError):
        current = os.stat(path)
        if not os.path.samestat(initial, current) or (
            initial.st_size, initial.st_mtime_ns
        ) != (current.st_size, current.st_mtime_ns):
            raise OSError("Report.json changed during recovery")
        os.rename(path, f"{path}.invalid-{uuid.uuid4().hex}")
        return []

    valid = []
    identifiers = set()
    for row in reversed(rows):
        if not isinstance(row, dict) or type(row.get("id")) not in (str, int):
            continue
        if row["id"] in identifiers or any(
            type(value) not in (str, int, float, bool, type(None))
            or (type(value) is float and not math.isfinite(value))
            for value in row.values()
        ):
            continue
        if any(row.get(key) is not None and not isinstance(row[key], str) for key in ("level", "action")):
            continue
        identifiers.add(row["id"])
        valid.append(row)
        if len(valid) == MAX_LOG_ENTRIES:
            break
    valid.reverse()
    return valid


class ReportHandler(logging.Handler):
    def __init__(self, path):
        super().__init__()
        self.baseFilename = os.path.abspath(path)
        self.pending = []
        self.pending_lock = threading.RLock()
        self.application = None
        self.local = threading.local()
        self.setFormatter(logging.Formatter("%(message)s"))

    def handle(self, record):
        accepted = self.filter(record)

        if accepted:
            self.emit(record)

        return accepted

    def emit(self, record):
        if self._closed or getattr(self.local, "busy", False):
            return

        self.local.busy = True

        try:
            entry = create_log_entry(
                "WARN" if record.levelno == logging.WARNING else record.levelname,
                "Exception" if record.exc_info else "Diagnostic",
                detail=self.format(record),
                pid=record.process,
                source=record.name,
                success=record.levelno < logging.WARNING,
                timestamp=record.created,
                ui_visible=record.levelno >= logging.ERROR,
            )
            application = self.application() if self.application else None

            if application is not None:
                application._append_log_entry(entry)

                if record.levelno >= logging.ERROR:
                    application.flush_logs_now()
            else:
                with self.pending_lock:
                    application = self.application() if self.application else None

                    if application is None:
                        self.pending.append(entry)
                        del self.pending[:-MAX_LOG_ENTRIES]

                        if record.levelno >= logging.ERROR:
                            self._flush_pending()

                if application is not None:
                    application._append_log_entry(entry)
        except Exception:
            pass
        finally:
            self.local.busy = False

    def _flush_pending(self):
        if not self.pending:
            return True

        try:
            existing = read_report(self.baseFilename)
            identifiers = {entry["id"] for entry in existing}
            merged = existing + [entry for entry in self.pending if entry["id"] not in identifiers]
            atomic_write_json(self.baseFilename, merged[-MAX_LOG_ENTRIES:])
            return True
        except Exception:
            return False

    def flush(self):
        if self._closed or getattr(self.local, "busy", False):
            return

        self.local.busy = True

        try:
            application = self.application() if self.application else None

            if application is not None:
                application.flush_logs_now()
            else:
                with self.pending_lock:
                    self._flush_pending()
        except Exception:
            pass
        finally:
            self.local.busy = False

    def bind(self, application):
        with application.lock_logs:
            with self.pending_lock:
                identifiers = {entry.get("id") for entry in application.logs_data}

                for entry in self.pending:
                    if entry["id"] not in identifiers:
                        application._append_log_entry(entry)

                self.pending.clear()
                self.application = weakref.ref(application)


def configure_report_logging():
    logger = logging.getLogger("PYAS")

    for handler in logger.handlers:
        if isinstance(handler, ReportHandler):
            return handler.baseFilename

    path = report_log_path()
    if path:
        handler = ReportHandler(path)

        for name in ("PYAS", "pywebview"):
            target = logging.getLogger(name)
            target.setLevel(logging.DEBUG)
            target.addHandler(handler)
            target.propagate = False

        atexit.register(handler.flush)
        return handler.baseFilename

    logger.addHandler(logging.NullHandler())
    return None


def bind_report_logging(application):
    for handler in logging.getLogger("PYAS").handlers:
        if isinstance(handler, ReportHandler):
            handler.bind(application)


def log_exception(context, level=logging.WARNING):
    exc_info = sys.exc_info()

    if exc_info[0] is None:
        return

    _local.exceptions = getattr(_local, "exceptions", 0) + 1
    now = time.monotonic()

    try:
        fingerprint = hash(str(exc_info[1]))
        frame = exc_info[2]
        while frame is not None:
            fingerprint = hash((fingerprint, frame.tb_frame.f_code, frame.tb_lineno))
            frame = frame.tb_next
        key = (context, exc_info[0], fingerprint)
        with _lock:
            previous, suppressed = _recent.pop(key, (float("-inf"), 0))

            if now - previous < 30:
                _recent[key] = (previous, suppressed + 1)
                return

            _recent[key] = (now, 0)

            while len(_recent) > 128:
                _recent.popitem(last=False)

        logging.getLogger("PYAS.Exception").log(
            level, "context=%s; suppressed=%d", context, suppressed, exc_info=exc_info
        )
    except Exception:
        return


def observe_future(future, context):
    def completed(result):
        if result.cancelled():
            return

        try:
            result.result()
        except Exception:
            log_exception(context)

    future.add_done_callback(completed)
    return future


def exception_sequence():
    return getattr(_local, "exceptions", 0)
