from PYAS_Diagnostics import log_exception
import math
import os
import re
import time
import threading
import requests


_CLOUD_ORIGIN = re.compile(r"https://(?:cn\.)?pyas-security\.com(?::443)?/?", re.IGNORECASE | re.ASCII)
_SHA256 = re.compile(r"[a-fA-F0-9]{64}")
MAX_CLOUD_UPLOAD_BYTES = 100 * 1024 * 1024


def cloud_origin(value):
    if isinstance(value, str) and _CLOUD_ORIGIN.fullmatch(value):
        return value.lower().rstrip("/").removesuffix(":443")
    return None


def _sha256(value):
    if isinstance(value, str) and _SHA256.fullmatch(value):
        return value.lower()
    return None


def _json_object(response):
    if response is None:
        return {}
    try:
        data = response.json()
    except ValueError:
        log_exception("PYAS_Cloud._json_object")
        return {}
    return data if isinstance(data, dict) else {}


class CloudScanner:
    def __init__(self):
        self.api_host = None
        self.api_key = None
        self.timeout = 30

        self.lock = threading.RLock()
        self.local = threading.local()

    def _get_session(self, api_host, api_key):
        if (
            not hasattr(self.local, "session")
            or getattr(self.local, "host", None) != api_host
            or getattr(self.local, "key", None) != api_key
        ):
            previous = getattr(self.local, "session", None)

            if previous is not None:
                previous.close()

            session = requests.Session()
            session.trust_env = False
            session.headers.update({"X-API-Key": api_key, "User-Agent": "PYAS-Engine/1.1"})
            self.local.session = session
            self.local.host = api_host
            self.local.key = api_key

        return self.local.session

    def _request(self, method, endpoint, api_host, api_key, **kwargs):
        origin = cloud_origin(api_host)
        if origin is None:
            return None

        try:
            session = self._get_session(origin, api_key)
            r = session.request(
                method, f"{origin}{endpoint}", timeout=self.timeout, allow_redirects=False, **kwargs
            )

            if r.status_code == 200:
                return r

        except Exception:
            log_exception("PYAS_Cloud.CloudScanner._request:31")
            pass

        return None

    def rescan(self, sha256, api_host, api_key):
        sha256 = _sha256(sha256)
        if sha256 is None:
            return False
        response = self._request("POST", f"/api/rescan/{sha256}", api_host, api_key)
        return _json_object(response).get("status") == "success"

    def upload_file(
        self,
        file_path,
        api_host,
        api_key,
        chunk_size=4194304,
        need_rescan=False,
        max_retries=3,
        file_hash=None,
        cancel_event=None,
    ):
        try:
            sha256 = _sha256(file_hash)
            cancel_event = cancel_event or threading.Event()

            if cancel_event.is_set() or sha256 is None or cloud_origin(api_host) is None:
                return False, None

            status_req = self._request("GET", f"/api/processing_status/{sha256}", api_host, api_key)

            if cancel_event.is_set():
                return False, sha256

            current_status = _json_object(status_req).get("status")
            if current_status == "done":
                if need_rescan:
                    return self.rescan(sha256, api_host, api_key), sha256
                return True, sha256

            if current_status in ("queued", "processing"):
                return True, sha256
            if status_req is not None and current_status != "missing":
                return False, sha256

            file_size = os.path.getsize(file_path)
            if file_size > MAX_CLOUD_UPLOAD_BYTES:
                return False, sha256

            total_chunks = max(1, (file_size + chunk_size - 1) // chunk_size)
            upload_id = os.urandom(16).hex()

            with open(file_path, "rb") as f:
                for i in range(total_chunks):
                    if cancel_event.is_set():
                        return False, sha256

                    chunk_data = f.read(chunk_size)
                    headers = {
                        "X-Chunk-Index": str(i),
                        "X-Total-Chunks": str(total_chunks),
                        "X-Upload-ID": upload_id,
                    }

                    chunk_success = False

                    for attempt in range(max_retries):
                        if cancel_event.is_set():
                            return False, sha256

                        r = self._request(
                            "POST",
                            "/api/upload",
                            api_host,
                            api_key,
                            files={"file": (os.path.basename(file_path), chunk_data)},
                            headers=headers,
                        )

                        if cancel_event.is_set():
                            return False, sha256

                        if r is not None:
                            if i == total_chunks - 1:
                                receipt = _json_object(r)
                                url = receipt.get("url")
                                if isinstance(url, str):
                                    if _sha256(url.rsplit("/", 1)[-1]) != sha256:
                                        return False, sha256
                                elif "url" in receipt or receipt.get("status") != "chunk_received":
                                    return False, sha256

                            chunk_success = True
                            break
                        if cancel_event.wait(2**attempt):
                            return False, sha256

                    if not chunk_success:
                        return False, sha256

            return True, sha256
        except Exception:
            log_exception("PYAS_Cloud.CloudScanner.upload_file:101")
            return False, None

    def get_result(self, sha256, api_host, api_key, max_retries=6, interval=10):
        sha256 = _sha256(sha256)
        if sha256 is None or cloud_origin(api_host) is None:
            return None

        for attempt in range(max_retries):
            status = self._request("GET", f"/api/processing_status/{sha256}", api_host, api_key)
            state = _json_object(status).get("status")
            if state == "done":
                break
            if state in ("error", "failed"):
                return None
            if attempt + 1 < max_retries:
                time.sleep(interval)
        else:
            return None

        response = self._request("GET", f"/api/report/{sha256}", api_host, api_key)
        data = _json_object(response).get("data")
        if not isinstance(data, dict):
            return None
        metadata = data.get("metadata")
        similar = data.get("similar", [])
        if not isinstance(metadata, dict) or not isinstance(similar, list):
            return None

        label = metadata.get("label")
        score = metadata.get("score", 0)
        if not isinstance(label, str) or not label:
            return None

        for item in similar:
            if not isinstance(item, dict):
                return None
            similarity = item.get("similarity")
            if type(similarity) not in (int, float) or not 0 <= similarity <= 100:
                return None
            if similarity > 80 and not isinstance(item.get("label"), str):
                return None

        if "General" in label and all(
            item["similarity"] <= 80 or "General" in item["label"] for item in similar
        ):
            if type(score) not in (int, float) or (isinstance(score, float) and not math.isfinite(score)):
                return None
            return f"Malware:WinPE/General.{score}!cl"

        return False


class CloudQueueMixin:
    def cloud_check(self, file_path):
        with self.lock_config:
            if not self.pyas_config.get("cloud_switch", False):
                return

            cancel_event = self.cloud_cancel_event

        norm_path = self.norm_path(file_path)

        if not norm_path or cancel_event.is_set():
            return

        cache_key = (os.path.normcase(norm_path), cancel_event)

        with self.lock_file_ops:
            if cache_key in self.cloud_pending:
                return

            self.cloud_pending.add(cache_key)

        self.cloud_queue.put((norm_path, cancel_event))

    def cloud_worker(self):
        while True:
            try:
                file_path, cancel_event = self.cloud_queue.get()
                cache_key = (os.path.normcase(file_path), cancel_event)

                try:
                    self.perform_cloud_scan(file_path, cancel_event)
                finally:
                    with self.lock_file_ops:
                        self.cloud_pending.discard(cache_key)

                    self.cloud_queue.task_done()
            except Exception:
                log_exception("PYAS_Cloud.CloudQueueMixin.cloud_worker:31")
                pass

    def perform_cloud_scan(self, file_path, cancel_event=None):
        was_locked = False

        try:
            with self.lock_config:
                if not self.pyas_config.get("cloud_switch", False):
                    return False

                cancel_event = cancel_event or self.cloud_cancel_event
                api_host, api_key, max_size = (
                    self.pyas_config.get("api_host"),
                    self.pyas_config.get("api_key"),
                    self.pyas_config.get("size", 256 * 1024 * 1024),
                )

            if (
                cancel_event.is_set()
                or cloud_origin(api_host) is None
                or not os.path.isfile(file_path)
            ):
                return False

            with self.lock_file_ops:
                if file_path in self.virus_lock:
                    self._lock_file(file_path, False)
                    was_locked = True

            if os.path.getsize(file_path) > min(max_size, MAX_CLOUD_UPLOAD_BYTES):
                if was_locked:
                    self._lock_file(file_path, True)

                return False

            file_hash = self.calc_file_hash(file_path)
            success, sha256 = self.cloud.upload_file(
                file_path, api_host, api_key, file_hash=file_hash, cancel_event=cancel_event
            )

            if was_locked:
                self._lock_file(file_path, True)
                was_locked = False

            if not success and not cancel_event.is_set():
                self.write_log(
                    "WARN", "Cloud API", source=file_path, detail="Failed", success=False
                )

        except Exception as e:
            log_exception("PYAS_Cloud.CloudQueueMixin.perform_cloud_scan:66")
            self.write_log("WARN", "perform_cloud_scan", detail=str(e), success=False)

        finally:
            if was_locked:
                try:
                    self._lock_file(file_path, True)
                except Exception:
                    log_exception("PYAS_Cloud.CloudQueueMixin.perform_cloud_scan:73")
                    pass

        return False
