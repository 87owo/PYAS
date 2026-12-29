import ctypes
import os
import re
from PYAS_Diagnostics import log_exception
from PYAS_WinAPI import PYAS_PROCESS_SCAN_ACCESS
from PYAS_WindowsPaths import known_folder

WATCH_SCORE = 50
BLOCK_SCORE = 85
DECOY_SIZE = 128 * 1024
DECOY_MARKER = b"PYAS-RANSOMGUARD-DECOY"

PROFILE_DECOYS = (
    ("Documents", "Supplier_Payments_2026.mdf", "mdf"),
    ("Desktop", "Project_Archive_2025.bak", "bak"),
    ("Pictures", "Family_Album_2025.psd", "psd"),
)
DRIVE_DECOY = ("Customer_Data_Backup_2025.sql", "sql")
DECOY_NAMES = tuple(item[1] for item in PROFILE_DECOYS) + (DRIVE_DECOY[0],)

_INTENT_RULES = (
    (
        "service_stop",
        45,
        "mass_encryption",
        (
            r"\bnet1?(?:\.exe)?[\"\']?\s+stop\s+[\"\']?mssql",
            r"\bsc(?:\.exe)?[\"\']?\s+stop\s+[\"\']?mssql",
            r"\bstop-service\b[^\r\n]{0,120}\bmssql",
            r"\bmssql[^\r\n|;&]{0,80}\|\s*stop-service\b",
        ),
    ),
    (
        "shadow_copy_delete",
        45,
        "mass_encryption",
        (
            r"\bvssadmin(?:\.exe)?\b[^\r\n]{0,80}\bdelete\b[^\r\n]{0,40}\bshadows?\b",
            r"\bwmic(?:\.exe)?\b[^\r\n]{0,80}\bshadowcopy\b[^\r\n]{0,60}\bdelete\b",
            r"\bwin32_shadowcopy\b[^\r\n]{0,80}\b(?:remove-wmiobject|remove-ciminstance)\b",
            r"\b(?:remove-wmiobject|remove-ciminstance)\b[^\r\n]{0,80}\bwin32_shadowcopy\b",
        ),
    ),
    (
        "recovery_disable",
        45,
        "mass_encryption",
        (
            r"\bbcdedit(?:\.exe)?\b[^\r\n]{0,120}\brecoveryenabled\s+(?:no|off|false)\b",
            r"\bbcdedit(?:\.exe)?\b[^\r\n]{0,120}\bdeletevalue\s+recoveryenabled\b",
            r"\bbcdedit(?:\.exe)?\b[^\r\n]{0,120}\bbootstatuspolicy\b[^\r\n]{0,40}\bignoreallfailures\b",
            r"\bwbadmin(?:\.exe)?\b[^\r\n]{0,80}\bdelete\s+(?:catalog|systemstatebackup)\b",
        ),
    ),
    (
        "remote_msi_install",
        30,
        "remote_payload_install",
        (
            r"\bmsiexec(?:\.exe)?\b[^\r\n]{0,120}\s[/-](?:i|package)\s+[\"\']?https?://",
        ),
    ),
    (
        "log_clear",
        20,
        "anti_forensics",
        (
            r"\bwevtutil(?:\.exe)?\s+cl\b",
            r"\bclear-eventlog\b",
        ),
    ),
    (
        "usn_deletejournal",
        20,
        "anti_forensics",
        (
            r"\bfsutil(?:\.exe)?\b[^\r\n]{0,80}\busn\b[^\r\n]{0,40}\bdeletejournal\b",
        ),
    ),
)

_COMPILED_INTENTS = tuple(
    (
        name,
        weight,
        prediction,
        tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns),
    )
    for name, weight, prediction, patterns in _INTENT_RULES
)

_SHELL_NAMES = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}


def _filler(size, seed):
    block = bytes((index * 37 + seed) & 0xFF for index in range(256))
    return (block * (size // len(block) + 1))[:size]


def render_decoy_content(kind):
    marker = b"\n" + DECOY_MARKER + b"\n"
    if kind == "sql":
        header = (
            b"-- SQL Server backup snapshot\r\n"
            b"-- Created by PYAS Ransom Guard decoy protection\r\n"
            b"CREATE TABLE dbo.ArchiveRecords (Id INT PRIMARY KEY, Payload NVARCHAR(MAX));\r\n"
        )
        body = b"INSERT INTO dbo.ArchiveRecords VALUES (1, 'placeholder');\r\n"
        line = b"-- archive row data " + b"0123456789ABCDEF" * 4 + b"\r\n"
        pad_size = max(0, DECOY_SIZE - len(header) - len(body) - len(marker))
        return header + body + (line * (pad_size // len(line) + 1))[:pad_size] + marker

    if kind == "mdf":
        header = b"\x01\x0f\x00\x00MSSQL_DECOY_HEADER\x00" + b"\x00" * 32
    elif kind == "bak":
        header = b"TAPE\x00PYAS_DECOY_BACKUP_HEADER\x00" + b"\x00" * 24
    elif kind == "psd":
        header = b"8BPS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03PYAS_DECOY_IMAGE\x00"
    else:
        header = b"PYAS_DECOY_FILE\x00"

    pad_size = max(0, DECOY_SIZE - len(header) - len(marker))
    return header + _filler(pad_size, sum(ord(char) for char in kind)) + marker


def discover_fixed_drive_roots():
    if os.name != "nt":
        return []

    roots = []
    system_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/").upper()
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
        kernel32.GetDriveTypeW.restype = ctypes.c_uint
    except Exception:
        log_exception("PYAS_RansomGuard.discover_fixed_drive_roots")
        return roots

    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = f"{letter}:"
        if drive == system_drive:
            continue
        root = drive + "\\"
        try:
            if os.path.isdir(root) and kernel32.GetDriveTypeW(root) == 3:
                roots.append(root)
        except Exception:
            continue
    return roots


def profile_decoy_directories(profile):
    paths = {}
    identifiers = {
        "Documents": "documents",
        "Desktop": "desktop",
        "Pictures": "pictures",
    }
    for subdir in ("Documents", "Desktop", "Pictures"):
        path = None
        try:
            path = known_folder(identifiers[subdir])
        except Exception:
            path = None
        if not path or not os.path.isdir(path):
            path = os.path.join(profile, subdir)
        paths[subdir] = path
    return paths


def build_decoy_targets(profile, drive_roots=None, folder_paths=None):
    if not profile:
        return []

    profile = os.path.normpath(profile)
    if folder_paths is None:
        folder_paths = {
            subdir: os.path.join(profile, subdir)
            for subdir, _, _ in PROFILE_DECOYS
        }
    targets = []
    seen = set()

    for subdir, name, kind in PROFILE_DECOYS:
        base = folder_paths.get(subdir) or os.path.join(profile, subdir)
        if not os.path.isdir(base):
            continue
        path = os.path.join(base, name)
        key = os.path.normcase(path)
        if key not in seen:
            seen.add(key)
            targets.append((path, kind))

    if drive_roots is None:
        drive_roots = discover_fixed_drive_roots()

    name, kind = DRIVE_DECOY
    for root in drive_roots or ():
        if not root or not os.path.isdir(root):
            continue
        path = os.path.join(os.path.normpath(root), name)
        key = os.path.normcase(path)
        if key not in seen:
            seen.add(key)
            targets.append((path, kind))
    return targets


def is_ransom_decoy_file(path):
    if not path or not os.path.isfile(path):
        return False
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as stream:
            head = stream.read(4096)
            if DECOY_MARKER in head:
                return True
            stream.seek(max(0, size - 4096))
            return DECOY_MARKER in stream.read(4096)
    except OSError:
        return False


def ensure_decoy_files(targets):
    created = []
    for path, kind in targets or ():
        try:
            if os.path.lexists(path):
                continue
            parent = os.path.dirname(path)
            if not parent or not os.path.isdir(parent):
                continue
            with open(path, "xb") as stream:
                stream.write(render_decoy_content(kind))
            created.append(path)
        except OSError:
            try:
                if os.path.isfile(path) and os.path.getsize(path) == 0:
                    os.remove(path)
            except OSError:
                pass
        except Exception:
            continue
    return created


def remove_decoy_files(paths):
    removed = []
    for path in paths or ():
        try:
            if not is_ransom_decoy_file(path) or os.path.islink(path):
                continue
            os.remove(path)
            removed.append(path)
        except OSError:
            continue
    return removed


def detect_intent(cmdline):
    text = (cmdline or "").strip().lower()
    if not text:
        return {"weight": 0, "labels": [], "prediction": "none"}

    labels = []
    max_weight = 0
    prediction = "none"
    for name, weight, predicted, patterns in _COMPILED_INTENTS:
        if any(pattern.search(text) for pattern in patterns):
            labels.append(name)
            if weight > max_weight:
                max_weight = weight
                prediction = predicted
    return {"weight": max_weight, "labels": labels, "prediction": prediction}


def classify_path(path):
    if not path:
        return "unknown_path", 0

    normalized = path.replace("/", "\\").lower()
    if normalized.startswith("\\\\?\\"):
        normalized = normalized[4:]

    if "\\windows\\system32\\" in normalized or "\\windows\\syswow64\\" in normalized:
        return "system_path", 0
    if "\\windows\\temp\\" in normalized:
        return "windows_temp", 20
    if "\\users\\" in normalized:
        return "user_writable", 20
    if "\\programdata\\" in normalized:
        return "programdata", 20
    if "\\program files\\" in normalized or "\\program files (x86)\\" in normalized:
        return "program_files", 15
    if normalized.startswith("\\windows\\") or "\\windows\\" in normalized:
        return "windows_path", 0
    return "unknown_path", 0


def score_evidence(path=None, cmdline="", signed=None, child_intent=None):
    score = 0
    evidence = []
    path_tag, path_score = classify_path(path)
    if path_score:
        score += path_score
        evidence.append(path_tag)
    if signed is False:
        score += 25
        evidence.append("unsigned")

    own_intent = detect_intent(cmdline)
    chosen_intent = own_intent
    if child_intent and child_intent.get("weight", 0) > own_intent.get("weight", 0):
        chosen_intent = child_intent

    weight = chosen_intent.get("weight", 0)
    if weight:
        score += weight
        prefix = "child_intent:" if chosen_intent is child_intent else "intent:"
        for label in chosen_intent.get("labels", ()):
            evidence.append(prefix + label)

    if child_intent and child_intent is not chosen_intent and child_intent.get("weight", 0):
        for label in child_intent.get("labels", ()):
            evidence.append("child_intent:" + label)

    score = min(score, 100)
    if score >= BLOCK_SCORE:
        verdict = "block"
    elif score >= WATCH_SCORE:
        verdict = "watch"
    else:
        verdict = "ignore"

    return {
        "score": score,
        "verdict": verdict,
        "prediction": chosen_intent.get("prediction", "none") if weight else "none",
        "intent_labels": list(chosen_intent.get("labels", ())),
        "evidence": evidence,
        "path": path or "",
    }


def format_risk_detail(risk, extra=None):
    evidence = []
    for item in risk.get("evidence", ()):
        if item not in evidence:
            evidence.append(item)
    parts = [
        f"score={risk.get('score', 0)}",
        f"prediction={risk.get('prediction', 'none')}",
    ]
    if evidence:
        parts.append("evidence=" + ",".join(evidence))
    if extra:
        parts.append(str(extra).replace("\r", " ").replace("\n", " ")[:240])
    return "Ransomware precursor: " + "; ".join(parts)


class RansomGuardMixin:
    def _ransom_decoy_targets(self, profile=None, drive_roots=None):
        profile = profile or getattr(self, "path_user", None)
        if not profile:
            return []
        return build_decoy_targets(
            profile, drive_roots, folder_paths=profile_decoy_directories(profile)
        )

    def ensure_ransom_decoys(self, profile=None, drive_roots=None):
        try:
            targets = self._ransom_decoy_targets(profile, drive_roots)
            if not targets:
                return []
            return ensure_decoy_files(targets)
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin.ensure_ransom_decoys")
            return []

    def remove_ransom_decoys(self, paths=None, profile=None, drive_roots=None):
        try:
            if paths is None:
                paths = [
                    path
                    for path, _ in self._ransom_decoy_targets(profile, drive_roots)
                ]
            return remove_decoy_files(paths)
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin.remove_ransom_decoys")
            return []

    def _ransom_signature_state(self, file_path):
        if not file_path or not os.path.isfile(file_path):
            return None
        try:
            properties = getattr(self, "properties", None)
            signer = getattr(properties, "signer", None)
            if signer is None or not hasattr(signer, "WinVerifyTrust"):
                return None
            return bool(signer.sign_verify(file_path))
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin._ransom_signature_state")
            return None

    def _ransom_history_parent(self, pid, name=None):
        history = getattr(self, "threat_history", None)
        if history is None:
            return None
        try:
            expected_name = (name or "").lower()
            with history.lock:
                actor = None
                for process in reversed(list(history.processes.values())):
                    if process.get("pid") != pid:
                        continue
                    process_name = (process.get("name") or "").lower()
                    if expected_name and process_name and process_name != expected_name:
                        continue
                    actor = process
                    break
                if not actor:
                    return None
                parent = history.processes.get(actor.get("parent"))
                return parent.get("pid") if parent else None
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin._ransom_history_parent")
            return None

    @staticmethod
    def _ransom_is_shell(path):
        if not path:
            return False
        return os.path.basename(path).lower() in _SHELL_NAMES

    def _terminate_ransom_pid(self, pid, expected_path):
        handle = self.kernel32.OpenProcess(PYAS_PROCESS_SCAN_ACCESS, False, pid)
        if not handle:
            return False, None
        try:
            try:
                actual = self.norm_path(self.get_process_file(handle))
            except Exception:
                actual = ""
            if actual and expected_path and not self.path_equal(actual, expected_path):
                return False, None
            trace = self._threat_incident(pid, handle, expected_path)
            terminated = bool(
                self._terminate_process_handle(handle, pid=pid, expected_path=expected_path)
            )
            return terminated, trace
        finally:
            try:
                self.kernel32.CloseHandle(handle)
            except Exception:
                pass

    def _ransom_hash(self, path):
        if not path:
            return ""
        try:
            return self.calc_file_hash(path)
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin._ransom_hash")
            return ""

    def _block_ransom_creator(self, pid, h, process_file, parent_pid, parent_path, risk):
        parent_terminated, trace = self._terminate_ransom_pid(parent_pid, parent_path)
        child_terminated = False
        try:
            child_terminated = bool(self._terminate_process_handle(h, pid=pid))
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin._block_ransom_creator")
        success = bool(parent_terminated or child_terminated)
        self.write_log(
            "BLOCK",
            "Process Block",
            pid=parent_pid,
            source=parent_path,
            file_hash=self._ransom_hash(parent_path),
            detail=format_risk_detail(
                risk,
                extra=f"creator_pid={parent_pid}; blocked_child_pid={pid}; child={os.path.basename(process_file or '')}",
            ),
            success=success,
            threat=trace,
            block_scope="process",
        )
        return True

    def _block_ransom_ancestor(
        self, pid, h, process_file, parent_pid, parent_path, grand_pid, grand_path, risk
    ):
        grand_terminated, trace = self._terminate_ransom_pid(grand_pid, grand_path)
        shell_terminated, _ = self._terminate_ransom_pid(parent_pid, parent_path)
        child_terminated = False
        try:
            child_terminated = bool(self._terminate_process_handle(h, pid=pid))
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin._block_ransom_ancestor")
        success = bool(grand_terminated or shell_terminated or child_terminated)
        self.write_log(
            "BLOCK",
            "Process Block",
            pid=grand_pid,
            source=grand_path,
            file_hash=self._ransom_hash(grand_path),
            detail=format_risk_detail(
                risk,
                extra=(
                    f"creator_pid={grand_pid}; shell_pid={parent_pid}; "
                    f"blocked_child_pid={pid}; child={os.path.basename(process_file or '')}"
                ),
            ),
            success=success,
            threat=trace,
            block_scope="process",
        )
        return True

    def _check_ransom_precursor(self, pid, h, process_file, cmdline, observation=None):
        try:
            intent = detect_intent(cmdline)
            if intent["weight"] <= 0:
                return False

            if process_file:
                process_file = self.norm_path(process_file)
            signed = self._ransom_signature_state(process_file) if process_file else None
            direct = score_evidence(process_file, cmdline, signed=signed)

            if direct["verdict"] == "block":
                trace = self._threat_incident(pid, h, process_file)
                terminated = bool(self._terminate_process_handle(h, pid=pid))
                self.write_log(
                    "BLOCK",
                    "Process Block",
                    pid=pid,
                    source=process_file,
                    file_hash=self._ransom_hash(process_file),
                    detail=format_risk_detail(direct, extra=f"blocked_child_pid={pid}"),
                    success=terminated,
                    threat=trace,
                    block_scope="process",
                )
                return True

            if direct["score"] >= WATCH_SCORE:
                self.write_log(
                    "INFO",
                    "Ransomware Score",
                    pid=pid,
                    source=process_file,
                    detail=format_risk_detail(direct),
                    success=True,
                    ui_visible=False,
                )

            if intent["weight"] < 35:
                return False

            parent_pid = None
            if observation and len(observation) >= 2:
                parent_pid = observation[1]
            if not parent_pid or parent_pid <= 4 or parent_pid == pid:
                return False

            parent_name, parent_path, _ = self.get_exe_info(parent_pid, include_identity=True)
            if not parent_path:
                return False
            parent_path = self.norm_path(parent_path)
            if (
                self.path_equal(parent_path, self.file_pyas)
                or self.is_in_whitelist(parent_path)
            ):
                return False

            parent_signed = self._ransom_signature_state(parent_path)
            parent_risk = score_evidence(
                parent_path, "", signed=parent_signed, child_intent=intent
            )
            if parent_risk["verdict"] == "block":
                return self._block_ransom_creator(
                    pid, h, process_file, parent_pid, parent_path, parent_risk
                )

            if not self._ransom_is_shell(parent_path):
                return False

            grand_pid = self._ransom_history_parent(parent_pid, parent_name)
            if not grand_pid or grand_pid <= 4 or grand_pid in (pid, parent_pid):
                return False

            grand_name, grand_path, _ = self.get_exe_info(grand_pid, include_identity=True)
            if not grand_path:
                return False
            grand_path = self.norm_path(grand_path)
            if (
                self.path_equal(grand_path, self.file_pyas)
                or self.is_in_whitelist(grand_path)
            ):
                return False

            grand_signed = self._ransom_signature_state(grand_path)
            grand_risk = score_evidence(
                grand_path, "", signed=grand_signed, child_intent=intent
            )
            if grand_risk["verdict"] == "block":
                return self._block_ransom_ancestor(
                    pid,
                    h,
                    process_file,
                    parent_pid,
                    parent_path,
                    grand_pid,
                    grand_path,
                    grand_risk,
                )
            return False
        except Exception:
            log_exception("PYAS_RansomGuard.RansomGuardMixin._check_ransom_precursor")
            return False
