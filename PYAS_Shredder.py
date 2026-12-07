from contextlib import contextmanager, ExitStack
import ctypes
from ctypes import wintypes as wt
import hashlib
import os
from pathlib import Path
import stat
import struct
import threading
import time
from uuid import uuid4

from PYAS_Diagnostics import log_exception
from PYAS_WindowsPaths import _FileInformation, _WindowsFileSecurity


MAX_SHRED_ITEMS = 10000
WRITE_CHUNK = 1024 * 1024
ERROR_MORE_DATA = 234
FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_READ_ATTRIBUTES = 0x0080
DELETE = 0x10000
SYNCHRONIZE = 0x100000
FILE_IO_ACCESS = SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA | FILE_WRITE_DATA
FILE_SHARE_ERRORS = (32, 33, 1224)
INVALID_HANDLE = ctypes.c_void_p(-1).value
EXTENDED_PATH = "\\\\?\\"
UNSUPPORTED_ATTRIBUTES = (stat.FILE_ATTRIBUTE_REPARSE_POINT |
                          stat.FILE_ATTRIBUTE_SPARSE_FILE |
                          stat.FILE_ATTRIBUTE_COMPRESSED |
                          stat.FILE_ATTRIBUTE_ENCRYPTED)

CONFIRMATIONS = {
    "traditional_switch": (
        "檔案粉碎",
        "確定要覆寫並永久刪除 {count} 個檔案嗎？此操作無法復原。",
        "確定要解鎖 {count} 個檔案嗎？占用檔案的應用程式可能被強制關閉，未儲存的變更可能遺失。",
    ),
    "simplified_switch": (
        "文件粉碎",
        "确定要覆盖并永久删除 {count} 个文件吗？此操作无法撤销。",
        "确定要解锁 {count} 个文件吗？占用文件的应用可能被强制关闭，未保存的修改可能丢失。",
    ),
    "english_switch": (
        "File Shredder",
        "Overwrite and permanently delete {count} files? This cannot be undone.",
        "Unlock {count} files? Applications using them may be forced to close and unsaved changes may be lost.",
    ),
    "japanese_switch": (
        "ファイルシュレッダー",
        "{count} 個のファイルを上書きして完全に削除しますか？この操作は元に戻せません。",
        "{count} 個のファイルのロックを解除しますか？使用中のアプリが強制終了し、未保存の変更が失われる場合があります。",
    ),
    "korean_switch": (
        "파일 분쇄",
        "파일 {count}개를 덮어쓰고 영구 삭제하시겠습니까? 이 작업은 취소할 수 없습니다.",
        "파일 {count}개의 잠금을 해제하시겠습니까? 사용 중인 앱이 강제 종료되고 저장하지 않은 변경 사항이 손실될 수 있습니다.",
    ),
    "french_switch": (
        "Destruction de fichiers",
        "Écraser et supprimer définitivement {count} fichiers ? Cette action est irréversible.",
        "Déverrouiller {count} fichiers ? Les applications qui les utilisent peuvent être fermées de force et les modifications non enregistrées perdues.",
    ),
    "spanish_switch": (
        "Triturador de archivos",
        "¿Sobrescribir y eliminar definitivamente {count} archivos? Esta acción no se puede deshacer.",
        "¿Desbloquear {count} archivos? Las aplicaciones que los usan pueden cerrarse a la fuerza y se pueden perder los cambios sin guardar.",
    ),
    "hindi_switch": (
        "फ़ाइल श्रेडर",
        "{count} फ़ाइलों को अधिलेखित करके हमेशा के लिए हटाएँ? यह कार्रवाई वापस नहीं ली जा सकती।",
        "{count} फ़ाइलों को अनलॉक करें? उनका उपयोग कर रहे ऐप बंद हो सकते हैं और सहेजे नहीं गए बदलाव खो सकते हैं।",
    ),
    "arabic_switch": (
        "تمزيق الملفات",
        "هل تريد الكتابة فوق {count} من الملفات وحذفها نهائيًا؟ لا يمكن التراجع عن هذا الإجراء.",
        "هل تريد إلغاء قفل {count} من الملفات؟ قد تُغلق التطبيقات التي تستخدمها قسرًا وتُفقد التغييرات غير المحفوظة.",
    ),
    "russian_switch": (
        "Уничтожение файлов",
        "Перезаписать и безвозвратно удалить файлы ({count})? Это действие нельзя отменить.",
        "Разблокировать файлы ({count})? Использующие их приложения могут быть принудительно закрыты, а несохранённые изменения потеряны.",
    ),
    "slovenian_switch": (
        "Uničevalnik datotek",
        "Prepišem in trajno izbrišem datoteke ({count})? Tega dejanja ni mogoče razveljaviti.",
        "Odklenem datoteke ({count})? Programi, ki jih uporabljajo, se lahko prisilno zaprejo in neshranjene spremembe se lahko izgubijo.",
    ),
    "german_switch": (
        "Datei-Schredder",
        "{count} Dateien überschreiben und endgültig löschen? Das kann nicht rückgängig gemacht werden.",
        "{count} Dateien entsperren? Programme, die sie verwenden, werden möglicherweise zwangsweise beendet. Ungespeicherte Änderungen können verloren gehen.",
    ),
}


class _UniqueProcess(ctypes.Structure):
    _fields_ = [("pid", wt.DWORD), ("created", wt.FILETIME)]


class _LockingProcess(ctypes.Structure):
    _fields_ = [
        ("process", _UniqueProcess), ("name", wt.WCHAR * 256),
        ("service", wt.WCHAR * 64), ("kind", ctypes.c_int),
        ("status", wt.ULONG), ("session", wt.DWORD), ("restartable", wt.BOOL),
    ]


class _BasicFileInformation(ctypes.Structure):
    _fields_ = [("timestamps", ctypes.c_longlong * 4), ("attributes", wt.DWORD)]


def _locking_processes(path):
    rm = ctypes.WinDLL("Rstrtmgr", use_last_error=True, winmode=0x800)
    rm.RmStartSession.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD, wt.LPWSTR]
    rm.RmRegisterResources.argtypes = [wt.DWORD, wt.UINT, ctypes.POINTER(wt.LPCWSTR),
                                      wt.UINT, ctypes.POINTER(_UniqueProcess), wt.UINT,
                                      ctypes.POINTER(wt.LPCWSTR)]
    rm.RmGetList.argtypes = [wt.DWORD, ctypes.POINTER(wt.UINT), ctypes.POINTER(wt.UINT),
                            ctypes.POINTER(_LockingProcess), ctypes.POINTER(wt.DWORD)]
    rm.RmEndSession.argtypes = [wt.DWORD]
    session = wt.DWORD()
    error = rm.RmStartSession(ctypes.byref(session), 0, ctypes.create_unicode_buffer(33))
    if error:
        raise ctypes.WinError(error)
    try:
        paths = (wt.LPCWSTR * 1)(str(path))
        error = rm.RmRegisterResources(session, 1, paths, 0, None, 0, None)
        if error:
            raise ctypes.WinError(error)
        needed, count, reboot = wt.UINT(), wt.UINT(), wt.DWORD()
        processes = None
        for _ in range(4):
            error = rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                                 processes, ctypes.byref(reboot))
            if error == 0:
                return list(processes[:count.value]) if count.value else []
            if error != ERROR_MORE_DATA:
                raise ctypes.WinError(error)
            count.value = needed.value
            processes = (_LockingProcess * count.value)()
        raise ctypes.WinError(ERROR_MORE_DATA)
    finally:
        rm.RmEndSession(session)


def _file_identity(info):
    return (info.volume, (info.index_high << 32) | info.index_low,
            (info.creation.dwHighDateTime << 32) | info.creation.dwLowDateTime)


@contextmanager
def _open_shred_file(kernel, path, mode="metadata", stream=""):
    access, share = {
        "metadata": (0x80, 7),
        "attributes": (0x180, 7),
        "probe": (SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA, 0),
        "shred": (FILE_IO_ACCESS | DELETE, 0),
        "stream": (FILE_IO_ACCESS, 4),
    }[mode]
    flags = 0x00200000 | (0x80000000 if mode in ("shred", "stream") else 0)
    requested = EXTENDED_PATH + str(path)
    retry_delays = (0.05, 0.10, 0) if mode in ("shred", "stream") else (0,)
    for delay in retry_delays:
        handle = kernel.CreateFileW(requested + stream, access, share, None, 3, flags, None)
        if handle != INVALID_HANDLE:
            break
        error = ctypes.get_last_error()
        if not delay or error not in FILE_SHARE_ERRORS:
            raise ctypes.WinError(error)
        time.sleep(delay)

    try:
        if not stream:
            resolved = ctypes.create_unicode_buffer(32768)
            count = kernel.GetFinalPathNameByHandleW(handle, resolved, len(resolved), 0)
            if not 0 < count < len(resolved):
                raise ctypes.WinError(ctypes.get_last_error())
            if os.path.normcase(resolved.value) != os.path.normcase(requested):
                raise PermissionError("The file path resolves to another location.")
        info = _FileInformation()
        if not kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if (kernel.GetFileType(handle) != 1 or info.links != 1 or not _file_identity(info)[1]
                or info.attributes & (UNSUPPORTED_ATTRIBUTES | stat.FILE_ATTRIBUTE_DIRECTORY)):
            raise PermissionError("Only regular, unlinked local files are supported.")
        yield handle, info
    finally:
        kernel.CloseHandle(handle)


def _overwrite_file(kernel, handle, size):
    kernel.WriteFile.argtypes = [wt.HANDLE, wt.LPCVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.LPVOID]
    kernel.ReadFile.argtypes = [wt.HANDLE, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.LPVOID]
    kernel.FlushFileBuffers.argtypes = [wt.HANDLE]
    kernel.SetFilePointerEx.argtypes = [wt.HANDLE, ctypes.c_longlong,
                                       ctypes.POINTER(ctypes.c_longlong), wt.DWORD]
    count = wt.DWORD()
    expected = hashlib.sha256()
    remaining = size
    while remaining:
        data = os.urandom(min(remaining, WRITE_CHUNK))
        if not kernel.WriteFile(handle, data, len(data), ctypes.byref(count), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if not 0 < count.value <= len(data):
            raise OSError("Could not overwrite the complete file.")
        expected.update(data[:count.value])
        remaining -= count.value
    if not kernel.FlushFileBuffers(handle):
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.SetFilePointerEx(handle, 0, None, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    actual = hashlib.sha256()
    buffer = ctypes.create_string_buffer(WRITE_CHUNK) if size else None
    remaining = size
    while remaining:
        length = min(remaining, WRITE_CHUNK)
        if not kernel.ReadFile(handle, buffer, length, ctypes.byref(count), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if not 0 < count.value <= length:
            raise OSError("Could not read back the complete overwrite.")
        actual.update(buffer[:count.value])
        remaining -= count.value
    if actual.digest() != expected.digest():
        raise OSError("The overwrite could not be verified.")


def _data_streams(kernel, handle):
    uint = ctypes.POINTER(wt.DWORD)
    kernel.GetVolumeInformationByHandleW.argtypes = [wt.HANDLE, wt.LPWSTR, wt.DWORD,
                                                      uint, uint, uint, wt.LPWSTR, wt.DWORD]
    kernel.GetFileInformationByHandleEx.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
    flags = wt.DWORD()
    if not kernel.GetVolumeInformationByHandleW(handle, None, 0, None, None, ctypes.byref(flags), None, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    if not flags.value & 0x40000:
        return {}
    capacity = 4096
    while True:
        buffer = ctypes.create_string_buffer(capacity)
        if kernel.GetFileInformationByHandleEx(handle, 7, buffer, capacity):
            break
        error = ctypes.get_last_error()
        if error == 38:
            return {}
        if error not in (122, ERROR_MORE_DATA) or capacity >= 4 * 1024 * 1024:
            raise ctypes.WinError(error)
        capacity *= 2
    streams = {}
    offset = 0
    while True:
        following, name_length, size, _ = struct.unpack_from("<IIqq", buffer, offset)
        start = offset + 24
        end = start + name_length
        if end > capacity or name_length % 2 or size < 0:
            raise OSError("Windows reported invalid file streams.")
        name = buffer[start:end].decode("utf-16-le", errors="surrogatepass")
        if name and name != "::$DATA":
            if not (name.startswith(":") and name.endswith(":$DATA") and name.count(":") == 2
                    and not any(character in name for character in ("\\", "/", "\0"))):
                raise OSError("Windows reported an unsupported file stream.")
            streams[name] = size
        if not following:
            return streams
        if offset + following < end or offset + following + 24 > capacity:
            raise OSError("Windows reported invalid file streams.")
        offset += following


def _set_shred_attributes(kernel, handle, attributes):
    info = _BasicFileInformation()
    info.attributes = attributes or stat.FILE_ATTRIBUTE_NORMAL
    if not kernel.SetFileInformationByHandle(handle, 0, ctypes.byref(info), ctypes.sizeof(info)):
        raise ctypes.WinError(ctypes.get_last_error())


class _SelectedFileChanged(PermissionError):
    def __init__(self):
        super().__init__("The selected file identity has changed.")


class _ShredderFailure(OSError):
    def __init__(self, stage, error, overwriting=False, restore_error=None):
        super().__init__(str(error))
        self.stage = stage
        self.winerror = getattr(error, "winerror", None)
        self.overwriting = overwriting
        self.file_changed = isinstance(error, _SelectedFileChanged)
        self.restore_error = str(restore_error) if restore_error else ""


def _failure_detail(path, error, stage):
    return {
        "path": str(path),
        "message": str(error),
        "stage": getattr(error, "stage", stage),
        "winerror": getattr(error, "winerror", None),
        "overwriting": getattr(error, "overwriting", False),
        "file_changed": isinstance(error, _SelectedFileChanged) or getattr(error, "file_changed", False),
        "restore_error": getattr(error, "restore_error", ""),
    }


class ShredderMixin:
    def _init_shredder(self):
        self._shredder_lock = threading.Lock()
        self._shredder_files = {}

    def _shredder_path(self, value, kernel):
        path = Path(os.path.normpath(value))
        if (not path.is_absolute() or len(path.drive) != 2 or path.drive[1] != ":"
                or any(":" in part for part in path.parts[1:])):
            raise PermissionError("A local drive path is required.")
        kernel.GetDriveTypeW.argtypes = [wt.LPCWSTR]
        if kernel.GetDriveTypeW(path.anchor) not in (2, 3):
            raise PermissionError("A local disk is required.")
        windows = Path(self.path_system)
        windows_temp = Path(self.path_systemp)
        if (path == Path(path.anchor)
                or (path.is_relative_to(windows) and not path.is_relative_to(windows_temp))
                        or path.is_relative_to(self.path_pyas)
                or path.is_relative_to(Path(self.file_config).parent)):
            raise PermissionError("This location is protected.")
        for part in (*reversed(path.parents), path):
            if os.lstat(EXTENDED_PATH + str(part)).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError("Reparse points are not supported.")
        return path

    def _shredder_add(self, action, kernel):
        choices = self.select_files() if action == "add_file" else self.select_folder()
        known = {path: item_id for item_id, (path, _) in self._shredder_files.items()}
        failures = []

        def add(path):
            previous_id = known.get(path)
            if previous_id is None and len(known) >= MAX_SHRED_ITEMS:
                raise OSError("The pending list is full.")
            with _open_shred_file(kernel, path) as (_, info):
                identity = _file_identity(info)
                if previous_id is not None:
                    if self._shredder_files[previous_id][1] == identity:
                        return
                    del self._shredder_files[previous_id]
                item_id = uuid4().hex
                self._shredder_files[item_id] = (path, identity)
                known[path] = item_id

        def record(error, path=None):
            failures.append(_failure_detail(path or error.filename or "", error, "add"))

        for value in choices:
            try:
                path = self._shredder_path(value, kernel)
                if action == "add_file":
                    add(path)
                else:
                    for root, directories, files in os.walk(EXTENDED_PATH + str(path), onerror=record):
                        if len(known) >= MAX_SHRED_ITEMS:
                            raise OSError("The pending list is full.")
                        directory = Path(root[len(EXTENDED_PATH):])
                        for name in directories[:]:
                            child = directory / name
                            try:
                                self._shredder_path(child, kernel)
                            except OSError as error:
                                directories.remove(name)
                                record(error, child)
                        for name in files:
                            child = directory / name
                            try:
                                if len(known) >= MAX_SHRED_ITEMS:
                                    break
                                add(self._shredder_path(child, kernel))
                            except OSError as error:
                                record(error, child)
                        if len(known) >= MAX_SHRED_ITEMS:
                            raise OSError("The pending list is full.")
            except OSError as error:
                record(error, value)
        return failures

    def _shredder_confirm(self, action, selected):
        with self.lock_config:
            language = self.pyas_config.get("language")
        title, shred, unlock = CONFIRMATIONS.get(language, CONFIRMATIONS["english_switch"])
        message = (shred if action == "shred" else unlock).format(count=len(selected))
        preview = "\n".join(str(path) for path, _ in selected[:8])
        if len(selected) > 8:
            preview += f"\n… (+{len(selected) - 8})"
        return self.user32.MessageBoxW(0, f"{message}\n\n{preview}", title, 0x124) == 6

    def _unlock_shred_file(self, kernel, path, identity):
        with _open_shred_file(kernel, path) as (_, info):
            if _file_identity(info) != identity:
                raise _SelectedFileChanged()
            mode = "probe" if info.attributes & stat.FILE_ATTRIBUTE_READONLY else "shred"
        try:
            with _open_shred_file(kernel, path, mode) as (_, info):
                if _file_identity(info) != identity:
                    raise _SelectedFileChanged()
            return
        except OSError as error:
            if getattr(error, "winerror", None) not in FILE_SHARE_ERRORS:
                raise

        holders = _locking_processes(path)
        session = wt.DWORD()
        kernel.ProcessIdToSessionId.argtypes = [wt.DWORD, ctypes.POINTER(wt.DWORD)]
        kernel.IsProcessCritical.argtypes = [wt.HANDLE, ctypes.POINTER(wt.BOOL)]
        if not kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
            raise ctypes.WinError(ctypes.get_last_error())

        with _open_shred_file(kernel, path) as (_, info):
            if _file_identity(info) != identity:
                raise _SelectedFileChanged()

        for holder in holders:
            process = holder.process
            if (holder.session != session.value or holder.kind not in (0, 1, 2, 5)
                    or holder.service or process.pid in (0, 4, os.getpid())):
                continue
            handle = self.kernel32.OpenProcess(0x101001, False, process.pid)
            if not handle:
                continue
            try:
                created = (process.created.dwHighDateTime << 32) | process.created.dwLowDateTime
                critical = wt.BOOL()
                image = self.get_process_file(handle)
                if (self._process_created(handle) == str(created) and image
                        and not Path(image).is_relative_to(self.path_system)
                        and not Path(image).is_relative_to(self.path_pyas)
                        and kernel.IsProcessCritical(handle, ctypes.byref(critical)) and not critical):
                    if self._terminate_process_handle(handle, pid=process.pid, expected_path=image):
                        self.kernel32.WaitForSingleObject(handle, 2500)
            finally:
                self.kernel32.CloseHandle(handle)

        with _open_shred_file(kernel, path, mode) as (_, info):
            if _file_identity(info) != identity:
                raise _SelectedFileChanged()

    def _shred_file(self, kernel, path, identity):
        with _open_shred_file(kernel, path) as (_, info):
            if _file_identity(info) != identity:
                raise _SelectedFileChanged()
            readonly = info.attributes & stat.FILE_ATTRIBUTE_READONLY

        with ExitStack() as readonly_scope:
            attribute_handle = None
            if readonly:
                attribute_handle, info = readonly_scope.enter_context(
                    _open_shred_file(kernel, path, "attributes")
                )
                if _file_identity(info) != identity:
                    raise _SelectedFileChanged()
                _set_shred_attributes(kernel, attribute_handle,
                                      info.attributes & ~stat.FILE_ATTRIBUTE_READONLY)

            overwriting = False
            stage = "open"
            try:
                with ExitStack() as open_files:
                    handle, selected = open_files.enter_context(_open_shred_file(kernel, path, "shred"))
                    if _file_identity(selected) != identity:
                        raise _SelectedFileChanged()
                    stage = "streams"
                    streams = _data_streams(kernel, handle)
                    targets = [(handle, (selected.size_high << 32) | selected.size_low)]
                    for name, size in streams.items():
                        stream_handle, stream_info = open_files.enter_context(
                            _open_shred_file(kernel, path, "stream", name)
                        )
                        if (_file_identity(stream_info) != identity
                                or ((stream_info.size_high << 32) | stream_info.size_low) != size):
                            raise PermissionError("A selected file stream has changed.")
                        targets.append((stream_handle, size))

                    stage = "overwrite"
                    for target, size in targets:
                        overwriting = True
                        _overwrite_file(kernel, target, size)
                    if _data_streams(kernel, handle) != streams:
                        raise OSError("The file's data streams changed during the overwrite.")
                    stage = "delete"
                    disposition = ctypes.c_ubyte(1)
                    if not kernel.SetFileInformationByHandle(handle, 4, ctypes.byref(disposition),
                                                             ctypes.sizeof(disposition)):
                        raise ctypes.WinError(ctypes.get_last_error())
            except OSError as error:
                restore_failure = None
                if attribute_handle is not None:
                    try:
                        _set_shred_attributes(kernel, attribute_handle, info.attributes)
                    except OSError as restore_error:
                        log_exception("PYAS_Shredder.ShredderMixin._shred_file")
                        restore_failure = restore_error
                raise _ShredderFailure(stage, error, overwriting, restore_failure) from error

    def manage_shredder(self, action, identifiers=None):
        if action not in ("add_file", "add_path", "view", "remove", "unlock", "shred", "list"):
            return None
        if identifiers is not None and (not isinstance(identifiers, list)
                                        or len(identifiers) > MAX_SHRED_ITEMS
                                        or any(not isinstance(value, str) or len(value) != 32
                                               for value in identifiers)):
            return None
        if not self._shredder_lock.acquire(blocking=False):
            return {"busy": True}

        failures, completed = [], 0
        try:
            kernel = _WindowsFileSecurity().kernel
            if action in ("add_file", "add_path"):
                failures = self._shredder_add(action, kernel)
            else:
                identifiers = [value for value in dict.fromkeys(identifiers or [])
                               if value in self._shredder_files]
                selection = [self._shredder_files[value] for value in identifiers]
                if action in ("unlock", "shred") and identifiers and not self._shredder_confirm(action, selection):
                    return {"cancelled": True}
                for value, (path, identity) in zip(identifiers, selection):
                    try:
                        if action == "remove":
                            del self._shredder_files[value]
                        elif action == "view":
                            if not self.open_file_location(str(path)):
                                raise OSError("Explorer could not locate the selected file.")
                        elif action == "unlock":
                            self._unlock_shred_file(kernel, self._shredder_path(path, kernel), identity)
                        elif action == "shred":
                            self._shred_file(kernel, self._shredder_path(path, kernel), identity)
                            del self._shredder_files[value]
                        completed += 1
                    except OSError as error:
                        failures.append(_failure_detail(path, error, "open" if action == "shred" else action))

            return {"items": [{"id": value, "path": str(path)}
                              for value, (path, _) in self._shredder_files.items()],
                    "completed": completed, "failures": failures[:20], "failure_count": len(failures)}
        except OSError as error:
            log_exception("PYAS_Shredder.ShredderMixin.manage_shredder")
            return {"failures": [_failure_detail("", error, action)], "failure_count": 1,
                    "completed": 0}
        finally:
            self._shredder_lock.release()
