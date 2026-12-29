import atexit
from contextlib import contextmanager
import ctypes
from ctypes import wintypes as wt
from functools import lru_cache, partial
import json
import msvcrt
import os
from pathlib import Path
import stat
import time
import uuid

from PYAS_Storage import atomic_write_json

@lru_cache(maxsize=None)
def windows_directory(system=False):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel.GetSystemDirectoryW if system else kernel.GetSystemWindowsDirectoryW
    query.argtypes = [wt.LPWSTR, wt.UINT]
    query.restype = wt.UINT
    buffer = ctypes.create_unicode_buffer(32768)
    size = query(buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.value


@lru_cache(maxsize=None)
def known_folder(folder):
    identifiers = {
        "program_data": "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97",
        "program_files": "905e63b6-c1bf-494e-b29c-65b732d3d21a",
        "program_files_x64": "6d809377-6af0-444b-8957-a3773f02200e",
        "local": "f1b32785-6fba-4fcf-9d55-7b8e7f157091",
        "roaming": "3eb685db-65f9-4cf6-a03a-e3ef65729f3d",
        "profile": "5e6c858f-0e22-4760-9afe-ea3317b67173",
        "documents": "fdd39ad0-238f-46af-adb4-6c85480369c7",
        "desktop": "b4bfcc3a-db2c-424c-b029-7fe99a87c641",
        "pictures": "33e28130-4e1e-4676-835a-98395c3bc3bb",
    }
    guid = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(identifiers[folder]).bytes_le)
    path = wt.LPWSTR()
    shell = ctypes.WinDLL("shell32")
    shell.SHGetKnownFolderPath.argtypes = [wt.LPVOID, wt.DWORD, wt.HANDLE, ctypes.POINTER(wt.LPWSTR)]
    shell.SHGetKnownFolderPath.restype = ctypes.c_long
    ole = ctypes.WinDLL("ole32")
    ole.CoTaskMemFree.argtypes = [wt.LPVOID]
    try:
        status = shell.SHGetKnownFolderPath(guid, 0, None, ctypes.byref(path))
        if status != 0 or not path.value:
            raise OSError(f"Cannot resolve Windows folder {folder}: 0x{status & 0xffffffff:08x}")
        return path.value
    finally:
        ole.CoTaskMemFree(path)


def find_windows_tool(*names, logon=False):
    directories = [windows_directory(system=True)]
    windows = windows_directory()
    if not logon and ctypes.sizeof(ctypes.c_void_p) == 4:
        directories.insert(0, os.path.join(windows, "Sysnative"))
    directories.append(windows)
    for name in names:
        executable = name if name.lower().endswith(".exe") else name + ".exe"
        if executable.casefold() == "pwsh.exe":
            for folder in ("program_files_x64", "program_files"):
                try:
                    candidate = os.path.join(known_folder(folder), "PowerShell", "7", executable)
                except OSError:
                    continue
                if os.path.isfile(candidate):
                    return candidate
        else:
            for directory in directories:
                candidate = os.path.join(directory, executable)
                if os.path.isfile(candidate):
                    return candidate
    return None


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("size", wt.DWORD), ("descriptor", wt.LPVOID), ("inherit", wt.BOOL)]


class _FileInformation(ctypes.Structure):
    _fields_ = [
        ("attributes", wt.DWORD), ("creation", wt.FILETIME), ("access", wt.FILETIME),
        ("write", wt.FILETIME), ("volume", wt.DWORD), ("size_high", wt.DWORD),
        ("size_low", wt.DWORD), ("links", wt.DWORD), ("index_high", wt.DWORD),
        ("index_low", wt.DWORD),
    ]


# Retain one non-delete-sharing handle per validated system directory while
# callers use the returned paths, including after open_checked returns.
_program_data_pins = {}


class _WindowsFileSecurity:
    def __init__(self):
        self.kernel = k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.security = s = ctypes.WinDLL("advapi32", use_last_error=True)
        k.CloseHandle.argtypes = [wt.HANDLE]
        k.LocalFree.argtypes = [wt.HANDLE]
        k.LocalFree.restype = wt.HANDLE
        k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
        k.CreateFileW.restype = wt.HANDLE
        k.CreateDirectoryW.argtypes = [wt.LPCWSTR, ctypes.POINTER(_SecurityAttributes)]
        k.GetFinalPathNameByHandleW.argtypes = [wt.HANDLE, wt.LPWSTR, wt.DWORD, wt.DWORD]
        k.GetFinalPathNameByHandleW.restype = wt.DWORD
        k.GetFileType.argtypes = [wt.HANDLE]
        k.GetFileType.restype = wt.DWORD
        k.GetFileInformationByHandle.argtypes = [wt.HANDLE, ctypes.POINTER(_FileInformation)]
        k.SetFileInformationByHandle.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
        k.SetFileInformationByHandle.restype = wt.BOOL
        s.GetSecurityInfo.argtypes = [wt.HANDLE, ctypes.c_int, wt.DWORD] + [ctypes.POINTER(wt.LPVOID)] * 5
        s.GetSecurityInfo.restype = wt.DWORD
        s.ConvertSidToStringSidW.argtypes = [wt.LPVOID, ctypes.POINTER(wt.LPWSTR)]
        s.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wt.LPCWSTR, wt.DWORD, ctypes.POINTER(wt.LPVOID), ctypes.POINTER(wt.DWORD),
        ]
        s.GetSecurityDescriptorDacl.argtypes = [
            wt.LPVOID, ctypes.POINTER(wt.BOOL), ctypes.POINTER(wt.LPVOID), ctypes.POINTER(wt.BOOL),
        ]
        s.SetSecurityInfo.argtypes = [wt.HANDLE, ctypes.c_int, wt.DWORD] + [wt.LPVOID] * 4
        s.SetSecurityInfo.restype = wt.DWORD
        s.GetAce.argtypes = [wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.LPVOID)]

    def sid(self, value):
        result = wt.LPWSTR()
        if not self.security.ConvertSidToStringSidW(value, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return result.value
        finally:
            self.kernel.LocalFree(result)

    def check_acl(self, handle, forbidden, managed=False, directory=False, *, pinned_parent=False):
        trusted = {
            "S-1-5-18", "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        }
        owner, acl, descriptor = wt.LPVOID(), wt.LPVOID(), wt.LPVOID()
        error = self.security.GetSecurityInfo(
            handle, 1, 5, ctypes.byref(owner), None, ctypes.byref(acl), None, ctypes.byref(descriptor),
        )
        if error:
            raise ctypes.WinError(error)
        try:
            if not owner or not acl:
                raise PermissionError("Missing Windows file owner or DACL")
            owner_is_trusted = self.sid(owner) in trusted
            owner_rights = False
            inherit_owner_rights = False
            denied = {}
            needs_pin = False
            count = ctypes.c_ushort.from_address(acl.value + 4).value
            for index in range(count):
                ace = wt.LPVOID()
                if not self.security.GetAce(acl, index, ctypes.byref(ace)):
                    raise ctypes.WinError(ctypes.get_last_error())
                kind, flags = (ctypes.c_ubyte * 2).from_address(ace.value)
                inherit_only = bool(flags & 0x08)
                applies_to_children = managed and directory and bool(flags & 0x03)
                if kind in (6, 10, 12) or (inherit_only and not (managed and directory)):
                    continue
                if kind not in (0, 1):
                    raise PermissionError("Unsupported Windows file access rule")
                mask = wt.DWORD.from_address(ace.value + 4).value
                trustee = self.sid(ace.value + 8)
                if kind == 1:
                    if not inherit_only:
                        denied[trustee] = denied.get(trustee, 0) | (mask & _SPECIFIC_MODIFY)
                    continue
                if trustee == "S-1-3-4":
                    owner_rights |= not inherit_only
                    inherit_owner_rights |= bool(flags & 0x01)
                    if owner_is_trusted and not applies_to_children:
                        continue
                if trustee in trusted:
                    continue

                # Only earlier unconditional denies for this SID apply to this object.
                # A child can have a different owner and a different order of ACEs.
                unsafe = mask & forbidden
                if not applies_to_children and not inherit_only:
                    unsafe &= ~denied.get(trustee, 0)
                # Inherited Authenticated Users Modify includes DELETE on ProgramData
                # itself. A pinned parent cannot be renamed while PYAS uses it.
                if (pinned_parent and directory and not managed and forbidden == _DIRECTORY_REPLACE
                        and trustee == "S-1-5-11" and flags == 0x10 and mask == 0x1301BF
                        and unsafe == 0x10000):
                    needs_pin = True
                    continue
                if unsafe:
                    raise _UnsafeGrant(trustee, unsafe, index)
            if not owner_is_trusted and not (managed and not directory and owner_rights):
                raise PermissionError("Untrusted Windows file owner")
            if managed and directory and not inherit_owner_rights:
                raise PermissionError("Missing inheritable Windows owner restrictions")
            return needs_pin

        finally:
            self.kernel.LocalFree(descriptor)

    def open_checked(self, path, forbidden, read=False, directory=False, encoding="utf-8",
                     managed=False, repair_directory=False, delete=False):
        k = self.kernel
        access = 0x02000000 if repair_directory else (0x80000000 if read else 0x20000)

        if delete:
            access = 0x00010080

        program_data = (
            directory and not managed and forbidden == _DIRECTORY_REPLACE
            and path.name.casefold() == "programdata"
            and path == Path(windows_directory()).parent / "ProgramData"
            and path == Path(known_folder("program_data"))
        )
        # Try a non-delete-sharing handle for the inherited Modify case. If a
        # sharing conflict prevents pinning, require the full strict parent ACL.
        pin_parent = program_data
        if pin_parent:
            handle = k.CreateFileW(str(path), access | 0x01, 3, None, 3, 0x02200000, None)
            if handle == ctypes.c_void_p(-1).value:
                error = ctypes.get_last_error()
                if error != 32:
                    raise ctypes.WinError(error)
                pin_parent = False
        if not pin_parent:
            handle = k.CreateFileW(str(path), access, 7, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            resolved = ctypes.create_unicode_buffer(32768)
            count = k.GetFinalPathNameByHandleW(handle, resolved, len(resolved), 0)
            if not 0 < count < len(resolved):
                raise ctypes.WinError(ctypes.get_last_error())
            requested = "\\\\?\\" + str(path)
            if os.path.normcase(resolved.value) != os.path.normcase(requested):
                raise PermissionError("Windows path redirects to another location")
            if k.GetFileType(handle) != 1:
                raise PermissionError("PYAS state must be on a disk filesystem")
            info = _FileInformation()
            if not k.GetFileInformationByHandle(handle, ctypes.byref(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            if info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError("Windows path is a reparse point")
            if directory != bool(info.attributes & 0x10):
                raise PermissionError("Unexpected Windows file type")
            if not directory and not delete and info.links != 1:
                raise PermissionError("Multiple links are not allowed for PYAS state")
            if pin_parent:
                if self.check_acl(handle, forbidden, directory=True, pinned_parent=True):
                    if _program_data_pins.setdefault(path, handle) == handle:
                        atexit.register(k.CloseHandle, handle)
                        handle = None
                return
            if forbidden is not None:
                try:
                    self.check_acl(handle, forbidden, managed=managed, directory=directory)
                except PermissionError:
                    if not repair_directory:
                        raise
                    self.check_acl(handle, _DIRECTORY_REPLACE, directory=True)
                    self.protect_directory(handle)
                    self.check_acl(handle, forbidden, managed=managed, directory=directory)
            if delete:
                disposition = ctypes.c_ubyte(1)

                if not k.SetFileInformationByHandle(handle, 4, ctypes.byref(disposition),
                                                    ctypes.sizeof(disposition)):
                    raise ctypes.WinError(ctypes.get_last_error())

                return (info.size_high << 32) | info.size_low

            if read:
                descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                handle = None
                return os.fdopen(descriptor, "r", encoding=encoding)
        except _UnsafeGrant as error:
            error.filename = str(path)
            raise PermissionError("Non-administrator can modify Windows file or directory") from error
        finally:
            if handle is not None:
                k.CloseHandle(handle)

    def replace_config(self, temporary, target, *, reset=False):
        # Never import the old configuration. Retry only transient sharing violations.
        delays = iter((0.05, 0.15, 0.30))
        while True:
            try:
                self._replace_config_once(temporary, target, reset=reset)
                return
            except PermissionError as error:
                delay = next(delays, None)
                if getattr(error, "winerror", None) not in (32, 33) or delay is None:
                    raise
                time.sleep(delay)

    def check_state_file(self, target, *, reset=False):
        try:
            self.open_checked(target, None if reset else _FILE_MODIFY, managed=not reset)
        except FileNotFoundError:
            pass

    def _replace_config_once(self, temporary, target, *, reset):
        self.check_state_file(target, reset=reset)

        try:
            os.replace(temporary, target)
            return
        except PermissionError as error:
            if getattr(error, "winerror", None) != 5:
                raise

        # Windows 10 1809+: replace a read-only file without changing its permissions.
        # FileRenameInfoEx uses the temporary file's handle and leaves the old ACL untouched.
        name = str(target).encode("utf-16-le")

        class RenameInfo(ctypes.Structure):
            _fields_ = [
                ("flags", wt.DWORD), ("root", wt.HANDLE), ("length", wt.DWORD),
                ("name", ctypes.c_char * len(name)),
            ]

        info = RenameInfo()
        info.flags = 0x01 | 0x02 | 0x40  # REPLACE_IF_EXISTS | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
        info.length = len(name)
        ctypes.memmove(ctypes.addressof(info) + RenameInfo.name.offset, name, len(name))
        handle = self.kernel.CreateFileW(temporary, 0x10000, 7, None, 3, 0x00200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not self.kernel.SetFileInformationByHandle(handle, 22, ctypes.byref(info), ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self.kernel.CloseHandle(handle)

    @contextmanager
    def directory_descriptor(self):
        descriptor = wt.LPVOID()
        sddl = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;S-1-3-4)"
        if not self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield descriptor
        finally:
            self.kernel.LocalFree(descriptor)

    def create_directory(self, path):
        with self.directory_descriptor() as descriptor:
            attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            if not self.kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
                error = ctypes.get_last_error()
                if error != 183:
                    raise ctypes.WinError(error)

    def protect_directory(self, handle):
        with self.directory_descriptor() as descriptor:
            present, defaulted, acl = wt.BOOL(), wt.BOOL(), wt.LPVOID()
            if not self.security.GetSecurityDescriptorDacl(
                descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            if not present.value or not acl:
                raise PermissionError("Missing protected PYAS directory DACL")
            error = self.security.SetSecurityInfo(handle, 1, 0x80000004, None, None, acl, None)
            if error:
                raise ctypes.WinError(error)


class _UnsafeGrant(PermissionError):
    def __init__(self, sid, mask, index):
        super().__init__(13, f"ACE={index}, SID={sid}, mask=0x{mask:08X}")


_SPECIFIC_MODIFY = 0x000D0156
_FILE_MODIFY = 0x50000000 | _SPECIFIC_MODIFY
_DIRECTORY_REPLACE = 0x500D0040


def existing_directory_in_profile(value):
    if not value or not os.path.isabs(value):
        return None
    profile = Path(known_folder("profile"))
    candidate = Path(os.path.normpath(value))
    if candidate == profile or not candidate.is_relative_to(profile):
        return None
    permissions = _WindowsFileSecurity()
    try:
        for part in reversed(candidate.parents):
            if part == profile or part.is_relative_to(profile):
                permissions.open_checked(part, None, directory=True)
        permissions.open_checked(candidate, None, directory=True)
    except OSError:
        return None
    return str(candidate)


def user_temp_directory():
    candidate = existing_directory_in_profile(os.environ.get("TEMP"))
    return candidate or os.path.join(known_folder("local"), "Temp")


def machine_data_directory():
    return Path(known_folder("program_data")) / "PYAS"


def protected_data_directory(directory):
    permissions = _WindowsFileSecurity()
    for parent in reversed(directory.parents):
        permissions.open_checked(parent, _DIRECTORY_REPLACE, directory=True)
    try:
        permissions.open_checked(directory, _FILE_MODIFY, directory=True, managed=True)
    except FileNotFoundError:
        permissions.create_directory(directory)
        permissions.open_checked(directory, _FILE_MODIFY, directory=True, managed=True)
    except PermissionError:
        permissions.open_checked(
            directory, _FILE_MODIFY, directory=True, managed=True, repair_directory=True,
        )
    return permissions


def machine_state_path(name, *, directory=False, fallback=False):
    if name != os.path.basename(name) or ":" in name or name in ("", ".", ".."):
        raise ValueError("Invalid PYAS state filename")
    parent = Path(windows_directory()) / "Temp" / "PYAS" if fallback else machine_data_directory()
    permissions = protected_data_directory(parent)
    target = parent / name
    if directory:
        protected_data_directory(target)
    else:
        permissions.check_state_file(target)
    return str(target)


def write_machine_config(config, *, reset=False):
    parent = machine_data_directory()
    permissions = protected_data_directory(parent)
    target = parent / "Config.json"
    permissions.check_state_file(target, reset=reset)
    atomic_write_json(target, config, replace=partial(permissions.replace_config, reset=reset))


def reset_machine_config(defaults):
    write_machine_config(defaults, reset=True)


def remove_checked_local_path(path, directory=False):
    return _WindowsFileSecurity().open_checked(Path(path), None, directory=directory, delete=True)


def read_logon_status(path):
    with _WindowsFileSecurity().open_checked(Path(path), None, read=True, encoding="utf-16") as stream:
        return json.loads(stream.read(16384))
