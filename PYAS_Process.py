from PYAS_Diagnostics import log_exception
import os
import re
import io
import time
import ctypes
import ctypes.wintypes
from PYAS_WinAPI import (
    TCP_ESTATS_DATA_ROD,
    MIB_TCPROW_OWNER_PID,
    MEMORY_BASIC_INFORMATION,
    PROCESSENTRY32W,
    PROCESS_BASIC_INFORMATION,
    PYAS_PROCESS_TERMINATE_ACCESS,
    UNICODE_STRING,
)


_AF_INET = 2
_TCP_TABLE_OWNER_PID_ALL = 5
_TCP_STATE_ESTABLISHED = 5
_TCP_ESTATS_DATA = 1
_ERROR_INSUFFICIENT_BUFFER = 122


class ProcessMixin:
    def device_path_to_drive(self, path):
        if not path:
            return ""

        for d in range(65, 91):
            drive = f"{chr(d)}:"
            buf = ctypes.create_unicode_buffer(1024)

            if self.kernel32.QueryDosDeviceW(drive, buf, 1024) and path.startswith(buf.value):
                return path.replace(buf.value, drive, 1)

        return path

    def iter_process_images(self, h_process, cancelled=None):
        address = 0
        mbi = MEMORY_BASIC_INFORMATION()
        buf = ctypes.create_unicode_buffer(32768)
        last_base = None
        address_limit = 1 << (8 * ctypes.sizeof(ctypes.c_void_p))

        while not (cancelled and cancelled()):
            if not self.kernel32.VirtualQueryEx(
                h_process, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)
            ):
                break

            next_address = (mbi.BaseAddress or 0) + mbi.RegionSize
            if next_address <= address or next_address >= address_limit:
                break

            if mbi.State == 0x1000 and mbi.Type == 0x1000000 and mbi.AllocationBase != last_base:
                length = self.psapi.GetMappedFileNameW(
                    h_process, ctypes.c_void_p(address), buf, len(buf)
                )
                if 0 < length < len(buf):
                    last_base = mbi.AllocationBase
                    path = buf.value
                    if path.startswith("\\"):
                        path = self.device_path_to_drive(path)
                    path = self.norm_path(path)
                    if path:
                        yield path

            address = next_address

    def get_exe_info(self, pid, include_identity=False):
        name, file_path, created = None, None, None
        h = self.kernel32.OpenProcess(0x1000, False, pid)

        if h:
            try:
                buf = ctypes.create_unicode_buffer(1024)
                size = ctypes.wintypes.DWORD(1024)

                if self.kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    file_path = self.norm_path(buf.value)

                    if file_path:
                        name = os.path.basename(file_path)

                elif self.psapi.GetProcessImageFileNameW(h, buf, 1024):
                    file_path = self.norm_path(self.device_path_to_drive(buf.value))

                    if file_path:
                        name = os.path.basename(file_path)

                if include_identity:
                    created = self._process_created(h)
            finally:
                self.kernel32.CloseHandle(h)

        return (name, file_path, created) if include_identity else (name, file_path)

    def _process_created(self, handle):
        times = [ctypes.wintypes.FILETIME() for _ in range(4)]
        if not self.kernel32.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)):
            return None

        return str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)

    def get_process_file(self, h_process):
        buf = ctypes.create_unicode_buffer(1024)

        if self.psapi.GetProcessImageFileNameW(h_process, buf, 1024):
            return self.norm_path(self.device_path_to_drive(buf.value))

        return ""

    def get_process_cmdline(self, h):
        try:
            pbi = PROCESS_BASIC_INFORMATION()
            returned = ctypes.wintypes.ULONG()

            if (
                self.ntdll.NtQueryInformationProcess(
                    h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(returned)
                )
                != 0
            ):
                return ""

            if returned.value != ctypes.sizeof(pbi) or not pbi.PebBaseAddress:
                return ""

            def read_exact(address, destination):
                transferred = ctypes.c_size_t()
                capacity = ctypes.sizeof(destination)
                return (
                    bool(
                        self.kernel32.ReadProcessMemory(
                            h,
                            ctypes.c_void_p(address),
                            ctypes.byref(destination),
                            capacity,
                            ctypes.byref(transferred),
                        )
                    )
                    and transferred.value == capacity
                )

            pointer_size = ctypes.sizeof(ctypes.c_void_p)
            parameters = ctypes.c_void_p()

            if (
                not read_exact(
                    int(pbi.PebBaseAddress) + (0x20 if pointer_size == 8 else 0x10), parameters
                )
                or not parameters.value
            ):
                return ""

            descriptor = UNICODE_STRING()

            if not read_exact(parameters.value + (0x70 if pointer_size == 8 else 0x40), descriptor):
                return ""

            length = int(descriptor.Length)

            if not descriptor.Buffer or not length:
                return ""

            if length % 2 or length > descriptor.MaximumLength:
                raise ValueError("Invalid remote UTF-16 command-line length")

            buffer = (ctypes.c_ubyte * length)()

            if not read_exact(int(descriptor.Buffer), buffer):
                return ""

            return bytes(buffer).decode("utf-16-le", errors="surrogatepass")
        except Exception:
            log_exception("ProcessMixin.get_process_cmdline")
            return ""

    def extract_paths_from_cmdline(self, cmdline):
        if not cmdline:
            return []

        found = []

        for m in re.finditer(r'"([^"]+)"|\'([^\']+)\'', cmdline):
            path = m.group(1) or m.group(2)

            if re.match(r"^[A-Za-z]:\\|^\\\\", path):
                found.append(path)

        if not found:
            m = re.search(
                r'([A-Za-z]:\\[^\*?"<>\|]+\.(?:exe|dll|bat|cmd|vbs|sys|com|pif))',
                cmdline,
                re.IGNORECASE,
            )

            if m:
                found.append(m.group(1))

        if not found:
            argc = ctypes.c_int(0)
            argv = self.shell32.CommandLineToArgvW(cmdline, ctypes.byref(argc))

            if argv:
                args = [argv[i] for i in range(argc.value)]
                self.kernel32.LocalFree(ctypes.cast(argv, ctypes.c_void_p))
                patterns = [
                    r'([A-Za-z]:\\[^"\']+)',
                    r'(\\\\[^"\']+)',
                    r'(\.\\[^"\']+)',
                    r'(\./[^"\']+)',
                    r'([A-Za-z]:/[^"\']+)',
                    r"([^\s]*\\[^\s]+)",
                ]

                for arg in args:
                    for p in patterns:
                        for match in re.finditer(p, arg):
                            found.append(match.group(1).strip('"').strip("'"))

        return list(dict.fromkeys([p.strip('"').strip("'") for p in found]))

    def _enum_processes(self, include_parent=False):
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        snapshot = self.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)

        if snapshot in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            return

        try:
            if self.kernel32.Process32FirstW(snapshot, ctypes.byref(pe)):
                while True:
                    process = (pe.th32ProcessID, pe.szExeFile)
                    yield (*process, pe.th32ParentProcessID) if include_parent else process

                    if not self.kernel32.Process32NextW(snapshot, ctypes.byref(pe)):
                        break
        finally:
            self.kernel32.CloseHandle(snapshot)

    def get_process_list(self):
        result = []

        for pid, exe_name in self._enum_processes():
            name, file_path, created = None, None, None

            if pid > 4:
                name, file_path, created = self.get_exe_info(pid, include_identity=True)

            if not name:
                try:
                    name = exe_name
                except Exception:
                    log_exception("PYAS_Process.ProcessMixin.get_process_list:140")
                    name = "Unknown"

            result.append({"pid": pid, "name": name, "path": file_path or "None", "created": created})

        return result

    def get_process_list_pids(self):
        return {pid for pid, _ in self._enum_processes()}

    def kill_process(self, pid, created=None):
        if type(pid) is not int or not 4 < pid <= 0xFFFFFFFF:
            return False
        if not isinstance(created, str) or not created.isascii() or not created.isdecimal():
            return False
        if len(created) > 20:
            return False

        return self._kill_process(pid, created=created)

    def _kill_process(self, pid, expected_path=None, created=None):
        try:
            h = self.kernel32.OpenProcess(PYAS_PROCESS_TERMINATE_ACCESS, False, pid)

            if h:
                try:
                    if created is not None and self._process_created(h) != created:
                        return False

                    return self._terminate_process_handle(h, pid=pid, expected_path=expected_path)
                finally:
                    self.kernel32.CloseHandle(h)

        except Exception as e:
            log_exception("PYAS_Process.ProcessMixin.kill_process:159")
            self.write_log(
                "WARN", "kill_process", pid=pid, detail=str(e), operate=True, success=False
            )

        return False

    def _tcp_rows(self):
        size = ctypes.wintypes.DWORD()
        buffer = None
        for _ in range(3):
            status = self.iphlpapi.GetExtendedTcpTable(
                buffer, ctypes.byref(size), True, _AF_INET, _TCP_TABLE_OWNER_PID_ALL, 0
            )
            if status == 0 and buffer is not None:
                offset = ctypes.sizeof(ctypes.wintypes.DWORD)
                if len(buffer) < offset:
                    break
                count = ctypes.wintypes.DWORD.from_buffer(buffer).value
                count = min(count, (len(buffer) - offset) // ctypes.sizeof(MIB_TCPROW_OWNER_PID))
                return (MIB_TCPROW_OWNER_PID * count).from_buffer(buffer, offset)
            if status != _ERROR_INSUFFICIENT_BUFFER or not size.value:
                break
            buffer = ctypes.create_string_buffer(size.value)
        return ()

    def get_connections_list(self):
        try:
            return {
                (row.dwOwningPid, row.dwRemoteAddr, row.dwRemotePort)
                for row in self._tcp_rows()
            }
        except Exception:
            log_exception("PYAS_Process.ProcessMixin.get_connections_list")
            return set()

    def _tcp_data_counters(self, row):
        # The owner-PID row starts with the five DWORDs of MIB_TCPROW.
        native_row = ctypes.byref(row)
        enabled = ctypes.c_ubyte()
        counters = TCP_ESTATS_DATA_ROD()
        args = (native_row, _TCP_ESTATS_DATA, ctypes.byref(enabled), 0, ctypes.sizeof(enabled),
                None, 0, 0, ctypes.byref(counters), 0, ctypes.sizeof(counters))
        status = self.iphlpapi.GetPerTcpConnectionEStats(*args)
        if status or not enabled.value:
            request = ctypes.c_ubyte(1)
            if self.iphlpapi.SetPerTcpConnectionEStats(
                native_row, _TCP_ESTATS_DATA, ctypes.byref(request), 0, ctypes.sizeof(request), 0
            ):
                return None
            if self.iphlpapi.GetPerTcpConnectionEStats(*args) or not enabled.value:
                return None
        return counters.DataBytesIn, counters.DataBytesOut

    def get_traffic_list(self):
        connections = {}
        totals = {}
        incomplete = set()
        current = {}
        with self.lock_traffic:
            now = time.monotonic()
            previous = self.last_tcp_counters
            elapsed = now - self.last_tcp_time if self.last_tcp_time is not None else 0
            for row in self._tcp_rows():
                pid = row.dwOwningPid
                peer = (row.dwRemoteAddr, row.dwRemotePort)
                connections.setdefault(pid, set()).add(peer)
                if row.dwState != _TCP_STATE_ESTABLISHED:
                    continue
                key = (pid, row.dwLocalAddr, row.dwLocalPort, *peer)
                counters = self._tcp_data_counters(row)
                if counters is None:
                    incomplete.add(pid)
                    continue
                current[key] = counters
                before = previous.get(key)
                if before is None or elapsed <= 0 or any(new < old for new, old in zip(counters, before)):
                    incomplete.add(pid)
                    continue
                down, up = totals.get(pid, (0, 0))
                totals[pid] = (down + counters[0] - before[0], up + counters[1] - before[1])
            self.last_tcp_counters = current
            self.last_tcp_time = now

        result = []
        for pid in self.get_process_list_pids() & connections.keys():
            if pid > 4:
                name, path, created = self.get_exe_info(pid, include_identity=True)
            else:
                name, path, created = "System", None, None
            down, up = None, None
            if pid in totals and pid not in incomplete:
                down, up = (int(value / elapsed) for value in totals[pid])
            result.append({
                "pid": pid, "name": name, "path": path or "None", "created": created,
                "down": down, "up": up, "conn": len(connections[pid]),
            })
        return result

    def _terminate_process_handle(self, handle, pid=None, expected_path=None):
        file_path = self.norm_path(self.get_process_file(handle))

        if self.path_equal(file_path, self.file_pyas):
            return False

        if expected_path and not self.path_equal(file_path, expected_path):
            return False

        return bool(self.kernel32.TerminateProcess(handle, 0))
