from PYAS_Diagnostics import log_exception
from PYAS_WindowsPaths import find_windows_tool, known_folder, machine_state_path, read_logon_status
import os
import re
import io
import csv
import json
import sys
import winreg
import subprocess
import ctypes
import ctypes.wintypes
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor


class AutostartMixin:
    def _autostart_launcher_paths(self, sid=None):
        local = getattr(self, "path_localappdata", None) or known_folder("local")
        directory = os.path.join(local, "PYAS")
        return (
            machine_state_path("Autostart-" + sid + ".js") if sid else None,
            os.path.join(directory, "AutostartCheck.json"),
            os.path.join(directory, "AutostartStatus.json"),
        )

    def _autostart_launcher_script(self, sid, status_directory=None):
        frozen = getattr(sys, "frozen", False)
        values = {
            "taskName": "PYAS_Security_ATS_" + sid,
            "statusDirectory": status_directory,
            "userSid": sid,
            "executable": self.file_pyas if frozen else sys.executable,
            "launchArguments": "-hide" if frozen else subprocess.list2cmdline([self.file_pyas, "-hide"]),
            "workingDirectory": os.path.dirname(self.file_pyas),
        }
        return "".join("var " + key + " = " + json.dumps(value) + ";\n" for key, value in values.items()) + r"""
(function () {
    var check = WScript.Arguments.length > 0 && WScript.Arguments.Item(0) === "--check";
    var token = WScript.Arguments.length > 1 ? WScript.Arguments.Item(1) : "";
    var fso = new ActiveXObject("Scripting.FileSystemObject");
    var directory = statusDirectory || fso.GetParentFolderName(WScript.ScriptFullName);
    var path = fso.BuildPath(directory, check ? "AutostartCheck.json" : "AutostartStatus.json");
    var restored = false;
    function getTask(service) {
        var folder = service.GetFolder("\\");
        try {
            return folder.GetTask(taskName);
        } catch (missing) {
            if (check || (missing.number >>> 0) !== 0x80070002) { throw missing; }
        }
        var definition = service.NewTask(0);
        definition.RegistrationInfo.Description = "PYAS elevated autostart for the signed-in user";
        definition.Principal.UserId = userSid;
        definition.Principal.LogonType = 3;
        definition.Principal.RunLevel = 1;
        var trigger = definition.Triggers.Create(9);
        trigger.UserId = userSid;
        trigger.Delay = "PT10S";
        trigger.Enabled = true;
        var action = definition.Actions.Create(0);
        action.Path = executable;
        action.Arguments = launchArguments;
        action.WorkingDirectory = workingDirectory;
        var settings = definition.Settings;
        settings.Enabled = true;
        settings.AllowDemandStart = true;
        settings.DisallowStartIfOnBatteries = false;
        settings.StopIfGoingOnBatteries = false;
        settings.ExecutionTimeLimit = "PT0S";
        settings.MultipleInstances = 2;
        settings.RestartCount = 3;
        settings.RestartInterval = "PT1M";
        var task = folder.RegisterTaskDefinition(taskName, definition, 6, userSid, null, 3,
            "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;" + userSid + ")");
        restored = true;
        return task;
    }
    function quote(value) {
        return '"' + String(value).replace(/[\x00-\x1f\\"]/g, function (c) {
            return "\\u" + ("0000" + c.charCodeAt(0).toString(16)).slice(-4);
        }) + '"';
    }
    function report(ok, attempts, error, result) {
        try {
            if (statusDirectory && !fso.FolderExists(directory)) { fso.CreateFolder(directory); }
            var output = fso.CreateTextFile(path, true, true);
            output.Write('{"mode":' + quote(check ? "check" : "launch") +
                ',"token":' + quote(token) + ',"taskName":' + quote(taskName) +
                ',"ok":' + (ok ? "true" : "false") + ',"attempts":' + attempts +
                ',"restored":' + (restored ? "true" : "false") +
                ',"lastTaskResult":' + result + ',"error":' + quote(error) +
                ',"timestamp":' + new Date().getTime() + '}');
            output.Close();
        } catch (ignored) {}
    }
    var error = "";
    for (var attempt = 1; attempt <= (check ? 1 : 12); attempt++) {
        try {
            var service = new ActiveXObject("Schedule.Service");
            service.Connect();
            var task = getTask(service);
            if (!task.Enabled) { throw new Error("The PYAS startup task is disabled"); }
            if (!check) { task.Run(""); }
            report(true, attempt, "", task.LastTaskResult);
            WScript.Quit(check ? 42 : 0);
            return;
        } catch (failure) {
            if (!check && (failure.number >>> 0) === 0x8004131f) {
                report(true, attempt, "Already running", 267009);
                WScript.Quit(0);
                return;
            }
            error = "0x" + ("00000000" + (failure.number >>> 0).toString(16)).slice(-8) +
                ": " + (failure.description || failure.message || String(failure));
            if (!check && attempt < 12) { WScript.Sleep(2000); }
        }
    }
    report(false, check ? 1 : 12, error, -1);
    WScript.Quit(1);
})();
"""

    def _run_autostart_launcher_check(self, host, script_path, token):
        wt = ctypes.wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        security = ctypes.WinDLL("advapi32", use_last_error=True)

        class SidAndAttributes(ctypes.Structure):
            _fields_ = [("sid", wt.LPVOID), ("attributes", wt.DWORD)]

        class StartupInfo(ctypes.Structure):
            _fields_ = [
                ("size", wt.DWORD), ("reserved", wt.LPWSTR), ("desktop", wt.LPWSTR),
                ("title", wt.LPWSTR), ("x", wt.DWORD), ("y", wt.DWORD),
                ("width", wt.DWORD), ("height", wt.DWORD), ("columns", wt.DWORD),
                ("rows", wt.DWORD), ("fill", wt.DWORD), ("flags", wt.DWORD),
                ("show", wt.WORD), ("reserved_size", wt.WORD), ("reserved_bytes", wt.LPVOID),
                ("stdin", wt.HANDLE), ("stdout", wt.HANDLE), ("stderr", wt.HANDLE),
            ]

        class ProcessInfo(ctypes.Structure):
            _fields_ = [
                ("process", wt.HANDLE), ("thread", wt.HANDLE),
                ("process_id", wt.DWORD), ("thread_id", wt.DWORD),
            ]

        kernel.GetCurrentProcess.restype = wt.HANDLE
        kernel.CloseHandle.argtypes = [wt.HANDLE]
        kernel.LocalFree.argtypes = [wt.HANDLE]
        kernel.LocalFree.restype = wt.HANDLE
        kernel.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        kernel.WaitForSingleObject.restype = wt.DWORD
        kernel.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
        kernel.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
        security.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        security.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.LPVOID)]
        security.GetTokenInformation.argtypes = [
            wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD),
        ]
        security.GetSidSubAuthorityCount.argtypes = [wt.LPVOID]
        security.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
        security.GetSidSubAuthority.argtypes = [wt.LPVOID, wt.DWORD]
        security.GetSidSubAuthority.restype = ctypes.POINTER(wt.DWORD)
        security.GetLengthSid.argtypes = [wt.LPVOID]
        security.GetLengthSid.restype = wt.DWORD
        security.CreateRestrictedToken.argtypes = [
            wt.HANDLE, wt.DWORD, wt.DWORD, ctypes.POINTER(SidAndAttributes),
            wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, ctypes.POINTER(wt.HANDLE),
        ]
        security.SetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
        security.CreateProcessAsUserW.argtypes = [
            wt.HANDLE, wt.LPCWSTR, wt.LPWSTR, wt.LPVOID, wt.LPVOID, wt.BOOL,
            wt.DWORD, wt.LPVOID, wt.LPCWSTR, ctypes.POINTER(StartupInfo),
            ctypes.POINTER(ProcessInfo),
        ]

        current = wt.HANDLE()
        restricted = wt.HANDLE()
        administrators = wt.LPVOID()
        medium = wt.LPVOID()
        process = ProcessInfo()
        try:
            token_access = 0x0001 | 0x0002 | 0x0008 | 0x0080
            if not security.OpenProcessToken(kernel.GetCurrentProcess(), token_access, ctypes.byref(current)):
                raise ctypes.WinError(ctypes.get_last_error())
            if not security.ConvertStringSidToSidW("S-1-5-32-544", ctypes.byref(administrators)):
                raise ctypes.WinError(ctypes.get_last_error())
            if not security.ConvertStringSidToSidW("S-1-16-8192", ctypes.byref(medium)):
                raise ctypes.WinError(ctypes.get_last_error())
            disabled = SidAndAttributes(administrators, 0)
            disable_max_privilege = 0x0001
            lua_token = 0x0004
            if not security.CreateRestrictedToken(
                current, disable_max_privilege | lua_token, 1, ctypes.byref(disabled),
                0, None, 0, None, ctypes.byref(restricted),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            token_integrity_level = 25
            size = wt.DWORD()
            security.GetTokenInformation(restricted, token_integrity_level, None, 0, ctypes.byref(size))
            if ctypes.get_last_error() != 122 or not size.value:
                raise ctypes.WinError(ctypes.get_last_error())
            label = ctypes.create_string_buffer(size.value)
            if not security.GetTokenInformation(
                restricted, token_integrity_level, label, size, ctypes.byref(size),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            label_sid = SidAndAttributes.from_buffer(label).sid
            authority = security.GetSidSubAuthorityCount(label_sid).contents.value - 1
            level = security.GetSidSubAuthority(label_sid, authority).contents.value
            if level > 0x2000:
                integrity = SidAndAttributes(medium, 0x00000020)
                if not security.SetTokenInformation(
                    restricted, token_integrity_level, ctypes.byref(integrity),
                    ctypes.sizeof(integrity) + security.GetLengthSid(medium),
                ):
                    raise ctypes.WinError(ctypes.get_last_error())

            arguments = [host, "//B", "//Nologo", "//E:JScript", script_path, "--check", token]
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline(arguments))
            startup = StartupInfo()
            startup.size = ctypes.sizeof(startup)
            startup.desktop = r"winsta0\default"
            if not security.CreateProcessAsUserW(
                restricted, host, command, None, None, False, 0,
                None, os.path.dirname(host), ctypes.byref(startup), ctypes.byref(process),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            wait_status = kernel.WaitForSingleObject(process.process, 15000)
            if wait_status == 0x00000102:
                kernel.TerminateProcess(process.process, 1)
                raise TimeoutError("The silent logon launcher check timed out")
            if wait_status != 0:
                raise ctypes.WinError(ctypes.get_last_error())
            exit_code = wt.DWORD()
            if not kernel.GetExitCodeProcess(process.process, ctypes.byref(exit_code)):
                raise ctypes.WinError(ctypes.get_last_error())
            return exit_code.value
        finally:
            for handle in (process.thread, process.process, restricted.value, current.value):
                if handle:
                    kernel.CloseHandle(handle)
            for sid in (medium.value, administrators.value):
                if sid:
                    kernel.LocalFree(sid)

    def _set_registry_autostart(self, enable):
        run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        value_name = "PYAS_Security"

        if enable:
            sid = self._get_autostart_user_sid()
            host = find_windows_tool("wscript.exe", logon=True)
            if not host:
                raise OSError("The silent logon launcher host is unavailable")
            script_path, _, status_path = self._autostart_launcher_paths(sid)
            command = f'"{host}" //B //Nologo //E:JScript "{script_path}"'
            if len(command) > 260:
                raise OSError("The silent logon launcher command exceeds 260 characters")
            directory = os.path.dirname(script_path)
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-16", newline="\n", dir=directory,
                    suffix=".js", delete=False,
                ) as output:
                    temporary = output.name
                    output.write(self._autostart_launcher_script(sid, os.path.dirname(status_path)))
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, script_path)
                temporary = None
            finally:
                if temporary is not None:
                    os.unlink(temporary)
            token = uuid.uuid4().hex
            exit_code = self._run_autostart_launcher_check(host, script_path, token)
            if exit_code != 42:
                raise OSError(f"Silent logon launcher check failed (exit code {exit_code})")
            return self._reg_write(
                winreg.HKEY_CURRENT_USER, run_key, value_name, winreg.REG_SZ, command
            )

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as reg:
                try:
                    winreg.DeleteValue(reg, value_name)
                except FileNotFoundError:
                    pass
            return True
        except FileNotFoundError:
            return True
        except Exception:
            log_exception("PYAS_Autostart.AutostartMixin._set_registry_autostart")
            return False

    def initialize_autostart(self):
        try:
            _, _, status_path = self._autostart_launcher_paths()
            status = read_logon_status(status_path)
            if isinstance(status, dict) and status.get("mode") == "launch":
                self.write_log(
                    "INFO" if status.get("ok") is True else "WARN",
                    "Autostart Launch", detail=json.dumps(status, ensure_ascii=False),
                    success=status.get("ok") is True,
                )
        except (OSError, ValueError):
            pass
        with self.lock_update:
            with self.lock_config:
                enabled = self.pyas_config.get("autostart_switch", True)
            if not self.manage_autostart(enabled):
                self.write_log(
                    "WARN", "System",
                    detail="Autostart verification failed; keeping the requested setting for the next launch",
                    success=False,
                )

    def _get_autostart_user_sid(self):
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        user32.GetShellWindow.restype = ctypes.wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [
            ctypes.wintypes.HWND,
            ctypes.POINTER(ctypes.wintypes.DWORD),
        ]
        user32.GetWindowThreadProcessId.restype = ctypes.wintypes.DWORD
        kernel32.OpenProcess.argtypes = [
            ctypes.wintypes.DWORD,
            ctypes.wintypes.BOOL,
            ctypes.wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = ctypes.wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        advapi32.OpenProcessToken.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.wintypes.DWORD,
            ctypes.POINTER(ctypes.wintypes.HANDLE),
        ]
        advapi32.GetTokenInformation.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.wintypes.DWORD,
            ctypes.POINTER(ctypes.wintypes.DWORD),
        ]
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        hwnd = user32.GetShellWindow()

        if not hwnd:
            raise OSError("No interactive Windows desktop is available for autostart")

        pid = ctypes.wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        process = kernel32.OpenProcess(0x1000, False, pid.value)

        if not process:
            raise ctypes.WinError(ctypes.get_last_error())

        token = ctypes.wintypes.HANDLE()
        sid_string = ctypes.c_void_p()

        try:
            if not advapi32.OpenProcessToken(process, 0x0008, ctypes.byref(token)):
                raise ctypes.WinError(ctypes.get_last_error())

            size = ctypes.wintypes.DWORD()
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))

            if not size.value:
                raise ctypes.WinError(ctypes.get_last_error())

            buffer = ctypes.create_string_buffer(size.value)

            if not advapi32.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
                raise ctypes.WinError(ctypes.get_last_error())

            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents

            if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(sid_string)):
                raise ctypes.WinError(ctypes.get_last_error())

            return ctypes.wstring_at(sid_string)
        finally:
            if sid_string.value:
                kernel32.LocalFree(sid_string)

            if token.value:
                kernel32.CloseHandle(token)

            kernel32.CloseHandle(process)

    def _autostart_task_script(self, enable, sid, backup_directory=None):
        executable = self.file_pyas if getattr(sys, "frozen", False) else sys.executable
        arguments = (
            "-hide"
            if getattr(sys, "frozen", False)
            else subprocess.list2cmdline([self.file_pyas, "-hide"])
        )
        quote = lambda value: "'" + value.replace("'", "''") + "'"
        values = (
            "$ErrorActionPreference = 'Stop'; "
            f"$Sid = {quote(sid)}; $Executable = {quote(os.path.normpath(executable))}; "
            f"$Arguments = {quote(arguments)}; $WorkingDirectory = {quote(os.path.dirname(self.file_pyas))}; "
            f"$Enable = {'$true' if enable else '$false'}; "
            f"$BackupDirectory = {quote(backup_directory or '')}; "
        )
        return (
            values
            + r"""
function Resolve-Sid($UserId) {
    if ($UserId -like 'S-1-*') { return $UserId }
    return ([Security.Principal.NTAccount]::new($UserId)).Translate([Security.Principal.SecurityIdentifier]).Value
}
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($Identity.User.Value -ne $Sid) {
    throw 'The elevated account differs from the signed-in desktop user. Configure autostart while signed in as the target administrator.'
}
if (-not ([Security.Principal.WindowsPrincipal]::new($Identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required to configure elevated autostart.'
}
$Service = New-Object -ComObject 'Schedule.Service'
$Service.Connect()
$Folder = $Service.GetFolder('\')
$TaskName = 'PYAS_Security_ATS_' + $Sid
function Find-Task($Name) {
    foreach ($Task in $Folder.GetTasks(1)) {
        if ($Task.Name -eq $Name) { return $Task }
    }
    return $null
}
function Save-Task($Task) {
    $BackupPath = Join-Path $BackupDirectory ($Task.Name + '-' + [Guid]::NewGuid().ToString('N') + '.xml')
    [IO.File]::WriteAllText($BackupPath, $Task.Xml, [Text.Encoding]::UTF8)
}
function Get-TaskSecurity($Task) {
    $Sddl = if ($Task) { $Task.GetSecurityDescriptor(4) } else { 'D:(A;;FA;;;SY)(A;;FA;;;BA)' }
    $Raw = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    $Aces = @($Raw.DiscretionaryAcl)
    $ExplicitDeny = @($Aces | Where-Object { -not $_.IsInherited -and $_.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied })
    $ExplicitOther = @($Aces | Where-Object { -not $_.IsInherited -and $_.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessDenied })
    $Inherited = @($Aces | Where-Object { $_.IsInherited })
    $Ordered = [Security.AccessControl.RawAcl]::new($Raw.DiscretionaryAcl.Revision, $Aces.Count)
    foreach ($Ace in ($ExplicitDeny + $ExplicitOther + $Inherited)) {
        $Ordered.InsertAce($Ordered.Count, $Ace)
    }
    $Raw.DiscretionaryAcl = $Ordered
    $Security = [Security.AccessControl.CommonSecurityDescriptor]::new($false, $false, $Raw)
    $Security.DiscretionaryAcl.AddAccess(
        [Security.AccessControl.AccessControlType]::Allow,
        [Security.Principal.SecurityIdentifier]::new($Sid), 0x1200a9,
        [Security.AccessControl.InheritanceFlags]::None,
        [Security.AccessControl.PropagationFlags]::None)
    return $Security.GetSddlForm([Security.AccessControl.AccessControlSections]::Access)
}
function Test-TaskAccess($Task) {
    $Security = [Security.AccessControl.RawSecurityDescriptor]::new($Task.GetSecurityDescriptor(4))
    foreach ($Ace in $Security.DiscretionaryAcl) {
        if ($Ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and
            $Ace.SecurityIdentifier.Value -eq $Sid -and ($Ace.AccessMask -band 0x1200a9) -eq 0x1200a9) {
            return $true
        }
    }
    return $false
}
function Test-Task($Task) {
    if (-not $Task -or -not $Task.Enabled) { return $false }
    $Definition = $Task.Definition
    if ($Definition.Actions.Count -ne 1 -or $Definition.Triggers.Count -ne 1) { return $false }
    $Action = $Definition.Actions.Item(1)
    $Trigger = $Definition.Triggers.Item(1)
    $Settings = $Definition.Settings
    return ((Resolve-Sid $Definition.Principal.UserId) -eq $Sid -and
        $Definition.Principal.LogonType -eq 3 -and $Definition.Principal.RunLevel -eq 1 -and
        $Action.Type -eq 0 -and $Action.Path -eq $Executable -and
        $Action.Arguments -eq $Arguments -and $Action.WorkingDirectory -eq $WorkingDirectory -and
        $Trigger.Type -eq 9 -and $Trigger.Enabled -and (Resolve-Sid $Trigger.UserId) -eq $Sid -and
        $Trigger.Delay -eq 'PT10S' -and -not $Settings.DisallowStartIfOnBatteries -and
        -not $Settings.StopIfGoingOnBatteries -and $Settings.ExecutionTimeLimit -eq 'PT0S' -and
        $Settings.AllowDemandStart -and $Settings.MultipleInstances -eq 2 -and
        $Settings.RestartCount -eq 3 -and
        $Settings.RestartInterval -eq 'PT1M' -and (Test-TaskAccess $Task))
}
$Existing = Find-Task $TaskName
$ExistingXml = if ($Existing) { $Existing.Xml } else { $null }
$ExistingSecurity = if ($Existing) { $Existing.GetSecurityDescriptor(4) } else { $null }
if ($Enable) {
    if (-not (Test-Task $Existing)) {
        if ($Existing) { Save-Task $Existing }
        $Definition = $Service.NewTask(0)
        $Definition.RegistrationInfo.Description = 'PYAS elevated autostart for the signed-in user'
        $Definition.Principal.UserId = $Sid
        $Definition.Principal.LogonType = 3
        $Definition.Principal.RunLevel = 1
        $Trigger = $Definition.Triggers.Create(9)
        $Trigger.UserId = $Sid
        $Trigger.Delay = 'PT10S'
        $Trigger.Enabled = $true
        $Action = $Definition.Actions.Create(0)
        $Action.Path = $Executable
        $Action.Arguments = $Arguments
        $Action.WorkingDirectory = $WorkingDirectory
        $Definition.Settings.Enabled = $true
        $Definition.Settings.AllowDemandStart = $true
        $Definition.Settings.DisallowStartIfOnBatteries = $false
        $Definition.Settings.StopIfGoingOnBatteries = $false
        $Definition.Settings.ExecutionTimeLimit = 'PT0S'
        $Definition.Settings.MultipleInstances = 2
        $Definition.Settings.RestartCount = 3
        $Definition.Settings.RestartInterval = 'PT1M'
        try {
            $Folder.RegisterTaskDefinition($TaskName, $Definition, 6, $Sid, $null, 3, (Get-TaskSecurity $Existing)) | Out-Null
            if (-not (Test-Task (Find-Task $TaskName))) { throw 'Autostart task verification failed' }
        } catch {
            $Failure = $_
            if ($Existing) {
                $Folder.RegisterTask($TaskName, $ExistingXml, 6, $Sid, $null, 3, $ExistingSecurity) | Out-Null
            } else {
                $Created = Find-Task $TaskName
                if ($Created) { $Folder.DeleteTask($TaskName, 0) }
            }
            throw $Failure
        }
    }
} elseif ($Existing) {
    Save-Task $Existing
    $Folder.DeleteTask($TaskName, 0)
    if (Find-Task $TaskName) { throw 'Autostart task removal verification failed' }
}
$Legacy = Find-Task 'PYAS_Security_ATS'
if ($Legacy -and (Resolve-Sid $Legacy.Definition.Principal.UserId) -eq $Sid -and
    $Legacy.Definition.Actions.Count -eq 1 -and $Legacy.Definition.Actions.Item(1).Path -eq $Executable) {
    Save-Task $Legacy
    $Folder.DeleteTask($Legacy.Name, 0)
}
@{verified=$true; taskName=$TaskName; userSid=$Sid; enabled=$Enable} | ConvertTo-Json -Compress
"""
        )

    def manage_autostart(self, enable):
        stage = "remove the previous logon command"
        try:
            if not self._set_registry_autostart(False):
                raise OSError("The previous logon command could not be removed")
            stage = "configure the scheduled task"
            sid = self._get_autostart_user_sid()
            backup_directory = machine_state_path("StartupTasks", directory=True)
            command = self._autostart_task_script(enable, sid, backup_directory)
            result = self._run_powershell(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )

            if result is None:
                raise OSError("PowerShell is unavailable; elevated autostart cannot be configured")

            if result.returncode != 0:
                raise OSError(
                    (
                        result.stderr or result.stdout or f"PowerShell exit {result.returncode}"
                    ).strip()
                )

            state = json.loads(result.stdout)

            if (
                state.get("verified") is not True
                or state.get("userSid") != sid
                or state.get("taskName") != "PYAS_Security_ATS_" + sid
                or state.get("enabled") is not bool(enable)
            ):
                raise OSError("Autostart task readback did not match the requested state")

            stage = "check and install the silent logon launcher"
            if enable and not self._set_registry_autostart(True):
                raise OSError("The silent logon launcher could not be installed")

            self.autostart_mode = "task" if enable else "disabled"
            self.write_log(
                "INFO",
                "manage_autostart",
                detail=f"Configured {self.autostart_mode}: {state['taskName']}; silent launcher={bool(enable)}",
                success=True,
            )
            return True
        except Exception as e:
            log_exception("PYAS_Autostart.AutostartMixin.manage_autostart")
            self.autostart_mode = "unavailable"
            self.write_log("WARN", "manage_autostart", detail=f"{stage}: {e}", success=False)
            return False

    def get_startup_list(self):
        return self._collect_startup_items(for_scan=False)

    def _startup_scan_paths(self):
        items = self._collect_startup_items(for_scan=True)
        seen = set()
        for item in items:
            if item["status"] != "enabled":
                continue

            if not isinstance(item.get("command"), str):
                continue
            command = os.path.expandvars(item["command"]).strip()
            if not command:
                continue

            candidates = self.extract_paths_from_cmdline(command) or [command]
            for match in re.finditer(
                r'(?:^|[\s,="])([a-z]:[\\/][^"*?<>|\r\n:]*?\.(?:exe|dll|bat|cmd|vbs|sys|com|pif))(?=[",\s]|$)',
                command,
                re.IGNORECASE,
            ):
                candidates.append(match.group(1))

            for candidate in dict.fromkeys(candidates):
                path = candidate.strip().strip('"')
                drive, tail = os.path.splitdrive(path)
                if len(drive) != 2 or not tail.startswith(("\\", "/")):
                    continue
                key = os.path.normcase(os.path.normpath(path))
                if key in seen:
                    continue
                seen.add(key)
                if os.path.isfile(path):
                    yield path

    def _collect_startup_items(self, *, for_scan):
        def item_path(command, fallback=None):
            if for_scan:
                return {"command": command}
            paths = self.extract_paths_from_cmdline(command)
            return {"path": paths[0] if paths else fallback or command}

        items = []

        def get_reg_startup():
            res = []
            paths = [
                (
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "enabled",
                ),
                (
                    winreg.HKEY_CURRENT_USER,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "enabled",
                ),
                (
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run_Disabled",
                    "disabled",
                ),
                (
                    winreg.HKEY_CURRENT_USER,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run_Disabled",
                    "disabled",
                ),
            ]

            for root, path, status in paths:
                try:
                    with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as reg:
                        i = 0

                        while True:
                            try:
                                name, val, _ = winreg.EnumValue(reg, i)
                                res.append(
                                    {
                                        "id": f"reg|{root}|{path}|{name}",
                                        "type": "type_reg",
                                        "name": name,
                                        "status": status,
                                        **item_path(val),
                                    }
                                )
                                i += 1

                            except OSError:
                                log_exception(
                                    "PYAS_Autostart.AutostartMixin.get_startup_list.get_reg_startup"
                                )
                                break
                except Exception:
                    log_exception(
                        "PYAS_Autostart.AutostartMixin.get_startup_list.get_reg_startup"
                    )
                    pass

            return res

        def get_services():
            res = []

            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services",
                    0,
                    winreg.KEY_READ,
                ) as reg:
                    i = 0

                    while True:
                        try:
                            name = winreg.EnumKey(reg, i)
                            i += 1

                            try:
                                with winreg.OpenKey(reg, name, 0, winreg.KEY_READ) as sub:
                                    stype, _ = winreg.QueryValueEx(sub, "Type")

                                    if stype not in (16, 32, 256):
                                        continue

                                    start, _ = winreg.QueryValueEx(sub, "Start")

                                    if start not in (2, 3, 4):
                                        continue

                                    path, _ = winreg.QueryValueEx(sub, "ImagePath")

                                    if path and (
                                        for_scan or not any(name in path.lower() for name in ("svchost", "windows"))
                                    ):
                                        status = "enabled" if start == 2 else "disabled"
                                        res.append(
                                            {
                                                "id": f"srv|{name}",
                                                "type": "type_srv",
                                                "name": name,
                                                "status": status,
                                                **item_path(path),
                                            }
                                        )

                            except Exception:
                                log_exception(
                                    "PYAS_Autostart.AutostartMixin.get_startup_list.get_services"
                                )
                                pass
                        except OSError:
                            log_exception(
                                "PYAS_Autostart.AutostartMixin.get_startup_list.get_services"
                            )
                            break

            except Exception:
                log_exception("PYAS_Autostart.AutostartMixin.get_startup_list.get_services")
                pass

            return res

        def get_tasks():
            res = []

            try:
                proc = self._run_windows_tool(
                    ("schtasks.exe",),
                    ["/query", "/fo", "csv", "/v"],
                    capture_output=True,
                    timeout=20,
                )

                output = ''
                if proc is not None and proc.returncode == 0:
                    try:
                        output = proc.stdout.decode('oem')
                    except UnicodeDecodeError:
                        log_exception("PYAS_Autostart.get_tasks.decode")

                if output.strip():
                    reader = csv.reader(io.StringIO(output))
                    next(reader, None)

                    for row in reader:
                        if len(row) > 8 and row[1].strip() and row[8].strip() and row[8] != "N/A":
                            name = row[1].split("\\")[-1]
                            path = row[8]
                            status = row[3]

                            if path and (for_scan or "windows" not in path.lower()):
                                res.append(
                                    {
                                        "id": f"tsk|{row[1]}",
                                        "type": "type_tsk",
                                        "name": name,
                                        "status": (
                                            "disabled"
                                            if status.lower() == "disabled"
                                            else "enabled"
                                        ),
                                        **item_path(path),
                                    }
                                )

                    return res

                command = (
                    "[Console]::OutputEncoding = [Text.UTF8Encoding]::new(); "
                    "Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { "
                    "$Action = @($_.Actions)[0]; "
                    "[pscustomobject]@{Name=$_.TaskName; FullName=($_.TaskPath + $_.TaskName); "
                    "State=[string]$_.State; Execute=$Action.Execute; Arguments=$Action.Arguments} "
                    "} | ConvertTo-Json -Compress"
                )
                proc = self._run_powershell(
                    command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20
                )

                if not proc or proc.returncode != 0 or not proc.stdout.strip():
                    return res

                task_data = json.loads(proc.stdout)

                if isinstance(task_data, dict):
                    task_data = [task_data]

                for task in task_data:
                    name = str(task.get("Name") or "").strip()
                    full_name = str(task.get("FullName") or name).strip()
                    execute = str(task.get("Execute") or "").strip()
                    arguments = str(task.get("Arguments") or "").strip()
                    command_line = " ".join(part for part in (execute, arguments) if part)

                    if not name or not command_line or (not for_scan and "windows" in command_line.lower()):
                        continue

                    status = (
                        "disabled"
                        if str(task.get("State") or "").lower() == "disabled"
                        else "enabled"
                    )
                    res.append(
                        {
                            "id": f"tsk|{full_name}",
                            "type": "type_tsk",
                            "name": name,
                            "status": status,
                            **item_path(command_line, execute),
                        }
                    )

            except Exception:
                log_exception("PYAS_Autostart.AutostartMixin.get_startup_list.get_tasks")
                pass

            return res

        with ThreadPoolExecutor(max_workers=3) as executor:
            f1 = executor.submit(get_reg_startup)
            f2 = executor.submit(get_services)
            f3 = executor.submit(get_tasks)

            items.extend(f1.result())
            items.extend(f2.result())
            items.extend(f3.result())

        return items

    def manage_startup(self, items, action):
        if action not in ("enable", "disable", "delete") or not isinstance(items, (list, tuple)):
            return False

        if not items:
            return True

        try:
            available_ids = {item["id"] for item in self.get_startup_list()}
        except Exception:
            log_exception("PYAS_Autostart.AutostartMixin.manage_startup")
            return False

        def process_item(item_id):
            if not isinstance(item_id, str) or item_id not in available_ids:
                return False

            try:
                parts = item_id.split("|", 3)
                stype = parts[0]

                if stype == "reg":
                    root, old_path, name = int(parts[1]), parts[2], parts[3]

                    if action == "delete":
                        return self._reg_delete(root, old_path, name)

                    else:
                        new_path = (
                            old_path.replace("_Disabled", "")
                            if action == "enable"
                            else (old_path if "_Disabled" in old_path else old_path + "_Disabled")
                        )

                        if old_path != new_path:
                            with winreg.OpenKey(root, old_path, 0, winreg.KEY_READ) as reg:
                                val, value_type = winreg.QueryValueEx(reg, name)

                            return self._reg_write(
                                root, new_path, name, value_type, val
                            ) and self._reg_delete(root, old_path, name)

                        return True

                elif stype == "srv":
                    name = parts[1]

                    if action == "delete":
                        result = self._run_windows_tool(
                            ("sc.exe",), ["delete", name], capture_output=True
                        )

                    else:
                        mode = "auto" if action == "enable" else "disabled"
                        result = self._run_windows_tool(
                            ("sc.exe",), ["config", name, "start=", mode], capture_output=True
                        )

                    if result is not None and result.returncode == 0:
                        return True

                    return self._manage_service_native(name, action)

                elif stype == "tsk":
                    name = item_id.partition("|")[2]
                    return self._manage_scheduled_task(name, action)

                return False

            except Exception as e:
                log_exception("PYAS_Autostart.AutostartMixin.manage_startup.process_item")
                self.write_log("WARN", "manage_startup", detail=str(e), success=False)
                return False

        with ThreadPoolExecutor(max_workers=5) as executor:
            results = list(executor.map(process_item, items))

        success = all(results) if results else True

        if not success:
            self.write_log(
                "WARN",
                "manage_startup",
                detail="One or more startup items could not be updated",
                success=False,
            )

        return success
