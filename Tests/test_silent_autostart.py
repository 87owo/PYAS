import ctypes
import ctypes.wintypes
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
import unittest
import uuid
from unittest import mock
import winreg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from source_helpers import extract_class
from PYAS_WindowsPaths import find_windows_tool, read_logon_status

fixture_state = mock.Mock()
Autostart = extract_class(
    ROOT, "PYAS_Autostart.py", "AutostartMixin", None,
    dict(os=os, sys=sys, json=json, ctypes=ctypes, tempfile=tempfile, uuid=uuid,
         subprocess=subprocess, winreg=winreg, log_exception=mock.Mock(),
         find_windows_tool=find_windows_tool, machine_state_path=fixture_state,
         read_logon_status=read_logon_status),
)
Main = extract_class(
    ROOT, "PYAS.py", "_MainMixin", {"__init__"},
    dict(threading=threading, bind_report_logging=mock.Mock()),
)


class SilentAutostartTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.app = Autostart()
        self.app.path_localappdata = self.directory.name
        self.machine_directory = Path(self.directory.name) / "machine"
        self.machine_directory.mkdir()
        fixture_state.side_effect = lambda name: str(self.machine_directory / name)
        self.app.file_pyas = r"C:\Program Files\PYAS\PYAS.exe"
        self.app._get_autostart_user_sid = mock.Mock(return_value="S-1-5-21-100-200-300-1001")
        self.app._reg_write = mock.Mock(return_value=True)
        self.app.write_log = mock.Mock()

    def check_result(self, host, launcher, token):
        self.assertEqual(Path(host).name, "wscript.exe")
        self.assertEqual(Path(launcher).parent, self.machine_directory)
        self.assertTrue(Path(launcher).is_file())
        self.assertEqual(len(token), 32)
        return 42

    def test_run_entry_is_gui_host_and_native_check_runs_before_registry_write(self):
        events = []
        def check(*args, **kwargs):
            events.append("check")
            return self.check_result(*args, **kwargs)
        self.app._run_autostart_launcher_check = mock.Mock(side_effect=check)
        self.app._reg_write.side_effect = lambda *args: events.append("write") or True
        self.assertTrue(self.app._set_registry_autostart(True))
        command = self.app._reg_write.call_args.args[-1]
        self.assertIn('wscript.exe" //B //Nologo //E:JScript', command)
        self.assertNotIn("powershell", command.lower())
        self.assertNotIn("cscript", command.lower())
        self.assertNotIn("cmd.exe", command.lower())
        self.assertNotIn("Sysnative", command)
        self.assertLessEqual(len(command), 260)
        self.assertEqual(events, ["check", "write"])

    def test_stale_check_cannot_install_a_launcher_that_did_not_run(self):
        self.app._run_autostart_launcher_check = mock.Mock(side_effect=self.check_result)
        self.assertTrue(self.app._set_registry_autostart(True))
        self.app._reg_write.reset_mock()
        self.app._run_autostart_launcher_check.side_effect = None
        self.app._run_autostart_launcher_check.return_value = 0
        with self.assertRaisesRegex(OSError, "launcher check failed"):
            self.app._set_registry_autostart(True)
        self.app._reg_write.assert_not_called()

    def test_disabled_script_host_is_a_failure_and_installs_no_run_entry(self):
        self.app._run_autostart_launcher_check = mock.Mock(return_value=1)
        with self.assertRaisesRegex(OSError, "exit code 1"):
            self.app._set_registry_autostart(True)
        self.app._reg_write.assert_not_called()

    def test_restricted_check_failure_never_falls_back_to_elevated_script_execution(self):
        self.app._run_autostart_launcher_check = mock.Mock(side_effect=OSError("token denied"))
        self.app._run_windows_tool = mock.Mock()
        with self.assertRaisesRegex(OSError, "token denied"):
            self.app._set_registry_autostart(True)
        self.app._run_windows_tool.assert_not_called()
        self.app._reg_write.assert_not_called()

    def test_host_missing_does_not_write_an_entry(self):
        with mock.patch.object(os.path, "isfile", return_value=False):
            with self.assertRaises(OSError):
                self.app._set_registry_autostart(True)
        self.app._reg_write.assert_not_called()

    def test_disable_removes_previous_powershell_entry_without_script_host(self):
        with mock.patch.object(winreg, "OpenKey", return_value=mock.MagicMock()), \
             mock.patch.object(winreg, "DeleteValue") as delete:
            self.assertTrue(self.app._set_registry_autostart(False))
        self.assertEqual(delete.call_args.args[1], "PYAS_Security")
        self.app._get_autostart_user_sid.assert_not_called()

    def test_reconcile_preserves_requested_setting_after_failure(self):
        self.app.lock_update = self.app.lock_config = threading.RLock()
        self.app.pyas_config = {"autostart_switch": True}
        self.app.manage_autostart = mock.Mock(side_effect=[False, True])
        self.app.initialize_autostart()
        self.app.initialize_autostart()
        self.assertEqual(self.app.manage_autostart.call_args_list, [mock.call(True), mock.call(True)])
        self.assertTrue(self.app.pyas_config["autostart_switch"])

    def test_restricted_gui_script_host_executes_check_without_running_task(self):
        status_directory = Path(self.directory.name) / "profile-status"
        script = self.app._autostart_launcher_script(
            self.app._get_autostart_user_sid(), str(status_directory),
        )
        harness = r'''
var nativeActiveX = ActiveXObject;
ActiveXObject = function (name) {
    if (name === "Schedule.Service") {
        return { Connect: function () {}, GetFolder: function () {
            return {GetTask: function () {return {
                Enabled: true, LastTaskResult: 0,
                Run: function () {throw new Error("Check must not run a task");}
            };}};
        }};
    }
    return new nativeActiveX(name);
};
'''
        path = Path(self.directory.name) / "launcher.js"
        path.write_text(harness + script, encoding="utf-16")
        host = Path(os.environ["SystemRoot"]) / "System32/wscript.exe"
        exit_code = self.app._run_autostart_launcher_check(str(host), str(path), "test-token")
        self.assertEqual(exit_code, 42)
        status = json.loads((status_directory / "AutostartCheck.json").read_text(encoding="utf-16"))
        self.assertTrue(status["ok"])
        self.assertEqual(status["token"], "test-token")
        self.assertEqual(status["mode"], "check")

    def test_native_scheduler_validates_missing_task_recovery_without_registering_it(self):
        sid = Autostart._get_autostart_user_sid(self.app)
        validation_name = "PYAS_ReadOnlyValidation_" + uuid.uuid4().hex
        with mock.patch.object(sys, "frozen", True, create=True):
            script = self.app._autostart_launcher_script(sid)
        harness = "var validationName=" + json.dumps(validation_name) + ";\n" + r'''
var nativeActiveX = ActiveXObject;
var nativeService = new nativeActiveX("Schedule.Service");
nativeService.Connect();
var nativeFolder = nativeService.GetFolder("\\");
var nativeFso = new nativeActiveX("Scripting.FileSystemObject");
var fixturePath = nativeFso.BuildPath(nativeFso.GetParentFolderName(WScript.ScriptFullName), "Validated.xml");
ActiveXObject = function (name) {
    if (name !== "Schedule.Service") {return new nativeActiveX(name);}
    return {
        Connect: function () {},
        NewTask: function (flags) {return nativeService.NewTask(flags);},
        GetFolder: function () {return {
            GetTask: function () {
                var missing = new Error("missing"); missing.number = -2147024894; throw missing;
            },
            RegisterTaskDefinition: function (name, definition, flags, user, password, logon, security) {
                nativeFolder.RegisterTaskDefinition(validationName, definition, 1, user, password, logon, security);
                var output = nativeFso.CreateTextFile(fixturePath, true, true);
                output.Write(definition.XmlText); output.Close();
                try {
                    nativeFolder.GetTask(validationName);
                    throw new Error("Validation unexpectedly persisted a task");
                } catch (missing) {
                    if ((missing.number >>> 0) !== 0x80070002) {throw missing;}
                }
                return {Enabled: true, LastTaskResult: 0, Run: function () {}};
            }
        };}
    };
};
'''
        path = Path(self.directory.name) / "recover.js"
        path.write_text(harness + script, encoding="utf-16")
        host = Path(os.environ["SystemRoot"]) / "System32/wscript.exe"
        result = subprocess.run(
            [str(host), "//B", "//Nologo", "//E:JScript", str(path)],
            timeout=30, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        status = json.loads((path.parent / "AutostartStatus.json").read_text(encoding="utf-16"))
        self.assertEqual(result.returncode, 0, status)
        self.assertTrue(status["ok"])
        self.assertTrue(status["restored"])
        self.assertEqual(status["mode"], "launch")
        definition = ET.fromstring((path.parent / "Validated.xml").read_text(encoding="utf-16"))
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertEqual(definition.findtext("t:Actions/t:Exec/t:Arguments", namespaces=ns), "-hide")
        self.assertEqual(definition.findtext("t:Principals/t:Principal/t:UserId", namespaces=ns), sid)
        self.assertEqual(definition.findtext("t:Principals/t:Principal/t:RunLevel", namespaces=ns), "HighestAvailable")
        self.assertEqual(definition.findtext("t:Settings/t:MultipleInstancesPolicy", namespaces=ns), "IgnoreNew")

    def run_script_fixture(self, options):
        if not shutil.which("node"):
            self.skipTest("Node is required for the failure-path script fixture")
        script = self.app._autostart_launcher_script(self.app._get_autostart_user_sid())
        harness = r'''
const fs = require('fs'), vm = require('vm');
const request = JSON.parse(fs.readFileSync(0, 'utf8')), options = request.options;
let exit = null, output = '', connects = 0, runs = 0, restores = 0, sleeps = 0;
const failure = code => { const error = new Error('fixture failure'); error.number = code; return error; };
const task = {Enabled: true, LastTaskResult: 0, Run() {
    runs++; if (options.runError) throw failure(options.runError);
}};
const definition = {RegistrationInfo: {}, Principal: {}, Settings: {},
    Triggers: {Create() {return {};}}, Actions: {Create() {return {};}}};
const service = {
    Connect() {connects++; if (connects <= (options.unavailable || 0)) throw failure(0x800706ba);},
    NewTask() {return definition;},
    GetFolder() {return {
        GetTask() {if (options.missing) throw failure(0x80070002); return task;},
        RegisterTaskDefinition(name, def, flags, user, password, logon, security) {
            restores++;
            if (options.restoreError) throw failure(options.restoreError);
            if (flags !== 6 || logon !== 3 || !security.includes(user)) throw new Error('wrong registration');
            return task;
        }
    };}
};
const args = options.check ? ['--check', 'fixture-token'] : [];
const context = {
    WScript: {Arguments: {length: args.length, Item(index) {return args[index];}},
        ScriptFullName: 'C:/fixture/Autostart.js', Quit(code) {exit = code;}, Sleep() {sleeps++;}},
    ActiveXObject: function(name) {
        if (name === 'Schedule.Service') return service;
        return {GetParentFolderName() {return 'C:/fixture';}, BuildPath(directory, name) {return directory+'/'+name;},
            CreateTextFile() {return {Write(value) {output = value;}, Close() {}};}};
    }
};
vm.runInNewContext(request.script, context, {timeout: 1000});
process.stdout.write(JSON.stringify({exit, connects, runs, restores, sleeps, status: JSON.parse(output)}));
'''
        result = subprocess.run(
            [shutil.which("node"), "-e", harness],
            input=json.dumps({"script": script, "options": options}),
            capture_output=True, text=True, encoding="utf-8", timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_cold_service_is_retried_before_starting(self):
        result = self.run_script_fixture({"unavailable": 2})
        self.assertEqual((result["exit"], result["connects"], result["runs"]), (0, 3, 1))
        self.assertEqual(result["status"]["attempts"], 3)

    def test_missing_task_is_recreated_and_started(self):
        result = self.run_script_fixture({"missing": True})
        self.assertEqual((result["exit"], result["restores"], result["runs"]), (0, 1, 1))
        self.assertTrue(result["status"]["restored"])

    def test_failed_recreation_records_error_without_claiming_success(self):
        result = self.run_script_fixture({"missing": True, "restoreError": 0x80070005})
        self.assertEqual((result["exit"], result["runs"]), (1, 0))
        self.assertFalse(result["status"]["ok"])
        self.assertIn("0x80070005", result["status"]["error"])
        self.assertEqual(result["status"]["attempts"], 12)

    def test_check_never_recreates_or_runs_a_missing_task(self):
        result = self.run_script_fixture({"missing": True, "check": True})
        self.assertEqual((result["exit"], result["restores"], result["runs"]), (1, 0, 0))

    def test_already_running_is_success_without_launching_another_task(self):
        result = self.run_script_fixture({"runError": 0x8004131f})
        self.assertEqual((result["exit"], result["runs"], result["sleeps"]), (0, 1, 0))
        self.assertTrue(result["status"]["ok"])


class EarlyAutostartTests(unittest.TestCase):
    def app(self, args):
        app = object.__new__(Main)
        app.args_pyas = args
        app.check_singleton = mock.Mock(return_value=True)
        for name in ("init_environ", "init_windll", "init_variables", "load_config", "load_logs",
                     "initialize_autostart"):
            setattr(app, name, mock.Mock())
        return app

    def test_setup_runs_before_ui_and_engine_are_created(self):
        app = self.app([])
        order = []
        app.load_config.side_effect = lambda: order.append("config")
        app.load_logs.side_effect = lambda: order.append("logs")
        app.initialize_autostart.side_effect = lambda: order.append("autostart")
        app.__init__()
        self.assertEqual(order, ["config", "logs", "autostart"])
        self.assertIsNone(app._window)

    def test_maintenance_does_not_reenable_autostart_during_uninstall(self):
        for flag in ("-quit", "-driver-unload", "-driver-uninstall"):
            with self.subTest(flag=flag):
                app = self.app([flag])
                app.__init__()
                app.initialize_autostart.assert_not_called()


if __name__ == "__main__":
    unittest.main()
