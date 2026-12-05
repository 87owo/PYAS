import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock
import winreg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from source_helpers import extract_class

fixture_host = mock.Mock()
Autostart = extract_class(
    ROOT, "PYAS_Autostart.py", "AutostartMixin", None,
    dict(os=os, sys=sys, subprocess=subprocess, winreg=winreg, log_exception=mock.Mock(),
         find_windows_tool=fixture_host, machine_state_path=lambda name: "C:/Protected/" + name),
)
Forward = extract_class(
    ROOT, "PYAS.py", "_MainMixin", {"forward_to_existing_instance"},
    dict(PYAS_MESSAGE_SCAN=1, PYAS_MESSAGE_SHOW=2, PYAS_MESSAGE_QUIT=4,
         PYAS_MESSAGE_DRIVER_UNLOAD=5, PYAS_MESSAGE_DRIVER_UNINSTALL=6,
         log_exception=mock.Mock()),
)


class AutostartLauncherTests(unittest.TestCase):
    def app(self):
        app = Autostart()
        app.file_pyas = r"C:\Program Files\PYAS\PYAS.exe"
        app._get_autostart_user_sid = mock.Mock(
            return_value="S-1-5-21-4079817066-215334253-331680916-1001"
        )
        app._reg_write = mock.Mock(return_value=True)
        return app



    def test_task_acl_grants_only_target_user_read_execute_and_preserves_other_rules(self):
        app = self.app()
        sid = app._get_autostart_user_sid()
        script = app._autostart_task_script(True, sid)
        helpers = script[script.index("function Get-TaskSecurity"):script.index("function Test-Task($Task)")]
        other_sid = "S-1-5-21-100-200-300-1002"
        existing = f"D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;;FR;;;{sid})(A;;FR;;;{other_sid})"
        command = (
            f"$ErrorActionPreference='Stop'; $Sid='{sid}'; " + helpers
            + f"$Task=[pscustomobject]@{{Sddl='{existing}'}}; "
            + "$Task | Add-Member ScriptMethod GetSecurityDescriptor {param($Sections) $this.Sddl}; "
            + "$Before=Test-TaskAccess $Task; $Task.Sddl=Get-TaskSecurity $Task; "
            + "$Acl=[Security.AccessControl.RawSecurityDescriptor]::new($Task.Sddl); "
            + "$Mask=($Acl.DiscretionaryAcl | Where-Object {$_.SecurityIdentifier.Value -eq $Sid}).AccessMask; "
            + "@{before=$Before; after=(Test-TaskAccess $Task); mask=$Mask; sddl=$Task.Sddl; "
            + "newTask=(Get-TaskSecurity $null)} | ConvertTo-Json -Compress"
        )
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        state = json.loads(result.stdout)
        self.assertIs(state["before"], False)
        self.assertIs(state["after"], True)
        self.assertEqual(state["mask"], 0x1200A9)
        self.assertIn(other_sid, state["sddl"])
        self.assertIn("(A;ID;FA;;;SY)", state["sddl"])
        self.assertIn("(A;ID;FA;;;BA)", state["sddl"])
        self.assertIn(sid, state["newTask"])
        self.assertNotIn(other_sid, state["newTask"])


    def test_overlong_run_command_is_rejected(self):
        app = self.app()
        app.path_localappdata = "C:/Profile"
        fixture_host.return_value = "C:/" + "w" * 240 + "/System32/wscript.exe"
        with self.assertRaisesRegex(OSError, "exceeds 260 characters"):
            app._set_registry_autostart(True)
        app._reg_write.assert_not_called()

    def test_disable_removes_launcher_without_needing_shell_or_powershell(self):
        app = self.app()
        with mock.patch.object(winreg, "OpenKey", return_value=mock.MagicMock()), \
             mock.patch.object(winreg, "DeleteValue") as delete:
            self.assertTrue(app._set_registry_autostart(False))
        self.assertEqual(delete.call_args.args[1], "PYAS_Security")
        app._get_autostart_user_sid.assert_not_called()
        app._reg_write.assert_not_called()


class HiddenSingletonTests(unittest.TestCase):
    def app(self, args):
        app = Forward()
        app.args_pyas = args
        app.find_existing_window = mock.Mock(return_value=123)
        app.send_existing_window_message = mock.Mock(return_value=True)
        app.wait_for_existing_shutdown = mock.Mock(return_value=True)
        app.user32 = mock.Mock()
        return app

    def test_duplicate_hidden_launch_exits_even_before_existing_window_is_ready(self):
        for flag in ("-h", "-hide"):
            with self.subTest(flag=flag):
                app = self.app([flag])
                self.assertEqual(app.forward_to_existing_instance(), 0)
                app.find_existing_window.assert_not_called()
                app.send_existing_window_message.assert_not_called()

    def test_manual_launch_still_opens_existing_window(self):
        app = self.app([])
        self.assertEqual(app.forward_to_existing_instance(), 0)
        app.send_existing_window_message.assert_called_once_with(123, 2, timeout=1200)

    def test_hidden_flag_does_not_swallow_scan(self):
        app = self.app(["-hide", "-scan", r"C:\sample.exe"])
        self.assertEqual(app.forward_to_existing_instance(), 0)
        app.send_existing_window_message.assert_called_once_with(123, 1, r"C:\sample.exe", timeout=1200)

    def test_hidden_flag_does_not_swallow_maintenance(self):
        for flag, message in (("-quit", 4), ("-driver-unload", 5), ("-driver-uninstall", 6)):
            with self.subTest(flag=flag):
                app = self.app(["-hide", flag])
                self.assertEqual(app.forward_to_existing_instance(), 0)
                app.send_existing_window_message.assert_called_once_with(123, message, timeout=5000)


if __name__ == "__main__":
    unittest.main()
