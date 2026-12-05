import importlib.util
import os
import sys
import types
import unittest
from unittest import mock

for dependency in ("pefile", "requests"):
    if importlib.util.find_spec(dependency) is None:
        sys.modules.setdefault(dependency, types.ModuleType(dependency))

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import PYAS_Tools as tools


class _RegistryKey:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class RegistryStartupTests(unittest.TestCase):
    def test_registry_writer_verifies_readback(self):
        mixin = tools.ToolsMixin()
        with (
            mock.patch.object(tools.winreg, "CreateKey", return_value=_RegistryKey()),
            mock.patch.object(tools.winreg, "SetValueEx"),
            mock.patch.object(
                tools.winreg, "QueryValueEx", return_value=("written", tools.winreg.REG_SZ)
            ),
        ):
            self.assertTrue(
                mixin._reg_write(
                    tools.winreg.HKEY_CURRENT_USER, "path", "name", tools.winreg.REG_SZ, "written"
                )
            )

    def test_no_registry_fallback_when_elevated_task_registration_fails(self):
        mixin = tools.ToolsMixin()
        mixin.file_pyas = r"C:\Program Files\PYAS\PYAS.exe"
        mixin._get_autostart_user_sid = mock.Mock(return_value="S-1-5-21-1001")
        mixin._run_powershell = mock.Mock(
            return_value=tools.subprocess.CompletedProcess([], 1, "", "denied")
        )
        mixin._set_registry_autostart = mock.Mock(return_value=True)
        mixin.write_log = mock.Mock()
        with mock.patch("PYAS_Autostart.machine_state_path", return_value="C:/Protected/Config.json"):
            self.assertFalse(mixin.manage_autostart(True))
        mixin._set_registry_autostart.assert_called_once_with(False)


class _Kernel32:
    def __init__(self):
        self.terminated = 0

    def TerminateProcess(self, handle, exit_code):
        self.terminated += 1
        return True


class ProcessTerminationTests(unittest.TestCase):
    def _mixin(self, process_path):
        mixin = tools.ToolsMixin()
        mixin.kernel32 = _Kernel32()
        mixin.file_pyas = r"C:\Program Files\PYAS\PYAS.exe"
        mixin.get_process_file = lambda handle: process_path
        mixin.norm_path = lambda path, **kwargs: os.path.normpath(path) if path else ""
        mixin.path_equal = lambda left, right: os.path.normcase(left or "") == os.path.normcase(
            right or ""
        )
        mixin.write_log = lambda *args, **kwargs: None
        return mixin

    def test_shared_termination_helper_refuses_to_kill_pyas(self):
        mixin = self._mixin(r"C:\Program Files\PYAS\PYAS.exe")
        self.assertFalse(mixin._terminate_process_handle(1, pid=100))
        self.assertEqual(mixin.kernel32.terminated, 0)

    def test_shared_termination_helper_validates_expected_path(self):
        mixin = self._mixin(r"C:\Program Files\Vendor\app.exe")
        self.assertFalse(
            mixin._terminate_process_handle(1, pid=100, expected_path=r"C:\Other\app.exe")
        )
        self.assertTrue(
            mixin._terminate_process_handle(
                1, pid=100, expected_path=r"C:\Program Files\Vendor\app.exe"
            )
        )
        self.assertEqual(mixin.kernel32.terminated, 1)


if __name__ == "__main__":
    unittest.main()
