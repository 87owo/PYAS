import builtins
import importlib.machinery
import importlib.util
import io
import os
import sys
import types
import unittest
from unittest import mock

for dependency in ("pefile", "requests"):
    if importlib.util.find_spec(dependency) is None:
        module = types.ModuleType(dependency)
        module.__spec__ = importlib.machinery.ModuleSpec(dependency, loader=None)
        sys.modules.setdefault(dependency, module)

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import PYAS_Protect as protect


class _Kernel32:
    def __init__(
        self,
        bus_type=11,
        removable=False,
        media_hotplug=False,
        device_hotplug=False,
        query_success=True,
        hotplug_success=True,
    ):
        self.bus_type = bus_type
        self.removable = removable
        self.media_hotplug = media_hotplug
        self.device_hotplug = device_hotplug
        self.query_success = query_success
        self.hotplug_success = hotplug_success
        self.closed = []

    def CreateFileW(self, *args):
        return 100

    def DeviceIoControl(
        self,
        handle,
        control_code,
        input_buffer,
        input_size,
        output_buffer,
        output_size,
        bytes_returned,
        overlapped,
    ):
        if control_code == protect.IOCTL_STORAGE_QUERY_PROPERTY:
            if not self.query_success:
                return False

            if output_size == protect.ctypes.sizeof(protect.STORAGE_DESCRIPTOR_HEADER):
                header = protect.ctypes.cast(
                    output_buffer, protect.ctypes.POINTER(protect.STORAGE_DESCRIPTOR_HEADER)
                ).contents
                header.Size = protect.ctypes.sizeof(protect.STORAGE_DEVICE_DESCRIPTOR)
                protect.ctypes.cast(
                    bytes_returned, protect.ctypes.POINTER(protect.ctypes.wintypes.DWORD)
                ).contents.value = protect.ctypes.sizeof(header)
                return True

            descriptor = protect.ctypes.cast(
                output_buffer, protect.ctypes.POINTER(protect.STORAGE_DEVICE_DESCRIPTOR)
            ).contents
            descriptor.BusType = self.bus_type
            descriptor.RemovableMedia = self.removable
            protect.ctypes.cast(
                bytes_returned, protect.ctypes.POINTER(protect.ctypes.wintypes.DWORD)
            ).contents.value = protect.ctypes.sizeof(descriptor)
            return True

        if not self.hotplug_success:
            return False
        hotplug = protect.ctypes.cast(
            output_buffer, protect.ctypes.POINTER(protect.STORAGE_HOTPLUG_INFO)
        ).contents
        hotplug.MediaHotplug = self.media_hotplug
        hotplug.DeviceHotplug = self.device_hotplug
        protect.ctypes.cast(
            bytes_returned, protect.ctypes.POINTER(protect.ctypes.wintypes.DWORD)
        ).contents.value = protect.ctypes.sizeof(hotplug)
        return True

    def CloseHandle(self, handle):
        self.closed.append(handle)
        return True


class InternalPhysicalDriveTests(unittest.TestCase):
    def _mixin(self, **kwargs):
        mixin = protect.ProtectMixin()
        mixin.kernel32 = _Kernel32(**kwargs)
        return mixin

    def test_accepts_non_hotplug_internal_sata_drive(self):
        mixin = self._mixin(bus_type=11)
        self.assertTrue(mixin._is_internal_physical_drive(0))
        self.assertEqual(mixin.kernel32.closed, [100])

    def test_rejects_usb_drive(self):
        self.assertFalse(self._mixin(bus_type=7)._is_internal_physical_drive(1))

    def test_rejects_hotplug_drive(self):
        self.assertFalse(
            self._mixin(bus_type=11, device_hotplug=True)._is_internal_physical_drive(2)
        )
        self.assertFalse(
            self._mixin(bus_type=11, media_hotplug=True)._is_internal_physical_drive(2)
        )
        self.assertFalse(self._mixin(bus_type=11, removable=True)._is_internal_physical_drive(2))

    def test_rejects_drive_when_detection_fails(self):
        self.assertFalse(self._mixin(query_success=False)._is_internal_physical_drive(3))
        self.assertFalse(self._mixin(hotplug_success=False)._is_internal_physical_drive(3))

    def test_backup_reads_only_internal_drives(self):
        mixin = protect.ProtectMixin()
        mixin._is_internal_physical_drive = lambda drive: drive in {0, 2}
        mbr = bytes(510) + b"\x55\xAA"

        with mock.patch.object(
            builtins, "open", side_effect=lambda *args, **kwargs: io.BytesIO(mbr)
        ) as open_mock:
            mixin.backup_mbr(max_drives=4)

        self.assertEqual(mixin.mbr_backup, {0: mbr, 2: mbr})
        self.assertEqual(
            [call.args[0] for call in open_mock.call_args_list],
            [r"\\.\PhysicalDrive0", r"\\.\PhysicalDrive2"],
        )


if __name__ == "__main__":
    unittest.main()
