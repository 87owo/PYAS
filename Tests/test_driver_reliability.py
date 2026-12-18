import ctypes
from pathlib import Path
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PYAS_Driver import DriverMixin
from PYAS_WinAPI import (
    ERROR_FLT_DELETING_OBJECT, ERROR_FLT_FILTER_NOT_FOUND, ERROR_IO_INCOMPLETE,
    ERROR_OPERATION_ABORTED, HRESULT_IO_PENDING,
)


class DriverReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.driver = DriverMixin()
        self.driver.kernel32 = mock.Mock()
        self.driver.fltlib = mock.Mock()
        self.driver.advapi32 = mock.Mock()
        self.driver.write_log = mock.Mock()
        self.driver.driver_stop_event = threading.Event()
        self.driver.lock_driver_unload = threading.RLock()
        self.driver.lock_driver = threading.RLock()

    def mock_driver_install(self):
        self.driver._ensure_driver_service = mock.Mock(return_value=(True, 0))
        self.driver._configure_driver_identity = mock.Mock(return_value=(True, 0))
        self.driver._reg_write = mock.Mock()
        self.driver._query_service_state_handle = mock.Mock(return_value=(1, 0))
        self.driver._query_driver_service_state = mock.Mock()
        self.driver._query_driver_state = mock.Mock()
        self.driver.check_system_driver = mock.Mock(return_value=True)
        self.driver.stop_system_driver = mock.Mock(return_value=True)

    def test_install_waits_for_scm_and_driver_runtime_to_be_running(self):
        self.mock_driver_install()
        self.driver._query_driver_service_state.side_effect = [2, 4, 4]
        self.driver._query_driver_state.side_effect = [1, 2]

        with mock.patch('PYAS_Driver.time.sleep'):
            self.assertTrue(self.driver.install_system_driver())

        self.driver.advapi32.StartServiceW.assert_called_once()
        self.assertEqual(self.driver._query_driver_state.call_count, 2)
        self.driver.stop_system_driver.assert_not_called()

    def test_install_reports_scm_start_failure_without_querying_runtime(self):
        self.mock_driver_install()

        def fail_start(*_):
            ctypes.set_last_error(5)
            return False

        self.driver.advapi32.StartServiceW.side_effect = fail_start

        self.assertFalse(self.driver.install_system_driver())

        self.driver._query_driver_state.assert_not_called()
        self.assertEqual(self.driver.advapi32.CloseServiceHandle.call_count, 2)
        self.assertIn('0x00000005', self.driver.write_log.call_args.kwargs['detail'])

    def test_install_cleans_up_driver_in_unload_retry_state(self):
        self.mock_driver_install()
        self.driver._query_driver_service_state.return_value = 4
        self.driver._query_driver_state.return_value = 4

        self.assertFalse(self.driver.install_system_driver())

        self.driver.stop_system_driver.assert_called_once_with()

    def test_filter_registration_distinguishes_absence_and_query_failure(self):
        self.driver.fltlib.FilterCreate.side_effect = [
            0, ERROR_FLT_DELETING_OBJECT, ERROR_FLT_FILTER_NOT_FOUND, 0x80070005
        ]
        self.assertIs(self.driver._query_filter_registration(), True)
        self.assertIs(self.driver._query_filter_registration(), True)
        self.assertIs(self.driver._query_filter_registration(), False)
        self.assertIsNone(self.driver._query_filter_registration())
        self.driver.fltlib.FilterClose.assert_called_once()

    def test_unload_success_requires_confirmed_filter_removal(self):
        self.driver._stop_driver_listener = mock.Mock(return_value=True)
        self.driver._ensure_driver_port = mock.Mock(return_value=True)
        self.driver._resume_driver_listener = mock.Mock()
        self.driver._close_driver_port = mock.Mock()
        self.driver._filter_unload_with_privilege = mock.Mock(return_value={
            'status': 0, 'authorization_failed': False, 'exception': None, 'privilege_error': 0
        })
        self.driver._query_filter_registration = mock.Mock(side_effect=[True, None, None])
        self.assertFalse(self.driver.stop_system_driver())
        self.driver._resume_driver_listener.assert_called_once()
        self.driver._close_driver_port.assert_not_called()

        self.driver._query_filter_registration.side_effect = [True, False]
        self.assertTrue(self.driver.stop_system_driver())
        self.driver._close_driver_port.assert_called_once()

    def test_listener_timeout_leaves_active_receive_port_owned_by_listener(self):
        self.driver.driver_listener_thread = mock.Mock()
        self.driver.driver_listener_thread.is_alive.return_value = True
        self.driver._close_driver_port = mock.Mock()
        self.assertFalse(self.driver._stop_driver_listener())
        self.assertTrue(self.driver.driver_stop_event.is_set())
        self.driver._close_driver_port.assert_not_called()

    def test_cancel_keeps_event_alive_until_pending_receive_completes(self):
        kernel = self.driver.kernel32
        kernel.CreateEventW.return_value = 23
        self.driver.fltlib.FilterGetMessage.return_value = HRESULT_IO_PENDING
        self.driver.driver_stop_event.set()
        kernel.CancelIoEx.return_value = False

        def complete(port, request, transferred, wait):
            self.assertTrue(wait)
            self.assertEqual(request._obj.hEvent, 23)
            kernel.CloseHandle.assert_not_called()
            code = ERROR_IO_INCOMPLETE if kernel.GetOverlappedResult.call_count == 1 else ERROR_OPERATION_ABORTED
            ctypes.set_last_error(code)
            return False

        kernel.GetOverlappedResult.side_effect = complete
        self.assertEqual(self.driver._receive_driver_message(17), ('stop', None))
        self.assertEqual(kernel.GetOverlappedResult.call_count, 2)
        kernel.CloseHandle.assert_called_once_with(23)


if __name__ == '__main__':
    unittest.main()
