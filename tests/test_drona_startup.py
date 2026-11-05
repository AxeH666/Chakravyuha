"""Bounded private diagnostics do not change startup failure semantics."""
import hashlib
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from chakravyuh import runtime
from chakravyuh.drona_native import NativeControls, await_event_clock

class StartupDiagnosticsTests(unittest.TestCase):
    def test_failure_keeps_private_stderr_and_never_argv(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            stderr = 'sensitive synthetic stderr'
            with runtime.capture_runtime_failure(Path(tmp)):
                with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 17, '', stderr)):
                    with self.assertRaises(runtime.RuntimeFailure) as raised:
                        runtime.run('docker','compose','secret-fixture-argument')
            meta = raised.exception.diagnostic
            self.assertEqual(meta['executable'], 'docker')
            self.assertEqual(meta['docker_subcommand'], 'compose')
            self.assertEqual(meta['exit_code'], 17)
            self.assertNotIn('secret-fixture-argument', repr(meta))
            p = Path(meta['private_stderr'])
            self.assertEqual(p.read_text(), stderr)
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            self.assertEqual(meta['stderr_sha256'], hashlib.sha256(stderr.encode()).hexdigest())

    def test_timeout_preserved_as_failure(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            with runtime.capture_runtime_failure(Path(tmp)):
                with patch('subprocess.run', side_effect=subprocess.TimeoutExpired('docker', 1, stderr=b'timeout')):
                    with self.assertRaises(runtime.RuntimeFailure) as raised:
                        runtime.run('docker','compose')
            self.assertTrue(raised.exception.diagnostic['timed_out'])
            self.assertIsNone(raised.exception.diagnostic['exit_code'])

    def test_diagnostic_write_failure_preserves_command_failure(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            with runtime.capture_runtime_failure(Path(tmp)):
                with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 9, '', 'x')):
                    with patch('chakravyuh.backup_store.write', side_effect=OSError('fixture')):
                        with self.assertRaisesRegex(runtime.RuntimeFailure, 'exit 9') as raised:
                            runtime.run('docker','compose')
            self.assertEqual(raised.exception.diagnostic, {'capture_error_type':'OSError'})

    def test_event_clock_accepts_past_and_rejects_unresolved_future(self):
        await_event_clock({'value': {'decision': {'recorded_ns': time.time_ns() - 1}}})
        with self.assertRaises(runtime.RuntimeFailure):
            await_event_clock({'value': {'decision': {
                'recorded_ns': time.time_ns() + 10_000_000_000}}}, limit_seconds=.01)

    def test_port_preflight_failure_precedes_vault_and_case_work(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as tmp:
            fixture = {'state_dir':tmp, 'instance':'fixture'}
            controls = NativeControls()
            with (patch('chakravyuh.resource_lab.bootstrap', return_value=fixture),
                  patch('chakravyuh.backup_lab.choose_desktop_ports', side_effect=runtime.RuntimeFailure('preflight')),
                  patch('chakravyuh.resource_lab.prepare') as prepare,
                  patch('chakravyuh.business_lab.stop') as stop,
                  patch('chakravyuh.runtime.run', return_value='')):
                with self.assertRaises(runtime.RuntimeFailure): controls.start()
                prepare.assert_not_called()
                self.assertEqual(controls.last_observation['phase'], 'host_port_preflight')
                self.assertTrue(controls.close()['verified'])
                stop.assert_called_once_with(fixture)
