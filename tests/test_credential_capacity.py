"""R4 idle-leaf retirement under family pressure; native proof is separate."""
import contextlib
import io
import json
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from chakravyuh.credential_inventory import CredentialManager, metadata_failures
from chakravyuh.runtime import RuntimeFailure


class Result:
    def __init__(self, rows): self.rows = rows
    def fetchall(self): return self.rows
    def fetchone(self): return self.rows[0] if self.rows else None


class Registry:
    def __init__(self, rows): self.rows = rows
    @contextlib.contextmanager
    def connect(self): yield self
    def execute(self, *a): return Result(self.rows)


class CapacityTests(unittest.TestCase):
    def test_metadata_diagnostics_identify_each_failure_without_values(self):
        good = {'policies': ['policy'], 'num_uses': 0, 'renewable': False,
                'explicit_max_ttl': 30, 'ttl': 29}
        self.assertEqual(metadata_failures(200, {'data': good}, 'policy'), [])
        for field, value in [('policies', ['private-policy']), ('num_uses', 1),
                             ('renewable', True), ('explicit_max_ttl', 31),
                             ('ttl', 0), ('ttl', 'private-value')]:
            with self.subTest(field=field, value=value):
                data = dict(good, **{field: value})
                self.assertEqual(metadata_failures(200, {'data': data}, 'policy'), [field])
        self.assertEqual(metadata_failures(503, {'data': good}, 'policy'), ['lookup_status'])
        self.assertEqual(metadata_failures(200, None, 'policy'),
                         ['policies', 'num_uses', 'renewable', 'explicit_max_ttl', 'ttl'])

    def manager(self, entries, states):
        manager = object.__new__(CredentialManager)
        manager.entries = entries
        manager.current = {entry['key']: handle for handle, entry in entries.items()}
        manager.registry = Registry([{'id': handle, 'phase': phase} for handle, phase in states.items()])
        manager.retire = Mock()
        manager._drop_closed_entry = Mock()
        return manager

    def test_pressure_skips_needed_and_active_but_retires_idle_others(self):
        needed = ('f' * 32, 1, 'customer_a', 'decrypt')
        entries = {
            'a' * 32: {'key': needed, 'users': 0, 'eligible_until': 1e18, 'row': {'id': 'a' * 32}},
            'b' * 32: {'key': ('e' * 32, 1, 'customer_a', 'decrypt'), 'users': 1, 'eligible_until': 1e18, 'row': {'id': 'b' * 32}},
            'c' * 32: {'key': ('d' * 32, 1, 'customer_b', 'decrypt'), 'users': 0, 'eligible_until': 1e18, 'row': {'id': 'c' * 32}},
        }
        manager = self.manager(entries, {h: 'active' for h in entries})
        manager._retire_idle({'family': 'f' * 32, 'epoch': 1}, needed, pressure=True)
        retired = [call.args[0]['id'] for call in manager.retire.call_args_list]
        self.assertEqual(retired, ['c' * 32])
        self.assertNotIn('a' * 32, retired)
        self.assertNotIn('b' * 32, retired)

    def test_pressure_is_bounded_to_four_retirements(self):
        entries = {str(i).zfill(32): {'key': (str(i).zfill(32), 1, 'customer_a', 'decrypt'),
                                      'users': 0, 'eligible_until': 1e18, 'row': {'id': str(i).zfill(32)}}
                   for i in range(1, 8)}
        manager = self.manager(entries, {h: 'active' for h in entries})
        manager._retire_idle({'family': 'f' * 32, 'epoch': 1}, ('f' * 32, 1, 'customer_a', 'decrypt'), pressure=True)
        self.assertEqual(manager.retire.call_count, 4)

    def test_needed_expired_or_closed_entry_is_retired(self):
        key = ('f' * 32, 1, 'customer_a', 'decrypt')
        for pressure in (False, True):
            for expiry, phase in ((0, 'active'), (1e18, 'closed')):
                with self.subTest(pressure=pressure, expiry=expiry, phase=phase):
                    handle = 'a' * 32
                    entry = {'key': key, 'users': 0, 'eligible_until': expiry,
                             'row': {'id': handle}}
                    manager = self.manager({handle: entry}, {handle: phase})
                    manager._drop_closed_entry = CredentialManager._drop_closed_entry.__get__(manager)
                    manager._retire_idle({'family': key[0], 'epoch': 1}, key, pressure=pressure)
                    manager.retire.assert_called_once_with(entry['row'])
                    self.assertEqual(manager.entries, {})
                    self.assertEqual(manager.current, {})

    def test_closed_cached_entry_refresh_does_not_accumulate(self):
        # Simulate repeated closed-cache refreshes through acquire; the native
        # Vault/DB behavior is covered separately by the integration probe.
        identity = {'family': 'f' * 32, 'epoch': 1}
        key = (identity['family'], 1, 'customer_a', 'decrypt')
        manager = object.__new__(CredentialManager)
        manager.entries = {}
        manager.current = {}
        manager.operations = {}
        manager.ready, manager.lease = True, 1
        manager.lock = threading.Lock()
        manager.changed = threading.Condition(manager.lock)
        manager.admission = threading.BoundedSemaphore(8)
        manager.retire = Mock()
        manager._counts = Mock(return_value={'total': 0, 'live': 0, 'families': 0, 'own': 0})
        registry = Mock(instance='fixture')
        registry.require_guard.return_value = identity
        db = Mock()
        @contextlib.contextmanager
        def connect(): yield db
        registry.connect = connect
        def execute(sql, args=()):
            if sql.startswith('SELECT family,epoch'):
                return Result([dict(family=key[0], epoch=1, instance='fixture', closed_at=None,
                                    resources={'target': key[2], 'action': 'read'}, cached_phase='closed')])
            if sql.startswith('SELECT id,phase'):
                return Result([{'id': handle, 'phase': 'closed'} for handle in manager.entries])
            if sql.startswith('UPDATE sessions.crypto_handles SET accessor'):
                return Result([{'id': args[1]}])
            return Result([])
        db.execute.side_effect = execute
        manager.registry = registry
        policy = 'family-v1-decrypt-customer_a'
        auth = {'policies': [policy], 'token_policies': [policy], 'orphan': False,
                'token_type': 'service', 'num_uses': 0, 'renewable': False,
                'lease_duration': 30, 'accessor': 'fixture-accessor', 'client_token': 'fixture-token'}
        metadata = {'policies': [policy], 'num_uses': 0, 'renewable': False,
                    'explicit_max_ttl': 30, 'ttl': 30}
        controller = Mock(accessor='parent')
        controller.call.side_effect = lambda method, path, body: (
            (200, {'auth': auth}, None) if path.startswith('auth/token/create/')
            else (200, {'data': metadata}, None))
        manager.issuers = Mock()
        manager.issuers.for_resource.return_value.controller.return_value = controller
        for i in range(130):
            operation = str(i)
            manager.acquire(identity, operation, 'customer_a', 'decrypt')
            self.assertEqual(len(manager.entries), 1)
            manager.release(operation)
        self.assertEqual(manager.retire.call_count, 129)
        metadata['renewable'] = True
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeFailure):
                manager.acquire(identity, 'invalid', 'customer_a', 'decrypt')
        self.assertFalse(manager.ready)
        self.assertEqual(json.loads(output.getvalue()), {'event': 'credential_metadata_validation_failed',
                                                        'failed_predicates': ['renewable']})
        with self.assertRaisesRegex(RuntimeFailure, 'credential recovery required'):
            manager.acquire(identity, 'next', 'customer_a', 'decrypt')


if __name__ == '__main__':
    unittest.main()
