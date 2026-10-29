"""R4 idle-leaf retirement under family pressure; native proof is separate."""
import contextlib
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from chakravyuh.credential_inventory import CredentialManager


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


if __name__ == '__main__':
    unittest.main()
