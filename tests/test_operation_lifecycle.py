"""LP-02 operation-lifecycle unit tests with executor-internal fakes.

These prove control flow (fence-proof reuse, terminal atomicity, revocation
from the journal); they are not native security evidence.
"""
import json
import unittest
from unittest.mock import patch

from chakravyuh import resource_access as module
from chakravyuh.runtime import RuntimeFailure


class FakeRow(dict):
    """Dict row that also supports positional access like a psycopg row."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class FakeResult:
    def __init__(self, store, key, query, params):
        self.store, self.key, self.query, self.params = store, key, query, params
    @property
    def rowcount(self):
        return self.store.get('rowcount_' + self.key, 1)
    def fetchone(self):
        return self.store.get('fetchone_' + self.key)


class FakeConnection:
    def __init__(self, store, log):
        self.store, self.log = store, log
    def execute(self, query, params=()):
        self.log.append(('execute', query, params))
        key = 'operations' if 'sessions.operations' in query else 'capabilities'
        return FakeResult(self.store, key, query, params)
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


class FakeRegistry:
    instance = 'inst-1'
    def __init__(self):
        self.log = []
        self.store = {}
    def connect(self):
        return FakeConnection(self.store, self.log)


class FakePool:
    def __init__(self, store, log):
        self.store, self.log = store, log
    def connection(self):
        return FakeConnection(self.store, self.log)


class FakeIssuer:
    def __init__(self):
        self.revoked = []
    def issue(self, resource, action, operation, before_issue=None):
        if before_issue: before_issue('parent-accessor')
        return {'accessor': 'child-accessor', 'client_token': 'client-token'}
    def revoke(self, accessor):
        self.revoked.append(accessor)


class LifecycleTests(unittest.TestCase):
    def build(self):
        registry = FakeRegistry()
        access = object.__new__(module.ResourceAccess)
        access.registry = registry
        access.pool = FakePool(registry.store, registry.log)
        access.issuer = FakeIssuer()
        return access, registry

    def test_prepare_delete_flow_journals_phases(self):
        access, registry = self.build()
        registry.store['fetchone_capabilities'] = FakeRow(closed=False)
        headers, payload, crypto = access.prepare({'family': 'f1'}, 'op-1', 'customer_a', 'delete', None)
        self.assertIn('X-Chakra-Data-Capability', headers)
        self.assertNotIn('X-Chakra-Operation', headers)  # the server sets it
        self.assertIsNone(payload)
        self.assertIsNone(crypto)
        phases = [json.loads(e[2][0])['phase'] for e in registry.log
                  if e[0] == 'execute' and 'sessions.operations' in e[1]]
        self.assertEqual(phases, ['prepared'])

    def test_close_reuses_committed_proof_for_same_operation(self):
        access, registry = self.build()
        registry.store['fetchone_operations'] = FakeRow(
            resources={'target': 'customer_a', 'action': 'delete', 'phase': 'prepared'})
        proof = module.FenceProof('op-1', 'customer_a', 'delete', 200, None)
        fence_calls = []
        with patch.object(access, 'fence', side_effect=lambda op: fence_calls.append(op)):
            returned = access.close('op-1', proof)
        self.assertEqual(fence_calls, [])
        self.assertIs(returned, proof)

    def test_close_without_or_foreign_proof_fences_natively(self):
        access, registry = self.build()
        foreign = module.FenceProof('op-other', 'customer_a', 'delete', 200, None)
        registry.store['fetchone_operations'] = FakeRow(
            resources={'target': 'customer_a', 'action': 'delete', 'phase': 'prepared'})
        fence_calls = []
        def fake_fence(operation):
            fence_calls.append(operation)
            return module.FenceProof(operation, 'customer_a', 'delete', 200, None)
        with patch.object(access, 'fence', side_effect=fake_fence):
            access.close('op-1', None)
            access.close('op-1', foreign)
        self.assertEqual(fence_calls, ['op-1', 'op-1'])

    def test_terminal_update_is_atomic_checked_and_idempotent(self):
        access, registry = self.build()
        registry.store['fetchone_operations'] = FakeRow(
            closed_at=None, resources={'phase': 'closed'})
        with patch.object(access, 'fence', return_value=module.FenceProof('op-1', 'customer_a', 'delete', 200, None)):
            # First attempt: rowcount 0 (crashed after an old-format journal);
            # row shows a closed journal but closed_at NULL -> contradiction.
            registry.store['rowcount_operations'] = 0
            with self.assertRaisesRegex(RuntimeFailure, 'terminal state contradictory'):
                access.close('op-1')
            # Retry after the crash-recovery transition: row fully terminal.
            registry.store['fetchone_operations'] = FakeRow(
                closed_at='now', resources={'phase': 'closed'})
            access.close('op-1')
        terminal = [e for e in registry.log if e[0] == 'execute' and 'closed_at=clock_timestamp()' in e[1]]
        self.assertEqual(len(terminal), 2)

    def test_revocation_still_runs_from_journal_on_close(self):
        access, registry = self.build()
        registry.store['fetchone_operations'] = FakeRow(resources={
            'target': 'customer_a', 'action': 'read', 'phase': 'issued',
            'vault_accessor': 'child-accessor'})
        with patch.object(access, 'fence', return_value=module.FenceProof('op-1', 'customer_a', 'read', 200, None)):
            access.close('op-1')
        self.assertEqual(access.issuer.revoked, ['child-accessor'])
        terminal = [e for e in registry.log if e[0] == 'execute' and 'closed_at=clock_timestamp()' in e[1]]
        self.assertEqual(len(terminal), 1)
        self.assertIn('"phase": "closed"', terminal[0][2][0])


if __name__ == '__main__':
    unittest.main()
