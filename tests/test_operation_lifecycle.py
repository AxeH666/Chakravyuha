"""LP-02 operation-lifecycle unit tests with executor-internal fakes.

These prove control flow (fence-proof reuse, terminal atomicity, revocation
from the journal); they are not native security evidence.
"""
import json
import unittest
from pathlib import Path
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
        key = ('operations' if 'sessions.operations' in query
               else 'archive' if 'sessions.crypto_archive' in query
               else 'handles' if 'sessions.crypto_handles' in query
               else 'receipts' if 'business.receipts' in query else 'capabilities')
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

    def test_repeated_no_capability_closure_requires_original_absence_evidence(self):
        access, registry = self.build()
        registry.store['fetchone_capabilities'] = None
        registry.store['rowcount_operations'] = 0
        context = dict(target='customer_a', action='read', phase='closed')
        registry.store['fetchone_operations'] = FakeRow(resources=context, closed_at='original-time')
        with self.assertRaisesRegex(RuntimeFailure, 'capability state unknown'):
            access.close('op-1')
        context['database_capability'] = 'not_created'
        self.assertIsNone(access.close('op-1'))
        context['credential_handle'] = 'issued-handle'
        with self.assertRaisesRegex(RuntimeFailure, 'capability state unknown'):
            access.close('op-1')

    def test_operator_close_accepts_an_exact_archived_closed_handle(self):
        import hashlib
        from chakravyuh.credential_inventory import PROTOCOL
        from chakravyuh.evidence import canonical
        record = dict(id='a' * 32, family='f' * 32, epoch=1, resource='customer_a',
                      action='decrypt', parent='parent', accessor='archived-accessor',
                      phase='closed', created_at='2026-10-28T10:00:00+00:00',
                      closed_at='2026-10-28T10:00:01+00:00')
        for label, archived, expected in (
                ('archived', FakeRow(record=record, digest=hashlib.sha256(canonical(record)).hexdigest()), None),
                ('missing', None, 'credential handle unknown'),
                ('bad digest', FakeRow(record=record, digest='0' * 64), 'credential handle unknown')):
            with self.subTest(label=label):
                access, registry = self.build()
                access.credentials = None
                access.registry.crypto_inventory = object()
                registry.store['fetchone_operations'] = FakeRow(
                    resources={'target': 'customer_a', 'action': 'read', 'phase': 'closed',
                               'credential_protocol': PROTOCOL, 'credential_handle': 'a' * 32})
                registry.store['fetchone_handles'] = None
                registry.store['fetchone_archive'] = archived
                proof = module.FenceProof('op-1', 'customer_a', 'read', 200, 'd' * 64)
                if expected:
                    with self.assertRaisesRegex(RuntimeFailure, expected):
                        access.close('op-1', proof)
                else:
                    access.close('op-1', proof)
                    terminal = [e for e in registry.log if e[0] == 'execute'
                                and 'closed_at=clock_timestamp()' in e[1]]
                    self.assertTrue(terminal)

    def test_unused_capability_without_receipt_completes_lifecycle_without_proof(self):
        # A forged/denied/lost business effect leaves used=false and no receipt:
        # a legitimate state. The lifecycle must complete (no revocation wedge)
        # with no proof, and the caller reports the failure.
        access, registry = self.build()
        registry.store['fetchone_capabilities'] = FakeRow(closed=False)   # fence: unused
        registry.store['fetchone_receipts'] = None                        # no receipt
        registry.store['fetchone_operations'] = FakeRow(resources={
            'target': 'customer_a', 'action': 'read', 'phase': 'issued',
            'vault_accessor': 'child-accessor'})
        result = access.close('op-1')
        self.assertIsNone(result)
        self.assertEqual(access.issuer.revoked, ['child-accessor'])
        terminal = [e for e in registry.log if e[0] == 'execute' and 'closed_at=clock_timestamp()' in e[1]]
        self.assertEqual(len(terminal), 1)

    def test_contradictory_capability_state_still_raises(self):
        access, registry = self.build()
        registry.store['fetchone_capabilities'] = FakeRow(closed=True)    # used
        registry.store['fetchone_receipts'] = None                        # but no receipt
        registry.store['fetchone_operations'] = FakeRow(resources={
            'target': 'customer_a', 'action': 'read', 'phase': 'prepared'})
        with self.assertRaisesRegex(RuntimeFailure, 'completion proof contradictory'):
            access.close('op-1')

    def test_missing_capability_is_unknown_and_never_closes(self):
        access, registry = self.build()
        registry.store['fetchone_capabilities'] = None
        registry.store['fetchone_operations'] = FakeRow(resources={
            'target': 'customer_a', 'action': 'read', 'phase': 'prepared'})
        with self.assertRaisesRegex(RuntimeFailure, 'capability state unknown'):
            access.close('op-1')

    def test_row1_registration_without_capability_completes_lifecycle(self):
        # Crash-table row 1 positive branch: preparing, no capability row, no
        # journaled accessor -> lifecycle completes with no proof.
        access, registry = self.build()
        registry.store['fetchone_capabilities'] = None
        registry.store['fetchone_operations'] = FakeRow(resources={
            'target': 'customer_a', 'action': 'read', 'phase': 'preparing'})
        result = access.close('op-1')
        self.assertIsNone(result)
        self.assertEqual(access.issuer.revoked, [])
        terminal = [e for e in registry.log if e[0] == 'execute' and 'closed_at=clock_timestamp()' in e[1]]
        self.assertEqual(len(terminal), 1)
        self.assertIn('"phase": "closed"', terminal[0][2][0])

    def test_proof_reuse_survives_post_fence_validation_failure(self):
        # The fence committed; a LATER validation failure (forged reply shape,
        # ciphertext mismatch) must still reuse the committed proof in close.
        access, registry = self.build()
        registry.store['fetchone_operations'] = FakeRow(
            resources={'target': 'customer_a', 'action': 'read', 'phase': 'prepared'})
        proof = module.FenceProof('op-1', 'customer_a', 'read', 200, 'digest')
        fence_calls = []
        with patch.object(access, 'fence', side_effect=lambda op: fence_calls.append(op)):
            returned = access.close('op-1', proof)   # server passes proof from the failed attempt
        self.assertEqual(fence_calls, [])
        self.assertIs(returned, proof)


class BeginOperationAndFenceTests(unittest.TestCase):
    """Focused regression tests for the exact native-caught defects."""

    def test_begin_operation_inserts_context_atomically(self):
        # Registry.begin_operation must serialize the context into the same
        # INSERT as the registration row, and never insert an explicit NULL.
        from chakravyuh.sessions import Registry
        registry = object.__new__(Registry)
        registry.instance = 'inst-1'
        seen = {}
        class FakePool:
            def connection(self):
                return self
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, query, params=()):
                seen['query'] = query; seen['params'] = params
                class R:
                    rowcount = 1
                return R()
        registry.pool = FakePool()
        with patch.object(Registry, '_locked', return_value={'family': 'f1', 'epoch': 1}):
            operation = registry.begin_operation('token-x',
                {'target': 'customer_a', 'action': 'read', 'phase': 'preparing'})
        self.assertIn('resources', seen['query'])
        self.assertIn('preparing', seen['params'][-1])
        # no-context path must omit the column entirely (default applies)
        seen.clear()
        with patch.object(Registry, '_locked', return_value={'family': 'f1', 'epoch': 1}):
            registry.begin_operation('token-y')
        self.assertNotIn('resources', seen['query'])

    def test_fence_builds_proof_from_positional_row(self):
        # fence reads a positional tuple row and must construct the proof by index.
        access = object.__new__(module.ResourceAccess)
        state = {'used': False, 'receipt': ('customer_a', 'read', 200, 'digest-1')}
        class Cursor:
            def __init__(self, key): self.key = key
            def fetchone(self):
                if self.key == 'fence_update':
                    class Row:
                        def __getitem__(self, i): return True   # used
                    return Row()
                return state['receipt']
        class Conn:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, query, params=()):
                return Cursor('fence_update' if 'UPDATE' in query else 'receipt')
        access.pool = type('P', (), {'connection': lambda self: Conn()})()
        proof = access.fence('op-9')
        self.assertEqual(proof, module.FenceProof('op-9', 'customer_a', 'read', 200, 'digest-1'))

    def test_worker_override_preserves_non_evidence_builds(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('worker_v1',
            '/home/axehe/chakravyuha-lp02/docs/performance/comparison/worker_v1.py')
        # worker_v1 executes module-level native setup; test the pure function
        # by executing only its definition.
        source = (Path(__file__).resolve().parents[1] /
                  'docs/performance/comparison/worker_v1.py').read_text()
        start = source.index('def build_overrides')
        end = source.index('def db_configs')
        namespace = {}
        exec(source[start:end], namespace)
        original = {'services': {
            'authorizer': {'image': 'chakravyuh-evidence:pr03'},
            'business-a': {'image': 'chakravyuh-evidence:pr03'},
            'guard': {'image': 'chakravyuh-network-guard:pr12', 'build': {'context': '.', 'dockerfile': 'Guard.Dockerfile'}},
            'policy': {'image': 'openpolicyagent/opa:1.21.4@sha256:abc'},
        }}
        overrides, planned = namespace['build_overrides'](original, 'a' * 40, 'compare-run1')
        # the original build definition stays in the base compose; the override
        # only replaces the tag, so it must NOT inject an Evidence build
        self.assertNotIn('build', overrides['services']['guard'])
        self.assertEqual(overrides['services']['guard']['image'], 'chakravyuh-network-guard:lp-' + 'a' * 16 + '-run1')
        self.assertEqual(overrides['services']['authorizer']['build'], {'context': '..', 'dockerfile': 'runtime/Evidence.Dockerfile'})
        self.assertNotIn('policy', overrides['services'])
        self.assertEqual(planned, {'chakravyuh-evidence:lp-' + 'a' * 16 + '-run1',
                                   'chakravyuh-network-guard:lp-' + 'a' * 16 + '-run1'})


if __name__ == '__main__':
    unittest.main()
