"""Real signatures, tail custody and policy identity invariants."""

import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import escape_policy as policy, escape_registry as registry, runtime
from chakravyuh.evidence import canonical


class NetworkRegistryTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.instance = '1'*32
        self.binding = {'slot': 'business-a', 'container_id': '2'*64, 'image_id': 'sha256:'+'3'*64,
            'runtime_sha256': '4'*64, 'namespace': 'net:[1234]', 'mode': 'active',
            'rules_sha256': '5'*64, 'native_sha256': registry.ZERO, 'workload': None,
            'stop_authorized': False, 'teardown': 'pending',
            'peers': {'policy': {'container_id': '6'*64, 'ip': '172.20.0.2'},
                      'lab-dns': {'container_id': '7'*64, 'ip': '172.20.0.3'}}}

    def sign(self, event, prior=(), **changes):
        binding = copy.deepcopy(self.binding)
        if event == 'verified': binding.update(native_sha256='8'*64, teardown='not-requested')
        value = {'schema': 'escape-event-v1', 'sequence': len(prior)+1,
            'previous': registry.digest(canonical(prior[-1])) if prior else registry.ZERO,
            'instance': self.instance, 'action': event, 'correlation': '9'*32,
            'binding': binding, 'recorded_ns': 1000000+len(prior)}
        value.update(changes)
        return {'value': value, 'signature': self.key.sign(registry.DOMAIN+canonical(value)).hex()}

    def verify(self, rows, *, checkpoint=None, data=None, public=None):
        return registry.verify(data if data is not None else b''.join(canonical(row)+b'\n' for row in rows),
            public or self.key.public_key().public_bytes_raw(), checkpoint or {'sequence': len(rows),
            'head': registry.digest(canonical(rows[-1])) if rows else registry.ZERO}, self.instance)

    def chain(self):
        rows = [self.sign('authorized')]
        return rows + [self.sign('verified', rows)]

    def test_real_signed_operation(self):
        self.assertEqual(len(self.verify(self.chain())), 2)

    def test_tamper_and_foreign_key(self):
        rows = self.chain(); rows[1]['value']['binding']['mode'] = 'quarantine'
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows)
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(self.chain(), public=Ed25519PrivateKey.generate().public_key().public_bytes_raw())

    def test_tail_rollback(self):
        rows = self.chain()
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(rows[:1], checkpoint={'sequence': 2, 'head': registry.digest(canonical(rows[-1]))})

    def test_cannot_skip_authorization(self):
        with self.assertRaises(runtime.RuntimeFailure): self.verify([self.sign('verified')])

    def test_partial_operation_blocks_another_authorization(self):
        rows = [self.sign('authorized')]
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows + [self.sign('authorized', rows)])

    def test_observation_identity_and_correlation_match(self):
        rows = [self.sign('authorized')]
        for field, value in (('container_id', 'a'*64), ('namespace', 'net:[5678]'), ('mode', 'quarantine'),
                             ('rules_sha256', 'b'*64), ('image_id', 'sha256:'+'c'*64)):
            binding = dict(self.binding, native_sha256='8'*64, **{field: value})
            with self.subTest(field=field), self.assertRaises(runtime.RuntimeFailure):
                self.verify(rows + [self.sign('verified', rows, binding=binding)])
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(rows + [self.sign('verified', rows, correlation='a'*32)])

    def test_no_premature_or_missing_native_observation(self):
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify([self.sign('authorized', binding=dict(self.binding, native_sha256='8'*64))])
        rows = [self.sign('authorized')]
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(rows + [self.sign('verified', rows, binding=self.binding)])

    def test_strict_signed_schema(self):
        for changes in ({'sequence': True}, {'recorded_ns': True}, {'instance': 'a'*32},
                        {'action': 'allow'}, {'binding': dict(self.binding, slot='host')},
                        {'binding': dict(self.binding, namespace='/proc/1/ns/net')}):
            with self.subTest(changes=changes), self.assertRaises(runtime.RuntimeFailure):
                self.verify([self.sign('authorized', **changes)])

    def test_incomplete_noncanonical_duplicate_fields(self):
        rows = self.chain(); data = b''.join(canonical(row)+b'\n' for row in rows)
        for invalid in (data[:-1], data.replace(b'"mode":"active"', b'"mode":"active","mode":"active"')):
            with self.assertRaises(runtime.RuntimeFailure): self.verify(rows, data=invalid)

    def test_finite_policy_input_rejects_injection_and_ipv6_allowance(self):
        for address in ('172.20.0.2; accept', '::1', 'example.com', None):
            with self.assertRaises((ValueError, TypeError)): policy.rules('active', address, '172.20.0.3')
        with self.assertRaises(ValueError): policy.rules('allow-all')

    def test_workload_stop_requires_exact_signed_authorization(self):
        workload = {'container_id': 'a'*64, 'image_id': 'sha256:'+'b'*64,
                    'runtime_sha256': 'c'*64, 'running': True}
        binding = dict(self.binding, mode='quarantine', workload=workload, stop_authorized=True)
        rows = [self.sign('authorized', binding=binding)]
        observed = dict(binding, native_sha256='8'*64, teardown='workload-stopped')
        self.assertEqual(len(self.verify(rows+[self.sign('verified', rows, binding=observed)])), 2)
        for changed in (dict(observed, stop_authorized=False),
                        dict(observed, workload=dict(workload, container_id='d'*64))):
            with self.assertRaises(runtime.RuntimeFailure):
                self.verify(rows+[self.sign('verified', rows, binding=changed)])
        unapproved = dict(binding, stop_authorized=False)
        rows = [self.sign('authorized', binding=unapproved)]
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(rows+[self.sign('verified', rows, binding=dict(unapproved,
                native_sha256='8'*64, teardown='workload-stopped'))])

    def test_counter_changes_ignored_but_security_expressions_preserved(self):
        native = {'nftables': [{'metainfo': {'version': '1'}}, {'rule': {'handle': 1, 'chain': 'output',
            'expr': [{'counter': {'packets': 1, 'bytes': 40}}, {'drop': None}]}}]}
        other = copy.deepcopy(native); other['nftables'][1]['rule']['handle'] = 9
        other['nftables'][1]['rule']['expr'][0]['counter']['packets'] = 20
        self.assertEqual(policy.digest(native), policy.digest(other))
        other['nftables'][1]['rule']['expr'][1] = {'accept': None}
        self.assertNotEqual(policy.digest(native), policy.digest(other))

    def test_named_counter_or_unknown_expression_metadata_not_discarded(self):
        before = {'nftables': [{'rule': {'chain': 'output', 'expr': [{'counter': {'packets': 0, 'bytes': 0}}, {'drop': None}]}}]}
        after = copy.deepcopy(before); after['nftables'][0]['rule']['expr'][0]['counter'] = 'other-counter'
        self.assertNotEqual(policy.digest(before), policy.digest(after))
        after = copy.deepcopy(before); after['nftables'][0]['rule']['expr'][1]['index'] = 9
        self.assertNotEqual(policy.digest(before), policy.digest(after))

    def test_engine_mount_map_order_is_not_runtime_identity_change(self):
        from chakravyuh.escape_lab import workload_digest
        before = {'Image': 'fixture', 'Config': {'Cmd': ['first', 'second']},
            'HostConfig': {'OomKillDisable': False}, 'Mounts': [
                {'Source': '/first', 'Destination': '/a', 'RW': False},
                {'Source': '/second', 'Destination': '/b', 'RW': False}]}
        after = copy.deepcopy(before); after['Mounts'].reverse()
        self.assertEqual(workload_digest(before), workload_digest(after))
        after['Mounts'][0]['RW'] = True
        self.assertNotEqual(workload_digest(before), workload_digest(after))
        after = copy.deepcopy(before); after['Config']['Cmd'].reverse()
        self.assertNotEqual(workload_digest(before), workload_digest(after))
