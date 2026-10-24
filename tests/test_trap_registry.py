"""Real signature and lifecycle invariants; no mocked security states."""

import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime, trap_registry as registry
from chakravyuh.evidence import canonical


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.instance = '1' * 32
        self.descriptor = {'id': '2' * 32, 'slot': 'decoy', 'generation': 1,
            'container_id': '3' * 64, 'image_id': 'sha256:' + '4' * 64,
            'runtime_sha256': '5' * 64, 'worker_sha256': '6' * 64}

    def signed(self, action, *, prior=None, descriptor=None):
        value = {'schema': 'trap-event-v1', 'sequence': len(prior or []) + 1,
            'previous': registry.digest(canonical(prior[-1])) if prior else registry.ZERO,
            'instance': self.instance, 'correlation': '7' * 32, 'action': action,
            'descriptor': copy.deepcopy(descriptor or self.descriptor), 'recorded_ns': 1000000 + len(prior or [])}
        return {'value': value, 'signature': self.key.sign(registry.DOMAIN + canonical(value)).hex()}

    def verify(self, rows, *, data=None, checkpoint=None, public=None):
        return registry.verify(data if data is not None else b''.join(canonical(row) + b'\n' for row in rows),
            public or self.key.public_key().public_bytes_raw(), checkpoint or {'sequence': len(rows),
                'head': registry.digest(canonical(rows[-1])) if rows else registry.ZERO}, self.instance)

    def chain(self):
        rows = []
        for action in ('registered', 'start_authorized', 'started', 'stop_authorized', 'stopped', 'remove_authorized', 'removed'):
            rows.append(self.signed(action, prior=rows))
        return rows

    def test_full_lifecycle_and_fresh_identity(self):
        rows = self.chain()
        descriptor = dict(self.descriptor, id='8'*32, container_id='9'*64, generation=2)
        rows.append(self.signed('registered', prior=rows, descriptor=descriptor))
        self.assertEqual(len(self.verify(rows)), 8)

    def test_tampered_and_foreign_signed_records_rejected(self):
        rows = self.chain(); rows[0]['value']['descriptor']['slot'] = 'controlled-agent'
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows)
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(self.chain(), public=Ed25519PrivateKey.generate().public_key().public_bytes_raw())

    def test_tail_rollback_detected_by_external_checkpoint(self):
        rows = self.chain(); checkpoint = {'sequence': len(rows), 'head': registry.digest(canonical(rows[-1]))}
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows[:-1], checkpoint=checkpoint)

    def test_signed_identity_changes_rejected(self):
        rows = [self.signed('registered')]
        for field, changed in (('container_id', '9'*64), ('image_id', 'sha256:'+'9'*64), ('worker_sha256', '9'*64),
                               ('slot', 'controlled-agent'), ('generation', 2)):
            descriptor = dict(self.descriptor, **{field: changed})
            with self.subTest(field=field), self.assertRaises(runtime.RuntimeFailure):
                self.verify(rows + [self.signed('start_authorized', prior=rows, descriptor=descriptor)])

    def test_no_restart_of_retired_identity(self):
        rows = self.chain()
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows + [self.signed('start_authorized', prior=rows)])

    def test_live_instance_cannot_be_replaced(self):
        rows = self.chain()[:3]
        descriptor = dict(self.descriptor, id='8'*32, container_id='9'*64, generation=2)
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(rows + [self.signed('registered', prior=rows, descriptor=descriptor)])

    def test_container_id_cannot_be_reused(self):
        rows = self.chain(); descriptor = dict(self.descriptor, id='8'*32, generation=2)
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(rows + [self.signed('registered', prior=rows, descriptor=descriptor)])

    def test_lifecycle_cannot_skip_observation_or_authorization(self):
        rows = [self.signed('registered')]
        for action in ('started', 'stopped', 'removed'):
            with self.subTest(action=action), self.assertRaises(runtime.RuntimeFailure):
                self.verify(rows + [self.signed(action, prior=rows)])

    def test_boolean_generation_rejected_even_when_signed(self):
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify([self.signed('registered', descriptor=dict(self.descriptor, generation=True))])

    def test_unknown_unsigned_metadata_rejected(self):
        row = self.signed('registered'); row['verified'] = True
        with self.assertRaises(runtime.RuntimeFailure): self.verify([row])

    def test_incomplete_record_and_duplicate_keys_rejected(self):
        rows = [self.signed('registered')]; data = canonical(rows[0])
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows, data=data)
        duplicate = data.replace(b'"slot":"decoy"', b'"slot":"decoy","slot":"decoy"') + b'\n'
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows, data=duplicate)

    def test_wrong_instance_rejected(self):
        row = self.signed('registered'); row['value']['instance'] = '9'*32
        row['signature'] = self.key.sign(registry.DOMAIN + canonical(row['value'])).hex()
        with self.assertRaises(runtime.RuntimeFailure): self.verify([row])

    def test_boolean_checkpoint_rejected(self):
        row = self.signed('registered')
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify([row], checkpoint={'sequence': True, 'head': registry.digest(canonical(row))})

    def test_signed_observation_must_match_authorization_correlation(self):
        rows = self.chain()[:2]
        row = self.signed('started', prior=rows)
        row['value']['correlation'] = '9'*32
        row['signature'] = self.key.sign(registry.DOMAIN + canonical(row['value'])).hex()
        with self.assertRaises(runtime.RuntimeFailure): self.verify(rows + [row])

    def test_signed_boolean_timestamp_rejected(self):
        row = self.signed('registered'); row['value']['recorded_ns'] = True
        row['signature'] = self.key.sign(registry.DOMAIN + canonical(row['value'])).hex()
        with self.assertRaises(runtime.RuntimeFailure): self.verify([row])

    def test_engine_default_oom_representation_preserves_enforcement_difference(self):
        from chakravyuh.trap_lab import runtime_digest
        value = {'Image': 'fixture', 'Config': {}, 'HostConfig': {'OomKillDisable': False}, 'Mounts': []}
        before = runtime_digest(value)
        value['HostConfig']['OomKillDisable'] = None
        self.assertEqual(runtime_digest(value), before)
        value['HostConfig']['OomKillDisable'] = True
        self.assertNotEqual(runtime_digest(value), before)
