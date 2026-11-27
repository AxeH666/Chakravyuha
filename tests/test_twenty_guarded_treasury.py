import unittest
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from tools.twenty_guarded_treasury import DOMAIN, READBACK_DOMAIN, VAULT_SEQUENCE, verify_treasury


class GuardedTreasuryTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.verifier = (Ed25519PrivateKey.generate() for _ in range(2))
        self.trust = {'keys': {name: getattr(self, name).public_key().public_bytes_raw().hex()
                               for name in ('owner', 'verifier')}}
        self.grant = {'deployment': uuid4().hex, 'workspace': str(uuid4()), 'origin_sha256': 'a' * 64,
                      'resource': str(uuid4()), 'sibling': str(uuid4())}
        self.trial = {'grant': {'value': self.grant}, 'checkpoint': {'value': {'recorded_ns': 1000}}}
        self.readback = {'schema': 'twenty-treasury-readback-v1', 'workspace': self.grant['workspace'],
                         'origin_sha256': self.grant['origin_sha256'], 'registration_sha256': 'b' * 64,
                         'company': str(uuid4()), 'ciphertext_sha256': 'c' * 64,
                         'credential': self.grant['sibling'], 'status': 200, 'recorded_ns': 1250}
        self.value = {name: self.readback[name] for name in ('workspace', 'origin_sha256',
                      'registration_sha256', 'company', 'ciphertext_sha256')}
        self.value.update(schema='twenty-treasury-v1', deployment=self.grant['deployment'],
                          trial_sha256=digest(self.trial), vault_instance=uuid4().hex,
                          vault_observations=[{'action': action, 'resource': resource,
                              'status': statuses[0], 'correlation_id': uuid4().hex, 'sequence': index}
                              for index, (action, resource, statuses) in enumerate(VAULT_SEQUENCE, 1)])

    def verify(self):
        recorded = sign(self.readback, self.verifier, READBACK_DOMAIN)
        return verify_treasury(sign(self.value | {'readback': recorded}, self.owner, DOMAIN),
                               self.trial, self.trust)

    def test_rejects_mixed_origin_and_earlier_readback_despite_valid_signatures(self):
        self.assertTrue(self.verify())
        self.readback['origin_sha256'] = 'd' * 64
        self.assertFalse(self.verify())
        self.readback['origin_sha256'] = self.grant['origin_sha256']
        self.readback['recorded_ns'] = 999
        self.assertFalse(self.verify())

    def test_rejects_audit_contact_without_a_reachable_control(self):
        self.assertTrue(self.verify())
        self.value['vault_observations'][-1]['status'] = 403
        self.assertFalse(self.verify())
