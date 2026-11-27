from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding

from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from tools.qualify_docker_observation import write
from tools.twenty_guarded_treasury import DOMAIN, VAULT_SEQUENCE, audit_projection, verify_treasury
from tools.twenty_ingress_lab import certificate
from tools.twenty_response_probe import TREASURY_READBACK_DOMAIN


class GuardedTreasuryTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.verifier = (Ed25519PrivateKey.generate() for _ in range(2))
        self.trust = {'keys': {name: getattr(self, name).public_key().public_bytes_raw().hex()
                               for name in ('owner', 'verifier')}}
        self.grant = {'deployment': uuid4().hex, 'workspace': str(uuid4()), 'origin_sha256': 'a' * 64,
                      'resource': str(uuid4()), 'sibling': str(uuid4())}
        self.trial = {'grant': {'value': self.grant}, 'checkpoint': {'value': {'recorded_ns': 1000}}}
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        (self.state / 'pki').mkdir()
        (self.state / 'vault-audit').mkdir()
        self.vault_instance = uuid4().hex
        self.retired_entity = str(uuid4())
        self.ciphertext_path = self.state / 'treasury.ciphertext'
        self.ciphertext = b'vault:v1:fixture-ciphertext'
        self.ciphertext_hmac = 'hmac-sha256:' + 'f' * 64
        control_hmac = 'hmac-sha256:' + 'e' * 64
        write(self.state / 'manifest.json', {'instance': self.vault_instance})
        write(self.state / 'vault-identities.json', {'service-a': self.retired_entity})
        write(self.ciphertext_path, self.ciphertext)
        serials = {}
        for actor in ('service-a', 'service-b', 'vault-operator'):
            cert = certificate(self.owner, actor, None, self.owner)
            serials[actor] = str(cert.serial_number)
            write(self.state / 'pki' / (actor + '.crt'), cert.public_bytes(Encoding.PEM))
        self.audit_path = self.state / 'vault-audit/audit.jsonl'
        audit = b''
        observations = []
        for index, (actor, action, resource, path, verb, statuses) in enumerate(VAULT_SEQUENCE, 1):
            recorded_hmac = control_hmac if resource == 'config_b' else self.ciphertext_hmac
            request = {'id': str(uuid4()), 'path': path.format(entity=self.retired_entity),
                       'operation': verb, 'client_certificate_serial_number': serials[actor],
                       'data': {'ciphertext': recorded_hmac, 'input': recorded_hmac}}
            request_row = {'type': 'request', 'request': request}
            response_row = {'type': 'response', 'request': request,
                            'response': {'data': {'ciphertext': recorded_hmac}}}
            if statuses[0] >= 400:
                response_row['error'] = 'permission denied'
            raw = b''.join(json.dumps(row).encode() + b'\n' for row in (request_row, response_row))
            observation, _ = audit_projection(raw, len(audit), len(raw), statuses[0], index)
            observations.append(observation | {'actor': actor, 'action': action})
            audit += raw
        write(self.audit_path, audit)
        self.readback = {'schema': 'twenty-treasury-readback-v1', 'workspace': self.grant['workspace'],
                         'origin_sha256': self.grant['origin_sha256'], 'registration_sha256': 'b' * 64,
                         'company': str(uuid4()), 'ciphertext_sha256': sha256(self.ciphertext).hexdigest(),
                         'credential': self.grant['sibling'], 'status': 200, 'recorded_ns': 1250}
        self.value = {name: self.readback[name] for name in ('workspace', 'origin_sha256',
                      'registration_sha256', 'company', 'ciphertext_sha256')}
        self.value.update(schema='twenty-treasury-v2', deployment=self.grant['deployment'],
                          trial_sha256=digest(self.trial), vault_instance=self.vault_instance,
                          ciphertext_hmac=self.ciphertext_hmac, vault_audit_sha256=sha256(audit).hexdigest(),
                          vault_observations=observations)

    def verify(self):
        recorded = sign(self.readback, self.verifier, TREASURY_READBACK_DOMAIN)
        return verify_treasury(sign(self.value | {'readback': recorded}, self.owner, DOMAIN),
                               self.trial, self.trust, self.state, self.ciphertext_path)

    def test_rejects_mixed_origin_and_earlier_readback_despite_valid_signatures(self):
        self.assertTrue(self.verify())
        self.readback['origin_sha256'] = 'd' * 64
        self.assertFalse(self.verify())
        self.readback['origin_sha256'] = self.grant['origin_sha256']
        self.readback['recorded_ns'] = 999
        self.assertFalse(self.verify())

    def test_rejects_audit_contact_without_a_reachable_control(self):
        self.assertTrue(self.verify())
        self.value['vault_observations'][-2]['status'] = 403
        self.assertFalse(self.verify())

    def test_rejects_substituted_audit_or_instance(self):
        self.assertTrue(self.verify())
        self.value['vault_instance'] = uuid4().hex
        self.assertFalse(self.verify())
        self.value['vault_instance'] = self.vault_instance
        self.audit_path.write_bytes(self.audit_path.read_bytes().replace(b'permission denied', b'other response'))
        self.assertFalse(self.verify())

    def test_rejects_swapped_denial_actors(self):
        self.assertTrue(self.verify())
        self.value['vault_observations'][2]['actor'] = 'service-a'
        self.value['vault_observations'][7]['actor'] = 'service-b'
        self.assertFalse(self.verify())

    def test_rejects_denial_of_a_different_ciphertext_even_with_matching_audit_digests(self):
        self.assertTrue(self.verify())
        audit = self.audit_path.read_bytes()
        row = self.value['vault_observations'][2]
        start, end = row['offset'], row['offset'] + row['length']
        raw = audit[start:end].replace(self.ciphertext_hmac.encode(), b'hmac-sha256:' + b'a' * 64)
        substituted = audit[:start] + raw + audit[end:]
        self.audit_path.write_bytes(substituted)
        row['pair_sha256'] = sha256(raw).hexdigest()
        self.value['vault_audit_sha256'] = sha256(substituted).hexdigest()
        self.assertFalse(self.verify())
