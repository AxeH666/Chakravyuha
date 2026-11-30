import base64
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chakravyuh.adapters.android_admission import key_bytes
from chakravyuh.adapters.android_file_registration import FileRegistry, DOMAIN
from chakravyuh.adapters.registry import RegistrationDenied, Registry, read_current
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied


class FileRegistrationTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.owner = ed25519.Ed25519PrivateKey.generate()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.path = self.root / 'registry.db'
        self.registry = FileRegistry(self.path, self.owner.public_key())
        self.binding = dict(schema='android-private-file-v1', system_id='a' * 32, resource_id='b' * 32,
                            revision=1, profile='personal', package='org.chakravyuh.compat', minimum_version=4,
                            operation='read', file_bytes=4096, file_sha256='c' * 64, tls_sha256='d' * 64,
                            installation_key_sha256=sha256(key_bytes(self.key.public_key())).hexdigest(),
                            apk_signer_sha256='e' * 64)
        # Model only the off-device attestation verdict. Real possession, registry,
        # transaction, owner signature and timing checks run in this suite.
        self.verifier = self
        self.issued = []

    def verify(self, chain, nonce, binding, now_ns):
        self.assertEqual(nonce, '1' * 64)
        self.assertEqual(binding, {'minimum_app_version': 4, 'package': 'org.chakravyuh.compat', 'signer_sha256': 'e' * 64})
        return self.key.public_key()

    def exchange(self, nonce):
        self.issued.append(nonce)
        claim = dict(file_sha256='c' * 64, file_bytes=4096, key_challenge='1' * 64, nonce=nonce, tls_sha256='d' * 64)
        sig = self.key.sign(b'CHAKRAVYUH-ANDROID-FILE-PREPARATION-v1\0' + canonical(claim), ec.ECDSA(hashes.SHA256()))
        return json.dumps(dict(commitment=claim, signature=base64.b64encode(sig).decode(), chain=['YQ==', 'Yg==']))

    def admit(self, binding=None, exchange=None):
        return self.registry.admit(binding or self.binding, self.owner, exchange or self.exchange, self.verifier)

    def test_register_read_back_and_retire_from_existing_store(self):
        receipt = self.admit()
        system = self.binding['system_id']
        self.assertEqual(receipt, digest(self.registry.current(system)))
        with self.assertRaises(RegistrationDenied):
            read_current(self.path, self.owner.public_key(), system)
        with self.assertRaises(RegistrationDenied):
            Registry(self.path, self.owner.public_key()).retire(system, 1)
        with self.assertRaises(RegistrationDenied):
            self.admit()
        self.assertEqual(2, len(set(self.issued)))
        self.registry.retire(system, 1)
        with self.assertRaises(RegistrationDenied):
            self.registry.current(system)
        with self.assertRaises(RegistrationDenied):
            self.admit()

    def test_stale_proof_and_different_file_and_expiry_leave_no_registration(self):
        old = self.exchange('f' * 64)
        with self.assertRaises(ValueError):
            self.admit(exchange=lambda nonce: old)
        with self.assertRaises(RegistrationDenied):
            self.admit(self.binding | {'file_sha256': '8' * 64})
        with patch('chakravyuh.authority_clock.DeadlineEpoch.check', side_effect=BrokerDenied('expired')):
            with self.assertRaises(BrokerDenied):
                self.admit()
        with self.assertRaises(RegistrationDenied):
            self.registry.current(self.binding['system_id'])
        self.admit()

    def test_owner_signature_and_duplicate_installation(self):
        wrong = ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(RegistrationDenied):
            self.registry.admit(self.binding, wrong, self.exchange, self.verifier)
        with self.assertRaises(RegistrationDenied):
            self.admit(self.binding | {'operation': 'write'})
        self.assertFalse(self.issued)
        self.admit()
        with self.assertRaises(RegistrationDenied):
            self.admit(self.binding | {'system_id': '4' * 32})
        envelope = sign(self.binding | {'invitation_nonce': 'f' * 64}, self.owner, DOMAIN)
        with self.assertRaises(RegistrationDenied):
            self.registry.enroll(envelope)
