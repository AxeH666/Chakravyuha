"""Real Ed25519 integrity and filesystem boundary checks; no recovery PASS claim."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import backup_store as store, runtime
from chakravyuh.evidence import canonical


class BackupIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local', prefix='backup-unit-')
        self.directory = Path(self.temporary.name)
        self.key = Ed25519PrivateKey.generate()
        for name in store.FILES:
            store.write(self.directory / name, b'unit-integrity-payload')
        self.metadata = {'backup_id': 'a' * 32, 'source_instance': 'b' * 32,
                         'scope': 'signature-unit-test-not-native-backup'}
        store.seal_payload(self.directory, self.metadata, self.key)

    def tearDown(self):
        self.temporary.cleanup()

    def verify(self):
        return store.verify_payload(self.directory, self.key.public_key().public_bytes_raw())

    def test_real_signature_and_exact_payload(self):
        self.assertEqual(self.verify()['backup_id'], self.metadata['backup_id'])

    def test_wrong_external_trust_pin(self):
        with self.assertRaises(runtime.RuntimeFailure):
            store.verify_payload(self.directory, Ed25519PrivateKey.generate().public_key().public_bytes_raw())

    def test_payload_mutation_is_not_hidden_by_valid_signature(self):
        (self.directory / 'vault.snap').write_bytes(b'changed-payload')
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify()

    def test_manifest_rebinding_is_detected(self):
        path = self.directory / 'manifest.json'
        value = json.loads(path.read_text())
        value['value']['source_instance'] = 'c' * 32
        path.write_text(json.dumps(value))
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify()

    def test_extra_files_are_not_restored_or_trusted(self):
        store.write(self.directory / 'unexpected.key', b'not-a-real-key')
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify()

    def test_symlink_payload_rejected_even_when_bytes_match(self):
        path = self.directory / 'vault.snap'
        path.unlink()
        path.symlink_to(self.directory / 'records.json')
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify()

    def test_public_custody_or_payload_is_rejected(self):
        for path in (self.directory, self.directory / 'vault.snap'):
            old = path.stat().st_mode & 0o777
            try:
                path.chmod(old | 0o040)
                with self.assertRaises(runtime.RuntimeFailure):
                    self.verify()
            finally:
                path.chmod(old)

    def test_exclusive_write_does_not_overwrite(self):
        path = self.directory / 'records.json'
        original = path.read_bytes()
        with self.assertRaises(FileExistsError):
            store.write(path, b'replacement')
        self.assertEqual(path.read_bytes(), original)


class BackupAuditTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local', prefix='backup-audit-unit-')
        self.path = Path(self.temporary.name) / 'audit.jsonl'
        self.key = Ed25519PrivateKey.generate()
        self.value = {'schema': 'backup-audit-v1', 'sequence': 1, 'action': 'source_resume_authorized',
            'correlation': 'a' * 32, 'instance': 'b' * 32, 'snapshot': None, 'destination': None,
            'previous': '0' * 64, 'storage_scope': 'local_only'}

    def tearDown(self):
        self.temporary.cleanup()

    def envelope(self):
        return {'value': self.value,
                'signature': self.key.sign(store.AUDIT_DOMAIN + canonical(self.value)).hex()}

    def verify(self, envelope):
        store.write(self.path, canonical(envelope) + b'\n')
        return store.verify_audit(self.path, self.key.public_key().public_bytes_raw())

    def test_real_signed_authorization_is_not_completion(self):
        entries = self.verify(self.envelope())
        self.assertEqual(entries[0]['value']['action'], 'source_resume_authorized')

    def test_unsigned_final_envelope_field_is_rejected(self):
        envelope = self.envelope()
        envelope['claimed_outcome'] = 'not-signed'
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(envelope)

    def test_modified_signed_action_is_rejected(self):
        envelope = self.envelope()
        envelope['value']['action'] = 'source_resumed'
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(envelope)

    def test_unknown_schema_field_is_rejected_even_with_valid_signature(self):
        self.value['unrecognized_claim'] = 'unsupported'
        with self.assertRaises(runtime.RuntimeFailure):
            self.verify(self.envelope())


if __name__ == '__main__':
    unittest.main()
