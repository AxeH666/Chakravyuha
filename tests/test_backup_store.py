"""Real Ed25519 integrity and filesystem boundary checks; no recovery PASS claim."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import backup_store as store, runtime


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


if __name__ == '__main__':
    unittest.main()
