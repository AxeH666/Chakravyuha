"""Actual signature/format checks; native encryption and execution use the probe."""
import copy
import io
import unittest
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import artifact_store as artifacts, runtime
from chakravyuh.evidence import canonical


class ArtifactIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.value = {'schema': 'artifact-release-v1', 'scope': 'a', 'version': 1, 'image': artifacts.IMAGE,
            'objects': {kind: {'ciphertext': 'vault:v1:Zm9ybWF0LXRlc3Q=',
                'cipher_sha256': artifacts.digest(b'vault:v1:Zm9ybWF0LXRlc3Q='),
                'plain_sha256': artifacts.digest(b'format-test'), 'plain_size': 11} for kind in artifacts.KINDS}}

    def envelope(self):
        return {'value': copy.deepcopy(self.value), 'signature': self.key.sign(artifacts.DOMAIN + canonical(self.value)).hex()}

    def verify(self, envelope):
        return artifacts.verify(envelope, self.key.public_key().public_bytes_raw())

    def test_real_signature_positive_control(self):
        self.assertEqual(self.verify(self.envelope()), self.value)

    def test_modified_signed_manifest_is_rejected(self):
        value = self.envelope(); value['value']['version'] = 2
        with self.assertRaises(runtime.RuntimeFailure): self.verify(value)

    def test_foreign_signer_is_rejected(self):
        with self.assertRaises(runtime.RuntimeFailure):
            artifacts.verify(self.envelope(), Ed25519PrivateKey.generate().public_key().public_bytes_raw())

    def test_unsigned_claim_is_rejected(self):
        value = self.envelope(); value['verified'] = True
        with self.assertRaises(runtime.RuntimeFailure): self.verify(value)

    def test_signed_unknown_field_is_rejected(self):
        self.value['extra_authority'] = 'unrecognized'
        with self.assertRaises(runtime.RuntimeFailure): self.verify(self.envelope())

    def test_signed_invalid_cipher_hash_is_rejected(self):
        self.value['objects']['build']['ciphertext'] += 'A'
        with self.assertRaises(runtime.RuntimeFailure): self.verify(self.envelope())

    def test_exact_version_and_digest_authorization(self):
        value = self.envelope()
        policy = {'schema': 'artifact-authorization-v1', 'releases': {'a': {'version': 1, 'digest': artifacts.digest(canonical(value))}}}
        self.assertEqual(artifacts.verify(value, self.key.public_key().public_bytes_raw(), policy)['version'], 1)
        for changed in ({'version': 2, 'digest': artifacts.digest(canonical(value))}, {'version': 1, 'digest': '0'*64}):
            policy['releases']['a'] = changed
            with self.assertRaises(runtime.RuntimeFailure): artifacts.verify(value, self.key.public_key().public_bytes_raw(), policy)

    def test_boolean_version_and_size_rejected(self):
        for field in ('version', 'plain_size'):
            old = copy.deepcopy(self.value)
            if field == 'version': self.value[field] = True
            else: self.value['objects']['build'][field] = True
            with self.assertRaises(runtime.RuntimeFailure): self.verify(self.envelope())
            self.value = old

    def test_valid_archive_exact_bytes(self):
        source = b'def main(): return 42\n'; config = {'value': 7}
        self.assertEqual(artifacts.unpack(artifacts.bundle(source, config)), (source, canonical(config)))

    def test_archive_traversal_and_compression_rejected(self):
        for name, compression in (('../source.py', zipfile.ZIP_STORED), ('source.py', zipfile.ZIP_DEFLATED)):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w', compression=compression) as archive:
                archive.writestr(name, b'code'); archive.writestr('configuration.json', b'{}')
            with self.assertRaises(runtime.RuntimeFailure): artifacts.unpack(buffer.getvalue())

    def test_oversized_build_rejected(self):
        with self.assertRaises(runtime.RuntimeFailure): artifacts.bundle(b'x'*8193, {})
        with self.assertRaises(runtime.RuntimeFailure): artifacts.unpack(b'x'*(artifacts.MAX_PLAIN+1))

    def test_runtime_image_substitution_rejected_even_when_signed(self):
        self.value['image'] = 'python:latest'
        with self.assertRaises(runtime.RuntimeFailure): self.verify(self.envelope())

class ArtifactBackupFormatTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        from chakravyuh import backup_store
        self.store = backup_store
        self.temp = tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local', prefix='artifact-backup-unit-')
        self.path = Path(self.temp.name)
        self.key = Ed25519PrivateKey.generate()
        for name in backup_store.ARTIFACT_FILES:
            backup_store.write(self.path / name, b'format-integrity-test-not-native-recovery')
        backup_store.seal_payload(self.path, {'scope': 'unit-integrity-only'}, self.key, artifacts=True)

    def tearDown(self): self.temp.cleanup()

    def test_v2_signature_covers_artifact_payload(self):
        self.assertEqual(self.store.verify_payload(self.path, self.key.public_key().public_bytes_raw())['schema'],
                         'chakravyuh-backup-v2')
        (self.path / 'artifacts.json').write_bytes(b'tampered')
        with self.assertRaises(runtime.RuntimeFailure):
            self.store.verify_payload(self.path, self.key.public_key().public_bytes_raw())

    def test_v2_cannot_silently_omit_artifacts(self):
        (self.path / 'artifacts.json').unlink()
        with self.assertRaises(runtime.RuntimeFailure):
            self.store.verify_payload(self.path, self.key.public_key().public_bytes_raw())

    def test_validly_signed_wrong_version_file_set_rejected(self):
        import json
        envelope = json.loads((self.path / 'manifest.json').read_text())
        envelope['value']['schema'] = 'chakravyuh-backup-v1'
        envelope['signature'] = self.key.sign(self.store.DOMAIN + canonical(envelope['value'])).hex()
        (self.path / 'manifest.json').write_bytes(canonical(envelope))
        with self.assertRaises(runtime.RuntimeFailure):
            self.store.verify_payload(self.path, self.key.public_key().public_bytes_raw())

class ArtifactScanObserverTests(unittest.TestCase):
    def test_long_private_patterns_across_multiple_read_boundaries(self):
        from chakravyuh.artifact_probe import scan_stream
        pattern = b'private-value-' * 40
        for prefix in (0, 1, 31, 63, 64, 65):
            value = b'_' * prefix + pattern + b'_' * 70
            size, found = scan_stream(io.BytesIO(value), [pattern], chunk_size=64)
            self.assertEqual(size, len(value)); self.assertTrue(found)
        self.assertFalse(scan_stream(io.BytesIO(b'_' * 1000), [pattern], chunk_size=64)[1])

    def test_zero_read_size_cannot_silently_skip_verification(self):
        from chakravyuh.artifact_probe import scan_stream
        with self.assertRaises(ValueError): scan_stream(io.BytesIO(b'private'), [b'private'], chunk_size=0)
