import io
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import backup_store, runtime
from tools.twenty_recovery_payload import seal, verify


class TwentyRecoveryPayloadTests(unittest.TestCase):
    def setUp(self):
        base = runtime.ROOT / '.local'
        base.mkdir(mode=0o700, exist_ok=True)
        temp = TemporaryDirectory(prefix='twenty-recovery-test-', dir=base)
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.key = Ed25519PrivateKey.generate()
        self.source = {'deployment': 'a' * 32, 'registration_sha256': 'b' * 64,
                       'origin_sha256': 'c' * 64, 'checkpoint_sha256': 'd' * 64}
        backup_store.write(self.directory / 'database.dump', b'PGDMP-example')

    def write_storage(self, names, *, link=False):
        path = self.directory / 'storage.tar'
        backup_store.write(path, b'')
        with tarfile.open(path, 'w:') as archive:
            for name in names:
                entry = tarfile.TarInfo(name)
                if link:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = 'other'
                    archive.addfile(entry)
                else:
                    entry.size = 9
                    archive.addfile(entry, io.BytesIO(b'file-data'))

    def test_backup_recovers_the_exact_paired_payload_and_source(self):
        self.write_storage(['workspace/example.txt'])
        sealed = seal(self.directory, self.source, self.key)
        self.assertEqual(verify(self.directory, self.source, self.key.public_key()), sealed['value'])
        with self.assertRaisesRegex(ValueError, 'source differs'):
            verify(self.directory, self.source | {'checkpoint_sha256': 'e' * 64}, self.key.public_key())
        (self.directory / 'database.dump').write_bytes(b'PGDMP-changed')
        with self.assertRaisesRegex(ValueError, 'differs from its signed manifest'):
            verify(self.directory, self.source, self.key.public_key())

    def test_storage_traversal_is_rejected_before_signing(self):
        self.write_storage(['workspace/../elsewhere.txt'])
        with self.assertRaisesRegex(ValueError, 'unsafe or ambiguous'):
            seal(self.directory, self.source, self.key)

    def test_storage_links_are_rejected_before_signing(self):
        self.write_storage(['workspace/link'], link=True)
        with self.assertRaisesRegex(ValueError, 'unsafe or ambiguous'):
            seal(self.directory, self.source, self.key)
