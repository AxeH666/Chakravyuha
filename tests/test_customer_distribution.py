"""The standalone installer accepts only a selected signed executable payload."""

from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools import customer_distribution as distribution


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.source = {'commit': '1'*40, 'tree': '2'*40}
        self.key = Ed25519PrivateKey.generate()
        self.public = self.directory/'release.pub'
        self.public.write_bytes(self.key.public_key().public_bytes_raw())
        self.files = {name:b'fixture' for name in distribution.INPUTS}
        self.files.update(distribution.EXECUTABLES)
        self.manifest = {'schema': distribution.SCHEMA, 'profile': distribution.PROFILE,
            'source': self.source, 'activation': 'WITHHELD', 'python': 'CPython 3.12',
            'uv': distribution.UV_VERSION, 'product_acceptance': 'INCOMPLETE',
            'files': {name: distribution.file_record(body) for name, body in self.files.items()}}
        self.envelope = {'value': self.manifest, 'signature':
            self.key.sign(distribution.DOMAIN + distribution.canonical(self.manifest)).hex()}
        self.bundle = self.directory/'payload.zip'
        self.bundle.write_bytes(distribution.encode(self.files, self.envelope))

    def verify(self, expected=None):
        return distribution.verify(self.bundle, self.public, expected or self.source['commit'])

    def test_signature_source_and_executable_inventory(self):
        manifest, files, digest = self.verify()
        self.assertEqual(self.manifest, manifest)
        self.assertEqual(self.files, files)
        self.assertEqual(distribution.fingerprint(self.bundle.read_bytes()), digest)
        with self.assertRaisesRegex(ValueError, 'independently selected source'):
            self.verify('0'*40)

    def test_original_inventory_verifies_but_cannot_run_enrollment(self):
        files = {name: data for name, data in self.files.items() if name not in distribution.ENROLLMENT_INPUTS}
        manifest = self.manifest | {'files': {name: distribution.file_record(data) for name, data in files.items()}}
        envelope = {'value': manifest, 'signature': self.key.sign(
            distribution.DOMAIN + distribution.canonical(manifest)).hex()}
        self.bundle.write_bytes(distribution.encode(files, envelope))
        self.assertEqual(self.verify()[0], manifest)
        args = Namespace(package=self.bundle, trusted_key=self.public, expected_source=self.source['commit'])
        with self.assertRaisesRegex(ValueError, 'no Twenty enrollment'):
            distribution.twenty(args)

    def test_substituted_public_key_refused(self):
        self.public.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaisesRegex(ValueError, 'signature refused'):
            self.verify()

    def test_changed_file_and_unsigned_extra_bytes_refused(self):
        altered = self.files | {'bin/chakra-console':distribution.CONSOLE_ENTRYPOINT+b'\n'}
        for raw in (distribution.encode(altered, self.envelope), self.bundle.read_bytes()+b'extra'):
            self.bundle.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'signed executable inventory'):
                self.verify()

    def test_extra_member_refused(self):
        with ZipFile(self.bundle, 'a') as file:
            file.writestr('unexpected.txt', b'sample')
        with self.assertRaisesRegex(ValueError, 'member inventory'):
            self.verify()

    def test_verify_before_install_and_preserve_existing_prefix(self):
        prefix = self.directory/'prefix'
        with self.assertRaisesRegex(ValueError, 'independently selected source'):
            distribution.install(self.bundle, self.public, '0'*40, prefix, self.directory)
        self.assertFalse(prefix.exists())
        prefix.mkdir()
        (prefix/'original').touch()
        with patch.object(distribution.subprocess, 'check_output', return_value=b'uv 0.10.9'):
            with self.assertRaises(FileExistsError):
                distribution.install(self.bundle, self.public, self.source['commit'], prefix, self.directory)
        self.assertEqual([prefix/'original'], list(prefix.iterdir()))
