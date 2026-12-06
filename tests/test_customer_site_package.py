"""Offline verification of the signed local site setup bundle."""

from pathlib import Path
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import customer_site_package as package


class CustomerSitePackageTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.signer = Ed25519PrivateKey.generate()
        self.trusted = self.signer.public_key()
        self.expected = 'a' * 40
        self.binding = dict(commit=self.expected, tree='b' * 40, branch='local', dirty=False)
        self.site = dict(site_id='d' * 32, operator_port=8443,
                         trust_pins={role: f'{index:064x}' for index, role in
                                     enumerate(sorted(package.TRUST_ROLES), start=1)})

    def build(self, name='site.zip'):
        output = self.directory / name
        with patch.object(package, 'source_binding', return_value=self.binding), patch.object(
                package, 'git_input', side_effect=lambda root, commit, path: f'fixture {path}'.encode()):
            package.build(self.directory, self.site, self.signer, output)
        return output

    def rewrite(self, original, name, rewrite):
        updated = self.directory / name
        with ZipFile(original) as source, ZipFile(updated, mode='w') as target:
            for path in source.namelist():
                target.writestr(path, rewrite(path, source.read(path)))
        return updated

    def test_reproducible_input_bundle_preserves_withheld_activation(self):
        first = self.build()
        second = self.build('second.zip')
        self.assertEqual(first.read_bytes(), second.read_bytes())
        result = package.verify(first, self.trusted, self.expected)
        self.assertEqual(result['integrity'], 'PASS')
        self.assertEqual(result['manifest']['product_acceptance'], 'INCOMPLETE')
        self.assertEqual(result['manifest']['activation'], 'WITHHELD')
        self.assertEqual(result['manifest']['site'], self.site)
        self.assertEqual(set(result['manifest']['inputs']), set(package.INPUTS))

    def test_package_requires_independent_signer_and_revision(self):
        bundle = self.build()
        for trusted, expected in ((Ed25519PrivateKey.generate().public_key(), self.expected),
                                  (self.trusted, 'e' * 40)):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                package.verify(bundle, trusted, expected)

    def test_modified_input_and_extra_member_are_refused(self):
        bundle = self.build()
        changed = self.rewrite(bundle, 'modified.zip',
                              lambda path, content: b'changed' if path == 'uv.lock' else content)
        with self.assertRaisesRegex(ValueError, 'signed setup input'):
            package.verify(changed, self.trusted, self.expected)
        with ZipFile(bundle, mode='a') as writable:
            writable.writestr('signing.key', b'synthetic sentinel')
        with self.assertRaisesRegex(ValueError, 'file inventory'):
            package.verify(bundle, self.trusted, self.expected)

    def test_duplicate_member_and_dirty_checkout_are_refused(self):
        bundle = self.build()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with ZipFile(bundle, mode='a') as writable:
                writable.writestr(package.MANIFEST, b'synthetic duplicate')
        with self.assertRaisesRegex(ValueError, 'file inventory'):
            package.verify(bundle, self.trusted, self.expected)
        self.binding['dirty'] = True
        with self.assertRaisesRegex(ValueError, 'clean source'):
            self.build('dirty.zip')

    def test_shared_customer_trust_pin_or_release_signer_is_refused(self):
        from hashlib import sha256

        values = list(self.site['trust_pins'])
        self.site['trust_pins'][values[0]] = self.site['trust_pins'][values[1]]
        with self.assertRaisesRegex(ValueError, 'distinct'):
            self.build()
        self.site['trust_pins'][values[0]] = sha256(self.trusted.public_bytes_raw()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'distinct'):
            self.build()

    def test_build_refuses_existing_destination(self):
        original = self.build()
        previous = original.read_bytes()
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(original.read_bytes(), previous)

    def test_unsigned_trailing_bytes_are_refused(self):
        path = self.build()
        with path.open('ab') as stream:
            stream.write(b'synthetic trailing marker')
        with self.assertRaisesRegex(ValueError, 'package wrapping differs'):
            package.verify(path, self.trusted, self.expected)

    def test_key_reader_requires_a_private_regular_file(self):
        path = self.directory / 'key-placeholder'
        path.write_bytes(b'fixture')
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'invalid package input'):
            package.read_regular(path, 32, private=True)
        self.assertEqual(package.read_regular(path, 32), b'fixture')
        link = self.directory / 'link'
        link.symlink_to(path)
        with self.assertRaises(OSError):
            package.read_regular(link, 32)

    def test_git_input_uses_isolated_git_environment_for_size_and_blob(self):
        with patch.dict(os.environ, {'GIT_NO_REPLACE_OBJECTS': '0', 'GIT_DIR': 'unexpected'}):
            with patch.object(package.subprocess, 'check_output', side_effect=[b'7\n', b'fixture']) as git:
                self.assertEqual(package.git_input(self.directory, self.expected, 'uv.lock'), b'fixture')
        for args in git.call_args_list:
            environment = args.kwargs['env']
            self.assertEqual(environment['GIT_NO_REPLACE_OBJECTS'], '1')
            self.assertNotIn('GIT_DIR', environment)
        self.assertEqual(len(git.call_args_list), 2)
