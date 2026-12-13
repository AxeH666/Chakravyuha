"""The standalone installer accepts only a selected signed executable payload."""

from argparse import Namespace
import json
import subprocess
import sys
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

    def test_installed_enrollment_always_requires_independent_site_digest(self):
        options = ('package', 'trusted-key', 'expected-source', 'prefix', 'cache-dir',
                   'system', 'site-package', 'registry', 'selection', 'owner-key')
        arguments = [word for option in options for word in ('--' + option, 'fixture')]
        for operation in ('select', 'observe'):
            with self.subTest(operation=operation):
                result = subprocess.run([sys.executable, '-IB', distribution.__file__, 'twenty',
                                         operation, *arguments], cwd=self.directory,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertIn('--site-sha256', result.stderr.split('error:')[-1])

    def test_site_verifier_runs_from_the_signed_module_inventory(self):
        root = Path(__file__).resolve().parents[1]
        for name in distribution.CONSOLE_INPUTS:
            if name.startswith('chakravyuh/') and name.endswith('.py'):
                destination = self.directory / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                distribution.write(destination, (root / name).read_bytes())
        program = (
            'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); '
            'runpy.run_module("chakravyuh.customer_site_package",run_name="__main__")'
        )
        result = subprocess.run([sys.executable, '-IB', '-c', program, str(self.directory), '--help'],
                                cwd=self.directory, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('verify', result.stdout)

    def test_original_inventory_verifies_but_cannot_run_enrollment(self):
        files = {name: data for name, data in self.files.items() if name in (*distribution.CONSOLE_INPUTS, *distribution.EXECUTABLES)}
        manifest = self.manifest | {'files': {name: distribution.file_record(data) for name, data in files.items()}}
        envelope = {'value': manifest, 'signature': self.key.sign(
            distribution.DOMAIN + distribution.canonical(manifest)).hex()}
        self.bundle.write_bytes(distribution.encode(files, envelope))
        self.assertEqual(self.verify()[0], manifest)
        args = Namespace(package=self.bundle, trusted_key=self.public, expected_source=self.source['commit'])
        with self.assertRaisesRegex(ValueError, 'no Twenty enrollment'):
            distribution.twenty(args)

    def test_historical_browser_requires_complete_signed_inventory(self):
        files = {name: data for name, data in self.files.items()
                 if name not in (*distribution.HANDOFF_INPUTS, *distribution.VIEW_INPUTS, *distribution.EXECUTABLES)}
        for added in ((), (distribution.VIEW_INPUTS[0],), (distribution.VIEW_INPUTS[-1],), distribution.VIEW_INPUTS):
            with self.subTest(added=added):
                inventory = files | {name: self.files[name] for name in added} | distribution.EXECUTABLES
                manifest = self.manifest | {'files': {name: distribution.file_record(data) for name, data in inventory.items()}}
                envelope = {'value': manifest, 'signature': self.key.sign(
                    distribution.DOMAIN + distribution.canonical(manifest)).hex()}
                self.bundle.write_bytes(distribution.encode(inventory, envelope))
                if not added or added == distribution.VIEW_INPUTS:
                    self.assertEqual(self.verify()[0], manifest)
                else:
                    with self.assertRaisesRegex(ValueError, 'invalid distribution member inventory'):
                        self.verify()

    def test_writer_only_release_can_be_verified_but_cannot_supply_receipt_reader(self):
        files = {name: body for name, body in self.files.items() if name not in distribution.RECEIPT_INPUTS + distribution.BROKER_INPUTS + distribution.REGISTRATION_INPUTS + distribution.ORIGIN_INPUTS + distribution.RETIREMENT_INPUTS + distribution.VIEW_INPUTS + distribution.HANDOFF_INPUTS}
        manifest = self.manifest | {'files': {name: distribution.file_record(body) for name, body in files.items()}}
        envelope = {'value': manifest, 'signature': self.key.sign(
            distribution.DOMAIN + distribution.canonical(manifest)).hex()}
        self.bundle.write_bytes(distribution.encode(files, envelope))
        self.assertEqual(self.verify()[0], manifest)
        args = Namespace(package=self.bundle, trusted_key=self.public, expected_source=self.source['commit'])
        with self.assertRaisesRegex(ValueError, 'no offline receipt reader'):
            distribution.verify_twenty_receipt(args)

    def test_receipt_only_release_cannot_start_customer_broker(self):
        files = {name: body for name, body in self.files.items() if name not in distribution.BROKER_INPUTS + distribution.REGISTRATION_INPUTS + distribution.ORIGIN_INPUTS + distribution.RETIREMENT_INPUTS + distribution.VIEW_INPUTS + distribution.HANDOFF_INPUTS}
        manifest = self.manifest | {'files': {name: distribution.file_record(body) for name, body in files.items()}}
        envelope = {'value': manifest, 'signature': self.key.sign(
            distribution.DOMAIN + distribution.canonical(manifest)).hex()}
        self.bundle.write_bytes(distribution.encode(files, envelope))
        self.assertEqual(self.verify()[0], manifest)
        args = Namespace(package=self.bundle, trusted_key=self.public, expected_source=self.source['commit'])
        with self.assertRaisesRegex(ValueError, 'no Twenty broker command'):
            distribution.twenty_broker(args)

    def test_prior_registration_release_cannot_issue_grants_through_current_bootstrap(self):
        files = {name: data for name, data in self.files.items() if name not in distribution.ORIGIN_INPUTS + distribution.RETIREMENT_INPUTS + distribution.VIEW_INPUTS + distribution.HANDOFF_INPUTS}
        manifest = self.manifest | {'files': {name: distribution.file_record(data) for name, data in files.items()}}
        envelope = {'value': manifest, 'signature': self.key.sign(
            distribution.DOMAIN + distribution.canonical(manifest)).hex()}
        self.bundle.write_bytes(distribution.encode(files, envelope))
        self.assertEqual(self.verify()[0], manifest)
        args = Namespace(package=self.bundle, trusted_key=self.public, expected_source=self.source['commit'],
                         command='twenty-authority', operation='grant-sign')
        with self.assertRaisesRegex(ValueError, 'cannot issue a guarded owner grant'):
            distribution.twenty(args)

    def test_prior_origin_release_cannot_run_registration_retirement(self):
        files = {name:data for name,data in self.files.items() if name not in (distribution.RETIREMENT_INPUTS + distribution.VIEW_INPUTS + distribution.HANDOFF_INPUTS)}
        manifest = self.manifest | {'files': {name: distribution.file_record(data) for name, data in files.items()}}
        envelope = {'value': manifest, 'signature': self.key.sign(
            distribution.DOMAIN + distribution.canonical(manifest)).hex()}
        self.bundle.write_bytes(distribution.encode(files, envelope))
        self.assertEqual(self.verify()[0], manifest)
        args = Namespace(package=self.bundle, trusted_key=self.public, expected_source=self.source['commit'],
                         operation='retire')
        with self.assertRaisesRegex(ValueError, 'no selected registration retirement command'):
            distribution.twenty_registration(args)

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

    def test_cold_site_install_authenticates_pair_before_creating_prefix(self):
        from chakravyuh import customer_site_package as site
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        path = self.directory/'site.zip'
        prefix = self.directory/'installed'
        selected = dict(site_id='a'*32, operator_port=8443, trust_pins={
            role: str(i)*64 for i, role in enumerate(sorted(site.TRUST_ROLES), 2)})
        def archive(*, signer=self.key, source=None, changed=False):
            inputs = {name: b'fixture' for name in site.INPUTS}
            if changed:
                inputs['uv.lock'] = b'different dependency set'
            manifest = dict(schema=site.SCHEMA, profile=site.PROFILE, use='LOCAL_DEVELOPMENT',
                            activation='WITHHELD', product_acceptance='INCOMPLETE', site=selected,
                            source=source or self.source, inputs={n: site.file_record(v) for n, v in inputs.items()})
            raw = site.encode_package(inputs, site.signed(manifest, signer, domain=site.DOMAIN))
            path.write_bytes(raw)
            return distribution.fingerprint(raw)

        def verify_site(files, cache, module, command, options, *, capture):
            self.assertEqual((module, command, capture), ('chakravyuh.customer_site_package', ['verify'], True))
            result = site.verify(options['package'], Ed25519PublicKey.from_public_bytes(options['trusted_key'].read_bytes()),
                                 options['expected_source'])
            return subprocess.CompletedProcess([], 0, stdout=json.dumps(result).encode())

        def install(pin):
            return distribution.install(self.bundle, self.public, self.source['commit'], prefix, self.directory,
                                        site_package=path, site_sha256=pin)

        with patch.object(distribution, 'run_authenticated', side_effect=verify_site), \
             patch.object(distribution, 'pinned_uv', return_value='uv'):
            for reason, pin in [('wrong digest', '0'*64), ('different signer', archive(signer=Ed25519PrivateKey.generate()))]:
                with self.subTest(reason=reason), self.assertRaises(ValueError):
                    install(pin)
                self.assertFalse(prefix.exists())
            for change in [dict(source=dict(self.source, tree='b'*40)), dict(changed=True)]:
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'release differ'):
                    install(archive(**change))
                self.assertFalse(prefix.exists())
            pin = archive()
            real_run = subprocess.run
            def launched(cmd, **kwargs):
                if cmd[0] == './.venv/bin/python' and cmd[-1] == '--help':
                    return subprocess.CompletedProcess(cmd, 0)
                return real_run(cmd, **kwargs)
            with patch.object(distribution, 'install_dependencies', return_value={}), \
                 patch.object(distribution.subprocess, 'run', side_effect=launched):
                result = install(pin)
            def verify_installed():
                return distribution.verify_installed(self.bundle, self.public.read_bytes(), self.source['commit'],
                                                     prefix, site_sha256=pin, cache=self.directory)
            self.assertEqual(result, verify_installed())
            self.assertEqual(result['site_install']['site'], selected)
            archive_path = prefix/'.local/site.zip'
            self.assertEqual(archive_path.read_bytes(), path.read_bytes())
            archive_path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'digest differs'):
                verify_installed()
            archive_path.write_bytes(path.read_bytes())
            (prefix/'.local/site-install.json').write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError, 'receipt differs'):
                verify_installed()

    def test_private_publication_never_publishes_an_unsynced_file(self):
        with distribution.installation_parent(self.directory) as handle, \
                patch.object(distribution.os, 'fsync', side_effect=OSError('synthetic sync failure')):
            with self.assertRaises(OSError):
                distribution.publish_private(self.directory, handle, 'evidence.json', b'synthetic evidence')
        self.assertFalse((self.directory/'evidence.json').exists())
        self.assertEqual(list(self.directory.glob('.publish-*')), [])

    def test_private_publication_never_writes_into_a_replaced_directory(self):
        parent = self.directory/'publication'
        moved = self.directory/'original'
        parent.mkdir(mode=0o700)
        link = distribution.os.link
        def relocate(source, destination):
            parent.rename(moved)
            parent.mkdir(mode=0o700)
            (parent/'keep').touch()
            link(source, destination)
        with distribution.installation_parent(parent) as handle, patch.object(distribution.os, 'link', side_effect=relocate):
            with self.assertRaisesRegex(ValueError, 'stable, owned'):
                distribution.publish_private(parent, handle, 'evidence.json', b'synthetic evidence')
        self.assertEqual(list(parent.iterdir()), [parent/'keep'])
        self.assertEqual((moved/'evidence.json').read_bytes(), b'synthetic evidence')
        self.assertEqual(list(moved.glob('.publish-*')), [])

    def test_preflight_checks_destination_and_private_handoff_before_staging(self):
        target = self.directory/'requested'
        def check(**site):
            return distribution.preflight(self.bundle, self.public, self.source['commit'], target, self.directory, **site)
        with patch.object(distribution, 'install') as install:
            target.symlink_to(self.directory/'absent')
            self.assertEqual(check(), {'preflight': 'BLOCKED', 'phase': 'destination'})
            self.assertTrue(target.is_symlink())
            target.unlink()
            self.assertEqual(check(site_package=self.bundle)['phase'], 'site selection')
            self.assertEqual(check(site_package=self.bundle, site_sha256='0'*64)['phase'], 'site selection')
            self.public.write_bytes(bytes(32))
            self.assertEqual(check()['phase'], 'release verification')
            install.assert_not_called()
        self.assertFalse(target.exists())
        self.assertEqual(list(self.directory.glob('.chakra-preflight-*')), [])

    def test_preflight_rechecks_destination_and_cleans_staging_after_failure(self):
        target = self.directory/'requested'
        def check():
            return distribution.preflight(self.bundle, self.public, self.source['commit'], target, self.directory)
        receipt = {'artifact_sha256': distribution.fingerprint(self.bundle.read_bytes())}
        def occupy(*args, **kwargs):
            target.write_bytes(b'concurrent owner')
            return receipt
        with patch.object(distribution, 'pinned_uv'), patch.object(distribution, 'install', return_value=receipt), \
                patch.object(distribution, 'verify_installed', side_effect=occupy):
            self.assertEqual(check(), {'preflight': 'BLOCKED', 'phase': 'destination'})
        self.assertEqual(target.read_bytes(), b'concurrent owner')
        target.unlink()
        with patch.object(distribution, 'pinned_uv'), patch.object(distribution, 'install', side_effect=OSError):
            self.assertEqual(check(), {'preflight': 'BLOCKED', 'phase': 'offline install and readback'})
        self.assertFalse(target.exists())
        self.assertEqual(list(self.directory.glob('.chakra-preflight-*')), [])

    def test_preflight_parent_replacement_refuses_readiness_and_cleans_original(self):
        parent = self.directory/'parent'
        moved = self.directory/'moved'
        parent.mkdir(mode=0o700)
        target = parent/'requested'
        receipt = {'artifact_sha256': distribution.fingerprint(self.bundle.read_bytes())}
        def relocate(*args, **kwargs):
            parent.rename(moved)
            parent.mkdir(mode=0o700)
            return receipt
        with patch.object(distribution, 'pinned_uv'), patch.object(distribution, 'install', return_value=receipt), \
                patch.object(distribution, 'verify_installed', side_effect=relocate):
            result = distribution.preflight(self.bundle, self.public, self.source['commit'], target, self.directory)
        self.assertEqual(result, {'preflight': 'BLOCKED', 'phase': 'destination'})
        self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(list(moved.iterdir()), [])

    def test_install_failure_leaves_replacement_parent_untouched(self):
        parent = self.directory/'parent'
        moved = self.directory/'moved'
        parent.mkdir(mode=0o700)
        target = parent/'install'
        def relocate(*args, **kwargs):
            parent.rename(moved)
            target.mkdir(parents=True)
            (target/'sentinel').write_bytes(b'other installation')
            raise OSError('synthetic interruption')
        with patch.object(distribution, 'pinned_uv'), patch.object(distribution, 'install_dependencies', side_effect=relocate):
            with self.assertRaises(OSError):
                distribution.install(self.bundle, self.public, self.source['commit'], target, self.directory)
        self.assertEqual((target/'sentinel').read_bytes(), b'other installation')
        self.assertEqual(list(moved.iterdir()), [])

    def test_install_refuses_a_replacement_after_successful_dependency_sync(self):
        parent = self.directory/'parent'
        parent.mkdir(mode=0o700)
        target = parent/'install'
        moved = self.directory/'moved'
        def relocate(*args, **kwargs):
            parent.rename(moved)
            parent.mkdir(mode=0o700)
            target.mkdir(mode=0o700)
            (target/'sentinel').touch()
            return {}
        with patch.object(distribution, 'pinned_uv'), patch.object(distribution, 'install_dependencies', side_effect=relocate):
            with self.assertRaisesRegex(ValueError, 'directory moved'):
                distribution.install(self.bundle, self.public, self.source['commit'], target, self.directory)
        self.assertEqual(list(target.iterdir()), [target/'sentinel'])
        self.assertEqual(list(moved.iterdir()), [])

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
