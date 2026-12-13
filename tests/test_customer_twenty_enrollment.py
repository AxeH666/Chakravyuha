"""Scope checks for binding an installed package to an existing registration."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import customer_site_package
from chakravyuh.adapters import registry
from chakravyuh.evidence import digest, signed
from tools import customer_distribution as distribution, customer_twenty_enrollment as enrollment


class TwentyEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.release = Ed25519PrivateKey.generate()
        self.owner = Ed25519PrivateKey.generate()
        self.source = {'commit': '1' * 40, 'tree': '2' * 40}
        self.system = '3' * 32
        self.site = {
            'site_id': '4' * 32,
            'operator_port': 8443,
            'trust_pins': {
                'customer_owner': sha256(self.owner.public_key().public_bytes_raw()).hexdigest(),
                'evidence_custody': '5' * 64,
                'independent_vault': '6' * 64,
                'native_verifier': '7' * 64,
            },
        }
        self.args = dict(
            package=self.root/'console.zip', site_package=self.root/'site.zip',
            release_key=self.root/'release.pub', source=self.source['commit'], prefix=self.root/'prefix',
            registry_path=self.root/'registry.sqlite', system=self.system, owner=self.owner.public_key(),
        )
        self.args['release_key'].write_bytes(self.release.public_key().public_bytes_raw())
        with patch.object(distribution, 'subprocess', wraps=subprocess) as git:
            git.check_output.side_effect = lambda command, **kwargs: (
                b'7\n' if command[1:3] == ['cat-file', '-s']
                else self.source['tree'] + '\n' if command[1] == 'rev-parse' else b'fixture'
            )
            with patch('chakravyuh.release_manifest.source_binding', return_value=dict(self.source, dirty=False)):
                key = self.root/'release.key'
                distribution.write(key, self.release.private_bytes_raw())
                distribution.build(self.root, key, self.args['package'])
        self.make_site(self.args['site_package'], self.site)
        with patch.object(distribution, 'subprocess', wraps=subprocess) as bootstrap:
            bootstrap.check_output.return_value = b'uv 0.10.9'
            bootstrap.run.side_effect = lambda command, **kwargs: (
                subprocess.CompletedProcess(command, 0) if command[0].endswith(('chakra-console', 'chakra-console-admin', 'uv'))
                else subprocess.run(command, **kwargs)
            )
            distribution.install(self.args['package'], self.args['release_key'], self.source['commit'],
                                 self.args['prefix'], self.root)
        self.control = registry.Registry(self.args['registry_path'], self.owner.public_key())
        images = json.loads(enrollment.RECIPE.read_bytes())['deployment']['compose_override']['services']
        self.registration = {
            'schema': registry.SCHEMA, 'technology': 'docker', 'system_id': self.system,
            'adapter_id': '8' * 32, 'revision': 1,
            'engine': {'id': 'test-engine', 'version': '29.9.3', 'api': '1.56'},
            'scope': {'deployment_id': self.system, 'owner': 'owner', 'project': 'site'},
            'components': [], 'relationships': [],
        }
        for index, (role, specification) in enumerate(images.items(), start=1):
            binding = {'service': role, 'image_reference': specification['image']}
            self.registration['components'].append({
                'id': role, 'kind': 'workload', 'native_id': f'{index:064x}',
                'binding': binding, 'binding_sha256': digest(binding),
            })
        self.control.enroll(registry.signed(self.registration, self.owner))

    def make_site(self, destination, site):
        with patch.object(customer_site_package, 'source_binding', return_value=dict(self.source, dirty=False)), \
             patch.object(customer_site_package, 'git_input', return_value=b'fixture'):
            customer_site_package.build(self.root, site, self.release, destination)

    def binding(self, **updates):
        return enrollment.current_binding(**(self.args | updates))

    def test_cli_select_and_observe_with_distinct_key_files(self):
        owner_key, owner_public, selection = (self.root/name for name in ('owner.key', 'owner.pub', 'selection'))
        distribution.write(owner_key, self.owner.private_bytes_raw())
        distribution.write(owner_public, self.owner.public_key().public_bytes_raw())
        match = {
            'package': self.args['package'], 'site-package': self.args['site_package'],
            'release-key': self.args['release_key'], 'prefix': self.args['prefix'],
            'registry': self.args['registry_path'], 'expected-source': self.source['commit'],
            'system': self.system, 'selection': selection,
        }
        arguments = [word for key, value in match.items() for word in ('--' + key, str(value))]
        base = [sys.executable, '-m', 'tools.customer_twenty_enrollment']
        handoff = ['--site-sha256', sha256(self.args['site_package'].read_bytes()).hexdigest()]
        other = self.root/'other-site.zip'
        self.make_site(other, self.site | {'site_id': '9' * 32})
        different_site = arguments.copy()
        different_site[different_site.index('--site-package') + 1] = str(other)
        refused = subprocess.run([*base, 'select', *different_site, *handoff, '--owner-key', str(owner_key)],
                                 capture_output=True)
        self.assertEqual(refused.returncode, 1)
        self.assertFalse(selection.exists())
        selected = subprocess.check_output([*base, 'select', *arguments, *handoff, '--owner-key', str(owner_key)])
        observed = subprocess.check_output([*base, 'observe', *arguments, *handoff, '--owner-key', str(owner_public)])
        self.assertEqual(selected, observed)
        expected_images = {row['id']: row['binding']['image_reference'] for row in self.registration['components']}
        self.assertEqual(json.loads(observed)['configured_workloads'], expected_images)
        self.assertEqual(json.loads(observed)['protection'], 'UNKNOWN')
        self.assertEqual(json.loads(observed)['mode'], 'OBSERVE_ONLY')
        self.assertEqual(json.loads(observed)['activation'], 'WITHHELD')
        before = selection.read_bytes()
        retry = subprocess.run([*base, 'select', *arguments, '--owner-key', str(owner_key)], capture_output=True)
        self.assertEqual(retry.returncode, 1)
        self.assertEqual(selection.read_bytes(), before)

    def test_same_owner_other_site_and_new_registration_cannot_reuse_selection(self):
        initial = self.binding()
        selection = signed(initial, self.owner, domain=enrollment.DOMAIN)
        other = self.root/'other.zip'
        self.make_site(other, self.site | {'site_id': '9' * 32})
        with self.assertRaisesRegex(ValueError, 'owner selection differs'):
            enrollment.observe(selection, self.binding(site_package=other), self.owner.public_key())
        self.control.enroll(registry.signed(self.registration | {'revision': 2}, self.owner))
        with self.assertRaisesRegex(ValueError, 'owner selection differs'):
            enrollment.observe(selection, self.binding(), self.owner.public_key())
        self.control.retire(self.system, 2)
        with self.assertRaisesRegex(ValueError, 'system inactive'):
            self.binding()

    def test_install_tamper_refused_even_with_original_receipt(self):
        launcher = self.args['prefix']/'bin/chakra-console'
        launcher.write_bytes(b'replaced')
        with self.assertRaisesRegex(ValueError, 'installed file differs'):
            self.binding()

    def test_install_with_changed_mode_or_symlink_directory_is_refused(self):
        directory = self.args['prefix']/'bin'
        launcher = directory/'chakra-console'
        launcher.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'installed file mode differs'):
            self.binding()
        launcher.chmod(0o700)
        replacement = self.root/'bin'
        directory.rename(replacement)
        directory.symlink_to(replacement, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'canonical private directory required'):
            self.binding()

    def test_foreign_owner_and_non_twenty_registration_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'customer owner differs'):
            self.binding(owner=Ed25519PrivateKey.generate().public_key())
        component = self.registration['components'][0]
        component['binding']['image_reference'] = 'foreign'
        component['binding_sha256'] = digest(component['binding'])
        self.control.enroll(registry.signed(self.registration | {'revision': 2}, self.owner))
        with self.assertRaisesRegex(ValueError, 'pinned Twenty workload profile'):
            self.binding()

    def test_forged_selection_is_refused(self):
        current = self.binding()
        foreign = signed(current, Ed25519PrivateKey.generate(), domain=enrollment.DOMAIN)
        with self.assertRaisesRegex(ValueError, 'invalid signature envelope'):
            enrollment.observe(foreign, current, self.owner.public_key())

    def test_registry_parent_alias_is_refused(self):
        alias = self.root/'registry-alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'canonical private directory required'):
            self.binding(registry_path=alias/self.args['registry_path'].name)
