"""Check the owner inventory contract before any signed registration is published."""
from argparse import Namespace
import copy
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import registry
from chakravyuh.evidence import canonical, digest, signed
from tests.test_docker_adapter import FakeEngine
from tools import customer_twenty_registration as registration


class OwnerRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.system = 'a' * 32
        self.inventory = dict(system_id=self.system, adapter_id='b'*32, owner='owner', project='project',
            workloads={r: f'{n:064x}' for n, r in enumerate(registration.NETWORKS, 1)},
            networks={r: f'{n:064x}' for n, r in enumerate(sorted(registration.NETWORK_NAMES), 20)},
            volumes={r: 'test-'+r for r in registration.VOLUME_NAMES}, origin_peers={})
        inv = self.inventory
        labels = {'io.chakravyuh.owner': inv['owner'], 'io.chakravyuh.instance': self.system,
                  'com.docker.compose.project': inv['project']}
        recipe = json.loads(registration.enrollment.RECIPE.read_bytes())['deployment']['compose_override']['services']
        self.engine = FakeEngine()
        self.objects = {}
        for role, native_id in inv['workloads'].items():
            info = copy.deepcopy(self.engine.info)
            volume, destination = registration.MOUNTS[role]
            info.update(Id=native_id, Mounts=[dict(Type='volume', Name=inv['volumes'][volume],
                                                   Destination=destination, RW=True)])
            info['Config'].update(Image=recipe[role]['image'], Labels=labels|{'com.docker.compose.service': role})
            info['NetworkSettings'] = dict(Ports={}, Networks={n: dict(NetworkID=inv['networks'][n])
                                                      for n in registration.NETWORKS[role]})
            self.objects['workload', native_id] = info
        for name, native_id in inv['networks'].items():
            self.objects['network', native_id] = dict(Id=native_id, Created='now', Driver='bridge', Internal=True,
                EnableIPv6=False, Labels=labels|{'com.docker.compose.network': name},
                Containers={v:{} for r,v in inv['workloads'].items() if name in registration.NETWORKS[r]})
        for name, native_id in inv['volumes'].items():
            self.objects['storage', native_id] = dict(Name=native_id, CreatedAt='now', Driver='local', Scope='local', Options=None,
                Labels=labels|{'com.docker.compose.volume': name})
        self.engine.project_resources = lambda scope, kind: set(inv['networks' if kind=='network' else 'volumes'].values())
        self.engine.inspect = lambda kind, identity: self.objects[kind, identity]
        self.engine.instances = lambda scope, service: [inv['workloads'][service]]

    def test_exact_bindings_and_relations(self):
        value = registration.native_registration(self.engine, self.inventory, self.system)
        self.assertEqual((value['revision'],len(value['components']),len(value['relationships'])),(1,10,16))
        self.assertTrue(all(row['provenance']=='configured' for row in value['relationships']))

    def test_refuse_drift_and_unexpected_native_access(self):
        inv = self.inventory
        server = self.objects['workload',inv['workloads']['server']]
        net = self.objects['network',inv['networks']['origin']]
        volume = self.objects['storage',inv['volumes']['db-data']]
        for source,key,changed in (
            (server['Config'],'Image','other@sha256:'+'e'*64),
            (server['State'],'Running',False), (server['HostConfig'],'Privileged',True),
            (server['NetworkSettings'],'Ports',{'3000/tcp':[{'HostPort':'3000'}]}),
            (server,'Mounts',[]), (net,'Containers',net['Containers']|{'c'*64:{}}),
            (net,'Internal',False), (volume['Labels'],'com.docker.compose.volume','other'),
            (volume['Labels'],'io.chakravyuh.owner','other'), (volume,'Driver','nfs'), (volume,'Options',{'type':'nondefault'})):
            with self.subTest(key=key):
                original = source[key]
                try:
                    source[key] = changed
                    with self.assertRaises(ValueError):
                        registration.native_registration(self.engine, inv, self.system)
                finally:
                    source[key] = original

    def test_retired_pin_is_checked_inside_publication_transaction(self):
        signer = Ed25519PrivateKey.generate()
        value = registration.native_registration(self.engine, self.inventory, self.system)
        original = registry.signed(value, signer)
        next_revision = registry.signed(value | {'revision': 2}, signer)
        with TemporaryDirectory() as d:
            control = registry.Registry(Path(d)/'registry.sqlite', signer.public_key(), strict_schema=True)
            control.enroll(original)
            with self.assertRaisesRegex(ValueError, 'retired predecessor'):
                control.enroll(next_revision, retired_pin=digest(original))
            self.assertEqual(control.current(self.system), original)
            control.retire(self.system, 1)
            with self.assertRaisesRegex(ValueError, 'retired predecessor'):
                control.enroll(next_revision, retired_pin='0'*64)
            with control.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM revisions').fetchone()[0], 1)
                self.assertEqual(db.execute('SELECT count(*) FROM active').fetchone()[0], 0)
            control.enroll(next_revision, retired_pin=digest(original))
            self.assertEqual(control.current(self.system), next_revision)

    def test_transition_requires_genuine_provisioner_and_unchanged_endpoints(self):
        value = registration.native_registration(self.engine, self.inventory, self.system)
        initial = copy.deepcopy(value)
        successor = copy.deepcopy(value)
        successor['revision'] = 2
        address = {role: {'sample': role} for role in registration.NETWORKS}
        with self.assertRaisesRegex(ValueError, 'bootstrap component'):
            registration.check_transition(initial, successor, address, address)
        server = next(row for row in successor['components'] if row['id']=='server')
        provisioner = copy.deepcopy(server)
        provisioner.update(id='provisioner',native_id='e'*64)
        provisioner['binding'].update(id='e'*64,service='provisioner', image_reference=registration.PROVISIONER_IMAGE,
            user='65534:65534', read_only=True, cap_drop=['ALL'], security_opt=['no-new-privileges:true'],
            mounts=[], networks=[self.inventory['networks']['origin']])
        provisioner['binding_sha256']=digest(provisioner['binding'])
        initial['components'].append(provisioner)
        for relation, target in [('attached_to','origin'),('depends_on','server')]:
            initial['relationships'].append(dict(subject='provisioner',relation=relation,object=target,provenance='configured'))
        server['native_id']='d'*64
        server['binding'].update(id='d'*64,started_at='replacement')
        server['binding_sha256']=digest(server['binding'])
        registration.check_transition(initial, successor, address, address)
        with self.assertRaisesRegex(ValueError, 'endpoint'):
            registration.check_transition(initial, successor, address, address|{'worker': {'sample':'other'}})
        with self.assertRaisesRegex(ValueError, 'adapter differs'):
            registration.check_transition(initial, successor|{'adapter_id':'c'*32}, address, address)
        with self.assertRaisesRegex(ValueError, 'relationship'):
            registration.check_transition(initial, successor|{'relationships':[]}, address, address)

    def test_failed_initial_database_creation_allows_retry_at_same_destination(self):
        public = Ed25519PrivateKey.generate().public_key()
        with TemporaryDirectory() as directory:
            path = Path(directory)/'registry.sqlite'
            with patch.object(sqlite3, 'connect', side_effect=sqlite3.OperationalError('injected open failure')):
                with self.assertRaises(sqlite3.OperationalError):
                    registry.Registry(path, public, strict_schema=True)
            self.assertFalse(path.exists())
            registry.Registry(path, public, strict_schema=True)
            registration.check_registry(path, public)

    def test_current_native_inspection_refuses_changed_binding_without_mutation(self):
        signer = Ed25519PrivateKey.generate()
        owner = signer.public_key()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/'registry.sqlite'
            registry_store = registry.Registry(path, owner)
            value = registration.native_registration(self.engine, self.inventory, self.system)
            envelope = registry.signed(value, signer)
            registry_store.enroll(envelope)
            installed = {'source': {'commit': 'd'*40, 'tree': 'a'*40}, 'artifact_sha256': '1'*64}
            site = {'package_sha256': '2'*64, 'manifest': {'site': {'site_id': '3'*32}}}
            owner_pin = '4'*64
            prefix = root/'installed'
            selection = registration.enrollment.selection_binding(installed, site, owner_pin, prefix, path, self.system, digest(envelope))
            review = dict(schema='customer-twenty-initial-registration-review-v1', registration=value,
                          source=installed['source'], distribution_sha256=installed['artifact_sha256'],
                          site_sha256=site['package_sha256'], site_id=selection['site_id'], owner_sha256=owner_pin,
                          prefix=str(prefix), registry=str(path), origin_peers={})
            selection_file, review_file = root/'selection.json', root/'review.json'
            registration.distribution.write(selection_file, canonical(signed(selection, signer, domain=registration.enrollment.DOMAIN)))
            registration.distribution.write(review_file, canonical(review))
            args = Namespace(registry=path, prefix=prefix, system=self.system, selection=selection_file,
                             native_review=review_file, native_review_sha256=digest(review), inventory=None,
                             bootstrap_review=None, bootstrap_review_sha256=None, retired_selection=None)
            before = path.read_bytes()
            result = registration.inspect_current(args, self.engine, installed, site, owner_pin, owner)
            self.assertEqual(result['native_inventory'], 'MATCHED')
            self.assertEqual(result['protection'], 'UNKNOWN')
            self.assertEqual(result['registration_sha256'], digest(envelope))
            args.native_review_sha256 = '0'*64
            with self.assertRaisesRegex(ValueError, 'retained digest'):
                registration.inspect_current(args, self.engine, installed, site, owner_pin, owner)
            changed = review | {'native_endpoints': {}}
            review_file.write_bytes(canonical(changed))
            args.native_review_sha256 = digest(changed)
            with self.assertRaisesRegex(ValueError, 'review differs'):
                registration.inspect_current(args, self.engine, installed, site, owner_pin, owner)
            review_file.write_bytes(canonical(review))
            args.native_review_sha256 = digest(review)
            self.objects['workload',self.inventory['workloads']['server']]['State']['StartedAt'] = 'changed'
            with self.assertRaisesRegex(ValueError, 'native registry bindings changed'):
                registration.inspect_current(args, self.engine, installed, site, owner_pin, owner)
            self.assertEqual(path.read_bytes(), before)

    def test_existing_unrelated_database_and_owner_mismatch(self):
        signer = Ed25519PrivateKey.generate()
        key = signer.public_key()
        with TemporaryDirectory() as d:
            unrelated = Path(d)/'other.db'
            with sqlite3.connect(unrelated) as db:
                db.execute('CREATE TABLE records (value TEXT)')
            unrelated.chmod(0o600)
            before = unrelated.read_bytes()
            with self.assertRaisesRegex(ValueError, 'existing destination'):
                registration.check_registry(unrelated, key)
            self.assertEqual(unrelated.read_bytes(), before)
            path = Path(d)/'registry.sqlite'
            registry.Registry(path,key)
            registration.check_registry(path,key)
            with self.assertRaises(ValueError):
                registration.check_registry(path,Ed25519PrivateKey.generate().public_key())
            strict = registry.Registry(path, key, strict_schema=True)
            with sqlite3.connect(path) as db:
                db.execute('CREATE INDEX extra ON revisions(revision)')
            with self.assertRaises(ValueError):
                registration.check_registry(path, key)
            with self.assertRaises(ValueError):
                registry.Registry(path, key, strict_schema=True)
            # Recheck on the write connection even after an earlier successful open.
            value = registration.native_registration(self.engine, self.inventory, self.system)
            with self.assertRaisesRegex(ValueError, 'existing destination'):
                strict.enroll(registry.signed(value, signer))
            with strict.connect() as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM active').fetchone(), (0,))
