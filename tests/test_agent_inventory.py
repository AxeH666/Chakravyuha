"""Owner-pinned configured inventory checks, including its HTTPS read path."""

import copy
import hashlib
import http.client
import json
import os
import ssl
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority
from chakravyuh.adapters import docker, registry
from chakravyuh.adapters.android_file_registration import DOMAIN as FILE_REGISTRATION, FileRegistry
from chakravyuh.adapters.workload import sign
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical, digest, signed
from chakravyuh.inventory import Inventory, registered_agent
from chakravyuh.operator_api import Account, OperatorAPI
from tests.test_agent_report import Fixture
from tests.test_docker_adapter import FakeEngine


class AgentInventoryTests(Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.path = self.directory / 'agent-grants.json'
        self.path.touch(mode=0o600)
        self.path.write_bytes(canonical(self.registration))
        self.options = {
            'owner_public': self.keys['owner'].public_key(), 'deployment': self.args['deployment'],
            'pin': digest(self.registration), 'label': 'Protected API',
        }
        self.source = registered_agent(self.path, **self.options)
        self.inventory = Inventory([self.source])
        self.grants = frozenset({self.source.identity})

    def row(self):
        return self.inventory.describe(self.grants)['systems'][0]

    def test_configured_view_uses_opaque_ids_and_carries_grant_validity(self):
        self.assertEqual(self.row()['enrollment'], 'registered')
        view = self.inventory.relationship_view(self.grants, self.source.identity)
        self.assertEqual(view['observation'], 'configured')
        self.assertEqual(view['current_authority'], 'unknown')
        self.assertNotIn('invokes_tool', {fact['predicate'] for fact in view['relationships']})
        access = [fact for fact in view['relationships'] if fact['predicate'] == 'authorized_for']
        self.assertEqual(len(access), 2)
        for fact in access:
            self.assertEqual(fact['evidence_sha256'], self.options['pin'])
            self.assertEqual(fact['valid_from_ns'], self.a['issued_ns'])
            self.assertEqual(fact['valid_until_ns'], self.a['expires_ns'])
        exported = json.dumps(view)
        for value in (self.a['family'], self.a['session'], self.a['key'], self.a['task'],
                      self.a['agent'], self.a['resource']):
            self.assertNotIn(value, exported)

    def test_different_revision_signature_and_deployment_do_not_activate(self):
        changed = copy.deepcopy(self.registration['value'])
        changed['roots'][self.a['task']]['expires_ns'] -= 1
        replacement = signed(changed, self.keys['owner'], domain=agent_authority.ROOT_DOMAIN)
        self.path.write_bytes(canonical(replacement))
        self.assertEqual(self.row()['enrollment'], 'unknown')
        with self.assertRaises(TimeoutError):
            self.inventory.relationship_view(self.grants, self.source.identity)
        self.path.write_bytes(canonical(self.registration))
        for overrides in ({'owner_public': self.keys['a'].public_key()}, {'deployment': 'e' * 32}):
            source = registered_agent(self.path, **(self.options | overrides))
            self.assertEqual(source.describe(time.monotonic() + 1)['enrollment'], 'unknown')

    def test_authorizer_workload_needs_current_enrollment_from_same_owner(self):
        owner = self.keys['owner']
        control = registry.Registry(self.directory / 'owner-enrollment.sqlite', owner.public_key())
        engine = FakeEngine()
        labels = engine.info['Config']['Labels']
        labels['com.docker.compose.service'] = 'authorizer'
        deployment = self.options['deployment']
        labels['io.chakravyuh.instance'] = deployment
        registration = docker.enroll(control, engine=engine, owner_key=owner, system_id=deployment,
            adapter_id='2' * 32, revision=1, scope={'owner': 'owned', 'deployment_id': deployment,
                'project': 'owned-project'}, components=[{'id': 'authorizer', 'kind': 'workload',
                'native_id': engine.info['Id']}], relationships=[])
        source = registered_agent(self.path, **self.options, authorizer_registry=control)
        inventory = Inventory([source])
        view = inventory.relationship_view(self.grants, source.identity)
        workload, = [item for item in view['nodes'] if item['kind'] == 'workload']
        relation, = [item for item in view['relationships'] if item['subject'] == workload['id']]
        self.assertEqual((relation['predicate'], relation['provenance'], relation['evidence_sha256']),
                         ('part_of', 'configured', digest(registration)))
        self.assertEqual(view['current_authority'], 'unknown')
        wrong = registry.Registry(self.directory / 'wrong-owner.sqlite', self.keys['a'].public_key())
        with self.assertRaises(ValueError):
            registered_agent(self.path, **self.options, authorizer_registry=wrong)
        control.retire(deployment, 1)
        self.assertEqual(inventory.describe(self.grants)['systems'][0]['enrollment'], 'unknown')
        with self.assertRaises(TimeoutError):
            inventory.relationship_view(self.grants, source.identity)

    def test_same_owner_android_enrollment_cannot_supply_agent_workload(self):
        owner = self.keys['owner']
        deployment = self.options['deployment']
        android = FileRegistry(self.directory / 'android-enrollment.sqlite', owner.public_key())
        envelope = sign(dict(schema='android-private-file-v1', system_id=deployment, resource_id='a' * 32,
            revision=1, profile='personal', package='org.chakravyuh.compat', minimum_version=4,
            apk_signer_sha256='a' * 64, tls_sha256='b' * 64, installation_key_sha256='c' * 64,
            file_sha256='d' * 64, file_bytes=4096, operation='read', invitation_nonce='e' * 64),
            owner, FILE_REGISTRATION)
        android._enroll(envelope, None)
        source = registered_agent(self.path, **self.options, authorizer_registry=android)
        inventory = Inventory([source])
        self.assertEqual(inventory.describe(self.grants)['systems'][0]['enrollment'], 'unknown')
        with self.assertRaises(TimeoutError):
            inventory.relationship_view(self.grants, source.identity)

    def test_missing_directory_symlink_fifo_and_non_private_files_yield_unknown(self):
        self.path.chmod(0o644)
        self.assertEqual(self.row()['enrollment'], 'unknown')
        self.path.unlink()
        self.assertEqual(self.row()['enrollment'], 'unknown')
        os.mkfifo(self.path, mode=0o600)
        self.assertEqual(self.row()['enrollment'], 'unknown')
        self.path.unlink()
        self.path.symlink_to(self.directory)
        self.assertEqual(self.row()['enrollment'], 'unknown')

    def test_https_account_scope_starts_without_incidents(self):
        pki = browser_pki(self.directory)
        permitted, withheld = 'e' * 64, 'f' * 64
        accounts = [Account(token[0], hashlib.sha256(token.encode()).hexdigest(), 'viewer', frozenset(),
                            time.time_ns() + 30_000_000_000, system_grants=grants)
                    for token, grants in ((permitted, self.grants), (withheld, frozenset()))]
        api = OperatorAPI(self.directory, accounts=accounts, incidents=[], inventory=self.inventory,
                          audit_key=Ed25519PrivateKey.generate(), certificate=pki / 'server.crt',
                          private_key=pki / 'server.key')
        api.start()
        self.addCleanup(api.close)
        context = ssl.create_default_context(cafile=str(pki / 'ca.crt'))

        def get(path, token):
            connection = http.client.HTTPSConnection('localhost', api.port, context=context, timeout=3)
            try:
                connection.request('GET', path, headers={'Authorization': 'Bearer ' + token})
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()

        base = '/api/inventory/' + '/'.join(self.source.identity)
        self.assertEqual(get('/api/incidents', permitted)[1]['incidents'], [])
        self.assertEqual(get('/api/inventory', permitted)[1]['systems'][0]['kind'], 'agent')
        self.assertEqual(get(base + '/relationships', withheld)[0], 403)
        self.assertEqual(get(base + '/relationships', permitted)[1]['observation'], 'configured')
        self.assertEqual(get(base + '/feeds', permitted)[0], 503)
