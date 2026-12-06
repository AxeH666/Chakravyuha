"""Frozen Q-02 pairs using signed, off-device contract fixtures."""

import copy
from dataclasses import replace
from hashlib import sha256
import http.client
import json
import secrets
import ssl
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_report
from chakravyuh.adapters import docker, registry
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical, digest, signed
from chakravyuh.feed_health import DOMAIN, STALE_NS, Feed, FeedHealth
from chakravyuh.incident_report import ReportDenied
from chakravyuh.inventory import Inventory, RelationshipScope, registered_agent, registered_docker
from chakravyuh.ontology import Snapshot, agent_snapshot
from chakravyuh.operator_api import Account, OperatorAPI
from tests.test_agent_report import Fixture
from tests.test_docker_adapter import FakeEngine


class ScopeCases(Fixture):
    def setUp(self):
        super().setUp()
        self.keys['owner'] = self.owner_key
        roots = copy.deepcopy(self.registration['value'])
        for grant in roots['roots'].values():
            grant['initiating_principal'] = self.owner_key.public_key().public_bytes_raw().hex()
        self.a, self.b = (roots['roots'][grant['task']] for grant in (self.a, self.b))
        self.registration = signed(roots, self.owner_key, domain=agent_report.tasks.ROOT_DOMAIN)
        self.args.update(registrations=[self.registration], keys=self.args['keys'] | {'owner': self.owner_key.public_key()})
        for event in self.events:
            event['task_revision'] = digest(roots)
            event['context']['binding'] = digest(self.a)
        self.engine = FakeEngine()
        self.control = registry.Registry(self.directory / 'software.sqlite', self.owner_key.public_key())
        self.issuer = Ed25519PrivateKey.generate()
        self.enrollment = self.enroll(1)
        self.system = registered_docker(self.control, self.args['deployment'], 'Software')
        self.inventory = Inventory([self.system])
        self.grants = frozenset({self.system.identity})

    def enroll(self, revision):
        return docker.enroll(self.control, engine=self.engine, owner_key=self.owner_key,
            system_id=self.args['deployment'], adapter_id='b' * 32, revision=revision,
            scope=dict(owner='owned', deployment_id=self.args['deployment'], project='owned-project'),
            components=[dict(id='server', kind='workload', native_id=self.engine.info['Id'])], relationships=[])

    def registration_view(self):
        return self.inventory.relationship_view(self.grants, self.system.identity)

    def observer(self):
        journal = docker.ObservationLog(self.directory / 'native.sqlite', self.issuer)
        return docker.DockerObserver(self.enrollment, self.owner_key.public_key(), self.engine, journal)

    def feed_health(self):
        self.clock = [self.now]
        self.feed = Feed(*self.system.identity, 'e' * 32, self.issuer.public_key())
        return FeedHealth(self.directory / 'health.sqlite', [self.feed], clock=lambda: self.clock[0],
                          monotonic=lambda: self.clock[0])

    def heartbeat(self):
        return dict(schema='feed-heartbeat-v1', owner_id=self.system.owner, system_id=self.system.id,
                    source_id=self.feed.source_id, epoch=1, sequence=1, observed_ns=self.clock[0], state='ready',
                    binding_sha256=digest(self.enrollment), evidence_sha256=digest(self.enrollment))

    def read_health(self, journal):
        view = journal.describe(self.system.identity, digest(self.enrollment))
        self.assertEqual(view['current_protection'], 'unknown')
        return view['feeds'][0]

    def report_roles(self):
        verifier, envelope, tails = self.build()
        reporter = agent_report.Reporter(verifier, self.snapshots, self.keys['report'])
        snapshot = agent_snapshot((self.system.owner, verifier.system_id), reporter, envelope)
        return reporter, snapshot, verifier.verify_download(envelope, tails)['agent']

    def viewer(self, inventory, grants, scopes=()):
        token = secrets.token_hex(32)
        account = Account('qualified-reader', sha256(token.encode()).hexdigest(), 'viewer', frozenset(),
                          time.time_ns() + 60_000_000_000, grants, scopes)
        pki = browser_pki(self.directory)
        service = OperatorAPI(self.directory, accounts=[account], inventory=inventory, incidents=[],
                              audit_key=Ed25519PrivateKey.generate(), certificate=pki / 'server.crt',
                              private_key=pki / 'server.key')
        service.start()
        self.addCleanup(service.close)
        context = ssl.create_default_context(cafile=str(pki / 'ca.crt'))

        def read(identity):
            connection = http.client.HTTPSConnection('localhost', service.port, context=context, timeout=2)
            try:
                connection.request('GET', '/api/inventory/' + '/'.join(identity) + '/relationships',
                                   headers={'Authorization': 'Bearer ' + token})
                response = connection.getresponse()
                return response.status, response.read()
            finally:
                connection.close()

        return service, account, read

    def test_01_owner_scope_positive(self):
        self.assertEqual(self.registration_view()['owner_id'], self.system.owner)

    def test_01_owner_scope_negative(self):
        foreign_registry = registry.Registry(self.directory / 'foreign.sqlite', self.foreign_key.public_key())
        foreign_registry.enroll(registry.signed(self.enrollment['value'], self.foreign_key))
        foreign = registered_docker(foreign_registry, self.system.id, 'Software')
        inventory = Inventory([self.system, foreign])
        service, account, read = self.viewer(inventory, self.grants)
        self.assertEqual(read(self.system.identity)[0], 200)
        self.assertEqual(read(foreign.identity)[0], 403)
        with self.assertRaises(PermissionError):
            service.relationship_read(account, foreign.identity, minimize=True)
        with self.assertRaises(PermissionError):
            service.relationship_read(replace(account), self.system.identity, minimize=True)

    def test_02_native_alias_positive(self):
        receipt = self.observer().observe('server')
        native = docker.verify_observation(receipt, self.issuer.public_key(), self.enrollment)
        self.assertEqual((native['component_id'], native['identity']), ('server', 'matched'))

    def test_02_native_alias_negative(self):
        self.engine.info['Config']['Labels']['com.docker.compose.service'] = 'different-service'
        receipt = self.observer().observe('server')
        native = docker.verify_observation(receipt, self.issuer.public_key(), self.enrollment)
        self.assertEqual((native['identity'], native['state'], native['facts']), ('changed', 'unknown', {}))

    def test_03_current_instance_positive(self):
        expected = self.enrollment['value']['components'][0]
        node_id = digest([*self.system.identity, 'workload', expected['id']])
        self.assertIn(dict(id=node_id, kind='workload', instance=digest([node_id, expected['binding_sha256']])),
                      self.registration_view()['nodes'])

    def test_03_current_instance_negative(self):
        former, = [node for node in self.registration_view()['nodes'] if node['kind'] == 'workload']
        self.engine.info['Id'] = 'f' * 64
        self.engine.ids = ['f' * 64]
        present = self.enroll(2)['value']['components'][0]
        current, = [node for node in self.registration_view()['nodes'] if node['kind'] == 'workload']
        self.assertEqual((current['id'], current['instance']),
                         (former['id'], digest([former['id'], present['binding_sha256']])))
        self.assertNotEqual(current['instance'], former['instance'])

    def test_04_active_enrollment_positive(self):
        self.assertEqual(self.inventory.require_current_registration(self.system.identity, time.monotonic() + 1),
                         digest(self.enrollment))

    def test_04_active_enrollment_negative(self):
        self.control.retire(self.system.id, 1)
        self.assertEqual(self.inventory.describe(self.grants)['systems'][0]['enrollment'], 'unknown')
        with self.assertRaises(TimeoutError):
            self.registration_view()

    def configured_sources(self):
        original = self.registration['value']
        modified = copy.deepcopy(original)
        modified['roots'][self.b['task']]['expires_ns'] -= 1
        modified = signed(modified, self.owner_key, domain=agent_report.tasks.ROOT_DOMAIN)
        sources = []
        for index, envelope in enumerate((self.registration, modified)):
            path = self.directory / f'conf-{index}.json'
            path.touch(mode=0o600)
            path.write_bytes(canonical(envelope))
            sources.append(registered_agent(path, owner_public=self.owner_key.public_key(),
                deployment=self.system.id, pin=digest(envelope), label='Agent'))
        ref = digest([*sources[0].identity, 'task', [digest(self.a), self.a['agent'], self.a['task'], self.a['execution']]])
        agent = digest([*sources[0].identity, 'agent', self.a['key']])
        scopes = (RelationshipScope(sources[0].identity, frozenset({ref, agent})),)
        return sources, scopes, ref

    def test_05_property_visibility_positive(self):
        (source, _), scopes, task = self.configured_sources()
        service, account, read = self.viewer(Inventory([source]), frozenset({source.identity}), scopes)
        status, body = read(source.identity)
        self.assertEqual(status, 200)
        view = json.loads(body)
        self.assertIn({'id': task, 'kind': 'task'}, view['nodes'])
        self.assertEqual(view, service.relationship_read(account, source.identity, minimize=True))
        self.assertTrue(all(item['evidence_sha256'] is None for item in view['relationships']))

    def test_05_property_visibility_negative(self):
        sources, scopes, _ = self.configured_sources()
        service, account, read = self.viewer(Inventory([sources[0]]), frozenset({sources[0].identity}), scopes)
        exported_before = read(sources[0].identity)
        minimized_before = canonical(service.relationship_read(account, sources[0].identity, minimize=True))
        service.inventory = Inventory([sources[1]])
        self.assertEqual(read(sources[1].identity), exported_before)
        self.assertEqual(canonical(service.relationship_read(account, sources[1].identity, minimize=True)), minimized_before)
        self.assertNotIn(self.b['resource'].encode(), minimized_before)
        self.assertNotIn(self.b['task'].encode(), minimized_before)

    def test_06_source_role_positive(self):
        ledger = self.feed_health()
        self.assertEqual(ledger.record(signed(self.heartbeat(), self.issuer, domain=DOMAIN)), 'recorded')

    def test_06_source_role_negative(self):
        ledger = self.feed_health()
        with self.assertRaises(ValueError):
            ledger.record(signed(self.heartbeat(), self.owner_key, domain=DOMAIN))
        self.assertEqual(self.read_health(ledger)['reason'], 'awaiting_observation')

    def test_07_observation_versus_configuration_positive(self):
        _, snapshot, _ = self.report_roles()
        observed, = [fact for fact in snapshot.facts if fact.predicate == 'invokes_tool']
        self.assertEqual(observed.provenance, 'observed')
        self.assertTrue(observed.evidence)

    def test_07_observation_versus_configuration_negative(self):
        sources, _, _ = self.configured_sources()
        source = sources[0]
        view = Inventory([source]).relationship_view(frozenset({source.identity}), source.identity)
        self.assertTrue(any(edge['predicate'] == 'authorized_for' for edge in view['relationships']))
        self.assertTrue(all(edge['provenance'] == 'configured' for edge in view['relationships']))
        self.assertEqual(view['current_authority'], 'unknown')

    def test_08_grant_expiry_positive(self):
        _, _, report = self.report_roles()
        self.assertEqual(report['requests'][0]['native_attribution'], 'VERIFIED_NATIVE')

    def test_08_grant_expiry_negative(self):
        stamp = self.a['expires_ns']
        self.events[0]['recorded_ns'] = stamp
        wire = self.captures[0]['envelope']['value']
        wire.update(start_ns=stamp-1, end_ns=stamp+1)
        self.captures[0]['envelope'] = signed(wire, self.keys['observer'])
        with self.assertRaisesRegex(ReportDenied, 'lifetime'):
            self.build()

    def test_09_required_receipt_positive(self):
        _, snapshot, _ = self.report_roles()
        read, = [fact for fact in snapshot.facts if fact.predicate == 'observed_using']
        self.assertIsNotNone(read.evidence)

    def test_09_required_receipt_negative(self):
        self.captures.pop(0)
        _, snapshot, report = self.report_roles()
        self.assertIn('good', report['missing_requests'])
        self.assertFalse({'invokes_tool', 'observed_using'} & {fact.predicate for fact in snapshot.facts})

    def test_10_freshness_positive(self):
        ledger = self.feed_health()
        ledger.record(signed(self.heartbeat(), self.issuer, domain=DOMAIN))
        self.clock[0] += STALE_NS - 1
        self.assertEqual(self.read_health(ledger)['state'], 'healthy')

    def test_10_freshness_negative(self):
        ledger = self.feed_health()
        ledger.record(signed(self.heartbeat(), self.issuer, domain=DOMAIN))
        self.clock[0] += STALE_NS
        actual = self.read_health(ledger)
        self.assertEqual((actual['state'], actual['reason']), ('unknown', 'stale'))

    def test_11_contradictory_fact_positive(self):
        ledger = self.feed_health()
        receipt = signed(self.heartbeat(), self.issuer, domain=DOMAIN)
        ledger.record(receipt)
        self.assertEqual(ledger.record(receipt), 'duplicate')
        self.assertEqual(self.read_health(ledger)['state'], 'healthy')

    def test_11_contradictory_fact_negative(self):
        ledger = self.feed_health()
        heartbeat = self.heartbeat()
        ledger.record(signed(heartbeat, self.issuer, domain=DOMAIN))
        incompatible = heartbeat | {'state': 'unavailable', 'evidence_sha256': None}
        self.assertEqual(ledger.record(signed(incompatible, self.issuer, domain=DOMAIN)), 'conflicting')
        self.assertEqual(self.read_health(ledger)['state'], 'unknown')

    def test_12_verified_effect_positive(self):
        reporter, _, report = self.report_roles()
        denied = report['requests'][1]
        self.assertEqual((denied['status'], denied['native_attribution'], denied['protected_bytes']),
                         (403, 'VERIFIED_NATIVE', 0))
        self.assertEqual(len(reporter.view()['recommendations']), 1)

    def test_12_verified_effect_negative(self):
        self.events.pop()
        reporter, _, report = self.report_roles()
        self.assertEqual((report['requests'][1]['status'], report['requests'][1]['native_attribution']), (403, 'UNKNOWN'))
        self.assertEqual(reporter.view()['recommendations'], [])


OWNER_ONE = Ed25519PrivateKey.generate()
OWNER_TWO = Ed25519PrivateKey.generate()


class OwnerOne(ScopeCases, unittest.TestCase):
    owner_key = OWNER_ONE
    foreign_key = OWNER_TWO


class OwnerTwo(ScopeCases, unittest.TestCase):
    owner_key = OWNER_TWO
    foreign_key = OWNER_ONE


class GlobalLimits(unittest.TestCase):
    def path(self, edges):
        state = Snapshot(('a' * 64, 'b' * 32), 'c' * 64, 'configured')
        nodes = [state.node('workload', index) for index in range(edges + 1)]
        for source, target in zip(nodes, nodes[1:]):
            state.relate(source, 'depends_on', target, state.source)
        return state.export(start=nodes[0], deadline=time.monotonic() + 1), nodes

    def records(self, edges):
        state = Snapshot(('a' * 64, 'b' * 32), 'c' * 64, 'configured')
        for index in range(edges):
            state.relate(state.node('workload', index), 'part_of', state.system, state.source)
        state.relate(state.node('workload', 0), 'part_of', state.system, 'd' * 64)
        return state.export(deadline=time.monotonic() + 1)

    def test_depth_supported(self):
        result, _ = self.path(3)
        self.assertEqual(len(result['relationships']), 3)
        self.assertFalse(result['truncated'])

    def test_depth_exceeded(self):
        result, nodes = self.path(4)
        self.assertEqual(len(result['relationships']), 3)
        self.assertNotIn(nodes[-1], {row['id'] for row in result['nodes']})
        self.assertTrue(result['truncated'])

    def test_result_limit_supported(self):
        result = self.records(31)
        self.assertEqual(len(result['nodes']) + len(result['relationships']), 64)
        self.assertFalse(result['truncated'])

    def test_result_limit_exceeded(self):
        result = self.records(32)
        self.assertLessEqual(len(result['nodes']) + len(result['relationships']), 64)
        self.assertTrue(result['truncated'])


if __name__ == '__main__':
    unittest.main()
