"""Inventory projection and TLS boundary checks using signed registrations."""

from dataclasses import replace
import hashlib
import http.client
import json
from pathlib import Path
import sqlite3
import ssl
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import runtime
from chakravyuh.adapters import docker, registry
from chakravyuh.adapters.android_file_report import FileVerifier
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import digest, signed
from chakravyuh.feed_health import DOMAIN, Feed, FeedHealth
from chakravyuh.incident_report import ReportDenied
from chakravyuh.inventory import SITE_DOMAIN, Inventory, RelationshipScope, historical_android_file, registered_docker
from chakravyuh.operator_api import Account, Incident, OperatorAPI
from chakravyuh.ontology import Snapshot
from tests.test_docker_adapter import FakeEngine


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=runtime.ROOT / ".local")))
        self.system_id = '1' * 32
        self.owner_keys = {}
        self.a, self.source_a, self.enrollment = self.enroll("a")
        self.b, self.source_b, _ = self.enroll("b")

    def enroll(self, label):
        key = Ed25519PrivateKey.generate()
        self.owner_keys[label] = key
        directory = self.root / label
        directory.mkdir(mode=0o700)
        control = registry.Registry(directory / "registry.sqlite", key.public_key())
        envelope = docker.enroll(control, engine=FakeEngine(), owner_key=key,
            system_id=self.system_id, adapter_id='2' * 32, revision=1,
            scope={"owner": "owned", "deployment_id": 'd' * 32, "project": "owned-project"},
            components=[{"id": "server", "kind": "workload", "native_id": 'a' * 64}],
            relationships=[])
        return control, registered_docker(control, self.system_id, label), envelope

    def test_same_system_alias_under_two_owners_has_distinct_scope(self):
        inventory = Inventory([self.source_a, self.source_b])
        only_a = inventory.describe(frozenset({self.source_a.identity}))["systems"]
        self.assertEqual([row["label"] for row in only_a], ["a"])
        self.assertEqual(only_a[0]["binding_sha256"], digest(self.enrollment))
        self.assertEqual(only_a[0]["protection"], "unknown")
        with self.assertRaises(ValueError):
            inventory.describe(frozenset({('f' * 64, self.system_id)}))
        with self.assertRaises(ValueError):
            Inventory([self.source_a, self.source_a])

    def signed_site(self, label, *, alias='3' * 32, systems=None):
        key = self.owner_keys[label]
        value = dict(schema='inventory-site-v1', site_id=alias, label='Co-located site',
                     systems=[self.system_id] if systems is None else systems)
        envelope = signed(value, key, domain=SITE_DOMAIN)
        return key.public_key(), envelope, digest(envelope)

    def test_site_aliases_are_owner_scoped_without_granting_sibling_access(self):
        inventory = Inventory([self.source_a, self.source_b], site_registrations=(self.signed_site('a'), self.signed_site('b')))
        a_grants, b_grants = (frozenset({source.identity}) for source in (self.source_a, self.source_b))
        own, foreign = (inventory.describe(grants) for grants in (a_grants, b_grants))
        self.assertEqual(own['systems'][0]['site_id'], own['sites'][0]['site_id'])
        self.assertEqual(own['sites'][0]['owner_id'], self.source_a.owner)
        self.assertNotEqual(own['sites'][0]['site_id'], foreign['sites'][0]['site_id'])
        self.assertNotIn(self.source_b.owner, json.dumps(own))
        self.assertEqual(inventory.describe(frozenset()), {'schema': 'system-inventory-v1', 'systems': []})
        self.a.retire(self.system_id, 1)
        retired = inventory.describe(a_grants)
        self.assertEqual(retired['systems'][0]['enrollment'], 'unknown')
        self.assertEqual(retired['sites'][0]['observation'], 'configured')

    def test_site_requires_the_owner_key_exact_pin_and_own_registered_members(self):
        owner, envelope, pin = self.signed_site('a')
        wrong_key = self.owner_keys['b'].public_key()
        for registrations in (
            ((wrong_key, envelope, pin),), ((owner, envelope, 'f' * 64),),
            (self.signed_site('a', systems=['f' * 32]),),
            (self.signed_site('a'), self.signed_site('a', alias='4' * 32)),
        ):
            with self.subTest(registrations=len(registrations)), self.assertRaises(ValueError):
                Inventory([self.source_a, self.source_b], site_registrations=registrations)

    def test_retirement_replaces_current_registration_with_unknown(self):
        inventory = Inventory([self.source_a, self.source_b])
        self.a.retire(self.system_id, 1)
        row, = inventory.describe(frozenset({self.source_a.identity}))["systems"]
        self.assertEqual(row["enrollment"], "unknown")
        self.assertIsNone(row["binding_sha256"])

    def test_retained_android_file_is_historical_and_never_a_current_feed_source(self):
        directory = runtime.ROOT / 'docs/evidence/android-file-reporting'
        owner_value = json.loads((directory / 'owner-public.json').read_bytes())
        owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(owner_value['public_key']))
        registration = json.loads((directory / 'registration.json').read_bytes())
        document = json.loads((directory / 'report.json').read_bytes())
        pins = json.loads((directory / 'pins.json').read_bytes())
        verifier = FileVerifier(registration, owner)
        source = historical_android_file(verifier, document, pins)
        inventory = Inventory([source, self.source_a])
        grants = frozenset({source.identity})
        item, = inventory.describe(grants)['systems']
        self.assertEqual((item['kind'], item['enrollment'], item['protection']), ('android', 'historical', 'unknown'))
        actual = inventory.relationship_view(grants, source.identity)
        self.assertEqual((actual['observation'], actual['current_authority']), ('historical', 'unknown'))
        self.assertEqual({node['kind'] for node in actual['nodes']}, {'system', 'device', 'resource'})
        self.assertEqual([fact['predicate'] for fact in actual['relationships']], ['part_of', 'part_of'])
        payload = json.dumps(actual)
        self.assertNotIn(verifier.binding['installation_key_sha256'], payload)
        self.assertNotIn(verifier.binding['resource_id'], payload)
        with self.assertRaises(PermissionError):
            inventory.relationship_view(frozenset({self.source_a.identity}), source.identity)
        with self.assertRaises(TimeoutError):
            inventory.require_current_registration(source.identity, time.monotonic() + 1)
        with self.assertRaises(ValueError):
            Inventory([replace(source, mode='registered')])
        with self.assertRaises(ReportDenied):
            historical_android_file(verifier, document, pins | {'registration_sha256': '0' * 64})
        with self.assertRaises(ReportDenied):
            historical_android_file(verifier, document, pins | {'tails': {}})

    def test_busy_registry_cannot_spend_multiple_read_budgets(self):
        inventory = Inventory([self.source_a, self.source_b])
        first = min(self.a, self.b, key=lambda source: hashlib.sha256(
            source.owner_public.public_bytes_raw()).hexdigest())
        lock = sqlite3.connect(first.path)
        try:
            lock.execute("BEGIN EXCLUSIVE")
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                inventory.describe(frozenset({self.source_a.identity, self.source_b.identity}))
            self.assertLess(time.monotonic() - started, 2.1)
        finally:
            lock.close()

    def test_tls_inventory_grant_does_not_need_incident_or_fall_through(self):
        pki = browser_pki(self.root)
        first, second, restricted, selected = tuple(char * 64 for char in 'abcd')
        own_grant = frozenset({self.source_a.identity})
        accounts = [Account(token[0], hashlib.sha256(token.encode()).hexdigest(),
                            "viewer", frozenset(), time.time_ns() + 60_000_000_000,
                            system_grants=grants)
                    for token, grants in [(first, own_grant), (second, frozenset())]]
        scope = RelationshipScope(self.source_a.identity, frozenset())
        accounts.append(Account('scoped', hashlib.sha256(restricted.encode()).hexdigest(), 'viewer', frozenset(),
                                time.time_ns() + 60_000_000_000, system_grants=own_grant,
                                relationship_scopes=(scope,)))
        workload_id = digest([*self.source_a.identity, 'workload', 'server'])
        chosen = RelationshipScope(self.source_a.identity, frozenset({workload_id}))
        accounts.append(Account('selected', hashlib.sha256(selected.encode()).hexdigest(), 'viewer', frozenset(),
                                time.time_ns() + 60_000_000_000, system_grants=own_grant,
                                relationship_scopes=(chosen,)))
        key = Ed25519PrivateKey.generate()
        feed = Feed(*self.source_a.identity, "0" * 32, key.public_key())
        feed_health = FeedHealth(self.root / "feeds.sqlite", [feed])
        payload = dict(schema="feed-heartbeat-v1", owner_id=feed.owner_id,
                       system_id=feed.system_id, source_id=feed.source_id,
                       epoch=1, sequence=1, observed_ns=time.time_ns(), state="ready",
                       binding_sha256=digest(self.enrollment), evidence_sha256=digest(self.enrollment))
        feed_health.record(signed(payload, key, domain=DOMAIN))
        api = OperatorAPI(self.root, accounts=accounts, incidents=[],
                          inventory=Inventory([self.source_a, self.source_b],
                                              site_registrations=(self.signed_site('a'), self.signed_site('b'))),
                          feed_health=feed_health,
                          audit_key=Ed25519PrivateKey.generate(),
                          certificate=pki / "server.crt", private_key=pki / "server.key")
        api.start()
        self.addCleanup(api.close)
        context = ssl.create_default_context(cafile=str(pki / "ca.crt"))

        def read(path, token):
            connection = http.client.HTTPSConnection("localhost", api.port,
                                                       context=context, timeout=3)
            try:
                headers = {"Authorization": "Bearer " + token} if token else {}
                connection.request("GET", path, headers=headers)
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()

        self.assertEqual(read("/api/inventory", None)[0], 401)
        self.assertEqual(read("/api/incidents", first)[1]["incidents"], [])
        self.assertEqual(read("/api/inventory", second)[1]["systems"], [])
        status, payload = read("/api/inventory", first)
        self.assertEqual(status, 200)
        row, = payload["systems"]
        self.assertEqual(row["owner_id"], self.source_a.owner)
        site, = payload['sites']
        self.assertEqual((site['site_id'], site['owner_id']), (row['site_id'], self.source_a.owner))
        self.assertNotIn(self.source_b.owner, json.dumps(payload))
        self.assertNotIn("owned-engine", json.dumps(payload))
        self.assertEqual(read("/api/systems", first)[1], {"systems": {}})
        prefix = "/api/inventory"
        own = f"{prefix}/{self.source_a.owner}/{self.system_id}/relationships"
        foreign = f"{prefix}/{self.source_b.owner}/{self.system_id}/relationships"
        self.assertEqual(read(foreign, first)[0], 403)
        self.assertEqual(read(own, second)[0], 403)
        self.assertEqual(read(own + "?start=" + "f" * 64, first)[0], 404)
        status, relationships = read(own, first)
        self.assertEqual(status, 200)
        self.assertEqual(relationships["observation"], "configured")
        self.assertEqual(relationships["current_authority"], "unknown")
        self.assertEqual([row["predicate"] for row in relationships["relationships"]], ["part_of"])
        self.assertNotIn("owned-engine", json.dumps(relationships))
        workload, = [row['id'] for row in relationships['nodes'] if row['kind'] == 'workload']
        status, relationships = read(own, restricted)
        self.assertEqual(status, 200)
        self.assertEqual([item['kind'] for item in relationships['nodes']], ['system'])
        self.assertEqual(relationships['relationships'], [])
        self.assertFalse(relationships['truncated'])
        self.assertIsNone(relationships['source_sha256'])
        self.assertIsNone(relationships['unsupported_relationships'])
        self.assertEqual(read(own + '?start=' + workload, restricted),
                         read(own + '?start=' + 'f' * 64, restricted))
        self.assertEqual(read(foreign, restricted)[0], 403)
        feed_path = f"{prefix}/{self.source_a.owner}/{self.system_id}/feeds"
        self.assertEqual(read(feed_path, second)[0], 403)
        status, health = read(feed_path, first)
        self.assertEqual(status, 200)
        self.assertEqual(health["feeds"][0]["state"], "healthy")
        self.assertEqual(health["current_protection"], "unknown")
        self.assertEqual(read(feed_path, selected)[0], 403)
        before = read(own, selected)
        context_route = own.replace('/relationships', '/analysis-context')
        status, brief = read(context_route, selected)
        self.assertEqual(status, 200)
        self.assertEqual(brief['status'], 'offline')
        self.assertEqual(brief['recommendations'], [])
        self.assertFalse(brief['provider_response_received'])
        self.assertEqual(brief['context_sha256'], digest(brief['context']))
        self.assertEqual(brief['context']['current_authority'], 'unknown')
        fact, = brief['context']['facts']
        self.assertEqual((fact['citation'], fact['predicate'], fact['basis']), ('fact-1', 'part_of', 'configured'))
        self.assertNotIn(self.source_a.owner, json.dumps(brief))
        self.assertNotIn(workload, json.dumps(brief))
        self.assertNotIn(digest(self.enrollment), json.dumps(brief))
        self.assertEqual(read(context_route, second)[0], 403)
        self.assertEqual(read(foreign.replace('/relationships', '/analysis-context'), selected)[0], 403)
        self.assertEqual(read(context_route, None)[0], 401)
        inventory_before = read('/api/inventory', selected)
        self.assertIsNone(inventory_before[1]['systems'][0]['binding_sha256'])
        self.assertEqual(len(before[1]['relationships']), 1)
        self.assertIsNone(before[1]['relationships'][0]['evidence_sha256'])
        self.assertTrue(all('instance' not in node for node in before[1]['nodes']))
        hidden_binding = {'id': 'private-storage'}
        hidden = {'id': 'private-storage', 'kind': 'storage', 'native_id': 'private-storage',
                  'binding': hidden_binding, 'binding_sha256': digest(hidden_binding)}
        revised = self.enrollment['value'] | {'revision': 2, 'components': self.enrollment['value']['components'] + [hidden]}
        self.a.enroll(registry.signed(revised, self.owner_keys['a']))
        self.assertEqual(read(own, selected), before)
        self.assertEqual(read(context_route, selected), (200, brief))
        self.assertEqual(read('/api/inventory', selected), inventory_before)
        self.assertEqual(len(read(own, first)[1]['relationships']), 2)
        self.a.retire(self.system_id, 2)
        self.assertEqual(read(own, first)[0], 503)
        self.assertEqual(read(feed_path, first)[0], 503)

    def test_restricted_projection_cannot_inherit_legacy_incident_exports(self):
        pki = browser_pki(self.root)
        account = Account('audit-viewer', 'a' * 64, 'viewer', frozenset({'b' * 32}),
                          time.time_ns() + 60_000_000_000, system_grants=frozenset({self.source_a.identity}),
                          relationship_scopes=(RelationshipScope(self.source_a.identity, frozenset()),))
        with self.assertRaisesRegex(ValueError, 'account registry'):
            OperatorAPI(self.root, accounts=[account], incidents=[Incident('b' * 32, lambda: {})],
                        inventory=Inventory([self.source_a]), audit_key=Ed25519PrivateKey.generate(),
                        certificate=pki / 'server.crt', private_key=pki / 'server.key')

    def test_scope_requires_every_granted_system_and_rejects_duplicates(self):
        inventory = Inventory([self.source_a, self.source_b])
        a = RelationshipScope(self.source_a.identity, frozenset())
        b = RelationshipScope(self.source_b.identity, frozenset())
        grants = frozenset({a.identity, b.identity})
        self.assertFalse(inventory.permits_relationship_scopes(grants, (a,)))
        self.assertFalse(inventory.permits_relationship_scopes(grants, (a, a)))
        self.assertTrue(inventory.permits_relationship_scopes(grants, (a, b)))


class RelationshipTests(unittest.TestCase):
    def test_closed_endpoints_and_combined_record_limit(self):
        snapshot = Snapshot(("a" * 64, "b" * 32), "c" * 64, "configured")
        for index in range(100):
            child = snapshot.node("workload", str(index))
            snapshot.relate(child, "part_of", snapshot.system, snapshot.source)
        with self.assertRaises(ValueError):
            snapshot.relate(snapshot.system, "authorized_for", child, snapshot.source)
        result = snapshot.export(deadline=time.monotonic() + 1)
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["nodes"]) + len(result["relationships"]), 64)

    def test_impact_traversal_stops_at_third_edge(self):
        snapshot = Snapshot(("a" * 64, "b" * 32), "c" * 64, "configured")
        chain = [snapshot.node("workload", str(index)) for index in range(5)]
        for before, after in zip(chain, chain[1:]):
            snapshot.relate(before, "depends_on", after, snapshot.source)
        result = snapshot.export(start=chain[0], deadline=time.monotonic() + 1)
        self.assertEqual([item["object"] for item in result["relationships"]], chain[1:4])
        self.assertNotIn(chain[4], {item["id"] for item in result["nodes"]})

    def test_hidden_intermediates_do_not_affect_paths_or_bounds(self):
        snapshot = Snapshot(('a' * 64, 'b' * 32), 'c' * 64, 'configured')
        start = snapshot.node('workload', 'start')
        end = snapshot.node('workload', 'end')
        directly_visible = snapshot.node('workload', 'peer')
        snapshot.relate(start, 'depends_on', directly_visible, snapshot.source)
        snapshot.relate(start, 'depends_on', directly_visible, 'd' * 64)
        for index in range(100):
            hidden = snapshot.node('workload', str(index))
            snapshot.relate(start, 'depends_on', hidden, snapshot.source)
            snapshot.relate(hidden, 'depends_on', end, snapshot.source)
        view = snapshot.export(start=start, deadline=time.monotonic() + 1,
                               visible=frozenset({start, end, directly_visible}))
        self.assertEqual({item['id'] for item in view['nodes']}, {start, directly_visible})
        self.assertEqual([item['object'] for item in view['relationships']], [directly_visible])
        self.assertFalse(view['truncated'])
        self.assertIsNone(view['unsupported_relationships'])
