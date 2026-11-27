"""Focused contract/fault checks. Native qualification is recorded separately."""

import copy
import concurrent.futures
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker, registry
from runtime.docker_adapter_host import Host, decode


class FakeEngine:
    def __init__(self):
        self.calls = []
        self.identity_value = {'id': 'owned-engine', 'version': '28.4.0', 'api': '1.51'}
        self.info = {'Id': 'a'*64, 'Image': 'sha256:'+'b'*64,
            'Config': {'Image': 'owned/image@sha256:'+'c'*64, 'User': '1000',
                'Env': ['SECRET=private-marker'], 'Labels': {'io.chakravyuh.owner': 'owned',
                    'io.chakravyuh.instance': 'd'*32, 'com.docker.compose.project': 'owned-project',
                    'com.docker.compose.service': 'server'}},
            'HostConfig': {'RestartPolicy': {'Name': 'no'}, 'NetworkMode': 'owned-network',
                'Privileged': False, 'CapAdd': None, 'CapDrop': None, 'SecurityOpt': None,
                'ReadonlyRootfs': False, 'NanoCpus': 1000000000, 'Memory': 123456, 'PidsLimit': 128},
            'NetworkSettings': {'Networks': {'owned': {'NetworkID': 'e'*64}}}, 'Mounts': [],
            'State': {'Status': 'running', 'Running': True, 'Pid': 123,
                'StartedAt': '2026-11-25T00:00:00Z', 'FinishedAt': '0001-01-01T00:00:00Z'}}
        self.ids = ['a'*64]

    def identity(self):
        return self.identity_value

    def inspect(self, kind, native_id):
        self.calls.append((kind, native_id))
        return copy.deepcopy(self.info)

    def instances(self, scope, service):
        return self.ids


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.owner, self.producer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.registry = registry.Registry(self.root/'registry.sqlite', self.owner.public_key())
        self.log = docker.ObservationLog(self.root/'events.sqlite', self.producer)
        self.engine = FakeEngine()
        self.envelope = self.enroll()

    def enroll(self, revision=1, system='1'*32):
        return docker.enroll(self.registry, engine=self.engine, owner_key=self.owner,
            system_id=system, adapter_id='2'*32, revision=revision,
            scope={'owner': 'owned', 'deployment_id': 'd'*32, 'project': 'owned-project'},
            components=[{'id': 'server', 'kind': 'workload', 'native_id': 'a'*64}], relationships=[])

    def observer(self):
        return docker.DockerObserver(self.envelope, self.owner.public_key(), self.engine, self.log)

    def test_upgraded_engine_preserves_history_and_requires_a_matching_registration(self):
        previous = self.envelope
        self.engine.identity_value = dict(self.engine.identity_value, version='29.9.3', api='1.56')
        observed = self.observer().observe('server')
        value = docker.verify_observation(observed, self.producer.public_key(), previous)
        self.assertEqual((value['identity'], value['state']), ('changed', 'unknown'))
        revised = self.enroll(revision=2)
        self.assertEqual(revised['value']['engine'], self.engine.identity_value)
        self.assertEqual(registry.verified(previous, self.owner.public_key()), previous['value'])
        self.engine.identity_value = dict(self.engine.identity_value, api='1.51')
        with self.assertRaises(registry.RegistrationDenied):
            self.enroll(revision=3)

    def test_signed_enrollment_and_current_reader(self):
        self.assertEqual(self.registry.current('1'*32), self.envelope)
        self.assertNotIn('SECRET', json.dumps(self.envelope))
        self.assertEqual(self.observer().describe()['actions'], [])

    def test_forged_or_wrong_owner_cannot_enroll(self):
        wrong = Ed25519PrivateKey.generate()
        with self.assertRaises(registry.RegistrationDenied):
            self.registry.enroll(registry.signed(self.envelope['value'], wrong))
        with self.assertRaises(registry.RegistrationDenied):
            registry.Registry(self.root/'registry.sqlite', wrong.public_key())

    def test_revision_advancement_and_retirement(self):
        with self.assertRaises(registry.RegistrationDenied): self.enroll()
        self.enroll(2)
        with self.assertRaises(registry.RegistrationDenied): self.registry.retire('1'*32, 1)
        self.registry.retire('1'*32, 2)
        with self.assertRaises(registry.RegistrationDenied): self.registry.current('1'*32)
        self.enroll(3)

    def test_ownership_conflict_is_atomic(self):
        with self.assertRaises(registry.RegistrationDenied): self.enroll(system='3'*32)
        self.assertEqual(self.registry.current('1'*32), self.envelope)
        with self.assertRaises(registry.RegistrationDenied): self.registry.current('3'*32)

    def test_concurrent_duplicate_enrollment_advances_once(self):
        def advance(_):
            try:
                self.enroll(2)
                return True
            except registry.RegistrationDenied:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(advance, range(2)))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(self.registry.current('1'*32)['value']['revision'], 2)

    def test_unknown_and_duplicate_components_or_relationships(self):
        for mutation in ('duplicate', 'unknown_relation', 'extra'):
            value = copy.deepcopy(self.envelope['value'])
            if mutation == 'duplicate': value['components'].append(value['components'][0])
            if mutation == 'unknown_relation': value['relationships'] = [{'subject':'server','object':'other','relation':'depends_on','provenance':'configured'}]
            if mutation == 'extra': value['secret'] = 'private-marker'
            with self.assertRaises(registry.RegistrationDenied): registry.validate(value)

    def test_registration_rejects_broad_images_scope_and_ambiguity(self):
        self.engine.ids.append('f'*64)
        with self.assertRaises(registry.RegistrationDenied): self.enroll(2)
        self.engine.ids.pop()
        self.engine.info['Config']['Image'] = 'owned/image:latest'
        with self.assertRaises(registry.RegistrationDenied): self.enroll(2)
        self.engine.info['Config']['Labels']['io.chakravyuh.owner'] = 'foreign'
        with self.assertRaises(registry.RegistrationDenied): self.enroll(2)

    def test_observation_signature_scope_freshness_and_minimization(self):
        envelope = self.observer().observe('server')
        value = docker.verify_observation(envelope, self.producer.public_key(), self.envelope)
        self.assertEqual(value['identity'], 'matched')
        self.assertEqual(value['state'], 'running')
        self.assertNotIn('private-marker', json.dumps(envelope))
        with self.assertRaises(registry.RegistrationDenied):
            docker.verify_observation(envelope, self.owner.public_key(), self.envelope)
        with self.assertRaises(registry.RegistrationDenied):
            docker.verify_observation(envelope, self.producer.public_key(), self.envelope,
                now_ns=value['recorded_ns']+121_000_000_000)
        self.envelope['value']['revision'] = 2
        with self.assertRaises(registry.RegistrationDenied):
            docker.verify_observation(envelope, self.producer.public_key(), self.envelope)

    def test_drift_or_replicas_never_remap(self):
        for mutation in ('restart', 'image', 'engine', 'replica'):
            engine = FakeEngine()
            if mutation == 'restart': engine.info['State']['StartedAt'] = '2026-11-25T01:00:00Z'
            if mutation == 'image': engine.info['Image'] = 'sha256:'+'f'*64
            if mutation == 'engine': engine.identity_value = dict(engine.identity_value, id='other')
            if mutation == 'replica': engine.ids.append('f'*64)
            observer = docker.DockerObserver(self.envelope, self.owner.public_key(), engine, self.log)
            event = observer.observe('server')
            value = docker.verify_observation(event, self.producer.public_key(), self.envelope)
            self.assertEqual(value['identity'], 'changed')
            self.assertEqual(value['facts'], {})
            self.assertEqual(value['state'], 'unknown')

    def test_signed_contradictory_native_facts_are_rejected(self):
        event = self.observer().observe('server')
        event['value']['decision']['facts']['running'] = False
        from chakravyuh.evidence import canonical
        event['signature'] = self.producer.sign(docker.OBSERVATION_DOMAIN+canonical(event['value'])).hex()
        with self.assertRaises(registry.RegistrationDenied):
            docker.verify_observation(event,self.producer.public_key(),self.envelope)

    def test_unavailable_native_and_unknown_id(self):
        self.engine.inspect = lambda *args: (_ for _ in ()).throw(OSError())
        value = self.observer().observe('server')['value']['decision']
        self.assertEqual(value['identity'], 'unknown')
        with self.assertRaises(registry.RegistrationDenied): self.observer().observe('foreign')

    def test_partial_native_response_keeps_all_state_unknown(self):
        del self.engine.info['State']['Pid']
        event = self.observer().observe('server')
        value = docker.verify_observation(event,self.producer.public_key(),self.envelope)
        self.assertEqual((value['identity'],value['state'],value['facts']),('unknown','unknown',{}))

    def test_host_finite_role_operation_and_live_retirement(self):
        host = Host(self.registry.path, self.owner.public_key(), '1'*32, self.log, self.engine)
        for role, body in [('outsider', {'operation': 'describe'}),
                           ('adapter-observer', {'operation':'stop','component':'server'}),
                           ('adapter-observer', {'operation':'observe','component':'foreign'}),
                           ('adapter-observer', {'operation':'describe','path':'/containers/json'})]:
            count = len(self.engine.calls)
            with self.assertRaises(registry.RegistrationDenied): host.dispatch(role, body)
            self.assertEqual(len(self.engine.calls), count)
        self.assertEqual(host.dispatch('adapter-observer', {'operation':'describe'})['actions'], [])
        self.registry.retire('1'*32, 1)
        with self.assertRaises(registry.RegistrationDenied): host.dispatch('adapter-observer', {'operation':'describe'})

    def test_bounded_decoder_rejects_duplicate_and_constants(self):
        for raw in (b'{"operation":"describe","operation":"stop"}', b'{"x":NaN}'):
            with self.assertRaises(ValueError): decode(raw)


if __name__ == '__main__':
    unittest.main()
