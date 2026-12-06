"""Signed source and continuity checks for the passive agent feed."""

from hashlib import sha256
import json
import shutil
import sqlite3
import ssl
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker, registry
from chakravyuh.agent_authority_runtime import AgentJournal, DOMAIN as NATIVE_DOMAIN
from chakravyuh.agent_monitor import AgentFeedCollector
from chakravyuh.decision_log import STATE_DOMAIN, ZERO, RouterFailure
from chakravyuh.evidence import canonical, digest, signed
from chakravyuh.feed_health import Feed, FeedHealth
from tests.test_agent_report import Fixture
from tests.test_docker_adapter import FakeEngine


class AgentMonitorTests(Fixture, TestCase):
    def setUp(self):
        super().setUp()
        owner = self.keys['owner'].public_key()
        deployment = self.args['deployment']
        self.engine = FakeEngine()
        self.engine.info['Config']['Labels']['com.docker.compose.service'] = 'authorizer'
        self.engine.info['Mounts'] = [
            {'Type': 'bind', 'Destination': '/run/agent-policy', 'RW': False},
            {'Type': 'bind', 'Destination': '/run/agent-journal', 'RW': True},
        ]
        control = registry.Registry(self.directory / 'registry.sqlite', owner)
        enrollment = docker.enroll(control, engine=self.engine, owner_key=self.keys['owner'],
            system_id=deployment, adapter_id='2' * 32, revision=1,
            scope={'owner': 'owned', 'deployment_id': deployment, 'project': 'owned-project'},
            components=[{'id': 'authorizer', 'kind': 'workload', 'native_id': 'a' * 64}], relationships=[])
        self.observer_key, self.signer = (Ed25519PrivateKey.generate() for _ in range(2))
        self.observer = docker.DockerObserver(enrollment, owner, self.engine,
            docker.ObservationLog(self.directory / 'observations.sqlite', self.observer_key))
        self.path = self.directory / 'agent-grants.json'
        self.path.touch(mode=0o600)
        self.path.write_bytes(canonical(self.registration))
        self.native = AgentJournal(self.directory / 'native.sqlite', self.keys['native'])
        self.feed = Feed(sha256(owner.public_bytes_raw()).hexdigest(), deployment, 'e' * 32, self.signer.public_key())
        self.ledger = FeedHealth(self.directory / 'health.sqlite', [self.feed])
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.options = dict(registration=enrollment, owner_public=owner,
            observation_public=self.observer_key.public_key(), component='authorizer', feed=self.feed,
            signer=self.signer, host='adapter-host', port=8443, context=context, task_configuration=self.path,
            task_pin=digest(self.registration), journal_path=self.native.path,
            journal_public=self.keys['native'].public_key(), source_evidence_path=self.directory / 'source.sqlite')
        self.monitor = AgentFeedCollector(**self.options)
        self.request = self.enterContext(patch.object(docker, 'request', side_effect=self.reply))

    def reply(self, *_):
        return 200, self.observer.observe('authorizer')

    def sample(self, sequence, monitor=None):
        envelope = (monitor or self.monitor).sample(1, sequence)
        self.assertEqual(self.ledger.record(envelope), 'recorded')
        self.assertEqual(envelope['value']['binding_sha256'], self.options['task_pin'])
        return envelope['value']

    def test_quiet_source_and_native_activity_both_admit_new_signed_readback(self):
        quiet = self.sample(1)
        self.native.append(self.events[0])
        active = self.sample(2)
        self.assertEqual((quiet['state'], active['state']), ('ready', 'ready'))
        self.assertNotEqual(quiet['evidence_sha256'], active['evidence_sha256'])
        evidence = self.monitor.source_evidence.entries()
        self.assertEqual([digest(row['value']['decision']) for row in evidence],
                         [quiet['evidence_sha256'], active['evidence_sha256']])
        self.assertNotIn(self.a['session'], json.dumps(evidence))
        view = self.ledger.describe(self.feed.identity[:2], self.options['task_pin'])
        self.assertEqual(view['feeds'][0]['state'], 'healthy')
        self.assertEqual(view['current_protection'], 'unknown')

    def test_missing_config_and_read_permission_yield_unknown_then_recover(self):
        self.path.unlink()
        self.assertEqual(self.sample(1)['state'], 'unavailable')
        self.request.side_effect = None
        self.request.return_value = (403, {})
        self.assertEqual(self.sample(2)['state'], 'permission_denied')
        self.path.touch(mode=0o600)
        self.path.write_bytes(canonical(self.registration))
        self.request.side_effect = self.reply
        self.assertEqual(self.sample(3)['state'], 'ready')

    def test_stopped_issuer_cannot_contribute_ready_health(self):
        self.engine.info['State'].update(Status='exited', Running=False, Pid=0)
        self.assertEqual(self.sample(1)['state'], 'unavailable')

    def test_signer_separation_and_same_process_rollback(self):
        with self.assertRaises(ValueError):
            AgentFeedCollector(**(self.options | {'journal_public': self.signer.public_key()}))
        with self.assertRaises(ValueError):
            AgentFeedCollector(**(self.options | {'source_evidence_path': self.native.path}))
        earlier = self.directory / 'empty.sqlite'
        shutil.copyfile(self.native.path, earlier)
        self.native.append(self.events[0])
        self.assertEqual(self.sample(1)['state'], 'ready')
        shutil.copyfile(earlier, self.native.path)
        self.assertEqual(self.sample(2)['state'], 'unavailable')

    def test_failure_to_preserve_source_evidence_leaves_health_unknown(self):
        with patch.object(self.monitor.source_evidence, 'append', side_effect=RouterFailure):
            self.assertEqual(self.sample(1)['state'], 'unavailable')
        self.assertEqual(self.sample(2)['state'], 'ready')

    def test_malformed_storage_type_degrades_and_recovers(self):
        self.native.append(self.events[0])
        self.assertEqual(self.sample(1)['state'], 'ready')
        with sqlite3.connect(self.native.path) as db:
            original, = db.execute('SELECT envelope FROM journal WHERE sequence=1').fetchone()
            db.execute('UPDATE journal SET envelope=? WHERE sequence=1', (original.decode('ascii'),))
        self.assertEqual(self.sample(2)['state'], 'unavailable')
        with sqlite3.connect(self.native.path) as db:
            db.execute('UPDATE journal SET envelope=? WHERE sequence=1', (original,))
        self.assertEqual(self.sample(3)['state'], 'ready')

    def test_foreign_signed_journal_record_cannot_establish_liveness(self):
        self.native.append(self.events[0] | {'deployment': 'c' * 32})
        self.assertEqual(self.sample(1)['state'], 'unavailable')
        wrong = Ed25519PrivateKey.generate()
        monitor = AgentFeedCollector(**(self.options | {'journal_public': wrong.public_key()}))
        self.assertEqual(self.sample(2, monitor)['state'], 'unavailable')

    def test_signed_advance_requires_chain_continuity(self):
        self.native.append(self.events[0])
        self.assertEqual(self.sample(1)['state'], 'ready')
        self.native.append(self.events[1])
        with sqlite3.connect(self.native.path) as db:
            row = self.native.entries()[-1]
            fork = signed(row['value'] | {'previous': ZERO}, self.keys['native'], domain=NATIVE_DOMAIN)
            tip = json.loads(db.execute('SELECT envelope FROM tip WHERE id=1').fetchone()[0])
            tip = signed(tip['value'] | {'tail': digest(fork)}, self.keys['native'], domain=STATE_DOMAIN)
            db.execute('UPDATE journal SET envelope=? WHERE sequence=2', (canonical(fork),))
            db.execute('UPDATE tip SET envelope=? WHERE id=1', (canonical(tip),))
        self.assertEqual(self.sample(2)['state'], 'unavailable')
