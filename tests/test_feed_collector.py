"""Finite checks for Docker collector admission and source freshness."""

from hashlib import sha256
from pathlib import Path
import ssl
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker, registry
from chakravyuh.evidence import digest, signed
from chakravyuh.feed_collector import DockerFeedCollector
from chakravyuh.feed_health import Feed, FeedHealth
from tests.test_docker_adapter import FakeEngine


class DockerCollectorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner, producer, self.signer = (Ed25519PrivateKey.generate() for _ in range(3))
        self.engine = FakeEngine()
        control = registry.Registry(self.root / 'registry.sqlite', owner.public_key())
        self.registration = docker.enroll(control, engine=self.engine, owner_key=owner,
            system_id='1' * 32, adapter_id='2' * 32, revision=1,
            scope={'owner': 'owned', 'deployment_id': 'd' * 32, 'project': 'owned-project'},
            components=[{'id': 'server', 'kind': 'workload', 'native_id': 'a' * 64}], relationships=[])
        self.producer = producer
        self.observer = docker.DockerObserver(self.registration, owner.public_key(), self.engine,
            docker.ObservationLog(self.root / 'observations.sqlite', producer))
        self.feed = Feed(sha256(owner.public_key().public_bytes_raw()).hexdigest(), '1' * 32, '3' * 32,
                         self.signer.public_key())
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.options = dict(registration=self.registration, owner_public=owner.public_key(),
            observation_public=producer.public_key(), component='server', feed=self.feed,
            signer=self.signer, host='adapter-host', port=8443, context=context)
        self.collector = DockerFeedCollector(**self.options)
        self.journal = FeedHealth(self.root / 'feeds.sqlite', [self.feed])

    def current(self):
        return self.journal.describe(self.feed.identity[:2], digest(self.registration))['feeds'][0]

    def test_verified_observation_contributes_only_scoped_evidence(self):
        receipts = []

        def observe(host, port, context, operation, component):
            self.assertEqual((host, port, operation, component), ('adapter-host', 8443, 'observe', 'server'))
            self.assertIs(context, self.options['context'])
            receipts.append(self.observer.observe(component))
            return 200, receipts[-1]

        with patch.object(docker, 'request', side_effect=observe):
            heartbeat = self.collector.sample(1, 1)
        self.assertEqual(heartbeat['value']['evidence_sha256'], digest(receipts[0]))
        self.assertEqual(self.journal.record(heartbeat), 'recorded')
        self.assertEqual(self.current()['state'], 'healthy')
        view = self.journal.describe(self.feed.identity[:2], digest(self.registration))
        self.assertEqual(view['current_protection'], 'unknown')
        self.assertEqual(self.journal.describe(('0' * 64, self.feed.system_id), digest(self.registration))['feeds'], [])

    def test_pre_request_receipt_and_unmatched_identity_are_unavailable(self):
        readback = self.observer.observe('server')
        with patch.object(docker, 'request', return_value=(200, readback)):
            self.assertEqual(self.collector.sample(1, 1)['value']['state'], 'unavailable')
        self.engine.ids = []
        with patch.object(docker, 'request', side_effect=lambda *unused: (200, self.observer.observe('server'))):
            self.assertEqual(self.collector.sample(1, 2)['value']['state'], 'unavailable')

    def test_bad_signature_and_post_request_replay_cannot_refresh(self):
        start = time.time_ns()
        receipt = self.observer.observe('server')
        end = time.time_ns()
        clock = iter([start, end] * 3).__next__
        collector = DockerFeedCollector(**self.options, clock=clock)
        wrong = signed(receipt['value'], self.signer, domain=docker.OBSERVATION_DOMAIN)
        with patch.object(docker, 'request', side_effect=[(200, wrong), (200, receipt), (200, receipt)]):
            self.assertEqual(collector.sample(1, 1)['value']['state'], 'unavailable')
            self.assertEqual(collector.sample(1, 2)['value']['state'], 'ready')
            self.assertEqual(collector.sample(1, 3)['value']['state'], 'unavailable')

    def test_dependency_denial_and_recovery_preserve_signed_unknown(self):
        def request(*unused):
            return 200, self.observer.observe('server')

        with patch.object(docker, 'request', return_value=(403, {})):
            self.journal.record(self.collector.sample(1, 1))
        self.assertEqual(self.current()['reason'], 'permission_denied')
        with patch.object(docker, 'request', side_effect=TimeoutError):
            self.journal.record(self.collector.sample(1, 2))
        self.assertEqual(self.current()['reason'], 'unavailable')
        with patch.object(docker, 'request', side_effect=request):
            self.journal.record(self.collector.sample(1, 3))
        self.assertEqual(self.current()['state'], 'healthy')

    def test_insecure_context_or_shared_key_refused(self):
        with self.assertRaisesRegex(ValueError, 'TLS'):
            DockerFeedCollector(**(self.options | {'context': ssl.create_default_context()}))
        with self.assertRaisesRegex(ValueError, 'trust'):
            DockerFeedCollector(**(self.options | {'observation_public': self.signer.public_key()}))
        with self.assertRaisesRegex(ValueError, 'binding'):
            DockerFeedCollector(**(self.options | {'component': 'other-system'}))

    def test_cadence_gap_is_explicit_and_admission_failure_stops_writer(self):
        stop = Event()
        sequences = []

        def record(envelope):
            sequences.append(envelope['value']['sequence'])
            return 'recorded' if len(sequences) == 1 else 'capacity'

        with patch('chakravyuh.feed_collector.time.monotonic', side_effect=[0, 0, 16, 16]), \
                patch.object(stop, 'wait', return_value=False), patch.object(docker, 'request', return_value=(503, {})), \
                patch.object(self.journal, 'record', side_effect=record):
            with self.assertRaisesRegex(RuntimeError, 'capacity'):
                self.collector.run(self.journal, 1, stop)
        self.assertEqual(sequences, [1, 4])
