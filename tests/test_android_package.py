"""Off-device checks for the exact work-profile broker policy."""

from pathlib import Path
import sqlite3
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chakravyuh.adapters.android_package import (
    APPROVAL, GRANT, POLICY_ID, PREFLIGHT, READBACK, RESTORE, SUSPEND, WRITER, PackageBroker,
)
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied
from tests.test_android_admission import SyntheticClock
from tools.android_package_lab import camera_authority, camera_pin_matches


class PackageTests(unittest.TestCase):
    def setUp(self):
        Path('.local').mkdir(mode=0o700, exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=Path('.local').resolve())
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.clock = SyntheticClock()
        self.clock.epoch = 'd' * 32
        self.admitted = True
        self.keys = {role: ed25519.Ed25519PrivateKey.generate() for role in ('broker', 'owner', 'operator', 'verifier')}
        self.keys['writer'] = ec.generate_private_key(ec.SECP256R1())
        self.broker = PackageBroker(
            Path(directory.name) / 'broker.db',
            binding={'system_id': '1' * 32, 'profile_id': '2' * 32, 'signer_sha256': '3' * 64,
                     'collection': '4' * 32, 'revision': 1, 'package': 'org.chakravyuh.camera',
                     'minimum_app_version': 1},
            key=self.keys['broker'], keys={name: key.public_key() for name, key in self.keys.items()},
            clock=self.clock, now_ns=self.clock.now, admitted=lambda *_args: self.admitted,
        )
        self.addCleanup(self.broker.db.close)

    def _propose(self, action, nonce='a' * 64, restriction=None):
        binding = self.broker.binding_id
        now = self.clock.now()
        grant = sign({'action': action, 'binding_sha256': binding, 'broker_epoch': self.clock.epoch,
                      'writer_nonce': nonce, 'restriction': restriction, 'starts_ns': now,
                      'expires_ns': now + 30_000_000_000}, self.keys['owner'], GRANT)
        preflight = sign({'binding_sha256': binding, 'writer_nonce': nonce, 'suspended': action == RESTORE,
                          'sibling_ok': True, 'observed_ns': now}, self.keys['verifier'], PREFLIGHT)
        intent = {'action': action, 'binding_sha256': binding, 'grant_id': self.broker.ingest(grant),
                  'preflight_id': self.broker.ingest(preflight)}
        return self.broker.propose(intent)

    def _approve(self, request):
        return self.broker.approve(request, sign({
            'request_id': request, 'policy': POLICY_ID, 'expires_ns': self.clock.now() + 30_000_000_000,
        }, self.keys['operator'], APPROVAL))

    def _observe(self, ticket, *, sibling=True, wrong_resume=False):
        target = ticket['value']
        suspended = target['action'] == SUSPEND
        self.clock.wall += 1_000_000_000
        completion = {'request_id': target['request_id'], 'writer_nonce': target['writer_nonce'],
                      'suspended': suspended, 'failed_packages': [], 'completed_ns': self.clock.now()}
        receipt = {'value': completion, 'signature': self.keys['writer'].sign(
            WRITER + canonical(completion), ec.ECDSA(hashes.SHA256()),
        ).hex()}
        proof = sign({'request_id': target['request_id'], 'binding_sha256': self.broker.binding_id,
                      'suspended': suspended, 'target_resumed': suspended if wrong_resume else not suspended,
                      'sibling_ok': sibling, 'observed_ns': self.clock.now()}, self.keys['verifier'], READBACK)
        return receipt, proof

    def test_authorized_package_and_recovery_require_distinct_native_proof(self):
        request = self._propose(SUSPEND)['request_id']
        self.assertEqual(self.broker.execute(request)['state'], 'awaiting_approval')
        self._approve(request)
        self.assertEqual(self.broker.execute(request)['state'], 'executing')
        ticket = self.broker.ticket(request)
        self.assertEqual(ticket['value']['package'], 'org.chakravyuh.camera')
        self.assertEqual(self._propose(RESTORE, nonce='c' * 64, restriction=request)['state'], 'denied')
        for invalid in ({'sibling': False}, {'wrong_resume': True}):
            with self.assertRaisesRegex(BrokerDenied, 'effect unverified'):
                self.broker.reconcile(request, *self._observe(ticket, **invalid))
            self.assertEqual(self.broker.get(request)['state'], 'executing')
        self.assertEqual(self.broker.reconcile(request, *self._observe(ticket))['state'], 'verified')
        with self.assertRaises(BrokerDenied):
            self.broker.ticket(request)
        recovery = self._propose(RESTORE, nonce='b' * 64, restriction=request)['request_id']
        self.assertEqual(self.broker.execute(recovery)['state'], 'awaiting_approval')
        self._approve(recovery)
        self.broker.execute(recovery)
        ticket = self.broker.ticket(recovery)
        self.assertEqual(self.broker.reconcile(recovery, *self._observe(ticket))['state'], 'verified')
        self.assertEqual(self.broker.journal_checkpoint()['value']['policy'], POLICY_ID)

    def test_expiry_refuses_and_never_allocates_a_native_ticket(self):
        request = self._propose(SUSPEND)['request_id']
        self._approve(request)
        self.clock.wall += 31_000_000_000
        self.assertEqual(self.broker.execute(request)['state'], 'stale')
        with self.assertRaises(BrokerDenied):
            self.broker.ticket(request)
        self.assertEqual(self.broker.db.execute('SELECT COUNT(*) FROM package_claims').fetchone()[0], 0)

    def test_retired_enrollment_cannot_receive_ticket(self):
        request = self._propose(SUSPEND)['request_id']
        self._approve(request)
        self.admitted = False
        self.assertEqual(self.broker.execute(request)['state'], 'stale')

    def test_wrong_admission_database_and_replacement_enrolled_key_refuse(self):
        camera = self.directory / 'camera'
        camera.mkdir(mode=0o700)
        conf = camera / 'binding.json'
        conf.touch(mode=0o600)
        conf.write_bytes(canonical(self.broker.binding))
        database = camera / 'admission.db'
        database.touch(mode=0o600)
        with sqlite3.connect(database) as db:
            db.executescript('CREATE TABLE binding (slot INTEGER, identity TEXT);'
                             'CREATE TABLE enrollment (slot INTEGER, key BLOB, expires INTEGER);'
                             'CREATE TABLE lifecycle (slot INTEGER, retired INTEGER);'
                             "INSERT INTO binding VALUES (1,'original');INSERT INTO lifecycle VALUES (1,0);")
            db.execute('INSERT INTO enrollment VALUES (1,?,?)', (b'original-key', self.clock.now() + 1))
        pin = camera_authority(camera)
        binding = digest(self.broker.binding)
        self.assertTrue(camera_pin_matches(camera, pin, binding, self.clock.now(), SUSPEND))
        self.assertFalse(camera_pin_matches(camera, pin, binding, self.clock.now() + 1, SUSPEND))
        self.assertTrue(camera_pin_matches(camera, pin, binding, self.clock.now() + 1, RESTORE))
        with sqlite3.connect(database) as db:
            db.execute('UPDATE binding SET identity=?', ('other-owner-bind',))
        self.assertFalse(camera_pin_matches(camera, pin, binding, self.clock.now(), RESTORE))
        with sqlite3.connect(database) as db:
            db.execute('UPDATE binding SET identity=?', ('original',))
            db.execute('UPDATE enrollment SET key=?', (b'other-key',))
        self.assertFalse(camera_pin_matches(camera, pin, binding, self.clock.now(), RESTORE))


if __name__ == '__main__':
    unittest.main()
