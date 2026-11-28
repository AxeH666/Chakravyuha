"""Off-device authorization tests with a synthetic enrolled camera key."""

from contextlib import redirect_stdout
from hashlib import sha256
import http.client
from io import StringIO
from ipaddress import IPv4Address
from secrets import token_hex
import sqlite3
import ssl
import tempfile
from threading import Thread
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chakravyuh.adapters.android_admission import ADMISSION, APPROVAL, UPLOAD, CameraAdmission, key_bytes
from chakravyuh.adapters.android_photo import CLAIM, COMMAND, PROOF, PhotoAuthority
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied
from tests.test_android_admission import SyntheticAttestation, SyntheticClock
from tools.android_camera_lab import LabServer
from tools.android_camera_setup import initialize


class PhotoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'admission.db'
        self.epoch = SyntheticClock()
        self.camera_key, self.signer = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        authority = ed25519.Ed25519PrivateKey.generate()
        self.owner, self.guest = 'a' * 64, 'b' * 64
        self.binding = {
            'system_id': '1' * 32, 'profile_id': '2' * 32, 'signer_sha256': '3' * 64,
            'collection': '4' * 32, 'revision': 1, 'package': 'org.chakravyuh.camera', 'minimum_app_version': 1,
        }
        self.admission = CameraAdmission(self.path, self.binding, authority.public_key(),
                                        SyntheticAttestation(self.camera_key.public_key()),
                                        clock=self.epoch, now_ns=self.epoch.now)
        challenge = self.admission.challenge()
        body = {key: challenge[key] for key in ('nonce', 'binding_sha256')}
        approval = sign(dict(challenge, key_sha256=sha256(key_bytes(self.camera_key.public_key())).hexdigest()),
                        authority, APPROVAL)
        self.token = self.admission.admit(body['nonce'], [b'synthetic', bytes.fromhex(body['nonce'])],
                                         self._signature(ADMISSION, body), approval)['token']
        self.photo = PhotoAuthority(self.admission, self.signer, {
            'owner': sha256(self.owner.encode()).hexdigest(), 'guest': sha256(self.guest.encode()).hexdigest(),
        })
        self.session = self._device('arm')['session']

    def _signature(self, domain, proof):
        return self.camera_key.sign(domain + canonical(proof), ec.ECDSA(hashes.SHA256()))

    def _device(self, operation, session='', request=''):
        return getattr(self.photo, operation)(**self._device_payload(operation, session, request))

    def _device_payload(self, operation, session='', request=''):
        challenge = self.admission.upload_challenge(self.token)
        proof = {'binding_sha256': challenge['binding_sha256'], 'nonce': challenge['nonce'],
                 'operation': operation, 'session': session, 'request': request}
        user_input = {'token': self.token, 'nonce': proof['nonce'], 'signature': self._signature(PROOF, proof)}
        if session:
            user_input['session'] = session
        if request:
            user_input['request'] = request
        return user_input

    def _image(self, request):
        challenge = self.admission.upload_challenge(self.token)
        image = b'\xff\xd8one synthetic image\xff\xd9'
        proof = {'binding_sha256': challenge['binding_sha256'], 'nonce': challenge['nonce'],
                 'collection': self.binding['collection'], 'image_sha256': sha256(image).hexdigest(),
                 'request': request}
        return self.photo.upload(self.token, proof['nonce'], request, proof['collection'], image,
                                 self._signature(UPLOAD, proof))

    def _request(self, operator):
        return self.photo.request(operator, self.session, token_hex(16))

    def test_revoke_fences_a_fetched_command_and_keeps_owner_available(self):
        self.assertFalse(self.photo.status(self.guest)['allowed'])
        refused = self._request(self.guest)
        self.assertEqual(refused['status'], 'denied')
        self.assertIsNone(self._device('poll', self.session)['command'])
        self.photo.set_guest(True)
        allowed_guest = self._request(self.guest)['request']
        self._device('claim', self.session, allowed_guest)
        guest_image = self._image(allowed_guest)
        old = self._request(self.guest)['request']
        command = self._device('poll', self.session)['command']
        self.assertEqual(command['value']['request'], old)
        self.signer.public_key().verify(bytes.fromhex(command['signature']),
                                        COMMAND + canonical(command['value']), ec.ECDSA(hashes.SHA256()))
        self.photo.set_guest(False)
        self.assertEqual(self.photo.status(self.guest)['operator'], 'guest')
        self.assertEqual(self._request(self.guest)['status'], 'denied')
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, old)
        with self.assertRaises(BrokerDenied):
            self._image(old)
        self.photo.set_guest(True)
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, old)
        owner = self._request(self.owner)['request']
        observed = self._device('poll', self.session)['command']['value']
        proof = self._device('claim', self.session, owner)
        self.assertEqual(proof['value']['command_sha256'], digest(observed))
        self.signer.public_key().verify(bytes.fromhex(proof['signature']),
                                        CLAIM + canonical(proof['value']), ec.ECDSA(hashes.SHA256()))
        output = self._image(owner)
        with self.assertRaises(BrokerDenied):
            self._image(owner)
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, owner)
        with sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True) as db:
            self.assertCountEqual(db.execute('SELECT request,image FROM photo_images').fetchall(),
                                  [(owner, output['image_id']), (allowed_guest, guest_image['image_id'])])

    def test_closed_wrong_and_expired_sessions(self):
        pending = self._request(self.owner)['request']
        with self.assertRaises(BrokerDenied):
            self._device('claim', 'a' * 32, pending)
        self.epoch.wall += 13_000_000_000
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, pending)
        pending = self._request(self.owner)['request']
        self._device('close', self.session)
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, pending)

    def test_lost_reply_reconciles_the_original_without_reissuing(self):
        reference = token_hex(16)
        self.photo.set_guest(True)
        requested = self.photo.request(self.guest, self.session, reference)
        self.epoch.wall += 1_000_000_000
        self.assertEqual(self.photo.request(self.guest, self.session, reference), requested)
        with self.assertRaises(BrokerDenied):
            self.photo.request(self.owner, self.session, reference)
        self.photo.set_guest(False)
        self.assertEqual(self.photo.request(self.guest, self.session, reference)['status'], 'revoked')
        self.photo.set_guest(True)
        self.assertEqual(self.photo.request(self.guest, self.session, reference)['status'], 'revoked')
        self.assertIsNone(self._device('poll', self.session)['command'])

    def test_near_expiry_claim_has_short_budget_and_watch_ends(self):
        pending = self._request(self.owner)['request']
        self.epoch.wall += 11_900_000_000
        claim = self._device('claim', self.session, pending)['value']
        self.assertEqual(claim['remaining_ms'], 100)
        watched = self._device('watch', self.session, pending)
        self.assertEqual(self.photo.watch_current(watched, self.session, pending), 100)
        self.epoch.wall += 90_000_000
        self.assertEqual(self.photo.watch_current(watched, self.session, pending), 10)
        self.epoch.wall += 10_000_000
        with self.assertRaises(BrokerDenied):
            self.photo.watch_current(watched, self.session, pending)

    def test_live_watch_refuses_after_permission_is_revoked(self):
        self.photo.set_guest(True)
        command = self._request(self.guest)['request']
        self._device('claim', self.session, command)
        watched = self._device('watch', self.session, command)
        self.assertGreater(self.photo.watch_current(watched, self.session, command), 0)
        self.photo.set_guest(False)
        with self.assertRaises(BrokerDenied):
            self.photo.watch_current(watched, self.session, command)

    def test_tls_heartbeat_ends_when_current_grant_is_revoked(self):
        fixture = self.path.parent / 'tls'
        with redirect_stdout(StringIO()):
            initialize(SimpleNamespace(fixture=fixture, address=IPv4Address('127.0.0.1'),
                                       profile='1' * 32, package='org.chakravyuh.camera',
                                       signer='2' * 64, minimum_app_version=1))
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(fixture / 'tls.pem', fixture / 'tls.key')
        server = LabServer(('127.0.0.1', 0), self.admission, fixture / 'approvals', server_tls, photo=self.photo)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.photo.set_guest(True)
        command = self._request(self.guest)['request']
        self._device('claim', self.session, command)
        watch = self._device_payload('watch', self.session, command)
        watch['signature'] = watch['signature'].hex()
        context = ssl.create_default_context(cafile=str(fixture / 'tls.pem'))
        conn = http.client.HTTPSConnection('127.0.0.1', server.server_port, context=context, timeout=1)
        self.addCleanup(conn.close)
        conn.request('POST', '/android/v1/photo/watch', canonical(watch), {'Content-Type': 'application/json'})
        reply = conn.getresponse()
        self.assertEqual(reply.status, 200)
        self.assertEqual(int.from_bytes(reply.read(4), 'big'), 4000)
        self.photo.set_guest(False)
        reply.read()
        self.assertTrue(reply.isclosed())


if __name__ == '__main__':
    unittest.main()
