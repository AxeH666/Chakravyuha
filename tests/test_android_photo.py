"""Off-device authorization tests with a synthetic enrolled camera key."""

from hashlib import sha256
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chakravyuh.adapters.android_admission import ADMISSION, APPROVAL, UPLOAD, CameraAdmission, key_bytes
from chakravyuh.adapters.android_photo import CLAIM, COMMAND, PROOF, PhotoAuthority
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied
from tests.test_android_admission import SyntheticAttestation, SyntheticClock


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
        challenge = self.admission.upload_challenge(self.token)
        proof = {'binding_sha256': challenge['binding_sha256'], 'nonce': challenge['nonce'],
                 'operation': operation, 'session': session, 'request': request}
        user_input = {'token': self.token, 'nonce': proof['nonce'], 'signature': self._signature(PROOF, proof)}
        if session:
            user_input['session'] = session
        if request:
            user_input['request'] = request
        return getattr(self.photo, operation)(**user_input)

    def _image(self, request):
        challenge = self.admission.upload_challenge(self.token)
        image = b'\xff\xd8one synthetic image\xff\xd9'
        proof = {'binding_sha256': challenge['binding_sha256'], 'nonce': challenge['nonce'],
                 'collection': self.binding['collection'], 'image_sha256': sha256(image).hexdigest(),
                 'request': request}
        return self.photo.upload(self.token, proof['nonce'], request, proof['collection'], image,
                                 self._signature(UPLOAD, proof))

    def test_revoke_fences_a_fetched_command_and_keeps_owner_available(self):
        self.assertFalse(self.photo.status(self.guest)['allowed'])
        refused = self.photo.request(self.guest, self.session)
        self.assertEqual(refused['status'], 'denied')
        self.assertIsNone(self._device('poll', self.session)['command'])
        self.photo.set_guest(True)
        allowed_guest = self.photo.request(self.guest, self.session)['request']
        self._device('claim', self.session, allowed_guest)
        guest_image = self._image(allowed_guest)
        old = self.photo.request(self.guest, self.session)['request']
        command = self._device('poll', self.session)['command']
        self.assertEqual(command['value']['request'], old)
        self.signer.public_key().verify(bytes.fromhex(command['signature']),
                                        COMMAND + canonical(command['value']), ec.ECDSA(hashes.SHA256()))
        self.photo.set_guest(False)
        self.assertEqual(self.photo.status(self.guest)['operator'], 'guest')
        self.assertEqual(self.photo.request(self.guest, self.session)['status'], 'denied')
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, old)
        with self.assertRaises(BrokerDenied):
            self._image(old)
        self.photo.set_guest(True)
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, old)
        owner = self.photo.request(self.owner, self.session)['request']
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
        pending = self.photo.request(self.owner, self.session)['request']
        with self.assertRaises(BrokerDenied):
            self._device('claim', 'a' * 32, pending)
        self.epoch.wall += 13_000_000_000
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, pending)
        pending = self.photo.request(self.owner, self.session)['request']
        self._device('close', self.session)
        with self.assertRaises(BrokerDenied):
            self._device('claim', self.session, pending)


if __name__ == '__main__':
    unittest.main()
