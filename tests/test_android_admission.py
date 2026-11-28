"""Off-device tests of the lab's admission and upload authority."""

from contextlib import redirect_stdout
import http.client
from io import StringIO
from ipaddress import IPv4Address
import json
import sqlite3
import ssl
import tempfile
from threading import Thread
import unittest
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from chakravyuh.adapters.android_admission import (
    ADMISSION, APPROVAL, UPLOAD, CameraAdmission, key_bytes,
)
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import BrokerDenied
from tools.android_camera_lab import LabServer
from tools.android_camera_setup import initialize, readback, retire, write_control_marker


class SyntheticClock:
    def __init__(self):
        self.wall = 1_800_000_000_000_000_000
        self.epoch = 'session'

    def now(self):
        return self.wall

    def challenge(self):
        return self.epoch

    def check(self, epoch, expires):
        if epoch != self.epoch or self.wall >= expires:
            raise BrokerDenied('synthetic expired authority')


class SyntheticAttestation:
    def __init__(self, key):
        self.key = key

    def verify(self, chain, nonce, binding, now_ns):
        if chain != [b'synthetic', bytes.fromhex(nonce)]:
            raise BrokerDenied('synthetic attestation refused')
        return self.key


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.owner = ed25519.Ed25519PrivateKey.generate()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.control_key = ec.generate_private_key(ec.SECP256R1())
        self.clock = SyntheticClock()
        self.collection = '4' * 32
        self.control_collection = 'a' * 32
        self.control_token = 'b' * 64
        self.control = {'collection': self.control_collection,
                        'token_sha256': sha256(self.control_token.encode('ascii')).hexdigest(),
                        'public_key': key_bytes(self.control_key.public_key()).hex()}
        self.path = Path(self.tmp.name) / 'admission.db'
        self.admission = CameraAdmission(
            self.path, {'system_id': '1' * 32, 'profile_id': '2' * 32,
                        'signer_sha256': '3' * 64, 'collection': self.collection,
                        'revision': 1, 'package': 'org.chakravyuh.camera', 'minimum_app_version': 1},
            self.owner.public_key(), SyntheticAttestation(self.key.public_key()),
            control=self.control, clock=self.clock, now_ns=self.clock.now,
        )

    def _approval(self, challenge, **changes):
        grant = dict(challenge, key_sha256=sha256(key_bytes(self.key.public_key())).hexdigest())
        grant.update(changes)
        return sign(grant, self.owner, APPROVAL)

    def _pop(self, domain, body, key=None):
        return (key or self.key).sign(domain + canonical(body), ec.ECDSA(hashes.SHA256()))

    def _admit(self, challenge=None, approval=None, key=None, chain=None):
        challenge = challenge or self.admission.challenge()
        body = {name: challenge[name] for name in ('nonce', 'binding_sha256')}
        if chain is None:
            chain = [b'synthetic', bytes.fromhex(body['nonce'])]
        return self.admission.admit(body['nonce'], chain, self._pop(ADMISSION, body, key),
                                    approval or self._approval(challenge))

    def _upload(self, token, challenge=None, collection=None, key=None):
        challenge = challenge or self.admission.upload_challenge(token)
        collection = collection or self.collection
        image = b'\xff\xd8synthetic-test-body\xff\xd9'
        body = {'nonce': challenge['nonce'], 'binding_sha256': challenge['binding_sha256'],
                'collection': collection, 'image_sha256': sha256(image).hexdigest()}
        return self.admission.upload(token, body['nonce'], collection, image, self._pop(UPLOAD, body, key))

    def _read_counts(self):
        uri = self.path.as_uri() + '?mode=ro'
        with sqlite3.connect(uri, uri=True) as db:
            return (db.execute('SELECT COUNT(*) FROM enrollment').fetchone()[0],
                    db.execute('SELECT COUNT(*) FROM images').fetchone()[0])

    def test_route_authority_and_replay(self):
        token = self._admit()['token']
        challenge = self.admission.upload_challenge(token)
        with self.assertRaisesRegex(BrokerDenied, 'outside the test collection'):
            self._upload(token, challenge, collection='9' * 32)
        with self.assertRaisesRegex(BrokerDenied, 'proof of key possession'):
            self._upload(token, challenge, key=ec.generate_private_key(ec.SECP256R1()))
        self.assertEqual(self._read_counts(), (1, 0))
        accepted = self._upload(token, challenge)
        self.assertEqual(accepted['image_id'], challenge['nonce'])
        with self.assertRaisesRegex(BrokerDenied, 'challenge unavailable'):
            self._upload(token, challenge)
        self.assertEqual(self._read_counts(), (1, 1))

    def test_admission_fails_closed(self):
        challenge = self.admission.challenge()
        with self.assertRaisesRegex(BrokerDenied, 'differs'):
            self._admit(challenge, self._approval(challenge, key_sha256='d' * 64))
        with self.assertRaisesRegex(BrokerDenied, 'challenge unavailable'):
            self._admit(challenge)
        with self.assertRaisesRegex(BrokerDenied, 'attestation refused'):
            self._admit(chain=[b'not attestation'])
        with self.assertRaisesRegex(BrokerDenied, 'proof of key possession'):
            self._admit(key=ec.generate_private_key(ec.SECP256R1()))
        self.assertEqual(self._read_counts(), (0, 0))

    def test_positive_control_can_write_the_same_destination_camera_cannot(self):
        token = self._admit()['token']
        self.admission.activate_control()
        control = self._upload(self.control_token, collection=self.control_collection, key=self.control_key)
        with self.assertRaisesRegex(BrokerDenied, 'outside the test collection'):
            self._upload(token, collection=self.control_collection)
        with self.assertRaisesRegex(BrokerDenied, 'outside the test collection'):
            self._upload(self.control_token, key=self.control_key)
        with sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True) as db:
            self.assertEqual(db.execute('SELECT id, collection FROM images').fetchall(),
                             [(control['image_id'], self.control_collection)])

    def test_stale_epoch_and_retirement(self):
        challenge = self.admission.challenge()
        self.clock.wall = challenge['expires_ns']
        with self.assertRaisesRegex(BrokerDenied, 'expired'):
            self._admit(challenge)
        token = self._admit()['token']
        self.clock.epoch = 'new-process'
        with self.assertRaisesRegex(BrokerDenied, 'expired'):
            self.admission.upload_challenge(token)
        self.admission.retire()
        with self.assertRaisesRegex(BrokerDenied, 'permanently retired'):
            self.admission.upload_challenge(token)
        self.assertEqual(self._read_counts(), (0, 0))

    def test_retirement_fences_in_flight_attestation_and_survives_restart(self):
        challenge = self.admission.challenge()

        def retired_while_waiting(*_args):
            registry = CameraAdmission(self.path, self.admission.binding, self.owner.public_key(), None,
                                       control=self.control)
            registry.retire()
            registry.clock.close()
            return self.key.public_key()

        self.admission.activate_control()
        with patch.object(self.admission.attestation, 'verify', side_effect=retired_while_waiting):
            with self.assertRaisesRegex(BrokerDenied, 'permanently retired'):
                self._admit(challenge)
        restarted = CameraAdmission(self.path, self.admission.binding, self.owner.public_key(), None,
                                    control=self.control, clock=SyntheticClock())
        with self.assertRaisesRegex(BrokerDenied, 'permanently retired'):
            restarted.activate_control()
        with self.assertRaisesRegex(BrokerDenied, 'permanently retired'):
            restarted.challenge()
        self.assertEqual(self._read_counts(), (0, 0))

    def test_approval_rechecked_after_attestation(self):
        challenge = self.admission.challenge()

        def delayed(*_args):
            self.clock.wall = challenge['expires_ns']
            return self.key.public_key()

        with patch.object(self.admission.attestation, 'verify', side_effect=delayed):
            with self.assertRaisesRegex(BrokerDenied, 'expired'):
                self._admit(challenge)
        self.assertEqual(self._read_counts(), (0, 0))

    def test_https_only_admits_and_accepts_the_scoped_marker(self):
        directory = Path(self.tmp.name) / 'fixture'
        with redirect_stdout(StringIO()):
            initialize(SimpleNamespace(
                fixture=directory, address=IPv4Address('127.0.0.1'),
                profile='c' * 32, package='org.chakravyuh.camera', signer='d' * 64,
                minimum_app_version=1,
            ))
        binding = json.loads((directory / 'binding.json').read_text())
        control_scope = json.loads((directory / 'control.json').read_text())
        owner = ed25519.Ed25519PrivateKey.from_private_bytes((directory / 'owner/approval.key').read_bytes())
        db_path = directory / 'admission.db'
        admission = CameraAdmission(db_path, binding, owner.public_key(), SyntheticAttestation(self.key.public_key()),
                                    control=control_scope)
        self.addCleanup(admission.clock.close)
        admission.activate_control()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(directory / 'tls.pem', directory / 'tls.key')
        client_tls = ssl.create_default_context(cafile=str(directory / 'tls.pem'))
        server = LabServer(('127.0.0.1', 0), admission, directory / 'approvals', tls)
        self.addCleanup(server.server_close)
        runner = Thread(target=server.serve_forever, daemon=True)
        runner.start()
        self.addCleanup(server.shutdown)

        def call(endpoint, fields):
            connection = http.client.HTTPSConnection('127.0.0.1', server.server_port, context=client_tls, timeout=3)
            try:
                connection.request('POST', f'/android/v1/{endpoint}', canonical(fields),
                                   {'Content-Type': 'application/json'})
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()

        status, challenge = call('challenge', {})
        self.assertEqual(status, 200)
        nonce = challenge['nonce']
        chain = [b'synthetic'.hex(), nonce]
        scope = {name: challenge[name] for name in ('binding_sha256', 'nonce')}
        request = {'nonce': nonce, 'chain': chain, 'signature': self._pop(ADMISSION, scope).hex()}
        self.assertEqual(call('admit', request), (403, {'status': 'refused'}))
        approval = sign(dict(challenge, key_sha256=sha256(key_bytes(self.key.public_key())).hexdigest()),
                        owner, APPROVAL)
        approval_file = directory / 'approvals' / f'{nonce}.json'
        approval_file.touch(mode=0o600)
        approval_file.write_bytes(canonical(approval))
        status, enrollment = call('admit', request)
        self.assertEqual(status, 200)
        token = enrollment['token']
        status, upload = call('upload-challenge', {'token': token})
        self.assertEqual(status, 200)
        marker = b'\xff\xd8synthetic-test-marker\xff\xd9'
        scope = {'nonce': upload['nonce'], 'binding_sha256': upload['binding_sha256'],
                 'collection': binding['collection'], 'image_sha256': sha256(marker).hexdigest()}
        request = {'token': token, 'nonce': upload['nonce'], 'collection': binding['collection'],
                   'image': marker.hex(), 'signature': self._pop(UPLOAD, scope).hex()}
        self.assertEqual(call('upload', request)[0], 200)
        self.assertEqual(call('upload', request)[0], 403)
        with sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True) as db:
            self.assertEqual(db.execute('SELECT collection, digest FROM images').fetchall(),
                             [(binding['collection'], scope['image_sha256'])])

        marker_path = directory / 'control' / 'marker.jpg'
        marker_path.touch(mode=0o600)
        marker_path.write_bytes(b'\xff\xd8standalone control marker\xff\xd9')
        control_args = SimpleNamespace(fixture=directory, address='127.0.0.1', port=server.server_port,
                                       synthetic_marker=marker_path)
        with redirect_stdout(StringIO()) as output:
            write_control_marker(control_args)
        receipt = json.loads(output.getvalue())
        status, upload = call('upload-challenge', {'token': token})
        self.assertEqual(status, 200)
        scope.update(nonce=upload['nonce'], collection=control_scope['collection'])
        request.update(nonce=scope['nonce'], collection=scope['collection'],
                       signature=self._pop(UPLOAD, scope).hex())
        self.assertEqual(call('upload', request)[0], 403)
        with redirect_stdout(StringIO()) as output:
            readback(SimpleNamespace(fixture=directory, request=receipt['image_id']))
        self.assertEqual(json.loads(output.getvalue())['images'][0]['image_sha256'], receipt['image_sha256'])
        with redirect_stdout(StringIO()) as output:
            readback(SimpleNamespace(fixture=directory, request=scope['nonce']))
        self.assertEqual(json.loads(output.getvalue()), {'count': 0, 'images': []})
        with redirect_stdout(StringIO()):
            retire(SimpleNamespace(fixture=directory))
        self.assertEqual(call('upload-challenge', {'token': token})[0], 403)
        self.assertEqual(call('challenge', {})[0], 403)


if __name__ == '__main__':
    unittest.main()
