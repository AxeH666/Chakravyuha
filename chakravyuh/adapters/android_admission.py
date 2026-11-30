"""Admission and upload authority for the one-phone Android lab."""

import base64
from contextlib import contextmanager
from datetime import datetime, UTC
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from subprocess import PIPE, SubprocessError, run
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from chakravyuh.adapters.workload import check
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier


APPROVAL = b'CHAKRAVYUH-ANDROID-ENROLLMENT-APPROVAL-v1\0'
ADMISSION = b'CHAKRAVYUH-ANDROID-ENROLLMENT-PROOF-v1\0'
UPLOAD = b'CHAKRAVYUH-ANDROID-UPLOAD-PROOF-v1\0'
APPROVAL_FIELDS = {'binding_sha256', 'nonce', 'key_sha256', 'expires_ns'}
BINDING_FIELDS = {'system_id', 'revision', 'profile_id', 'package', 'signer_sha256',
                  'collection', 'minimum_app_version'}
CONTROL_FIELDS = {'collection', 'token_sha256', 'public_key'}
SECONDS = 10**9
MAX_IMAGE = 2 * 1024 * 1024


def check_binding(value):
    if (not isinstance(value, dict) or set(value) != BINDING_FIELDS
            or not all(identifier(value[name]) for name in ('system_id', 'profile_id', 'collection'))
            or not identifier(value['signer_sha256'], 64)
            or not isinstance(value['package'], str)
            or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*){1,7}', value['package'])
            or len(value['package']) > 127
            or any(type(value[name]) is not int or not 0 < value[name] < 2**63
                   for name in ('minimum_app_version', 'revision'))):
        raise BrokerDenied('invalid Android enrollment binding')


def key_bytes(key):
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise BrokerDenied('Android enrollment requires a P-256 key')
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def admission_identity(binding_id, owner, control):
    return digest({'binding': binding_id, 'owner': owner.public_bytes_raw().hex(), 'control': control})


def require_signature(key, domain, body, signature):
    try:
        if not isinstance(signature, bytes) or not 8 <= len(signature) <= 72:
            raise ValueError('invalid P-256 signature length')
        key.verify(signature, domain + canonical(body), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError) as error:
        raise BrokerDenied('Android proof of key possession failed') from error


def verify_app_key(data, nonce, package, signer, verifier, now_ns, version):
    chain = data["chain"]
    if not isinstance(chain, list) or not 2 <= len(chain) <= 8:
        raise ValueError("Invalid proof chain")
    chain = [base64.b64decode(cert, validate=True) for cert in chain]
    binding = {"package": package, "signer_sha256": signer, "minimum_app_version": version}
    return verifier.verify(chain, nonce, binding, now_ns)


class GoogleAttestation:
    """Run the pinned upstream verifier bridge off-device. No local trust fallback."""

    def __init__(self, executable):
        self.executable = Path(executable).resolve(strict=True)
        if not self.executable.is_file() or not os.access(self.executable, os.X_OK):
            raise BrokerDenied('Android attestation verifier is unavailable')

    def verify(self, chain, nonce, binding, now_ns):
        if (not isinstance(chain, list) or not 2 <= len(chain) <= 8
                or any(not isinstance(cert, bytes) or not 1 <= len(cert) <= 8192 for cert in chain)):
            raise BrokerDenied('invalid Android attestation chain')
        request = '\n'.join((
            nonce, binding['package'], binding['signer_sha256'], str(binding['minimum_app_version']),
            datetime.fromtimestamp(now_ns // SECONDS, UTC).isoformat(),
            *(certificate.hex() for certificate in chain),
        )) + '\n'
        try:
            result = run([str(self.executable)], input=request.encode('ascii'), stdout=PIPE, stderr=PIPE,
                         check=True, timeout=12)
            leaf = x509.load_der_x509_certificate(chain[0])
        except (OSError, ValueError, SubprocessError) as error:
            raise BrokerDenied('Android attestation verifier unavailable') from error
        if result.stdout != key_bytes(leaf.public_key()).hex().encode('ascii') + b'\n':
            raise BrokerDenied('Android attestation did not prove the presented leaf key')
        return leaf.public_key()


class CameraAdmission:
    """A single owner-approved profile binding and its short-lived key-bound authority."""

    def __init__(self, path, binding, owner_key, attestation, *, control=None, clock=None, now_ns=time.time_ns):
        check_binding(binding)
        self.path = Path(path)
        _private(self.path.parent, directory=True)
        self.binding = json.loads(canonical(binding))
        self.binding_sha256 = digest(binding)
        self.owner_key, self.attestation = owner_key, attestation
        self.clock, self.now_ns = clock or DeadlineEpoch(), now_ns
        if control is not None:
            if (not isinstance(control, dict) or set(control) != CONTROL_FIELDS
                    or not identifier(control['collection']) or control['collection'] == binding['collection']
                    or not identifier(control['token_sha256'], 64)
                    or not identifier(control['public_key'], 182)):
                raise BrokerDenied('invalid Android positive control authority')
            control_key = serialization.load_der_public_key(bytes.fromhex(control['public_key']))
            self.control = key_bytes(control_key), control['token_sha256'], control['collection']
        else:
            self.control = None
        identity = admission_identity(self.binding_sha256, owner_key, control)
        self.admission_identity = identity
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        except FileExistsError:
            _private(self.path)
        else:
            os.close(fd)
        with self._write() as db:
            db.execute('CREATE TABLE IF NOT EXISTS binding (slot INTEGER PRIMARY KEY CHECK(slot=1), identity TEXT)')
            db.execute('INSERT OR IGNORE INTO binding VALUES (1, ?)', (identity,))
            if db.execute('SELECT identity FROM binding WHERE slot=1').fetchone()[0] != identity:
                raise BrokerDenied('stored Android authority differs')
            db.execute('CREATE TABLE IF NOT EXISTS lifecycle (slot INTEGER PRIMARY KEY CHECK(slot=1), '
                       'retired INTEGER NOT NULL CHECK(retired IN (0,1)))')
            db.execute('INSERT OR IGNORE INTO lifecycle VALUES (1,0)')
            db.execute('CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, epoch TEXT NOT NULL, '
                       'expires INTEGER NOT NULL, token_hash TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS enrollment (slot INTEGER PRIMARY KEY CHECK(slot=1), '
                       'token_hash TEXT UNIQUE, key BLOB NOT NULL, epoch TEXT NOT NULL, expires INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS test_control (slot INTEGER PRIMARY KEY CHECK(slot=1), '
                       'epoch TEXT NOT NULL, expires INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS images (id TEXT PRIMARY KEY, collection TEXT NOT NULL, '
                       'digest TEXT NOT NULL, body BLOB NOT NULL)')

    @contextmanager
    def _write(self):
        _private(self.path)
        db = sqlite3.connect(self.path, isolation_level=None, timeout=3)
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _check_live(db):
        if db.execute('SELECT retired FROM lifecycle WHERE slot=1').fetchone() != (0,):
            raise BrokerDenied('Android fixture permanently retired')

    def _new_nonce(self, db, token_hash, epoch, expiry):
        db.execute('DELETE FROM nonces WHERE expires <= ? OR epoch != ?', (self.now_ns(), epoch))
        if db.execute('SELECT COUNT(*) FROM nonces').fetchone()[0] >= 16:
            raise BrokerDenied('Android challenge capacity reached')
        nonce = secrets.token_hex(32)
        db.execute('INSERT INTO nonces VALUES (?,?,?,?)', (nonce, epoch, expiry, token_hash))
        return {'nonce': nonce, 'binding_sha256': self.binding_sha256, 'expires_ns': expiry}

    def challenge(self):
        epoch = self.clock.challenge()
        with self._write() as db:
            self._check_live(db)
            if db.execute('SELECT 1 FROM enrollment').fetchone():
                raise BrokerDenied('Android lab profile has already been admitted')
            return self._new_nonce(db, None, epoch, self.now_ns() + 120 * SECONDS)

    def _nonce(self, db, nonce, token_hash):
        if not identifier(nonce, 64):
            raise BrokerDenied('Android challenge unavailable')
        row = db.execute('SELECT epoch, expires, token_hash FROM nonces WHERE nonce=?', (nonce,)).fetchone()
        if row is None or row[2] != token_hash:
            raise BrokerDenied('Android challenge unavailable')
        self.clock.check(row[0], row[1])
        return row[:2]

    def admit(self, nonce, chain, signature, approval):
        grant = check(approval, self.owner_key, APPROVAL, APPROVAL_FIELDS, 2048)
        if (grant['nonce'] != nonce or grant['binding_sha256'] != self.binding_sha256
                or not identifier(grant['key_sha256'], 64) or type(grant['expires_ns']) is not int):
            raise BrokerDenied('Android profile approval differs')
        with self._write() as db:
            self._check_live(db)
            epoch, expiry = self._nonce(db, nonce, None)
            if grant['expires_ns'] > expiry:
                raise BrokerDenied('Android profile approval exceeds its challenge')
            self.clock.check(epoch, grant['expires_ns'])
            db.execute('DELETE FROM nonces WHERE nonce=?', (nonce,))
        key = self.attestation.verify(chain, nonce, self.binding, self.now_ns())
        encoded_key = key_bytes(key)
        if sha256(encoded_key).hexdigest() != grant['key_sha256']:
            raise BrokerDenied('Approved work-profile key differs from attestation')
        require_signature(key, ADMISSION, {'nonce': nonce, 'binding_sha256': self.binding_sha256}, signature)
        token = secrets.token_hex(32)
        expiry = self.now_ns() + 600 * SECONDS
        with self._write() as db:
            self._check_live(db)
            self.clock.check(epoch, grant['expires_ns'])
            if db.execute('SELECT 1 FROM enrollment').fetchone():
                raise BrokerDenied('Android lab profile has already been admitted')
            db.execute('INSERT INTO enrollment VALUES (1, ?, ?, ?, ?)',
                       (self._token_hash(token), encoded_key, epoch, expiry))
        return {'token': token, 'collection': self.binding['collection'], 'expires_ns': expiry,
                'control_collection': self.control[2] if self.control is not None else None}

    @staticmethod
    def _token_hash(token):
        if not identifier(token, 64):
            raise BrokerDenied('Android upload authority unavailable')
        return sha256(token.encode('ascii')).hexdigest()

    def activate_control(self):
        """Local owner-only startup step for the second collection's positive control."""
        if self.control is None:
            raise BrokerDenied('Android positive control not configured')
        epoch = self.clock.challenge()
        expires = self.now_ns() + 600 * SECONDS
        with self._write() as db:
            self._check_live(db)
            # A restart invalidates the original epoch and never extends this grant.
            db.execute('INSERT OR IGNORE INTO test_control VALUES (1,?,?)', (epoch, expires))

    def _upload_authority(self, db, token_hash):
        self._check_live(db)
        if self.control is not None and secrets.compare_digest(token_hash, self.control[1]):
            row = db.execute('SELECT epoch, expires FROM test_control WHERE slot=1').fetchone()
            key, _, collection = self.control
            if row is None:
                raise BrokerDenied('Android positive control unavailable')
            self.clock.check(row[0], row[1])
            return key, row[0], row[1], collection
        row = db.execute('SELECT key, epoch, expires FROM enrollment WHERE token_hash=?', (token_hash,)).fetchone()
        if row is None:
            raise BrokerDenied('Android upload authority unavailable')
        self.clock.check(row[1], row[2])
        return (*row, self.binding['collection'])

    def upload_challenge(self, token):
        token_hash = self._token_hash(token)
        with self._write() as db:
            _, epoch, expiry, _ = self._upload_authority(db, token_hash)
            return self._new_nonce(db, token_hash, epoch, min(expiry, self.now_ns() + 30 * SECONDS))

    def upload(self, token, nonce, collection, image, signature):
        with self._write() as db:
            return self._store_image(db, token, nonce, collection, image, signature)

    def _store_image(self, db, token, nonce, collection, image, signature, *, request=None):
        if (not identifier(collection) or not isinstance(image, bytes)
                or not 4 <= len(image) <= MAX_IMAGE or not image.startswith(b'\xff\xd8')
                or not image.endswith(b'\xff\xd9')):
            raise BrokerDenied('Android upload outside the test collection or image bounds')
        token_hash = self._token_hash(token)
        image_sha256 = sha256(image).hexdigest()
        encoded_key, epoch, _, assigned = self._upload_authority(db, token_hash)
        if collection != assigned:
            raise BrokerDenied('Android upload outside the test collection')
        _, expires = self._nonce(db, nonce, token_hash)
        body = {'nonce': nonce, 'binding_sha256': self.binding_sha256, 'collection': collection,
                'image_sha256': image_sha256}
        if request is not None:
            body['request'] = request
        require_signature(serialization.load_der_public_key(encoded_key), UPLOAD, body, signature)
        self.clock.check(epoch, expires)
        if db.execute('SELECT COUNT(*) FROM images').fetchone()[0] >= 32:
            raise BrokerDenied('Android test collection capacity reached')
        db.execute('DELETE FROM nonces WHERE nonce=?', (nonce,))
        db.execute('INSERT INTO images VALUES (?,?,?,?)', (nonce, collection, image_sha256, image))
        return {'image_id': nonce, 'image_sha256': image_sha256}

    def retire(self):
        with self._write() as db:
            db.execute('UPDATE lifecycle SET retired=1 WHERE slot=1')
            db.execute('DELETE FROM enrollment')
            db.execute('DELETE FROM nonces')
