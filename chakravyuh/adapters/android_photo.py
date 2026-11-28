"""Authorization for one still photo in an opted-in Android lab session."""

from hashlib import sha256
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from chakravyuh.adapters.android_admission import SECONDS, key_bytes, require_signature
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier


PROOF = b'CHAKRAVYUH-ANDROID-PHOTO-PROOF-v1\0'
COMMAND = b'CHAKRAVYUH-ANDROID-PHOTO-COMMAND-v1\0'
CLAIM = b'CHAKRAVYUH-ANDROID-PHOTO-CLAIM-v1\0'
PHOTO_ACTION = 'take_test_photo'
ROLES = {'owner', 'guest'}


def signed(key, domain, value):
    return {'value': value, 'signature': key.sign(domain + canonical(value), ec.ECDSA(hashes.SHA256())).hex()}


class PhotoAuthority:
    """The camera's claim and owner revocation serialize against the same registry."""

    def __init__(self, admission, key, operator_hashes):
        if (not isinstance(operator_hashes, dict) or set(operator_hashes) != ROLES
                or not all(identifier(value, 64) for value in operator_hashes.values())
                or len(set(operator_hashes.values())) != len(ROLES)):
            raise BrokerDenied('distinct lab operator identities required')
        self.admission = admission
        self.key = key
        self.public_key = key_bytes(key.public_key())
        self.operators = dict(operator_hashes)
        with self.admission._write() as db:
            db.execute('CREATE TABLE IF NOT EXISTS photo_policy (slot INTEGER PRIMARY KEY CHECK(slot=1), '
                       'identity TEXT NOT NULL, guest_allowed INTEGER NOT NULL, guest_revision INTEGER NOT NULL)')
            identity = digest({'key': self.public_key.hex(), 'operators': self.operators})
            db.execute('INSERT OR IGNORE INTO photo_policy VALUES (1,?,0,0)', (identity,))
            if db.execute('SELECT identity FROM photo_policy WHERE slot=1').fetchone() != (identity,):
                raise BrokerDenied('stored Android photo authority differs')
            db.execute('CREATE TABLE IF NOT EXISTS photo_session (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, '
                       'epoch TEXT NOT NULL, expires INTEGER NOT NULL, closed INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS photo_request (id TEXT PRIMARY KEY, session TEXT NOT NULL, '
                       'operator TEXT NOT NULL, grant_revision INTEGER NOT NULL, expires INTEGER NOT NULL, '
                       'state TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS photo_images (request TEXT PRIMARY KEY, image TEXT UNIQUE)')
            db.execute('CREATE TABLE IF NOT EXISTS photo_capture (request TEXT PRIMARY KEY, expires INTEGER)')
            db.execute('CREATE TABLE IF NOT EXISTS photo_request_time (id TEXT PRIMARY KEY, requested INTEGER NOT NULL, '
                       'terminal INTEGER)')

    def _operator(self, token):
        if not identifier(token, 64):
            raise BrokerDenied('Android operator authentication failed')
        hashed = sha256(token.encode('ascii')).hexdigest()
        for name, expected in self.operators.items():
            if secrets.compare_digest(hashed, expected):
                return name
        raise BrokerDenied('Android operator authentication failed')

    @staticmethod
    def _grant(db, role):
        if role == 'owner':
            return True, 0
        return db.execute('SELECT guest_allowed, guest_revision FROM photo_policy WHERE slot=1').fetchone()

    def status(self, token):
        role = self._operator(token)
        with self.admission._write() as db:
            self.admission._check_live(db)
            allowed, revision = self._grant(db, role)
        return {'operator': role, 'allowed': bool(allowed), 'grant_revision': revision}

    def set_guest(self, allowed):
        return set_guest(self.admission, allowed)

    def _camera(self, db, token, nonce, operation, session, request, signature):
        token_hash = self.admission._token_hash(token)
        key, epoch, expires, collection = self.admission._upload_authority(db, token_hash)
        if collection != self.admission.binding['collection']:
            raise BrokerDenied('photo control reserved for the enrolled Android app')
        _, nonce_expiry = self.admission._nonce(db, nonce, token_hash)
        value = {'binding_sha256': self.admission.binding_sha256, 'nonce': nonce,
                 'operation': operation, 'session': session, 'request': request}
        require_signature(serialization.load_der_public_key(key), PROOF, value, signature)
        self.admission.clock.check(epoch, nonce_expiry)
        db.execute('DELETE FROM nonces WHERE nonce=?', (nonce,))
        return token_hash, epoch, expires

    def arm(self, token, nonce, signature):
        with self.admission._write() as db:
            token_hash, epoch, expires = self._camera(db, token, nonce, 'arm', '', '', signature)
            if db.execute('SELECT COUNT(*) FROM photo_session').fetchone()[0] >= 64:
                raise BrokerDenied('Android test session capacity reached')
            db.execute('UPDATE photo_session SET closed=1 WHERE token_hash=?', (token_hash,))
            session = secrets.token_hex(16)
            expiry = min(expires, self.admission.now_ns() + 120 * SECONDS)
            db.execute('INSERT INTO photo_session VALUES (?,?,?,?,0)', (session, token_hash, epoch, expiry))
        return {'session': session, 'expires_ns': expiry, 'command_key': self.public_key.hex()}

    def _session(self, db, session, token_hash=None):
        if not identifier(session):
            raise BrokerDenied('Android camera session unavailable')
        row = db.execute('SELECT token_hash,epoch,expires,closed FROM photo_session WHERE id=?', (session,)).fetchone()
        if row is None or row[3] or (token_hash is not None and row[0] != token_hash):
            raise BrokerDenied('Android camera session unavailable')
        self.admission._upload_authority(db, row[0])
        self.admission.clock.check(row[1], row[2])
        return row[1], row[2]

    def _command(self, session, request, operator, revision, expiry):
        return {'action': PHOTO_ACTION, 'binding_sha256': self.admission.binding_sha256, 'session': session,
                'request': request, 'operator': operator, 'grant_revision': revision, 'expires_ns': expiry}

    def request(self, token, session, request):
        if not identifier(request):
            raise BrokerDenied('original Android photo request ID required')
        role = self._operator(token)
        with self.admission._write() as db:
            self.admission._check_live(db)
            prior = db.execute('SELECT r.session,r.operator,r.state,t.requested,t.terminal FROM photo_request r '
                               'LEFT JOIN photo_request_time t ON t.id=r.id WHERE r.id=?', (request,)).fetchone()
            if prior is not None:
                if prior[:2] != (session, role):
                    raise BrokerDenied('Android photo request ID already bound')
                return {'request': request, 'status': 'queued' if prior[2] == 'pending' else prior[2],
                        'recorded_ns': prior[3] if prior[2] == 'pending' else prior[4]}
            _, session_expires = self._session(db, session)
            allowed, revision = self._grant(db, role)
            if db.execute('SELECT COUNT(*) FROM photo_request').fetchone()[0] >= 128:
                raise BrokerDenied('Android photo request capacity reached')
            state = 'pending' if allowed else 'denied'
            now = self.admission.now_ns()
            expiry = min(session_expires, now + 12 * SECONDS)
            db.execute('INSERT INTO photo_request VALUES (?,?,?,?,?,?)',
                       (request, session, role, revision, expiry, state))
            db.execute('INSERT INTO photo_request_time VALUES (?,?,?)', (request, now, None if allowed else now))
        return {'request': request, 'status': 'queued' if allowed else 'denied', 'recorded_ns': now}

    def poll(self, token, nonce, session, signature):
        with self.admission._write() as db:
            token_hash, _, _ = self._camera(db, token, nonce, 'poll', session, '', signature)
            self._session(db, session, token_hash)
            now = self.admission.now_ns()
            rows = db.execute('SELECT id,operator,grant_revision,expires FROM photo_request '
                              "WHERE session=? AND state='pending' AND expires>? ORDER BY rowid", (session, now))
            for request, role, revision, expiry in rows:
                if self._grant(db, role) == (True, revision):
                    return {'command': signed(self.key, COMMAND, self._command(session, request, role, revision, expiry))}
        return {'command': None}

    def claim(self, token, nonce, session, request, signature):
        if not identifier(request):
            raise BrokerDenied('invalid Android photo request')
        with self.admission._write() as db:
            token_hash, _, _ = self._camera(db, token, nonce, 'claim', session, request, signature)
            epoch, _ = self._session(db, session, token_hash)
            row = db.execute('SELECT operator,grant_revision,expires,state FROM photo_request WHERE id=? AND session=?',
                             (request, session)).fetchone()
            if row is None or row[3] != 'pending' or self._grant(db, row[0]) != (True, row[1]):
                raise BrokerDenied('Android photo command is unapproved or already claimed')
            self.admission.clock.check(epoch, row[2])
            now = self.admission.now_ns()
            expiry = min(row[2], now + 4 * SECONDS)
            remaining_ms = (expiry - now) // 1_000_000
            if remaining_ms <= 0:
                raise BrokerDenied('Android photo grant elapsed')
            self.admission.clock.check(epoch, expiry)
            db.execute("UPDATE photo_request SET state='claimed' WHERE id=?", (request,))
            db.execute('INSERT INTO photo_capture VALUES (?,?)', (request, expiry))
            command = self._command(session, request, row[0], row[1], row[2])
            return signed(self.key, CLAIM, {'command_sha256': digest(command), 'expires_ns': expiry,
                                            'remaining_ms': remaining_ms})

    def watch(self, token, nonce, session, request, signature):
        with self.admission._write() as db:
            token_hash, _, _ = self._camera(db, token, nonce, 'watch', session, request, signature)
            self._watch_authority(db, token_hash, session, request)
        return token_hash

    def _watch_authority(self, db, token_hash, session, request):
        epoch, _ = self._session(db, session, token_hash)
        row = db.execute(
            'SELECT p.operator,p.grant_revision,c.expires,p.state FROM photo_request p '
            'JOIN photo_capture c ON c.request=p.id WHERE p.id=? AND p.session=?', (request, session),
        ).fetchone()
        if row is None or row[3] != 'claimed' or self._grant(db, row[0]) != (True, row[1]):
            raise BrokerDenied('Android camera live authority ended')
        self.admission.clock.check(epoch, row[2])
        remaining_ms = (row[2] - self.admission.now_ns()) // 1_000_000
        if not 0 < remaining_ms <= 4000:
            raise BrokerDenied('Android camera live authority elapsed')
        return remaining_ms

    def watch_current(self, token_hash, session, request):
        with self.admission._write() as db:
            return self._watch_authority(db, token_hash, session, request)

    def close(self, token, nonce, session, signature):
        with self.admission._write() as db:
            token_hash, _, _ = self._camera(db, token, nonce, 'close', session, '', signature)
            if db.execute('UPDATE photo_session SET closed=1 WHERE id=? AND token_hash=?',
                          (session, token_hash)).rowcount != 1:
                raise BrokerDenied('Android camera session unavailable')

    def upload(self, token, nonce, request, collection, image, signature):
        if not identifier(request):
            raise BrokerDenied('invalid Android photo request')
        with self.admission._write() as db:
            row = db.execute('SELECT session,expires,state FROM photo_request WHERE id=?', (request,)).fetchone()
            if row is None or row[2] != 'claimed':
                raise BrokerDenied('Android photo has no single claimed command')
            epoch, _ = self._session(db, row[0], self.admission._token_hash(token))
            self.admission.clock.check(epoch, row[1])
            receipt = self.admission._store_image(db, token, nonce, collection, image, signature, request=request)
            db.execute('INSERT INTO photo_images VALUES (?,?)', (request, receipt['image_id']))
            db.execute("UPDATE photo_request SET state='uploaded' WHERE id=?", (request,))
            now = self.admission.now_ns()
            timed = db.execute('UPDATE photo_request_time SET terminal=? WHERE id=?', (now, request)).rowcount
            return dict(receipt, recorded_ns=now if timed else None)


def set_guest(admission, allowed):
    if type(allowed) is not bool:
        raise BrokerDenied('invalid Android guest permission')
    with admission._write() as db:
        admission._check_live(db)
        db.execute('UPDATE photo_policy SET guest_allowed=?, guest_revision=guest_revision+1 WHERE slot=1',
                   (int(allowed),))
        db.execute("UPDATE photo_request_time SET terminal=? WHERE id IN "
                   "(SELECT id FROM photo_request WHERE operator='guest' AND state='pending')",
                   (admission.now_ns(),))
        db.execute("UPDATE photo_request SET state='revoked' WHERE operator='guest' AND state='pending'")
        return db.execute('SELECT guest_revision FROM photo_policy WHERE slot=1').fetchone()[0]
