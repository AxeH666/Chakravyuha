"""Serialized lifecycle for the sole native writer of an installed site."""

from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os

from chakravyuh.adapters.application_ingress import HEX, REF
from chakravyuh.adapters.credential_response import (CHECKPOINT_DOMAIN, finite_intent, live_deadline, matches,
                                                     read_grant, request_identity)
from chakravyuh.decision_log import _private
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.response_broker import BrokerDenied


ORDER = b'CHAKRAVYUH-SITE-HANDOFF-ORDER-v1\0'
RECORD = b'CHAKRAVYUH-SITE-HANDOFF-WRITER-v1\0'
ARCHIVE = b'CHAKRAVYUH-SITE-HANDOFF-ARCHIVE-v1\0'
VERIFICATION = b'CHAKRAVYUH-SITE-HANDOFF-VERIFIER-v1\0'
CUSTODY = b'CHAKRAVYUH-SITE-HANDOFF-CUSTODIAN-v1\0'
REQUEST = b'CHAKRAVYUH-SITE-HANDOFF-REQUESTER-v1\0'
MAX_AGE_NS = 120_000_000_000


def key_pin(public):
    return sha256(public.public_bytes_raw()).hexdigest()


def fresh(value, now):
    expires = value.get('expires_ns')
    return type(expires) is int and now < expires <= now + MAX_AGE_NS


def require_request(envelope, key, intent, now):
    value = authentic(envelope, key, domain=REQUEST)
    if set(value) != {'intent', 'expires_ns'} or value['intent'] != intent or not fresh(value, now):
        raise BrokerDenied('fresh separate requester authorization required')


def prepare_lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
    try:
        _private(path)
    finally:
        os.close(fd)


@contextmanager
def serialized(path):
    _private(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BrokerDenied('site authority operation is busy') from exc
        yield
    finally:
        os.close(fd)


class ActivationLedger:
    def __init__(self, writer, requester, custodian):
        self.writer = writer
        self.requester = requester
        self.custodian = custodian
        self.scope = digest({'site': writer.site.binding, 'origin_sha256': writer.origin_sha256,
                             'audience': writer.audience, 'profile': 'customer-handoff-v1',
                             'requester_sha256': key_pin(requester), 'custodian_sha256': key_pin(custodian)})
        self.lock = writer.path.with_suffix('.activation.lock')

    def initialize(self, db):
        db.execute('CREATE TABLE IF NOT EXISTS site_activation_events ('
                   'sequence INTEGER PRIMARY KEY, activation TEXT NOT NULL, action TEXT NOT NULL, '
                   'envelope TEXT NOT NULL, command TEXT NOT NULL, UNIQUE(activation, action))')
        db.execute('CREATE TABLE IF NOT EXISTS site_request_authority ('
                   'request TEXT NOT NULL, proof TEXT NOT NULL, expires INTEGER NOT NULL, '
                   'envelope TEXT NOT NULL, PRIMARY KEY(request, proof))')
        prepare_lock(self.lock)

    def serialized(self):
        return serialized(self.lock)

    def record(self, row):
        if row is None:
            return None
        sequence, activation, action, raw, command = row
        envelope = json.loads(raw)
        value = authentic(envelope, self.writer.receipt_key.public_key(), domain=RECORD)
        if (value['sequence'], value['activation_sha256'], value['action'], value['scope_sha256'],
                value['command_sha256']) != (sequence, activation, action, self.scope, digest(json.loads(command))):
            raise BrokerDenied('stored site authority disagrees')
        return envelope

    def status(self, activation):
        if not matches(HEX, activation):
            raise BrokerDenied('exact site activation required')
        with self.writer.connection() as db:
            rows = db.execute('SELECT * FROM site_activation_events WHERE activation=? '
                              'ORDER BY sequence', (activation,)).fetchall()
        history = [{'record': self.record(row), 'command': json.loads(row[4])} for row in rows]
        return {'scope_sha256': self.scope, 'requester_sha256': key_pin(self.requester),
                'record': history[-1]['record'] if history else None, 'history': history}

    def require_active(self, activation):
        receipt = self.status(activation)['record']
        if receipt is None or receipt['value']['action'] != 'activate':
            raise BrokerDenied('site execution authority is inactive')

    def authorize_request(self, envelope):
        claim = authentic(envelope, self.requester, domain=REQUEST)
        intent = claim.get('intent')
        if not finite_intent(intent):
            raise BrokerDenied('bounded customer intent required')
        request = request_identity(intent)
        with self.serialized(), self.writer.connection() as db:
            self.require_active(intent.get('activation_sha256'))
            require_request(envelope, self.requester, intent, self.writer.now_ns())
            db.execute('INSERT OR IGNORE INTO site_request_authority VALUES(?,?,?,?)',
                       (request, digest(envelope), claim['expires_ns'], canonical(envelope).decode()))
        return {'request_id': request}

    def require_dispatch(self, ticket):
        self.require_active(ticket['intent'].get('activation_sha256'))
        with self.writer.connection() as db:
            row = db.execute('SELECT envelope FROM site_request_authority WHERE request=? '
                             'ORDER BY expires DESC, proof DESC LIMIT 1',
                             (ticket['request_id'],)).fetchone()
        if row is None:
            raise BrokerDenied('separate requester authorization unavailable')
        require_request(json.loads(row[0]), self.requester, ticket['intent'], self.writer.now_ns())

    def apply(self, command):
        if not isinstance(command, dict) or 'order' not in command:
            raise BrokerDenied('signed site order required')
        order = authentic(command['order'], self.writer.keys['owner'], domain=ORDER)
        if (set(order) != {'action', 'scope_sha256', 'activation_sha256', 'predecessor_sha256',
                          'checkpoint_sha256', 'expires_ns', 'writer_epoch'} or order['scope_sha256'] != self.scope
                or not matches(REF, order['writer_epoch'])
                or not matches(HEX, order['activation_sha256']) or order['action'] not in {'quiesce','retire','activate'}):
            raise BrokerDenied('site authority order differs')
        with self.serialized(), self.writer.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            if not fresh(order, self.writer.now_ns()):
                raise BrokerDenied('site authority order expired')
            self.writer.deadline_clock.check(order['writer_epoch'], order['expires_ns'])
            return self.transition(db, order, command)

    def transition(self, db, order, command):
        activation = order['activation_sha256']
        action = order['action']
        previous = self.record(db.execute('SELECT * FROM site_activation_events ORDER BY sequence DESC LIMIT 1').fetchone())
        last = previous['value'] if previous else None
        order_id = digest(command['order'])
        if last and last['command_sha256'] == digest(command):
            return previous
        if action == 'quiesce':
            if (set(command) != {'order'} or not last or last['action'] != 'activate'
                    or activation != last['activation_sha256']
                    or any(order[name] is not None for name in ('predecessor_sha256','checkpoint_sha256'))):
                raise BrokerDenied('quiescence must name the active writer')
        elif action == 'retire':
            if (set(command) != {'order','checkpoint'} or not last or last['action'] != 'quiesce'
                    or activation != last['activation_sha256'] or order['predecessor_sha256'] is not None
                    or order['checkpoint_sha256'] != digest(command['checkpoint'])):
                raise BrokerDenied('retirement must name the active writer and exact checkpoint')
            archive = authentic(command['checkpoint'], self.writer.keys['broker'], domain=ARCHIVE)
            if (set(archive) != {'scope_sha256','activation_sha256','authority_sha256','checkpoint'}
                    or archive['scope_sha256'] != self.scope or archive['activation_sha256'] != activation
                    or archive['authority_sha256'] != digest(previous)):
                raise BrokerDenied('checkpoint does not belong to this retiring activation')
            authentic(archive['checkpoint'], self.writer.keys['broker'], domain=CHECKPOINT_DOMAIN)
        elif last is None:
            if set(command) != {'order'} or any(order[name] is not None for name in ('predecessor_sha256','checkpoint_sha256')):
                raise BrokerDenied('initial activation differs')
        else:
            if (set(command) != {'order','verification','custody'} or last['action'] != 'retire'
                    or order['predecessor_sha256'] != last['activation_sha256']
                    or order['checkpoint_sha256'] != last['checkpoint_sha256']
                    or db.execute('SELECT 1 FROM site_activation_events WHERE activation=?', (activation,)).fetchone()):
                raise BrokerDenied('fresh activation requires verified predecessor retirement')
            expected = {'scope_sha256': self.scope, 'retirement_sha256': digest(previous),
                        'checkpoint_sha256': last['checkpoint_sha256']}
            if (authentic(command['verification'], self.writer.keys['verifier'], domain=VERIFICATION) != expected
                    or authentic(command['custody'], self.custodian, domain=CUSTODY) != expected):
                raise BrokerDenied('separate verifier and custody confirmations required')
        if action == 'activate':
            if db.execute('SELECT 1 FROM claims WHERE receipt IS NULL LIMIT 1').fetchone():
                raise BrokerDenied('unclosed native writer claim requires customer reconciliation')
            current = self.writer.active_grant()
            grant = read_grant(current, self.writer.keys['owner'], self.writer.now_ns())
            self.writer.site.verify({'intent': {'activation_sha256': activation}, 'grant': current}, grant)
            live_deadline(grant, self.writer.deadline_clock, 'writer', grant['expires_ns'])
        value = {name: order[name] for name in ('action','scope_sha256','activation_sha256',
                                              'predecessor_sha256','checkpoint_sha256')}
        value.update(sequence=last['sequence'] + 1 if last else 1,
                     previous_sha256=digest(previous) if previous else None, order_sha256=order_id,
                     command_sha256=digest(command))
        result = signed(value, self.writer.receipt_key, domain=RECORD)
        db.execute('INSERT INTO site_activation_events VALUES(?,?,?,?,?)',
                   (value['sequence'], activation, action, canonical(result).decode(), canonical(command).decode()))
        return result
