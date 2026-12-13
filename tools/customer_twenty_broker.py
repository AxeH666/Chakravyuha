"""Customer-local Twenty credential broker. Each action requires an explicit command."""

import argparse
import http.client
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import authorization, backup_store, runtime
from chakravyuh.adapters import application_ingress as ingress, credential_response as response
from chakravyuh.adapters.workload import distinct_keys
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied
from chakravyuh.router import RouterFailure
from tools import customer_distribution as distribution
from tools import customer_twenty_authority as authority
from tools import customer_twenty_enrollment as enrollment
from tools import customer_twenty_response as site

REFUSALS = (ValueError, TypeError, KeyError, OSError, sqlite3.Error, http.client.HTTPException,
            BadZipFile, RouterFailure, runtime.RuntimeFailure, RecursionError)


class WriterTransport:
    def __init__(self, directory, journal):
        self.journal = journal
        # SSL loads named files. Snapshot only the checked regular files.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('ca.crt', 'client.crt', 'client.key'):
                distribution.write(root/name, distribution.read_regular(directory/name, 16384, private=True))
            self.context = authorization.tls_context(root, 'client')

    def call(self, name, value):
        status, payload, _ = authorization.request(self.context, 'writer', 'POST', '/' + name,
            body=canonical(value), headers={'Content-Type': 'application/json'}, timeout=6)
        if status != 200:
            raise OSError('verified native writer response unavailable')
        return payload

    def dispatch(self, ticket):
        request_id = ticket['value']['request_id']
        if not response.matches(ingress.HEX, request_id):
            raise BrokerDenied('invalid broker ticket')
        # Retain the signed ticket durably before the first send, including lost replies.
        try:
            backup_store.write(self.journal/(request_id + '.ticket.json'), ticket)
        except FileExistsError:
            # A retained ticket could reflect an earlier delivery. Never send it again.
            raise
        except OSError as exc:
            raise response.DispatchNotSent('ticket could not be retained before dispatch') from exc
        return self.call('dispatch', ticket)

    def status(self, request_id):
        return self.call('status', {'request_id': request_id})


class BrokerSession:
    def __init__(self, args):
        self.directory = args.inputs.absolute()
        distribution.private_directory(self.directory)
        self.selection = args.selection.absolute()
        self.installation = dict(package=args.package, release_key=args.trusted_key, source=args.expected_source,
                                 prefix=args.prefix.absolute(), site_package=args.site_package,
                                 registry_path=args.registry.absolute(), system=args.system)
        self.keys = {role: authority.public(self.directory/(role + '.pub'))
                     for role in ('owner', 'operator', 'receipt', 'verifier', 'witness')}
        self.key = Ed25519PrivateKey.from_private_bytes(
            distribution.read_regular(self.directory/'broker.key', 32, private=True))
        distinct_keys([self.key.public_key(), authority.public(args.trusted_key), *self.keys.values()])
        current, pins = enrollment.current_site_trust(**self.installation, owner=self.keys['owner'], for_response=True)
        enrollment.observe(site.read_envelope(self.selection), current, self.keys['owner'])
        if (site.key_pin(self.keys['verifier']) != pins['native_verifier']
                or any(site.key_pin(k) in pins.values() for k in
                       (self.key.public_key(), self.keys['witness'], self.keys['receipt'], self.keys['operator']))):
            raise BrokerDenied('separate site and broker roles required')
        self.release = current['distribution_sha256']
        prefix = self.installation['prefix']
        distribution.private_directory(prefix/'.local')
        self.journal = prefix/'.local'/'twenty-broker'
        self.journal.mkdir(mode=0o700, exist_ok=True)
        distribution.private_directory(self.journal)
        self.transport = WriterTransport(self.directory, self.journal)
        self.clock = DeadlineEpoch()
        self.broker = None

    def close(self):
        if self.broker is not None:
            self.broker.db.close()
        self.clock.close()

    def grant(self):
        return site.read_envelope(self.directory/'grant.json')

    def open(self, activation):
        if self.broker is not None or not response.matches(ingress.HEX, activation):
            raise BrokerDenied('one selected activation per session required')
        origin = site.read_envelope(self.directory/'origin.json')
        if origin['roles']['writer']['release_sha256'] != self.release:
            raise BrokerDenied('native writer release differs')
        prefix = self.installation['prefix']
        self.broker = site.open_site_broker(self.journal/'broker.sqlite', installation=self.installation,
            selection_path=self.selection, activation_path=self.directory/'activation.json',
            activation_sha256=activation, origin=origin, active_grant=self.grant, keys=self.keys,
            key=self.key, transport=self.transport, deadline_clock=self.clock, journal_root=prefix)
        return {'activation_sha256': activation, 'current_protection': 'UNKNOWN'}

    def native_receipt(self, request_id):
        state = self.broker.get(request_id)
        if state['state'] not in ('executing', 'executed', 'verified'):
            raise BrokerDenied('request has no eligible native dispatch')
        ticket = _decode(distribution.read_regular(self.journal/(request_id + '.ticket.json'), 16384, private=True))
        receipt = self.transport.status(request_id)
        value = ticket['value']
        checked = response.verify_receipt(receipt, self.keys['receipt'], value['intent'], value['grant']['value'],
                                          request_id, value['preflight']['value']['expires_at'])
        response.verify_ticket(ticket, self.keys | {'broker': self.key.public_key()}, value['grant'],
                               value['audience'], checked['dispatch_ns'])
        if value['request_id'] != request_id or value['intent'].get('activation_sha256') != self.broker.activation_sha256:
            raise BrokerDenied('native receipt belongs to another activation')
        return ticket, receipt

    def handle(self, message):
        if not isinstance(message, dict):
            raise BrokerDenied('command object required')
        op = message.get('operation')
        if op == 'epoch' and set(message) == {'operation'}:
            reply = self.transport.call('epoch', {})
            if set(reply) != {'writer_epoch'} or not response.matches(ingress.REF, reply['writer_epoch']):
                raise BrokerDenied('writer challenge unavailable')
            return {'broker_epoch': self.clock.challenge(), 'writer_epoch': reply['writer_epoch']}
        if op == 'open' and set(message) == {'operation', 'activation_sha256'}:
            return self.open(message['activation_sha256'])
        if self.broker is None:
            raise BrokerDenied('selected site activation required')
        if op == 'propose' and set(message) == {'operation'}:
            intent = {'action': 'revoke_registered_credential', 'grant_id': digest(self.grant()),
                      'activation_sha256': self.broker.activation_sha256,
                      'event_id': self.broker.ingest(site.read_envelope(self.directory/'event.json')),
                      'preflight_id': self.broker.ingest(site.read_envelope(self.directory/'preflight.json'))}
            result = self.broker.propose(intent)
            return {'request': result, 'intent': intent}
        if set(message) != {'operation', 'request_id'} or not response.matches(ingress.HEX, message['request_id']):
            raise BrokerDenied('exact request required')
        request_id = message['request_id']
        if op == 'approve':
            return self.broker.approve(request_id, site.read_envelope(self.directory/'approval.json'))
        if op == 'execute':
            return self.broker.execute(request_id)
        if op == 'status':
            return self.broker.get(request_id)
        if op == 'native-receipt':
            _, receipt = self.native_receipt(request_id)
            return {'receipt': receipt, 'current_protection': 'UNKNOWN'}
        if op == 'export':
            self.broker.db.execute('BEGIN')
            try:
                state = self.broker.get(request_id)
                if state['state'] != 'verified':
                    raise BrokerDenied('verified response required for historical export')
                checkpoint = self.broker.journal_checkpoint()
                if checkpoint['value']['count'] > 16384:
                    raise BrokerDenied('journal exceeds historical verification capacity')
                journal = self.broker.journal()
            finally:
                self.broker.db.rollback()
            ticket, receipt = self.native_receipt(request_id)
            if digest(receipt) != state['result']['receipt_id']:
                raise BrokerDenied('verified receipt differs')
            return {'ticket': ticket, 'receipt': receipt, 'journal': journal,
                    'checkpoint': checkpoint, 'result': state, 'current_protection': 'UNKNOWN'}
        if op == 'reconcile':
            return self.broker.reconcile(request_id, site.read_envelope(self.directory/'proof.json'))
        raise BrokerDenied('unknown broker operation')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    distribution.broker_arguments(parser)
    try:
        session = BrokerSession(parser.parse_args())
    except REFUSALS:
        parser.exit(1, 'Local broker setup refused.\n')
    try:
        print('{"ready":true,"current_protection":"UNKNOWN"}', flush=True)
        while raw := sys.stdin.buffer.readline(1025):
            if len(raw) > 1024 or not raw.endswith(b'\n'):
                parser.exit(1, 'Invalid broker command framing.\n')
            try:
                reply = {'ok': True, 'value': session.handle(_decode(raw))}
            except REFUSALS:
                reply = {'ok': False, 'error': 'broker operation refused'}
            print(json.dumps(reply, sort_keys=True), flush=True)
    finally:
        session.close()


if __name__ == '__main__':
    main()
