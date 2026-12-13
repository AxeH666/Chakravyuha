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
from chakravyuh.adapters import application_ingress as ingress, credential_response as response, registry
from chakravyuh.adapters.workload import distinct_keys
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _decode, _sync_directory
from chakravyuh.evidence import authentic, canonical, digest, signed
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
        self.requester = None
        if getattr(args, 'activation_profile', None) == 'customer-handoff-v1':
            self.requester = authority.public(self.directory/'requester.pub')
            custodian = authority.public(self.directory/'custodian.pub')
            distinct_keys([self.key.public_key(), authority.public(args.trusted_key), self.requester, custodian,
                           *self.keys.values()])
            if site.key_pin(self.requester) in pins.values() or site.key_pin(custodian) != pins['evidence_custody']:
                raise BrokerDenied('separate requester authority required')
        self.release = current['distribution_sha256']
        prefix = self.installation['prefix']
        distribution.private_directory(prefix/'.local')
        self.journal = prefix/'.local'/'twenty-broker'
        self.journal.mkdir(mode=0o700, exist_ok=True)
        distribution.private_directory(self.journal)
        self.handoff_lock = None
        if self.requester is not None:
            from chakravyuh.adapters.site_activation import prepare_lock
            registry_path = self.installation['registry_path']
            self.handoff_lock = registry_path.with_name(registry_path.name + '.managed-activation.lock')
            prepare_lock(self.handoff_lock)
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
        journal = self.journal
        if self.requester is not None:
            _, record = self.activation_status(activation)
            if record is None:
                raise BrokerDenied('writer has no record of the selected activation')
            journal = self.installation['prefix']/'.local'/'twenty-broker'/activation
            if not (journal/'broker.sqlite').is_file():
                raise BrokerDenied('existing activation journal unavailable')
            distribution.private_directory(journal)
        self.broker = self.open_journal(journal, activation, origin, require_existing=self.requester is not None)
        self.journal = journal
        self.transport.journal = journal
        return {'activation_sha256': activation, 'current_protection': 'UNKNOWN'}

    def open_journal(self, directory, activation, origin, *, require_existing):
        return site.open_site_broker(directory/'broker.sqlite', installation=self.installation,
            selection_path=self.selection, activation_path=self.directory/'activation.json',
            activation_sha256=activation, origin=origin, active_grant=self.grant, keys=self.keys,
            key=self.key, transport=self.transport, deadline_clock=self.clock,
            journal_root=self.installation['prefix'], require_existing=require_existing)

    def activation_status(self, activation):
        from chakravyuh.adapters.site_activation import RECORD

        result = self.transport.call('authority', {'activation_sha256': activation})
        scope = result['scope_sha256']
        if (not response.matches(ingress.HEX, scope)
                or result['requester_sha256'] != site.key_pin(self.requester)):
            raise BrokerDenied('writer has different managed authority')
        if result['record'] is None:
            return result, None
        value = authentic(result['record'], self.keys['receipt'], domain=RECORD)
        if (value.get('scope_sha256') != scope or value.get('activation_sha256') != activation
                or value.get('action') not in {'activate', 'quiesce', 'retire'}):
            raise BrokerDenied('writer authority record differs')
        return result, value

    def require_live(self):
        if self.requester is not None:
            _, record = self.activation_status(self.broker.activation_sha256)
            if record is None or record['action'] != 'activate':
                raise BrokerDenied('selected activation is limited to read-only reconciliation')

    def archive(self):
        from chakravyuh.adapters.site_activation import ARCHIVE

        activation = self.broker.activation_sha256
        status, _ = self.activation_status(activation)
        self.broker.db.execute('BEGIN')
        try:
            checkpoint = self.broker.journal_checkpoint()
            if checkpoint['value']['count'] > 16384:
                raise BrokerDenied('journal exceeds archive verification capacity')
            return {'journal': self.broker.journal(), 'checkpoint': signed({
                'scope_sha256': status['scope_sha256'], 'activation_sha256': activation,
                'authority_sha256': digest(status['record']),
                'checkpoint': checkpoint,
            }, self.key, domain=ARCHIVE)}
        finally:
            self.broker.db.rollback()

    def handoff(self):
        from chakravyuh.adapters.site_activation import ORDER

        command = _decode(distribution.read_regular(self.directory/'handoff.json', 16384, private=True))
        order = authentic(command['order'], self.keys['owner'], domain=ORDER)
        if order.get('action') != 'activate':
            return self.transport.call('handoff', command)
        with registry.lifecycle(self.installation['registry_path']):
            current, pin = enrollment.current_site(**self.installation, owner=self.keys['owner'], for_response=True)
            selection = site.read_envelope(self.selection)
            origin = site.read_envelope(self.directory/'origin.json')
            activation = site.read_envelope(self.directory/'activation.json')
            if (digest(activation) != order.get('activation_sha256')
                    or authentic(activation, self.keys['owner'], domain=site.ACTIVATION_DOMAIN)
                    != site.activation_value(selection, current, pin, self.grant(), origin, self.keys)):
                raise BrokerDenied('handoff differs from the current enrolled activation')
            # Only a writer with no history for this activation can authorize journal creation.
            # Finish and sync initialization before sending the first activation order.
            pin = digest(activation)
            _, prior = self.activation_status(pin)
            if prior is None:
                journal = self.installation['prefix']/'.local'/'twenty-broker'/pin
                journal.mkdir(mode=0o700, exist_ok=True)
                distribution.private_directory(journal)
                prepared = self.open_journal(journal, pin, origin, require_existing=False)
                prepared.db.close()
                for directory in (journal, journal.parent, journal.parent.parent):
                    _sync_directory(directory)
            return self.transport.call('handoff', command)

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
        if self.handoff_lock is not None and message.get('operation') in (
                'open', 'handoff', 'archive', 'propose', 'approve', 'execute'):
            from chakravyuh.adapters.site_activation import serialized
            with serialized(self.handoff_lock):
                return self._handle(message)
        return self._handle(message)

    def _handle(self, message):
        op = message.get('operation')
        if op == 'epoch' and set(message) == {'operation'}:
            reply = self.transport.call('epoch', {})
            if set(reply) != {'writer_epoch'} or not response.matches(ingress.REF, reply['writer_epoch']):
                raise BrokerDenied('writer challenge unavailable')
            return {'broker_epoch': self.clock.challenge(), 'writer_epoch': reply['writer_epoch']}
        if op == 'open' and set(message) == {'operation', 'activation_sha256'}:
            return self.open(message['activation_sha256'])
        if self.requester is not None and op == 'authority' and set(message) == {'operation', 'activation_sha256'}:
            return self.activation_status(message['activation_sha256'])[0]
        if self.requester is not None and op == 'handoff' and set(message) == {'operation'}:
            return self.handoff()
        if self.broker is None:
            raise BrokerDenied('selected site activation required')
        if self.requester is not None and op == 'archive' and set(message) == {'operation'}:
            return self.archive()
        if op == 'propose' and set(message) == {'operation'}:
            self.require_live()
            event = site.read_envelope(self.directory/'event.json')
            preflight = site.read_envelope(self.directory/'preflight.json')
            intent = {'action': 'revoke_registered_credential', 'grant_id': digest(self.grant()),
                      'activation_sha256': self.broker.activation_sha256,
                      'event_id': digest(event), 'preflight_id': digest(preflight)}
            if self.requester is not None:
                from chakravyuh.adapters.site_activation import require_request
                proof = site.read_envelope(self.directory/'request.json')
                require_request(proof, self.requester, intent, self.broker.now_ns())
                if self.transport.call('authorize-request', proof) != {'request_id': response.request_identity(intent)}:
                    raise BrokerDenied('native writer did not authorize the exact request')
            self.broker.ingest(event)
            self.broker.ingest(preflight)
            result = self.broker.propose(intent)
            return {'request': result, 'intent': intent}
        if set(message) != {'operation', 'request_id'} or not response.matches(ingress.HEX, message['request_id']):
            raise BrokerDenied('exact request required')
        request_id = message['request_id']
        if op == 'approve':
            self.require_live()
            return self.broker.approve(request_id, site.read_envelope(self.directory/'approval.json'))
        if op == 'execute':
            self.require_live()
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
