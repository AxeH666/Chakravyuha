"""Synthetic customer handoff through the installed broker and native writer state machines."""

from argparse import Namespace
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from threading import Thread
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID

from chakravyuh.adapters import application_ingress as ingress, credential_response as response
from chakravyuh.adapters import site_activation as lifecycle
from chakravyuh import authorization
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.response_broker import BrokerDenied
from runtime.twenty_credential_writer import Handler, InstalledSite, Server, Writer
from tests import test_customer_twenty_broker as broker_fixture
from tools import customer_distribution as distribution, customer_twenty_broker as service
from tools import customer_twenty_enrollment as enrollment, customer_twenty_response as site
from tools.twenty_ingress_lab import certificate


class SyntheticOrigin:
    """Owned deterministic metadata and readback stand-in. No real workspace is contacted."""

    def __init__(self, workspace, credentials, expires, now):
        self.workspace_id, self.expires, self.now = workspace, expires, now
        self.credentials = dict.fromkeys(credentials)
        self.calls = []

    def workspace(self):
        return self.workspace_id

    def lookup(self, target):
        return {'id': target, 'expiresAt': self.expires, 'revokedAt': self.credentials[target]}

    def revoke(self, target, *, before_send):
        before_send()
        self.calls.append(target)
        self.credentials[target] = datetime.fromtimestamp(self.now()/1e9, timezone.utc).isoformat()
        return self.lookup(target)

    def read(self, key):
        return (403, 0) if self.credentials[key] else (200, 1)


class ManagedCustomerHandoffTests(TestCase):
    def setUp(self):
        fixture = broker_fixture.CustomerBrokerTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.transport_type = fixture.transport_class
        self.root, self.case = fixture.root, fixture.case
        self.keys = fixture.keys | {role: Ed25519PrivateKey.generate() for role in ('requester', 'custodian')}
        self.public = {role: key.public_key() for role, key in self.keys.items()}
        self.owner = self.keys['owner']
        self.site_label = 'BlackKrait Qualification Site 01'
        installation = fixture.installation_fixture
        self.site_pin = sha256(self.site_label.encode()).hexdigest()[:32]
        pins = installation.site['trust_pins'] | {
            'native_verifier': lifecycle.key_pin(self.public['verifier']),
            'evidence_custody': lifecycle.key_pin(self.public['custodian']),
        }
        package = self.root/'managed.zip'
        installation.make_site(package, installation.site | {'site_id': self.site_pin, 'trust_pins': pins})
        self.current = installation.binding(site_package=package)
        self.origin = fixture.origin | {'registration_sha256': self.current['registration_sha256']}
        self.selection = signed(self.current, self.owner, domain=enrollment.DOMAIN)
        self.selection_path = self.root/'managed-selection.json'
        self.put(self.selection_path, self.selection)
        self.args = vars(fixture.args) | {'site_package': package, 'selection': self.selection_path,
                                         'activation_profile': 'customer-handoff-v1'}
        self.writer_input = self.root/'writer-keys'
        self.writer_input.mkdir(mode=0o700)
        self.put(self.writer_input/'site-trust.json', {
            'site_id': self.site_pin, 'site_package_sha256': self.current['site_package_sha256'],
            'system_id': self.args['system'], 'owner_sha256': pins['customer_owner'],
            'verifier_sha256': pins['native_verifier'], 'custodian_sha256': pins['evidence_custody'],
        })
        self.put(self.writer_input/'selection.json', self.selection)
        self.target, self.sibling = (self.case.grant[k] for k in ('credential', 'sibling'))
        self.second_target = str(uuid4())
        self.native = SyntheticOrigin(self.case.grant['workspace'],
                                      (self.target, self.sibling, self.second_target), self.case.expiry,
                                      lambda: self.case.now)
        self.writer_args = dict(path=self.root/'site-writer.sqlite', audience=self.case.grant['writer'],
            active_grant=lambda: json.loads((self.writer_input/'grant.json').read_bytes()),
            keys={role: self.public[role] for role in ('owner','verifier','witness','operator','broker')},
            receipt_key=self.keys['receipt'], origin=self.native, origin_sha256=digest(self.origin),
            site=InstalledSite(self.writer_input, self.current['distribution_sha256'], self.origin, self.public),
            now_ns=lambda: self.case.now, deadline_clock=Mock())
        self.writer = self.open_writer()
        self.drop_reply = False
        self.pki = self.root/'local-pki'
        self.pki.mkdir(mode=0o700)
        root = Ed25519PrivateKey.generate()
        ca = certificate(root, 'qualification-ca', None, root)
        distribution.write(self.pki/'ca.crt', ca.public_bytes(Encoding.PEM))
        for name, common_name, usage in (
                ('writer','localhost',ExtendedKeyUsageOID.SERVER_AUTH),
                ('client','credential-broker',ExtendedKeyUsageOID.CLIENT_AUTH),
                ('observer','qualification-observer',ExtendedKeyUsageOID.CLIENT_AUTH)):
            leaf = Ed25519PrivateKey.generate()
            cert = certificate(leaf, common_name, ca.subject, root, usages=(usage,))
            distribution.write(self.pki/(name+'.crt'), cert.public_bytes(Encoding.PEM))
            distribution.write(self.pki/(name+'.key'), leaf.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        self.server = Server(('127.0.0.1', 0), Handler)
        self.server.context = authorization.tls_context(self.pki, 'writer', server=True)
        self.server.writer = self.writer
        thread = Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    @staticmethod
    def put(path, data):
        if path.exists():
            path.write_bytes(canonical(data))
        else:
            distribution.write(path, canonical(data))

    def open_writer(self):
        return Writer(**self.writer_args, lifecycle_keys={role: self.public[role] for role in ('requester','custodian')})

    def activation(self, name, target, *, prefix=None):
        folder = self.root/name
        folder.mkdir(mode=0o700)
        for role, key in self.keys.items():
            path = folder/('broker.key' if role == 'broker' else role+'.pub')
            distribution.write(path, key.private_bytes_raw() if role=='broker' else key.public_key().public_bytes_raw())
        for name in ('ca.crt', 'client.crt', 'client.key'):
            distribution.write(folder/name, (self.pki/name).read_bytes())
        grant = signed(self.case.grant | {
            'schema': response.ELAPSED_SCHEMA, 'deployment': self.args['system'],
            'broker_epoch': uuid4().hex, 'writer_epoch': uuid4().hex,
            'origin_sha256': digest(self.origin), 'credential': target,
        }, self.owner, domain=response.GRANT_DOMAIN)
        current = self.current if prefix is None else self.current | {'install_prefix': str(prefix)}
        selection = signed(current, self.owner, domain=enrollment.DOMAIN)
        self.put(folder/'selection.json', selection)
        a = site.activation_value(selection, current, lifecycle.key_pin(self.public['verifier']),
                                  grant, self.origin, self.public)
        envelope = signed(a, self.owner, domain=site.ACTIVATION_DOMAIN)
        for path, value in [('grant.json', grant), ('origin.json', self.origin), ('activation.json', envelope)]:
            self.put(folder/path, value)
        return folder, digest(envelope), grant

    def install_inputs(self, activation):
        for name in ('grant.json', 'activation.json', 'selection.json'):
            self.put(self.writer_input/name, json.loads((activation[0]/name).read_bytes()))

    def session(self, activation, *, prefix=None):
        transport = self.transport_type(activation[0], self.root)
        def call(route, payload):
            status, result, _ = authorization.request(transport.context, 'localhost', 'POST', '/'+route,
                port=self.server.server_port, body=canonical(payload), timeout=2)
            if status != 200:
                raise BrokerDenied('authenticated writer refused')
            if route == 'dispatch':
                if self.drop_reply:
                    raise OSError('synthetic transport lost the response after receipt commit')
            return result

        transport.call = call
        with patch.object(service, 'WriterTransport', return_value=transport):
            broker = service.BrokerSession(Namespace(**(self.args | {'inputs': activation[0],
                'selection': activation[0]/'selection.json', 'prefix': prefix or self.args['prefix']})))
        self.addCleanup(broker.close)
        broker.clock.close()
        broker.clock = Mock()
        return broker

    def order(self, action, current, *, checkpoint=None, predecessor=None, role='owner'):
        return signed({'action': action, 'scope_sha256': self.writer.lifecycle.scope,
                       'activation_sha256': current[1], 'predecessor_sha256': predecessor,
                       'checkpoint_sha256': digest(checkpoint) if checkpoint else None,
                       'writer_epoch': '9'*32,
                       'expires_ns': self.case.now+60_000_000_000}, self.keys[role], domain=lifecycle.ORDER)

    def handoff(self, session, **command):
        self.put(session.directory/'handoff.json', command)
        return session.handle({'operation':'handoff'})

    def open(self, session, activation):
        session.handle({'operation': 'open', 'activation_sha256': activation[1]})
        session.broker.now_ns = lambda: self.case.now

    def propose(self, session, activation, *, role='requester'):
        grant = activation[2]
        event = signed(self.case.event['value'] | {'decision': self.case.event['value']['decision'] | {
            'credential': grant['value']['credential'], 'deployment': self.args['system'],
        }}, self.keys['witness'], domain=ingress.DECISION_DOMAIN)
        preflight = signed(self.case.preflight['value'] | {'event_id': digest(event), 'grant_id': digest(grant),
            'origin_sha256': digest(self.origin), 'credential': grant['value']['credential'],
        }, self.keys['verifier'], domain=response.PREFLIGHT_DOMAIN)
        intent = {'action': 'revoke_registered_credential', 'grant_id': digest(grant),
                  'event_id': digest(event), 'preflight_id': digest(preflight), 'activation_sha256': activation[1]}
        proof = signed({'intent': intent, 'expires_ns': self.case.now+60_000_000_000},
                       self.keys[role], domain=lifecycle.REQUEST)
        for name, value in [('event.json', event), ('preflight.json', preflight), ('request.json', proof)]:
            self.put(session.directory/name, value)
        return session.handle({'operation':'propose'})['request']['request_id']

    def approve(self, session, request, *, role='operator'):
        approval = signed({'request_id': request, 'policy': response.POLICY_ID,
                           'expires_ns': self.case.now+5_000_000_000}, self.keys[role], domain=response.APPROVAL_DOMAIN)
        self.put(session.directory/'approval.json', approval)
        return self.command(session, 'approve', request)

    @staticmethod
    def command(session, action, request):
        return session.handle({'operation':action, 'request_id':request})

    def test_retired_execution_is_fenced_and_exact_uncertain_delivery_remains_readable(self):
        prefix = self.root/'successor-prefix'
        shutil.copytree(self.args['prefix'], prefix)
        old = self.activation('predecessor', self.target)
        successor = self.activation('successor', self.second_target, prefix=prefix)
        first, second = self.session(old), self.session(successor, prefix=prefix)
        self.install_inputs(old)
        control, _, _ = authorization.request(authorization.tls_context(self.pki, 'observer'), 'localhost',
            'POST', '/authority', port=self.server.server_port, body=canonical({'activation_sha256': old[1]}))
        self.assertEqual(control, 403)
        with self.assertRaises(ValueError):
            self.handoff(first, order=self.order('activate', old, role='requester'))
        with patch.object(enrollment, 'current_site', side_effect=ValueError('synthetic enrollment retired')):
            with self.assertRaises(ValueError):
                self.handoff(first, order=self.order('activate', old))
        self.assertIsNone(self.writer.lifecycle.status(old[1])['record'])
        self.handoff(first, order=self.order('activate', old))
        self.open(first, old)
        self.assertEqual(first.handoff_lock, second.handoff_lock)
        with lifecycle.serialized(first.handoff_lock), self.assertRaises(BrokerDenied):
            self.handoff(second, order=self.order('activate', successor))
        with self.assertRaises(BrokerDenied):
            self.handoff(second, order=self.order('activate', successor))
        with self.assertRaises(ValueError):
            self.propose(first, old, role='operator')
        old_request = self.propose(first, old)
        self.assertEqual(self.command(first, 'execute', old_request)['state'], 'awaiting_approval')
        with self.assertRaises(BrokerDenied):
            self.approve(first, old_request, role='requester')
        self.approve(first, old_request)
        self.drop_reply = True
        self.assertEqual(self.command(first, 'execute', old_request)['result']['effect'], 'unknown')
        self.assertEqual(self.native.calls, [self.target])
        self.assertEqual(self.native.read(self.sibling), (200,1))
        before_quiescence = first.handle({'operation':'archive'})['checkpoint']
        quiesce = self.order('quiesce', old)
        with self.writer.lifecycle.serialized(), self.assertRaises(BrokerDenied):
            self.handoff(first, order=quiesce)
        pause_record = self.handoff(first, order=quiesce)
        with self.assertRaises(BrokerDenied):
            self.command(first, 'execute', old_request)
        with self.assertRaises(BrokerDenied):
            self.handoff(first, order=self.order('retire', old, checkpoint=before_quiescence),
                         checkpoint=before_quiescence)
        archive = first.handle({'operation':'archive'})
        archive_path = self.root/'isolated-custody'
        archive_path.mkdir(mode=0o700)
        self.put(archive_path/'predecessor.json', archive)
        checkpoint = archive['checkpoint']
        retire_order = self.order('retire', old, checkpoint=checkpoint)
        retirement = self.handoff(first, order=retire_order, checkpoint=checkpoint)
        observed = self.writer.lifecycle.status(old[1])['record']
        value = authentic(observed, self.public['receipt'], domain=lifecycle.RECORD)
        self.assertEqual(value['action'], 'retire')
        self.assertEqual(retirement, observed)
        custody = json.loads((archive_path/'predecessor.json').read_bytes())
        retained = authentic(custody['checkpoint'], self.public['broker'], domain=lifecycle.ARCHIVE)
        self.assertEqual(retained['authority_sha256'], digest(pause_record))
        journal_checkpoint = authentic(retained['checkpoint'], self.public['broker'], domain=response.CHECKPOINT_DOMAIN)
        previous = '0'*64
        for sequence, envelope in enumerate(custody['journal'], 1):
            event = authentic(envelope, self.public['broker'], domain=response.DOMAIN)
            self.assertEqual((event['sequence'], event['previous']), (sequence, previous))
            previous = digest(envelope)
        self.assertEqual((len(custody['journal']), previous), (journal_checkpoint['count'], journal_checkpoint['head']))
        self.put(archive_path/'retirement.json', retirement)
        proof = {'scope_sha256': value['scope_sha256'], 'retirement_sha256': digest(retirement),
                 'checkpoint_sha256': digest(checkpoint)}
        verification, custody_proof = (signed(proof, self.keys[role], domain=domain) for role, domain in (
            ('verifier', lifecycle.VERIFICATION), ('custodian', lifecycle.CUSTODY)))
        activate = self.order('activate', successor, predecessor=old[1], checkpoint=checkpoint)
        # The old installed inputs remain in use while a bad candidate is refused.
        with self.assertRaises(BrokerDenied):
            self.handoff(second, order=activate, verification=verification, custody=custody_proof)
        self.assertEqual(self.native.read(self.sibling), (200,1))
        self.install_inputs(successor)
        with self.assertRaises(ValueError):
            self.handoff(second, order=activate, verification=verification, custody=verification)
        self.writer = self.open_writer()
        self.server.writer = self.writer
        with self.assertRaises(BrokerDenied):
            Writer(**self.writer_args)
        self.handoff(second, order=activate, verification=verification, custody=custody_proof)
        with self.assertRaises(BrokerDenied):
            self.handoff(first, order=self.order('activate', old, predecessor=old[1], checkpoint=checkpoint),
                         verification=verification, custody=custody_proof)
        existing = second.journal/successor[1]
        saved = self.root/'preserved-successor-journal'
        existing.rename(saved)
        existing.mkdir(mode=0o700)
        with self.assertRaisesRegex(BrokerDenied, 'existing activation journal unavailable'):
            self.open(second, successor)
        existing.rmdir()
        with self.assertRaisesRegex(BrokerDenied, 'existing activation journal unavailable'):
            self.open(second, successor)
        self.assertFalse(existing.exists())
        saved.rename(existing)
        self.open(second, successor)
        with self.assertRaises(BrokerDenied):
            self.command(first, 'execute', old_request)
        reopened = self.session(old)
        self.open(reopened, old)
        self.assertEqual(self.command(reopened, 'status', old_request)['result']['effect'], 'unknown')
        receipt = self.command(reopened, 'native-receipt', old_request)['receipt']
        native = receipt['value']
        samples = []
        for seconds in (0,1,2):
            code, size = self.native.read(self.target)
            samples.append({'target_status': code, 'target_record_bytes': size,
                            'sibling_ok': self.native.read(self.sibling) == (200,1),
                            'recorded_ns': native['completed_ns'] + seconds*1_000_000_000})
        payload = {key:native[key] for key in ('request_id','grant_id','credential','workspace',
                                              'revoked_at','expires_at','origin_sha256')}
        payload.update(schema='application-credential-proof-v1', receipt_id=digest(receipt),
                       samples=samples, business_continued=True)
        self.put(reopened.directory/'proof.json', signed(payload, self.keys['verifier'], domain=response.PROOF_DOMAIN))
        self.assertEqual(self.command(reopened, 'reconcile', old_request)['state'], 'verified')
        self.assertEqual(self.command(reopened, 'export', old_request)['receipt'], receipt)
        self.drop_reply = False
        new_request = self.propose(second, successor)
        self.assertEqual(self.command(second, 'execute', new_request)['state'], 'awaiting_approval')
        self.approve(second, new_request)
        self.assertEqual(self.command(second, 'execute', new_request)['state'], 'executed')
        self.assertEqual(self.native.calls, [self.target, self.second_target])
        self.assertEqual(self.native.read(self.sibling), (200,1))
        output = os.environ.get('CHAKRA_HANDOFF_QUALIFICATION_EVIDENCE')
        if output:
            destination = Path(output).absolute()
            distribution.private_directory(destination)
            new_ticket, new_receipt = second.native_receipt(new_request)
            documents = {
                'predecessor-archive': archive,
                'predecessor-retirement': retirement,
                'predecessor-readback': json.loads((reopened.directory/'proof.json').read_bytes()),
                'predecessor-response': self.command(reopened, 'export', old_request),
                'predecessor-authority': self.writer.lifecycle.status(old[1]),
                'successor-authority': self.writer.lifecycle.status(successor[1]),
                'successor-response': {'ticket': new_ticket, 'receipt': new_receipt},
                'predecessor-requester': json.loads((reopened.directory/'request.json').read_bytes()),
                'successor-requester': json.loads((second.directory/'request.json').read_bytes()),
            }
            for name, document in documents.items():
                distribution.write(destination/(name+'.json'), canonical(document))
            for role in ('owner','requester','operator','verifier','custodian','broker','receipt'):
                distribution.write(destination/(role+'.pub'), self.public[role].public_bytes_raw())
            manifest = {'site_label': self.site_label, 'site_id': self.site_pin,
                        'custody': 'ISOLATED_QUALIFICATION_ONLY',
                        'documents': {name: digest(document) for name,document in documents.items()}}
            distribution.write(destination/'fixture-custody.json', canonical(signed(manifest, self.keys['custodian'],
                domain=b'CHAKRA-HANDOFF-QUALIFICATION-CUSTODY-v1\0')))

    def test_journal_sync_failure_keeps_writer_inactive(self):
        old = self.activation('predecessor', self.target)
        first = self.session(old)
        self.install_inputs(old)
        with patch.object(service, '_sync_directory', side_effect=OSError('test journal sync failure')):
            with self.assertRaisesRegex(OSError, 'test journal sync failure'):
                self.handoff(first, order=self.order('activate', old))
        self.assertIsNone(first.activation_status(old[1])[1])
        self.assertEqual(self.native.calls, [])

    def test_active_session_cannot_replace_a_lost_journal(self):
        old = self.activation('predecessor', self.target)
        first = self.session(old)
        self.install_inputs(old)
        self.handoff(first, order=self.order('activate', old))
        self.open(first, old)
        request = self.propose(first, old)
        first.close()
        saved = self.root/'preserved-journal'
        first.journal.rename(saved)
        restarted = self.session(old)
        with self.assertRaisesRegex(BrokerDenied, 'existing activation journal unavailable'):
            self.open(restarted, old)
        self.assertFalse(first.journal.exists())
        saved.rename(first.journal)
        database = first.journal/'broker.sqlite'
        database.rename(saved)
        with self.assertRaisesRegex(BrokerDenied, 'existing activation journal unavailable'):
            self.open(restarted, old)
        self.assertFalse(database.exists())
        saved.rename(database)
        self.open(restarted, old)
        self.assertEqual(self.command(restarted, 'status', request)['state'], 'awaiting_approval')
        self.assertEqual(self.native.calls, [])

    def test_native_claim_without_receipt_keeps_replacement_fenced(self):
        old = self.activation('predecessor', self.target)
        successor = self.activation('successor', self.second_target)
        first, second = self.session(old), self.session(successor)
        self.install_inputs(old)
        self.handoff(first, order=self.order('activate', old))
        self.open(first, old)
        request = self.propose(first, old)
        self.approve(first, request)
        with patch.object(self.native, 'revoke', side_effect=OSError('synthetic origin unavailable after claim')):
            self.assertEqual(self.command(first, 'execute', request)['result']['effect'], 'unknown')
        with self.writer.connection() as database:
            self.assertEqual(database.execute('SELECT request,receipt FROM claims').fetchall(), [(request,None)])
        self.handoff(first, order=self.order('quiesce', old))
        checkpoint = first.handle({'operation':'archive'})['checkpoint']
        retirement = self.handoff(first, order=self.order('retire', old, checkpoint=checkpoint), checkpoint=checkpoint)
        self.install_inputs(successor)
        proof = {'scope_sha256': self.writer.lifecycle.scope, 'retirement_sha256': digest(retirement),
                 'checkpoint_sha256': digest(checkpoint)}
        with self.assertRaises(BrokerDenied):
            self.handoff(second, order=self.order('activate', successor, checkpoint=checkpoint, predecessor=old[1]),
                         verification=signed(proof, self.keys['verifier'], domain=lifecycle.VERIFICATION),
                         custody=signed(proof, self.keys['custodian'], domain=lifecycle.CUSTODY))
        self.assertIsNone(self.writer.lifecycle.status(successor[1])['record'])
        self.assertEqual(self.writer.lifecycle.status(old[1])['record']['value']['action'], 'retire')
        self.assertEqual(self.native.read(self.target), (200,1))
        self.assertEqual(self.native.read(self.sibling), (200,1))
        self.assertEqual(self.native.calls, [])
