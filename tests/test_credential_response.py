from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.adapters import credential_response as response
from chakravyuh.adapters import registry
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical, digest, signed
from chakravyuh.response_broker import BrokerDenied
from runtime.twenty_credential_writer import InstalledSite, Writer
from tools import customer_twenty_authority as authority, customer_twenty_enrollment as enrollment
from tools import customer_twenty_response as site_response
from tools.customer_distribution import write
from tools.twenty_response_probe import NATIVE_DENIALS, pinned_denial


class CredentialResponseTests(unittest.TestCase):
    def setUp(self):
        local = Path(__file__).resolve().parents[1] / '.local'
        local.mkdir(mode=0o700, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=local)
        self.addCleanup(temporary.cleanup)
        # The native application response uses the same wall clock as the
        # orchestrator. A deterministic clock here exercises stale authority.
        self.now = 1_900_000_000_000_000_000
        self.path = Path(temporary.name)
        self.keys = {role: Ed25519PrivateKey.generate() for role in (
            'owner', 'witness', 'operator', 'broker', 'verifier', 'receipt',
        )}
        self.public = {role: key.public_key() for role, key in self.keys.items()}
        self.grant = {
            'schema': 'application-credential-grant-v1', 'policy': response.POLICY_ID,
            'revision': 'a' * 64, 'credential': str(uuid.uuid4()), 'sibling': str(uuid.uuid4()),
            'workspace': str(uuid.uuid4()), 'resource': str(uuid.uuid4()),
            'deployment': uuid.uuid4().hex, 'incident': uuid.uuid4().hex, 'writer': uuid.uuid4().hex,
            'starts_ns': self.now - 2_000_000_000, 'expires_ns': self.now + 60_000_000_000,
            'origin_sha256': '2' * 64,
        }
        self.grant_signed = sign(self.grant, self.keys['owner'], response.GRANT_DOMAIN)
        event = {
            'schema': 'application-ingress-decision-v1',
            'event_id': uuid.uuid4().hex, 'recorded_ns': self.now - 1_000_000_000,
            'presented_workload': uuid.uuid4().hex, 'enrolled_workload': uuid.uuid4().hex,
            'verdict': 'workload_mismatch', 'action': 'read',
            **{k: self.grant[k] for k in (
                'deployment', 'incident', 'revision', 'credential', 'resource', 'workspace',
            )},
        }
        self.event = sign({'sequence': 1, 'previous': '0' * 64, 'decision': event},
                          self.keys['witness'], ingress.DECISION_DOMAIN)
        self.expiry = '2040-03-20T12:00:00+00:00'
        self.preflight = sign({
            'schema': 'application-credential-preflight-v1', 'grant_id': digest(self.grant_signed),
            'event_id': digest(self.event), 'recorded_ns': self.now,
            'credential': self.grant['credential'], 'expires_at': self.expiry,
            'target_ok': True, 'sibling_ok': True, 'origin_sha256': self.grant['origin_sha256'],
        }, self.keys['verifier'], response.PREFLIGHT_DOMAIN)
        self.intent = {'action': 'revoke_registered_credential', 'grant_id': digest(self.grant_signed),
                       'event_id': digest(self.event), 'preflight_id': digest(self.preflight)}
        self.writer_keys = {k: v for k, v in self.public.items() if k != 'receipt'}
        self.transport = Mock()
        self.broker = response.CredentialBroker(
            self.path / 'broker.sqlite', active_grant=lambda: self.grant_signed,
            key=self.keys['broker'],
            keys={k: v for k, v in self.public.items() if k != 'broker'},
            transport=self.transport, now_ns=lambda: self.now,
        )
        self.addCleanup(self.broker.db.close)
        self.broker.ingest(self.event)
        self.broker.ingest(self.preflight)
        self.result = self.broker.propose(self.intent)
        self.identity = self.result['request_id']

    def approve(self, *, role='operator', expires=None):
        approval = sign({'request_id': self.identity, 'policy': response.POLICY_ID,
                         'expires_ns': expires if expires is not None else self.now + 500_000_000},
                        self.keys[role], response.APPROVAL_DOMAIN)
        return self.broker.approve(self.identity, approval)

    def test_native_mutation_needs_current_operator_signature(self):
        self.assertEqual(self.result['state'], 'awaiting_approval')
        preview = self.broker.describe(self.identity)['intent']
        self.assertEqual(preview['credential'], self.grant['credential'])
        self.assertEqual(preview['origin_sha256'], self.grant['origin_sha256'])
        self.assertEqual(self.broker.execute(self.identity)['state'], 'awaiting_approval')
        with self.assertRaises(BrokerDenied):
            self.approve(role='owner')
        with self.assertRaises(BrokerDenied):
            self.approve(expires=self.now)
        self.transport.dispatch.assert_not_called()
        self.approve()
        self.now += 1_000_000_000
        self.assertEqual(self.broker.execute(self.identity)['state'], 'stale')
        self.transport.dispatch.assert_not_called()

    def test_reviewed_site_and_separate_exact_approval_handoff(self):
        keys = {role: self.public[role] for role in ('owner', 'operator', 'witness', 'verifier')}
        for role, key in keys.items():
            write(self.path/(role + '.pub'), key.public_bytes_raw())
        write(self.path/'release.pub', Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        for role in ('owner', 'operator'):
            write(self.path/(role + '.key'), self.keys[role].private_bytes_raw())
        current = {'site_id': uuid.uuid4().hex, 'system_id': self.grant['deployment'],
                   'registration_sha256': '1'*64}
        origin = {'schema': 'twenty-guarded-response-origin-v1',
                  'registration_sha256': current['registration_sha256']}
        value = self.grant | {'schema': response.ELAPSED_SCHEMA, 'writer_epoch': uuid.uuid4().hex,
                              'broker_epoch': uuid.uuid4().hex, 'origin_sha256': digest(origin)}
        grant = sign(value, self.keys['owner'], response.GRANT_DOMAIN)
        selection = signed(current, self.keys['owner'], domain=enrollment.DOMAIN)
        preflight = sign(self.preflight['value'] | {'grant_id': digest(grant), 'origin_sha256': digest(origin)},
                         self.keys['verifier'], response.PREFLIGHT_DOMAIN)
        intent = self.intent | {'grant_id': digest(grant), 'preflight_id': digest(preflight)}
        for name, data in [('selection', selection), ('grant', grant), ('origin', origin), ('intent', intent),
                           ('event', self.event), ('preflight', preflight)]:
            write(self.path/(name + '.json'), canonical(data))
        args = Namespace(operation='owner-preview', inputs=self.path, trusted_key=self.path/'release.pub',
                         package=None, site_package=None, expected_source=None, prefix=None,
                         registry=self.path/'registry.sqlite', system=current['system_id'],
                         selection=self.path/'selection.json', expires_ns=None, signing_key=None,
                         reviewed_sha256=None, output=None)
        control = registry.Registry(args.registry, keys['owner'])
        pins = {'native_verifier': site_response.key_pin(keys['verifier'])}
        with patch.object(enrollment, 'current_site_trust', return_value=(current, pins)), \
             patch.object(authority.time, 'time_ns', return_value=self.now):
            for role, actor, filename in [('owner', 'owner', 'activation.json'),
                                          ('approver', 'operator', 'approval.json')]:
                args.operation = role + '-preview'
                args.signing_key = args.output = args.reviewed_sha256 = None
                if role == 'approver':
                    with self.assertRaisesRegex(ValueError, 'outside the reviewed site'):
                        authority.run(args)
                    intent['activation_sha256'] = digest(site_response.read_envelope(self.path/'activation.json'))
                    (self.path/'intent.json').write_bytes(canonical(intent))
                reviewed = authority.run(args)
                self.assertEqual(reviewed['review']['credential'], value['credential'])
                self.assertEqual(reviewed['protection'], 'UNKNOWN')
                args.operation = role + '-sign'
                args.output = self.path/filename
                args.signing_key = self.path/(actor + '.key')
                args.reviewed_sha256 = '0'*64
                with self.assertRaisesRegex(ValueError, 'reviewed target'):
                    authority.run(args)
                args.reviewed_sha256 = reviewed['review_sha256']
                if role == 'approver':
                    args.signing_key = self.path/'owner.key'
                    with self.assertRaisesRegex(ValueError, 'signing role'):
                        authority.run(args)
                    args.signing_key = self.path/'operator.key'
                self.assertFalse(args.output.exists())
                with registry.lifecycle(control.path):
                    with self.assertRaises(ValueError):
                        authority.run(args)
                self.assertEqual(authority.run(args)['signed_sha256'], digest(site_response.read_envelope(args.output)))
                with self.assertRaises(FileExistsError):
                    authority.run(args)
                args.expires_ns = self.now + 1_000_000_000
            approval = site_response.read_envelope(self.path/'approval.json')
            response.verify_approval(approval, keys['operator'], response.request_identity(intent), self.now)
            alternate = intent | {'activation_sha256': '9'*64}
            with self.assertRaisesRegex(BrokerDenied, 'mismatched'):
                response.verify_approval(approval, keys['operator'], response.request_identity(alternate), self.now)
            args.expires_ns = self.now
            with self.assertRaisesRegex(ValueError, 'expiry|expire'):
                authority.run(args)

    def test_installed_site_retirement_after_approval_refuses_dispatch(self):
        current = {'site_id': uuid.uuid4().hex, 'system_id': self.grant['deployment'],
                   'registration_sha256': 'a' * 64}
        origin = {'schema': 'twenty-guarded-response-origin-v1',
                  'registration_sha256': current['registration_sha256']}
        selection = signed(current, self.keys['owner'], domain=enrollment.DOMAIN)
        grant_value = self.grant | {
            'schema': response.ELAPSED_SCHEMA, 'broker_epoch': uuid.uuid4().hex,
            'writer_epoch': uuid.uuid4().hex, 'origin_sha256': digest(origin),
        }
        grant = sign(grant_value, self.keys['owner'], response.GRANT_DOMAIN)
        keys = {role: public for role, public in self.public.items() if role != 'broker'}
        verifier = site_response.key_pin(keys['verifier'])
        activation = signed(site_response.activation_value(selection, current, verifier, grant, origin, keys),
                            self.keys['owner'], domain=site_response.ACTIVATION_DOMAIN)
        activation_path, selection_path = self.path/'activation.json', self.path/'selection.json'
        write(activation_path, canonical(activation))
        write(selection_path, canonical(selection))
        path = self.path/'site-broker.sqlite'
        registry_path = self.path/'registry.sqlite'
        registry.Registry(registry_path, keys['owner'])
        options = dict(active_grant=lambda: grant, keys=keys, key=self.keys['broker'],
                       transport=self.transport, deadline_clock=Mock(), now_ns=lambda: self.now)
        with patch.object(enrollment, 'current_site', return_value=(current, verifier)) as installed:
            broker = site_response.open_site_broker(
                path, selection_path=selection_path, activation_path=activation_path,
                activation_sha256=digest(activation), installation={'registry_path': registry_path},
                origin=origin, **options,
            )
            self.addCleanup(broker.db.close)
            preflight = sign(self.preflight['value'] | {
                'grant_id': digest(grant), 'origin_sha256': digest(origin),
            }, self.keys['verifier'], response.PREFLIGHT_DOMAIN)
            intent = self.intent | {'grant_id': digest(grant), 'event_id': broker.ingest(self.event),
                                    'preflight_id': broker.ingest(preflight)}
            self.assertEqual(broker.propose(intent)['state'], 'denied')
            self.assertEqual(broker.propose(intent | {'activation_sha256': '9'*64})['state'], 'denied')
            intent['activation_sha256'] = digest(activation)
            request = broker.propose(intent)
            self.assertEqual(request['state'], 'awaiting_approval')
            identity = request['request_id']
            approval = sign({'request_id': identity, 'policy': response.POLICY_ID,
                             'expires_ns': self.now + 500_000_000},
                            self.keys['operator'], response.APPROVAL_DOMAIN)
            self.assertEqual(broker.approve(identity, approval)['state'], 'approved')
            with self.assertRaisesRegex(BrokerDenied, 'stored credential authority differs'):
                response.CredentialBroker(path, **options)
            with registry.lifecycle(registry_path):
                with self.assertRaisesRegex(BrokerDenied, 'registration lifecycle unavailable'):
                    broker.execute(identity)
            self.transport.dispatch.assert_not_called()
            installed.side_effect = ValueError('inactive registration')
            self.assertEqual(broker.execute(identity)['state'], 'stale')
            self.transport.dispatch.assert_not_called()
            self.assertEqual(broker.db.execute('SELECT count(*) FROM credential_claims').fetchone()[0], 0)

    def test_installed_writer_rechecks_its_owner_signed_site_before_use(self):
        owner = self.keys['owner']
        release = 'c'*64
        site = {'site_id': '1'*32, 'site_package_sha256': '2'*64, 'system_id': self.grant['deployment'],
                'owner_sha256': site_response.key_pin(self.public['owner']),
                'verifier_sha256': site_response.key_pin(self.public['verifier'])}
        write(self.path/'site-trust.json', canonical(site))
        origin = {'roles': {'writer': {'release_sha256': release}}, 'registration_sha256': '3'*64}
        scope = InstalledSite(self.path, release, origin, self.public)
        with self.assertRaises(ValueError):
            InstalledSite(self.path, 'd'*64, origin, self.public)
        current = {k: site[k] for k in ('site_id', 'system_id', 'site_package_sha256', 'owner_sha256')}
        current.update(schema='twenty-site-enrollment-v1', mode='OBSERVE_ONLY', distribution_sha256=release,
                       registration_sha256=origin['registration_sha256'])
        selection = signed(current, owner, domain=enrollment.DOMAIN)
        value = {'schema': 'twenty-site-activation-v1', 'selection_sha256': digest(selection),
                 'grant_sha256': digest(self.grant_signed), 'workspace': self.grant['workspace'],
                 'approver_sha256': site_response.key_pin(self.public['operator']),
                 'native_verifier_sha256': site['verifier_sha256']}
        activation = signed(value, owner, domain=site_response.ACTIVATION_DOMAIN)
        ticket = {'grant': self.grant_signed, 'intent': {'activation_sha256': digest(activation)}}
        write(self.path/'selection.json', canonical(selection))
        with self.assertRaises(FileNotFoundError):
            scope.verify(ticket, self.grant)
        write(self.path/'activation.json', canonical(activation))
        scope.verify(ticket, self.grant)
        with self.assertRaises(BrokerDenied):
            scope.verify(ticket | {'intent': {}}, self.grant)
        (self.path/'activation.json').write_bytes(canonical(signed(value, self.keys['operator'],
                                                                  domain=site_response.ACTIVATION_DOMAIN)))
        with self.assertRaises(ValueError):
            scope.verify(ticket, self.grant)

    def test_elapsed_grant_requires_both_live_challenges_at_the_effect_boundary(self):
        broker_clock = Mock()
        writer_clock = Mock()
        self.broker.deadline_clock = broker_clock
        self.grant.update(schema=response.ELAPSED_SCHEMA, broker_epoch=uuid.uuid4().hex,
                          writer_epoch=uuid.uuid4().hex)
        self.grant_signed = sign(self.grant, self.keys['owner'], response.GRANT_DOMAIN)
        values = self.preflight['value'] | {'grant_id': digest(self.grant_signed)}
        signed_preflight = sign(values, self.keys['verifier'], response.PREFLIGHT_DOMAIN)
        intent = self.intent | {'grant_id': digest(self.grant_signed),
                                'preflight_id': self.broker.ingest(signed_preflight)}
        self.identity = self.broker.propose(intent)['request_id']
        self.approve()
        origin = Mock()
        origin.workspace.return_value = self.grant['workspace']
        origin.lookup.return_value = {'revokedAt': None, 'expiresAt': self.expiry}
        writer = Writer(path=self.path / 'strict.sqlite', audience=self.grant['writer'],
                        active_grant=lambda: self.grant_signed, keys=self.writer_keys,
                        receipt_key=self.keys['receipt'], origin=origin, deadline_clock=writer_clock,
                        origin_sha256=self.grant['origin_sha256'], now_ns=lambda: self.now)
        def guarded_revoke(identity, *, before_send):
            before_send()
            self.fail('native bytes sent after continuity loss')

        origin.revoke.side_effect = guarded_revoke
        writer_clock.check.side_effect = [None, BrokerDenied('continuity lost')]
        self.transport.dispatch.side_effect = writer.dispatch
        self.assertEqual(self.broker.execute(self.identity)['result']['effect'], 'unknown')
        self.assertEqual(broker_clock.check.call_count, 2)
        self.assertEqual(writer_clock.check.call_count, 2)
        origin.revoke.assert_called_once()
        with writer.connection() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM claims WHERE receipt IS NULL').fetchone()[0], 1)

    def test_valid_signature_with_wrong_context_is_refused(self):
        other = self.intent | {'grant_id': 'b' * 64}
        self.assertEqual(self.broker.propose(other)['state'], 'denied')
        self.transport.dispatch.assert_not_called()

    def test_lost_reply_reconciles_from_same_claim_and_independent_proof(self):
        origin = Mock()
        revoked_at = datetime.fromtimestamp(self.now / 1e9, timezone.utc).isoformat()
        self.assertEqual(ingress.expiry_ns(revoked_at), self.now)
        origin.workspace.return_value = self.grant['workspace']
        origin.lookup.return_value = {'id': self.grant['credential'],
                                      'expiresAt': self.expiry, 'revokedAt': None}
        origin.revoke.return_value = origin.lookup.return_value | {'revokedAt': revoked_at}
        writer = Writer(path=self.path / 'writer.sqlite', audience=self.grant['writer'],
                        active_grant=lambda: self.grant_signed, keys=self.writer_keys,
                        receipt_key=self.keys['receipt'], origin=origin,
                        origin_sha256=self.grant['origin_sha256'], now_ns=lambda: self.now)
        saved = []

        def lose_reply(ticket):
            saved.append(ticket)
            writer.dispatch(ticket)
            raise OSError('lost completed reply')

        self.transport.dispatch.side_effect = lose_reply
        self.transport.status.side_effect = writer.status
        self.approve()
        self.assertEqual(self.broker.execute(self.identity)['result']['effect'], 'unknown')
        with self.assertRaises(BrokerDenied):
            writer.dispatch(saved[0])
        self.broker.execute(self.identity)
        self.transport.dispatch.assert_called_once()
        origin.revoke.assert_called_once_with(self.grant['credential'])
        receipt = writer.status(self.identity)
        actual = receipt['value']
        self.assertEqual(self.broker.reconcile(self.identity)['result']['effect'], 'unknown')
        proof_data = {
            'schema': 'application-credential-proof-v1',
            **{k: actual[k] for k in ('request_id', 'grant_id', 'credential', 'workspace',
                                      'revoked_at', 'expires_at', 'origin_sha256')},
            'business_continued': True, 'receipt_id': digest(receipt),
            'samples': [{'recorded_ns': self.now + i * 1_000_000_000, 'target_status': 403,
                         'target_record_bytes': 0, 'sibling_ok': True} for i in range(3)],
        }
        self.assertEqual(self.broker.reconcile(self.identity, sign(
            proof_data, self.keys['operator'], response.PROOF_DOMAIN))['result']['effect'], 'unknown')
        proof = sign(proof_data, self.keys['verifier'], response.PROOF_DOMAIN)
        row = self.broker.db.execute('SELECT value FROM evidence WHERE id=?',
                                     (self.intent['event_id'],)).fetchone()
        self.broker.db.execute('DELETE FROM evidence WHERE id=?', (self.intent['event_id'],))
        self.assertEqual(self.broker.reconcile(self.identity, proof)['result']['effect'], 'unknown')
        self.broker.db.execute('INSERT INTO evidence VALUES (?,?)', (self.intent['event_id'], row[0]))
        approval = self.broker.db.execute('SELECT approval FROM requests WHERE id=?',
                                         (self.identity,)).fetchone()[0]
        self.broker.db.execute("UPDATE requests SET approval='{}' WHERE id=?", (self.identity,))
        self.assertEqual(self.broker.reconcile(self.identity, proof)['result']['effect'], 'unknown')
        self.broker.db.execute('UPDATE requests SET approval=? WHERE id=?', (approval, self.identity))
        self.now += 70_000_000_000
        self.assertEqual(self.broker.reconcile(self.identity, proof)['state'], 'verified')
        origin.revoke.assert_called_once()

    def test_native_origin_binding_rejects_wrong_endpoint_and_workspace(self):
        origin = Mock()
        writer = Writer(path=self.path / 'endpoint.sqlite', audience=self.grant['writer'],
                        active_grant=lambda: self.grant_signed, keys=self.writer_keys,
                        receipt_key=self.keys['receipt'], origin=origin,
                        origin_sha256=self.grant['origin_sha256'], now_ns=lambda: self.now)
        with self.assertRaises(BrokerDenied):
            writer.verify_origin(self.grant | {'origin_sha256': '3' * 64})
        origin.workspace.assert_not_called()
        origin.workspace.return_value = str(uuid.uuid4())
        with self.assertRaises(BrokerDenied):
            writer.verify_origin(self.grant)
        origin.lookup.assert_not_called()
        origin.revoke.assert_not_called()

    def test_native_denial_shape_cannot_hide_protected_record(self):
        expected = NATIVE_DENIALS[403]
        self.assertTrue(pinned_denial(403, expected))
        self.assertFalse(pinned_denial(403, expected | {'record': {'name': 'Protected'}}))
        self.assertFalse(pinned_denial(403, {'message': 'Protected', 'statusCode': 403}))
        self.assertFalse(pinned_denial(200, expected))
