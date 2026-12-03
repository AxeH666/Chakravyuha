"""Host contract regressions. Synthetic observations do not qualify physical effects."""

from pathlib import Path
from contextlib import nullcontext
import tempfile
import unittest
import sqlite3
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.asymmetric import ed25519

from chakravyuh.adapters.android_file_policy import (
    APPROVAL, GRANT, REVOKE, RECOVER, OWNER, PREFLIGHT, PROOF, POLICY_ID,
    FilePolicyStore, FileBroker,
)
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from chakravyuh.response_broker import BrokerDenied
from tests.test_android_admission import SyntheticClock


class FilePolicyTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path('.local').resolve())))
        self.private = {role: ed25519.Ed25519PrivateKey.generate()
                        for role in ('owner', 'operator', 'broker', 'writer', 'verifier')}
        self.keys = {role: key.public_key() for role, key in self.private.items()}
        self.clock = SyntheticClock()
        self.clock.epoch = 'a' * 32
        self.admitted = True
        self.scope = dict(schema='android-file-policy-v1', registration_sha256='1'*64, system_id='2'*32,
                          resource_id='3'*32, installation_key_sha256='4'*64, operation='read',
                          file_sha256='5'*64, client_sha256='6'*64)
        self.store = FilePolicyStore(self.root/'policy.db', scope=self.scope, keys=self.keys,
                                     writer_key=self.private['writer'], clock=self.clock,
                                     admitted=lambda *_: self.admitted, enrollment_guard=nullcontext, now_ns=self.clock.now)
        self.broker = self.make_broker()

    def make_broker(self):
        broker = FileBroker(self.root/'broker.db', scope=self.scope, keys=self.keys,
                            key=self.private['broker'], clock=self.clock,
                            admitted=lambda *_: self.admitted, now_ns=self.clock.now)
        self.addCleanup(broker.db.close)
        return broker

    def test_private_pipe_broker_and_writer_start_and_return_read_only_state(self):
        import io
        from types import SimpleNamespace
        from unittest.mock import patch
        from tools.android_camera_setup import write_private
        from tools.android_file_grant_lab import serve
        from chakravyuh.evidence import canonical
        for role in ('broker', 'writer'):
            directory = self.root/role
            directory.mkdir(mode=0o700)
            write_private(directory/'signing.key', self.private[role].private_bytes_raw())
            command = {'method': 'checkpoint' if role == 'broker' else 'observe', 'arguments': {}}
            incoming = SimpleNamespace(buffer=io.BytesIO(canonical(command)+b'\n'))
            outgoing = io.StringIO()
            # Real constructors, DBs, clock and command dispatch. Only the
            # already tested enrollment context is supplied by this fixture.
            with patch('tools.android_file_grant_lab.context', return_value=(
                    self.root, self.keys, self.scope, {}, lambda *_: True)):
                with patch('tools.android_file_grant_lab.sys.stdin', incoming), patch(
                        'tools.android_file_grant_lab.sys.stdout', outgoing):
                    serve(SimpleNamespace(fixture=self.root, role=role, duration_seconds=30))
            import json
            rows = [json.loads(row) for row in outgoing.getvalue().splitlines()]
            self.assertEqual(role, rows[0]['role'])
            self.assertIn('result', rows[1])
            if role == 'writer':
                self.assertEqual('ungranted', rows[1]['result']['phase'])
                self.assertEqual(0, rows[1]['result']['revision'])

    def propose(self, action, *, issuer=None, grant_change=None):
        state = self.store.observe(self.store.path)
        now = self.clock.now()
        before = dict(state, writer_epoch=self.clock.epoch, live_issuer_epoch=issuer or self.clock.epoch,
                      sibling_ok=True, observed_ns=now)
        grant = dict(scope_id=digest(self.scope), action=action, expected_revision=state['revision'],
                     writer_epoch=self.clock.epoch, broker_epoch=self.clock.epoch,
                     issuer_epoch=issuer or self.clock.epoch, starts_ns=now, expires_ns=now+30_000_000_000,
                     access_until_ns=0 if action==REVOKE else now+300_000_000_000,
                     recovery_of=state['last_request'] if action==RECOVER else None)
        grant.update(grant_change or {})
        intent = dict(action=action, scope_id=digest(self.scope),
                      grant_id=self.broker.ingest(sign(grant,self.private['owner'],OWNER)),
                      preflight_id=self.broker.ingest(sign(before,self.private['verifier'],PREFLIGHT)))
        return self.broker.propose(intent)

    def approve(self, request):
        return self.broker.approve(request, sign(dict(request_id=request, policy=POLICY_ID,
            expires_ns=self.clock.now()+30_000_000_000), self.private['operator'], APPROVAL))

    def native_proof(self, ticket, receipt, **changes):
        # Explicit fault-isolation double. Physical execution requires independent
        # phone and external-client records in the native qualification runner.
        allowed=ticket['value']['intent']['action'] != REVOKE
        proof=dict(request_id=ticket['value']['request_id'], receipt_id=digest(receipt), scope_id=digest(self.scope),
                   revision=receipt['value']['state']['revision'], observed_ns=self.clock.now(),
                   target_status=200 if allowed else 403,target_bytes=4096 if allowed else 0,
                   target_sha256=self.scope['file_sha256'] if allowed else None,
                   sibling_status=200,sibling_bytes=4096,sibling_sha256=self.scope['file_sha256'],
                   retired_authority_denied=True,native_receipt_sha256='f'*64,issuer_epoch=self.clock.epoch)
        proof.update(changes)
        return sign(proof,self.private['verifier'],PROOF)

    def perform(self, action):
        request=self.propose(action)['request_id']
        self.assertEqual('awaiting_approval',self.broker.execute(request)['state'])
        self.approve(request)
        self.assertEqual('executing',self.broker.execute(request)['state'])
        ticket=self.broker.ticket(request)
        receipt=self.store.apply(ticket)
        self.assertEqual('verified',self.broker.reconcile(request,receipt,self.native_proof(ticket,receipt))['state'])
        return request

    def test_separate_manual_grant_revoke_and_recovery(self):
        grant=self.perform(GRANT)
        self.assertTrue(self.store.observe(self.store.path)['allowed'])
        revoke=self.perform(REVOKE)
        self.assertEqual('denied',self.propose(GRANT)['state'])
        self.assertFalse(self.store.observe(self.store.path)['allowed'])
        recover=self.perform(RECOVER)
        self.assertNotEqual(grant,recover)
        self.assertNotEqual(revoke,recover)
        self.assertEqual(3,self.store.observe(self.store.path)['revision'])
        self.assertEqual('denied',self.propose(RECOVER)['state'])

    def test_unknown_delivery_holds_and_reconciles_without_reapplying(self):
        request=self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket=self.broker.ticket(request)
        receipt=self.store.apply(ticket)
        self.assertEqual('executing',self.broker.get(request)['state'])
        blocked=self.propose(REVOKE)['request_id']
        self.approve(blocked)
        self.assertEqual('stale',self.broker.execute(blocked)['state'])
        self.assertEqual(receipt,self.store.receipt(request))
        with self.assertRaises(BrokerDenied):
            self.store.apply(ticket)
        self.assertEqual('verified',self.broker.reconcile(request,receipt,self.native_proof(ticket,receipt))['state'])
        self.assertEqual(1,self.store.observe(self.store.path)['revision'])

    def test_concurrent_writer_single_use_and_revision_compare_and_swap(self):
        request=self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket=self.broker.ticket(request)
        def apply():
            try:
                return self.store.apply(ticket)
            except BrokerDenied:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(lambda _:apply(),range(2)))
        self.assertEqual(1,sum(r is not None for r in results))
        self.assertEqual(1,self.store.observe(self.store.path)['revision'])

    def test_wrong_scope_expiry_replaced_enrollment_and_unverified_effect(self):
        self.assertEqual('denied',self.propose(GRANT,grant_change={'scope_id':'9'*64})['state'])
        self.assertEqual('denied',self.propose(GRANT,grant_change={'expected_revision':True})['state'])
        request=self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket=self.broker.ticket(request)
        self.admitted=False
        with self.assertRaises(BrokerDenied):
            self.store.apply(ticket)
        self.admitted=True
        receipt=self.store.apply(ticket)
        with self.assertRaises(BrokerDenied):
            self.broker.reconcile(request,receipt,self.native_proof(ticket,receipt,sibling_status=403))
        self.assertEqual('executing',self.broker.get(request)['state'])
        self.clock.wall+=31_000_000_000
        with self.assertRaises(BrokerDenied):
            self.broker.ticket(request)
        # Lost acknowledgment may be reconciled from a fresh independent readback
        # after dispatch expiry; no second write or old-authority renewal occurs.
        self.assertEqual('verified',self.broker.reconcile(request,receipt,self.native_proof(ticket,receipt))['state'])

    def test_lost_reply_after_access_expiry_closes_only_with_verified_denial(self):
        request = self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket = self.broker.ticket(request)
        receipt = self.store.apply(ticket)
        self.clock.wall += 301_000_000_000
        proof = self.native_proof(ticket, receipt, target_status=403, target_bytes=0, target_sha256=None)
        result = self.broker.reconcile(request, receipt, proof)
        self.assertEqual('verified', result['state'])
        self.assertEqual('expired_access_denied', result['result']['verification'])
        self.assertEqual(1, self.store.observe(self.store.path)['revision'])

    def test_undelivered_expired_ticket_reconciles_without_a_second_write(self):
        request = self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket = self.broker.ticket(request)
        with self.assertRaises(BrokerDenied):
            self.store.absence(ticket)
        self.clock.wall += 31_000_000_000
        absence = self.store.absence(ticket)
        proof = self.native_proof(ticket, absence, target_status=403, target_bytes=0, target_sha256=None)
        result = self.broker.reconcile_absent(request, absence, proof)
        self.assertEqual('stale', result['state'])
        self.assertEqual('not_applied', result['result']['effect'])
        self.assertEqual(0, self.store.observe(self.store.path)['revision'])
        with self.assertRaises(BrokerDenied):
            self.store.apply(ticket)
        self.perform(GRANT)
        self.assertEqual(1, self.store.observe(self.store.path)['revision'])

    def test_independent_join_refuses_missing_or_substituted_native_evidence(self):
        from copy import deepcopy
        from tools.android_file_grant_verify import NATIVE, native_proof
        request = self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket = self.broker.ticket(request)
        receipt = self.store.apply(ticket)
        binding_id, seed, tls = 'a'*64, 'b'*64, 'c'*64
        rows = [dict(slot=i+1, client='iphone', binding=binding_id, policy_revision=seed,
                     passed=True, expected='allowed', status=200, response_bytes=4096,
                     sha256=self.scope['file_sha256'], path='/probe/'+format(i+1,'032x')) for i in range(3)]
        before_phone = dict(session='d'*32, binding=binding_id, policy_revision=seed,
                            grant_revision=0, iphone_reads=0, issuer_epoch=self.clock.epoch, authority_connected=True)
        after_phone = dict(before_phone, grant_revision=1, iphone_reads=3,
                           last_iphone_read_path=rows[-1]['path'])
        common = dict(scope_id=digest(self.scope), binding=binding_id, policy_revision=seed, tls_sha256=tls,
                      recorded_ns=self.clock.now(),
                      laptop=dict(status=200, response_bytes=4096, sha256=self.scope['file_sha256']), stale=None)
        before = sign(dict(common, phone=before_phone), self.private['verifier'], NATIVE)
        after = dict(common, phone=after_phone,
                     stale=dict(grant='0'*64, status=403, response_bytes=0, sha256=None,
                                origin='trusted-Windows-verifier-using-named-client-certificate'))
        def verify(client_rows, native):
            return native_proof(ticket_envelope=ticket, writer_receipt=receipt, before=before,
                                after=sign(native, self.private['verifier'], NATIVE), iphone=client_rows,
                                keys=self.keys, scope=self.scope, binding_id=binding_id, policy_revision=seed,
                                tls_sha256=tls, observed_ns=self.clock.now())
        self.assertEqual(200, verify(rows, after)['target_status'])
        invalid = deepcopy(rows)
        invalid[0]['response_bytes'] = 4095
        with self.assertRaises(BrokerDenied):
            verify(invalid, after)
        wrong_path = deepcopy(after)
        wrong_path['phone']['last_iphone_read_path'] = '/probe/'+'f'*32
        with self.assertRaises(BrokerDenied):
            verify(rows, wrong_path)
        with self.assertRaises(BrokerDenied):
            verify(rows[:2], after)

    def test_writer_refuses_grant_substitution_under_existing_operator_approval(self):
        from copy import deepcopy
        from chakravyuh.adapters.android_file_policy import DISPATCH
        request = self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        original = self.broker.ticket(request)
        substituted = deepcopy(original['value'])
        grant = dict(substituted['grant']['value'])
        grant['access_until_ns'] += 1_000_000_000
        substituted['grant'] = sign(grant, self.private['owner'], OWNER)
        forged = sign(substituted, self.private['broker'], DISPATCH)
        with self.assertRaises(BrokerDenied):
            self.store.apply(forged)
        self.assertEqual(0, self.store.observe(self.store.path)['revision'])

    def test_lost_acknowledgment_after_issuer_restart_requires_native_denial(self):
        request = self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket = self.broker.ticket(request)
        receipt = self.store.apply(ticket)
        proof = self.native_proof(ticket, receipt, issuer_epoch='b'*32,
                                  target_status=403, target_bytes=0, target_sha256=None)
        result = self.broker.reconcile(request, receipt, proof)
        self.assertEqual('verified', result['state'])
        self.assertEqual('retired_issuer_access_denied', result['result']['verification'])
        self.assertEqual(1, self.store.observe(self.store.path)['revision'])

    def test_broker_restart_does_not_replay_dispatch(self):
        request=self.propose(GRANT)['request_id']
        self.approve(request)
        self.broker.execute(request)
        ticket=self.broker.ticket(request)
        self.store.apply(ticket)
        reopened=self.make_broker()
        self.assertEqual('executing',reopened.execute(request)['state'])
        self.assertEqual('executing',reopened.get(request)['state'])
        self.assertEqual(1,self.store.observe(self.store.path)['revision'])
        self.clock.epoch='b'*32
        with self.assertRaises(BrokerDenied):reopened.ticket(request)

    def test_read_signer_rejects_old_state_and_restarted_issuer(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from chakravyuh.adapters.android_file_policy import FileReadAuthority
        from chakravyuh.evidence import canonical
        issuer_clock = SyntheticClock()
        issuer_clock.epoch = self.clock.epoch
        key = ec.generate_private_key(ec.SECP256R1())
        def signer():
            return FileReadAuthority(path=self.store.path, scope=self.scope, keys=self.keys, key=key,
                clock=issuer_clock, binding_id='7'*64, laptop_sha256='8'*64,
                admitted=lambda *_: self.admitted, live_until_ns=issuer_clock.now()+300_000_000_000,
                now_ns=issuer_clock.now)
        authority = signer()
        frame = '|'.join(('READ','1'*32,'2'*32,'3'*32,'iphone',self.scope['client_sha256'],
                          '/probe/'+'4'*32,'5'*64))
        self.perform(GRANT)
        old = self.store.observe(self.store.path)
        self.assertIn('|1|', authority.respond(frame,'2'*32))
        self.perform(REVOKE)
        self.assertIn('|0|', authority.respond(frame,'2'*32))
        with sqlite3.connect(self.store.path) as db:
            db.execute('UPDATE file_policy_state SET state=? WHERE slot=1',(canonical(old).decode(),))
        with self.assertRaises(BrokerDenied):
            authority.respond(frame,'2'*32)
        issuer_clock.epoch = 'b'*32
        restarted = signer()
        self.assertIn('|0|', restarted.respond(frame,'2'*32))



if __name__ == '__main__':
    unittest.main()
