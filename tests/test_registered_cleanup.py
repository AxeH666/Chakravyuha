"""Registered lifetime control flow. Native fencing is proved separately."""
import base64
from contextlib import contextmanager, redirect_stdout
from email.message import Message
import hashlib
import http.client
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chakravyuh.resource_access import ResourceAccess, FenceProof
from chakravyuh.runtime import RuntimeFailure
from runtime import authorization_server as module
from runtime import session_server


class RegisteredCleanupTests(unittest.TestCase):
    def fixture(self):
        events = []
        active = [False]
        @contextmanager
        def admit(*_):
            active[0] = True
            events.append('guard_enter')
            try:
                yield dict(principal='user-a', family='f'*32, epoch=1)
            finally:
                events.append('guard_exit')
                active[0] = False
        def begin(*_):
            events.append('registered')
            return 'a'*32
        def close(*_):
            self.assertTrue(active[0])
            events.append('closed')
        record = dict(customer_id='a', name='Synthetic User', contact='user@example.invalid',
                      private_note='private-'+'0'*48)
        ciphertext = 'synthetic-ciphertext'
        proof = FenceProof('a'*32, 'customer_a', 'read', 200, hashlib.sha256(ciphertext.encode()).hexdigest())
        resources = SimpleNamespace(initial_context=Mock(return_value=dict(phase='preparing')),
            prepare=Mock(return_value=({}, None, 'synthetic-unit-token')),
            fence=Mock(return_value=proof), close=Mock(side_effect=close),
            decrypt=Mock(return_value=base64.b64encode(json.dumps(record).encode()).decode()))
        server = SimpleNamespace(backends={'customer_a':'business-a'}, resources=resources,
            registry=SimpleNamespace(begin_operation=Mock(side_effect=begin), finish_operation=Mock()),
            admit=admit, policy=SimpleNamespace(decide=Mock(return_value=True),revision='revision'),
            outbound=object(),backend_pools={'business-a':object()})
        handler = object.__new__(module.Handler)
        handler.server, handler.connection = server, object()
        handler.command, handler.path = 'GET', '/customers/a'
        handler.headers = Message(); handler.headers['Authorization']='Bearer '+'1'*64
        handler.record = Mock(return_value='c'*32)
        responses = []
        def respond(status, value, correlation):
            if status == 200:
                self.assertTrue(active[0], 'protected output escaped live guard')
                self.assertIn('closed', events, 'protected output preceded closure')
                events.append('output')
            responses.append((status, value))
        handler.respond = Mock(side_effect=respond)
        backend = Mock(return_value=(200, dict(ciphertext=ciphertext,policy_revision='revision',operation_id='a'*32),{}))
        return handler, resources, backend, events, responses, proof

    def execute(self, handler, backend):
        output = io.StringIO()
        with patch.object(module, 'peer', return_value='chakra-edge'), \
                patch.object(module, 'forwarded_workload', return_value='browser'), \
                patch.object(module, 'request', backend), redirect_stdout(output):
            handler.handle_call()
        return output.getvalue()

    def test_preparation_failure_closes_before_guard_release_and_never_dispatches(self):
        handler, resources, backend, events, responses, _ = self.fixture()
        resources.prepare.side_effect = OSError('synthetic private exception text')
        logs = self.execute(handler, backend)
        resources.close.assert_called_once_with('a'*32, None)
        backend.assert_not_called()
        self.assertEqual(events, ['guard_enter','registered','closed','guard_exit'])
        self.assertEqual(responses[-1][0], 503)
        self.assertNotIn('private exception text', logs)

    def test_admission_refusal_retains_cause_without_exposing_it_to_client(self):
        handler, _, backend, _, responses, _ = self.fixture()
        handler.path = '/check/customers/a'
        handler.server.admit = Mock(side_effect=module.Limited(
            'executor concurrency exhausted', 'user-a', limit='executor_concurrency'))
        self.execute(handler, backend)
        handler.record.assert_called_once_with('user-a', 'browser', 'customer_a', 'edge', 'read', 429,
                                               admission_limit='executor_concurrency')
        self.assertEqual(responses, [(429, {'error': 'request budget exhausted', 'evidence_correlation_id': 'c' * 32})])
        backend.assert_not_called()

    def test_failures_across_the_registered_path_still_close_exact_operation(self):
        for phase in ('serialize','backend_selection','backend','fence','receipt','ciphertext','decrypt','plaintext'):
            with self.subTest(phase=phase):
                handler, resources, backend, events, responses, proof = self.fixture()
                expected_proof = proof
                if phase == 'serialize':
                    cycle=[];cycle.append(cycle)
                    resources.prepare.return_value=({},cycle,None);expected_proof=None
                elif phase == 'backend_selection':
                    handler.server.backends={};expected_proof=None
                elif phase == 'backend':
                    backend.side_effect=OSError('lost native reply');expected_proof=None
                elif phase == 'fence':
                    resources.fence.side_effect=RuntimeFailure('unknown native state');expected_proof=None
                elif phase == 'receipt':
                    backend.return_value[1]['operation_id']='b'*32
                elif phase == 'ciphertext':
                    backend.return_value[1]['ciphertext']='forged'
                elif phase == 'decrypt':
                    resources.decrypt.side_effect=OSError('lost Transit reply')
                else:
                    resources.decrypt.return_value='not valid base64'
                self.execute(handler, backend)
                resources.close.assert_called_once_with('a'*32, expected_proof)
                self.assertNotIn('output', events)
                self.assertEqual(responses[-1][0], 503)
                self.assertLess(events.index('closed'), events.index('guard_exit'))

    def test_primary_and_close_failure_both_retained_without_claiming_closure(self):
        handler, resources, backend, events, responses, _ = self.fixture()
        resources.prepare.side_effect=ValueError('primary-secret')
        resources.close.side_effect=RuntimeFailure('cleanup-secret')
        logs=self.execute(handler, backend)
        rows=[json.loads(line) for line in logs.splitlines()]
        both=next(row for row in rows if row['event']=='operation_cleanup_failed')
        self.assertEqual(both['primary']['type'],'ValueError')
        self.assertEqual(both['cleanup']['type'],'RuntimeFailure')
        self.assertEqual(rows[-1]['type'],'ValueError')
        self.assertNotIn('primary-secret',logs);self.assertNotIn('cleanup-secret',logs)
        self.assertNotIn('closed',events);self.assertNotIn('output',events)
        handler.server.registry.finish_operation.assert_not_called()
        self.assertEqual(responses[-1][0],503)

    def test_close_failure_after_success_blocks_protected_output(self):
        handler, resources, backend, events, responses, _ = self.fixture()
        resources.close.side_effect=RuntimeFailure('unverified closure')
        self.execute(handler,backend)
        self.assertNotIn('output',events);self.assertEqual(responses[-1][0],503)
        handler.server.registry.finish_operation.assert_not_called()

    def test_output_failure_occurs_after_close_under_guard_without_second_effect(self):
        handler, resources, backend, events, responses, proof = self.fixture()
        original=handler.respond.side_effect
        def broken(status,value,correlation):
            if status==200:
                self.assertEqual(events[-1],'closed')
                raise OSError('client disconnected')
            return original(status,value,correlation)
        handler.respond.side_effect=broken
        self.execute(handler,backend)
        resources.close.assert_called_once_with('a'*32,proof);backend.assert_called_once()
        self.assertNotIn('output',events);self.assertEqual(responses[-1][0],503)

    def test_success_remains_close_then_guarded_output(self):
        handler, resources, backend, events, responses, proof = self.fixture()
        self.execute(handler,backend)
        resources.close.assert_called_once_with('a'*32,proof)
        self.assertEqual(events,['guard_enter','registered','closed','output','guard_exit'])
        self.assertEqual(responses[-1][0],200)

    def test_legacy_unsent_operation_closes_but_unknown_dispatched_effect_stays_pending(self):
        handler, _, backend, _, _, _ = self.fixture()
        handler.server.resources=None;handler.server.backends={}
        self.execute(handler,backend)
        handler.server.registry.finish_operation.assert_called_once_with('a'*32)
        backend.assert_not_called()
        handler, _, backend, _, _, _ = self.fixture()
        handler.server.resources=None;backend.side_effect=OSError('ambiguous backend effect')
        self.execute(handler,backend)
        handler.server.registry.finish_operation.assert_not_called()


class ReleaseFailureTests(unittest.TestCase):
    def test_prepare_and_close_preserve_original_failure_when_release_also_fails(self):
        for method in ('prepare','close'):
            with self.subTest(method=method):
                access=object.__new__(ResourceAccess)
                primary=ValueError('primary-secret');cleanup=RuntimeFailure('release-secret')
                access.credentials=SimpleNamespace(release=Mock(side_effect=cleanup))
                setattr(access,'_'+method,Mock(side_effect=primary))
                output=io.StringIO()
                with redirect_stdout(output),self.assertRaises(ValueError) as caught:
                    if method=='prepare':access.prepare({},'operation','customer_a','read',None)
                    else:access.close('operation')
                self.assertIs(caught.exception,primary)
                row=json.loads(output.getvalue())
                self.assertEqual(row['primary']['type'],'ValueError')
                self.assertEqual(row['cleanup']['type'],'RuntimeFailure')
                self.assertNotIn('primary-secret',output.getvalue());self.assertNotIn('release-secret',output.getvalue())

    def test_release_failure_after_success_is_not_swallowed(self):
        access=object.__new__(ResourceAccess)
        access._close=Mock(return_value=None)
        access.credentials=SimpleNamespace(release=Mock(side_effect=RuntimeFailure('release failed')))
        with self.assertRaises(RuntimeFailure):access.close('operation')


class SessionClosureFailureTests(unittest.TestCase):
    def test_native_closure_transport_failure_is_explicitly_unknown(self):
        for error in (ConnectionRefusedError('private endpoint'),
                      http.client.RemoteDisconnected('private reply'), RuntimeFailure('private state')):
            with self.subTest(error=type(error).__name__):
                handler=object.__new__(session_server.Handler)
                handler.path='/revoke';handler.headers=Message()
                handler.identity=Mock(return_value='evidence-operator')
                handler.body=Mock(return_value={'family':'f'*32})
                handler.server=SimpleNamespace(origin='https://fixture.invalid',
                    registry=SimpleNamespace(revoke=Mock(side_effect=error)))
                handler.respond=Mock();output=io.StringIO()
                with redirect_stdout(output):handler.handle_call(True)
                handler.respond.assert_called_once_with(503,{'registry':'unknown','credential_closure':'unverified'})
                handler.server.registry.revoke.assert_called_once_with(family='f'*32)
                self.assertEqual(json.loads(output.getvalue())['type'],type(error).__name__)
                self.assertNotIn('private',output.getvalue())


if __name__=='__main__':unittest.main()
