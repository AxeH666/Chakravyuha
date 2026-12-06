"""Verify the signed broker and separated customer API roles off-device."""

from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import http.client
import json
from pathlib import Path
import secrets
import ssl
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical
from chakravyuh.operator_api import Account, Incident, OperatorAPI
from runtime.transport import TLSServer
from tests.test_agent_recovery import AgentRecoveryTests as RecoveryFixture
from tests.test_agent_response import AgentResponseTests as ResponseFixture


class CustomerControlTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local')))
        self.pki = browser_pki(self.directory)
        self.incident_id = 'a' * 32
        self.key = Ed25519PrivateKey.generate()
        self.context = ssl.create_default_context(cafile=str(self.pki / 'ca.crt'))
        self.roles = {
            'customer-a': 'requester', 'customer-b': 'requester', 'approver': 'approver',
            'recovery': 'recovery', 'viewer': 'viewer', 'operator': 'operator',
        }
        self.tokens = {name: secrets.token_hex(32) for name in self.roles}

    @contextmanager
    def service(self, broker, request, workflow):
        incident = Incident(self.incident_id, lambda: {}, broker=broker,
                            requests=frozenset({request['request_id']}), customer_workflow=workflow)
        accounts = [Account(name, sha256(self.tokens[name].encode()).hexdigest(), role,
                            frozenset({self.incident_id}), time.time_ns() + 60_000_000_000)
                    for name, role in self.roles.items()]
        service = OperatorAPI(self.directory, accounts=accounts, incidents=[incident],
            audit_key=self.key, certificate=self.pki / 'server.crt', private_key=self.pki / 'server.key')
        service.start()

        def submit(actor, operation, *, operation_id=None, **fields):
            headers = {'Authorization': 'Bearer ' + self.tokens[actor], 'Content-Type': 'application/json',
                       'X-Chakra-Request': '1'}
            raw = canonical(dict(operation_id=operation_id or secrets.token_hex(16),
                                 request_id=request['request_id'], **fields))
            connection = http.client.HTTPSConnection('localhost', service.port, timeout=3, context=self.context)
            try:
                connection.request('POST', f'/api/incidents/{self.incident_id}/{operation}', body=raw, headers=headers)
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()

        try:
            yield submit
        finally:
            service.close()

    def response(self):
        fixture = ResponseFixture()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        return fixture

    def test_response_requires_request_owner_and_signed_separate_approval(self):
        fixture = self.response()
        request = fixture.propose()
        signature = fixture.approval(request)
        with self.service(fixture.broker, request, 'response') as submit:
            self.assertEqual(submit('approver', 'approve', approval=signature)[0], 403)
            self.assertEqual(submit('operator', 'execute')[0], 403)
            self.assertEqual(submit('recovery', 'request')[0], 403)
            operation = 'b' * 32
            original = submit('customer-a', 'request', operation_id=operation)
            self.assertEqual(original, (200, {'state': 'requested', 'request_id': request['request_id']}))
            self.assertEqual(original, submit('customer-a', 'request', operation_id=operation))
            self.assertEqual(submit('customer-b', 'request')[0], 409)
            self.assertEqual(submit('customer-a', 'approve', approval=signature)[0], 403)
            self.assertEqual(submit('customer-a', 'execute')[0], 403)
            expired = fixture.approval(request, expires_ns=time.time_ns()-1)
            self.assertEqual(submit('approver', 'approve', approval=expired)[1]['state'], 'denied')
            self.assertEqual(fixture.registry.dispatches, 0)
        self.roles['customer-a'] = 'approver'
        with self.service(fixture.broker, request, 'response') as submit:
            self.assertEqual(submit('customer-a', 'approve', approval=signature)[0], 403)
            self.assertEqual(submit('approver', 'approve', approval=signature)[1]['state'], 'approved')
        self.roles['customer-a'] = 'requester'
        with self.service(fixture.broker, request, 'response') as submit:
            self.assertEqual(submit('customer-b', 'execute')[0], 403)
            self.assertEqual(submit('approver', 'execute')[0], 403)
            self.assertEqual(submit('customer-a', 'execute')[1]['state'], 'verified')
            self.assertEqual(fixture.registry.dispatches, 1)

    def test_broker_unavailable_produces_unknown_and_no_facade_retry(self):
        fixture = self.response()
        request = fixture.propose()
        with self.service(fixture.broker, request, 'response') as submit:
            self.assertEqual(submit('customer-a', 'request')[1]['state'], 'requested')
            self.assertEqual(submit('approver', 'approve', approval=fixture.approval(request))[1]['state'], 'approved')
            operation = 'c' * 32
            with patch.object(fixture.broker, 'execute', side_effect=OSError()) as unavailable:
                first = submit('customer-a', 'execute', operation_id=operation)
                self.assertEqual(first[1]['state'], 'unknown')
                self.assertEqual(submit('customer-a', 'execute', operation_id=operation), first)
                unavailable.assert_called_once()
            self.assertEqual(fixture.registry.dispatches, 0)

    def test_failed_customer_approval_record_cannot_unblock_dispatch(self):
        fixture = self.response()
        request = fixture.propose()
        audit = OperatorAPI._audit

        def record(service, actor, incident, operation, state, reference):
            if operation == 'approve' and state == 'returned':
                raise OSError('test audit failure after native broker approval')
            audit(service, actor, incident, operation, state, reference)

        with self.service(fixture.broker, request, 'response') as submit:
            self.assertEqual(submit('customer-a', 'request')[1]['state'], 'requested')
            with patch.object(OperatorAPI, '_audit', record):
                status, body = submit('approver', 'approve', approval=fixture.approval(request))
            self.assertEqual((status, body['state']), (503, 'unknown'))
            self.assertEqual(fixture.broker.get(request['request_id'])['state'], 'approved')
            self.assertEqual(submit('customer-a', 'execute')[0], 403)
            status, reconciliation = submit('customer-a', 'reconcile')
            self.assertEqual((status, reconciliation['state'], reconciliation['broker_state']),
                             (200, 'unknown', 'approved'))
            self.assertNotIn('observed_at_ns', reconciliation)
            self.assertEqual(fixture.registry.dispatches, 0)
        with self.assertRaisesRegex(ValueError, 'registered as legacy'):
            with self.service(fixture.broker, request, None):
                self.fail('legacy registration discarded the customer workflow')
        self.incident_id = 'd' * 32
        with self.assertRaisesRegex(ValueError, 'registered as legacy'):
            with self.service(fixture.broker, request, None):
                self.fail('legacy alias discarded the broker workflow binding')

    def test_authorized_customer_posts_get_the_bounded_native_window(self):
        fixture = self.response()
        request = fixture.propose()
        with self.service(fixture.broker, request, 'response') as submit:
            with patch.object(TLSServer, 'extend_export', autospec=True,
                              side_effect=TLSServer.extend_export) as extend:
                self.assertEqual(submit('viewer', 'execute')[0], 403)
                extend.assert_not_called()
                self.assertEqual(submit('customer-a', 'request')[1]['state'], 'requested')
                extend.assert_called_once()

    def test_recovery_has_distinct_request_role_and_requires_signed_approval(self):
        fixture = RecoveryFixture()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        request = fixture.propose()
        signature = fixture.approval(request)
        with self.service(fixture.broker, request, 'recovery') as submit:
            self.assertEqual(submit('customer-a', 'request')[0], 403)
            self.assertEqual(submit('recovery', 'request')[1]['state'], 'requested')
            self.assertEqual(submit('recovery', 'approve', approval=signature)[0], 403)
            self.assertEqual(submit('recovery', 'execute')[0], 403)
            self.assertEqual(submit('approver', 'approve', approval=signature)[1]['state'], 'approved')
            self.assertEqual(submit('customer-a', 'execute')[0], 403)
            self.assertEqual(submit('recovery', 'execute')[1]['result']['outcome'], 'AGENT_TASK_AUTHORITY_RECOVERED')
            self.assertEqual(fixture.transport.calls, 1)

    def test_generic_broker_cannot_be_registered_as_recovery(self):
        fixture = self.response()
        with self.assertRaisesRegex(ValueError, 'customer workflow registration'):
            with self.service(fixture.broker, fixture.propose(), 'recovery'):
                self.fail('route accepted a response broker as recovery')

    def test_existing_legacy_reader_cannot_dispatch_after_workflow_pin(self):
        fixture = self.response()
        request = fixture.propose()
        with self.service(fixture.broker, request, None) as legacy:
            with self.service(fixture.broker, request, 'response') as submit:
                self.assertEqual(submit('customer-a', 'request')[1]['state'], 'requested')
                self.assertEqual(legacy('operator', 'approve', approval=fixture.approval(request))[0], 403)
                self.assertEqual(fixture.registry.dispatches, 0)

    def test_customer_admission_cannot_overlap_reserved_legacy_mutation(self):
        fixture = self.response()
        request = fixture.propose()
        started, release = Event(), Event()
        approve = fixture.broker.approve

        def pause(*args):
            started.set()
            if not release.wait(timeout=5):
                raise TimeoutError('legacy test wait expired')
            return approve(*args)

        with ThreadPoolExecutor(1) as pool, self.service(fixture.broker, request, None) as legacy:
            with patch.object(fixture.broker, 'approve', side_effect=pause):
                pending = pool.submit(legacy, 'operator', 'approve', approval=fixture.approval(request))
                try:
                    self.assertTrue(started.wait(timeout=3))
                    with self.assertRaisesRegex(ValueError, 'legacy mutation requires completion'):
                        with self.service(fixture.broker, request, 'response'):
                            self.fail('legacy reservation allowed a parallel customer workflow')
                finally:
                    release.set()
                self.assertEqual(pending.result(timeout=5)[1]['state'], 'approved')
            with self.service(fixture.broker, request, 'response') as submit:
                self.assertEqual(submit('customer-a', 'request')[1]['state'], 'denied')
            self.assertEqual(fixture.registry.dispatches, 0)

    def test_unresolved_legacy_result_blocks_customer_transition(self):
        fixture = self.response()
        request = fixture.propose()
        with self.service(fixture.broker, request, None) as legacy:
            with patch.object(fixture.broker, 'approve', side_effect=OSError()):
                outcome = legacy('operator', 'approve', approval=fixture.approval(request))
            self.assertEqual(outcome[1]['state'], 'unknown')
        with self.assertRaisesRegex(ValueError, 'legacy mutation requires completion'):
            with self.service(fixture.broker, request, 'response'):
                self.fail('unresolved legacy work was allowed to transition')

    def test_unverified_dispatched_effect_blocks_customer_transition(self):
        fixture = self.response()
        request = fixture.propose()
        with self.service(fixture.broker, request, None) as legacy:
            self.assertEqual(legacy('operator', 'approve', approval=fixture.approval(request))[1]['state'], 'approved')
            with patch.object(fixture.broker, 'verify_effect', side_effect=OSError()):
                status, result = legacy('operator', 'execute')
            self.assertEqual((status, result['state']), (200, 'executed'))
            self.assertEqual(fixture.registry.dispatches, 1)
        with self.assertRaisesRegex(ValueError, 'legacy mutation requires completion'):
            with self.service(fixture.broker, request, 'response'):
                self.fail('unverified dispatched work was allowed to transition')
