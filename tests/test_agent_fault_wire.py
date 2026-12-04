"""Closed outage-wire parser and additive native schema faults; no native run."""
import copy
from email.utils import formatdate
import unittest

from chakravyuh.evidence import canonical
from chakravyuh import agent_response
from chakravyuh.response_broker import BrokerDenied
from tests import test_agent_response as response_fixture
from tools.agent_fault_lab import wire,EXPECTED


def raw(body=None,correlation=None,extra=()):
    body=canonical(dict(error='authorization unknown',evidence_correlation_id=correlation)) if body is None else body
    headers=[('Content-Length',str(len(body))),('Content-Type','application/json'),('Cache-Control','no-store'),
        ('Server','envoy'),('Date',formatdate(usegmt=True)),('Connection','close')]
    if correlation is not None:headers.append(('X-Chakra-Correlation',correlation))
    headers.extend(extra)
    return ('HTTP/1.1 503 Service Unavailable\r\n'+''.join(k+': '+v+'\r\n' for k,v in headers)+'\r\n').encode()+body


class OutageWireTests(unittest.TestCase):
    def test_observed_json_or_empty_503_stays_unavailable_not_a_policy_denial(self):
        for payload in [raw(),raw(correlation='1'*32),raw(body=b'')]:
            result=wire(payload,'customer_a',{},'2'*64)
            self.assertEqual((503,0,None),(result['status'],result['protected_bytes'],result['record']))

    def test_protected_body_and_unapproved_header_or_trailing_bytes_are_refused(self):
        for payload in [raw(body=b'PRIVATE_RECORD_CANARY'),raw(extra=[('X-Secret','PRIVATE_RECORD_CANARY')]),
                        raw()+b'PRIVATE_RECORD_CANARY',raw(extra=[('X-Envoy-Upstream-Service-Time','PRIVATE_RECORD_CANARY')]),
                        raw(extra=[('Transfer-Encoding','chunked')])]:
            with self.subTest(payload_sha=__import__('hashlib').sha256(payload).hexdigest()),self.assertRaises(ValueError):
                wire(payload,'customer_a',{},'2'*64)

    def test_duplicate_headers_and_invalid_correlation_are_refused(self):
        for payload in [raw(correlation='1'*32,extra=[('X-Chakra-Correlation','2'*32)]),raw(correlation='not-a-native-id')]:
            with self.assertRaises(ValueError):wire(payload,'customer_a',{},'2'*64)

    def test_frozen_fault_denominator_includes_actual_wider_role_business_control(self):
        self.assertEqual(len(EXPECTED),20);self.assertEqual(EXPECTED['F00'],200)
        self.assertEqual([sum(v==status for v in EXPECTED.values()) for status in [200,403,503]],[12,1,7])

    def test_v2_task_incident_reaches_existing_broker_and_bad_duration_cannot_ingest(self):
        fixture=response_fixture.AgentResponseTests();fixture.setUp();self.addCleanup(fixture.tearDown)
        event=dict(fixture.event,schema='agent-task-decision-v2',decision_ns=12345)
        accepted=fixture.broker.ingest(fixture.native(event));self.assertEqual(len(accepted),64)
        for invalid in [-1,True,60_000_000_001]:
            with self.subTest(invalid=invalid),self.assertRaises(BrokerDenied):
                fixture.broker.ingest(fixture.native(dict(event,decision_ns=invalid)))
        old=fixture.broker.ingest(fixture.packet);self.assertEqual(len(old),64)


if __name__=='__main__':unittest.main()
