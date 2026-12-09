"""Stage 5.1 identity, receipt and ambiguity regressions."""

import base64
import unittest

from chakravyuh.evidence import canonical, digest
from chakravyuh.twenty_task_proof import inspect_response
from tools.stage5_joined_evidence import correlate, verify_crm


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.operation = dict(owner='owner-a', operation='request-1', agent_deployment='agent-site',
                              twenty_deployment='crm-site', root_task='root-a', company='company-a', action='read')
        self.agent = dict(self.operation, decision='agent-decision', wire='agent-wire')
        self.software = dict(self.operation, decision='crm-decision', wire='crm-wire', observer='bridge-observation')

    def test_exact_operation_is_linked_to_both_source_receipts(self):
        result = correlate(self.agent, self.software, owner='owner-a')
        self.assertEqual(result, dict(state='LINKED', agent_decision='agent-decision', agent_wire='agent-wire',
                                     twenty_decision='crm-decision', twenty_wire='crm-wire',
                                     observer='bridge-observation', company='company-a'))

    def test_same_company_and_root_task_do_not_join_different_operations(self):
        other = dict(self.software, operation='request-2')
        self.assertEqual(correlate(self.agent, other, owner='owner-a')['state'], 'UNRELATED')

    def test_missing_and_conflicting_sources_do_not_export_an_effect(self):
        cases = [(None, self.software), (self.agent, None)]
        cases.extend((self.agent, dict(self.software, **{field: 'different'})) for field in
                     ('agent_deployment', 'twenty_deployment', 'root_task', 'company', 'action'))
        for agent, software in cases:
            with self.subTest(software=software):
                self.assertEqual(set(correlate(agent, software, owner='owner-a')), {'state', 'reason'})
                self.assertEqual(correlate(agent, software, owner='owner-a')['state'], 'UNKNOWN')

    def test_cross_owner_refusal_precedes_scope_and_missing_source_checks(self):
        with self.assertRaises(PermissionError):
            correlate(self.agent, dict(self.software, owner='owner-b'), owner='owner-a')
        with self.assertRaises(PermissionError):
            correlate(None, self.software, owner='owner-b')


class TwentyReceiptTests(unittest.TestCase):
    def test_capture_requires_matching_company_ingress_decision_and_wire(self):
        company = {'id': '70f60d42-b8b3-4484-94cd-11ae567a5305', 'name': 'Synthetic Company'}
        correlation = 'a' * 32
        body = canonical({'data': {'company': company}})
        headers = (f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n'
                   f'X-Chakra-Correlation: {correlation}\r\n\r\n').encode()
        raw = {'http': base64.b64encode(headers + body).decode()}
        record = dict(company=company['id'], record_sha256=digest(company), credential='credential-a',
                      workload='workload-a', root_task='root-a', expires_ns=104)
        enrollment = dict(records={'customer_a': record}, twenty_deployment='site', workspace='workspace',
                          incident='incident', twenty_revision='policy')
        observed = dict(resource='customer_a', start_ns=101, end_ns=103,
                        wire=inspect_response(raw, record['company'], record['record_sha256']))
        decision = dict(schema='twenty-task-decision-v1', event_id=correlation, recorded_ns=102,
                        deployment='site', workspace='workspace', incident='incident', revision='policy',
                        resource=company['id'], action='read', credential='credential-a',
                        presented_workload='workload-a', enrolled_workload='workload-a', task='root-a',
                        verdict='allowed')
        verify_crm(enrollment, raw, observed, decision)
        for field, value in (('event_id', 'b' * 32), ('task', 'root-b'), ('recorded_ns', 104),
                             ('deployment', 'other-site'), ('credential', 'other-key'), ('verdict', 'outside_task')):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_crm(enrollment, raw, observed, dict(decision, **{field: value}))
        with self.assertRaises(ValueError):
            verify_crm(enrollment, raw, dict(observed, wire=dict(observed['wire'], record='other')), decision)
