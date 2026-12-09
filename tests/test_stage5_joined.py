"""Stage 5.1 identity, receipt and ambiguity regressions."""

import base64
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chakravyuh.evidence import canonical, digest
from chakravyuh.twenty_task_proof import inspect_response
from tools import qualify_stage5_joined as qualification
from tools.stage5_customer_evidence import bind_trigger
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

    def test_non_delegated_trigger_uses_the_verified_root_execution(self):
        root = dict(root_task='root-a', task='root-a', agent='owner-agent', execution='root-run', delegated=False)
        child = dict(root, task='child-b', agent='other-agent', execution='child-run', delegated=True)
        packet = {'synthetic': 'separate-fresh-request'}
        investigation = dict(investigation=child, linked_reads={'root-a': root})
        bind_trigger(investigation, {'context': dict(root, request=digest(packet))}, packet)
        for other in (child, dict(root, execution='other-run'), dict(root, root_task='unrelated-task')):
            with self.subTest(context=other), self.assertRaises(ValueError):
                bind_trigger(investigation, {'context': dict(other, request=digest(packet))}, packet)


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


class QualificationCleanupTests(unittest.TestCase):
    def test_owned_teardown_handles_startup_clock_and_evidence_failures(self):
        base = qualification.runtime.ROOT / '.local'
        base.mkdir(mode=0o700, exist_ok=True)
        for failed_receipt in ('model-calls.json', 'result.json', 'agent-startup'):
            with self.subTest(failed_receipt=failed_receipt), ExitStack() as stack:
                output = Path(stack.enter_context(TemporaryDirectory(dir=base)))
                output.rmdir()
                args = SimpleNamespace(output=output, upstream=Mock(read_bytes=lambda: b'recipe'),
                                       clock_preflight=Mock(), packages=Mock())
                early = failed_receipt == 'agent-startup'
                manifest = ({'project': 'owned-twenty', 'deployment_id': 'twenty-fixture'} if early
                            else {'project': 'owned-agent', 'state_dir': str(output / 'state')})
                attempt = Mock(value={'fixture': manifest})
                native = Mock(state=output / 'agent', overlay={'services': {'authorizer': {}}})
                ingress = Mock(instance='owned-ingress')
                ingress.close.return_value = ([], {'owned-ingress': {'containers': [], 'networks': [], 'volumes': []}})
                clock = Mock()
                if failed_receipt == 'model-calls.json':
                    clock.close.side_effect = OSError('injected clock close failure')
                retire = Mock(return_value={'workload': [], 'network': [], 'storage': []})
                actual_write = qualification.write

                def prepare(prepared, *_):
                    (prepared / 'fixture').mkdir(parents=True)
                    actual_write(prepared / 'fixture' / 'deployment.json', {})
                    actual_write(prepared / 'fixture' / 'enrollment.json', {})

                def write(path, value):
                    if path.name == failed_receipt:
                        raise OSError('injected evidence write failure')
                    actual_write(path, value)

                stack.enter_context(patch.object(qualification.runtime, 'run', return_value=''))
                cleanup = stack.enter_context(patch.object(qualification.demo_native, 'cleanup'))
                stack.enter_context(patch.object(qualification.demo_native, 'owned_ids', return_value=[]))
                native_factory = Mock(return_value=native)
                if early:
                    native_factory.side_effect = ValueError('agent fixture not registered')
                stack.enter_context(patch.multiple(
                    qualification, preflight=Mock(return_value='clock-pin'), attempt_for=Mock(return_value=attempt),
                    DeadlineEpoch=Mock(return_value=clock), LocalModel=Mock(return_value=SimpleNamespace(calls=[])),
                    prepare=prepare, inspected_origin=Mock(return_value={}),
                    records_for=Mock(return_value={'customer_a': {'company': 'record'}}), Native=native_factory,
                    JoinedTwenty=Mock(return_value=ingress), run_investigation=Mock(return_value={}),
                    retire=retire, write=write))
                result = qualification.qualify(args)
                self.assertEqual(result['status'], 'INCOMPLETE')
                if failed_receipt == 'model-calls.json':
                    self.assertIn('clock-close:OSError', result['cleanup_errors'])
                if early:
                    self.assertEqual(result['cleanup_errors'], [])
                    ingress.close.assert_not_called()
                    native.export.assert_not_called()
                    cleanup.assert_not_called()
                else:
                    kind = 'model' if failed_receipt == 'model-calls.json' else 'result'
                    self.assertIn(f'{kind}-evidence:OSError', result['cleanup_errors'])
                    ingress.close.assert_called_once_with()
                    native.export.assert_called_once_with()
                    cleanup.assert_called_once_with(manifest)
                retire.assert_called_once_with({})
                self.assertEqual(attempt.finish.call_args.args, ('FAIL',))
