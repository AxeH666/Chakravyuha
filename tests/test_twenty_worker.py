"""Focused regressions for the Twenty worker qualification."""
import unittest
from unittest.mock import Mock, patch

from tools import qualify_twenty_worker as worker
from tools.qualify_twenty_principals import NativeRefusal

UUID = '00000000-0000-4000-8000-000000000001'


class GraphqlTests(unittest.TestCase):
    def call(self, body, *, expect_denied=False, allow_scalar=False):
        lab = Mock()
        lab.request.return_value = 200, body, b'', 1.0
        return worker.graphql(lab, 'op', 'query', {}, 'session',
                              expect_denied=expect_denied, allow_scalar=allow_scalar)

    def test_success_accepts_objects_lists_and_an_allowed_scalar(self):
        self.assertEqual(self.call({'data': {'op': {'id': UUID}}}), {'id': UUID})
        self.assertEqual(self.call({'data': {'op': [{'id': UUID}]}}), [{'id': UUID}])
        self.assertIs(self.call({'data': {'op': True}}, allow_scalar=True), True)

    def test_denial_accepts_only_an_authorization_code_with_no_data(self):
        self.assertIsNone(self.call({'errors': [
            {'extensions': {'code': 'FORBIDDEN'}}], 'data': {'op': None}}, expect_denied=True))
        for body in (
            {'errors': [{'extensions': {'code': 'GRAPHQL_VALIDATION_FAILED'}}],
             'data': {'op': None}},
            {'errors': [{'extensions': {'code': 'FORBIDDEN'}}],
             'data': {'op': {'id': UUID}}},
            {'data': {'op': None}},
        ):
            with self.subTest(body=body):
                with self.assertRaises(NativeRefusal):
                    self.call(body, expect_denied=True)


class RunStateTests(unittest.TestCase):
    def test_terminal_observation_retains_one_bounded_summary(self):
        lab = Mock()
        rows = [
            {'status': 'ENQUEUED', 'enqueuedAt': '2026-11-26T09:00:00Z',
             'startedAt': None, 'endedAt': None},
            {'status': 'COMPLETED', 'enqueuedAt': '2026-11-26T09:00:00Z',
             'startedAt': '2026-11-26T09:00:01Z', 'endedAt': '2026-11-26T09:00:02Z'},
        ]
        with patch.object(worker, 'run_state', side_effect=rows), \
                patch.object(worker.time, 'sleep'):
            row, observed = worker.wait_terminal(lab, 'owner', 'run', timeout=5)
        self.assertEqual(row['status'], 'COMPLETED')
        self.assertEqual(worker.statuses(observed), ['ENQUEUED', 'COMPLETED'])
        self.assertTrue(lab.step.call_args.kwargs['check'])
        self.assertEqual(lab.step.call_args.kwargs['polls'], 2)

    def test_timeout_is_a_failed_observation(self):
        lab = Mock()
        row = {'status': 'ENQUEUED', 'enqueuedAt': '2026-11-26T09:00:00Z',
               'startedAt': None, 'endedAt': None}
        with patch.object(worker, 'run_state', return_value=row), \
                patch.object(worker.time, 'sleep'):
            with self.assertRaises(NativeRefusal):
                worker.wait_terminal(lab, 'owner', 'run', timeout=0.01)
        self.assertFalse(lab.step.call_args.kwargs['check'])

    def test_effect_requires_the_exact_workflow_attribution(self):
        name = 'worker-effect'
        state = {'flow': {
            'trigger': {'type': 'MANUAL'},
            'steps': [{'id': 'step', 'type': 'CREATE_RECORD', 'settings': {
                'input': {'objectName': 'company', 'objectRecord': {'name': name}}}}],
        }, 'stepInfos': {'step': {'status': 'SUCCESS', 'result': {
            'id': UUID, 'name': name,
            'createdBy': {'source': 'MANUAL', 'context': {'workflowId': UUID}}}}}}
        workflow = {'id': UUID}
        self.assertEqual(worker.effect({'state': state}, workflow, 'step', name),
                         {'id': UUID, 'name': name})
        state['stepInfos']['step']['result']['createdBy']['context']['workflowId'] = 'other'
        with self.assertRaises(NativeRefusal):
            worker.effect({'state': state}, workflow, 'step', name)


class BindingTests(unittest.TestCase):
    def test_restart_time_is_ignored_but_identity_is_not(self):
        before = [{'id': 'a', 'image': 'i', 'service': 'worker', 'started_at': 'first'}]
        after = [{'id': 'a', 'image': 'i', 'service': 'worker', 'started_at': 'second'}]
        self.assertEqual(worker.stable(before), worker.stable(after))
        after[0]['id'] = 'b'
        self.assertNotEqual(worker.stable(before), worker.stable(after))


class RoleTests(unittest.TestCase):
    def test_original_role_restores_when_the_scoped_body_fails(self):
        enrolled = {'member_id': 'member', 'roles': [{'id': 'original'}]}
        lab = Mock()
        assign = patch.object(worker, 'assignment').start()
        patch.object(worker, 'check_member').start()
        self.addCleanup(patch.stopall)
        with self.assertRaises(RuntimeError):
            with worker.restricted_role(lab, 'owner', 'session', enrolled, 'limited'):
                raise RuntimeError('scoped failure')
        self.assertEqual([call.args[3] for call in assign.call_args_list],
                         ['limited', 'original'])


if __name__ == '__main__':
    unittest.main()