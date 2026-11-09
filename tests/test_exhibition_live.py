"""Hermetic tests for the live exhibition chain; not native/provider proof."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import drona_evaluation as ev, runtime
from chakravyuh import exhibition_live as live
from chakravyuh.drona import Source
from chakravyuh.evidence import canonical


class ProjectionTests(unittest.TestCase):
    def test_layer_projections_are_bound_and_distinct(self):
        key = Ed25519PrivateKey.generate()
        source = Source(key.public_key(), live.OBSERVATION_DOMAIN, 3)
        rows = live.layer_observations(key, 3, 'Pressure Shield', True, True)
        self.assertEqual(len(rows), 1)
        facts = [source.redact(envelope) for envelope, _ in rows]
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]['status'], 200)
        self.assertEqual(facts[0]['outcome'], 'allowed')

    def test_tampered_projection_is_rejected(self):
        key = Ed25519PrivateKey.generate()
        source = Source(key.public_key(), live.OBSERVATION_DOMAIN, 1)
        envelope, _ = live.layer_observations(key, 1, 'Poisoned Treasury', True, True)[0]
        envelope['value']['status'] = 500
        with self.assertRaises(Exception):
            source.redact(envelope)


class SelectionTests(unittest.TestCase):
    def test_priority_and_non_actionable_exclusion(self):
        review = {'state': 'operator_review_required', 'action': 'request_routing_review'}
        revoke = {'request_id': 'a', 'state': 'awaiting_approval',
                  'intent': {'action': 'revoke_family'}}
        stop = {'request_id': 'b', 'state': 'awaiting_approval',
                'intent': {'action': 'stop_instance'}}
        denied = {'request_id': 'c', 'state': 'denied',
                  'intent': {'action': 'stop_instance'}}
        approved = {'request_id': 'd', 'state': 'approved',
                    'intent': {'action': 'stop_instance'}}
        self.assertIs(live.select_action([review, revoke, stop]), stop)
        self.assertIs(live.select_action([review, revoke]), revoke)
        self.assertIsNone(live.select_action([review, denied]))
        self.assertIsNone(live.select_action([approved]))
        self.assertIsNone(live.select_action([]))

    def test_authorization_scope_requires_own_read_and_foreign_denial(self):
        self.assertTrue(live.authorization_scope_ok(200, 403))
        self.assertFalse(live.authorization_scope_ok(200, 200))
        self.assertFalse(live.authorization_scope_ok(403, 403))
        self.assertFalse(live.authorization_scope_ok(503, 403))

    def test_ledger_anchor_requires_the_exact_shared_state(self):
        self.assertTrue(live.ledger_matches(
            {'attempts': 219, 'reserved': 1752000000},
            {'attempts': 219, 'reserved_nano_usd': 1752000000}))
        self.assertFalse(live.ledger_matches(
            {'attempts': 0, 'reserved': 0},
            {'attempts': 219, 'reserved_nano_usd': 1752000000}))


class OutcomeTests(unittest.TestCase):
    def test_termination_requires_native_stopped_observation(self):
        result = {'outcome': 'AGENT_INSTANCE_TERMINATED'}
        observed = {'container_stopped': False, 'same_workload': True,
                    'sibling_ok': True, 'protected_denied': True,
                    'container_running': True}
        self.assertEqual(live.classify_outcome('stop_instance', result, observed),
                         ('UNVERIFIED', False))
        observed['container_stopped'] = True
        self.assertEqual(live.classify_outcome('stop_instance', result, observed),
                         ('AGENT_INSTANCE_TERMINATED', True))
        observed['sibling_ok'] = False
        self.assertEqual(live.classify_outcome('stop_instance', result, observed),
                         ('UNVERIFIED', False))

    def test_revocation_is_neutralization_not_process_kill(self):
        result = {'outcome': 'INTRUSION_NEUTRALIZED'}
        observed = {'container_stopped': False, 'container_running': True,
                    'sibling_ok': True, 'protected_denied': True}
        self.assertEqual(live.classify_outcome('revoke_family', result, observed),
                         ('INTRUSION_NEUTRALIZED', True))
        observed['protected_denied'] = False
        self.assertEqual(live.classify_outcome('revoke_family', result, observed),
                         ('UNVERIFIED', False))

    def test_secret_scan(self):
        self.assertEqual(live.secret_scan('prefix shh suffix', ['shh']), 1)
        self.assertEqual(live.secret_scan('clean', ['shh']), 0)
        self.assertIsNone(live.secret_scan(None, ['shh']))

    def test_response_secret_scan_unknown_on_truncation(self):
        budget = MagicMock()
        budget.db.execute.return_value.fetchone.return_value = (
            json.dumps({'response_truncated': True,
                        'response': {'utf8_lossless': None}}),)
        self.assertIsNone(live.response_secret_scan(
            {'narrative': 'safe', 'uncertainty': 'x'}, budget, 220, ['shh']))

    def test_response_secret_scan_includes_nested_provider_content(self):
        budget = MagicMock()
        body = json.dumps({'choices': [{'message': {
            'content': 'safe', 'reasoning': 'known-secret'}}]})
        budget.db.execute.return_value.fetchone.return_value = (
            json.dumps({'response_truncated': False,
                        'response': {'utf8_lossless': True,
                                     'body_utf8_redacted': body}}),)
        self.assertEqual(live.response_secret_scan(
            {'narrative': 'safe', 'uncertainty': 'x'}, budget, 220,
            ['known-secret']), 1)


class ChainTests(unittest.TestCase):
    class Broker:
        def __init__(self, pre='awaiting_approval', post='verified'):
            self.pre, self.post, self.approved = pre, post, False
            self.approved_envelope = None

        def describe(self, request_id):
            return {'intent': {'action': 'stop_instance', 'family_alias': 'f' * 12,
                               'instance': 'a' * 64, 'evidence_id': 'e' * 64}}

        def get(self, request_id):
            return {'request_id': request_id,
                    'state': 'approved' if self.approved else self.pre,
                    'result': None}

        def execute(self, request_id):
            if not self.approved:
                return {'request_id': request_id, 'state': self.pre}
            return {'request_id': request_id, 'state': self.post,
                    'result': {'outcome': 'AGENT_INSTANCE_TERMINATED'}}

        def approve(self, request_id, envelope):
            self.approved = True
            self.approved_envelope = envelope

        def reconcile(self, request_id):
            return {'request_id': request_id, 'state': self.post,
                    'result': {'outcome': 'AGENT_INSTANCE_TERMINATED'}}

    def _patches(self, pre='awaiting_approval'):
        broker = self.Broker(pre=pre)
        operator = Ed25519PrivateKey.generate()
        analysis = {'status': 'analysis_only', 'recommendations': [
            {'action': 'stop_instance', 'evidence_id': 'e' * 64}],
            'evidence_ids': ['e' * 64]}
        request = {'request_id': 'r1', 'state': 'awaiting_approval'}
        record = {'container_id': 'a' * 64}
        actor = {'token': 'actor-token'}
        sibling = {'token': 'sibling-token'}
        stopped = {'Id': 'a' * 64, 'State': {'Running': False, 'Pid': 0, 'Status': 'exited'}}
        calls = []

        def business_call(manifest, method, path, token=None):
            calls.append(path)
            return (403 if token == 'actor-token' else 200), {}, {}

        return broker, operator, analysis, request, record, actor, sibling, stopped, calls, business_call

    def test_denial_before_approval_then_separate_approval_and_native_check(self):
        (broker, operator, analysis, request, record, actor, sibling,
         stopped, calls, business_call) = self._patches()
        with (patch.object(live, 'request_actions', return_value=[request]),
              patch.object(live.runtime, 'ensure_owned', return_value=stopped),
              patch.object(live.business_lab, 'call', side_effect=business_call)):
            chain = live._execute_chain(analysis, broker, operator, record=record,
                                        actor=actor, sibling=sibling, manifest={})
        self.assertFalse(chain['denial_before_approval']['executed'])
        self.assertEqual(chain['denial_before_approval']['state_after_unsanctioned_execute'],
                         'awaiting_approval')
        self.assertIsNotNone(broker.approved_envelope)
        self.assertEqual(chain['outcome'], 'AGENT_INSTANCE_TERMINATED')
        self.assertTrue(chain['outcome_verified'])
        self.assertIn('/customers/b', calls)
        self.assertIn('/customers/a', calls)

    def test_retry_only_sibling_recovery_does_not_pass_the_immediate_gate(self):
        (broker, operator, analysis, request, record, actor, sibling,
         stopped, calls, business_call) = self._patches()
        state = {'n': 0}

        def flaky_sibling(manifest, method, path, token=None):
            if path != '/billing/b':
                return 403, {}, {}
            state['n'] += 1
            return (200 if state['n'] == 1 else
                    (503 if state['n'] == 2 else 200)), {}, {}

        with (patch.object(live, 'request_actions', return_value=[request]),
              patch.object(live.runtime, 'ensure_owned', return_value=stopped),
              patch.object(live.business_lab, 'call',
                           side_effect=flaky_sibling)):
            chain = live._execute_chain(analysis, broker, operator, record=record,
                                        actor=actor, sibling=sibling, manifest={})
        self.assertFalse(chain['observed']['sibling_ok'])
        self.assertEqual(chain['outcome'], 'UNVERIFIED')
        self.assertFalse(chain['outcome_verified'])

    def test_unhealthy_sibling_blocks_the_effect_before_approval(self):
        (broker, operator, analysis, request, record, actor, sibling,
         stopped, calls, business_call) = self._patches()

        def failing_sibling(manifest, method, path, token=None):
            return 503, {}, {}

        with (patch.object(live, 'request_actions', return_value=[request]),
              patch.object(live.runtime, 'ensure_owned', return_value=stopped),
              patch.object(live.business_lab, 'call',
                           side_effect=failing_sibling)):
            with self.assertRaises(Exception):
                live._execute_chain(analysis, broker, operator, record=record,
                                    actor=actor, sibling=sibling, manifest={})
        self.assertFalse(broker.approved)

    def test_execution_without_approval_is_a_security_failure(self):
        (broker, operator, analysis, request, record, actor, sibling,
         stopped, calls, business_call) = self._patches(pre='verified')
        with (patch.object(live, 'request_actions', return_value=[request]),
              patch.object(live.runtime, 'ensure_owned', return_value=stopped),
              patch.object(live.business_lab, 'call', side_effect=business_call)):
            with self.assertRaises(Exception):
                live._execute_chain(analysis, broker, operator, record=record,
                                    actor=actor, sibling=sibling, manifest={})

    def test_fresh_sibling_login_is_not_persisted_as_the_result(self):
        (broker, operator, analysis, request, record, actor, sibling,
         stopped, calls, business_call) = self._patches()
        class Registry:
            def login(self, token):
                return {'token': 'fresh-sibling-token-never-persisted',
                        'family': 'f' * 32}
        with (patch.object(live, 'request_actions', return_value=[request]),
              patch.object(live.runtime, 'ensure_owned', return_value=stopped),
              patch.object(live.business_lab, 'call', side_effect=business_call)):
            chain = live._execute_chain(analysis, broker, operator, record=record,
                                        actor=actor, sibling=sibling, manifest={},
                                        registry=Registry(),
                                        bootstrap={'user-b': 'bootstrap'})
        self.assertNotIn('fresh-sibling-token-never-persisted',
                         canonical(chain).decode())
        self.assertEqual(chain['result']['state'], 'verified')

    def test_no_actionable_recommendation_has_no_effect(self):
        broker = self.Broker()
        with patch.object(live, 'request_actions', return_value=[]):
            chain = live._execute_chain({'status': 'analysis_only'}, broker,
                                        Ed25519PrivateKey.generate(),
                                        record={'container_id': 'a' * 64},
                                        actor={}, sibling={}, manifest={})
        self.assertIsNone(chain['selected'])
        self.assertIsNone(chain['result'])


class ReportTests(unittest.TestCase):
    def test_cli_forwards_the_provider_root(self):
        with patch('sys.argv', ['exhibition', '--offline', '--root',
                                '/tmp/opencode/root']), \
                patch.object(live, 'run', return_value=0) as run:
            self.assertEqual(live.main(), 0)
        run.assert_called_once_with(public_key_path=None, offline=True,
                                    root=Path('/tmp/opencode/root'))

    def test_signed_anchor_must_match_the_exact_ledger(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local') as tmp:
            key = Ed25519PrivateKey.generate()
            path = Path(tmp) / 'report.json'
            ev.signed_write(path, {'schema': 'drona-validation-v1',
                                   'budget': {'attempts': 220,
                                              'reserved_nano_usd': 1760000000}}, key)
            public = Path(tmp) / 'signing.pub'
            public.write_bytes(key.public_key().public_bytes_raw())
            public.chmod(0o600)
            self.assertEqual(live._verify_ledger_anchor(
                path, {'attempts': 220, 'reserved': 1760000000})['attempts'], 220)
            with self.assertRaises(Exception):
                live._verify_ledger_anchor(path, {'attempts': 0, 'reserved': 0})

    def test_signed_live_report_can_anchor_the_shared_ledger(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local') as tmp:
            key = Ed25519PrivateKey.generate()
            value = {'component': 'exhibition-live-drona-chain',
                     'budget_final': {'attempts': 220,
                                      'reserved_nano_usd': 1760000000}}
            path = Path(tmp) / 'report.json'
            path.write_bytes(canonical(live.sign(value, key, live.REPORT_DOMAIN)))
            path.chmod(0o600)
            public = Path(tmp) / 'signing.pub'
            public.write_text(key.public_key().public_bytes_raw().hex())
            public.chmod(0o600)
            self.assertEqual(live._verify_ledger_anchor(
                path, {'attempts': 220, 'reserved': 1760000000})['attempts'], 220)

    def test_signed_report_verifies_and_tamper_fails(self):
        key = Ed25519PrivateKey.generate()
        value = {'run_id': 'r', 'public_key': key.public_key().public_bytes_raw().hex(),
                 'component_result': 'PASS', 'seven_layers': 'PASS',
                 'live_drona': 'LIVE_ANALYSIS'}
        envelope = live.sign(value, key, live.REPORT_DOMAIN)
        self.assertTrue(live.verify(envelope, key.public_key().public_bytes_raw(), 'r')['verified'])
        envelope['value']['component_result'] = 'INCOMPLETE'
        with self.assertRaises(InvalidSignature):
            live.verify(envelope, key.public_key().public_bytes_raw(), 'r')


if __name__ == '__main__':
    unittest.main()
