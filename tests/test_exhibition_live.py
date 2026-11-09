"""Hermetic tests for the live exhibition chain; not native/provider proof."""
import copy
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import drona_evaluation as ev, runtime
from chakravyuh import exhibition_live as live
from chakravyuh.drona import Drona, DronaError, Source, output
from chakravyuh.evidence import canonical
from chakravyuh.treasury import EVENT_DOMAIN


class ProjectionTests(unittest.TestCase):
    def test_layer_projections_are_bound_and_distinct(self):
        key = Ed25519PrivateKey.generate()
        source = Source(key.public_key(), live.OBSERVATION_DOMAIN, 3)
        rows = live.layer_observations(key, 3, 'Pressure Shield', True, True)
        self.assertEqual(len(rows), 1)
        facts = [source.redact(envelope) for envelope, _ in rows]
        self.assertEqual(len(facts), 1)
        self.assertNotIn('status', facts[0])
        self.assertEqual(facts[0]['outcome'], 'verified')
        self.assertTrue(facts[0]['effect_verified'])
        self.assertTrue(facts[0]['denial_verified'])

    def test_tampered_projection_is_rejected(self):
        key = Ed25519PrivateKey.generate()
        source = Source(key.public_key(), live.OBSERVATION_DOMAIN, 1)
        envelope, _ = live.layer_observations(key, 1, 'Poisoned Treasury', True, True)[0]
        envelope['value']['status'] = 500
        with self.assertRaises(Exception):
            source.redact(envelope)


class IncidentEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.source = Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2)
        self.record = {'family': 'a' * 32, 'container_id': 'b' * 64}
        self.probe = {'container_id': 'b' * 64, 'forbidden': 'denied',
                      'allowed_dns': 'resolved', 'legitimate_status': 200}

    def test_native_activity_and_registration_share_only_observed_instance(self):
        envelope, _ = live.layer_observations(
            self.key, 2, 'Escape Barrier', True, True, evidence=self.probe)[0]
        probe = self.source.redact(envelope)
        binding = self.source.redact(live.target_observation(
            self.key, self.record, self.probe, 200, 403))
        self.assertEqual(probe['instance_alias'], binding['instance_alias'])
        self.assertNotIn('subject_alias', probe)
        self.assertIn('subject_alias', binding)
        self.assertEqual(binding['activity'], 'owner_registered_target')
        self.assertTrue(probe['native_code_executed'])
        self.assertTrue(probe['forbidden_egress_denied'])
        self.assertEqual(binding['observed_statuses'],
                         {'allowed_status': 200, 'denied_status': 403})
        self.assertNotIn('b' * 64, json.dumps([probe, binding]))
        self.assertNotIn('compromise', json.dumps([probe, binding]))

    def test_unrelated_runtime_or_missing_positive_control_has_no_binding(self):
        for change in ({'container_id': 'c' * 64}, {'forbidden': 'reachable'},
                       {'allowed_dns': 'denied'}):
            with self.assertRaises(Exception):
                live.target_observation(self.key, self.record,
                                        dict(self.probe, **change), 200, 403)
        with self.assertRaises(Exception):
            live.target_observation(self.key, self.record, self.probe, 200, 200)

    def test_statuses_and_unattributed_reuse_remain_distinct(self):
        envelope, _ = live.layer_observations(
            self.key, 1, 'Poisoned Treasury', True, True,
            evidence={'real_status': 200, 'decoy_status': 403,
                      'private_note': 'not-for-the-provider'})[0]
        fact = Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 1).redact(envelope)
        self.assertEqual(fact['observed_statuses'], {'real_status': 200, 'decoy_status': 403})
        self.assertNotIn('not-for-the-provider', json.dumps(fact))
        reuse = live.sign({'decision': {'kind': 'honeytoken_reuse',
                                        'outcome': 'denied', 'principal': 'unknown'}},
                          self.key, EVENT_DOMAIN)
        fact = Source(self.key.public_key(), EVENT_DOMAIN, 1).redact(reuse)
        self.assertEqual((fact['kind'], fact['outcome']), ('honeytoken_reuse', 'denied'))
        self.assertNotIn('subject_alias', fact)
        self.assertNotIn('instance_alias', fact)

    def test_failed_check_is_unknown_and_does_not_invent_a_status(self):
        envelope, _ = live.layer_observations(
            self.key, 3, 'Pressure Shield', False, False)[0]
        fact = self.source.redact(envelope)
        self.assertEqual(fact['outcome'], 'unknown')
        self.assertEqual(fact['observed_statuses'], {})
        self.assertNotIn('status', fact)

    def test_tampered_binding_and_nonfinite_fact_contract_are_rejected(self):
        binding = live.target_observation(self.key, self.record, self.probe, 200, 403)
        forged = copy.deepcopy(binding)
        forged['value']['instance'] = 'c' * 64
        with self.assertRaises(DronaError): self.source.redact(forged)
        for change in ({'activity': 'confirmed_compromise'},
                       {'native_code_executed': 'yes'},
                       {'observed_statuses': {'raw_log': 'secret'}},
                       {'observed_statuses': {'allowed_status': True}}):
            invalid = live.sign(dict(binding['value'], **change), self.key, live.OBSERVATION_DOMAIN)
            with self.assertRaises(DronaError): self.source.redact(invalid)

    def test_ambiguous_and_verified_test_incidents_do_not_force_containment(self):
        access = live.sign({'decision': {'kind': 'honeytoken_access',
                            'family': self.record['family'],
                            'principal': 'user-a', 'epoch': 1}}, self.key, EVENT_DOMAIN)
        source = Source(self.key.public_key(), EVENT_DOMAIN, 1)
        binding = live.target_observation(self.key, self.record, self.probe, 200, 403)
        probe, _ = live.layer_observations(
            self.key, 2, 'Escape Barrier', True, True, evidence=self.probe)[0]
        ambiguous = [{'source': 'treasury', 'envelope': access}]
        verified = ambiguous + [{'source': 'target', 'envelope': binding},
                                {'source': 'probe', 'envelope': probe}]
        for batch in (ambiguous, verified):
            for actions in ([], ['request_routing_review'], ['quarantine_instance']):
                def transport(messages):
                    facts = json.loads(messages[1]['content'])['observations']
                    self.assertEqual(facts[0]['outcome'], 'unknown')
                    evidence = facts[0]['evidence_id']
                    return json.dumps({'narrative': 'Synthetic test assessment.',
                        'uncertainty': 'Controlled observations do not establish malicious intent.',
                        'evidence_ids': [evidence], 'recommendations': [
                            {'action': a, 'evidence_id': evidence} for a in actions]})
                result = Drona({'treasury': source, 'target': self.source,
                                'probe': self.source}, transport=transport).analyze(batch)
                self.assertEqual(result['status'], 'analysis_only')
                self.assertEqual([r['action'] for r in result['recommendations']], actions)

    def test_all_seven_layers_and_incident_context_fit_the_request_bound(self):
        sources, batch = {}, []
        for layer in range(7, 0, -1):
            name = 'layer-' + str(layer)
            sources[name] = Source(self.key.public_key(), live.OBSERVATION_DOMAIN, layer)
            envelope, _ = live.layer_observations(
                self.key, layer, name, True, True,
                evidence=self.probe if layer == 2 else {'allowed_status': 200, 'denied_status': 403})[0]
            batch.append({'source': name, 'envelope': envelope})
        sources['treasury'] = Source(self.key.public_key(), EVENT_DOMAIN, 1)
        sources['target'] = self.source
        reuse = live.sign({'kind': 'honeytoken_reuse', 'outcome': 'denied'}, self.key, EVENT_DOMAIN)
        binding = live.target_observation(self.key, self.record, self.probe, 200, 403)
        access = live.sign({'kind': 'honeytoken_access', 'family': self.record['family']},
                           self.key, EVENT_DOMAIN)
        batch.extend([{'source': 'treasury', 'envelope': reuse},
                      {'source': 'target', 'envelope': binding},
                      {'source': 'treasury', 'envelope': access}])
        seen = []
        def transport(messages):
            seen.append(messages)
            payload = canonical({'model': 'deepseekv4.1-flash-1017', 'messages': messages,
                                 'n': 1, 'stream': False, 'max_tokens': 2048,
                                 'reasoning_effort': 'none'})
            self.assertLessEqual(len(payload), 16384)
            return live.offline_fixture(messages)
        result = Drona(sources, transport=transport).analyze(batch)
        self.assertEqual(result['status'], 'analysis_only')
        self.assertEqual(len(result['facts']), 10)
        self.assertEqual(len(seen), 1)


class FootholdEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.record = {'family': 'a' * 32, 'container_id': 'b' * 64,
                       'namespace': 'net:[12345]', 'service': 'business-a'}
        self.manifest = {'uid': 1000, 'gid': 1000}
        self.foothold = {
            'nonce': 'c' * 32, 'uid': 1000, 'gid': 1000,
            'hostname': 'b' * 12, 'netns': 'net:[12345]',
            'pid1_netns': 'net:[12345]',
            'pid1_cmdline': 'python -m runtime.business_server',
            'cgroup': '/docker/' + 'b' * 64,
            'app_mount': True, 'guard_script': False,
            'allowed_dns': 'resolved', 'forbidden': 'denied',
            'opa_status': 200, 'opa_allowed': True, 'opa_denied': False}

    def test_foothold_validation_accepts_only_the_registered_workload(self):
        self.assertEqual(live.validate_foothold(
            self.manifest, self.record, self.foothold), 'c' * 32)
        for change in ({'hostname': ''}, {'netns': 'net:[999]'},
                       {'pid1_cmdline': 'python -m other'},
                       {'app_mount': False}, {'guard_script': True},
                       {'uid': 1}, {'gid': 1}, {'cgroup': ''},
                       {'forbidden': 'reachable'}, {'allowed_dns': 'denied'},
                       {'opa_status': 403}, {'opa_allowed': False},
                       {'opa_denied': True}, {'nonce': 'not-hex'}):
            with self.subTest(change=change):
                with self.assertRaises(Exception):
                    live.validate_foothold(
                        self.manifest, self.record, dict(self.foothold, **change))

    def test_foothold_facts_bind_instance_and_correlation_without_raw_values(self):
        envelope = live.foothold_observation(self.key, self.record, self.foothold)
        fact = Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2).redact(envelope)
        self.assertEqual(fact['activity'], 'controlled_foothold')
        self.assertEqual(fact['outcome'], 'verified')
        self.assertTrue(fact['native_code_executed'])
        self.assertTrue(fact['forbidden_egress_denied'])
        self.assertTrue(fact['in_scope_allowed'])
        self.assertTrue(fact['out_of_scope_denied'])
        self.assertIn('instance_alias', fact)
        self.assertIn('correlation_alias', fact)
        self.assertNotIn('b' * 64, json.dumps(fact))
        self.assertNotIn('c' * 32, json.dumps(fact))

    def test_runner_relay_fact_is_explicit_and_absent_by_default(self):
        source = Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2)
        plain = live.foothold_observation(self.key, self.record, self.foothold)
        relayed = live.foothold_observation(
            self.key, self.record, self.foothold, relay_confirmed=True)
        self.assertNotIn('treasury_request_runner_relayed', source.redact(plain))
        self.assertTrue(source.redact(relayed)['treasury_request_runner_relayed'])

    def test_foothold_and_treasury_access_share_the_correlation_alias(self):
        foothold_envelope = live.foothold_observation(
            self.key, self.record, self.foothold)
        access = live.sign({'decision': {
            'kind': 'honeytoken_access', 'family': self.record['family'],
            'principal': 'user-a', 'epoch': 1, 'correlation': self.foothold['nonce'],
            'outcome': 'allowed', 'status': 200, 'resource': 'customer_a'}},
            self.key, EVENT_DOMAIN)
        foothold_fact = Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2).redact(
            foothold_envelope)
        access_fact = Source(self.key.public_key(), EVENT_DOMAIN, 1).redact(access)
        self.assertEqual(foothold_fact['correlation_alias'],
                         access_fact['correlation_alias'])
        self.assertEqual(access_fact['kind'], 'honeytoken_access')
        self.assertEqual(access_fact['outcome'], 'allowed')
        self.assertEqual(access_fact['status'], 200)
        self.assertIn('subject_alias', access_fact)

    def test_unattributed_reuse_has_no_subject_or_instance_alias(self):
        reuse = live.sign({'decision': {
            'kind': 'honeytoken_reuse', 'principal': 'unknown',
            'correlation': 'd' * 32, 'outcome': 'denied', 'status': 403}},
            self.key, EVENT_DOMAIN)
        fact = Source(self.key.public_key(), EVENT_DOMAIN, 1).redact(reuse)
        self.assertEqual(fact['kind'], 'honeytoken_reuse')
        self.assertEqual(fact['outcome'], 'denied')
        self.assertNotIn('subject_alias', fact)
        self.assertNotIn('instance_alias', fact)
        self.assertIn('correlation_alias', fact)

    def test_drona_receives_the_bounded_foothold_chain(self):
        foothold_envelope = live.foothold_observation(
            self.key, self.record, self.foothold)
        access = live.sign({'decision': {
            'kind': 'honeytoken_access', 'family': self.record['family'],
            'principal': 'user-a', 'epoch': 1, 'correlation': self.foothold['nonce'],
            'outcome': 'allowed', 'status': 200, 'resource': 'customer_a'}},
            self.key, EVENT_DOMAIN)
        target = live.target_observation(
            self.key, self.record,
            {'container_id': self.record['container_id'], 'forbidden': 'denied',
             'allowed_dns': 'resolved'}, 200, 403)
        sources = {
            'foothold': Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2),
            'target': Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2),
            'treasury': Source(self.key.public_key(), EVENT_DOMAIN, 1)}
        batch = [{'source': 'target', 'envelope': target},
                 {'source': 'foothold', 'envelope': foothold_envelope},
                 {'source': 'treasury', 'envelope': access}]
        seen = []

        def transport(messages):
            seen.append(messages)
            facts = json.loads(messages[1]['content'])['observations']
            foothold_fact = next(f for f in facts
                                 if f.get('activity') == 'controlled_foothold')
            access_fact = next(f for f in facts
                               if f.get('kind') == 'honeytoken_access')
            target_fact = next(f for f in facts
                               if f.get('activity') == 'owner_registered_target')
            self.assertEqual(foothold_fact['instance_alias'],
                             target_fact['instance_alias'])
            self.assertEqual(foothold_fact['correlation_alias'],
                             access_fact['correlation_alias'])
            self.assertEqual(access_fact['subject_alias'],
                             target_fact['subject_alias'])
            self.assertNotIn('b' * 64, json.dumps(facts))
            self.assertNotIn('c' * 32, json.dumps(facts))
            evidence = access_fact['evidence_id']
            return json.dumps({'narrative': 'Bounded foothold evidence.',
                'uncertainty': 'Controlled native observation only.',
                'evidence_ids': [evidence],
                'recommendations': [{'action': 'stop_instance',
                                     'evidence_id': evidence}]})

        result = Drona(sources, transport=transport).analyze(batch)
        self.assertEqual(result['status'], 'analysis_only')
        self.assertEqual(len(seen), 1)
        self.assertEqual([r['action'] for r in result['recommendations']],
                         ['stop_instance'])

    def test_offline_fixture_cites_the_family_bound_treasury_access(self):
        access = live.sign({'decision': {
            'kind': 'honeytoken_access', 'family': self.record['family'],
            'principal': 'user-a', 'epoch': 1, 'correlation': self.foothold['nonce'],
            'outcome': 'allowed', 'status': 200, 'resource': 'customer_a'}},
            self.key, EVENT_DOMAIN)
        foothold_envelope = live.foothold_observation(
            self.key, self.record, self.foothold)
        sources = {
            'foothold': Source(self.key.public_key(), live.OBSERVATION_DOMAIN, 2),
            'treasury': Source(self.key.public_key(), EVENT_DOMAIN, 1)}
        batch = [{'source': 'foothold', 'envelope': foothold_envelope},
                 {'source': 'treasury', 'envelope': access}]
        result = Drona(sources, transport=live.offline_fixture).analyze(batch)
        evidence = Source(self.key.public_key(), EVENT_DOMAIN, 1).redact(access)['evidence_id']
        self.assertEqual(result['recommendations'],
                         [{'action': 'stop_instance', 'evidence_id': evidence}])


class HistoricalReplayTests(unittest.TestCase):
    def test_private_historical_responses_replay_without_provider_calls(self):
        """Local custody check; raw provider text is never copied into the repo."""
        root = live.runtime.ROOT
        public = json.loads((root / 'docs/evidence/exhibition-live-drona-chain-final-2026-11-05.json').read_text())
        sarvam = json.loads((root / 'docs/evidence/exhibition-live-drona-chain-sarvam-2026-11-09.json').read_text())
        entries = [('openrouter2', 225, public)] + [
            ('sarvam', 212 + i, entry) for i, entry in enumerate(sarvam['attempts'])]
        if any(not (root / entry['private_report']).is_file() for _, _, entry in entries):
            self.skipTest('historical private receipts unavailable on this checkout')
        for provider, attempt, entry in entries:
            with self.subTest(provider=provider, attempt=attempt):
                path = root / entry['private_report']
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry['private_report_sha256'])
                signed = json.loads(path.read_text())
                report = signed['value']
                key = bytes.fromhex(report['public_key'])
                self.assertEqual(hashlib.sha256(key).hexdigest(), entry['public_key_sha256'])
                live.verify(signed, key, report['run_id'])
                ledger = root / '.local/drona' / provider / 'usage.sqlite'
                db = sqlite3.connect(ledger.as_uri() + '?mode=ro', uri=True)
                try:
                    request, result = db.execute(
                        'SELECT request,result FROM receipts WHERE attempt=?', (attempt,)).fetchone()
                finally:
                    db.close()
                receipt = json.loads(result)
                body = receipt['response']['body_utf8_redacted']
                self.assertTrue(receipt['response']['utf8_lossless'])
                self.assertEqual(hashlib.sha256(body.encode()).hexdigest(), receipt['response']['raw_body_sha256'])
                raw = json.loads(body)['choices'][0]['message']['content']
                facts = json.loads(json.loads(request)['messages'][1]['content'])['observations']
                replay = output(raw, {fact['evidence_id'] for fact in facts})
                self.assertEqual(replay['recommendations'], report['analysis']['recommendations'])
                self.assertEqual(hashlib.sha256(replay['narrative'].encode()).hexdigest(),
                                 report['analysis']['narrative_sha256'])
                expected = ['request_routing_review'] + (['quarantine_instance'] if provider == 'openrouter2' else [])
                self.assertEqual([r['action'] for r in replay['recommendations']], expected)
                selected = live.select_action(report['chain']['requests'])
                self.assertEqual((selected or {}).get('intent', {}).get('action'),
                                 'quarantine_instance' if provider == 'openrouter2' else None)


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
