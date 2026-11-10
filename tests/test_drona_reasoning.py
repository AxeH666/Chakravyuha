"""Offline attribution checks; signed fixtures do not establish native acceptance."""
import copy
import hashlib
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.drona import (Drona, DronaError, Source, assess_recommendations,
                              assess_relationship_claims, digest, output, request_actions)
from chakravyuh.evidence import canonical
from chakravyuh.exhibition_live import OBSERVATION_DOMAIN, verify
from chakravyuh.response_broker import Broker, SOURCE_DOMAIN
from tests.test_response_broker import RegistryDouble


def signed(key, domain, event):
    value = {'decision': event} if domain == SOURCE_DOMAIN else event
    return {'value': value, 'signature': key.sign(domain + canonical(value)).hex()}


class ReasoningTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.sources = {'treasury': Source(self.key.public_key(), SOURCE_DOMAIN, 1),
                        'runner': Source(self.key.public_key(), OBSERVATION_DOMAIN, 2)}
        self.family = 'a' * 32
        self.instance = 'b' * 64
        self.foothold_nonce = 'c' * 32
        self.reuse = signed(self.key, SOURCE_DOMAIN, {'kind': 'honeytoken_reuse',
            'principal': 'unknown', 'outcome': 'denied', 'correlation': 'd' * 32})
        self.access = signed(self.key, SOURCE_DOMAIN, {'kind': 'honeytoken_access',
            'family': self.family, 'principal': 'user-a', 'epoch': 1,
            'outcome': 'allowed', 'status': 200, 'correlation': self.foothold_nonce})
        self.target = signed(self.key, OBSERVATION_DOMAIN, {'kind': 'registered',
            'activity': 'owner_registered_target', 'outcome': 'active',
            'family': self.family, 'instance': self.instance})
        self.foothold = signed(self.key, OBSERVATION_DOMAIN, {'kind': 'audit_record',
            'activity': 'controlled_foothold', 'outcome': 'verified',
            'instance': self.instance, 'correlation': self.foothold_nonce,
            'native_code_executed': True})
        self.batch = [{'source': 'treasury', 'envelope': self.reuse},
                      {'source': 'runner', 'envelope': self.target},
                      {'source': 'runner', 'envelope': self.foothold},
                      {'source': 'treasury', 'envelope': self.access}]
        self.ids = [digest(item['envelope']) for item in self.batch]

    def analyze(self, recommendations, claims=(), *, batch=None):
        seen = []
        def transport(messages):
            seen.append(messages)
            return json.dumps({'narrative': 'Unverified model interpretation.',
                'uncertainty': 'Signed matches do not establish malicious intent.',
                'evidence_ids': self.ids, 'recommendations': recommendations,
                'relationship_claims': list(claims)})
        result = Drona(self.sources, transport=transport).analyze(batch or self.batch)
        return result, json.loads(seen[0][1]['content'])

    def test_unattributed_reuse_is_rejected_but_valid_access_survives(self):
        reuse, target, foothold, access = self.ids
        proposed = [{'action': 'revoke_family', 'evidence_id': reuse},
                    {'action': 'stop_instance', 'evidence_id': access},
                    {'action': 'request_routing_review', 'evidence_id': reuse}]
        claims = [{'relation': 'same_family_reference', 'evidence_ids': [reuse, target]},
                  {'relation': 'same_correlation_value', 'evidence_ids': [reuse, foothold]},
                  {'relation': 'same_correlation_value', 'evidence_ids': [access, foothold]},
                  {'relation': 'same_instance_reference', 'evidence_ids': [target, foothold]}]
        result, request = self.analyze(proposed, claims)
        self.assertEqual(result['proposed_recommendations'], proposed)
        self.assertEqual(result['recommendations'], proposed[1:])
        self.assertEqual(result['rejected_recommendations'], [
            dict(proposed[0], reason='cited_evidence_has_no_valid_family')])
        self.assertEqual([c['status'] for c in result['relationship_claim_assessments']],
                         ['UNVERIFIABLE', 'CONTRADICTED', 'SUPPORTED_EQUAL_FIELD',
                          'SUPPORTED_EQUAL_FIELD'])
        facts = {f['evidence_id']: f for f in request['observations']}
        self.assertEqual(facts[reuse]['family_reference'], 'not_reported')
        self.assertEqual(facts[reuse]['family_action_citation'], 'cited_evidence_has_no_valid_family')
        self.assertEqual(facts[access]['family_action_citation'], 'requires_independent_broker_check')
        self.assertEqual(facts[reuse]['outcome'], 'denied')
        groups = request['equal_signed_fields']
        self.assertIn({'relation': 'same_correlation_value', 'evidence_ids': [foothold, access]}, groups)
        self.assertIn({'relation': 'same_family_reference', 'evidence_ids': [target, access]}, groups)
        self.assertIn({'relation': 'same_instance_reference', 'evidence_ids': [target, foothold]}, groups)
        self.assertFalse(result['narrative_verified'])
        self.assertNotIn(self.family, json.dumps(request))
        self.assertNotIn(self.foothold_nonce, json.dumps(request))

    def test_no_model_action_is_invented_for_a_verified_incident(self):
        result, _ = self.analyze([])
        self.assertEqual(result['recommendations'], [])
        self.assertEqual(result['proposed_recommendations'], [])
        self.assertEqual(result['rejected_recommendations'], [])

    def test_harmless_allowed_audit_cannot_create_a_disruptive_proposal(self):
        event = signed(self.key, OBSERVATION_DOMAIN, {'kind': 'audit_record',
            'outcome': 'allowed', 'status': 200})
        evidence = digest(event)
        def transport(_):
            return json.dumps({'narrative': 'Routine activity.', 'uncertainty': 'No evidence of compromise.',
                'evidence_ids': [evidence], 'recommendations': [
                    {'action': 'quarantine_instance', 'evidence_id': evidence}]})
        result = Drona(self.sources, transport=transport).analyze([{'source': 'runner', 'envelope': event}])
        self.assertEqual(result['recommendations'], [])
        self.assertEqual(result['rejected_recommendations'][0]['reason'],
                         'cited_evidence_not_broker_treasury_observation')

    def test_missing_or_malformed_attribution_fails_closed_without_exception(self):
        for changes, reason in [({'family': None}, 'cited_evidence_has_no_valid_family'),
                                ({'family': 'not-hex'}, 'cited_evidence_has_no_valid_family'),
                                ({'principal': []}, 'cited_evidence_has_no_valid_principal_epoch'),
                                ({'epoch': True}, 'cited_evidence_has_no_valid_principal_epoch')]:
            event = dict(self.access['value']['decision'], **changes)
            envelope = signed(self.key, SOURCE_DOMAIN, event)
            evidence = digest(envelope)
            def transport(_):
                return json.dumps({'narrative': 'Unknown attribution.', 'uncertainty': 'Unverified.',
                    'evidence_ids': [evidence], 'recommendations': [
                        {'action': 'revoke_family', 'evidence_id': evidence}]})
            result = Drona(self.sources, transport=transport).analyze([{'source':'treasury','envelope':envelope}])
            self.assertEqual(result['status'], 'analysis_only')
            self.assertEqual(result['rejected_recommendations'][0]['reason'], reason)

    def test_forged_claims_or_tampered_sources_are_rejected(self):
        reuse, target = self.ids[:2]
        base = {'narrative': 'x', 'uncertainty': 'x', 'evidence_ids': [reuse, target],
                'recommendations': []}
        for claim in ({'relation': 'same_family_reference', 'evidence_ids': [reuse, '0'*64]},
                      {'relation': 'caused_by', 'evidence_ids': [reuse, target]},
                      {'relation': 'same_family_reference', 'evidence_ids': [reuse, reuse]}):
            with self.assertRaises(DronaError):
                output(json.dumps(dict(base, relationship_claims=[claim])), set(self.ids))
        batch = copy.deepcopy(self.batch)
        batch[0]['envelope']['value']['decision']['family'] = self.family
        with self.assertRaises(DronaError):
            Drona(self.sources).analyze(batch)

    def test_null_claims_and_claim_ids_outside_the_citation_list_are_tolerated(self):
        reuse, target = self.ids[:2]
        base = {'narrative': 'x', 'uncertainty': 'x', 'evidence_ids': [reuse],
                'recommendations': []}
        self.assertEqual(output(json.dumps(dict(base, relationship_claims=None)),
                                set(self.ids))['relationship_claims'], [])
        parsed = output(json.dumps(dict(base, relationship_claims=[
            {'relation': 'same_family_reference', 'evidence_ids': [reuse, target]}])),
            set(self.ids))
        self.assertEqual(parsed['relationship_claims'][0]['evidence_ids'], [reuse, target])
        def transport(_):
            return json.dumps(dict(base, relationship_claims=None))
        result = Drona(self.sources, transport=transport).analyze(self.batch)
        self.assertEqual(result['status'], 'analysis_only')
        self.assertEqual(result['relationship_claim_assessments'], [])

    def test_unknown_citation_fails_closed_in_the_attribution_check(self):
        accepted, rejected = assess_recommendations(
            [{'action': 'revoke_family', 'evidence_id': '0' * 64}], {}, {})
        self.assertEqual(accepted, [])
        self.assertEqual(rejected[0]['reason'], 'cited_evidence_unknown')

    def test_input_is_detached_before_untrusted_transport_runs(self):
        evidence = self.ids[0]
        def transport(_):
            self.reuse['value']['decision'].update(family=self.family, principal='user-a', epoch=1)
            return json.dumps({'narrative':'No attribution.', 'uncertainty':'Unknown.',
                'evidence_ids':[evidence], 'recommendations':[{'action':'revoke_family','evidence_id':evidence}]})
        result = Drona(self.sources, transport=transport).analyze(self.batch)
        self.assertEqual(result['recommendations'], [])
        self.assertEqual(result['rejected_recommendations'][0]['reason'], 'cited_evidence_has_no_valid_family')


class BrokerIntegrationTests(unittest.TestCase):
    def test_attributable_denial_is_eligible_but_still_requires_approval(self):
        (runtime.ROOT / '.local').mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local') as directory:
            source, operator, broker_key = (Ed25519PrivateKey.generate() for _ in range(3))
            family = 'a' * 32
            registry = RegistryDouble()
            now = time.time_ns()
            event = signed(source, SOURCE_DOMAIN, {'kind':'treasury_denial', 'family':family,
                'principal':'user-a', 'epoch':1, 'status':403, 'recorded_ns':now})
            broker = Broker(Path(directory)/'broker.sqlite', key=broker_key,
                evidence_key=source.public_key(), operator_key=operator.public_key(),
                registry=registry, targets={family:{'principal':'user-a','epoch':1,'instance':'d'*64}},
                verify_revocation=lambda _: {}, now_ns=lambda: now)
            self.addCleanup(broker.db.close)
            evidence = broker.ingest(event)
            def transport(_):
                return json.dumps({'narrative':'A scoped denial was observed.', 'uncertainty':'Intent unconfirmed.',
                    'evidence_ids':[evidence], 'recommendations':[{'action':'revoke_family','evidence_id':evidence}]})
            result = Drona({'treasury':Source(source.public_key(), SOURCE_DOMAIN, 1)},
                           transport=transport).analyze([{'source':'treasury','envelope':event}])
            self.assertEqual(result['rejected_recommendations'], [])
            request = request_actions(result, broker)[0]
            self.assertEqual(request['state'], 'awaiting_approval')
            self.assertEqual(broker.execute(request['request_id'])['state'], 'awaiting_approval')
            self.assertEqual(registry.calls, 0)


class Historical216Tests(unittest.TestCase):
    def test_216_replay_detects_unsupported_recommendation_and_known_claims(self):
        base = runtime.ROOT
        report_path = base / '.local/drona/sarvam/exhibition-216/report.json'
        ledger = base / '.local/drona/sarvam/usage.sqlite'
        if not report_path.exists() or not ledger.exists():
            self.skipTest('private attempt 216 evidence unavailable')
        summary = json.loads((base/'docs/evidence/exhibition-sarvam-attempt-216-2026-11-09.json').read_text())
        self.assertEqual(hashlib.sha256(report_path.read_bytes()).hexdigest(), summary['private_report_sha256'])
        signed_report = json.loads(report_path.read_text())
        report = signed_report['value']
        public = bytes.fromhex((report_path.parent/'signing.pub').read_text().strip())
        self.assertEqual(hashlib.sha256(public).hexdigest(), summary['public_key_sha256'])
        verify(signed_report, public, report['run_id'])
        db = sqlite3.connect(ledger.as_uri() + '?mode=ro', uri=True)
        try:
            request, receipt = db.execute('select request,result from receipts where attempt=216').fetchone()
        finally:
            db.close()
        self.assertEqual(hashlib.sha256(request.encode()).hexdigest(), summary['provider_receipt']['request_sha256'])
        receipt = json.loads(receipt)
        body = receipt['response']['body_utf8_redacted']
        self.assertTrue(receipt['response']['utf8_lossless'])
        self.assertEqual(hashlib.sha256(body.encode()).hexdigest(), summary['provider_receipt']['response_sha256'])
        raw = json.loads(body)['choices'][0]['message']['content']
        facts = json.loads(json.loads(request)['messages'][1]['content'])['observations']
        by_kind = {f['kind']:f for f in facts if f['kind'] in ('honeytoken_reuse','honeytoken_access')}
        reuse, access = by_kind['honeytoken_reuse'], by_kind['honeytoken_access']
        target = next(f for f in facts if f.get('activity') == 'owner_registered_target')
        foothold = next(f for f in facts if f.get('activity') == 'controlled_foothold')
        parsed = output(raw, {f['evidence_id'] for f in facts})
        self.assertEqual(parsed['recommendations'], report['analysis']['recommendations'])
        self.assertEqual(hashlib.sha256(parsed['narrative'].encode()).hexdigest(), report['analysis']['narrative_sha256'])
        projects = [k for k in report['cleanup_remaining'] if k.startswith('chakravyuh-exh-live-')]
        self.assertEqual(len(projects), 1)
        treasury = base/'.local'/projects[0]/'live-exhibition-treasury.json.sqlite'
        if not treasury.exists(): self.skipTest('private Treasury event journal unavailable')
        db = sqlite3.connect(treasury.as_uri() + '?mode=ro', uri=True)
        try: rows = db.execute('select envelope from journal').fetchall()
        finally: db.close()
        envelopes = {digest(json.loads(row[0])):json.loads(row[0]) for row in rows}
        reuse_event = envelopes[reuse['evidence_id']]['value']['decision']
        access_event = envelopes[access['evidence_id']]['value']['decision']
        self.assertEqual(digest(access_event['family'])[:24], target['subject_alias'])
        self.assertEqual(digest(access_event['correlation'])[:24], foothold['correlation_alias'])
        self.assertEqual(digest(access_event['correlation']), report['foothold']['nonce_sha256'])
        # Attempt 216 used free text, not structured claims. These two explicit
        # claims are a manual transcription of its documented assertions; no
        # generic free-text claim detector is implied by this regression.
        events = {reuse['evidence_id']:reuse_event, access['evidence_id']:access_event,
                  target['evidence_id']:{'family':access_event['family']},
                  foothold['evidence_id']:{'correlation':access_event['correlation']}}
        claims = [{'relation':'same_family_reference','evidence_ids':[reuse['evidence_id'],target['evidence_id']]},
                  {'relation':'same_correlation_value','evidence_ids':[reuse['evidence_id'],foothold['evidence_id']]}]
        self.assertEqual([c['status'] for c in assess_relationship_claims(claims, events)],
                         ['UNVERIFIABLE','CONTRADICTED'])
        domains = {reuse['evidence_id']: SOURCE_DOMAIN,
                   access['evidence_id']: SOURCE_DOMAIN,
                   target['evidence_id']: OBSERVATION_DOMAIN,
                   foothold['evidence_id']: OBSERVATION_DOMAIN}
        accepted, rejected = assess_recommendations(parsed['recommendations'], events, domains)
        self.assertEqual([r['action'] for r in accepted], ['request_routing_review'])
        self.assertEqual([r['reason'] for r in rejected], ['cited_evidence_has_no_valid_family'])
        self.assertEqual(hashlib.sha256(report_path.read_bytes()).hexdigest(), summary['private_report_sha256'])


class Historical217Tests(unittest.TestCase):
    def test_217_replay_keeps_attribution_and_claims_supported(self):
        base = runtime.ROOT
        report_path = base / '.local/drona/sarvam/exhibition-217/report.json'
        ledger = base / '.local/drona/sarvam/usage.sqlite'
        if not report_path.exists() or not ledger.exists():
            self.skipTest('private attempt 217 evidence unavailable')
        summary = json.loads((base/'docs/evidence/exhibition-sarvam-attempt-217-2026-11-09.json').read_text())
        self.assertEqual(hashlib.sha256(report_path.read_bytes()).hexdigest(),
                         summary['private_report_sha256'])
        signed_report = json.loads(report_path.read_text())
        report = signed_report['value']
        public_path = report_path.parent/'signing.pub'
        if not public_path.exists():
            self.skipTest('private attempt 217 public key unavailable')
        public = bytes.fromhex(public_path.read_text().strip())
        self.assertEqual(hashlib.sha256(public).hexdigest(), summary['public_key_sha256'])
        verify(signed_report, public, report['run_id'])
        db = sqlite3.connect(ledger.as_uri() + '?mode=ro', uri=True)
        try:
            request, receipt = db.execute(
                'select request,result from receipts where attempt=217').fetchone()
        finally:
            db.close()
        self.assertEqual(hashlib.sha256(request.encode()).hexdigest(),
                         summary['provider_receipt']['request_sha256'])
        receipt = json.loads(receipt)
        body = receipt['response']['body_utf8_redacted']
        self.assertTrue(receipt['response']['utf8_lossless'])
        self.assertEqual(hashlib.sha256(body.encode()).hexdigest(),
                         summary['provider_receipt']['response_sha256'])
        raw = json.loads(body)['choices'][0]['message']['content']
        facts = json.loads(json.loads(request)['messages'][1]['content'])['observations']
        parsed = output(raw, {f['evidence_id'] for f in facts})
        self.assertEqual(parsed['recommendations'], report['analysis']['recommendations'])
        self.assertEqual(hashlib.sha256(parsed['narrative'].encode()).hexdigest(),
                         report['analysis']['narrative_sha256'])
        reuse = next(f for f in facts if f['kind'] == 'honeytoken_reuse')
        access = next(f for f in facts if f['kind'] == 'honeytoken_access')
        foothold = next(f for f in facts if f.get('activity') == 'controlled_foothold')
        self.assertEqual(reuse['family_reference'], 'not_reported')
        self.assertEqual(reuse['family_action_citation'], 'cited_evidence_has_no_valid_family')
        self.assertEqual(access['family_reference'], 'present')
        self.assertTrue(foothold['treasury_request_runner_relayed'])
        self.assertNotEqual(reuse['correlation_alias'], foothold['correlation_alias'])
        self.assertEqual(access['correlation_alias'], foothold['correlation_alias'])
        self.assertEqual([r['action'] for r in parsed['recommendations']],
                         ['request_routing_review'])
        # The recorded statuses are re-checked against the aliases the model saw:
        # equal signed values are exposed as equal aliases, never as causation.
        aliases = {'same_family_reference': 'subject_alias',
                   'same_instance_reference': 'instance_alias',
                   'same_correlation_value': 'correlation_alias'}
        by_id = {f['evidence_id']: f for f in facts}
        assessments = report['analysis']['relationship_claim_assessments']
        self.assertEqual(len(assessments), len(parsed['relationship_claims']))
        for claim, assessment in zip(parsed['relationship_claims'], assessments):
            left, right = (by_id[i][aliases[claim['relation']]]
                           for i in claim['evidence_ids'])
            self.assertIsNotNone(left)
            self.assertEqual(left, right)
            self.assertEqual(assessment['status'], 'SUPPORTED_EQUAL_FIELD')
        events = {f['evidence_id']: f for f in facts}
        domains = {f['evidence_id']: (SOURCE_DOMAIN if f['kind'] in
                   ('honeytoken_reuse', 'honeytoken_access') else OBSERVATION_DOMAIN)
                   for f in facts}
        accepted, rejected = assess_recommendations(parsed['recommendations'], events, domains)
        self.assertEqual([r['action'] for r in accepted], ['request_routing_review'])
        self.assertEqual(rejected, [])
        self.assertEqual(summary['model_output']['attribution_facts']['reuse_family_reference'],
                         'not_reported')
        self.assertEqual(summary['model_output']['narrative_factual_caveats'], [])


if __name__ == '__main__': unittest.main()
