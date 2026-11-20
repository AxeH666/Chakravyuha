"""Presentation integrity and authority boundaries; not native acceptance."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from chakravyuh.evidence import canonical
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.threat_radar import (RadarJournal, projection, verification_contract,
                                     VERIFICATION_CONTRACT_VERSION,
                                     VERIFICATION_CORE_CHECKS, VERIFICATION_MODE_CHECKS)
from chakravyuh.incident_report import ReportDenied, digest
from chakravyuh.response_broker import APPROVAL_DOMAIN, DOMAIN as BROKER_DOMAIN, POLICY_ID, Broker
from chakravyuh.treasury import EVENT_DOMAIN
from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
from tests.test_exhibition_thirdparty import foothold
from tests.test_contain_first import (FAMILY, INSTANCE, NOW, _Registry, _Supervisor,
                                      foothold_value, signed, treasury_event)


class RadarTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.temporary=tempfile.TemporaryDirectory(prefix='radar-test-',dir=runtime.ROOT/'.local')
        self.addCleanup(self.temporary.cleanup)
        self.directory=Path(self.temporary.name)
        self.journal=RadarJournal(self.directory,uuid.uuid4().hex)

    def record(self):
        row=dict(foothold=dict(foothold(),shared_guard_namespace=True),native_guard_counters=dict(output_rejected_packets=3))
        self.journal.observe('foothold',row)

    def test_partial_capture_replays_as_incomplete_and_unobserved_layers_stay_unknown(self):
        self.record()
        replay=RadarJournal.replay(self.directory,self.directory/'observer.pub',self.directory/'checkpoint.json')
        view=replay.view()
        self.assertEqual(view['radar']['mode'],'VERIFIED_HISTORICAL_REPLAY')
        self.assertEqual(view['radar']['run_state'],'incomplete')
        self.assertEqual(view['radar']['threat']['state'],'blocked')
        self.assertEqual([l['number'] for l in view['layers'] if l['state']!='unknown'],[2])
        self.assertEqual(view['analysis']['status'],'unavailable')
        self.assertNotIn('token',json.dumps(view))

    def test_missing_rewritten_and_truncated_source_fail_closed(self):
        self.record();path=self.directory/'events.json';original=path.read_bytes()
        for value in (b'[]',original.replace(b'blocked',b'allowed'),b'not json'):
            files.replace_private(path,value)
            with self.assertRaises((ReportDenied,InvalidSignature,ValueError)):
                self.journal.view()
        path.unlink()
        with self.assertRaises(FileNotFoundError):self.journal.view()

    def test_replay_needs_the_pinned_observer_key_and_tail(self):
        self.record()
        wrong=self.directory/'wrong.pub';files.write(wrong,Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaises(InvalidSignature):RadarJournal.replay(self.directory,wrong,self.directory/'checkpoint.json')
        files.replace_private(self.directory/'events.json',b'[]')
        with self.assertRaises(ReportDenied):RadarJournal.replay(self.directory,self.directory/'observer.pub',self.directory/'checkpoint.json')

    def test_native_counter_failure_is_never_a_block_claim(self):
        row=dict(foothold=dict(foothold(),shared_guard_namespace=True),native_guard_counters=dict(output_rejected_packets=0))
        self.assertEqual(projection('foothold',row)[0],'unknown')

    def test_treasury_source_signature_checked_before_any_visual_event(self):
        key=Ed25519PrivateKey.generate();value=dict(sequence=1,previous='0'*64,decision=dict(kind='honeytoken_access'))
        row=dict(treasury={},public_key=key.public_key().public_bytes_raw().hex(),
                 envelope=dict(value=value,signature=key.sign(EVENT_DOMAIN+canonical(value)).hex()))
        self.journal.observe('treasury',row)
        row['envelope']['value']['decision']['kind']='invented'
        with self.assertRaises(InvalidSignature):self.journal.observe('treasury',row)
        self.assertEqual(len(self.journal.snapshot()),1)

    def test_broker_forgery_and_wrong_stage_are_refused(self):
        from chakravyuh.response_broker import DOMAIN
        from chakravyuh.evidence import canonical
        key=Ed25519PrivateKey.generate();value=dict(sequence=1,previous='0'*64,state='awaiting_approval')
        row=dict(journal=[dict(value=value,signature=key.sign(DOMAIN+canonical(value)).hex())],
                 public_key=key.public_key().public_bytes_raw().hex(),denial=dict(executed=False))
        self.journal.observe('awaiting_approval',row)
        with self.assertRaisesRegex(ValueError,'stage mismatch'):self.journal.observe('approved',row)
        row['journal'][0]['value']['state']='approved'
        with self.assertRaises(InvalidSignature):self.journal.observe('approved',row)

    REQUIRED = VERIFICATION_CORE_CHECKS | VERIFICATION_MODE_CHECKS[('policy', 'OFFLINE_FIXTURE')]

    def capture(self, *, approve=True, broker_key=None, action="quarantine_instance",
                model=False):
        """One real broker request over fault-isolation doubles.

        Returns the projection row a runner would emit, the broker and its
        registry so a test can prove no duplicate native effect occurred.
        """
        treasury_key = Ed25519PrivateKey.generate()
        broker_key = broker_key or Ed25519PrivateKey.generate()
        operator = Ed25519PrivateKey.generate()
        registry, supervisor = _Registry(), _Supervisor()
        broker = Broker(
            self.directory / ('broker-' + uuid.uuid4().hex + '.sqlite'), key=broker_key,
            evidence_key=treasury_key.public_key(),
            operator_key=operator.public_key(), registry=registry,
            targets={FAMILY: {"principal": "user-b", "epoch": 1, "instance": INSTANCE}},
            verify_revocation=lambda family: {"registry_revoked": True,
                                              "protected_denied": True,
                                              "resource_handles_fenced": True},
            runtime_supervisor=supervisor, now_ns=lambda: NOW)
        self.addCleanup(broker.db.close)
        evidence_id = broker.ingest(signed(treasury_event(), treasury_key, EVENT_DOMAIN))
        request = broker.propose({"action": action, "family": FAMILY,
                                  "instance": INSTANCE, "evidence_id": evidence_id})
        if approve:
            broker.approve(request["request_id"], signed(
                {"request_id": request["request_id"], "policy": POLICY_ID,
                 "expires_ns": NOW + 10_000_000_000}, operator, APPROVAL_DOMAIN))
        broker.execute(request["request_id"])
        observed = broker.get(request["request_id"])
        required = (VERIFICATION_CORE_CHECKS | VERIFICATION_MODE_CHECKS[('model', 'OFFLINE_FIXTURE')]
                    if model else self.REQUIRED)
        row = dict(
            success=approve, broker_state=observed["state"],
            outcome=(observed.get("result") or {}).get("outcome"),
            result=observed.get("result"),
            stopped=dict(running=False, pid=0, status="exited",
                         restart_policy="no", container_id=INSTANCE),
            sibling_before={}, sibling_after={"status": 200},
            sibling_container_after=dict(running=True, status="running"),
            compromised_family_after={}, authority_after_stop={},
            checks={name: True for name in required},
            selected_request_id=request["request_id"],
            policy_request={"request_id": request["request_id"],
                            "action": action, "state": "awaiting_approval"},
            containment_target={"family": FAMILY, "instance": INSTANCE},
            analysis={"mode": "OFFLINE_FIXTURE"},
            decision_attribution={"policy_driven": {"trigger": "contain-first"},
                                  "ai_driven": {"mode": "OFFLINE_FIXTURE"}},
            journal=broker.journal(),
            public_key=broker_key.public_key().public_bytes_raw().hex(),
            verification_contract=VERIFICATION_CONTRACT_VERSION,
            rehearsal=dict(
                workflow="business-a-customer-a", interval_ns=1_000_000_000,
                slots=80, attempted=80, missed=0, failed=0, succeeded=80,
                p95_ns=100_000_000, max_ns=150_000_000,
                lead_ns=30_000_000_000, tail_ns=30_000_000_000,
                overlap_requests=10, overlap_ns=1_000_000_000,
                execution_overlap_requests=5, execution_overlap_ns=100_000_000,
                accounting_ok=True, accounting_complete=True,
                min_requests=60, max_p95_ns=1_000_000_000,
                lead_target_ns=30_000_000_000,
                tail_target_ns=30_000_000_000,
                failures=[], missed_slots=[], latency_ns=[100_000_000]))
        if model:
            row.pop("policy_request")
            row["decision_attribution"] = {"policy_driven": "not used in this run",
                                           "ai_driven": {"mode": "OFFLINE_FIXTURE"}}
            row["requests"] = [{"request_id": request["request_id"],
                                "state": "awaiting_approval",
                                "intent": {"action": action, "instance": INSTANCE}}]
        return row, broker, registry

    @staticmethod
    def rebuild(broker, values):
        """Re-sign a journal chain so a negative case is validly signed."""
        entries, previous = [], '0' * 64
        for number, value in enumerate(values, 1):
            value = dict(value, sequence=number, previous=previous)
            envelope = {"value": value,
                        "signature": broker.key.sign(BROKER_DOMAIN + canonical(value)).hex()}
            entries.append(envelope)
            previous = digest(envelope)
        return entries

    def test_verification_binds_the_signed_journal_and_never_repeats_an_effect(self):
        row, broker, registry = self.capture()
        state, facts = projection('verification', row)
        self.assertEqual(state, 'verified')
        self.assertEqual(facts['binding']['request_id'], row['selected_request_id'])
        self.assertEqual(facts['binding']['generation'], 1)
        self.assertEqual(facts['binding']['action'], 'quarantine_instance')
        self.assertEqual(facts['contract_version'], VERIFICATION_CONTRACT_VERSION)
        self.assertNotIn('unverified_reasons', facts)
        broker.execute(row['selected_request_id'])
        broker.reconcile(row['selected_request_id'])
        self.assertEqual(registry.calls, 1)

    def test_trailing_unrelated_refusal_does_not_break_the_bound_request(self):
        # The runner refuses substitute targets after containment, so the global
        # journal tail is a denial while the selected request is still verified.
        row, broker, registry = self.capture()
        broker.propose({"action": "stop_instance", "family": FAMILY,
                        "instance": "d" * 64, "evidence_id": "e" * 64})
        row['journal'] = broker.journal()
        self.assertEqual(row['journal'][-1]['value']['state'], 'denied')
        state, facts = projection('verification', row)
        self.assertEqual(state, 'verified')
        self.assertEqual(facts['binding']['state'], 'verified')

    def test_journal_history_must_show_approval_dispatch_and_no_denial(self):
        row, broker, _ = self.capture()
        values = [entry['value'] for entry in row['journal']]
        without_approval = [value for value in values if value['state'] != 'approved']
        row['journal'] = self.rebuild(broker, without_approval)
        state, facts = projection('verification', row)
        self.assertEqual(state, 'unknown')
        self.assertIn('operator approval is not in the journal', facts['unverified_reasons'])
        denied = [dict(value, state='denied') if value['state'] == 'requested' else value
                  for value in values]
        row['journal'] = self.rebuild(broker, denied)
        state, facts = projection('verification', row)
        self.assertEqual(state, 'unknown')
        self.assertIn('request was denied in the journal', facts['unverified_reasons'])
        row['journal'] = self.rebuild(broker, [dict(value, policy='0' * 64)
                                               for value in values])
        state, facts = projection('verification', row)
        self.assertEqual(state, 'unknown')
        self.assertIn('journal policy differs from the active policy',
                      facts['unverified_reasons'])

    def test_model_mode_row_binds_action_family_and_instance(self):
        row, _, _ = self.capture(model=True, action="stop_instance")
        key, required = verification_contract(row)
        self.assertEqual(key, ('model', 'OFFLINE_FIXTURE'))
        self.assertEqual(required, VERIFICATION_CORE_CHECKS
                         | VERIFICATION_MODE_CHECKS[('model', 'OFFLINE_FIXTURE')])
        state, facts = projection('verification', row)
        self.assertEqual(state, 'verified')
        self.assertEqual(facts['binding']['action'], 'stop_instance')
        self.assertEqual(facts['binding']['generation'], 1)
        # The runner carries the selected action only inside the intent record.
        wrong_action = dict(row, requests=[dict(
            row['requests'][0],
            intent=dict(row['requests'][0]['intent'], action='revoke_family'))])
        self.assertEqual(projection('verification', wrong_action)[0], 'unknown')
        wrong_family = dict(row, containment_target={'family': 'b' * 32,
                                                     'instance': INSTANCE})
        self.assertEqual(projection('verification', wrong_family)[0], 'unknown')

    def test_generation_change_between_dispatch_and_verification_is_unknown(self):
        row, broker, _ = self.capture()
        changed = [dict(value, detail=dict(value['detail'], epoch=2))
                   if value['state'] == 'verified' else value
                   for value in (entry['value'] for entry in row['journal'])]
        row['journal'] = self.rebuild(broker, changed)
        row['result'] = changed[-1]['detail']
        state, facts = projection('verification', row)
        self.assertEqual(state, 'unknown')
        self.assertIn('journal generation changed between dispatch and verification',
                      facts['unverified_reasons'])

    def test_malformed_analysis_mode_is_unknown_not_a_crash(self):
        row, _, _ = self.capture()
        state, facts = projection('verification', dict(row, analysis={'mode': ['x']}))
        self.assertEqual(state, 'unknown')
        self.assertIn('analysis mode is not a recognized contract',
                      facts['unverified_reasons'])

    def test_missing_or_contradictory_journal_is_never_success(self):
        key = Ed25519PrivateKey.generate()
        row, _, _ = self.capture(broker_key=key)
        missing = {name: value for name, value in row.items() if name != 'journal'}
        state, facts = projection('verification', missing)
        self.assertEqual(state, 'unknown')
        self.assertIn('broker journal missing', facts['unverified_reasons'])
        contradictory, _, _ = self.capture(approve=False, broker_key=key)
        forged = dict(row, journal=contradictory['journal'],
                      selected_request_id=contradictory['selected_request_id'])
        state, facts = projection('verification', forged)
        self.assertEqual(state, 'unknown')
        self.assertIn('request terminal state is not verified', facts['unverified_reasons'])
        self.assertTrue(facts['claim']['native_stop'])
        self.assertFalse(facts['claim']['journal_bound'])

    def test_substituted_journal_signature_is_refused(self):
        row, _, _ = self.capture()
        other = Ed25519PrivateKey.generate()
        row['journal'][-1] = signed(row['journal'][-1]['value'], other, BROKER_DOMAIN)
        with self.assertRaises(InvalidSignature):
            projection('verification', row)

    def test_empty_short_extra_and_non_boolean_check_sets_are_unknown(self):
        row, _, _ = self.capture()
        for change in ({}, {'native': True},
                       {name: True for name in self.REQUIRED} | {'invented': True}):
            with self.subTest(names=sorted(change)[:3]):
                self.assertEqual(
                    projection('verification', dict(row, checks=change))[0], 'unknown')
        truthy = dict(row['checks'])
        truthy['exact_workload_stopped_natively'] = 1
        self.assertEqual(
            projection('verification', dict(row, checks=truthy))[0], 'unknown')

    def test_wrong_target_generation_result_or_contract_is_unknown(self):
        row, _, _ = self.capture()
        for change in (
                {'containment_target': {'family': FAMILY, 'instance': 'd' * 64}},
                {'selected_request_id': 'a' * 64},
                {'policy_request': {'request_id': row['selected_request_id'],
                                    'action': 'stop_instance', 'state': 'awaiting_approval'}},
                {'stopped': dict(row['stopped'], pid=4321)},
                {'stopped': dict(row['stopped'], pid=False)},
                {'result': dict(row['result'], epoch=2)},
                {'result': dict(row['result'], instance='d' * 64)},
                {'outcome': 'INTRUSION_NEUTRALIZED'},
                {'broker_state': 'executed'},
                {'success': False},
                {'verification_contract': 0},
                {'analysis': {'mode': 'LIVE_PROVIDER'}}):
            with self.subTest(change=sorted(change)):
                self.assertEqual(
                    projection('verification', dict(row, **change))[0], 'unknown')

    def test_rehearsal_summary_must_match_its_checks(self):
        row, _, _ = self.capture()
        self.assertEqual(projection('verification', row)[0], 'verified')
        for change in (
                {'rehearsal': None},
                {'rehearsal': dict(row['rehearsal'], failed=1)},
                {'rehearsal': dict(row['rehearsal'], missed=1)},
                {'rehearsal': dict(row['rehearsal'], p95_ns=2_000_000_000)},
                {'rehearsal': dict(row['rehearsal'], execution_overlap_requests=0)},
                {'rehearsal': dict(row['rehearsal'], attempted=59)},
                {'rehearsal': dict(row['rehearsal'], accounting_complete=False)}):
            with self.subTest(change=sorted(change)):
                self.assertEqual(
                    projection('verification', dict(row, **change))[0], 'unknown')
        incomplete = {name: value for name, value in row['rehearsal'].items()
                      if name != 'p95_ns'}
        self.assertEqual(
            projection('verification', dict(row, rehearsal=incomplete))[0], 'unknown')

    def test_rehearsal_checks_must_be_a_check_set(self):
        row, _, _ = self.capture()
        for bad in ([True], "all true", 7, None):
            with self.subTest(checks=bad):
                state, facts = projection('verification', dict(row, checks=bad))
                self.assertEqual(state, 'unknown')
        self.assertTrue(facts.get('unverified_reasons'))

    def test_rehearsal_cannot_lower_the_locked_envelope(self):
        row, _, _ = self.capture()
        lowered = dict(row['rehearsal'], min_requests=0, lead_target_ns=0,
                       tail_target_ns=0, max_p95_ns=10 ** 18, attempted=0,
                       lead_ns=0, tail_ns=0, p95_ns=0)
        state, facts = projection('verification', dict(row, rehearsal=lowered))
        self.assertEqual(state, 'unknown')
        self.assertTrue(any('locked envelope' in reason
                            for reason in facts['unverified_reasons']))

    def test_rehearsal_summary_values_must_have_the_locked_types(self):
        row, _, _ = self.capture()
        for change in ({'interval_ns': 2_000_000_000},
                       {'attempted': '82'},
                       {'execution_overlap_requests': '17'}):
            with self.subTest(change=sorted(change)):
                summary = dict(row['rehearsal'], **change)
                self.assertEqual(
                    projection('verification', dict(row, rehearsal=summary))[0],
                    'unknown')

    def test_empty_live_journal_is_pending(self):
        view = self.journal.view()
        self.assertEqual(view['freshness']['status'], 'pending')
        self.assertIsNone(view['freshness']['event_ns'])

    def test_freshness_uses_the_latest_signed_event_and_can_expire(self):
        self.record()
        view = self.journal.view()
        latest = max(event['recorded_ns'] for event in view['timeline'])
        self.assertEqual(view['observed_at_ns'], latest)
        self.assertEqual(view['freshness']['event_ns'], latest)
        self.assertEqual(view['freshness']['status'], 'fresh')
        self.assertEqual(view['mode'], 'LIVE_CAPTURE')
        with patch('chakravyuh.threat_radar.time.time_ns',
                   return_value=latest + 7_000_000_000):
            stale = self.journal.view()
        self.assertEqual(stale['freshness']['status'], 'stale')
        self.assertEqual(stale['observed_at_ns'], latest)

    def test_replay_freshness_is_replay_not_live(self):
        self.record()
        replay = RadarJournal.replay(self.directory, self.directory/'observer.pub',
                                     self.directory/'checkpoint.json')
        view = replay.view()
        self.assertEqual(view['freshness']['status'], 'replay')
        self.assertEqual(view['mode'], 'VERIFIED_HISTORICAL_REPLAY')

    def test_failed_run_freshness_is_failed(self):
        self.journal.observe('finished', dict(
            component_result='FAIL', checks={}, cleanup_errors=[],
            cleanup_remaining={}, source_revision='x', source_inputs={},
            error_type='RuntimeFailure', live_provider_calls=0,
            requested_analysis_mode='OFFLINE_FIXTURE', drona='OFFLINE_FIXTURE'))
        view = self.journal.view()
        self.assertEqual(view['freshness']['status'], 'failed')
        self.assertEqual(view['radar']['run_state'], 'failed')

    def test_absent_analysis_keeps_native_facts_but_is_not_success(self):
        row, _, _ = self.capture()
        state, facts = projection('verification', dict(row, analysis=None))
        self.assertEqual(state, 'unknown')
        self.assertEqual(facts['analysis_status'], 'unavailable')
        self.assertTrue(facts['claim']['native_stop'])
        self.assertTrue(facts['claim']['journal_bound'])
        self.assertFalse(facts['claim']['contract_recognized'])
        self.assertFalse(facts['claim']['analysis_recorded'])
        self.assertFalse(facts['claim']['checks_complete'])
        key = Ed25519PrivateKey.generate()
        foil = signed(foothold_value(recorded_ns=NOW), key, OBSERVATION_DOMAIN)
        state, analysis = projection('analysis', dict(
            observations=[{}, {'envelope': foil}],
            foothold_key=key.public_key().public_bytes_raw().hex(),
            analysis_error='TimeoutError: slow'))
        self.assertEqual(state, 'unknown')
        self.assertEqual(analysis['analysis_status'], 'unavailable')
        self.assertEqual(analysis['error_type'], 'TimeoutError: slow')

    def test_legacy_capture_is_shown_as_unverified_not_verified(self):
        row, _, _ = self.capture()
        legacy = {name: value for name, value in row.items() if name != 'verification_contract'}
        self.journal.observe('verification', legacy)
        view = self.journal.view()
        event = view['timeline'][-1]
        self.assertEqual(event['outcome'], 'unknown')
        self.assertTrue(event['legacy'])
        self.assertIn('legacy capture', event['kind'])
        self.assertIn('verification', view['radar']['legacy_stages'])
        self.assertIn('containment claims are unverified', view['radar']['warning'])

    def policy_row(self):
        from chakravyuh import contain_first
        treasury, observer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        treasury_envelope = signed(treasury_event(recorded_ns=NOW), treasury, EVENT_DOMAIN)
        foothold_envelope = signed(foothold_value(recorded_ns=NOW), observer,
                                   OBSERVATION_DOMAIN)
        decision = contain_first.evaluate(
            target={"family": FAMILY, "principal": "user-b", "epoch": 1,
                    "instance": INSTANCE},
            treasury_envelope=treasury_envelope, foothold_envelope=foothold_envelope,
            treasury_key=treasury.public_key(), observer_key=observer.public_key(),
            now_ns=lambda: NOW)
        self.assertTrue(decision['qualifies'])
        return dict(
            policy=decision, target={"family": FAMILY, "instance": INSTANCE},
            treasury_evidence_id=digest(treasury_envelope),
            foothold_evidence_sha256=digest(foothold_envelope),
            foothold_envelope=foothold_envelope, treasury_envelope=treasury_envelope,
            foothold_key=observer.public_key().public_bytes_raw().hex(),
            treasury_key=treasury.public_key().public_bytes_raw().hex(),
            policy_contract=VERIFICATION_CONTRACT_VERSION)

    def test_policy_trigger_binds_derived_digests_and_tampering_is_unknown(self):
        from chakravyuh import contain_first
        row = self.policy_row()
        self.assertEqual(projection('policy_trigger', row)[0], 'observed')
        decision = row['policy']
        for change in (
                {'policy': dict(decision, policy_version=contain_first.TRIGGER['version'] + 1)},
                {'policy': dict(decision, policy_id='0' * 64)},
                {'policy': dict(decision, action='revoke_family')},
                {'policy': dict(decision, qualifies=False)},
                {'policy': dict(decision, instance='d' * 64)},
                {'policy': dict(decision, family='b' * 32)},
                {'policy': dict(decision, treasury_evidence_id='0' * 64)},
                {'policy': dict(decision, foothold_evidence_sha256='0' * 64)},
                {'policy': dict(decision, checks={'target_registered': False})},
                {'policy': dict(decision, checks={})},
                {'treasury_evidence_id': '0' * 64},
                {'foothold_evidence_sha256': '0' * 64},
                {'policy_contract': 0}):
            with self.subTest(change=sorted(change)):
                self.assertEqual(
                    projection('policy_trigger', dict(row, **change))[0], 'unknown')
        # A different but validly signed foothold must not satisfy the decision.
        other = Ed25519PrivateKey.generate()
        replacement = signed(foothold_value(resource='other', recorded_ns=NOW),
                             other, OBSERVATION_DOMAIN)
        substituted = dict(row, foothold_envelope=replacement,
                           foothold_key=other.public_key().public_bytes_raw().hex(),
                           foothold_evidence_sha256=digest(replacement))
        self.assertEqual(projection('policy_trigger', substituted)[0], 'unknown')
        self.journal.observe('policy_trigger', row)
        view = self.journal.view()
        self.assertEqual(view['timeline'][-1]['stage'], 'policy_trigger')
        self.assertEqual(view['timeline'][-1]['facts']['decision_source'],
                         'deterministic policy (no model recommendation)')
        self.assertEqual(view['timeline'][-1]['kind'],
                         'Deterministic trigger qualified · exact workload')
        self.journal.observe('policy_trigger', dict(row, policy=dict(decision, instance='d' * 64)))
        view = self.journal.view()
        self.assertEqual(view['timeline'][-1]['outcome'], 'unknown')
        self.assertEqual(view['timeline'][-1]['kind'],
                         'Deterministic trigger not accepted · evidence mismatch')

    def test_signed_originals_preserve_large_integer_bytes(self):
        key=Ed25519PrivateKey.generate()
        value=dict(sequence=1,previous='0'*64,decision=dict(kind='honeytoken_access',recorded_ns=1794801234567890123))
        envelope=dict(value=value,signature=key.sign(EVENT_DOMAIN+canonical(value)).hex())
        self.journal.observe('treasury',dict(treasury={},public_key=key.public_key().public_bytes_raw().hex(),envelope=envelope))
        view=self.journal.view()
        original=next(iter(view['supporting_evidence'].values()))
        self.assertEqual(original,canonical(envelope).decode())
        restored=json.loads(original)
        key.public_key().verify(bytes.fromhex(restored['signature']),EVENT_DOMAIN+canonical(restored['value']))

    def test_export_verifies_with_published_report_key_and_pinned_source_tail(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from chakravyuh.incident_report import Source, verify
        from chakravyuh.threat_radar import DOMAIN
        from chakravyuh.radar_demo import RadarServer
        self.record()
        replay=RadarJournal.replay(self.directory,self.directory/'observer.pub',self.directory/'checkpoint.json')
        server_directory=self.directory/'server';server_directory.mkdir(mode=0o700)
        server=RadarServer(replay,server_directory)
        try:
            account=server.api.authenticate('Bearer '+server.token)
            status,report,_=server.api.dispatch(account,'GET','/api/incidents/'+replay.incident+'/report',None)
            self.assertEqual(status,200)
            report_key=Ed25519PublicKey.from_public_bytes(Path(server.metadata['report_key']).read_bytes())
            verified=verify(report,report_key,{'radar':Source(replay.public_key,DOMAIN,'runtime',lambda v:v['incident']==replay.incident)}, {'radar':replay.tail})
            self.assertEqual(verified['integrity'],'VERIFIED')
            from chakravyuh.operator_api import APIError
            with self.assertRaises(APIError):
                server.api.dispatch(account,'POST','/api/incidents/'+replay.incident+'/execute',{})
        finally:server.close()

    def test_failed_observer_cannot_suppress_native_failure_report(self):
        import contextlib
        import io
        from unittest.mock import patch
        from chakravyuh.exhibition_thirdparty import run
        output=io.StringIO()
        def failed_observer(*_):raise OSError('presentation storage unavailable')
        with patch('chakravyuh.exhibition_thirdparty.runtime.run',return_value='test-revision'), \
             patch('chakravyuh.exhibition_thirdparty.runtime.preflight',side_effect=RuntimeError('no runtime')), \
             contextlib.redirect_stdout(output):
            with self.assertRaises(OSError):run(observer=failed_observer)
        report=json.loads(output.getvalue())
        self.assertEqual(report['component_result'],'FAIL')
        self.assertEqual(report['error_type'],'RuntimeError')

    def test_live_receipt_controls_mode_labels_and_preserves_originals(self):
        from chakravyuh.exhibition_live import OBSERVATION_DOMAIN, sign
        key=Ed25519PrivateKey.generate()
        foil=sign(dict(kind='audit_record',outcome='verified',recorded_ns=1794801234567890123),key,OBSERVATION_DOMAIN)
        receipt=dict(http_status=200,provider_response_received=True,worker_cleanup_verified=True)
        a=dict(mode='LIVE_PROVIDER',provider='sarvam',model='unit-model',status='analysis_only',narrative='Untrusted live analysis.',
               evidence_ids=['eid-1'],recommendations=[dict(action='stop_instance',evidence_id='eid-1')],
               provider_record=dict(mode='LIVE_PROVIDER',provider='sarvam',model='unit-model',calls=1,receipt=receipt,secret_output_matches=0,live_analysis_verified=True))
        row=dict(analysis=a,requests=[],observations=[{},dict(envelope=foil)],foothold_key=key.public_key().public_bytes_raw().hex())
        self.journal.observe('analysis',row)
        view=self.journal.view()
        self.assertEqual(view['analysis_mode'],'LIVE_PROVIDER')
        self.assertEqual(view['analysis']['status'],'live_provider')
        self.assertIn('DRONA live provider analysis',view['timeline'][-1]['kind'])
        self.assertIn('receipt-verified live',view['radar']['warning'])
        self.assertNotIn('DRONA is offline',view['radar']['warning'])
        a['narrative']='UNVERIFIED-PROVIDER-TEXT'
        a['provider_record']['receipt']={}
        self.journal.observe('analysis',row)
        view=self.journal.view()
        self.assertEqual(view['analysis_mode'],'LIVE_UNVERIFIED')
        self.assertEqual(view['timeline'][-1]['outcome'],'unknown')
        self.assertEqual(view['analysis']['status'],'unavailable')
        self.assertNotIn('UNVERIFIED-PROVIDER-TEXT',(self.directory/'events.json').read_text())
        self.assertNotIn('UNVERIFIED-PROVIDER-TEXT',json.dumps(view))
        self.assertEqual(view['analysis']['narrative'],'Live provider analysis unavailable or unverified.')
        self.assertEqual(view['analysis']['recommendations'],[])
        self.assertEqual(view['analysis']['evidence_ids'],[])
        self.assertEqual(view['timeline'][-1]['facts']['requests'],[])

    def test_unverified_live_text_is_absent_from_signed_export(self):
        from chakravyuh.exhibition_live import OBSERVATION_DOMAIN, sign
        from chakravyuh.radar_demo import RadarServer
        key=Ed25519PrivateKey.generate()
        foil=sign(dict(kind='audit_record',outcome='observed'),key,OBSERVATION_DOMAIN)
        a=dict(mode='LIVE_PROVIDER',provider='sarvam',model='unit-model',status='analysis_only',
               narrative='UNVERIFIED-EXPORT-TEXT',evidence_ids=['eid-1'],
               recommendations=[dict(action='stop_instance',evidence_id='eid-1')],
               provider_record=dict(mode='LIVE_PROVIDER',provider='sarvam',model='unit-model',calls=1,
                   receipt={},secret_output_matches=0,live_analysis_verified=False))
        row=dict(analysis=a,requests=[dict(action='stop_instance')],observations=[{},dict(envelope=foil)],
                 foothold_key=key.public_key().public_bytes_raw().hex())
        self.journal.observe('analysis',row)
        replay=RadarJournal.replay(self.directory,self.directory/'observer.pub',self.directory/'checkpoint.json')
        server_directory=self.directory/'server';server_directory.mkdir(mode=0o700)
        server=RadarServer(replay,server_directory)
        try:
            account=server.api.authenticate('Bearer '+server.token)
            status,report,_=server.api.dispatch(account,'GET','/api/incidents/'+replay.incident+'/report',None)
            self.assertEqual(status,200)
            self.assertNotIn('UNVERIFIED-EXPORT-TEXT',json.dumps(report))
        finally:server.close()
