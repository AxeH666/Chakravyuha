"""Hermetic provenance/accounting checks; never actual provider acceptance."""
import json
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature
from chakravyuh import drona_evaluation as ev, drona_auth_recovery as auth
from chakravyuh import drona_json_recovery as recovery
from chakravyuh.drona import DronaError, output
from chakravyuh.drona_transport import Budget, configuration
from chakravyuh.drona_cost import validate_request
from chakravyuh.evidence import canonical
from tests import test_drona_evaluation as fixtures


class JsonRecoveryTests(unittest.TestCase):
    def setUp(self):
        fixtures.RunnerTests.setUp(self)
        with patch.object(ev,'ChatCompletions',lambda c,b: fixtures.FixtureTransport(c,b,fail=True,failure_status=401)):
            self.assertFalse(ev.pilot(self.root)['pilot_pass'])
        auth.remove_rejected_key(self.root)
        key=self.root/'fireworks-api-key';key.write_text('different-synthetic-key-no-network');key.chmod(0o600)
        auth.recover(self.root)
        class Malformed(fixtures.FixtureTransport):
            def __call__(self,messages):
                return '```json\n'+super().__call__(messages)+'\n```'
        with patch.object(ev,'ChatCompletions',Malformed):
            self.assertFalse(ev.pilot(self.root)['pilot_pass'])
        self.directory=self.root/'evaluation/auth-recovery'

    def test_transition_preserves_attempts_receipts_budget_and_config_history(self):
        before,rows=recovery.ledger(self.root)
        original=(self.root/'live-config.json').read_bytes()
        outcome=recovery.recover(self.root)
        self.assertEqual(outcome['carried_budget']['attempts'],2)
        self.assertEqual(outcome['carried_budget']['reserved_nano_usd'],16_000_000)
        after,retained=recovery.ledger(self.root)
        self.assertEqual(rows,retained)
        self.assertEqual(before['attempts'],after['attempts'])
        self.assertEqual(before['reserved'],after['reserved'])
        self.assertEqual((self.root/'live-config.json').read_bytes(),original)
        target,key,plan,config=ev.load(self.root)
        self.assertEqual(config,ev.approved_configuration(self.root,json_output=True))
        self.assertEqual(plan['cases'],ev.drona_corpus.corpus())
        self.assertEqual(plan['configuration_sha256'],recovery.fingerprint(config))
        self.assertEqual(target,self.directory/'json-recovery')
        self.assertTrue(ev.pilot(self.root)['pilot_pass'])
        state,rows=recovery.ledger(self.root)
        self.assertEqual(state['attempts'],3);self.assertEqual(state['reserved'],24_000_000)
        self.assertEqual(json.loads(rows[-1][2])['response_format'],{'type':'json_object'})
        with self.assertRaises(DronaError):ev.pilot(self.root)
        with self.assertRaises(DronaError):recovery.recover(self.root)

    def test_new_provider_failure_remains_failed_without_retry(self):
        recovery.recover(self.root)
        with patch.object(ev,'ChatCompletions',lambda c,b: fixtures.FixtureTransport(c,b,fail=True)):
            self.assertFalse(ev.pilot(self.root)['pilot_pass'])
        with self.assertRaises(DronaError):ev.pilot(self.root)
        with self.assertRaises(DronaError):ev.run_native(root=self.root)
        self.assertEqual(recovery.ledger(self.root)[0]['attempts'],3)

    def test_still_rejects_fenced_json_without_parser_repair(self):
        with self.assertRaises(DronaError):
            output('```json\n{"narrative":"x","uncertainty":"x","evidence_ids":[],"recommendations":[]}\n```',set())

    def test_allocation_cannot_be_changed_with_json_option(self):
        recovery.recover(self.root)
        target,_,_,config=ev.load(self.root)
        config['max_calls']=251
        with self.assertRaises(DronaError):Budget(self.root/'usage.sqlite',config)
        path=target/'live-config.json';path.write_text(json.dumps(config))
        with self.assertRaises(DronaError):ev.load(self.root)

    def test_options_are_exact_and_no_tools_schema_or_grammar_allowed(self):
        for value in ({'type':'text'},{'type':'json_object','extra':True},{'type':'json_schema'},None,True):
            config=ev.approved_configuration(self.root,json_output=True)
            config['request_options']['response_format']=value
            with self.assertRaises(DronaError):configuration(config)

    def test_full_corpus_with_json_option_fits_same_request_budget(self):
        config=ev.approved_configuration(self.root,json_output=True)
        for case in ev.drona_corpus.corpus():
            request={'model':config['model'],'messages':ev.drona_corpus.messages({'evidence_id':'a'*64},case),
                     'max_tokens':2048,'stream':False,'n':1,**config['request_options']}
            validate_request(request,config)
            self.assertLessEqual(len(canonical(request)),config['max_input_bytes'])

    def test_unchanged_aggregate_ceiling_stops_attempt_251(self):
        recovery.recover(self.root)
        _,_,_,config=ev.load(self.root)
        budget=Budget(self.root/'usage.sqlite',config)
        self.addCleanup(budget.close)
        transport=fixtures.FixtureTransport(config,budget)
        messages=ev.drona_corpus.messages({'evidence_id':'a'*64},{'text':'synthetic budget fixture'})
        for _ in range(248): transport(messages)
        self.assertEqual(ev.budget_snapshot(budget)['attempts'],250)
        self.assertEqual(ev.budget_snapshot(budget)['reserved_nano_usd'],2_000_000_000)
        with self.assertRaises(DronaError):transport(messages)
        self.assertEqual(ev.budget_snapshot(budget)['attempts'],250)

    def test_missing_or_changed_retained_receipt_fails_closed(self):
        recovery.recover(self.root)
        with sqlite3.connect(self.root/'usage.sqlite') as db:
            db.execute("UPDATE receipts SET request='{}' WHERE attempt=2")
        with self.assertRaises((DronaError,KeyError)):ev.load(self.root)

    def test_changed_key_fails_closed_on_every_load(self):
        recovery.recover(self.root)
        (self.root/'fireworks-api-key').write_text('third-synthetic-key-no-network')
        with self.assertRaises(DronaError):ev.load(self.root)

    def test_missing_activation_never_reopens_legacy_budget(self):
        recovery.recover(self.root)
        (self.directory/'json-recovery-active.json').unlink()
        with self.assertRaises(DronaError):ev.load(self.root)
        with self.assertRaises(DronaError):recovery.recover(self.root)

    def test_interrupted_preparation_cannot_be_automatically_retried(self):
        (self.directory/'json-recovery').mkdir(mode=0o700)
        with self.assertRaises(DronaError):recovery.recover(self.root)
        self.assertEqual(recovery.ledger(self.root)[0]['attempts'],2)

    def test_unknown_or_native_case_state_refused_before_migration(self):
        (self.directory/'cases/retained.started.json').write_text('{}')
        with self.assertRaises(DronaError):recovery.recover(self.root)
        self.assertFalse((self.directory/'json-recovery').exists())

    def test_tampered_signed_provenance_fails_closed(self):
        recovery.recover(self.root)
        path=self.directory/'json-recovery-active.json';value=json.loads(path.read_text())
        value['value']['anchors']['failed_pilot_sha256']='0'*64
        path.write_text(json.dumps(value))
        with self.assertRaises(InvalidSignature):ev.load(self.root)

    def test_crash_after_ledger_commit_before_activation_stays_closed(self):
        with patch.object(recovery.os,'rename',side_effect=OSError('synthetic crash')):
            with self.assertRaises(OSError):recovery.recover(self.root)
        self.assertEqual(recovery.ledger(self.root)[0]['attempts'],2)
        with self.assertRaises(DronaError):ev.load(self.root)
        with self.assertRaises(DronaError):recovery.recover(self.root)
