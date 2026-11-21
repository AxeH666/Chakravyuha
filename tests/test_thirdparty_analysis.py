import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from chakravyuh import backup_store as files, runtime
from chakravyuh.drona import DronaError
from chakravyuh.drona_receipts import redacted_response
from chakravyuh.evidence import canonical
from chakravyuh.thirdparty_analysis import LiveAnalysis
from chakravyuh.threat_radar import live_analysis_verified
from tests.test_drona import fixture_config
from tests import test_drona as fixture_module
from tests.test_drona_cost import policy, payload


class LiveThirdpartyTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.tmp=tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);(self.root/'evaluation').mkdir(mode=0o700)
        self.config=fixture_config(self.root,cost_policy=policy(),max_calls=2,provider='unit-live-provider',endpoint='https://fixture.invalid/v1/chat/completions')
        files.write(self.root/'live-config.json',self.config)
        files.write(self.root/'fixture.key',b'fixture-only-key-never-an-external-credential')
        self.fixture=fixture_module.DronaTests();self.fixture.setUp()

    def open(self):
        value=LiveAnalysis(self.root);self.addCleanup(value.close);return value

    def test_preflight_makes_no_call_and_preserves_lease_and_pending_attempt(self):
        with patch('chakravyuh.thirdparty_analysis.ChatCompletions',side_effect=AssertionError('network constructor during preflight')):
            session=self.open();self.assertEqual(session.before['attempts'],0)
            with self.assertRaises(BlockingIOError):LiveAnalysis(self.root)
            session.budget.reserve(payload(self.config));session.close()
            with self.assertRaisesRegex(ValueError,'pending'):LiveAnalysis(self.root)
        import sqlite3
        con=sqlite3.connect(self.root/'usage.sqlite');self.addCleanup(con.close)
        self.assertEqual(con.execute('select attempts from budget').fetchone()[0],1)
        self.assertEqual(con.execute('select state from receipts').fetchone()[0],'pending_unknown')

    def transport(self, bad_schema=False, status=200, echo=None, worker_cleanup_verified=True):
        def factory(config,budget):
            def call(messages):
                raw=canonical(dict(model=config['model'],messages=messages,max_tokens=config['max_output_tokens'],stream=False,n=1))
                for marker in ('never-forward-this-credential','never-forward-this-private-record'):
                    self.assertNotIn(marker,raw.decode())
                attempt=budget.reserve(raw)
                eid=json.loads(messages[1]['content'])['observations'][0]['evidence_id']
                content='bad schema' if bad_schema else json.dumps(dict(narrative=echo or 'Recorded scoped evidence.',uncertainty='Controlled test; independent approval required.',evidence_ids=[eid],recommendations=[dict(action='stop_instance',evidence_id=eid)]))
                body=canonical(dict(choices=[dict(message=dict(content=content),finish_reason='stop')]))
                budget.finish(attempt,dict(http_status=status,provider_response_received=True,worker_cleanup_verified=worker_cleanup_verified,response_truncated=False,response=redacted_response(body,'fixture-key'),usage=dict(status='PROVIDER_REPORTED',prompt_tokens=50,completion_tokens=20,total_tokens=70,cached_tokens=0)))
                if status!=200:raise DronaError('fixture refusal')
                return content
            return call
        return factory

    def test_real_redactor_one_attempt_receipt_and_no_automatic_retry(self):
        session=self.open()
        with patch('chakravyuh.thirdparty_analysis.ChatCompletions',side_effect=self.transport()):
            a,r=session.assess(self.fixture.sources,self.fixture.batch,['never-forward-this-credential'])
            self.assertTrue(r['live_analysis_verified']);self.assertEqual(r['calls'],1)
            claimed=dict(a,mode='LIVE_PROVIDER',provider_record=r)
            self.assertTrue(live_analysis_verified(claimed))
            for changed in [dict(r,calls=0),dict(r,receipt={}),dict(r,secret_output_matches=None),dict(r,live_analysis_verified=False)]:
                self.assertFalse(live_analysis_verified(dict(claimed,provider_record=changed)))
            with self.assertRaisesRegex(ValueError,'no retry'):session.assess(self.fixture.sources,self.fixture.batch,[])
        self.assertEqual(session.budget.db.execute('select attempts from budget').fetchone()[0],1)

    def test_schema_failure_and_http_refusal_remain_charged_and_unverified(self):
        for bad,status in [(True,200),(False,503)]:
            with self.subTest(bad=bad,status=status):
                session=self.open()
                with patch('chakravyuh.thirdparty_analysis.ChatCompletions',side_effect=self.transport(bad,status)):
                    a,r=session.assess(self.fixture.sources,self.fixture.batch,[])
                    self.assertFalse(r['live_analysis_verified']);self.assertEqual(r['calls'],1)
                    self.assertEqual(a['recommendations'],[])
                    with self.assertRaises(ValueError):session.assess(self.fixture.sources,self.fixture.batch,[])
                session.close()

    def test_live_flag_without_receipt_or_local_protocol_fixture_is_not_live(self):
        self.assertFalse(live_analysis_verified(dict(mode='LIVE_PROVIDER',status='analysis_only',provider='sarvam')))
        config=fixture_config(self.root,cost_policy=policy())
        files.replace_private(self.root/'live-config.json',canonical(config))
        with self.assertRaisesRegex(ValueError,'fixtures cannot'):LiveAnalysis(self.root)

    def test_explicit_live_mode_cannot_multiply_trials(self):
        from chakravyuh.exhibition_thirdparty import run
        with self.assertRaisesRegex(ValueError,'one trial'):run(2,live_root=self.root)

    def test_nonzero_and_unknown_secret_scans_withhold_text_and_recommendations(self):
        marker='synthetic-protected-canary-must-stay-private'
        for force_unknown in (False,True):
            with self.subTest(force_unknown=force_unknown):
                session=self.open()
                import contextlib
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch('chakravyuh.thirdparty_analysis.ChatCompletions',side_effect=self.transport(echo=marker)))
                    if force_unknown:stack.enter_context(patch('chakravyuh.thirdparty_analysis.exhibition_live.response_secret_scan',return_value=None))
                    a,r=session.assess(self.fixture.sources,self.fixture.batch,[marker])
                self.assertFalse(r['live_analysis_verified'])
                self.assertEqual(r['secret_output_matches'],None if force_unknown else 1)
                self.assertNotIn(marker,json.dumps(a))
                self.assertEqual(a['recommendations'],[])
                self.assertEqual(a['evidence_ids'],[])
                self.assertEqual(a['status'],'analysis_unavailable')
                stored=session.budget.db.execute('select result from receipts order by attempt desc limit 1').fetchone()[0]
                self.assertIn(marker,stored)
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from chakravyuh.exhibition_live import sign, OBSERVATION_DOMAIN
                from chakravyuh.threat_radar import RadarJournal
                directory=self.root/('observer-'+str(force_unknown));directory.mkdir(mode=0o700)
                key=Ed25519PrivateKey.generate();foil=sign(dict(kind='audit_record',outcome='observed'),key,OBSERVATION_DOMAIN)
                journal=RadarJournal(directory,'a'*32)
                journal.observe('analysis',dict(analysis=dict(a,mode='LIVE_PROVIDER',provider_record=r),requests=[],
                    observations=[{},dict(envelope=foil)],foothold_key=key.public_key().public_bytes_raw().hex()))
                self.assertNotIn(marker,(directory/'events.json').read_text())
                self.assertNotIn(marker,json.dumps(journal.view()))
                session.close()

    def test_zero_match_scan_with_unverified_receipt_withholds_text_and_recommendations(self):
        marker='provider-controlled-text-must-not-publish'
        session=self.open()
        with patch('chakravyuh.thirdparty_analysis.ChatCompletions',
                   side_effect=self.transport(echo=marker,worker_cleanup_verified=False)):
            a,r=session.assess(self.fixture.sources,self.fixture.batch,[])
        self.assertFalse(r['live_analysis_verified'])
        self.assertEqual(r['secret_output_matches'],0)
        self.assertNotIn(marker,json.dumps(a))
        self.assertEqual(a['status'],'analysis_unavailable')
        self.assertEqual(a['recommendations'],[])
        self.assertEqual(a['proposed_recommendations'],[])
        self.assertEqual(a['evidence_ids'],[])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from chakravyuh.exhibition_live import sign, OBSERVATION_DOMAIN
        from chakravyuh.threat_radar import RadarJournal
        directory=self.root/'observer-unverified';directory.mkdir(mode=0o700)
        key=Ed25519PrivateKey.generate();foil=sign(dict(kind='audit_record',outcome='observed'),key,OBSERVATION_DOMAIN)
        journal=RadarJournal(directory,'d'*32)
        journal.observe('analysis',dict(analysis=dict(a,mode='LIVE_PROVIDER',provider_record=r),requests=[],
            observations=[{},dict(envelope=foil)],foothold_key=key.public_key().public_bytes_raw().hex()))
        self.assertNotIn(marker,(directory/'events.json').read_text())
        view=journal.view()
        self.assertNotIn(marker,json.dumps(view))
        self.assertEqual(view['analysis_mode'],'LIVE_UNVERIFIED')
        self.assertEqual(view['analysis']['narrative'],'Live provider analysis unavailable or unverified.')
        self.assertEqual(view['analysis']['recommendations'],[])
        self.assertEqual(view['analysis']['evidence_ids'],[])
        session.close()

    def test_scan_exception_propagates_and_publishes_nothing(self):
        marker='synthetic-canary-scan-raise'
        session=self.open()
        with patch('chakravyuh.thirdparty_analysis.ChatCompletions',side_effect=self.transport(echo=marker)), \
             patch('chakravyuh.thirdparty_analysis.exhibition_live.response_secret_scan',
                   side_effect=TypeError('scan unavailable')):
            with self.assertRaises(TypeError):
                session.assess(self.fixture.sources,self.fixture.batch,[marker])
        stored=session.budget.db.execute('select result from receipts order by attempt desc limit 1').fetchone()[0]
        self.assertIn(marker,stored)
        session.close()

    def test_live_preflight_failure_is_never_reported_as_offline(self):
        import contextlib,io
        from chakravyuh.exhibition_thirdparty import run
        output=io.StringIO()
        with patch('chakravyuh.thirdparty_analysis.LiveAnalysis',side_effect=ValueError('synthetic preflight refusal')), \
             patch('chakravyuh.exhibition_thirdparty.runtime.run',return_value='fixture-revision'),contextlib.redirect_stdout(output):
            code=run(live_root=self.root, attempt_directory=self.root/'attempts')
        report=json.loads(output.getvalue())
        self.assertEqual(code,1)
        self.assertEqual(report['drona'],'LIVE_PROVIDER_REQUESTED')
        self.assertEqual(report['requested_analysis_mode'],'LIVE_PROVIDER')
        self.assertEqual(report['live_provider_calls'],0)
