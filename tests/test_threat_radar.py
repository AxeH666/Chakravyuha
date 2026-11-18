"""Presentation integrity and authority boundaries; not native acceptance."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from chakravyuh.evidence import canonical
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.threat_radar import RadarJournal, projection
from chakravyuh.incident_report import ReportDenied
from chakravyuh.treasury import EVENT_DOMAIN
from tests.test_exhibition_thirdparty import foothold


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

    def test_reported_success_without_native_stop_does_not_show_contained(self):
        row=dict(checks={'native':True},success=True,result=dict(runtime_stopped=True,guard_quarantined=True),
                 broker_state='verified',outcome='AGENT_INSTANCE_TERMINATED',stopped=dict(running=False,pid=0,status='exited',restart_policy='no'),
                 sibling_before={},sibling_after={},sibling_container_after=dict(running=True,status='running'),
                 compromised_family_after={},authority_after_stop={})
        self.assertEqual(projection('verification',row)[0],'verified')
        for change in ({'success':False},{'stopped':dict(row['stopped'],running=True)}, {'checks':{'native':False}}, {'broker_state':'executing'}):
            with self.subTest(change=change):self.assertEqual(projection('verification',dict(row,**change))[0],'unknown')

    def test_policy_trigger_is_recorded_and_tampering_is_unknown(self):
        from chakravyuh import contain_first
        family='a'*32;instance='c'*64;evidence='e'*64
        decision=dict(policy=contain_first.TRIGGER['name'],policy_id=contain_first.TRIGGER_ID,
                      policy_version=contain_first.TRIGGER['version'],action='quarantine_instance',
                      qualifies=True,reason='verified target-bound native compromise',
                      checks={'target_registered':True,'treasury_signature_verified':True},
                      family=family,instance=instance,treasury_evidence_id=evidence,
                      foothold_evidence_sha256='f'*64)
        row=dict(policy=decision,target=dict(family=family,instance=instance),
                 treasury_evidence_id=evidence,foothold_evidence_sha256='f'*64)
        self.assertEqual(projection('policy_trigger',row)[0],'observed')
        for change in ({'policy_id':'0'*64},{'action':'revoke_family'},{'qualifies':False},
                       {'instance':'d'*64},{'family':'b'*32},
                       {'policy_version':contain_first.TRIGGER['version']+1},
                       {'foothold_evidence_sha256':'0'*64},
                       {'checks':{'target_registered':False}},
                       {'checks':{}}):
            with self.subTest(change=change):
                changed=dict(row,policy=dict(decision,**change))
                self.assertEqual(projection('policy_trigger',changed)[0],'unknown')
        changed=dict(row,treasury_evidence_id='0'*64)
        self.assertEqual(projection('policy_trigger',changed)[0],'unknown')
        changed=dict(row,foothold_evidence_sha256='0'*64)
        self.assertEqual(projection('policy_trigger',changed)[0],'unknown')
        self.journal.observe('policy_trigger',row)
        view=self.journal.view()
        self.assertEqual(view['timeline'][-1]['stage'],'policy_trigger')
        self.assertEqual(view['timeline'][-1]['facts']['decision_source'],
                         'deterministic policy (no model recommendation)')
        self.assertEqual(view['timeline'][-1]['kind'],
                         'Deterministic trigger qualified · exact workload')
        self.journal.observe('policy_trigger',dict(row,policy=dict(decision,instance='d'*64)))
        view=self.journal.view()
        self.assertEqual(view['timeline'][-1]['outcome'],'unknown')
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
