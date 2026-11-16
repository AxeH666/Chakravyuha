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
                 sibling_before={},sibling_after={},compromised_family_after={},authority_after_stop={})
        self.assertEqual(projection('verification',row)[0],'verified')
        for change in ({'success':False},{'stopped':dict(row['stopped'],running=True)}, {'checks':{'native':False}}, {'broker_state':'executing'}):
            with self.subTest(change=change):self.assertEqual(projection('verification',dict(row,**change))[0],'unknown')
