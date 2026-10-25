"""Immutable artifact reconciliation; these checks launch no native workloads."""
import copy
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.evidence import canonical
from chakravyuh.scorecard import (DOMAIN, build, native_supervisor, native_benign,
    read_artifact, signed_chain, verify_report, sha, native_rotation, write_report)

ROOT=Path(__file__).resolve().parents[1]


class ScorecardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT/'.local').mkdir(mode=0o700,exist_ok=True)
        cls.supervisor=json.loads(gzip.decompress((ROOT/'docs/evidence/pr22-supervisor-v2-diagnostic.json.gz').read_bytes()))
        cls.rotation=json.loads(gzip.decompress((ROOT/'docs/evidence/pr23-rotation.json.gz').read_bytes()))
        cls.benign=json.loads(gzip.decompress((ROOT/'docs/evidence/pr22-benign-500.json.gz').read_bytes()))
    def test_recomputed_native_results_keep_historical_failures(self):
        report=build();gates={g['id']:g for g in report['gates']}
        self.assertEqual(len(gates),20);self.assertFalse(report['release_ready'])
        self.assertEqual(gates['G14']['status'],'FAIL');self.assertEqual(gates['G16']['status'],'FAIL')
        self.assertEqual(gates['G18']['status'],'NOT TESTED');self.assertEqual(gates['G15']['status'],'PASS')
        self.assertEqual([m['attempted'] for m in gates['G14']['measurements']],[500,500,43,41,1000])
        self.assertEqual(gates['G15']['measurements'][0]['attempted_reads'],15)
        self.assertEqual(report['native_verification']['supervisor']['local']['successes'],100)
        self.assertEqual(report['native_verification']['supervisor']['remote']['successes'],100)
        self.assertEqual(report['native_verification']['benign']['workflows']['successes'],500)
        self.assertEqual(report['retained_startup_failure']['attempted_local'],0)
    def test_modified_signed_native_record_is_rejected(self):
        report=copy.deepcopy(self.supervisor);report['journal'][0]['value']['state']='verified'
        with self.assertRaises(InvalidSignature):native_supervisor(report)
    def test_dropped_or_duplicate_native_trial_cannot_pass(self):
        for change in ('drop','repeat'):
            report=copy.deepcopy(self.supervisor)
            if change=='drop':report['local'].pop()
            else:report['local'][-1]=copy.deepcopy(report['local'][0]);report['local'][-1]['trial']=99
            with self.assertRaises(ValueError):native_supervisor(report)
    def test_false_stopped_claim_without_matching_receipt_is_failure(self):
        report=copy.deepcopy(self.supervisor);report['local'][0]['result']['result']['container_id']='f'*64
        result=native_supervisor(report);self.assertEqual(result['local']['successes'],99)
    def test_remote_heartbeat_and_followup_are_reconciled(self):
        report=copy.deepcopy(self.supervisor);report['remote'][0]['after'][0]['status']=200
        self.assertEqual(native_supervisor(report)['remote']['successes'],99)
    def test_signed_collector_correlation_is_required(self):
        report=copy.deepcopy(self.benign)
        next(r for r in report['attempts'] if r['variant']=='protected')['correlation']='f'*32
        with self.assertRaises(ValueError):native_benign(report)
    def test_missing_benign_attempt_cannot_hide_timeout(self):
        report=copy.deepcopy(self.benign);report['attempts'].pop()
        with self.assertRaises(ValueError):native_benign(report)
    def test_artifact_digest_prevents_replacement_with_forged_key(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'bundle.json';p.write_bytes(b'{"value":1}')
            entry={'path':'bundle.json','sha256':sha(p.read_bytes()),'raw_sha256':sha(p.read_bytes())}
            self.assertEqual(read_artifact(entry,root),{'value':1})
            p.write_bytes(b'{"value":2}')
            with self.assertRaises(ValueError):read_artifact(entry,root)
    def test_artifact_traversal_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'bundle.json';p.write_bytes(b'{}');(root/'link.json').symlink_to(p)
            for name in ('../bundle.json','link.json'):
                with self.assertRaises(ValueError):read_artifact({'path':name,'sha256':sha(b'{}'),'raw_sha256':sha(b'{}')},root)
    def test_signed_scorecard_modification_is_detected(self):
        key=Ed25519PrivateKey.generate();value={'schema':'quantitative-scorecard-v1','product_acceptance':'INCOMPLETE'}
        envelope={'value':value,'signature':key.sign(DOMAIN+canonical(value)).hex()}
        self.assertEqual(verify_report(envelope,key.public_key().public_bytes_raw()),value)
        envelope['value']['product_acceptance']='PASS'
        with self.assertRaises(InvalidSignature):verify_report(envelope,key.public_key().public_bytes_raw())

    def test_rotation_signed_plan_cannot_change_trial_count(self):
        report=copy.deepcopy(self.rotation);report['plan']['value']['planned_ids'].pop()
        with self.assertRaises(InvalidSignature):native_rotation(report)
    def test_rotation_request_clock_cannot_be_relabelled(self):
        report=copy.deepcopy(self.rotation);report['rows'][0]['clock']['kind']='wall_ns'
        with self.assertRaises(ValueError):native_rotation(report)
    def test_rotation_success_requires_native_response_hash(self):
        report=copy.deepcopy(self.rotation);report['rows'][0]['upstream_sha256']='0'*64
        with self.assertRaises(ValueError):native_rotation(report)
    def test_rotation_dropped_transport_sample_cannot_pass(self):
        report=copy.deepcopy(self.rotation);report['rows'].pop()
        with self.assertRaises(ValueError):native_rotation(report)

    def test_first_scorecard_publication_and_stable_key(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.local') as d:
            result={'schema':'quantitative-scorecard-v1','product_acceptance':'INCOMPLETE'}
            first=write_report(result,Path(d));second=write_report(result,Path(d))
            self.assertNotEqual(first,second)
            public=(Path(d)/'signing.pub').read_bytes()
            for path in (first,second):self.assertEqual(verify_report(json.loads(path.read_bytes()),public),result)
            (Path(d)/'signing.pub').write_bytes(b'x'*32)
            with self.assertRaises(ValueError):write_report(result,Path(d))
    def test_output_outside_private_storage_is_rejected_before_creation(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'must-not-be-created'
            with self.assertRaises(ValueError):write_report({},target)
            self.assertFalse(target.exists())

    def test_missing_or_changed_renewal_is_not_silently_accepted(self):
        for renewal in ([],[{'after_attempt':499,'previous_epoch':1,'epoch':2}],[{'after_attempt':500,'previous_epoch':1,'epoch':3}]):
            report=copy.deepcopy(self.rotation);report['renewals']=renewal
            with self.assertRaises(ValueError):native_rotation(report)
    def test_supervisor_benign_measurement_discloses_unsigned_scope(self):
        self.assertIn('Unsigned',native_supervisor(self.supervisor)['benign']['proof_scope'])
