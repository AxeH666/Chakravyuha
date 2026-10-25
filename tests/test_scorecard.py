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
    read_artifact, signed_chain, verify_report, sha)

ROOT=Path(__file__).resolve().parents[1]


class ScorecardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.supervisor=json.loads(gzip.decompress((ROOT/'docs/evidence/pr22-supervisor-v2-diagnostic.json.gz').read_bytes()))
        cls.benign=json.loads(gzip.decompress((ROOT/'docs/evidence/pr22-benign-500.json.gz').read_bytes()))
    def test_recomputed_native_results_keep_historical_failures(self):
        report=build();gates={g['id']:g for g in report['gates']}
        self.assertEqual(len(gates),20);self.assertFalse(report['release_ready'])
        self.assertEqual(gates['G14']['status'],'FAIL');self.assertEqual(gates['G16']['status'],'FAIL')
        self.assertEqual(gates['G18']['status'],'NOT TESTED')
        self.assertEqual([m['attempted'] for m in gates['G14']['measurements']],[500,500,43,41])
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
