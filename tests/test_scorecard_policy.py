"""Policy-specific reconciliation of retained native cohorts; no new native run."""
import copy
import gzip
import json
from pathlib import Path
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN
from chakravyuh.scorecard import (native_supervisor, sha, SUPERVISOR_POLICY_V2,
                                 SUPERVISOR_POLICY_V3)

ROOT = Path(__file__).resolve().parents[1]


class SupervisorPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.legacy = json.loads(gzip.decompress((ROOT / 'docs/evidence/pr22-supervisor-v2-diagnostic.json.gz').read_bytes()))
        cls.current = json.loads(gzip.decompress((ROOT / 'docs/evidence/response-policy-v3-qualification/supervisor/child.json.gz').read_bytes()))

    def current_result(self, report):
        return native_supervisor(report, expected_policy=SUPERVISOR_POLICY_V3)

    @staticmethod
    def resign(report):
        # Fault isolation: make a valid synthetic chain to test semantic checks
        # beyond signature integrity. The real catalogue separately pins keys
        # through artifact hashes; this is not a native forgery/acceptance proof.
        key = Ed25519PrivateKey.generate()
        report['journal_public_key'] = key.public_key().public_bytes_raw().hex()
        previous = '0' * 64
        for sequence, entry in enumerate(report['journal'], 1):
            entry['value'].update(sequence=sequence, previous=previous)
            entry['signature'] = key.sign(BROKER_DOMAIN + canonical(entry['value'])).hex()
            previous = sha(canonical(entry))

    def first_events(self, report, state, group='remote'):
        request = report[group][0]['request_id']
        return [e['value'] for e in report['journal']
                if e['value']['request_id'] == request and e['value']['state'] == state]

    def test_both_reviewed_policies_keep_their_real_results_separate(self):
        for report, policy, version in ((self.legacy, SUPERVISOR_POLICY_V2, 2),
                                         (self.current, SUPERVISOR_POLICY_V3, 3)):
            with self.subTest(version=version):
                result = native_supervisor(report, expected_policy=policy)
                self.assertEqual(result['local']['successes'], 100)
                self.assertEqual(result['remote']['successes'], 100)
                self.assertEqual(result['benign']['successes'], 500)
                self.assertEqual(result['producer_policy']['id'], policy)
                self.assertEqual(result['producer_policy']['version'], version)
                self.assertIn('no independent operator-signature verification', result['producer_policy']['approval_scope'])
        self.assertNotEqual(native_supervisor(self.legacy)['remote']['cohort'],
                            self.current_result(self.current)['remote']['cohort'])

    def test_current_cohort_cannot_silently_use_historical_default(self):
        with self.assertRaises(ValueError):
            native_supervisor(self.current)

    def test_historical_cohort_cannot_claim_current_policy(self):
        with self.assertRaises(ValueError):
            self.current_result(self.legacy)

    def test_unknown_expected_policy_never_falls_back(self):
        for policy in ('f' * 64, None, []):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                native_supervisor(self.current, expected_policy=policy)

    def test_current_remote_missing_or_wrong_authority_keeps_failed_attempt(self):
        for authority in ('none', 'deterministic_policy', None, []):
            with self.subTest(authority=authority):
                report = copy.deepcopy(self.current)
                report['remote'][0]['result']['approval_authority'] = authority
                result = self.current_result(report)['remote']
                self.assertEqual((result['attempted'], result['successes'], result['failures']), (100, 99, 1))
        report = copy.deepcopy(self.current)
        del report['remote'][0]['result']['approval_authority']
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_result_policy_cannot_claim_a_different_producer_policy(self):
        for group in ('local', 'remote'):
            report = copy.deepcopy(self.current)
            report[group][0]['result']['policy'] = SUPERVISOR_POLICY_V2
            self.assertEqual(self.current_result(report)[group]['successes'], 99)

    def test_mixed_or_downgraded_signed_journal_policy_is_rejected(self):
        for all_entries in (False, True):
            report = copy.deepcopy(self.current)
            entries = report['journal'] if all_entries else report['journal'][:1]
            for entry in entries:
                entry['value']['policy'] = SUPERVISOR_POLICY_V2
            self.resign(report)
            with self.assertRaises(ValueError):
                self.current_result(report)

    def test_result_label_cannot_replace_missing_signed_approval(self):
        report = copy.deepcopy(self.current)
        request = report['remote'][0]['request_id']
        report['journal'] = [e for e in report['journal'] if not (
            e['value']['request_id'] == request and e['value']['state'] == 'approved')]
        self.resign(report)
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_wrong_signed_approval_cannot_be_overridden_by_result_label(self):
        report = copy.deepcopy(self.current)
        self.first_events(report, 'approved')[0]['detail']['authority'] = 'deterministic-policy'
        self.resign(report)
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_signed_approval_after_dispatch_does_not_authorize_it(self):
        report = copy.deepcopy(self.current)
        approved = self.first_events(report, 'approved')[0]
        executing = self.first_events(report, 'executing')[0]
        ai, ei = approved['sequence'] - 1, executing['sequence'] - 1
        report['journal'][ai], report['journal'][ei] = report['journal'][ei], report['journal'][ai]
        self.resign(report)
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_signed_dispatch_requires_the_cohort_action(self):
        report = copy.deepcopy(self.current)
        self.first_events(report, 'executing')[0]['detail']['action'] = 'stop_instance'
        self.resign(report)
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_signed_dispatch_after_verification_does_not_authorize_it(self):
        report = copy.deepcopy(self.current)
        request = report['remote'][0]['request_id']
        dispatch = next(e for e in report['journal'] if
                        e['value']['request_id'] == request and e['value']['state'] == 'executing')
        verified = next(e for e in report['journal'] if
                        e['value']['request_id'] == request and e['value']['state'] == 'verified')
        report['journal'].remove(dispatch)
        index = report['journal'].index(verified)
        report['journal'].insert(index + 1, dispatch)
        report['journal'].insert(index + 2, copy.deepcopy(verified))
        self.resign(report)
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_other_request_approval_is_not_borrowed(self):
        report = copy.deepcopy(self.current)
        self.first_events(report, 'approved')[0]['request_id'] = report['remote'][1]['request_id']
        self.resign(report)
        self.assertEqual(self.current_result(report)['remote']['successes'], 99)

    def test_local_operator_label_still_needs_signed_approval(self):
        report = copy.deepcopy(self.current)
        self.first_events(report, 'approved', 'local')[0]['detail']['authority'] = 'deterministic-policy'
        self.resign(report)
        self.assertEqual(self.current_result(report)['local']['successes'], 99)

    def test_legacy_authority_label_must_agree_with_its_signed_approval(self):
        report = copy.deepcopy(self.legacy)
        report['remote'][0]['result']['approval_authority'] = 'operator_signature'
        self.assertEqual(native_supervisor(report)['remote']['successes'], 99)


if __name__ == '__main__':
    unittest.main()
