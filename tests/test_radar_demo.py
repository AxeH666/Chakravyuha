"""Radar server projection: separate local and remote outcomes."""
import unittest

from chakravyuh.radar_demo import _outcomes


class OutcomeTests(unittest.TestCase):
    def test_local_and_remote_outcomes_are_kept_separate(self):
        view = {'radar': {'events': [
            {'stage': 'verification', 'outcome': 'verified',
             'evidence_id': 'a' * 64}]}}
        proof = {'cases': [
            {'case_id': 'REMOTE-001', 'status': 'verified',
             'observed': {'cases.intrusion_neutralized.outcome':
                          'INTRUSION_NEUTRALIZED'}}]}
        result = _outcomes(view, proof)
        self.assertEqual(result['local']['state'], 'verified')
        self.assertEqual(result['remote']['state'], 'verified')
        self.assertEqual(result['remote']['case_id'], 'REMOTE-001')
        self.assertTrue(result['separate'])

    def test_missing_proof_leaves_remote_unknown(self):
        result = _outcomes({'radar': {'events': []}}, None)
        self.assertIsNone(result['local'])
        self.assertIsNone(result['remote'])

    def test_missing_verification_leaves_local_unknown(self):
        result = _outcomes({'radar': {'events': [
            {'stage': 'analysis', 'outcome': 'observed'}]}},
            {'cases': [{'case_id': 'REMOTE-001', 'status': 'verified'}]})
        self.assertIsNone(result['local'])
        self.assertEqual(result['remote']['state'], 'verified')


if __name__ == '__main__':
    unittest.main()
