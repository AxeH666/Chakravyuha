"""Radar server projection: separate local and remote outcomes."""
import unittest

from chakravyuh.radar_demo import _outcomes

INCIDENT = 'a' * 32


class OutcomeTests(unittest.TestCase):
    def proof(self, **changes):
        value = {'incident': INCIDENT, 'record_sha256': 'b' * 64,
                 'cases': [{'case_id': 'REMOTE-001', 'status': 'verified',
                            'observed': {'cases.intrusion_neutralized.outcome':
                                         'INTRUSION_NEUTRALIZED'}}]}
        value.update(changes)
        return value

    def test_local_and_remote_outcomes_are_kept_separate(self):
        view = {'incident_id': INCIDENT, 'radar': {'events': [
            {'stage': 'verification', 'outcome': 'verified',
             'evidence_id': 'a' * 64}]}}
        result = _outcomes(view, self.proof())
        self.assertEqual(result['local']['state'], 'verified')
        self.assertEqual(result['remote']['state'], 'verified')
        self.assertEqual(result['remote']['case_id'], 'REMOTE-001')
        self.assertTrue(result['separate'])

    def test_missing_proof_leaves_remote_unknown(self):
        result = _outcomes({'incident_id': INCIDENT, 'radar': {'events': []}}, None)
        self.assertIsNone(result['local'])
        self.assertIsNone(result['remote'])

    def test_missing_verification_leaves_local_unknown(self):
        result = _outcomes({'incident_id': INCIDENT, 'radar': {'events': [
            {'stage': 'analysis', 'outcome': 'observed'}]}}, self.proof())
        self.assertIsNone(result['local'])
        self.assertEqual(result['remote']['state'], 'verified')

    def test_proof_bound_to_another_incident_or_without_identity_is_ignored(self):
        view = {'incident_id': INCIDENT, 'radar': {'events': []}}
        for proof in (self.proof(incident='c' * 32),
                      self.proof(record_sha256=None),
                      self.proof(record_sha256=''),
                      self.proof(incident=None)):
            with self.subTest(proof=proof):
                result = _outcomes(view, proof)
                self.assertIsNone(result['remote'])


if __name__ == '__main__':
    unittest.main()
