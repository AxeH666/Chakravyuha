"""Radar server projection: separate local and remote outcomes."""
import unittest

from chakravyuh.evidence import digest
from chakravyuh.radar_demo import _bind_proof, _outcomes

INCIDENT = 'a' * 32


class OutcomeTests(unittest.TestCase):
    def proof(self, **changes):
        value = {'incident': INCIDENT, 'record_sha256': 'b' * 64,
                 'record_pin_verified': True,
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
                      self.proof(record_pin_verified=False),
                      self.proof(incident=None)):
            with self.subTest(proof=proof):
                result = _outcomes(view, proof)
                self.assertIsNone(result['remote'])

    def test_binding_does_not_accept_the_files_own_verification_claim(self):
        claimed = self.proof()
        for expected in (None, '0' * 64):
            with self.subTest(expected=expected):
                bound = _bind_proof(claimed, INCIDENT, expected)
                self.assertEqual(bound['record_sha256'], digest(claimed))
                self.assertIs(bound['record_pin_verified'], False)
                self.assertIsNone(_outcomes({'incident_id': INCIDENT}, bound)['remote'])

    def test_pinned_record_is_bound_without_rewriting_it(self):
        proof = self.proof(incident='c' * 32, record_pin_verified=False)
        expected = digest(proof)
        bound = _bind_proof(proof, INCIDENT, expected)
        self.assertIs(bound['record_pin_verified'], True)
        self.assertEqual(bound['record_sha256'], expected)
        self.assertEqual(bound['incident'], INCIDENT)
        self.assertEqual(digest(proof), expected)
        proof['cases'][0]['status'] = 'failed'
        self.assertEqual(_outcomes({'incident_id': INCIDENT}, bound)['remote']['state'], 'verified')


if __name__ == '__main__':
    unittest.main()
