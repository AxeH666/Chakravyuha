"""Proof-tour packaging: case mapping, unknown fields and exact expectations."""
import unittest

from chakravyuh.proof_tour import CASES, pack

LAYERS = {
    1: dict(success=True, effect=True, denial=True,
            evidence=dict(real_status=200, decoy_status=403,
                          event_kind='honeytoken_reuse')),
    2: dict(success=True, effect=True, denial=True,
            evidence=dict(allowed_dns='resolved', legitimate_status=200,
                          forbidden='denied', container_id='a' * 64)),
    3: dict(success=True, effect=True, denial=True,
            layer_scope='container-memory-limit-slice', full_layer=False,
            evidence=dict(memory_limit=134217728, oom_kill_observed=True,
                          after_status=200)),
    4: dict(success=True, effect=True, denial=True,
            evidence=dict(network='denied', network_mode='none',
                          removed_action='removed', uid=1000)),
    5: dict(success=True, effect=True, denial=True,
            evidence=dict(decoy_status=200, synthetic=True,
                          real_path_status=403, authenticated=True)),
    6: dict(success=True, effect=True, denial=True,
            evidence=dict(allowed_status=200, denied_status=403,
                          renewed_status=200, registry_state='revoked',
                          closed_operations=0)),
    7: dict(success=True, effect=True, denial=True,
            evidence=dict(allowed_status=200, denied_status=403,
                          correlation='c' * 32)),
}


def sources():
    return {
        'exhibition': {'layers': [dict(layer=number, **row)
                                  for number, row in LAYERS.items()]},
        'vault': {'component_result': 'PASS', 'checks': {
            'exact_30_entry_decrypt_matrix': True,
            'client_certificate_alone_does_not_grant_decrypt': True,
            '100_revoked_tokens_cannot_decrypt': True,
            'zero_observed_out_of_scope_plaintext_bytes': True,
            'sources_unchanged_during_run': True}},
        'drona': {'component_result': 'PASS', 'cases': {
            'intrusion_neutralized': dict(
                state='verified', outcome='INTRUSION_NEUTRALIZED',
                before_status=200, after_status=403, same_pid=True,
                process_running=True, after_record_returned=False),
            'agent_instance_terminated': dict(
                outcome='AGENT_INSTANCE_TERMINATED')}},
    }


def case(report, case_id):
    return next(row for row in report['cases'] if row['case_id'] == case_id)


class ProofTourTests(unittest.TestCase):
    def pack(self, data=None):
        return pack(data if data is not None else sources(),
                    source_revision='a' * 40, captured_ns=1, run_id='run-1')

    def test_all_nine_cases_are_verified_from_the_existing_observations(self):
        report = self.pack()
        self.assertEqual(len(report['cases']), 9)
        self.assertEqual(report['aggregate']['verified'], 9)
        self.assertTrue(report['aggregate']['all_verified'])
        self.assertEqual([row['case_id'] for row in report['cases']],
                         [case['case_id'] for case in CASES])

    def test_missing_source_is_unknown_not_guessed(self):
        report = self.pack({})
        self.assertEqual(report['aggregate']['unknown'], 9)
        self.assertFalse(report['aggregate']['all_verified'])
        self.assertTrue(all(row['status'] == 'unknown' for row in report['cases']))

    def test_missing_layer_is_unknown(self):
        data = sources()
        data['exhibition']['layers'] = [row for row in data['exhibition']['layers']
                                        if row['layer'] != 3]
        report = self.pack(data)
        self.assertEqual(case(report, 'L3-PRESSURE-001')['status'], 'unknown')
        self.assertEqual(case(report, 'L1-TREASURY-001')['status'], 'verified')

    def test_failed_effect_is_failed(self):
        data = sources()
        next(row for row in data['exhibition']['layers']
             if row['layer'] == 1)['effect'] = False
        report = self.pack(data)
        self.assertEqual(case(report, 'L1-TREASURY-001')['status'], 'failed')
        self.assertIn('effect', case(report, 'L1-TREASURY-001')['mismatched'])

    def test_missing_evidence_field_is_partial(self):
        data = sources()
        del next(row for row in data['exhibition']['layers']
                 if row['layer'] == 7)['evidence']['correlation']
        report = self.pack(data)
        self.assertEqual(case(report, 'L7-WATCHMAN-001')['status'], 'partial')
        self.assertIn('evidence.correlation',
                      case(report, 'L7-WATCHMAN-001')['missing'])

    def test_present_but_empty_value_is_not_accepted(self):
        data = sources()
        next(row for row in data['exhibition']['layers']
             if row['layer'] == 2)['evidence']['container_id'] = ''
        report = self.pack(data)
        self.assertEqual(case(report, 'L2-ESCAPE-001')['status'], 'failed')

    def test_present_but_false_value_is_not_accepted(self):
        data = sources()
        next(row for row in data['exhibition']['layers']
             if row['layer'] == 2)['evidence']['container_id'] = False
        report = self.pack(data)
        self.assertEqual(case(report, 'L2-ESCAPE-001')['status'], 'failed')

    def test_pressure_scope_must_stay_the_declared_slice(self):
        data = sources()
        next(row for row in data['exhibition']['layers']
             if row['layer'] == 3)['full_layer'] = True
        report = self.pack(data)
        self.assertEqual(case(report, 'L3-PRESSURE-001')['status'], 'failed')

    def test_vault_failure_is_failed(self):
        data = sources()
        data['vault']['component_result'] = 'FAIL'
        report = self.pack(data)
        self.assertEqual(case(report, 'VAULT-001')['status'], 'failed')

    def test_remote_process_kill_is_not_neutralization(self):
        data = sources()
        data['drona']['cases']['intrusion_neutralized']['process_running'] = False
        report = self.pack(data)
        self.assertEqual(case(report, 'REMOTE-001')['status'], 'failed')

    def test_remote_case_requires_the_separate_local_outcome(self):
        data = sources()
        data['drona']['cases']['agent_instance_terminated']['outcome'] = 'INTRUSION_NEUTRALIZED'
        report = self.pack(data)
        self.assertEqual(case(report, 'REMOTE-001')['status'], 'failed')


if __name__ == '__main__':
    unittest.main()
