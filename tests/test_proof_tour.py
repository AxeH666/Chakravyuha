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
        'exhibition': {
            'component_result': 'PASS',
            'checks': {'seven_layers_present': True,
                       'every_layer_effect_and_denial': True,
                       'legitimate_user_continuity': True,
                       'owned_fixtures_cleaned': True,
                       'source_clean': True,
                       'source_inputs_unchanged': True},
            'layers': [dict(layer=number, **row)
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

    def test_failed_exhibition_verdict_blocks_every_layer_case(self):
        data = sources()
        data['exhibition']['component_result'] = 'FAIL'
        data['exhibition']['checks']['owned_fixtures_cleaned'] = False
        report = self.pack(data)
        layers = [row for row in report['cases'] if row['layer'] is not None]
        self.assertEqual(len(layers), 7)
        self.assertTrue(all(row['status'] == 'failed' for row in layers))
        self.assertTrue(all('checks.owned_fixtures_cleaned'
                            in row['source_gate_failed'] for row in layers))
        self.assertEqual(case(report, 'VAULT-001')['status'], 'verified')

    def test_a_single_failed_check_is_enough_to_block_the_layer_cases(self):
        data = sources()
        data['exhibition']['checks']['owned_fixtures_cleaned'] = False
        report = self.pack(data)
        layers = [row for row in report['cases'] if row['layer'] is not None]
        self.assertTrue(all(row['status'] == 'failed' for row in layers))

    def test_missing_check_is_not_a_pass(self):
        data = sources()
        del data['exhibition']['checks']['source_clean']
        report = self.pack(data)
        layers = [row for row in report['cases'] if row['layer'] is not None]
        self.assertTrue(all(row['status'] == 'failed' for row in layers))

    def test_source_summary_marks_absent_cleanup_unknown(self):
        from chakravyuh.proof_tour import source_summary
        summary = source_summary({'vault': {'component_result': 'PASS',
                                            'checks': {}}}, {})
        self.assertIsNone(summary['vault']['cleanup_remaining_empty'])
        self.assertEqual(summary['vault']['checks_total'], 0)
        self.assertEqual(summary['vault']['checks_failed'], [])

    def test_partial_requirements_are_not_claimed(self):
        by_id = {case['case_id']: case for case in CASES}
        for case_id, requirement in (('L3-PRESSURE-001', 'L3-04'),
                                     ('L4-TRAP-001', 'L4-02'),
                                     ('L5-MIRRORS-001', 'L5-03'),
                                     ('L6-GATES-001', 'L6-01')):
            with self.subTest(case=case_id, requirement=requirement):
                self.assertIn(requirement, by_id[case_id]['not_claimed'])
                self.assertNotIn(requirement, by_id[case_id]['requirements'])

    def test_requirements_and_not_claimed_partition_each_layer(self):
        for case in CASES:
            with self.subTest(case=case['case_id']):
                self.assertFalse(set(case['requirements'])
                                 & set(case['not_claimed']))
                if case['layer'] is not None:
                    combined = (set(case['requirements'])
                                | set(case['not_claimed']))
                    expected = {f'L{case["layer"]}-0{number}'
                                for number in range(1, 5)}
                    self.assertEqual(combined, expected)

    def test_source_summary_reports_failed_checks(self):
        from chakravyuh.proof_tour import source_summary
        summary = source_summary({'vault': {
            'component_result': 'FAIL',
            'checks': {'a': True, 'b': False}}}, {})
        self.assertEqual(summary['vault']['checks_total'], 2)
        self.assertEqual(summary['vault']['checks_failed'], ['b'])

    def test_duplicate_layer_row_is_failed(self):
        data = sources()
        data['exhibition']['layers'].append(dict(data['exhibition']['layers'][0]))
        report = self.pack(data)
        self.assertEqual(case(report, 'L1-TREASURY-001')['status'], 'failed')
        self.assertIn('duplicate source rows',
                      case(report, 'L1-TREASURY-001')['mismatched'])

    def test_pack_none_is_unknown(self):
        report = pack(None, source_revision='a' * 40, captured_ns=1)
        self.assertEqual(report['aggregate']['unknown'], 9)

    def test_empty_container_is_not_present(self):
        data = sources()
        next(row for row in data['exhibition']['layers']
             if row['layer'] == 2)['evidence']['container_id'] = []
        report = self.pack(data)
        self.assertEqual(case(report, 'L2-ESCAPE-001')['status'], 'failed')

    def test_committed_record_has_nine_verified_cases(self):
        import json
        from pathlib import Path
        record = json.loads(
            Path('docs/evidence/seven-layer-proof-tour.json').read_text())
        self.assertEqual(record['aggregate']['verified'], 9)
        self.assertTrue(record['aggregate']['all_verified'])
        self.assertEqual([row['case_id'] for row in record['cases']],
                         [case['case_id'] for case in CASES])
        self.assertTrue(all(row['status'] == 'verified'
                            for row in record['cases']))
        self.assertTrue(all(not row['source_gate_failed']
                            for row in record['cases']))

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
