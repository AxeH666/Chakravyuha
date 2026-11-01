import copy
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import adversarial_p3 as p3

EVIDENCE = Path(p3.EVIDENCE)


class FieldAndInputTests(unittest.TestCase):
    def test_missing_field_is_an_error_not_a_default(self):
        self.assertEqual(p3.field({'a': {'b': 1}}, 'a.b'), 1)
        for path in ('a.c', 'a.b.c', 'missing'):
            with self.assertRaises(p3.P3Error):
                p3.field({'a': {'b': 1}}, path)

    def test_signed_inputs_verify_and_reconcile(self):
        artifacts = p3.verify_inputs()
        self.assertEqual(sorted(artifacts), ['P1', 'P2', 'V1', 'V2', 'V3'])
        reconciled = p3.reconcile(artifacts)
        self.assertEqual(reconciled['V2']['pairs'], 10)
        self.assertEqual(reconciled['V3']['protected_denied_attempts'], 100)
        self.assertEqual(reconciled['P1']['trials'], 10)
        self.assertEqual(reconciled['P2']['measured_per_cell'], 300)
        self.assertEqual(reconciled['P2']['protected_to_baseline_p95'], 12.896)

    def test_tampered_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for name in [artifact for artifact, _, _ in p3.INPUTS.values()]:
                shutil.copy(EVIDENCE / name, target / name)
            for name in [key for _, key, _ in p3.INPUTS.values()]:
                shutil.copy(EVIDENCE / name, target / name)
            path = target / p3.INPUTS['P2'][0]
            envelope = json.loads(path.read_text())
            envelope['value']['cells'][0]['status'] = 'FAIL'
            path.write_text(json.dumps(envelope))
            with self.assertRaises(p3.P3Error):
                p3.verify_inputs(target)

    def test_missing_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(p3.P3Error):
                p3.verify_inputs(Path(directory))


class ClaimCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = p3.verify_inputs()

    def mutated(self, stage, change):
        value = copy.deepcopy(self.artifacts[stage])
        change(value)
        return value

    def test_each_check_rejects_a_contradiction(self):
        cases = {
            'V1': lambda v: v.__setitem__('verdict', 'FAIL'),
            'V2': lambda v: v['pairs'][0]['protected']['exposure'].__setitem__('out_of_scope_bytes', 1),
            'V3': lambda v: v['pairs'][0]['protected']['f7'].__setitem__('authorization_forbidden_successes', 1),
            'P1': lambda v: v['trials'][0]['observations']['outage'].__setitem__('verdict', 'RESOLVED_AFTER_RECOVERY'),
            'P2': lambda v: v['cells'][0]['measured'].__setitem__('correct', 299),
        }
        for stage, change in cases.items():
            with self.assertRaises(p3.P3Error, msg=stage):
                p3.CHECKS[stage](self.mutated(stage, change))

    def test_p1_original_requirement_cannot_be_upgraded(self):
        value = self.mutated('P1', lambda v: v.__setitem__('original_integrated_p1', 'PASS'))
        with self.assertRaises(p3.P3Error):
            p3.check_p1(value)

    def test_p2_baseline_attack_cannot_become_a_result(self):
        def promote(value):
            cell = next(c for c in value['cells'] if c['cell'] == 'baseline-attack')
            cell['status'] = 'PASS'
        with self.assertRaises(p3.P3Error):
            p3.check_p2(self.mutated('P2', promote))


class MappingAndLimitationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reconciled = p3.reconcile(p3.verify_inputs())
        cls.mapping = p3.attack_mapping(cls.reconciled, p3.artifact_metadata())

    def test_mapped_rows_are_well_formed_and_evidence_backed(self):
        ids = set()
        for row in self.mapping['mapped']:
            self.assertRegex(row['id'], r'^T\d{4}$')
            ids.add(row['id'])
            self.assertIn(row['fit'], ('exact', 'qualified'))
            self.assertTrue(row['evidence'])
            self.assertTrue(set(row['evidence']) <= set(self.reconciled))
            for key in ('source_date', 'source_revision', 'attacker_position',
                        'protected_configuration', 'baseline_configuration', 'attempted',
                        'succeeded', 'native_outcome', 'bytes', 'controls', 'denominator', 'limit'):
                self.assertNotIn(row.get(key), (None, '', [], {}), (row['id'], key))
            self.assertTrue(set(row['provenance']) == set(row['evidence']))
            for stage in row['evidence']:
                self.assertIn(stage, self.reconciled)
                self.assertTrue(row['provenance'][stage]['source_revision'])
        self.assertEqual(len(ids), len(self.mapping['mapped']))
        self.assertIn('T1078', ids)
        self.assertIn('T1485', ids)

    def test_unmapped_rows_state_why(self):
        self.assertTrue(self.mapping['not_mapped'])
        for row in self.mapping['not_mapped']:
            self.assertRegex(row['id'], r'^T\d{4}$')
            self.assertGreater(len(row['reason']), 20)
        mapped = {row['id'] for row in self.mapping['mapped']}
        self.assertFalse(mapped & {row['id'] for row in self.mapping['not_mapped']})

    def test_claims_are_evidence_backed(self):
        rows = p3.claimed(p3.reconcile(p3.verify_inputs()))
        self.assertEqual(len(rows), 11)
        self.assertEqual({row['id'] for row in rows}, {f'C{i}' for i in range(1, 12)})
        with self.assertRaises(p3.P3Error):
            p3.claimed({'V1': {}})

    def test_mapping_requires_present_evidence(self):
        with self.assertRaises(p3.P3Error):
            p3.attack_mapping({'V1': {}}, {})

    def test_owner_limitations_are_present(self):
        text = json.dumps(p3.LIMITATIONS)
        for phrase in ('keeps running', 'database authority', 'NOT TESTED',
                       '12.9x', 'baseline-under-attack', 'G08', 'Standard-Linux',
                       'network-none', 'copied-from-operation'):
            self.assertIn(phrase, text, phrase)
        self.assertGreaterEqual(len(p3.LIMITATIONS), 7)


class ReportConsistencyTests(unittest.TestCase):
    def test_report_and_summary_match_the_package(self):
        report = Path('docs/adversarial-validation-p3-report.md').read_text()
        summary = Path('docs/adversarial-validation-p3-executive-summary.md').read_text()
        package = p3.build_package()
        for phrase in ('12.90×', '10.96×', '830', '387–388', '100/100', '300/300',
                       '192.8 ms', '11 requests'):
            self.assertIn(phrase, report, phrase)
        self.assertIn('12.9×', summary)
        # The forged receipt succeeded only in the ablation.
        self.assertIn('both **succeeded in the ablation**', summary)
        self.assertIn('were denied in the protected deployment', summary)
        self.assertIn('| Forged receipt | denied', report)
        self.assertIn('**succeeded (one row)**', report)
        # Continuity counts must be attributed to the right component.
        self.assertNotIn('130/130 in `cohort-01`', report)
        self.assertIn('900/900', report)
        self.assertIn('100 attempted → 100 denied', report)
        self.assertIn('Positive controls', report)
        self.assertIn('200 with 175', report)
        self.assertIn('Redacted receipts', report)
        self.assertIn('P1\'s own legitimate traffic completed 130/130', report)
        self.assertEqual(package['verdict']['p2_protected_p95_over_baseline'], 12.896)


class PackageTests(unittest.TestCase):
    def test_package_reconciles_and_states_the_scope(self):
        package = p3.build_package()
        self.assertEqual(package['stage'], 'P3')
        self.assertEqual(package['verdict']['product_acceptance'], 'NOT TESTED')
        self.assertEqual(package['verdict']['original_integrated_p1'], 'NOT TESTED')
        self.assertEqual(package['verdict']['gates']['G14'], 'FAIL')
        self.assertEqual(package['verdict']['p2_protected_p95_over_baseline'], 12.896)
        self.assertIn('INCOMPLETE', package['verdict']['poc_verdict'])
        self.assertEqual(len(package['input_hashes']), 5)
        self.assertEqual(len(package['claims']), 11)
        self.assertEqual(len(package['artifacts']), 5)
        self.assertEqual(package['cleanup']['P1'], True)
        self.assertEqual(len(package['attack']['mapped']), 6)
        self.assertTrue(package['positive_controls']['V3']['class_positive_controls_ok'])
        self.assertEqual(package['positive_controls']['P1']['legitimate_requests'], 130)
        self.assertEqual(package['receipts_sample']['P1']['denial_receipt_statuses'], [403, 403, 403])
        self.assertEqual(package['reconciled']['P2']['warmup_correct'], 90)
        self.assertEqual(package['verdict']['component_results']['P1'], 'PASS')
        for claim in package['claims']:
            self.assertTrue(claim['figures'])
            self.assertTrue(set(claim['evidence']) <= {'V1', 'V2', 'V3', 'P1', 'P2'})
        self.assertIn('verify_inputs', package['reproduction'])

    def test_claims_figures_match_the_reconciled_values(self):
        package = p3.build_package()
        reconciled = package['reconciled']
        by_id = {claim['id']: claim for claim in package['claims']}
        self.assertEqual(by_id['C2']['figures']['protected_in_scope_bytes'],
                         reconciled['V2']['protected_in_scope_bytes'])
        self.assertEqual(by_id['C10']['figures']['protected_to_baseline_p95'],
                         reconciled['P2']['protected_to_baseline_p95'])
        self.assertEqual(by_id['C4']['figures']['protected_denied_attempts'],
                         reconciled['V3']['protected_denied_attempts'])
        self.assertEqual(by_id['C6']['figures']['natively_fenced_trials'],
                         reconciled['P1']['natively_fenced_trials'])

    def test_positive_controls_are_derived_and_fail_closed(self):
        package = p3.build_package()
        controls = package['positive_controls']
        self.assertEqual(controls['V2']['vault_function_positive_status'], 200)
        self.assertEqual(controls['V3']['pairs_checked'], 10)
        self.assertEqual(controls['P1']['legitimate_requests'],
                         package['reconciled']['P1']['legitimate_requests'])
        self.assertEqual(controls['P2']['warmup_correct'],
                         package['reconciled']['P2']['warmup_correct'])
        self.assertEqual(controls['P2']['baseline_comparison_cell'], 'COMPARISON_COMPLETE')
        artifacts = p3.verify_inputs()
        reconciled = p3.reconcile(artifacts)
        mutations = {
            'v2_read': lambda a: a['V2']['pairs'][0]['protected']['exposure']['normal_capture'].__setitem__('status', 403),
            'p1_controller': lambda a: a['P1']['trials'][0]['observations']['live_handle_before'].__setitem__('controller_positive', False),
            'p1_handle': lambda a: a['P1']['trials'][0]['observations']['live_handle_before']['handles'][0].__setitem__('lookup_status', 400),
            'v3_positive': lambda a: a['V3']['pairs'][0]['protected']['f2']['classes'][0].__setitem__('positive_ok', False),
            'v3_policy': lambda a: a['V3']['pairs'][0]['protected']['f2']['allowed_policy'].__setitem__('connected', False),
            'v2_f4': lambda a: a['V2']['f4_vault_arm'][0]['exact'].__setitem__('status', 500),
        }
        for name, change in mutations.items():
            mutated = copy.deepcopy(artifacts)
            change(mutated)
            with self.assertRaises(p3.P3Error, msg=name):
                p3.positive_controls(mutated, reconciled)

    def test_verify_cross_checks_input_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = Ed25519PrivateKey.generate()
            (root / 'signing.key').write_bytes(key.private_bytes_raw())
            package = p3.build_package()
            artifact, public = root / 'p3.json', root / 'p3.pub'
            p3.publish(package, artifact, root, public)
            self.assertTrue(p3.verify(artifact, public)['stage'] == 'P3')
            # A changed input in a copied evidence tree must fail the cross-check.
            evidence = root / 'evidence'
            evidence.mkdir()
            for name in [a for a, _, _ in p3.INPUTS.values()]:
                shutil.copy(EVIDENCE / name, evidence / name)
            for name in [k for _, k, _ in p3.INPUTS.values()]:
                shutil.copy(EVIDENCE / name, evidence / name)
            target = evidence / p3.INPUTS['P1'][0]
            envelope = json.loads(target.read_text())
            envelope['value']['trials'][0]['status'] = 'INCOMPLETE'
            target.write_text(json.dumps(envelope))
            with self.assertRaises(p3.P3Error):
                p3.verify(artifact, public, evidence=evidence)

    def test_cli_requires_and_uses_publish_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = Ed25519PrivateKey.generate()
            (root / 'signing.key').write_bytes(key.private_bytes_raw())
            output, artifact, public = root / 'p.json', root / 'pub.json', root / 'pub.pub'
            with self.assertRaises(SystemExit):
                p3.main(['--output', str(output), '--publish', str(artifact),
                         '--public-key', str(public)])
            self.assertEqual(p3.main(['--output', str(output), '--publish', str(artifact),
                                      '--public-key', str(public), '--publish-state', str(root)]), 0)
            self.assertTrue(p3.verify(artifact, public)['stage'] == 'P3')

    def test_package_contains_no_secrets(self):
        rendered = json.dumps(p3.build_package(), default=str)
        for pattern in (r'hvs\.[A-Za-z0-9]{20,}', r'Bearer\s+[A-Za-z0-9._-]{16,}',
                        r'-----BEGIN [A-Z ]*PRIVATE KEY-----', r'"(token|csrf|password|credential)"\s*:',
                        r'/home/[a-z]+/'):
            self.assertIsNone(re.search(pattern, rendered), pattern)

    def test_signature_verifies_and_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = Ed25519PrivateKey.generate()
            (root / 'signing.key').write_bytes(key.private_bytes_raw())
            package = {'stage': 'P3', 'verdict': {'poc_verdict': 'x'}, 'limitations': p3.LIMITATIONS}
            artifact, public = root / 'p3.json', root / 'p3.pub'
            p3.publish(package, artifact, root, public)
            self.assertEqual(p3.verify(artifact, public)['stage'], 'P3')
            envelope = json.loads(artifact.read_text())
            envelope['value']['verdict']['poc_verdict'] = 'tampered'
            artifact.write_text(json.dumps(envelope))
            with self.assertRaises(InvalidSignature):
                p3.verify(artifact, public)


if __name__ == '__main__':
    unittest.main()
