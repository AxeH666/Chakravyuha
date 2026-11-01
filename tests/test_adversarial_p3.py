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
        cls.mapping = p3.attack_mapping(cls.reconciled)

    def test_mapped_rows_are_well_formed_and_evidence_backed(self):
        ids = set()
        for row in self.mapping['mapped']:
            self.assertRegex(row['id'], r'^T\d{4}$')
            ids.add(row['id'])
            self.assertIn(row['fit'], ('exact', 'qualified'))
            self.assertTrue(row['evidence'])
            self.assertTrue(set(row['evidence']) <= set(self.reconciled))
            self.assertIn('limit', row)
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
            p3.attack_mapping({'V1': {}})

    def test_owner_limitations_are_present(self):
        text = json.dumps(p3.LIMITATIONS)
        for phrase in ('keeps running', 'database authority', 'NOT TESTED',
                       '12.9x', 'baseline-under-attack', 'G08', 'Standard-Linux'):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(len(p3.LIMITATIONS), 7)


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
        self.assertEqual(package['verdict']['component_results']['P1'], 'PASS')
        for claim in package['claims']:
            self.assertTrue(claim['figures'])
            self.assertTrue(set(claim['evidence']) <= {'V1', 'V2', 'V3', 'P1', 'P2'})
        self.assertIn('verify_inputs', package['reproduction'])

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
