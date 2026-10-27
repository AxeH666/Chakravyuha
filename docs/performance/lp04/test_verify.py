"""Tamper and denominator checks for the published component evidence."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.evidence import canonical
from verify import verify


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.key = Ed25519PrivateKey.generate()
        (self.path / 'signing.pub').write_bytes(self.key.public_key().public_bytes_raw())
        row = dict(cohort='paired', block=0, action='encrypt', mode='one', index=0, state='not_started')
        self.plan = dict(schema='lp04-credential-experiment-v1', revision='a' * 40,
                         schedule=[row], checks=['native'], full_lifetime_cohort=False)
        self.report = dict(schema=self.plan['schema'], revision=self.plan['revision'],
            rows=[dict(row, state='failed', latency_ms=5)], checks={'native': 'FAIL'},
            counts={'not_started': 0, 'attempted': 0, 'success': 0, 'failed': 1},
            result='INCOMPLETE', cleanup_verified=True, source_unchanged=True,
            product_acceptance='INCOMPLETE', product_adoption='NOT AUTHORIZED',
            end_to_end_latency='NOT TESTED', network_isolation='NOT TESTED', external_provider_calls=0)
        self.write()

    def signed(self, name, domain, value):
        (self.path / name).write_bytes(canonical({'value': value,
            'signature': self.key.sign(domain + canonical(value)).hex()}))

    def write(self):
        self.signed('plan.json', b'CHAKRA-LP04-PLAN-v1\0', self.plan)
        (self.path / 'measurements.jsonl').write_bytes(canonical(self.report['rows'][0]) + b'\n')
        self.report['artifacts'] = {name: hashlib.sha256((self.path / name).read_bytes()).hexdigest()
                                    for name in ('signing.pub', 'plan.json', 'measurements.jsonl')}
        self.signed('manifest.json', b'CHAKRA-LP04-RUN-v1\0', self.report)

    def test_failure_is_retained_in_denominator(self):
        result = verify(self.path)
        self.assertEqual(result['counts']['failed'], 1)
        self.assertEqual(result['groups'][0]['failure_latency']['n'], 1)
        self.assertIsNone(result['groups'][0]['success_latency'])

    def test_unsigned_report_edit_rejected(self):
        path = self.path / 'manifest.json'
        value = json.loads(path.read_bytes())
        value['value']['result'] = 'COMPONENT_PASS'
        path.write_bytes(canonical(value))
        with self.assertRaises(InvalidSignature):
            verify(self.path)

    def test_raw_measurement_tampering_rejected(self):
        (self.path / 'measurements.jsonl').write_text('{}\n')
        with self.assertRaises(AssertionError):
            verify(self.path)

    def test_signed_incorrect_denominator_rejected(self):
        self.report['counts']['failed'] = 0
        self.write()
        with self.assertRaises(AssertionError):
            verify(self.path)

    def test_signed_changed_schedule_rejected(self):
        self.report['rows'][0]['action'] = 'decrypt'
        self.write()
        with self.assertRaises(AssertionError):
            verify(self.path)

    def test_post_run_audit_rejects_other_fixture(self):
        fixture = self.path / 'fixture'
        fixture.mkdir()
        (fixture / 'manifest.json').write_text(json.dumps({'project': 'other', 'instance': 'other'}))
        self.report['fixture'] = {'project': 'owned', 'instance': 'owned'}
        self.write()
        with self.assertRaises(AssertionError):
            verify(self.path, fixture)

    def test_signed_capture_cannot_omit_measurement_artifact(self):
        (self.path / 'measurements.jsonl').unlink()
        del self.report['artifacts']['measurements.jsonl']
        self.signed('manifest.json', b'CHAKRA-LP04-RUN-v1\0', self.report)
        with self.assertRaisesRegex(AssertionError, 'measurement artifact required'):
            verify(self.path)

    def test_signed_pass_without_closure_proof_rejected_cleanly(self):
        self.report.update(result='COMPONENT_PASS', checks={'native': 'PASS'},
            counts={'not_started': 0, 'attempted': 0, 'success': 1, 'failed': 0})
        self.report['rows'][0]['state'] = 'success'
        self.write()
        with self.assertRaisesRegex(AssertionError, 'native closure proof required'):
            verify(self.path)


if __name__ == '__main__':
    unittest.main()
