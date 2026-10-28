"""Evidence substitution regressions; these checks are not native acceptance."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from r0_baseline_manifest import services, declared_limits
from r0_capture_index import summarize
from r0_diagnostic_summary import calibration


class BaselineBindingTests(unittest.TestCase):
    def fixture(self):
        native = dict(owned_images={'db': dict(nano_cpus=500000000, memory=134217728,
                                               image_id='sha256:'+'a'*64)})
        compose = dict(services={'db': dict(cpus=0.5, mem_limit=134217728, image='pinned-db',
                                           command=['postgres', '-c', 'max_connections=20'])})
        return native, compose

    def test_complete_image_and_allocation_with_nullable_command(self):
        native, compose = self.fixture()
        result = services(native, compose)
        self.assertEqual(result['db']['declared_database_settings'], {'max_connections':20})
        self.assertEqual(result['db']['image_id'], native['owned_images']['db']['image_id'])
        compose['services']['db']['command'] = None
        self.assertEqual(services(native, compose)['db']['declared_database_settings'], {})

    def test_omitted_service_or_tag_instead_of_image_digest_rejected(self):
        native, compose = self.fixture()
        extra = copy.deepcopy(compose)
        extra['services']['unobserved'] = extra['services']['db']
        with self.assertRaisesRegex(ValueError, 'inventory differs'):
            services(native, extra)
        native['owned_images']['db']['image_id'] = 'pinned-db:latest'
        with self.assertRaisesRegex(ValueError, 'image identity'):
            services(native, compose)

    def test_native_cpu_or_memory_mismatch_rejected(self):
        native, compose = self.fixture()
        for field in ('nano_cpus', 'memory'):
            changed = copy.deepcopy(native)
            changed['owned_images']['db'][field] *= 2
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'allocation differs'):
                services(changed, compose)

    def test_declared_limits_reject_different_source_before_extraction(self):
        plan = dict(revision='bbc3e1cb62ccb4522c99d734bf210338ed3f6ae5',
                    source_inputs={'chakravyuh/sessions.py':'0'*64})
        with self.assertRaisesRegex(ValueError, 'captured source'):
            declared_limits(plan)

    def test_comparison_driver_substitution_rejected_before_capture_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'comparison-plan.json').write_text(json.dumps(dict(driver_sha256='0'*64)))
            (root/'comparison-aggregate.json').write_text('{}')
            with self.assertRaisesRegex(ValueError, 'frozen driver'):
                summarize(root)

    def test_calibration_driver_missing_or_substituted_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'state.json').write_text(json.dumps([{}]*4))
            for hashes in ({}, {'r0_calibrate.py':'0'*64},
                           {'a/r0_calibrate.py':'0'*64, 'b/r0_calibrate.py':'0'*64}):
                (root/'plan.json').write_text(json.dumps(dict(order=['ordinary','traced','traced','ordinary'], hashes=hashes)))
                with self.subTest(hashes=hashes), self.assertRaisesRegex(ValueError, 'calibration driver'):
                    calibration(root)


if __name__ == '__main__':
    unittest.main()
