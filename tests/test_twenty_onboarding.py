from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools.onboard_twenty import response_archive, upstream_recipe


class OnboardingEvidenceTests(unittest.TestCase):
    def test_local_recipe_requires_the_exact_release_digest(self):
        expected = b'qualified release manifest\n'
        release = {'upstream_commit': '1' * 40, 'configuration_sha256': {'upstream/compose.yml': sha256(expected).hexdigest()}}
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / 'compose.yml'
            path.write_bytes(expected)
            self.assertEqual(upstream_recipe(release, path), expected)
            path.write_bytes(expected + b'changed')
            with self.assertRaisesRegex(ValueError, 'does not match'):
                upstream_recipe(release, path)

    def test_only_matching_cleaned_native_attempt_can_be_verified(self):
        attempt = '2' * 32
        revision = 'a' * 40
        fixture = {'deployment_id': '3' * 32}
        ledger = {'status': 'PASS', 'source_revision': revision, 'source_dirty': False,
                  'guarded_verified': True, 'cleanup_status': 'complete', 'native_writer_claims': 1,
                  'created_ns': 25,
                  'fixture': fixture, 'response_cleanup_remaining': {'one': {'containers': [], 'networks': []}}}
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / '.local/twenty-segmented'
            (base/'attempts').mkdir(parents=True)
            archive = base / 'fixture/response'
            archive.mkdir(parents=True)
            (archive/'credential-trial.json').write_text('{}')
            (archive.parent/'deployment.json').write_text(json.dumps(fixture))
            path = base/'attempts'/(attempt+'.json')
            path.write_text(json.dumps(ledger))
            with patch('tools.onboard_twenty.ROOT', root):
                self.assertEqual(response_archive({'status':'PASS', 'attempt':attempt}, revision, False)[0], archive)
                with self.assertRaisesRegex(ValueError, 'does not match'):
                    response_archive({'status':'PASS', 'attempt':attempt}, revision, False, launched_ns=26)
                ledger['response_cleanup_remaining']['one']['containers'].append('still here')
                path.write_text(json.dumps(ledger))
                with self.assertRaisesRegex(ValueError, 'cleanup was incomplete'):
                    response_archive({'status':'PASS', 'attempt':attempt}, revision, False)
