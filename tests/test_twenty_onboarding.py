from hashlib import sha256
import json
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import digest
from tools.onboard_twenty import main, response_archive, upstream_recipe, verify_pinned_response


class OnboardingEvidenceTests(unittest.TestCase):
    def test_failed_preflight_records_private_log_and_measurement(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (patch('tools.onboard_twenty.ROOT', root), patch('sys.argv', ['onboard_twenty.py']),
                  patch('subprocess.check_output', side_effect=['1' * 40, '']),
                  patch('subprocess.run', return_value=subprocess.CompletedProcess([], 1, b'', b'Unavailable\n')),
                  patch('builtins.print')):
                self.assertEqual(main(), 1)
            directory, = (root/'.local/onboarding').iterdir()
            log = directory/'commands.log'
            report = directory/'measurement.json'
            self.assertEqual(log.read_text(), 'Unavailable\n')
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
            measurement = json.loads(report.read_bytes())
            self.assertEqual(measurement['status'], 'FAIL')
            self.assertEqual(measurement['last_phase'], 'Docker preflight')
            self.assertEqual(measurement['failure'], 'Docker preflight failed')

    def test_other_archive_pair_cannot_use_this_runs_pins(self):
        def snapshot(deployment, workspace):
            owner = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
            registration = {'value': {'system_id': deployment}}
            origin = {'registration_sha256': digest(registration)}
            grant = {'deployment': deployment, 'workspace': workspace, 'origin_sha256': digest(origin)}
            trial = json.dumps({'grant': {'value': grant}})
            return {'trial': trial, 'trust': {'keys': {'owner': owner}}, 'origin': origin, 'owner': owner,
                    'registration': registration, 'fixture': {'deployment_id': deployment}, 'workspace': workspace,
                    'pins': {'trial_sha256': sha256(trial.encode()).hexdigest(), 'runtime_origin_sha256': digest(origin),
                             'runtime_registration_sha256': digest(registration)}}

        first = snapshot('1' * 32, '2' * 32)
        second = snapshot('3' * 32, '4' * 32)
        with (patch('tools.twenty_guarded_response.registered_revision', side_effect=lambda row, *_: row['value']),
              patch('tools.verify_twenty_response.verify', return_value=True) as verifier):
            self.assertTrue(verify_pinned_response(first))
            self.assertTrue(verify_pinned_response(second))
            replacement = first | {key: second[key] for key in ('trial', 'trust')}
            self.assertFalse(verify_pinned_response(replacement))
            self.assertEqual(verifier.call_count, 2)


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
        ledger = {'status': 'PASS', 'attempt_id': attempt, 'component': 'twenty-segmented-origin',
                  'command': 'qualify_twenty_segmented_origin', 'source_revision': revision, 'source_dirty': False,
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
                path.write_text(json.dumps(ledger | {'attempt_id': '4' * 32}))
                with self.assertRaisesRegex(ValueError, 'does not match'):
                    response_archive({'status':'PASS', 'attempt':attempt}, revision, False)
                ledger['response_cleanup_remaining']['one']['containers'].append('still here')
                path.write_text(json.dumps(ledger))
                with self.assertRaisesRegex(ValueError, 'cleanup was incomplete'):
                    response_archive({'status':'PASS', 'attempt':attempt}, revision, False)
