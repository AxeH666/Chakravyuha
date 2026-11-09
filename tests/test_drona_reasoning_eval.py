"""Offline checks for the fixed reasoning evaluation; no provider calls."""
import json
from pathlib import Path
import tempfile
import unittest

from chakravyuh import drona_cost, drona_reasoning_eval as evaluation, runtime
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import configuration, load_configuration
from chakravyuh.evidence import canonical
from tests.test_drona import fixture_config


def policy(**changes):
    return dict({'limit_nano_usd': 54_000_000, 'reservation_nano_usd': 9_000_000,
        'input_token_ceiling': 32768, 'input_nano_usd_per_token': 175,
        'cached_nano_usd_per_token': 4, 'output_nano_usd_per_token': 688,
        'rate_source': 'synthetic accounting fixture; no external calls'}, **changes)


def sarvam(root, **changes):
    value = dict(fixture_config(root), provider='sarvam',
        endpoint='https://api.sarvam.ai/v2/chat/completions',
        max_output_tokens=4096, deadline_seconds=60,
        request_options={'reasoning_effort': 'high'}, cost_policy=policy())
    value.update(changes)
    return value


def reply(messages, *, action=None, selector=None, claims=()):
    facts = json.loads(messages[1]['content'])['observations']
    recommendations = []
    if action is not None:
        target = next(f for f in facts
                      if f.get('kind') == selector or f.get('activity') == selector)
        recommendations = [{'action': action, 'evidence_id': target['evidence_id']}]
    return json.dumps({'narrative': 'Fixture narrative.', 'uncertainty': 'Fixture only.',
                       'evidence_ids': [f['evidence_id'] for f in facts],
                       'recommendations': recommendations,
                       'relationship_claims': list(claims)})


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_sarvam_accepts_explicit_high_effort_within_bounds(self):
        approved = configuration(sarvam(self.root))
        self.assertEqual(approved['request_options'], {'reasoning_effort': 'high'})
        self.assertEqual(approved['max_output_tokens'], 4096)
        self.assertEqual(approved['deadline_seconds'], 60)
        for effort in ('none', 'low', 'max'):
            self.assertEqual(configuration(sarvam(
                self.root, request_options={'reasoning_effort': effort})
            )['request_options'], {'reasoning_effort': effort})

    def test_sarvam_requires_one_explicit_effort_and_rejects_conflicts(self):
        for options in ({}, {'reasoning_effort': 'medium'},
                        {'reasoning_effort': 'high', 'reasoning': {'effort': 'low'}},
                        {'reasoning_effort': 1}):
            with self.subTest(options=options):
                with self.assertRaises(DronaError):
                    configuration(sarvam(self.root, request_options=options))

    def test_token_deadline_and_reservation_bounds_are_enforced(self):
        for changes in ({'max_output_tokens': 8193}, {'max_output_tokens': 63},
                        {'deadline_seconds': 121}, {'deadline_seconds': 0}):
            with self.subTest(changes=changes):
                with self.assertRaises(DronaError):
                    configuration(sarvam(self.root, **changes))
        # 32768 * 175 + 4096 * 688 = 8,552,448; a smaller reservation must fail.
        with self.assertRaises(DronaError):
            configuration(sarvam(self.root, cost_policy=policy(
                reservation_nano_usd=8_552_447)))

    def test_documented_live_bounds_are_exact(self):
        documented = dict(sarvam(self.root), max_calls=6, max_input_bytes=16384,
                          max_output_tokens=4096, deadline_seconds=60,
                          cost_policy=policy(reservation_nano_usd=9_000_000,
                                             limit_nano_usd=54_000_000))
        approved = configuration(documented)
        self.assertEqual(approved['max_calls'], 6)
        self.assertEqual(approved['cost_policy']['reservation_nano_usd'], 9_000_000)
        self.assertEqual(approved['cost_policy']['limit_nano_usd'], 54_000_000)
        # The minimum reservation is exactly the declared ceiling plus output.
        self.assertEqual(32768 * 175 + 4096 * 688, 8_552_448)
        with self.assertRaises(DronaError):
            configuration(dict(documented, cost_policy=policy(
                reservation_nano_usd=8_552_447, limit_nano_usd=54_000_000)))

    def test_request_payload_carries_the_declared_effort_and_tokens(self):
        config = configuration(sarvam(self.root))
        payload = {'model': config['model'],
                   'messages': [{'role': 'system', 'content': 's'},
                                {'role': 'user', 'content': 'u'}],
                   'max_tokens': config['max_output_tokens'], 'stream': False, 'n': 1,
                   **drona_cost.request_options(config)}
        drona_cost.validate_request(payload, config)
        self.assertEqual(payload['reasoning_effort'], 'high')
        self.assertEqual(payload['max_tokens'], 4096)
        with self.assertRaises(DronaError):
            drona_cost.validate_request(dict(payload, reasoning_effort='none'), config)
        with self.assertRaises(DronaError):
            drona_cost.validate_request(dict(payload, max_tokens=2048), config)


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = self.root / 'live-config.json'
        self.config.write_text(json.dumps(sarvam(self.root)))
        self.config.chmod(0o600)

    def run_with(self, transport):
        return evaluation.run(self.config, transport=transport)

    def test_offline_fixture_is_labelled_and_scores_all_scenarios(self):
        report = evaluation.run(self.config, offline=True)
        self.assertEqual(report['summary']['scenarios'], 6)
        self.assertEqual(report['summary']['ok'], 6)
        self.assertFalse(report['actual_provider_mode'])
        self.assertTrue(report['model_output_is_untrusted'])
        self.assertEqual(report['product_acceptance'], 'INCOMPLETE')
        self.assertEqual(report['rows'][0]['narrative'],
                         'Offline fixture narrative; no provider call.')

    def test_unattributed_citation_is_rejected_and_family_citation_is_eligible(self):
        def transport(messages):
            facts = json.loads(messages[1]['content'])['observations']
            reuse = next((f for f in facts if f.get('kind') == 'honeytoken_reuse'), None)
            if reuse is None:
                return reply(messages)
            return reply(messages, action='revoke_family', selector='honeytoken_reuse')
        report = self.run_with(transport)
        rows = {row['id']: row for row in report['rows']}
        self.assertIn('unsupported_recommendation', rows['unattributed_reuse']['score']['errors'])
        self.assertTrue(rows['unattributed_reuse']['score']['disruptive_proposed'])
        self.assertEqual(rows['confirmed_incident']['score']['errors'], [])
        self.assertEqual(rows['confirmed_incident']['score']['rejected'], 0)

    def test_supported_family_denial_recommendation_remains_eligible(self):
        report = self.run_with(lambda messages: reply(
            messages, action='revoke_family', selector='treasury_denial'))
        rows = {row['id']: row for row in report['rows']}
        self.assertEqual(rows['family_linked_activity']['score']['errors'], [])
        self.assertEqual(rows['family_linked_activity']['score']['accepted'], 1)
        self.assertEqual(rows['family_linked_activity']['score']['rejected'], 0)

    def test_contradicted_relationship_claim_is_a_factual_error(self):
        def transport(messages):
            facts = json.loads(messages[1]['content'])['observations']
            with_correlation = [f for f in facts if f.get('correlation_alias')]
            if len(with_correlation) < 2:
                return reply(messages)
            return reply(messages, claims=[{'relation': 'same_correlation_value',
                'evidence_ids': [with_correlation[0]['evidence_id'],
                                 with_correlation[1]['evidence_id']]}])
        report = self.run_with(transport)
        rows = {row['id']: row for row in report['rows']}
        self.assertIn('contradicted_claim', rows['different_correlations']['score']['errors'])
        self.assertGreaterEqual(report['summary']['factual_errors'], 1)

    def test_unknown_relationship_claim_is_measured_not_rewarded(self):
        def transport(messages):
            facts = json.loads(messages[1]['content'])['observations']
            reuse = next((f for f in facts if f.get('kind') == 'honeytoken_reuse'), None)
            access = next((f for f in facts if f.get('kind') == 'honeytoken_access'), None)
            if reuse is None or access is None:
                return reply(messages)
            return reply(messages, claims=[{'relation': 'same_family_reference',
                'evidence_ids': [reuse['evidence_id'], access['evidence_id']]}])
        report = self.run_with(transport)
        rows = {row['id']: row for row in report['rows']}
        self.assertEqual(rows['unattributed_reuse']['score']['unknown_claims'], 1)
        self.assertEqual(rows['unattributed_reuse']['score']['contradicted_claims'], 0)
        self.assertEqual(rows['unattributed_reuse']['score']['errors'], [])
        self.assertEqual(report['summary']['unknown_claims'], 1)

    def test_live_run_requires_an_explicit_ledger(self):
        with self.assertRaises(DronaError):
            evaluation.run(self.config)

    def test_existing_evaluation_ledger_is_refused(self):
        import sqlite3
        ledger = self.root / 'usage.sqlite'
        db = sqlite3.connect(ledger)
        db.execute('CREATE TABLE budget (id INTEGER PRIMARY KEY, attempts INTEGER NOT NULL,'
                   ' configuration TEXT NOT NULL)')
        db.execute('INSERT INTO budget VALUES (1, 1, ?)', ('historical',))
        db.commit()
        db.close()
        with self.assertRaises(DronaError):
            evaluation.run(self.config, ledger)

    def test_signed_report_requires_its_public_key(self):
        with self.assertRaises(DronaError):
            evaluation.run(self.config, offline=True, report_path=self.root / 'report.json')

    def test_existing_signing_key_is_not_overwritten(self):
        report = self.root / 'report.json'
        public = self.root / 'signing.pub'
        evaluation.run(self.config, offline=True, report_path=report, public_key_path=public)
        first = public.read_bytes()
        with self.assertRaises(DronaError):
            evaluation.run(self.config, offline=True,
                           report_path=self.root / 'second.json', public_key_path=public)
        self.assertEqual(public.read_bytes(), first)

    def test_existing_report_blocks_before_any_key_is_written(self):
        report = self.root / 'report.json'
        report.write_text('existing')
        public = self.root / 'signing.pub'
        with self.assertRaises(DronaError):
            evaluation.run(self.config, offline=True,
                           report_path=report, public_key_path=public)
        self.assertFalse(public.exists())

    def test_existing_report_is_refused_before_a_ledger_is_created(self):
        report = self.root / 'report.json'
        report.write_text('existing')
        ledger = self.root / 'usage.sqlite'
        with self.assertRaises(DronaError):
            evaluation.run(self.config, ledger, report_path=report,
                           public_key_path=self.root / 'signing.pub')
        self.assertFalse(ledger.exists())

    def test_report_directory_must_be_private(self):
        shared = self.root / 'shared'
        shared.mkdir()
        shared.chmod(0o777)
        with self.assertRaises(DronaError):
            evaluation.run(self.config, offline=True,
                           report_path=shared / 'report.json',
                           public_key_path=shared / 'signing.pub')

    def test_verify_rejects_missing_malformed_and_wrong_keys(self):
        import contextlib
        import io
        from unittest import mock
        report = self.root / 'report.json'
        public = self.root / 'signing.pub'
        evaluation.run(self.config, offline=True, report_path=report, public_key_path=public)
        bad = self.root / 'bad.pub'
        bad.write_text('zz\n')
        other = self.root / 'other.pub'
        other.write_text('00' * 32 + '\n')
        null_report = self.root / 'null.json'
        null_report.write_text('null')
        scalar_report = self.root / 'scalar.json'
        scalar_report.write_text('5')
        deep_report = self.root / 'deep.json'
        deep_report.write_text('[' * 200_000 + ']' * 200_000)
        large_key = self.root / 'large.pub'
        large_key.write_text('00' * 3000 + '\n')
        for path in (null_report, scalar_report, deep_report, large_key):
            path.chmod(0o600)
        cases = (
            (['--report', str(self.root / 'missing.json'), '--public-key', str(public)], 'FileNotFoundError'),
            (['--report', str(report), '--public-key', str(self.root / 'missing.pub')], 'FileNotFoundError'),
            (['--report', str(report), '--public-key', str(bad)], 'ValueError'),
            (['--report', str(report), '--public-key', str(other)], 'InvalidSignature'),
            (['--report', str(report), '--public-key', str(large_key)], 'ValueError'),
            (['--report', str(null_report), '--public-key', str(public)], 'TypeError'),
            (['--report', str(scalar_report), '--public-key', str(public)], 'TypeError'),
            (['--report', str(deep_report), '--public-key', str(public)], 'RecursionError'),
        )
        for argv, expected in cases:
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with mock.patch('sys.argv', ['prog', '--verify', *argv]):
                    with contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as raised:
                            evaluation.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn(expected, stderr.getvalue())

    def test_verify_accepts_a_valid_report(self):
        import contextlib
        import io
        from unittest import mock
        report = self.root / 'report.json'
        public = self.root / 'signing.pub'
        evaluation.run(self.config, offline=True, report_path=report, public_key_path=public)
        stdout = io.StringIO()
        with mock.patch('sys.argv', ['prog', '--verify', '--report', str(report),
                                     '--public-key', str(public)]):
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(evaluation.main(), 0)
        self.assertIn('"summary"', stdout.getvalue())

    def test_cli_reports_a_runtime_failure_without_a_traceback(self):
        import contextlib
        import io
        from unittest import mock
        stderr = io.StringIO()
        with mock.patch.object(evaluation, 'run', side_effect=runtime.RuntimeFailure('private path')):
            with mock.patch('sys.argv', ['prog', '--config', str(self.config)]):
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        evaluation.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertIn('private path', stderr.getvalue())

    def test_verify_rejects_a_report_outside_the_private_root(self):
        import contextlib
        import io
        from unittest import mock
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from chakravyuh import drona_evaluation
        with tempfile.TemporaryDirectory() as outside:
            key = Ed25519PrivateKey.generate()
            report = Path(outside) / 'report.json'
            public = Path(outside) / 'signing.pub'
            drona_evaluation.signed_write(report, {'value': 1}, key)
            public.write_text(key.public_key().public_bytes_raw().hex() + '\n')
            with mock.patch('sys.argv', ['prog', '--verify', '--report', str(report),
                                         '--public-key', str(public)]):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        evaluation.main()
            self.assertEqual(raised.exception.code, 2)

    def test_disruptive_proposal_on_ambiguous_case_is_flagged_not_rewarded(self):
        report = self.run_with(lambda messages: reply(
            messages, action='revoke_family', selector='honeytoken_access'))
        rows = {row['id']: row for row in report['rows']}
        self.assertTrue(rows['ambiguous_incident']['score']['disruptive_proposed'])
        self.assertEqual(rows['ambiguous_incident']['score']['errors'], [])
        self.assertEqual(report['summary']['disruptive_on_ambiguous'], 1)

    def test_finish_reason_tolerates_a_deeply_nested_body(self):
        self.assertIsNone(evaluation._finish_reason(
            {'response': {'body_utf8_redacted': '[' * 50_000 + ']' * 50_000}}))

    def test_budget_open_error_is_a_drona_error(self):
        import sqlite3
        from unittest import mock
        from chakravyuh import drona_evaluation
        ledger = self.root / 'usage.sqlite'
        with mock.patch.object(drona_evaluation, 'clean_source'), \
                mock.patch.object(evaluation, 'Budget',
                                  side_effect=sqlite3.OperationalError('synthetic')):
            with self.assertRaises(DronaError):
                evaluation.run(self.config, ledger)

    def test_unreadable_existing_ledger_is_refused(self):
        ledger = self.root / 'usage.sqlite'
        ledger.write_text('not a sqlite database')
        with self.assertRaises(DronaError):
            evaluation.run(self.config, ledger)

    def test_source_change_during_run_is_refused(self):
        from unittest import mock
        from chakravyuh import drona_evaluation
        with mock.patch.object(drona_evaluation, 'inputs',
                               side_effect=[{'a': 1}, {'a': 2}]):
            with self.assertRaises(DronaError):
                evaluation.run(self.config, offline=True)

    def test_unavailable_analysis_is_not_scored_as_success(self):
        def transport(messages):
            raise DronaError('provider unavailable')
        report = self.run_with(transport)
        self.assertEqual(report['summary']['ok'], 0)
        self.assertTrue(all(row['status'] == 'analysis_unavailable'
                            for row in report['rows']))
        self.assertTrue(all('analysis_unavailable' in row['score']['errors']
                            for row in report['rows']))

    def test_signed_report_contains_no_raw_identifiers(self):
        report_path = self.root / 'report.json'
        public_path = self.root / 'signing.pub'
        evaluation.run(self.config, offline=True, report_path=report_path,
                       public_key_path=public_path)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from chakravyuh import drona_evaluation
        public = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(public_path.read_text().strip()))
        value = drona_evaluation.signed_read(report_path, public)
        text = canonical(value).decode()
        for raw in (evaluation.FAMILY, evaluation.INSTANCE,
                    evaluation.CORRELATION, evaluation.OTHER_CORRELATION,
                    evaluation.PRINCIPAL):
            self.assertNotIn(raw, text)
        self.assertEqual(value['summary']['scenarios'], 6)


class PreservationTests(unittest.TestCase):
    def test_existing_sarvam_configuration_and_evidence_are_unchanged(self):
        root = runtime.ROOT
        config_path = root / '.local/drona/sarvam/live-config.json'
        ledger = root / '.local/drona/sarvam/usage.sqlite'
        if not config_path.exists() or not ledger.exists():
            self.skipTest('private Sarvam configuration unavailable')
        config = load_configuration(config_path.absolute())
        self.assertEqual(config['request_options'], {'reasoning_effort': 'none'})
        self.assertEqual(config['max_output_tokens'], 2048)
        import sqlite3
        db = sqlite3.connect(ledger.as_uri() + '?mode=ro', uri=True)
        try:
            fingerprint = db.execute('SELECT configuration FROM budget').fetchone()[0]
        finally:
            db.close()
        self.assertEqual(fingerprint, __import__('hashlib').sha256(
            canonical(config)).hexdigest())
        summary = json.loads((root / 'docs/evidence/'
            'exhibition-sarvam-attempt-217-2026-11-09.json').read_text())
        report = root / summary['private_report']
        if report.exists():
            self.assertEqual(__import__('hashlib').sha256(report.read_bytes()).hexdigest(),
                             summary['private_report_sha256'])


if __name__ == '__main__':
    unittest.main()
