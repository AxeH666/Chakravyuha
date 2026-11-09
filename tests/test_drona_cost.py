import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from chakravyuh import drona_cost, runtime
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import Budget, configuration
from chakravyuh.drona_receipts import redacted_response
from chakravyuh.evidence import canonical
from tests.test_drona import fixture_config


def policy(**changes):
    return dict({'limit_nano_usd': 16_000_000, 'reservation_nano_usd': 8_000_000,
        'input_token_ceiling': 32768, 'input_nano_usd_per_token': 150,
        'cached_nano_usd_per_token': 30, 'output_nano_usd_per_token': 500,
        'rate_source': 'synthetic accounting fixture; no external calls'}, **changes)


def payload(config):
    return canonical({'model': config['model'], 'messages': [{'role': 'system', 'content': 'Synthetic system'},
        {'role': 'user', 'content': 'Synthetic request'}], 'max_tokens': config['max_output_tokens'],
        'stream': False, 'n': 1, **drona_cost.request_options(config)})


class CostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local'); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = fixture_config(self.root, max_calls=4, cost_policy=policy())

    def open(self):
        value = Budget(self.root / 'usage.sqlite', self.config); self.addCleanup(value.close); return value

    def test_openrouter_effective_options_disable_mandatory_reasoning(self):
        self.assertEqual(drona_cost.request_options(
            dict(self.config, provider='openrouter'))['reasoning'], {'effort': 'none'})
        self.assertNotIn('reasoning', drona_cost.request_options(self.config))
        with self.assertRaises(DronaError):
            drona_cost.request_options(dict(
                self.config, provider='openrouter',
                request_options={'reasoning_effort': 'low'}))

    def test_currency_cap_includes_unknown_and_failure_no_refund_reopen(self):
        b = self.open(); raw = payload(self.config)
        for result in ({'usage': {'status': 'UNKNOWN'}, 'outcome': 'transport_error'},
                       {'usage': {'status': 'UNKNOWN'}, 'outcome': 'response_rejected'}):
            attempt = b.reserve(raw); b.finish(attempt, result)
        other = self.open()
        with self.assertRaises(DronaError): other.reserve(raw)
        self.assertEqual(other.db.execute('SELECT reserved,halt_reason FROM currency').fetchone(), (16_000_000, None))
        self.assertEqual(other.db.execute('SELECT attempts FROM budget').fetchone()[0], 2)
        for row in other.db.execute('SELECT result FROM receipts'):
            cost = json.loads(row[0])['cost']; self.assertIsNone(cost['provider_reported_cost_nano_usd'])
            self.assertFalse(cost['reservation_refunded'])

    def test_provider_over_bound_persists_halt_and_suppresses_completion(self):
        b = self.open(); attempt = b.reserve(payload(self.config))
        usage = {'status': 'PROVIDER_REPORTED', 'prompt_tokens': 32769, 'cached_tokens': 0,
                 'completion_tokens': 1, 'total_tokens': 32770}
        with self.assertRaises(DronaError): b.finish(attempt, {'usage': usage})
        other = self.open()
        self.assertEqual(other.db.execute('SELECT halt_reason FROM currency').fetchone()[0], 'provider_exceeded_declared_bounds')
        with self.assertRaises(DronaError): other.reserve(payload(self.config))
        self.assertEqual(json.loads(other.db.execute('SELECT result FROM receipts').fetchone()[0])['cost']['provider_reported_cost_nano_usd'], 32769 * 150 + 500)

    def test_known_usage_cost_is_integer_and_does_not_release_reservation(self):
        b = self.open(); i = b.reserve(payload(self.config))
        b.finish(i, {'usage': {'status': 'PROVIDER_REPORTED', 'prompt_tokens': 100,
            'cached_tokens': 25, 'completion_tokens': 10, 'total_tokens': 110}})
        r = json.loads(b.db.execute('SELECT result FROM receipts').fetchone()[0])
        self.assertEqual(r['cost']['provider_reported_cost_nano_usd'], 75 * 150 + 25 * 30 + 10 * 500)
        self.assertFalse(r['cost']['billing_verified'])
        self.assertEqual(b.db.execute('SELECT reserved FROM currency').fetchone()[0], 8_000_000)

    def test_failing_final_write_preserves_pending_and_blocks_next_paid_attempt(self):
        b = self.open(); i = b.reserve(payload(self.config))
        b.db.execute("CREATE TRIGGER fail_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT,'synthetic'); END")
        with self.assertRaises(sqlite3.IntegrityError): b.finish(i, {'usage': {'status': 'UNKNOWN'}})
        other = self.open()
        self.assertEqual(other.db.execute('SELECT state,result FROM receipts').fetchone(), ('pending_unknown', None))
        with self.assertRaises(DronaError): other.reserve(payload(self.config))
        self.assertEqual(other.db.execute('SELECT reserved FROM currency').fetchone()[0], 8_000_000)

    def test_atomic_insert_failure_rolls_back_both_counters_and_unresolved_blocks_overlap(self):
        b = self.open(); raw = payload(self.config)
        b.db.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON receipts BEGIN SELECT RAISE(ABORT,'synthetic'); END")
        with self.assertRaises(sqlite3.IntegrityError): b.reserve(raw)
        self.assertEqual(b.db.execute('SELECT reserved FROM currency').fetchone()[0], 0)
        self.assertEqual(b.db.execute('SELECT attempts FROM budget').fetchone()[0], 0)
        b.db.execute('DROP TRIGGER fail_insert'); b.reserve(raw)
        with self.assertRaises(DronaError): self.open().reserve(raw)

    def test_sarvam_requires_one_explicit_reasoning_effort_and_lowercase_provider(self):
        with self.assertRaises(DronaError):
            configuration(dict(self.config, provider='sarvam', request_options={}))
        with self.assertRaises(DronaError):
            configuration(dict(self.config, provider='sarvam',
                               request_options={'reasoning_effort': 'medium'}))
        with self.assertRaises(DronaError):
            configuration(dict(self.config, provider='sarvam',
                               request_options={'reasoning_effort': 'none',
                                                'reasoning': {'effort': 'low'}}))
        for effort in ('none', 'low', 'high', 'max'):
            with self.subTest(effort=effort):
                approved = configuration(dict(self.config, provider='sarvam',
                                              request_options={'reasoning_effort': effort}))
                self.assertEqual(approved['request_options'], {'reasoning_effort': effort})
        with self.assertRaises(DronaError):
            configuration(dict(self.config, provider='Sarvam'))

    def test_external_config_requires_cost_policy_and_price_change_cannot_reset(self):
        external = fixture_config(self.root, provider='external', endpoint='https://example.invalid/chat/completions')
        with self.assertRaises(DronaError): configuration(external)
        self.open()
        altered = copy.deepcopy(self.config); altered['cost_policy']['limit_nano_usd'] += 1
        with self.assertRaises(DronaError): Budget(self.root / 'usage.sqlite', altered)
        for changes in ({'reservation_nano_usd': True}, {'input_token_ceiling': 1}, {'limit_nano_usd': 1}, {'reservation_nano_usd': 1}):
            with self.assertRaises(DronaError): configuration(dict(self.config, cost_policy=policy(**changes)))
        detached = configuration(self.config); self.config['cost_policy']['limit_nano_usd'] = 1
        self.assertEqual(detached['cost_policy']['limit_nano_usd'], 16_000_000)

    def test_currency_payload_cannot_expand_input_modalities_or_output_limit(self):
        b = self.open(); valid = json.loads(payload(self.config))
        for change in ({'n': 2}, {'max_tokens': 2049}, {'tools': []}, {'model': 'other'},
                       {'messages': [{'role': 'user', 'content': [{'type': 'image_url', 'image_url': 'synthetic'}]}]}):
            with self.assertRaises(DronaError): b.reserve(canonical(dict(valid, **change)))
        self.assertEqual(b.db.execute('SELECT attempts FROM budget').fetchone()[0], 0)

    def test_partial_literal_and_encoded_credentials_are_withheld(self):
        key = 'synthetic-fixture-key-1234567890abcdef'
        for value in (key[:-2], key[2:], key[5:30], key.encode().hex()[:-8], ''.join('\\u%04x' % ord(c) for c in key[:-2])):
            r = redacted_response(value.encode(), key)
            self.assertTrue(r['credential_echo_redacted'])
            self.assertTrue(r['partial_credential_echo_withheld'])
            self.assertEqual(r['body_utf8_redacted'], '[WITHHELD_PARTIAL_PROVIDER_CREDENTIAL]')
            self.assertIsNone(r['utf8_lossless'])

    def test_short_known_fragments_are_withheld_below_old_half_key_threshold(self):
        import base64
        key = 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6a7B8c9D0e1F2'
        forms = (key[:8], key[-8:], key[20:28], key[:31],
                 base64.b64encode(key.encode()).decode()[:16],
                 base64.b64encode(key.encode()).decode()[-16:],
                 key.encode().hex()[:16], key.encode().hex()[-16:],
                 ''.join('\\u%04x' % ord(c) for c in key[:8]))
        for value in forms:
            r = redacted_response(value.encode(), key)
            self.assertTrue(r['credential_echo_redacted'])
            self.assertTrue(r['partial_credential_echo_withheld'])
            self.assertNotIn(value, r['body_utf8_redacted'])
            self.assertEqual(r['body_utf8_redacted'], '[WITHHELD_PARTIAL_PROVIDER_CREDENTIAL]')
            self.assertIsNone(r['utf8_lossless'])
