import base64
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from chakravyuh import runtime
from chakravyuh.drona import DronaError, decode
from chakravyuh.drona_receipts import redacted_response, usage_record
from chakravyuh.drona_transport import Budget, MAX_RESPONSE_BYTES, _headers
from tests.test_drona import fixture_config


class ReceiptTests(unittest.TestCase):
    def test_sarvam_gets_its_native_key_header_and_others_do_not(self):
        sarvam = _headers("sarvam", "synthetic-key")
        self.assertEqual(sarvam["Authorization"], "Bearer synthetic-key")
        self.assertEqual(sarvam["api-subscription-key"], "synthetic-key")
        openrouter = _headers("openrouter", "synthetic-key")
        self.assertNotIn("api-subscription-key", openrouter)
        self.assertEqual(openrouter["Authorization"], "Bearer synthetic-key")

    def test_raw_nested_mixed_unicode_and_encoded_credential_echoes_redacted(self):
        key = "synthetic-fixture/KEY-12345"
        mixed = ''.join(c if i % 2 else '\\u%04x' % ord(c) for i, c in enumerate(key))
        unicode_key = ''.join('\\u%04x' % ord(c) for c in key)
        for text in (key, mixed, unicode_key, json.dumps(unicode_key),
                     json.dumps(json.dumps(mixed)), key.replace('/', '\\/'),
                     base64.b64encode(key.encode()).decode(), key.encode().hex()):
            raw = ('{"message":' + json.dumps(text) + '}').encode()
            receipt = redacted_response(raw, key)
            self.assertTrue(receipt['credential_echo_redacted'], text)
            self.assertIn('[REDACTED_PROVIDER_CREDENTIAL]', receipt['body_utf8_redacted'])
            self.assertNotIn(key, json.dumps(receipt))

    def test_failure_text_and_non_echo_response_preserved_with_hash_and_utf8_limit(self):
        for raw in (b'not JSON', b'{"choices":[]}', b'\xffbad response'):
            r = redacted_response(raw, 'synthetic-fixture-key-12345')
            self.assertFalse(r['credential_echo_redacted'])
            self.assertEqual(r['body_utf8_redacted'], raw.decode(errors='replace'))
            self.assertEqual(r['received_body_bytes'], len(raw))
            self.assertEqual(r['utf8_lossless'], not raw.startswith(b'\xff'))

    def test_response_json_larger_than_16k_uses_the_bounded_provider_bound(self):
        raw = json.dumps({'padding': 'x' * 20000, 'choices': []}).encode()
        with self.assertRaises(DronaError):
            decode(raw)
        self.assertEqual(decode(raw, MAX_RESPONSE_BYTES)['padding'][:1], 'x')

    def test_response_larger_than_the_old_16k_read_cap_is_lossless(self):
        key = 'synthetic-fixture-key-12345'
        raw = json.dumps({'choices': [{'message': {
            'content': 'safe', 'reasoning': 'r' * 20000}}]}).encode()
        r = redacted_response(raw, key)
        self.assertGreater(r['received_body_bytes'], 16384)
        self.assertTrue(r['utf8_lossless'])
        self.assertEqual(r['body_utf8_redacted'], raw.decode())

    def test_truncated_body_cannot_persist_an_unmatched_key_prefix(self):
        key = 'synthetic-fixture-key-12345'
        raw = b' ' * 16370 + key[:15].encode()
        r = redacted_response(raw, key, truncated=True)
        self.assertEqual(r['received_body_bytes'], 16385)
        self.assertTrue(r['body_withheld_due_to_truncation'])
        self.assertNotIn(key[:15], r['body_utf8_redacted'])
        self.assertIsNone(r['utf8_lossless'])

    def test_upper_mixed_hex_and_unpadded_urlsafe_base64_echoes(self):
        key = 'synthetic-fixture-key~~~'
        hex_key = key.encode().hex()
        mixed = ''.join(c.upper() if i % 2 else c for i, c in enumerate(hex_key))
        encoded = [base64.b64encode(key.encode()).decode(), base64.urlsafe_b64encode(key.encode()).decode()]
        for value in (hex_key.upper(), mixed, *encoded, *(v.rstrip('=') for v in encoded)):
            result = redacted_response(value.encode(), key)
            self.assertTrue(result['credential_echo_redacted'])
            self.assertEqual(result['body_utf8_redacted'], '[REDACTED_PROVIDER_CREDENTIAL]')

    def test_usage_never_invents_missing_costs_or_accepts_inconsistent_counts(self):
        self.assertEqual(usage_record({}), {'status': 'UNKNOWN'})
        valid = {'prompt_tokens': 50, 'completion_tokens': 10, 'total_tokens': 60,
                 'prompt_tokens_details': {'cached_tokens': 20}}
        r = usage_record({'usage': valid})
        self.assertEqual(r['status'], 'PROVIDER_REPORTED')
        self.assertFalse(r['billing_verified'])
        for change in ({'total_tokens': 59}, {'prompt_tokens': True}, {'completion_tokens': -1},
                       {'prompt_tokens_details': {'cached_tokens': 51}}):
            self.assertEqual(usage_record({'usage': dict(valid, **change)})['status'], 'INVALID')

    def test_atomic_reservation_crash_unknown_and_exclusive_finish(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT / '.local') as folder:
            root = Path(folder); config = fixture_config(root)
            budget = Budget(root / 'usage.sqlite', config)
            attempt = budget.reserve(b'{"messages":[]}')
            budget.close()
            reopened = Budget(root / 'usage.sqlite', config)
            try:
                row = reopened.db.execute('SELECT state,request,result FROM receipts WHERE attempt=?', (attempt,)).fetchone()
                self.assertEqual(row, ('pending_unknown', '{"messages":[]}', None))
                self.assertEqual(reopened.db.execute('SELECT attempts FROM budget').fetchone()[0], 1)
                reopened.finish(attempt, {'outcome': 'transport_error', 'usage': {'status': 'UNKNOWN'}})
                with self.assertRaises(DronaError): reopened.finish(attempt, {'outcome': 'overwritten'})
                reopened.db.execute("CREATE TRIGGER fail_receipt BEFORE INSERT ON receipts BEGIN SELECT RAISE(ABORT, 'fixture'); END")
                with self.assertRaises(sqlite3.IntegrityError): reopened.reserve(b'{}')
                for invalid in (None, b'not JSON', b' ' * (config['max_input_bytes'] + 1)):
                    with self.assertRaises(DronaError): reopened.reserve(invalid)
                self.assertEqual(reopened.db.execute('SELECT attempts FROM budget').fetchone()[0], 1)
            finally:
                reopened.close()


if __name__ == '__main__':
    unittest.main()
