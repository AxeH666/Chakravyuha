"""Revocation verification must not treat reclaimed closed handles as unknown."""
import hashlib
import unittest
import psycopg
from unittest.mock import Mock, patch

from chakravyuh.credential_inventory import PROTOCOL
from chakravyuh.evidence import canonical
from chakravyuh import response_lab


FAMILY = 'f' * 32
HANDLE = 'a' * 32


def record():
    return dict(id=HANDLE, family=FAMILY, epoch=1, resource='customer_a', action='decrypt',
                parent='parent-accessor', accessor='archived-accessor', phase='closed',
                created_at='2026-10-28T10:00:00+00:00', closed_at='2026-10-28T10:00:01+00:00')


class Result:
    def __init__(self, rows=None): self.rows = rows or []
    def fetchone(self): return self.rows[0] if self.rows else None
    def fetchall(self): return list(self.rows)


class DB:
    def __init__(self, archived, hot, undefined=False):
        self.archived, self.hot, self.undefined = archived, hot, undefined
    def execute(self, query, params=()):
        q = ' '.join(query.split())
        if 'FROM sessions.families' in q: return Result([{'state': 'revoked', 'principal': 'user-a'}])
        if 'FROM sessions.operations' in q: return Result([{'epoch': 1, 'closed_at': 't', 'resources': {
            'target': 'customer_a', 'action': 'read', 'phase': 'closed',
            'credential_protocol': PROTOCOL, 'operation_complete': True,
            'credential_state': 'inventory_managed', 'credential_handle': HANDLE}}])
        if 'FROM sessions.crypto_handles' in q: return Result(self.hot)
        if 'FROM sessions.crypto_archive' in q:
            if self.undefined: raise psycopg.errors.UndefinedTable('missing archive table')
            return Result(self.archived)
        raise AssertionError(q[:80])
    def __enter__(self): return self
    def __exit__(self, *a): return False


class Registry:
    def __init__(self, archived, hot, undefined=False): self.archived, self.hot, self.undefined = archived, hot, undefined
    def connect(self): return DB(self.archived, self.hot, self.undefined)


class Controller:
    accessor = 'control-accessor'
    def call(self, method, path, body):
        if body.get('accessor') == 'control-accessor':
            return 200, {'data': {'accessor': 'control-accessor'}}, {}
        return 403, {}, {}


class Scope:
    def controller(self): return Controller()


class Issuers:
    scopes = {'a': Scope(), 'b': Scope()}


class Business:
    def __init__(self): pass
    def execute(self, query, params=()): return Result([(0,)])
    def __enter__(self): return self
    def __exit__(self, *a): return False


class VerifierTests(unittest.TestCase):
    def build(self, archived, hot=(), undefined=False):
        with patch.object(response_lab.resource_lab, 'issuer', return_value=Issuers()), \
                patch.object(response_lab.business_lab, 'db_config', return_value={}), \
                patch.object(response_lab.psycopg, 'connect', return_value=Business()), \
                patch.object(response_lab.business_lab, 'call', return_value=(403, {}, {})):
            verifier = response_lab.RevocationVerifier({'credential_protocol': PROTOCOL},
                Registry(archived, list(hot), undefined), {FAMILY: {'principal': 'user-a', 'token': 't' * 64}})
            return verifier(FAMILY)

    def test_exact_archived_closed_handle_is_fenced_without_a_hot_row(self):
        item = record()
        result = self.build([{'record': item, 'digest': hashlib.sha256(canonical(item)).hexdigest()}])
        self.assertTrue(result['resource_handles_fenced'])
        self.assertEqual(result['inventory_rows_checked'], 1)
        self.assertGreaterEqual(result['vault_accessors_checked'], 1)

    def test_closed_hot_handle_needs_no_archive_row(self):
        hot = record()
        result = self.build([], hot=[hot])
        self.assertTrue(result['resource_handles_fenced'])
        self.assertEqual(result['inventory_rows_checked'], 1)

    def test_archive_table_absent_with_a_missing_handle_stays_unknown(self):
        result = self.build([], hot=[], undefined=True)
        self.assertFalse(result['resource_handles_fenced'])

    def test_missing_archived_handle_stays_unknown(self):
        result = self.build([])
        self.assertFalse(result['resource_handles_fenced'])
        self.assertEqual(result['inventory_rows_checked'], 0)

    def test_corrupt_archive_digest_stays_unknown(self):
        item = record()
        result = self.build([{'record': item, 'digest': '0' * 64}])
        self.assertFalse(result['resource_handles_fenced'])


if __name__ == '__main__':
    unittest.main()
