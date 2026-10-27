"""LP-03 SQL round-trip fusion tests with executor-internal fakes.

These pin the statement shape (one durable audit INSERT, one combined
credential/family-expiry read). They are control-flow tests, not native
evidence; the native regressions are recorded separately.
"""
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from chakravyuh.sessions import Denied, Registry, fingerprint
from runtime import authorization_server

TOKEN = "a" * 64
FAMILY = "b" * 32


class Result:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class Connection:
    def __init__(self, rows, log):
        self.rows, self.log = rows, log

    def execute(self, query, params=()):
        self.log.append(("execute", " ".join(query.split()), params))
        for marker, row in self.rows:
            if marker in query:
                return Result(row)
        raise AssertionError("unexpected query: " + query)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeRegistry:
    instance = "inst-1"
    audit = staticmethod(Registry.audit)

    def __init__(self, rows=(("sessions.audit", None),)):
        self.rows, self.log = list(rows), []

    def connect(self):
        return Connection(self.rows, self.log)


def locked_rows(*, family_unexpired=True, credential_unexpired=True, family_state="active"):
    return [
        ("FROM sessions.credentials c JOIN sessions.families f",
         {"family": FAMILY, "principal": "user-a"}),
        ("FROM sessions.principals", {"id": "user-a", "enabled": True, "epoch": 1, "role": "user"}),
        ("FROM sessions.families", {"id": FAMILY, "principal": "user-a", "principal_epoch": 1,
                                    "epoch": 1, "state": family_state,
                                    "expires_at": datetime.now(timezone.utc)}),
        ("FROM sessions.credentials",
         {"unexpired": credential_unexpired, "family_unexpired": family_unexpired,
          "revoked": False, "epoch": 1, "csrf_digest": fingerprint("c" * 64), "id": "sess-1"}),
    ]


class AuditFusionTests(unittest.TestCase):
    def test_context_is_written_by_the_single_audit_insert(self):
        registry = FakeRegistry()
        correlation = Registry.audit(registry.connect(), "user-a", "allowed", 200, "read",
                                     {"kind": "authorization", "stage": "execution"})
        self.assertEqual(len(registry.log), 1)
        _, query, params = registry.log[0]
        self.assertTrue(query.startswith("INSERT INTO sessions.audit"))
        self.assertIn("correlation_id, context", query)
        self.assertEqual(params[-1], '{"kind": "authorization", "stage": "execution"}')
        self.assertEqual(params[4], correlation)
        self.assertNotIn("UPDATE", query)
        self.assertNotIn("COALESCE", query)

    def test_context_absent_keeps_the_original_statement_and_schema(self):
        registry = FakeRegistry()
        registry.audit(registry.connect(), "negative_probe", "denied", 401, "deny")
        self.assertEqual(len(registry.log), 1)
        _, query, params = registry.log[0]
        self.assertNotIn("context", query)
        self.assertEqual(len(params), 5)

    def test_authorization_record_does_not_update_the_audit_row(self):
        registry = FakeRegistry()
        handler = object.__new__(authorization_server.Handler)
        handler.server = SimpleNamespace(registry=registry, policy=SimpleNamespace(revision="rev-1"))
        correlation = handler.record("user-a", "browser", "customer_a", "execution", "read", 200)
        self.assertEqual(len(registry.log), 1)
        _, query, params = registry.log[0]
        self.assertTrue(query.startswith("INSERT INTO sessions.audit"))
        self.assertNotIn("UPDATE sessions.audit", query)
        self.assertEqual(params[4], correlation)
        self.assertEqual(params[-1], '{"kind": "authorization", "resource": "customer_a", '
                                     '"stage": "execution", "workload": "browser", '
                                     '"policy_revision": "rev-1"}')


class LockedReadTests(unittest.TestCase):
    def test_locked_reads_four_statements_without_a_separate_expiry_query(self):
        registry = FakeRegistry(locked_rows())
        with registry.connect() as connection:
            identity = Registry._locked(None, connection, TOKEN)
        self.assertEqual(identity["principal"], "user-a")
        self.assertEqual(len(registry.log), 4)
        self.assertFalse(any("SELECT %s > clock_timestamp()" in q for _, q, _ in registry.log))
        _, query, params = registry.log[3]
        self.assertIn("%s::timestamptz>clock_timestamp() AS family_unexpired", query)
        self.assertEqual(params[1], fingerprint(TOKEN))

    def test_expired_family_is_still_denied_by_the_combined_recheck(self):
        registry = FakeRegistry(locked_rows(family_unexpired=False))
        with registry.connect() as connection:
            with self.assertRaisesRegex(Denied, "credential denied"):
                Registry._locked(None, connection, TOKEN)

    def test_expired_credential_is_denied(self):
        registry = FakeRegistry(locked_rows(credential_unexpired=False))
        with registry.connect() as connection:
            with self.assertRaisesRegex(Denied, "credential denied"):
                Registry._locked(None, connection, TOKEN)

    def test_inactive_family_is_denied(self):
        registry = FakeRegistry(locked_rows(family_state="revoking"))
        with registry.connect() as connection:
            with self.assertRaisesRegex(Denied, "credential denied"):
                Registry._locked(None, connection, TOKEN)


if __name__ == "__main__":
    unittest.main()
