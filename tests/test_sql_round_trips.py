"""LP-03 SQL round-trip fusion tests with executor-internal fakes.

These pin the statement shape (one durable audit INSERT, one server-side
live-lock call). They are control-flow tests, not native evidence; the native
regressions are recorded separately.
"""
import unittest
from types import SimpleNamespace

import psycopg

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
    def __init__(self, rows, log, function_row=None, function_error=None):
        self.rows, self.log = rows, log
        self.function_row, self.function_error = function_row, function_error

    def execute(self, query, params=()):
        self.log.append(("execute", " ".join(query.split()), params))
        if "sessions.lock_identity" in query:
            if self.function_error is not None:
                raise self.function_error
            return Result(self.function_row)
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

    def __init__(self, rows=(("sessions.audit", None),), function_row=None, function_error=None):
        self.rows, self.log = list(rows), []
        self.function_row, self.function_error = function_row, function_error

    def connect(self):
        return Connection(self.rows, self.log, self.function_row, self.function_error)


def identity_row(**overrides):
    row = {"principal": "user-a", "role": "user", "session": "sess-1",
           "family": FAMILY, "epoch": 1, "csrf_digest": fingerprint("c" * 64)}
    row.update(overrides)
    return row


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

    def test_context_absent_keeps_the_five_column_statement(self):
        registry = FakeRegistry()
        Registry.audit(registry.connect(), "negative_probe", "denied", 401, "deny")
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
    def test_guarded_lookup_is_one_server_side_call(self):
        registry = FakeRegistry(function_row=identity_row())
        with registry.connect() as connection:
            identity = Registry._locked(None, connection, TOKEN)
        self.assertEqual(identity, {"principal": "user-a", "role": "user", "session_id": "sess-1",
                                    "family": FAMILY, "epoch": 1})
        self.assertEqual(len(registry.log), 1)
        _, query, params = registry.log[0]
        self.assertIn("sessions.lock_identity", query)
        self.assertEqual(params, (fingerprint(TOKEN), False))

    def test_mutation_requests_the_exclusive_lock(self):
        registry = FakeRegistry(function_row=identity_row())
        with registry.connect() as connection:
            Registry._locked(None, connection, TOKEN, exclusive=True)
        self.assertEqual(registry.log[0][2], (fingerprint(TOKEN), True))

    def test_no_identity_row_is_denied(self):
        registry = FakeRegistry(function_row=None)
        with registry.connect() as connection:
            with self.assertRaisesRegex(Denied, "credential denied"):
                Registry._locked(None, connection, TOKEN)

    def test_sqlstate_28000_maps_to_denied(self):
        error = psycopg.errors.InvalidAuthorizationSpecification("credential denied")
        registry = FakeRegistry(function_error=error)
        with registry.connect() as connection:
            with self.assertRaisesRegex(Denied, "credential denied"):
                Registry._locked(None, connection, TOKEN)

    def test_other_database_errors_are_not_turned_into_denials(self):
        # Connection/auth failures and lock/statement timeouts are availability
        # errors: they must stay fail-closed (503), not become 401 denials.
        for error in (psycopg.OperationalError("outage"),
                      psycopg.errors.LockNotAvailable("lock timeout"),
                      psycopg.errors.QueryCanceled("statement timeout")):
            with self.subTest(error=type(error).__name__):
                registry = FakeRegistry(function_error=error)
                with registry.connect() as connection:
                    with self.assertRaises(type(error)):
                        Registry._locked(None, connection, TOKEN)

    def test_csrf_is_still_compared_in_python(self):
        registry = FakeRegistry(function_row=identity_row())
        with registry.connect() as connection:
            with self.assertRaisesRegex(Denied, "CSRF denied"):
                Registry._locked(None, connection, TOKEN, csrf="d" * 64)

    def test_matching_csrf_is_accepted(self):
        registry = FakeRegistry(function_row=identity_row())
        with registry.connect() as connection:
            identity = Registry._locked(None, connection, TOKEN, csrf="c" * 64)
        self.assertEqual(identity["session_id"], "sess-1")


if __name__ == "__main__":
    unittest.main()
