"""Exact synthetic customer content and deadline checks."""
import unittest
from unittest.mock import patch

from chakravyuh import exhibition_thirdparty as runner


class ContinuityOracleTests(unittest.TestCase):
    def test_request_content_and_deadline(self):
        expected = dict(customer_id="a", name="Synthetic A", contact="a@example.invalid",
                        private_note="synthetic fixture note")
        for record, elapsed, ok in (
            (expected, 2_000_000_000, True),
            (dict(expected, name="Different"), 100, False),
            (dict(expected, customer_id="b"), 100, False),
            ({"customer_id": "a"}, 100, False),
            (dict(expected, extra="unexpected"), 100, False),
            (expected, 2_000_000_001, False),
        ):
            with self.subTest(record=record, elapsed=elapsed):
                with patch.object(runner.authorization, "request", return_value=(200, {"record": record}, {})) as call:
                    with patch.object(runner.authorization, "tls_context"), patch.object(
                            runner.time, "monotonic_ns", side_effect=(0, elapsed)):
                        result = runner._sibling_call({"ports": {"edge": 8443}, "state_dir": "fixture"}, {"token": "fixture"}, expected)
                self.assertIs(result["record"], ok)
                self.assertEqual(call.call_args.kwargs["timeout"], 2)
