import unittest

from chakravyuh.demo_proof import verify_wire
from chakravyuh.evidence import canonical


class WireProofTests(unittest.TestCase):
    def setUp(self):
        self.ref = "1" * 32
        self.body = canonical({"error": "policy denied", "evidence_correlation_id": self.ref})
        self.headers = [
            ("content-length", str(len(self.body))),
            ("server", "envoy"),
            ("content-type", "text/plain"),
            ("x-chakra-correlation", self.ref),
            ("date", "Mon, 30 Nov 2026 08:17:29 GMT"),
        ]

    def test_requires_exact_denial_envelope(self):
        self.assertIsNone(verify_wire(403, self.headers, self.body, self.ref, {}, [b"protected"]))
        for headers, body in [
            (self.headers, self.body + b"protected"),
            (self.headers + [("location", "extra")], self.body),
            (self.headers + [("server", "envoy")], self.body),
            (self.headers[:-1] + [("date", "protected")], self.body),
        ]:
            with self.subTest(headers=headers), self.assertRaises(ValueError):
                verify_wire(403, headers, body, self.ref, {}, [b"protected"])
