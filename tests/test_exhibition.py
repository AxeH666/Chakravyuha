"""Hermetic checks for the signed seven-layer exhibition report."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import exhibition


class EvidenceTests(unittest.TestCase):
    def value(self):
        return {"run_id": "a" * 32, "component_result": "PASS",
                "layers": [{"layer": number, "name": str(number)} for number in range(1, 8)]}

    def signed(self, key):
        value = self.value()
        value["public_key"] = key.public_key().public_bytes_raw().hex()
        value["signing_key_sha256"] = __import__("hashlib").sha256(
            key.public_key().public_bytes_raw()).hexdigest()
        return exhibition.sign(value, key)

    def test_signed_report_verifies_and_binds_the_run(self):
        key = Ed25519PrivateKey.generate()
        envelope = self.signed(key)
        verified = exhibition.verify(envelope, key.public_key().public_bytes_raw(), "a" * 32)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["layers"], list(range(1, 8)))
        with self.assertRaises(ValueError):
            exhibition.verify(envelope, key.public_key().public_bytes_raw(), "b" * 32)

    def test_tampered_or_malformed_report_is_rejected(self):
        key = Ed25519PrivateKey.generate()
        envelope = self.signed(key)
        tampered = json.loads(json.dumps(envelope))
        tampered["value"]["component_result"] = "FAIL"
        with self.assertRaises(ValueError):
            exhibition.verify(tampered, key.public_key().public_bytes_raw(), "a" * 32)
        for value in ({}, {"value": {}, "signature": "0" * 128}, None,
                      {"value": [], "signature": "0" * 128}):
            with self.assertRaises(ValueError):
                exhibition.verify(value, key.public_key().public_bytes_raw(), "a" * 32)

    def test_embedded_key_substitution_is_rejected(self):
        trusted, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        forged = self.signed(attacker)
        with self.assertRaises(ValueError):
            exhibition.verify(forged, trusted.public_key().public_bytes_raw(), "a" * 32)
        with self.assertRaises(ValueError):
            exhibition.verify(forged, attacker.public_key().public_bytes_raw(), "b" * 32)

    def test_source_input_set_is_present(self):
        names = exhibition.inputs()
        self.assertIn("chakravyuh/exhibition.py", names)
        self.assertTrue(all(len(value) == 64 for value in names.values()))


if __name__ == "__main__":
    unittest.main()
