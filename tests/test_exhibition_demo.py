"""Hermetic checks for the five-run cohort export."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import exhibition_demo


class ExportTests(unittest.TestCase):
    def value(self, key):
        return {"cohort_id": "a" * 32, "component_result": "PASS",
                "public_key": key.public_key().public_bytes_raw().hex(),
                "signing_key_sha256": __import__("hashlib").sha256(
                    key.public_key().public_bytes_raw()).hexdigest(),
                "runs": [{"success": True}] * 5,
                "clean_checkout": {"verified": True}}

    def test_export_verifies_and_tamper_is_rejected(self):
        key = Ed25519PrivateKey.generate()
        envelope = exhibition_demo.sign(self.value(key), key)
        verified = exhibition_demo.verify(envelope, key.public_key().public_bytes_raw(), "a" * 32)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["runs"], 5)
        tampered = json.loads(json.dumps(envelope))
        tampered["value"]["runs"] = []
        with self.assertRaises(ValueError):
            exhibition_demo.verify(tampered, key.public_key().public_bytes_raw(), "a" * 32)
        with self.assertRaises(ValueError):
            exhibition_demo.verify(envelope, key.public_key().public_bytes_raw(), "b" * 32)

    def test_source_inputs_include_the_driver(self):
        self.assertIn("chakravyuh/exhibition_demo.py", exhibition_demo.inputs())


if __name__ == "__main__":
    unittest.main()
