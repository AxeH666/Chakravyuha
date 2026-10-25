import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import canonical
from chakravyuh.treasury import DOMAIN, verify_view


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.value = {"schema": "treasury-view-v1", "family": "a" * 32,
                      "items": [{"classification": "synthetic", "data": {"name": "Fake"}}]}
        self.envelope = {"value": self.value,
                         "signature": self.key.sign(DOMAIN + canonical(self.value)).hex()}

    def test_classification_and_content_cannot_be_relabelled(self):
        self.assertEqual(verify_view(self.envelope, self.key.public_key(), family="a" * 32), self.value)
        for field, value in (("classification", "real-test"), ("data", {"name": "Real"})):
            forged = copy.deepcopy(self.envelope)
            forged["value"]["items"][0][field] = value
            with self.assertRaises(ValueError):
                verify_view(forged, self.key.public_key(), family="a" * 32)

    def test_cross_family_wrong_key_extra_fields_and_malformed_envelope(self):
        for envelope, key, family in (
            (self.envelope, self.key.public_key(), "b" * 32),
            (self.envelope, Ed25519PrivateKey.generate().public_key(), "a" * 32),
            (dict(self.envelope, authority="operator"), self.key.public_key(), "a" * 32),
            ({"value": []}, self.key.public_key(), "a" * 32),
            (None, self.key.public_key(), "a" * 32),
        ):
            with self.assertRaises(ValueError):
                verify_view(envelope, key, family=family)


if __name__ == "__main__":
    unittest.main()
