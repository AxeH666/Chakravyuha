"""Unit checks of proof binding. Only the native verifier can qualify hardware."""

import base64
import json
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import BrokerDenied
from tools.android_hardware_check import DOMAIN, validate


class HardwareCheckTest(unittest.TestCase):
    def setUp(self):
        key = ec.generate_private_key(ec.SECP256R1())
        self.nonce, self.pin, self.signer = "a" * 64, "b" * 64, "c" * 64
        signature = key.sign(DOMAIN + canonical({"nonce": self.nonce, "tls_sha256": self.pin}),
                             ec.ECDSA(hashes.SHA256()))
        self.body = json.dumps({"chain": ["YQ==", "Yg=="], "signature": base64.b64encode(signature).decode()})
        self.verifier = Mock()
        self.verifier.verify.return_value = key.public_key()

    def test_expected_app_and_signer_and_proof(self):
        result = validate(self.body, self.nonce, self.pin, self.signer, self.verifier, 12)
        self.assertEqual(64, len(result))
        self.verifier.verify.assert_called_once_with([b"a", b"b"], self.nonce,
            {"package": "org.chakravyuh.compat", "minimum_app_version": 3, "signer_sha256": self.signer}, 12)

    def test_stale_challenge_and_wrong_transport_binding(self):
        for nonce, pin in [("d" * 64, self.pin), (self.nonce, "d" * 64)]:
            with self.assertRaises(BrokerDenied):
                validate(self.body, nonce, pin, self.signer, self.verifier, 12)

    def test_untrusted_chain_produces_no_identity_result(self):
        self.verifier.verify.side_effect = BrokerDenied("untrusted")
        with self.assertRaises(BrokerDenied):
            validate(self.body, self.nonce, self.pin, self.signer, self.verifier, 12)
