"""Unit checks of proof binding. Only the native verifier can qualify hardware."""

import base64
import json
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import BrokerDenied
from tools.android_hardware_check import DOMAIN, validate, validate_preparation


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

    def test_file_proof_binds_current_request_and_prior_key_creation(self):
        key = ec.generate_private_key(ec.SECP256R1())
        self.verifier.verify.return_value = key.public_key()
        claim = {"file_bytes": 4096, "file_sha256": "5" * 64, "key_challenge": "6" * 64,
                 "nonce": self.nonce, "tls_sha256": self.pin}
        signature = key.sign(b"CHAKRAVYUH-ANDROID-FILE-PREPARATION-v1\0" + canonical(claim),
                             ec.ECDSA(hashes.SHA256()))
        proof = {"chain": ["YQ==", "Yg=="], "signature": base64.b64encode(signature).decode(), "commitment": claim}
        def verify():
            return validate_preparation(json.dumps(proof), self.nonce, self.pin, self.signer, self.verifier, 12)
        result = verify()
        self.assertEqual((4096, "5" * 64, False),
                         (result["file_bytes"], result["file_sha256"], result["created_for_this_challenge"]))
        self.assertEqual("6" * 64, self.verifier.verify.call_args.args[1])
        self.assertEqual(4, self.verifier.verify.call_args.args[2]["minimum_app_version"])
        for field, value in (("file_bytes", 15), ("nonce", "7" * 64), ("file_sha256", "8" * 64),
                             ("tls_sha256", "9" * 64), ("key_challenge", "f" * 64)):
            with self.subTest(field=field), self.assertRaises((ValueError, BrokerDenied)):
                proof["commitment"] = {**claim, field: value}
                verify()
