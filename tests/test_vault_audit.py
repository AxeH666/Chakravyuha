import copy
import json
import unittest
import uuid

from chakravyuh.evidence import EvidenceFailure
from chakravyuh.vault_audit import project_pair


class VaultAuditProjectionTest(unittest.TestCase):
    def pair(self):
        request = {"type": "request", "request": {"id": str(uuid.uuid4()), "path": "transit/decrypt/customer_a", "operation": "update"}}
        response = {"type": "response", "request": copy.deepcopy(request["request"]),
                    "auth": {"display_name": "cert-service-a"}, "response": {"data": {"plaintext": "DO_NOT_FORWARD_RAW_AUDIT"}}}
        return request, response

    def test_raw_sensitive_fields_never_enter_projection(self):
        request, response = self.pair()
        request["request"]["data"] = {"ciphertext": "DO_NOT_FORWARD_RAW_AUDIT"}
        event = project_pair(request, response, 200, 1)
        self.assertNotIn("DO_NOT_FORWARD_RAW_AUDIT", json.dumps(event))
        self.assertEqual(event["timing_status"], "not_measured")
        self.assertEqual((event["resource"], event["subject"]), ("customer_a", "service-a"))

    def test_mismatched_or_contradictory_proofs_are_rejected(self):
        for field, value in (("id", str(uuid.uuid4())), ("path", "transit/decrypt/billing_a"), ("operation", "read")):
            request, response = self.pair(); response["request"][field] = value
            with self.assertRaises(EvidenceFailure): project_pair(request, response, 200, 1)
        request, response = self.pair()
        with self.assertRaises(EvidenceFailure): project_pair(request, response, 403, 1)
        response["error"] = "DO_NOT_FORWARD_RAW_AUDIT"
        with self.assertRaises(EvidenceFailure): project_pair(request, response, 200, 1)

    def test_nested_logical_error_is_failure_without_forwarding_error_text(self):
        request, response = self.pair()
        response["response"] = {"data": {"error": "PRIVATE_REJECTED_LOGIN_DETAIL"}}
        event = project_pair(request, response, 400, 1)
        self.assertEqual(event["outcome"], "failed")
        self.assertNotIn("PRIVATE_REJECTED_LOGIN_DETAIL", json.dumps(event))
        with self.assertRaises(EvidenceFailure): project_pair(request, response, 200, 1)
