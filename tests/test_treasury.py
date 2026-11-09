import copy
import contextlib
from email.message import Message
import http.client
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import canonical
from chakravyuh import runtime
from chakravyuh.treasury import DOMAIN, Treasury, TreasuryEvents, bearer, verify_view
from chakravyuh.router_lab import DecisionLog
from chakravyuh.router import Router, Eligibility
from runtime import world_server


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


class TreasuryFailureTests(unittest.TestCase):
    """Hermetic fault isolation, not native security acceptance."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=runtime.ROOT / ".local")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key = Ed25519PrivateKey.generate()
        self.family = "a" * 32
        spec = {"schema": world_server.SCHEMA, "decoy_seed": "b" * 32,
                "world_version": world_server.version("b" * 32), "credential_version": 1,
                "route_version": 1, "sandbox_instance_id": "c" * 32}
        path = self.root / "world.json"
        path.write_text(json.dumps(spec)); path.chmod(0o600)
        manifest = {"state_dir": str(self.root), "world_version": spec["world_version"]}
        @contextlib.contextmanager
        def guard(token):
            yield {"family": self.family, "principal": "user-a", "epoch": 1}
        router = Router(self.root / "router.sqlite", self.key, checkpoint_path=self.root / "router.checkpoint")
        self.addCleanup(router.connection.close)
        draft = Router.plan(self.family, "user-a", {k: str(v) for k, v in spec.items()}, operator_approved=True)
        draft["sandbox_label"] = "a"
        router.commit_transition(draft, healthy=True)
        self.service = SimpleNamespace(worlds={"a": (manifest, {})}, rotation_lock=threading.Lock(),
            registry=SimpleNamespace(guard=guard), eligibility=Eligibility([self.family]), router=router,
            health=SimpleNamespace(snapshot={"a": "healthy"}),
            real_branch=lambda *args: (200, {"resource": "customer_a", "operation_id": "d" * 32,
                "evidence_correlation_id": "e" * 32, "record": {"customer_id": "a", "name": "Ada",
                "contact": "ada@example.invalid", "private_note": "private-" + "1" * 48}}))
        self.log = TreasuryEvents(self.root / "events.json", self.key)
        self.treasury = Treasury(self.service, self.key, self.log)
        def world_request(manifest, descriptor, method, path, **kwargs):
            return 200, dict(world_server.generate(spec)[path], binding=spec, correlation_id=kwargs["correlation"])
        self.patch = patch("chakravyuh.treasury.world_lab.request", side_effect=world_request)
        self.world_request = self.patch.start()
        self.addCleanup(self.patch.stop)

    def test_closed_paths_methods_and_eligibility(self):
        for method, path in (("PUT", "/treasury/customers/a"), ("GET", "/treasury/import")):
            self.assertEqual(self.treasury.request("token", method, path)[0], 405)
        self.service.eligibility = Eligibility([])
        self.assertEqual(self.treasury.request("token", "GET", "/treasury/customers/a")[0], 403)

    def test_transport_failures_withhold_view(self):
        for error in (http.client.IncompleteRead(b"partial"), http.client.BadStatusLine("invalid"), OSError("offline")):
            self.world_request.side_effect = error
            status, value = self.treasury.request("token", "GET", "/treasury/customers/a")
            self.assertEqual(status, 503)
            self.assertNotIn("value", value)

    def test_audit_fault_never_delivers_view(self):
        self.log.path = self.root / "absent" / "events.json"
        status, value = self.treasury.request("token", "GET", "/treasury/customers/a")
        self.assertEqual(status, 503)
        self.assertNotIn("value", value)

    def test_caller_correlation_binds_the_signed_access_event(self):
        correlation = "a" * 32
        status, envelope = self.treasury.request(
            "token", "GET", "/treasury/customers/a", correlation=correlation)
        self.assertEqual(status, 200)
        event = self.log.entries()[-1]["value"]["decision"]
        self.assertEqual(event["kind"], "honeytoken_access")
        self.assertEqual(event["correlation"], correlation)
        self.assertEqual(event["outcome"], "allowed")
        self.assertEqual(event["status"], 200)
        self.assertEqual(self.treasury.request(
            "token", "GET", "/treasury/customers/a",
            correlation="not-a-valid-nonce")[0], 400)

    def test_exact_reuse_after_header_normalization_and_ambiguous_headers(self):
        status, envelope = self.treasury.request("token", "GET", "/treasury/customers/a")
        self.assertEqual(status, 200)
        fake = envelope["value"]["items"][1]["data"]["content"]["api_key"]
        headers = Message(); headers["Authorization"] = "Bearer  " + fake + " "
        self.assertEqual(self.treasury.request(bearer(headers), "GET", "/treasury/customers/a")[0], 403)
        rows = self.log.entries()
        event = rows[-1]["value"]["decision"]
        self.assertEqual(event["kind"], "honeytoken_reuse")
        self.assertEqual(event["principal"], "unknown")
        self.assertGreater(event["recorded_ns"], 0)
        headers["Authorization"] = "Bearer another"
        with self.assertRaises(ValueError): bearer(headers)
        for key, value in (("Content-Length", "1"), ("Transfer-Encoding", "chunked")):
            headers = Message(); headers["Authorization"] = "Bearer token"; headers[key] = value
            with self.assertRaises(ValueError): bearer(headers)


if __name__ == "__main__":
    unittest.main()
