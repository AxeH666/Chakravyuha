import hashlib
import http.client
import json
from pathlib import Path
import secrets
import ssl
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.demo_proof import verify_run
from chakravyuh.demo_relations import from_worker, retained_cycle
from chakravyuh.operator_api import Account, OperatorAPI
from chakravyuh.worker_show import catalogue


class WorkerShowTests(unittest.TestCase):
    def test_partial_progress_cannot_complete_a_trial(self):
        report, trust = retained_cycle(2)
        report["observations"] = report["observations"][:2]
        self.assertEqual(len(from_worker(report, trust, observed_slots=2).timeline), 2)
        with self.assertRaises(ValueError):
            verify_run(report, trust)
        with self.assertRaises(ValueError):
            from_worker(report, trust, observed_slots=3)

    def test_phone_only_viewer_cannot_read_worker_inventory_edges_or_export(self):
        incidents = catalogue()
        worker, phone = incidents[:2]
        token = secrets.token_hex(32)
        account = Account(
            "phone-viewer",
            hashlib.sha256(token.encode()).hexdigest(),
            "viewer",
            frozenset({phone.id}),
            time.time_ns() + 60_000_000_000,
        )
        base = runtime.ROOT / ".local"
        base.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base) as temp:
            path = Path(temp)
            pki = browser_pki(path)
            api = OperatorAPI(
                path,
                accounts=[account],
                incidents=incidents,
                audit_key=Ed25519PrivateKey.generate(),
                certificate=str(pki / "server.crt"),
                private_key=str(pki / "server.key"),
            )
            api.start()
            try:

                def get(endpoint):
                    ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
                    c = http.client.HTTPSConnection("localhost", api.port, context=ctx, timeout=3)
                    try:
                        c.request("GET", endpoint, headers={"Authorization": "Bearer " + token})
                        r = c.getresponse()
                        return r.status, json.loads(r.read())
                    finally:
                        c.close()

                status, inventory = get("/api/systems")
                self.assertEqual((status, set(inventory["systems"])), (200, {phone.id}))
                status, view = get(f"/api/incidents/{phone.id}/view")
                self.assertEqual((status, view["mode"]), (200, "PHONE_HISTORY"))
                self.assertNotIn("customer-lookup", json.dumps(view))
                for name in ("view", "report", "report.html", "actions"):
                    self.assertEqual(get(f"/api/incidents/{worker.id}/{name}")[0], 403)
            finally:
                api.close()
