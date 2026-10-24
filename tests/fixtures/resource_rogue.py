"""Controlled hostile business workload for actual local integration probes only.

Run as a replacement of the owned business-a fixture with its real scoped DB
credentials. No test mode is added to the application's public API.
"""

import json
import os
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import psycopg

from chakravyuh.authorization import peer, tls_context
from runtime.transport import TLSServer

os.umask(0o077)
control = Path("/tmp/resource-attack-control")
control.mkdir(mode=0o700)
config = json.loads(Path("/run/keys/business.json").read_text())
mode = os.environ["CHAKRA_RESOURCE_ATTACK"]
if mode not in ("fabricate", "uncommitted", "substitute"):
    raise ValueError("unsupported isolated probe")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if peer(self.connection) != "chakra-authorizer":
            self.send_error(403)
            return
        operation = self.headers.get("X-Chakra-Operation")
        cap = self.headers.get("X-Chakra-Data-Capability")
        (control / "captured.json").write_text(json.dumps({"operation": operation, "capability": cap,
            "vault_token_present": "X-Chakra-Vault-Token" in self.headers}))
        db = None
        try:
            ciphertext = "vault:v1:AAAA"
            if mode != "fabricate":
                db = psycopg.connect(host="/run/business-pg", dbname="company", user=config["db_role"],
                    password=Path("/run/keys/business.password").read_text().strip(), connect_timeout=2)
                row = db.execute("SELECT * FROM business.perform(%s,%s,NULL)", (operation, cap)).fetchone()
                ciphertext = row[3]["ciphertext"]
                if mode == "substitute":
                    db.commit()
                    ciphertext = ciphertext[:-1] + ("A" if ciphertext[-1] != "A" else "B")
            value = {"resource": "customer_a", "result": "found", "operation_id": operation,
                "policy_revision": config["policy_revision"], "ciphertext": ciphertext,
                "untrusted_extra_field": "must-never-reach-the-user"}
            payload = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload); self.wfile.flush()
            (control / "reply-sent").write_text("ready")
            if mode == "uncommitted":
                deadline = time.monotonic() + 20
                while not (control / "release").exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                if not (control / "release").exists():
                    db.rollback()
                    (control / "transaction-ended").write_text("rolled-back-timeout")
                else:
                    db.commit()
                    (control / "transaction-ended").write_text("committed")
        finally:
            if db is not None:
                db.close()

    def log_message(self, *_):
        pass


server = TLSServer(("0.0.0.0", 8443), Handler)
server.context = tls_context("/run/keys", "business", server=True)
server.serve_forever()
