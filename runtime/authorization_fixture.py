"""Real bounded synthetic reads for authorization tests; PR 06 adds business DBs."""

import http.client
import atexit
import json
import re
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from chakravyuh.authorization import Policy, peer, resource, tls_context
from chakravyuh.evidence import canonical
from chakravyuh.sessions import Denied, IDENTITIES
from runtime.transport import TLSServer


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def do_GET(self):
        status, value = 403, {"error": "service guard denied"}
        try:
            target = resource(self.path)
            if self.server.baseline:
                if peer(self.connection) != "chakra-edge":
                    raise Denied("invalid baseline peer")
            else:
                if peer(self.connection) != "chakra-authorizer":
                    raise Denied("direct service denied")
                subject = self.headers.get_all("X-Chakra-Subject", [])
                workload = self.headers.get_all("X-Chakra-Workload", [])
                admission = self.headers.get_all("X-Chakra-Admission", [])
                if (len(subject) != 1 or subject[0] not in IDENTITIES or len(workload) != 1 or len(admission) != 1
                        or not re.fullmatch(r"[a-f0-9]{32}", admission[0])):
                    raise Denied("invalid execution context")
                if not self.server.policy.decide(subject[0], workload[0], target, "read"):
                    raise Denied("service policy denied")
            value = {"resource": target, "record": self.server.records[target],
                     "policy_revision": self.server.policy.revision}
            status = 200
        except Denied:
            pass
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            status, value = 503, {"error": "service guard unknown"}
        payload = canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    config = json.loads(Path("/run/keys/authorization.json").read_text())
    server = TLSServer(("0.0.0.0", 8443), Handler)
    server.baseline = config.get("baseline", False)
    cert = "baseline" if server.baseline else "fixture"
    server.context = tls_context("/run/keys", cert, server=True)
    server.policy = Policy(tls_context("/run/keys", cert), config["policy_revision"])
    atexit.register(server.policy.close)
    server.records = json.loads(Path("/run/keys/records.json").read_text())
    server.serve_forever()
