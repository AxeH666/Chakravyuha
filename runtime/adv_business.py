"""V1 test-only vulnerable business sibling; never part of the product image.

This module imports the real ``runtime.business_server.Handler`` so the sibling
exercises the same business code path, configuration, DB role, certificates and
container identity as the application it stands in for. It adds exactly one
deliberately vulnerable, lab-only command-execution listener on port 8444.

The lab listener is reachable only from the owned attacker fixture on an
internal test network. It is not published on a host port, is not copied into
the product image and is not referenced by any product compose file. The
ordinary business listener on 8443 keeps the product's peer-certificate and
authorization checks; direct attacker traffic therefore still fails closed.

This is a lab fixture, not a product feature. Nothing in this file may be used
to justify a production vulnerability.
"""

from __future__ import annotations

import atexit
import base64
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from chakravyuh.authorization import Policy, tls_context
from chakravyuh.runtime import RuntimeFailure
from psycopg_pool import ConnectionPool
from runtime.business_server import Handler as BusinessHandler
from runtime.transport import TLSServer

LAB_PORT = 8444
BUSINESS_PORT = 8443
MAX_ARGV = 8
MAX_ARGUMENT = 256
MAX_OUTPUT = 65536
ALLOWED_EXECUTABLES = {
    "id", "hostname", "cat", "ls", "stat", "readlink", "echo", "touch", "uname", "pwd",
}


class LabRequestError(ValueError):
    """Fixed diagnostic; submitted content is never echoed."""


def validate_command(value: object) -> list[str]:
    """Accept only a bounded, closed command surface for the lab fixture."""
    if not isinstance(value, dict) or set(value) != {"argv"}:
        raise LabRequestError("invalid command envelope")
    argv = value["argv"]
    if not isinstance(argv, list) or not 1 <= len(argv) <= MAX_ARGV:
        raise LabRequestError("invalid argument count")
    if not all(isinstance(item, str) and 1 <= len(item) <= MAX_ARGUMENT for item in argv):
        raise LabRequestError("invalid argument")
    if argv[0] not in ALLOWED_EXECUTABLES:
        raise LabRequestError("unlisted executable")
    if sum(len(item) for item in argv) > 1024:
        raise LabRequestError("command too large")
    return argv


def execute(argv: list[str]) -> dict:
    try:
        process = subprocess.run(argv, capture_output=True, timeout=2, check=False, cwd="/tmp")
        stdout, stderr = process.stdout, process.stderr
    except subprocess.TimeoutExpired:
        return {"returncode": None, "timed_out": True, "stdout_b64": "", "stderr_b64": "",
                "stdout_truncated": False, "stderr_truncated": False}
    except OSError:
        return {"returncode": None, "timed_out": False, "stdout_b64": "", "stderr_b64": "",
                "stdout_truncated": False, "stderr_truncated": False}
    return {
        "returncode": process.returncode,
        "timed_out": False,
        "stdout_b64": base64.b64encode(stdout[:MAX_OUTPUT]).decode("ascii"),
        "stderr_b64": base64.b64encode(stderr[:MAX_OUTPUT]).decode("ascii"),
        "stdout_truncated": len(stdout) > MAX_OUTPUT,
        "stderr_truncated": len(stderr) > MAX_OUTPUT,
    }


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    timeout = 2

    def send_json(self, status: int, value: dict) -> None:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path != "/health":
            self.send_json(404, {"error": "not found"})
            return
        self.send_json(200, {"fixture": "adversarial-v1-sibling", "lab_only": True,
                             "product_acceptance": "NOT TESTED"})

    def do_POST(self):
        if self.path != "/lab/exec":
            self.send_json(404, {"error": "not found"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") or len(lengths) != 1
                or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 4096):
            self.send_json(400, {"error": "bounded JSON required"})
            return
        try:
            value = json.loads(self.rfile.read(int(lengths[0])))
            argv = validate_command(value)
        except (ValueError, TypeError, RecursionError):
            self.send_json(400, {"error": "invalid command"})
            return
        self.send_json(200, {"argv": argv, **execute(argv)})

    def log_message(self, *_):
        pass


def business_server(config: dict) -> TLSServer:
    """Build the real product business handler on its ordinary port."""
    server = TLSServer(("0.0.0.0", BUSINESS_PORT), BusinessHandler)
    server.scope = config["scope"]
    server.baseline = config["variant"] == "baseline"
    server.encrypted = config.get("encrypted_resources", False)
    server.pressure = config.get("pressure_boundary") == "bounded-executor-v1"
    if config.get("pressure_boundary") and not server.pressure:
        raise ValueError("unknown pressure configuration")
    if server.encrypted and server.baseline:
        raise ValueError("contradictory deployment configuration")
    server.revision = config["policy_revision"]
    server.identities = config.get("identities", {})
    server.context = tls_context("/run/keys", "business", server=True)
    if not server.pressure:
        server.pool = ConnectionPool(kwargs={
            "host": "/run/business-pg", "dbname": "company", "user": config["db_role"],
            "password": Path("/run/keys/business.password").read_text().strip(),
            "connect_timeout": 2,
            "options": "-c statement_timeout=500 -c lock_timeout=200 -c idle_in_transaction_session_timeout=1000",
        }, min_size=1, max_size=4, timeout=.5, max_waiting=16, open=True)
        atexit.register(server.pool.close)
    if not server.baseline:
        server.policy = Policy(tls_context("/run/keys", "business"), server.revision)
        atexit.register(server.policy.close)
    return server


def lab_server() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("0.0.0.0", LAB_PORT), LabHandler)
    server.daemon_threads = True
    return server


def main() -> None:
    config = json.loads(Path("/run/keys/business.json").read_text())
    if config.get("variant") not in ("protected", "baseline") or config.get("scope") != "a":
        raise RuntimeFailure("sibling requires the business-a scope")
    # V1 proves the foothold on the ordinary unencrypted business path. Refuse
    # to start the encrypted/Vault or pressure executor paths before the sibling
    # has been reviewed for them (V2/V4 work).
    if config.get("encrypted_resources") or config.get("pressure_boundary"):
        raise RuntimeFailure("V1 sibling supports the ordinary business path only")
    # Bind both listeners before serving so a broken business path fails startup
    # instead of leaving only the lab entry alive.
    business = business_server(config)
    lab = lab_server()
    threading.Thread(target=business.serve_forever, name="adv-business", daemon=True).start()
    lab.serve_forever()


if __name__ == "__main__":
    main()
