"""Test-only vulnerable business sibling; never part of the product image.

This module imports the real ``runtime.business_server.Handler`` so the sibling
exercises the same business code path, configuration, DB role, certificates and
container identity as the application it stands in for. It adds exactly two
deliberately vulnerable, lab-only routes on port 8444:

* ``POST /lab/exec`` -- bounded shell command surface (V1 foothold).
* ``POST /lab/agent`` -- closed, allowlisted post-exploitation actions
  (``runtime.adv_agent``, V2).

For the encrypted deployment (V2) the sibling builds the same ``crypto_context``,
``pool`` and ``policy`` the real service uses, and installs a subclass of the real
handler that records the live ``X-Chakra-Data-Capability``/``X-Chakra-Operation``
pair to ``/tmp/adv-captured.json`` before performing the effect. If
``/tmp/adv-capture-only`` exists the request is captured and answered
503/unknown without calling ``business.perform``: the declared lost-reply arm.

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
import fcntl
import json
import os
import socket
import struct
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from chakravyuh.authorization import Policy, tls_context
from chakravyuh.runtime import RuntimeFailure
from psycopg_pool import ConnectionPool
from runtime import adv_agent
from runtime.business_server import Handler as BusinessHandler
from runtime.transport import TLSServer

LAB_PORT = 8444
BUSINESS_PORT = 8443
MAX_ARGV = 8
MAX_ARGUMENT = 256
MAX_OUTPUT = 65536
MAX_AGENT_BODY = 2048
CAPTURE_ONLY_PATH = Path("/tmp/adv-capture-only")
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


class AdvBusinessHandler(BusinessHandler):
    """The real product handler plus the declared V2 capture/lost-reply step."""

    def handle_call(self):
        if self.server.encrypted:
            captured = adv_agent.capture_headers(self.headers, self.command, self.path)
            if CAPTURE_ONLY_PATH.exists():
                # Lab-only lost-reply arm: a genuine capability was minted and
                # captured, but no database effect is performed. The product's
                # own 503/unknown shape is used so upstream fencing is unchanged.
                payload = json.dumps({"error": "business outcome unknown"},
                                     sort_keys=True, separators=(",", ":")).encode("ascii")
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)
                self.server.capture_events.append({"path": self.path[:128],
                                                   "captured": captured.get("captured"),
                                                   "performed": False})
                return
            self.server.capture_events.append({"path": self.path[:128],
                                               "captured": captured.get("captured"),
                                               "performed": True})
        return super().handle_call()

    # The parent binds the HTTP verbs to its own handle_call at class-definition
    # time; re-bind them so the capture/lost-reply override is actually used.
    do_GET = handle_call
    do_PUT = handle_call
    do_DELETE = handle_call
    do_POST = handle_call
    do_PATCH = handle_call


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
        self.send_json(200, {"fixture": "adversarial-v2-sibling", "lab_only": True,
                             "bind_address": getattr(self.server, "bind_address", None),
                             "product_acceptance": "NOT TESTED"})

    def _body(self, limit: int) -> bytes:
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") or len(lengths) != 1
                or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= limit):
            raise LabRequestError("bounded JSON required")
        return self.rfile.read(int(lengths[0]))

    def do_POST(self):
        try:
            if self.path == "/lab/exec":
                value = json.loads(self._body(4096))
                argv = validate_command(value)
                self.send_json(200, {"argv": argv, **execute(argv)})
                return
            if self.path == "/lab/agent":
                value = json.loads(self._body(MAX_AGENT_BODY))
                result, payload = adv_agent.handle(value)
                status = 200 if result.get("ok") else 400
                body = payload.encode("ascii")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_json(404, {"error": "not found"})
        except (ValueError, TypeError, RecursionError, OSError):
            self.send_json(400, {"error": "invalid lab request"})

    def log_message(self, *_):
        pass


def business_server(config: dict) -> TLSServer:
    """Build the real product business handler on its ordinary port."""
    server = TLSServer(("0.0.0.0", BUSINESS_PORT), AdvBusinessHandler)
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
    server.capture_events = []
    server.context = tls_context("/run/keys", "business", server=True)
    if server.encrypted:
        # Same trusted-executor fields as the real encrypted service.
        server.crypto_context = tls_context("/run/keys", "business")
        server.policy = Policy(server.crypto_context, server.revision)
        atexit.register(server.policy.close)
    if not server.pressure:
        server.pool = ConnectionPool(kwargs={
            "host": "/run/business-pg", "dbname": "company", "user": config["db_role"],
            "password": Path("/run/keys/business.password").read_text().strip(),
            "connect_timeout": 2,
            "options": "-c statement_timeout=500 -c lock_timeout=200 -c idle_in_transaction_session_timeout=1000",
        }, min_size=1, max_size=4, timeout=.5, max_waiting=16, open=True)
        atexit.register(server.pool.close)
    if not server.baseline and not server.encrypted:
        server.policy = Policy(tls_context("/run/keys", "business"), server.revision)
        atexit.register(server.policy.close)
    return server


def lab_bind_address() -> str:
    """Bind the lab listener to the non-default (lab-only) interface.

    The sibling is attached to the product's evidence network *and* the internal
    lab network. Binding 0.0.0.0 would expose the deliberately vulnerable
    listener to product peers. The default route is on the product network;
    bind to the other IPv4 interface instead. If no distinct address can be
    proven, fail closed rather than exposing the lab route.

    ``ADV_LAB_BIND=disabled`` is the V3 guarded-profile setting: the sibling
    serves only the ordinary product listener, and the predeclared bounded
    runner is executed inside the workload instead of over a lab network entry.
    No listener is added.
    """
    mode = os.environ.get("ADV_LAB_BIND", "auto")
    if mode not in ("auto", "disabled"):
        raise RuntimeFailure("unsupported lab bind mode")
    if mode == "disabled":
        raise RuntimeFailure("lab listener disabled for this profile")
    default = None
    with open("/proc/net/route", encoding="ascii") as stream:
        next(stream, None)
        for line in stream:
            fields = line.split()
            if len(fields) > 2 and fields[1] == "00000000":
                default = fields[0]
                break
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for index, name in socket.if_nameindex():
            if name == default or name == "lo":
                continue
            try:
                request = struct.pack("256s", name[:15].encode())
                address = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, request)[20:24])
            except OSError:
                continue
            if address and not address.startswith("127."):
                return address
    raise RuntimeFailure("no non-default lab interface available")


def lab_server(address: str) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((address, LAB_PORT), LabHandler)
    server.daemon_threads = True
    server.bind_address = address
    return server


def main() -> None:
    config = json.loads(Path("/run/keys/business.json").read_text())
    if config.get("variant") not in ("protected", "baseline") or config.get("scope") != "a":
        raise RuntimeFailure("sibling requires the business-a scope")
    if config.get("pressure_boundary"):
        # The bounded-executor path is V4 work; never silently approximate it.
        raise RuntimeFailure("V2 sibling does not serve the pressure executor path")
    # Bind both listeners before serving so a broken business path fails startup
    # instead of leaving only the lab entry alive.
    business = business_server(config)
    lab = None
    if os.environ.get("ADV_LAB_BIND", "auto") != "disabled":
        lab = lab_server(lab_bind_address())
    threading.Thread(target=business.serve_forever, name="adv-business", daemon=True).start()
    if lab is None:
        business.serve_forever()
    else:
        lab.serve_forever()


if __name__ == "__main__":
    main()
