"""Bounded mTLS evidence ingress; no mutation or raw-text logging API."""

import json
import atexit
import ssl
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import EvidenceFailure, Recorder
from runtime.transport import TLSServer


class Handler(BaseHTTPRequestHandler):
    timeout = 3

    def identity(self):
        subject = dict(item for group in self.connection.getpeercert().get("subject", ()) for item in group)
        return subject.get("commonName")

    def respond(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(json.dumps({"event": "evidence_response", "status": status}), flush=True)

    def do_POST(self):
        if self.path != "/events" or self.identity() not in self.server.producers:
            return self.respond(403, {"error": "forbidden"})
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 8192 or "Transfer-Encoding" in self.headers:
            return self.respond(400, {"error": "invalid framing"})
        try:
            body = self.rfile.read(int(lengths[0]))
            if len(body) != int(lengths[0]):
                raise EvidenceFailure("incomplete body")
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise EvidenceFailure("duplicate event field")
                    result[key] = value
                return result
            def constant(_):
                raise EvidenceFailure("invalid JSON constant")
            event = json.loads(body, object_pairs_hook=unique, parse_constant=constant)
            status, checkpoint = self.server.recorder.append(self.server.producers[self.identity()], event)
            self.respond(status, {"checkpoint": checkpoint})
        except (ValueError, RecursionError):
            self.respond(400, {"error": "invalid event"})
        except psycopg.Error:
            self.respond(503, {"evidence": "unknown", "error": "storage unavailable"})

    def do_GET(self):
        if self.path.startswith("/receipts/") and self.identity() in self.server.producers:
            try:
                receipt = self.server.recorder.receipt(self.server.producers[self.identity()], self.path.removeprefix("/receipts/"))
                return self.respond(200 if receipt else 404, receipt or {"error": "receipt unavailable"})
            except EvidenceFailure:
                return self.respond(400, {"error": "invalid receipt reference"})
            except psycopg.Error:
                return self.respond(503, {"evidence": "unknown"})
        if self.identity() != "evidence-operator" or self.path not in ("/bundle", "/health"):
            return self.respond(403, {"error": "forbidden"})
        try:
            if self.path == "/health":
                return self.respond(200, {"storage_read": "available", "ingestion": "UNKNOWN",
                    "records": self.server.recorder.count(), "coverage": "UNKNOWN", "off_system_protection": "NOT TESTED"})
            chunks = self.server.recorder.export()
            self.server.extend_export(self.connection)
            first = next(chunks)  # Open snapshot before returning HTTP success.
        except (psycopg.Error, EvidenceFailure):
            return self.respond(503, {"evidence": "unknown", "error": "storage unavailable"})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(first)
            for chunk in chunks:
                self.wfile.write(chunk)
        finally:
            chunks.close()
        # A mid-export failure closes an incomplete JSON stream, never a valid
        # checkpoint. Consumers must verify it before trusting an export.

    def do_DELETE(self):
        self.respond(405, {"error": "method not allowed"})

    def log_message(self, *_):
        pass


class Server(TLSServer):
    def handle_error(self, *_):
        # Do not echo attacker-controlled request content or driver diagnostics.
        print('{"event":"evidence_handler_failed","evidence":"unknown"}', flush=True)


if __name__ == "__main__":
    config = json.loads(Path("/run/keys/evidence.json").read_text())
    recorder = Recorder({"host": "/run/pg", "dbname": "chakra", "user": "evidence_writer",
                         "password": Path("/run/keys/writer.password").read_text().strip()},
                        Ed25519PrivateKey.from_private_bytes(Path("/run/keys/signing.key").read_bytes()), config["stream"], pool_size=3)
    atexit.register(recorder.pool.close)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain("/run/keys/server.crt", "/run/keys/server.key")
    context.load_verify_locations("/run/keys/ca.crt")
    server = Server(("0.0.0.0", 8443), Handler)
    server.context, server.recorder, server.producers = context, recorder, config["producers"]
    server.serve_forever()
