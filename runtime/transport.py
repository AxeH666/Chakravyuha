"""Real TLS transport fixture. This is not a protected business application."""

import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    timeout = 2

    def do_GET(self):
        subject = dict(item for group in self.connection.getpeercert().get("subject", ()) for item in group)
        allowed = subject.get("commonName") == "chakra-probe"
        status = 200 if allowed and self.path == "/health" else 403
        payload = json.dumps({"component": "transport-foundation", "status": status,
                              "product_acceptance": "NOT TESTED"}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        print(json.dumps({"event": "transport_response", "status": status}), flush=True)

    def log_message(self, *_):
        # Untrusted paths, header contents and client keys never enter this log.
        pass


class TLSServer(ThreadingHTTPServer):
    def get_request(self):
        connection, address = self.socket.accept()
        connection.settimeout(2)
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except (OSError, ssl.SSLError):
            connection.close()
            raise


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain("/run/keys/server.crt", "/run/keys/server.key")
    context.load_verify_locations("/run/keys/ca.crt")
    server = TLSServer(("0.0.0.0", 8443), Handler)
    server.context = context
    print(json.dumps({"event": "transport_ready", "tls_minimum": "TLSv1.3"}), flush=True)
    server.serve_forever()
