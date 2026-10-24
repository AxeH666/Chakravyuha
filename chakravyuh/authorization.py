"""Closed resource vocabulary and authenticated, fail-closed policy client."""

import http.client
import json
import re
import ssl
import socket
from pathlib import Path

from chakravyuh.sessions import Denied
from chakravyuh.transport_budget import HTTPSConnection

PATHS = {"/customers/a": "customer_a", "/customers/b": "customer_b",
         "/billing/a": "billing_a", "/billing/b": "billing_b",
         "/config/service-a": "config_a", "/config/service-b": "config_b"}
WORKLOADS = {"chakra-probe": "browser", "service-a": "service-a", "service-b": "service-b"}


def resource(path):
    # No query parameters, percent encoding, alternate separators or path aliases.
    if path not in PATHS:
        raise Denied("unknown resource")
    return PATHS[path]


def forwarded_workload(headers):
    values = headers.get_all("X-Forwarded-Client-Cert", [])
    if len(values) != 1:
        raise Denied("missing workload")
    # Only accepted over the edge's mTLS connection; Envoy SANITIZE_SET replaces
    # any caller value. The fixture CA issues only these simple exact subjects.
    match = re.search(r'(?:^|;)Subject="CN=([a-z-]+)"(?:;|$)', values[0])
    if not match or "," in values[0] or match[1] not in WORKLOADS:
        raise Denied("unknown workload")
    return WORKLOADS[match[1]]


def tls_context(directory, name, *, server=False):
    directory = Path(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(str(directory / "ca.crt"))
    context.load_cert_chain(directory / f"{name}.crt", directory / f"{name}.key")
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def peer(connection):
    return dict(item for group in connection.getpeercert().get("subject", ()) for item in group).get("commonName")


def request(context, host, method, path, *, port=8443, headers=None, body=None, strict_json=True, timeout=.8, unix_path=None):
    # The actual local Python/OPA upstream listeners are IPv4, including when
    # the owned network has IPv6 for prohibited-path tests. Select their real
    # listener family instead of spending the whole deadline on a dead AAAA.
    connection = HTTPSConnection(host, port, context=context, timeout=timeout, unix_path=unix_path, family=socket.AF_INET)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read(16385)
        if len(payload) > 16384:
            raise ValueError("bounded response exceeded")
        try:
            value = json.loads(payload)
        except ValueError:
            if strict_json:
                raise
            value = {"non_json_response_bytes": len(payload)}
        if not isinstance(value, dict):
            raise ValueError("invalid response shape")
        return response.status, value, dict(response.getheaders())
    finally:
        connection.close()


class Policy:
    def __init__(self, context, revision):
        self.context, self.revision = context, revision

    def decide(self, subject, workload, target, action):
        status, value, _ = request(self.context, "policy", "POST", "/v1/data/chakra/decision",
            body=json.dumps({"input": {"subject": subject, "workload": workload, "resource": target, "action": action}}),
            headers={"Content-Type": "application/json"})
        result = value.get("result")
        if (status != 200 or not isinstance(result, dict) or set(result) != {"allow", "revision"}
                or type(result["allow"]) is not bool or result["revision"] != self.revision):
            raise ValueError("unverified policy result")
        return result["allow"]
