"""Closed resource vocabulary and authenticated, fail-closed policy client."""

import http.client
import json
import re
import ssl
import socket
from contextlib import closing
from pathlib import Path

from chakravyuh.sessions import Denied
from chakravyuh.transport_budget import HTTPSConnection, HTTPSPool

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


def request(context, host, method, path, *, port=8443, headers=None, body=None,
            strict_json=True, timeout=.8, unix_path=None, pool=None):
    # The actual local Python/OPA upstream listeners are IPv4, including when
    # the owned network has IPv6 for prohibited-path tests. Select their real
    # listener family instead of spending the whole deadline on a dead AAAA.
    if pool is not None and not pool.matches(host, port, context, unix_path):
        raise ValueError('pooled endpoint identity mismatch')
    lease = (pool.connection(timeout) if pool is not None else
             closing(HTTPSConnection(host, port, context=context, timeout=timeout,
                                     unix_path=unix_path, family=socket.AF_INET)))
    with lease as connection:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        lengths = response.headers.get_all('Content-Length', [])
        if pool is not None and (len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,5}', lengths[0])
                or int(lengths[0]) > 16384 or response.headers.get_all('Transfer-Encoding')
                or response.headers.get_all('Trailer')):
            raise ValueError('ambiguous pooled response framing')
        payload = response.read(16385)
        if len(payload) > 16384 or (pool is not None and len(payload) != int(lengths[0])):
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


class Policy:
    def __init__(self, context, revision, *, host="policy", port=8443, max_size=3):
        # Endpoint/certificate-bound pool reusing the established Vault pool.
        # Connection reuse never caches a decision: every call sends the full
        # input, demands a complete bounded response and revalidates the exact
        # policy revision. Waiting consumes the same absolute deadline as I/O.
        self.context, self.revision = context, revision
        self.host, self.port = host, port
        self.pool = HTTPSPool(host, port, context, max_size=max_size)

    def close(self):
        # Closing idle transport is not authority revocation; active requests
        # finish within their existing deadline.
        self.pool.close()

    def decide(self, subject, workload, target, action):
        body = json.dumps({"input": {"subject": subject, "workload": workload, "resource": target, "action": action}})
        # Validation happens inside the lease: any decide failure closes the
        # connection instead of returning it to the idle pool.
        with self.pool.connection(timeout=.8) as connection:
            connection.request("POST", "/v1/data/chakra/decision", body=body,
                headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            payload = response.read(16385)
            if len(payload) > 16384:
                raise ValueError("bounded response exceeded")
            try:
                value = json.loads(payload)
            except ValueError:
                raise ValueError("invalid policy response")
            if not isinstance(value, dict):
                raise ValueError("invalid response shape")
            result = value.get("result")
            if (response.status != 200 or not isinstance(result, dict) or set(result) != {"allow", "revision"}
                    or type(result["allow"]) is not bool or result["revision"] != self.revision):
                raise ValueError("unverified policy result")
            return result["allow"]
