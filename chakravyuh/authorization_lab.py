"""Owned real Envoy/OPA authorization fixture and isolated baseline."""

import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import time
from pathlib import Path

from chakravyuh import evidence_lab, runtime, session_lab
from chakravyuh.authorization import request, tls_context

COMPOSE = runtime.ROOT / "runtime/authorization-compose.yaml"
LISTENERS = ("edge", "baseline_edge", "authorizer", "fixture", "baseline", "policy")


def compose(manifest, *args):
    environment = runtime.environment(manifest)
    environment["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    environment.update({f"CHAKRA_{name.upper()}_PORT": str(manifest["ports"][name]) for name in LISTENERS})
    return runtime.run("docker", "compose", "-f", str(evidence_lab.COMPOSE), "-f", str(session_lab.COMPOSE),
                       "-f", str(COMPOSE), "-p", manifest["project"], *args, env=environment, timeout=180)


def envoy_config(*, agent_tasks=False):
    def common():
        return {"tls_params": {"tls_minimum_protocol_version": "TLSv1_3", "tls_maximum_protocol_version": "TLSv1_3",
                               "signature_algorithms": ["ed25519", "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"]},
            "tls_certificates": [{"certificate_chain": {"filename": "/run/keys/edge.crt"}, "private_key": {"filename": "/run/keys/edge.key"}}],
            "validation_context": {"trusted_ca": {"filename": "/run/keys/ca.crt"}}}
    def listener(port, baseline=False):
        filters = []
        if not baseline:
            filters.append({"name": "envoy.filters.http.ext_authz", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                "failure_mode_allow": False, "status_on_error": {"code": "ServiceUnavailable"},
                "http_service": {"server_uri": {"uri": "https://authorizer:8443", "cluster": "authorizer", "timeout": "2s"},
                    "path_prefix": "/check", "authorization_request": {"allowed_headers": {"patterns": [
                        {"exact": "authorization"}, {"exact": "x-forwarded-client-cert"},
                        *([{"exact": "x-chakra-task-proof"}] if agent_tasks else [])]}},
                    "authorization_response": {"allowed_client_headers": {"patterns": [{"exact": "x-chakra-correlation"}]}}}}})
        filters.append({"name": "envoy.filters.http.router", "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}})
        manager = {"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
            "stat_prefix": "baseline" if baseline else "protected", "normalize_path": False, "merge_slashes": False,
            "path_with_escaped_slashes_action": "REJECT_REQUEST", "request_timeout": "3s", "stream_idle_timeout": "3s",
            "common_http_protocol_options": {"headers_with_underscores_action": "REJECT_REQUEST"},
            "forward_client_cert_details": "SANITIZE_SET", "set_current_client_cert_details": {"subject": True},
            "route_config": {"name": "finite", "virtual_hosts": [{"name": "fixture", "domains": ["*"],
                "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "baseline" if baseline else "authorizer", "timeout": "2s"}}]}]},
            "http_filters": filters,
            "access_log": [{"name": "envoy.access_loggers.stdout", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
                "log_format": {"json_format": {"event": "edge_response", "status": "%RESPONSE_CODE%",
                    "response_flags": "%RESPONSE_FLAGS%", "duration_ms": "%DURATION%", "correlation": "%RESP(X-CHAKRA-CORRELATION)%"}}}}]}
        return {"name": "baseline" if baseline else "protected", "address": {"socket_address": {"address": "0.0.0.0", "port_value": port}},
            "filter_chains": [{"transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": common(), "require_client_certificate": True}},
                "filters": [{"name": "envoy.filters.network.http_connection_manager", "typed_config": manager}]}]}
    clusters = []
    for name in ("authorizer", "baseline"):
        tls = common()
        tls["validation_context"]["match_typed_subject_alt_names"] = [{"san_type": "DNS", "matcher": {"exact": name}}]
        clusters.append({"name": name, "type": "STRICT_DNS", "connect_timeout": "0.8s", "load_assignment": {
            "cluster_name": name, "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {
                "socket_address": {"address": name, "port_value": 8443}}}}]}]},
            "transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                "sni": name, "common_tls_context": tls}}})
    return {"static_resources": {"listeners": [listener(8443), listener(8444, True)], "clusters": clusters}}


def bootstrap(project):
    sockets = [socket.socket() for _ in range(8)]
    try:
        for item in sockets:
            item.bind(("127.0.0.1", 0))
        ports = [item.getsockname()[1] for item in sockets]
    finally:
        for item in sockets:
            item.close()
    manifest = session_lab.bootstrap(project, *ports[:2])
    manifest["component"], manifest["ports"] = "authorization", dict(zip(LISTENERS, ports[2:]))
    state = Path(manifest["state_dir"])
    pki = state / "pki"
    old = os.umask(0o077)
    try:
        (state / "manifest.json").write_text(json.dumps(manifest))
        for name, cn in (("edge", "chakra-edge"), ("authorizer", "chakra-authorizer"),
                         ("fixture", "chakra-fixture"), ("baseline", "chakra-baseline"), ("policy", "policy"),
                         ("service-a", "service-a"), ("service-b", "service-b"), ("drona", "drona")):
            runtime.run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={cn}",
                        "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
            usage = "clientAuth" if name in ("service-a", "service-b", "drona") else "serverAuth" if name in ("policy", "baseline") else "serverAuth,clientAuth"
            names = f"DNS:{name}" + (",DNS:localhost,IP:127.0.0.1" if "serverAuth" in usage else "")
            (pki / f"{name}.ext").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName={names}\n")
            runtime.run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"), "-CA", str(pki / "ca.crt"),
                        "-CAkey", str(pki / "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", str(pki / f"{name}.ext"),
                        "-out", str(pki / f"{name}.crt"))
        revision = hashlib.sha256(b"".join((runtime.ROOT / "policy" / name).read_bytes() for name in ("authorization.rego", "api.rego"))).hexdigest()
        (state / "policy").mkdir(mode=0o700)
        for name in ("authorization.rego", "api.rego"):
            (state / "policy" / name).write_bytes((runtime.ROOT / "policy" / name).read_bytes())
        config = {"instance": manifest["instance"], "policy_revision": revision}
        (state / "authorization.json").write_text(json.dumps(config))
        (state / "baseline.json").write_text(json.dumps(dict(config, baseline=True)))
        (state / "policy-data.json").write_text(json.dumps({"policy_revision": revision}))
        records = {"customer_a": {"name": "Synthetic Ada", "customer_id": "a"},
                   "customer_b": {"name": "Synthetic Bela", "customer_id": "b"},
                   "billing_a": {"invoice": "SYN-A", "amount_minor": 1200},
                   "billing_b": {"invoice": "SYN-B", "amount_minor": 3400},
                   "config_a": {"setting": "synthetic-service-a-only"}, "config_b": {"setting": "synthetic-service-b-only"}}
        (state / "records.json").write_text(json.dumps(records))
        (state / "envoy.json").write_text(json.dumps(envoy_config()))
    finally:
        os.umask(old)
    return manifest


def start(manifest):
    runtime.preflight()
    runtime.ensure_project_owned(manifest)
    state = Path(manifest["state_dir"])
    required = ["authorization.json", "baseline.json", "policy-data.json", "records.json", "envoy.json",
        "session.password", "session-fixtures.json", "session.json", "admin.password", "writer.password",
        "signing.key", "signing.pub", "evidence.json", "policy/authorization.rego", "policy/api.rego", "pki/ca.crt"]
    required += [f"pki/{name}.{extension}" for name in ("server", "session-server", "recorder", "edge", "policy", "authorizer", "fixture", "baseline") for extension in ("crt", "key")]
    for file in [state / name for name in required]:
        if file.is_symlink() or not file.is_file() or file.stat().st_mode & 0o077:
            raise runtime.RuntimeFailure("private authorization material required")
    compose(manifest, "up", "-d", "--build")
    session_lab.wait_ready(manifest)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            policy_status, policy_value, _ = call(manifest, "POST", "/v1/data/chakra/decision", listener="policy", identity="authorizer",
                body='{"input":{}}', headers={"Content-Type": "application/json"})
            edge_status, edge_value, _ = call(manifest, "GET", "/customers/a", token="f" * 64)
            if (policy_status == 200 and policy_value.get("result", {}).get("allow") is False
                    and edge_status == 403 and edge_value.get("evidence_correlation_id")
                    and call(manifest, "GET", "/customers/a", listener="fixture")[0] == 403
                    and call(manifest, "GET", "/customers/a", listener="baseline_edge")[0] == 200):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure("authorization fixture did not start")


def stop(manifest):
    runtime.ensure_project_owned(manifest)
    compose(manifest, "down", "--timeout", "3")


def call(manifest, method, path, *, listener="edge", identity="client", token=None, headers=None, body=None, context=None):
    outgoing = dict(headers or {})
    if token:
        outgoing["Authorization"] = "Bearer " + token
    return request(context or tls_context(Path(manifest["state_dir"]) / "pki", identity), "localhost", method, path,
                   port=manifest["ports"][listener], headers=outgoing, body=body, strict_json=False, timeout=4)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("bootstrap", "up", "down"))
    parser.add_argument("--project", default="chakravyuh-authorization")
    args = parser.parse_args()
    manifest = bootstrap(args.project) if args.command == "bootstrap" else runtime.load_manifest(args.project)
    if args.command == "up":
        start(manifest)
    elif args.command == "down":
        stop(manifest)
    print(json.dumps({"project": manifest["project"], "ports": manifest["ports"], "product_acceptance": "NOT TESTED"}))


if __name__ == "__main__":
    main()
