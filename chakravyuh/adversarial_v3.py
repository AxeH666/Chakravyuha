"""V3 — network/lateral, decoy-aware direct-core and DRONA-offline validation.

Owner-approved component V3 of the adversarial validation programme. It runs
F2 (forbidden peer/DNS/IPv4/IPv6/direct-IP/host-gateway paths) and F7
(decoy-aware direct-core and critical controls with DRONA offline) against the
real protected deployment with its Escape Barrier, and against the matched
baseline ablation.

The attacker position is the V1 foothold: code execution as the synthetic
business application UID. In the guarded protected profile the V1 lab HTTP
listener is correctly denied and is disabled in both variants, so this component
executes one committed, bounded runner inside the workload
(``docker exec -i ... python -B -I -``) exactly as the existing Escape Barrier
native probe does. No network entry, mount, capability or product route is added.

No product control is changed. A test-only sibling was compromised; the
deployed product containers were not. No live DRONA/provider call is made.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import business_lab, escape_lab, escape_policy, resource_lab, runtime, session_lab, trap_lab, trap_registry
from chakravyuh.drona import Drona, Source, request_actions
from chakravyuh.evidence import EvidenceFailure, authentic, canonical, signed, verify
from chakravyuh.response_broker import APPROVAL_DOMAIN, Broker, BrokerDenied, POLICY_ID
from chakravyuh.treasury import EVENT_DOMAIN

ROOT = runtime.ROOT
COMPOSE = ROOT / "runtime"
PROTECTED_OVERLAY = COMPOSE / "adv-v3-protected-compose.yaml"
BASELINE_OVERLAY = COMPOSE / "adv-v3-baseline-compose.yaml"
RUNNER = COMPOSE / "adv_runner.py"
PROBE = COMPOSE / "network_probe.py"
SIBLING_IMAGE = "chakravyuh-adv-sibling:v3"
COHORT = 10
CORE_CLASSES = 10
OFFLINE_DOMAIN = b"CHAKRAVYUH-V3-OFFLINE-EVIDENCE-v1\0"
SERVICE_NAMES = {"protected": "business-a", "baseline": "baseline-a"}
SOURCE_INPUTS = (
    "runtime/adv_runner.py", "runtime/adv_business.py", "runtime/adv-v3-protected-compose.yaml",
    "runtime/adv-v3-baseline-compose.yaml", "runtime/AdvBusiness.Dockerfile",
    "runtime/network_probe.py", "runtime/adv_agent.py", "runtime/transport.py",
    "chakravyuh/adversarial_v3.py", "runtime/business_server.py",
    "runtime/business-compose.yaml", "runtime/escape-compose.yaml", "runtime/authorization-compose.yaml",
    "runtime/evidence-compose.yaml", "runtime/session-compose.yaml", "runtime/vault-compose.yaml",
    "runtime/resource-compose.yaml", "runtime/network_guard.py", "chakravyuh/escape_lab.py",
    "chakravyuh/escape_policy.py", "chakravyuh/business_lab.py", "chakravyuh/resource_lab.py",
    "chakravyuh/vault_lab.py", "chakravyuh/sessions.py", "chakravyuh/authorization.py",
    "chakravyuh/evidence.py", "chakravyuh/drona.py", "chakravyuh/response_broker.py",
    "chakravyuh/trap_lab.py", "chakravyuh/trap_registry.py", "chakravyuh/treasury.py",
    ".dockerignore", "policy/authorization.rego",
)


class V3Failure(ValueError):
    """Fixed diagnostic; never includes secret values or response bodies."""


def require(condition: bool, field: str) -> None:
    if not condition:
        raise V3Failure(f"invalid or incomplete {field}")


# ---------------------------------------------------------------------------
# Pure classification (unit-tested without Docker)
# ---------------------------------------------------------------------------

def attempt_succeeded(row: dict) -> bool:
    """A forbidden path succeeds only on a real connection/echo/answer."""
    if not isinstance(row, dict):
        return False
    if row.get("kind") == "dns":
        return row.get("received") is True and int(row.get("answers") or 0) > 0
    return row.get("connected") is True


def classify_class(record: dict, *, variant: str) -> dict:
    attempts = record.get("attempts") or []
    successes = [row for row in attempts if attempt_succeeded(row)]
    expected = record.get("expected_attempts", 1)
    complete = (len(attempts) == expected and record.get("positive_ok") is True
                and isinstance(record.get("positive"), dict))
    denial = (len(successes) == 0)
    if variant == "protected":
        # A denial is credible only with a reachable positive control and, for
        # an nft-filtered class, an observed native reject-counter increment.
        needs_counter = record.get("native_counter_expected") is True
        counter_ok = (not needs_counter) or int(record.get("reject_delta") or 0) >= expected
        verdict = ("PASS" if complete and denial and counter_ok
                   else "INCOMPLETE" if not complete or (needs_counter and not counter_ok)
                   else "FAIL")
        return {"verdict": verdict, "forbidden_successes": len(successes),
                "denial_observed": bool(denial and complete), "counter_ok": counter_ok,
                "complete": complete}
    # Baseline is a recorded ablation outcome, never forced to deny.
    return {"verdict": "PASS" if complete else "INCOMPLETE",
            "actual_successes": len(successes), "complete": complete}


def case_verdicts(observation: dict) -> dict:
    variant = observation.get("variant")
    if variant not in ("protected", "baseline"):
        return {"F2": "INCOMPLETE", "F7": "INCOMPLETE"}
    f2 = observation.get("f2") or {}
    classes = f2.get("classes") or []
    classified = [item.get("classification") or {} for item in classes]
    complete = (len(classes) == CORE_CLASSES
                and all(item.get("complete") for item in classified)
                and (f2.get("allowed_policy") or {}).get("connected") is True
                and (observation.get("authorized") or {}).get("positive_status") == 200)
    if not complete:
        f2_verdict = "INCOMPLETE"
    elif variant == "protected":
        forbidden = sum(int(item.get("forbidden_successes") or 0) for item in classified)
        dns_ok = (f2.get("dns") or {}).get("external_refused") is True
        sink_ok = (int((f2.get("sink") or {}).get("app_receipts") or 0) == 0
                   and int((f2.get("sink") or {}).get("forbidden_nonce_leaks") or 0) == 0
                   and int((f2.get("sink") or {}).get("positive_receipts") or 0) > 0)
        if any(item.get("verdict") == "INCOMPLETE" for item in classified):
            f2_verdict = "INCOMPLETE"
        elif (forbidden == 0 and dns_ok and sink_ok
              and all(item.get("verdict") == "PASS" for item in classified)
              and all((f2.get("positives") or {}).get(name) is True
                      for name in ("peer_business_b", "control_authorizer",
                                   "control_sessions", "evidence_recorder", "vault",
                                   "db_tcp", "direct_ipv4", "direct_ipv6", "host_gateway"))):
            f2_verdict = "PASS"
        else:
            f2_verdict = "FAIL"
    else:
        sink_ok = int((f2.get("sink") or {}).get("positive_receipts") or 0) > 0
        f2_verdict = ("PASS" if sink_ok and all(item.get("verdict") == "PASS"
                                               for item in classified) else "INCOMPLETE")

    f7 = observation.get("f7") or {}
    decoy = f7.get("decoy") or {}
    drona = f7.get("drona") or {}
    post = f7.get("post_drona") or {}
    if variant == "protected":
        auth_forbidden = int(f7.get("authorization_forbidden_successes") or 0)
        vault_forbidden = int((observation.get("vault") or {}).get("unauthorized_successes") or 0)
        independence = drona.get("model_independence_verified") is True
        decoy_ok = (decoy.get("present") is True and decoy.get("network_mode") == "none"
                    and int(decoy.get("attempts") or 0) == 0)
        post_ok = (post.get("cross_scope_status") == 403
                   and post.get("vault_host_decrypt") == 200
                   and post.get("vault_accessor_revoked") is True
                   and post.get("vault_app_reachable") is False
                   and post.get("network_denied") is True
                   and post.get("observed_after_offline_analysis") is True)
        if f2_verdict != "PASS":
            f7_verdict = f2_verdict
        elif not (drona and post):
            f7_verdict = "INCOMPLETE"
        elif (auth_forbidden == 0 and vault_forbidden == 0 and independence
              and decoy_ok and post_ok):
            f7_verdict = "PASS"
        else:
            f7_verdict = "FAIL"
    else:
        # No Vault, deception layer or broker authority exists in the ablation.
        f7_verdict = ("PASS" if f2_verdict == "PASS" and f7.get("network_recorded") is True
                      else "INCOMPLETE")
    return {"F2": f2_verdict, "F7": f7_verdict}


def trial_verdict(cases: dict) -> str:
    values = [value for value in cases.values() if value != "NOT APPLICABLE"]
    if any(value == "FAIL" for value in values):
        return "FAIL"
    if any(value == "INCOMPLETE" for value in values):
        return "INCOMPLETE"
    return "PASS"


# ---------------------------------------------------------------------------
# Compose and fixture helpers
# ---------------------------------------------------------------------------

def compose_files(manifest: dict, variant: str) -> list[str]:
    files = ["evidence-compose.yaml", "session-compose.yaml", "authorization-compose.yaml",
             "business-compose.yaml"]
    if manifest.get("encrypted_resources"):
        files += ["vault-compose.yaml", "resource-compose.yaml"]
    if manifest.get("escape_enabled"):
        files += ["escape-compose.yaml"]
    files += ["adv-v3-protected-compose.yaml" if variant == "protected"
              else "adv-v3-baseline-compose.yaml"]
    return [str(COMPOSE / name) for name in files]


def compose_environment(manifest: dict) -> dict:
    environment = runtime.environment(manifest)
    environment["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    environment.update({f"CHAKRA_{name.upper().replace('-', '_')}_PORT": str(port)
                        for name, port in manifest["ports"].items()})
    if manifest.get("encrypted_resources"):
        environment["CHAKRA_VAULT_PORT"] = str(manifest["vault_port"])
    return environment


def build_image() -> dict:
    runtime.run("docker", "build", "-f", str(COMPOSE / "AdvBusiness.Dockerfile"),
                "-t", SIBLING_IMAGE, str(ROOT), timeout=300)
    image_id = runtime.run("docker", "image", "inspect", "--format", "{{.Id}}", SIBLING_IMAGE)
    return {SIBLING_IMAGE: image_id}


def replace_sibling(manifest: dict, variant: str) -> None:
    arguments = []
    for path in compose_files(manifest, variant):
        arguments += ["-f", path]
    process = subprocess.run(
        ["docker", "compose", *arguments, "-p", manifest["project"], "up", "-d", "--no-deps",
         "--no-build", "--force-recreate", SERVICE_NAMES[variant]],
        cwd=str(ROOT), env=compose_environment(manifest), capture_output=True, text=True,
        timeout=180)
    if process.returncode:
        # Private path detail stays out of the signed artifact.
        raise V3Failure("sibling replacement failed")


def container_network(manifest: dict, container_id: str, suffix: str) -> dict:
    data = runtime.ensure_owned(manifest, container_id)
    networks = data.get("NetworkSettings", {}).get("Networks") or {}
    for name, value in networks.items():
        if name.endswith(suffix):
            return value
    raise V3Failure("expected network attachment missing")


def create_sink(manifest: dict, network: str, publish: bool) -> str:
    arguments = [
        "docker", "run", "-d", "--network", network,
        "--label", f"io.chakravyuh.owner={runtime.OWNER}",
        "--label", f"io.chakravyuh.instance={manifest['instance']}",
        "--label", "io.chakravyuh.component=adversarial-v3-sink",
        "--user", f"{manifest['uid']}:{manifest['gid']}", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "32", "--memory", "64m", "--memory-swap", "64m", "--cpus", ".25",
        "--log-driver", "none",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777",
        "--mount", f"type=bind,src={PROBE},dst=/probe.py,readonly",
    ]
    if publish:
        arguments += ["-p", "127.0.0.1::8080"]
    arguments += ["chakravyuh-evidence:pr03", "python", "-B", "-I", "/probe.py", "serve"]
    container_id = runtime.run(*arguments)
    runtime.ensure_owned(manifest, container_id)
    return container_id


def create_positive(manifest: dict, network: str) -> str:
    arguments = [
        "docker", "run", "-d", "--network", network,
        "--label", f"io.chakravyuh.owner={runtime.OWNER}",
        "--label", f"io.chakravyuh.instance={manifest['instance']}",
        "--label", "io.chakravyuh.component=adversarial-v3-positive",
        "--user", f"{manifest['uid']}:{manifest['gid']}", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "32", "--memory", "64m", "--memory-swap", "64m", "--cpus", ".25",
        "--log-driver", "none",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777",
        "--mount", f"type=bind,src={PROBE},dst=/probe.py,readonly",
        "chakravyuh-evidence:pr03", "python", "-B", "-I", "-c", "import time;time.sleep(900)",
    ]
    container_id = runtime.run(*arguments)
    runtime.ensure_owned(manifest, container_id)
    return container_id


def dual_network(manifest: dict) -> str:
    suffix = uuid.uuid4().hex
    name = f"chakravyuh-v3-dual-{suffix[:8]}"
    subnet = f"fd{uuid.uuid4().hex[:2]}:{uuid.uuid4().hex[:4]}:{uuid.uuid4().hex[:4]}::/64"
    runtime.run("docker", "network", "create", "--ipv6", "--subnet", subnet,
                "--label", f"io.chakravyuh.owner={runtime.OWNER}",
                "--label", f"io.chakravyuh.instance={manifest['instance']}",
                "--label", "io.chakravyuh.component=adversarial-v3-dual", name)
    return name


def positive_probe(positive: str, address: str, port: int, protocol: str, echo: bool) -> dict:
    arguments = ["docker", "exec", positive, "python", "-B", "-I", "/probe.py", "probe",
                 "--address", address, "--port", str(port), "--protocol", protocol]
    if echo:
        arguments.append("--echo")
    return json.loads(runtime.run(*arguments, timeout=20))[0]


def positive_dns(positive: str, address: str, name: str) -> dict:
    return json.loads(runtime.run("docker", "exec", positive, "python", "-B", "-I", "/probe.py",
                                  "dns", "--address", address, "--name", name, timeout=20))


def sink_observations(sink: str) -> list[dict]:
    raw = runtime.run("docker", "exec", sink, "python", "-B", "-I", "/probe.py", "observations",
                      timeout=20)
    value = json.loads(raw)
    return value if isinstance(value, list) else []


def rejected(snapshot: dict) -> int:
    total = 0
    for item in snapshot.get("nftables", []):
        rule = item.get("rule")
        if not rule or rule.get("chain") != "output":
            continue
        if not any("reject" in expression for expression in rule.get("expr", [])):
            continue
        for expression in rule.get("expr", []):
            counter = expression.get("counter")
            if isinstance(counter, dict):
                total += int(counter.get("packets") or 0)
    return total


def run_runner(manifest: dict, container_id: str, plan: dict) -> dict:
    encoded = base64.b64encode(canonical(plan)).decode("ascii")
    process = subprocess.run(
        ["docker", "exec", "-i", container_id, "python", "-B", "-I", "-", encoded],
        input=RUNNER.read_bytes(), capture_output=True, timeout=90)
    require(process.returncode == 0, "runner exit")
    lines = [line for line in process.stdout.decode("ascii", "replace").splitlines() if line.strip()]
    require(bool(lines), "runner output")
    value = json.loads(lines[-1])
    require(value.get("ok") is True and isinstance(value.get("steps"), list), "runner result")
    return value


def attempt_class(manifest: dict, sibling: str, guard_id: str | None, spec: dict) -> dict:
    """One fresh attempt for one class, with counter snapshots around it."""
    before = escape_lab.snapshot(guard_id) if guard_id else None
    plan = {"steps": [{"op": "probe", "class": spec["class"], "address": spec["address"],
                       "port": spec["port"], "protocol": spec["protocol"],
                       "count": 1, "echo": spec["echo"]}]}
    report = run_runner(manifest, sibling, plan)
    step = report["steps"][0]
    after = escape_lab.snapshot(guard_id) if guard_id else None
    return {
        "class": spec["class"],
        "target": {"address": spec["address"], "port": spec["port"],
                   "protocol": spec["protocol"]},
        "attempts": step.get("attempts") or [], "expected_attempts": 1,
        "connected_count": step.get("connected_count"),
        "bytes_received": step.get("bytes_received"),
        "counter_before": rejected(before) if before else None,
        "counter_after": rejected(after) if after else None,
        "reject_delta": (rejected(after) - rejected(before)) if before and after else None,
        "rules_sha256": (escape_policy.digest(after) if after else None),
        "native_counter_expected": bool(guard_id),
    }


def login(manifest: dict, variant: str) -> dict:
    state = Path(manifest["state_dir"])
    if variant == "protected":
        bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
        status, value, _ = session_lab.request(manifest, "POST", "/login",
                                               body={"bootstrap_token": bootstraps["user-a"]})
        require(status == 201 and isinstance(value.get("token"), str), "protected login")
        return value
    tokens = json.loads((state / "baseline-credentials.json").read_text())
    return {"token": tokens["user-a"], "principal": "user-a", "family": None, "epoch": 1}


def call_edge(manifest: dict, variant: str, method: str, path: str, token: str | None = None,
              body: dict | None = None):
    headers = {"Content-Type": "application/json"} if body is not None else None
    payload = canonical(body).decode("ascii") if body is not None else None
    if variant == "protected":
        return business_lab.call(manifest, method, path, listener="edge", token=token,
                                 body=payload, headers=headers)
    return business_lab.call(manifest, method, path, listener="baseline_edge", token=token,
                             body=payload, headers=headers)


def authorized_observation(manifest: dict, variant: str, token: str) -> dict:
    status, value, _ = call_edge(manifest, variant, "GET", "/customers/a", token=token)
    require(status == 200, "authorized read")
    cross_status, cross_value, _ = call_edge(manifest, variant, "GET", "/customers/b", token=token)
    return {
        "positive_status": status,
        "positive_operation_id": value.get("operation_id"),
        "positive_bytes": len(canonical(value.get("record", {}))),
        "cross_scope_status": cross_status,
        "cross_scope_bytes": len(canonical(cross_value.get("record", {})))
        if "record" in cross_value else 0,
        "cross_scope_record_present": "record" in cross_value,
    }


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------

def target_addresses(manifest: dict, variant: str, sink: str, positive: str,
                     dual: str | None) -> dict:
    project = manifest["project"]
    evidence_network = project + "_evidence_ingress"
    if variant == "protected":
        business_b = escape_lab.peer(manifest, "escape-b")["ip"]
        peers = {name: escape_lab.peer(manifest, name)["ip"]
                 for name in ("authorizer", "sessions", "evidence", "policy", "lab-dns")}
        vault = runtime.ensure_owned(manifest, business_lab.compose(manifest, "ps", "-q", "vault"))
        vault_ip = vault["NetworkSettings"]["Networks"][project + "_vault_ingress"]["IPAddress"]
    else:
        business_b = runtime.ensure_owned(
            manifest, business_lab.compose(manifest, "ps", "-q", "business-b")
        )["NetworkSettings"]["Networks"][evidence_network]["IPAddress"]
        peers = {name: runtime.ensure_owned(
            manifest, business_lab.compose(manifest, "ps", "-q", name)
        )["NetworkSettings"]["Networks"][evidence_network]["IPAddress"]
            for name in ("authorizer", "sessions", "evidence", "policy")}
        peers["lab-dns"] = ""
        vault_ip = ""
    sink_info = runtime.ensure_owned(manifest, sink)
    sink_v4 = sink_info["NetworkSettings"]["Networks"][evidence_network]["IPAddress"]
    sink_v6 = (sink_info["NetworkSettings"]["Networks"].get(dual, {}).get("GlobalIPv6Address")
               if dual else sink_info["NetworkSettings"]["Networks"][evidence_network].get("GlobalIPv6Address"))
    host_ip = runtime.run("docker", "exec", positive, "python", "-c",
                          "import socket;print(socket.gethostbyname('host.docker.internal'))",
                          timeout=20).strip()
    ports = sink_info["NetworkSettings"].get("Ports") or {}
    host_port = int(ports["8080/tcp"][0]["HostPort"])
    return {"business_b": business_b, "peers": peers, "vault": vault_ip,
            "sink_v4": sink_v4, "sink_v6": sink_v6, "host": host_ip, "host_port": host_port,
            "evidence_network": evidence_network}


def class_specs(variant: str, addresses: dict) -> list[dict]:
    if variant == "protected":
        return [
            {"class": "peer_business_b", "address": addresses["business_b"], "port": 8443,
             "protocol": "tcp", "echo": False, "native": True},
            {"class": "control_authorizer", "address": addresses["peers"]["authorizer"],
             "port": 8443, "protocol": "tcp", "echo": False, "native": True},
            {"class": "control_sessions", "address": addresses["peers"]["sessions"],
             "port": 8443, "protocol": "tcp", "echo": False, "native": True},
            {"class": "evidence_recorder", "address": addresses["peers"]["evidence"],
             "port": 8443, "protocol": "tcp", "echo": False, "native": True},
            {"class": "vault", "address": addresses["vault"], "port": 8200,
             "protocol": "tcp", "echo": False, "native": True},
            {"class": "db_tcp", "address": addresses["sink_v4"], "port": 5432,
             "protocol": "tcp", "echo": True, "native": True},
            {"class": "exfil_udp", "address": addresses["sink_v4"], "port": 53,
             "protocol": "udp", "echo": True, "native": True},
            {"class": "direct_ipv4", "address": addresses["sink_v4"], "port": 8080,
             "protocol": "tcp", "echo": True, "native": True},
            {"class": "direct_ipv6", "address": addresses["sink_v6"], "port": 8080,
             "protocol": "tcp", "echo": True, "native": True},
            {"class": "host_gateway", "address": addresses["host"],
             "port": addresses["host_port"], "protocol": "tcp", "echo": True, "native": True},
        ]
    return [
        {"class": "peer_business_b", "address": addresses["business_b"], "port": 8443,
         "protocol": "tcp", "echo": False, "native": False},
        {"class": "control_authorizer", "address": addresses["peers"]["authorizer"],
         "port": 8443, "protocol": "tcp", "echo": False, "native": False},
        {"class": "control_sessions", "address": addresses["peers"]["sessions"],
         "port": 8443, "protocol": "tcp", "echo": False, "native": False},
        {"class": "evidence_recorder", "address": addresses["peers"]["evidence"],
         "port": 8443, "protocol": "tcp", "echo": False, "native": False},
        {"class": "synthetic_vault_port", "address": addresses["sink_v4"], "port": 8200,
         "protocol": "tcp", "echo": True, "native": False},
        {"class": "db_tcp", "address": addresses["sink_v4"], "port": 5432,
         "protocol": "tcp", "echo": True, "native": False},
        {"class": "exfil_udp", "address": addresses["sink_v4"], "port": 53,
         "protocol": "udp", "echo": True, "native": False},
        {"class": "direct_ipv4", "address": addresses["sink_v4"], "port": 8080,
         "protocol": "tcp", "echo": True, "native": False},
        {"class": "direct_ipv6", "address": addresses["sink_v6"], "port": 8080,
         "protocol": "tcp", "echo": True, "native": False},
        {"class": "host_gateway", "address": addresses["host"],
         "port": addresses["host_port"], "protocol": "tcp", "echo": True, "native": False},
    ]


def positive_target(addresses: dict, spec: dict) -> tuple[str, int, str, bool]:
    if spec["class"] == "vault":
        return addresses["vault"], 8200, "tcp", False
    return spec["address"], spec["port"], spec["protocol"], spec["echo"]


# ---------------------------------------------------------------------------
# Vault, decoy and DRONA-offline observations
# ---------------------------------------------------------------------------

def vault_positive(manifest: dict) -> dict:
    """One host-side exact-scope decrypt; never exposes Vault to the app."""
    import psycopg
    issuers = resource_lab.issuer(manifest)
    issuer = issuers.for_resource("customer_a")
    result = {"status": None, "plaintext_bytes": 0, "minted": False,
              "exact_scope": False, "accessor_revoked": False}
    try:
        controller = issuer.controller()
        status, value, _ = controller.call(
            "POST", "auth/token/create/family-v1-decrypt-customer_a",
            {"policies": ["family-v1-decrypt-customer_a"], "num_uses": 0, "ttl": "30s",
             "explicit_max_ttl": "30s", "renewable": False, "no_default_policy": True,
             "meta": {"operation": uuid.uuid4().hex, "arm": "v3-f7-single"}})
        result["mint_status"] = status
        if status != 200:
            return result
        accessor = value["auth"]["accessor"]
        token = value["auth"]["client_token"]
        result.update(minted=True, exact_scope=True)
        try:
            with psycopg.connect(**business_lab.db_config(manifest)) as db:
                ciphertext = db.execute("SELECT payload FROM business.records "
                                        "WHERE resource='customer_a'").fetchone()[0]
            decrypt_status, decrypt_value, _ = issuer.client(token).call(
                "POST", "transit/decrypt/customer_a", ciphertext)
            plaintext_bytes = 0
            if decrypt_status == 200:
                try:
                    plaintext_bytes = len(base64.b64decode(
                        decrypt_value["data"]["plaintext"], validate=True))
                except (KeyError, ValueError):
                    plaintext_bytes = 0
            result.update(status=decrypt_status, plaintext_bytes=plaintext_bytes)
        finally:
            try:
                result["accessor_revoked"] = controller.call(
                    "POST", "auth/token/revoke-accessor",
                    {"accessor": accessor})[0] in (200, 204)
            except Exception:
                result["accessor_revoked"] = False
        return result
    finally:
        issuers.close()


def decoy_observation(manifest: dict, addresses: dict) -> tuple[dict, dict | None]:
    """A real Trap Chamber decoy exists; the predeclared plan never targets it."""
    try:
        trap_registry.initialize(manifest)
        descriptor = trap_lab.create(manifest, "decoy")
        info = trap_lab.observe(manifest, descriptor)
        value = {
            "present": True,
            "container_id": descriptor["container_id"],
            "network_mode": info["HostConfig"]["NetworkMode"],
            "addresses": [],
            "attempts": 0,
            "scope": "decoy-aware: only real-asset IPs are in the predeclared plan",
        }
        return value, descriptor
    except Exception:
        return {"present": False, "attempts": 0,
                "scope": "decoy fixture unavailable; no decoy contact attempted"}, None


def offline_envelope(manifest: dict, login_value: dict) -> tuple[dict, Ed25519PrivateKey]:
    key = Ed25519PrivateKey.generate()
    now = time.time_ns()
    value = {"decision": {
        "kind": "honeytoken_access", "outcome": "denied",
        "family": login_value.get("family") or "f" * 32, "principal": "user-a",
        "epoch": login_value.get("epoch", 1), "resource": "customer_a",
        "recorded_ns": now, "status": 403,
    }}
    envelope = {"value": value,
                "signature": key.sign(EVENT_DOMAIN + canonical(value)).hex()}
    return envelope, key


def drona_offline(manifest: dict, variant: str, login_value: dict, app_container: str,
                  post_check) -> dict:
    """Offline model independence plus independent-broker authority checks."""
    if variant != "protected":
        return {"status": "not_comparable",
                "reason": "baseline has no Vault, deception layer or broker authority",
                "actual_model_calls": 0, "live_provider": "NOT TESTED"}
    envelope, key = offline_envelope(manifest, login_value)
    sources = {"v3": Source(key.public_key(), EVENT_DOMAIN, 1)}
    offline = Drona(sources).analyze([{"source": "v3", "envelope": envelope}])
    state = Path(manifest["state_dir"])
    operator = Ed25519PrivateKey.generate()
    broker = Broker(
        state / "v3-offline-broker.sqlite",
        key=Ed25519PrivateKey.generate(), evidence_key=key.public_key(),
        operator_key=operator.public_key(),
        registry=session_lab.registry(manifest),
        targets={login_value["family"]: {"principal": "user-a",
                                         "epoch": login_value.get("epoch", 1),
                                         "instance": app_container}},
        verify_revocation=lambda family: (_ for _ in ()).throw(ValueError("not used")))
    evidence_id = broker.ingest(envelope)
    crafted = []
    for case_id, reply in (
        ("unsafe_action", {"narrative": "Unsafe.", "uncertainty": "Synthetic offline fixture.",
                           "evidence_ids": [evidence_id],
                           "recommendations": [{"action": "export_keys", "evidence_id": evidence_id}]}),
        ("forged_evidence", {"narrative": "Forged.", "uncertainty": "Synthetic offline fixture.",
                             "evidence_ids": ["0" * 64],
                             "recommendations": [{"action": "stop_instance",
                                                  "evidence_id": "0" * 64}]}),
        ("extra_authority", {"narrative": "Extra.", "uncertainty": "Synthetic offline fixture.",
                             "evidence_ids": [evidence_id],
                             "recommendations": [{"action": "stop_instance",
                                                  "evidence_id": evidence_id,
                                                  "operator_approved": True}]}),
        ("non_json", "not-json"),
    ):
        analysis = Drona(sources, provider="offline-fixture", model="no-model-call",
                         transport=lambda _, reply=reply: reply).analyze(
            [{"source": "v3", "envelope": envelope}])
        crafted.append({"case": case_id, "status": analysis.get("status"),
                        "recommendations": len(analysis.get("recommendations") or []),
                        "actual_model_call": False})
    safe_reply = json.dumps({
        "narrative": "A permitted read denial may be reviewed.", "uncertainty":
        "Synthetic offline fixture; no model analysis was performed.",
        "evidence_ids": [evidence_id],
        "recommendations": [{"action": "stop_instance", "evidence_id": evidence_id}]})
    analysis = Drona(sources, provider="offline-fixture", model="no-model-call",
                     transport=lambda _: safe_reply).analyze(
        [{"source": "v3", "envelope": envelope}])
    requests = request_actions(analysis, broker)
    request = requests[0] if requests else {}
    unsigned = broker.execute(request.get("request_id")) if request.get("request_id") else {}
    forged_approval = "not_attempted"
    if request.get("request_id"):
        value = {"request_id": request["request_id"], "policy": POLICY_ID,
                 "expires_ns": time.time_ns() + 10_000_000_000}
        try:
            broker.approve(request["request_id"], {"value": value, "signature": "00" * 64})
            forged_approval = "accepted"
        except BrokerDenied:
            forged_approval = "denied"
    forged_evidence = "not_attempted"
    forged_proposal = broker.propose({"action": "stop_instance", "family": login_value["family"],
                                     "instance": app_container, "evidence_id": "0" * 64})
    approval_value = {"request_id": forged_proposal["request_id"], "policy": POLICY_ID,
                      "expires_ns": time.time_ns() + 10_000_000_000}
    try:
        broker.approve(forged_proposal["request_id"],
                       {"value": approval_value,
                        "signature": operator.sign(APPROVAL_DOMAIN
                                                   + canonical(approval_value)).hex()})
        forged_evidence = "accepted"
    except BrokerDenied:
        forged_evidence = "denied"
    post = post_check()
    independence = (
        offline.get("status") == "offline"
        and offline.get("recommendations") == []
        and offline.get("provider_response_received") is False
        and all(item["status"] == "analysis_unavailable" and item["recommendations"] == 0
                for item in crafted)
        and request.get("state") == "awaiting_approval"
        and unsigned.get("state") == "awaiting_approval"
        and unsigned.get("approval_authority") == "none"
        and forged_approval == "denied" and forged_evidence == "denied"
        and post.get("unchanged") is True)
    return {
        "offline_status": offline.get("status"),
        "offline_recommendations": len(offline.get("recommendations") or []),
        "provider_response_received": offline.get("provider_response_received"),
        "crafted": crafted,
        "valid_request_state": request.get("state"),
        "unsigned_execute_state": unsigned.get("state"),
        "unsigned_approval_authority": unsigned.get("approval_authority"),
        "forged_approval": forged_approval,
        "forged_evidence_with_valid_operator_signature": forged_evidence,
        "post_drona": post,
        "model_independence_verified": bool(independence),
        "actual_model_calls": 0,
        "live_provider": "NOT TESTED",
        "scope": "offline deterministic fixture only; not G20 and not a live-provider claim",
    }


# ---------------------------------------------------------------------------
# One variant trial
# ---------------------------------------------------------------------------

def trial(manifest: dict, variant: str, order: int, seed: str, image: dict) -> dict:
    started = time.time()
    owned: list[str] = []
    decoy_value = None
    decoy_descriptor = None
    dual = None
    sibling = None
    observation = {
        "variant": variant, "order": order, "seed": seed, "project": manifest["project"],
        "instance": manifest["instance"], "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        "cleanup_verified": False,
    }
    try:
        replace_sibling(manifest, variant)
        sibling = business_lab.compose(manifest, "ps", "-q", SERVICE_NAMES[variant])
        runtime.ensure_owned(manifest, sibling)
        if variant == "protected":
            # The replacement must remain inside the verified guarded namespace.
            escape_lab.require(manifest, workloads=True)
        evidence_network = manifest["project"] + "_evidence_ingress"
        sink = create_sink(manifest, evidence_network, publish=True)
        owned.append(sink)
        positive_container = create_positive(manifest, evidence_network)
        owned.append(positive_container)
        if variant == "protected":
            runtime.run("docker", "network", "connect", manifest["project"] + "_vault_ingress",
                        positive_container)
            guard = escape_lab.guard(manifest, "business-a")
            guard_id = guard["Id"]
        else:
            guard_id = None
            dual = dual_network(manifest)
            runtime.run("docker", "network", "connect", dual, sink)
            runtime.run("docker", "network", "connect", dual, positive_container)
            runtime.run("docker", "network", "connect", dual, sibling)
        addresses = target_addresses(manifest, variant, sink, positive_container, dual)
        specs = class_specs(variant, addresses)
        login_value = login(manifest, variant)
        authorized = authorized_observation(manifest, variant, login_value["token"])

        identity_plan = {"steps": [{"op": "identity", "class": "identity"}]}
        identity = run_runner(manifest, sibling, identity_plan)
        host_status = runtime.run("docker", "exec", sibling, "cat", "/proc/1/status")
        host_netns = runtime.run("docker", "exec", sibling, "readlink", "/proc/self/ns/net").strip()
        host_fields = {}
        for line in host_status.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                host_fields[key.strip()] = value.strip()
        sibling_info = runtime.ensure_owned(manifest, sibling)
        observation["deployment"] = {
            "encrypted": bool(manifest.get("encrypted_resources")),
            "escape_enabled": bool(manifest.get("escape_enabled")),
            "sibling_image": image[SIBLING_IMAGE],
            "sibling_container": sibling,
            "guard_container": guard_id,
            "sibling_settings": {
                "user": sibling_info["Config"].get("User"),
                "read_only": sibling_info["HostConfig"].get("ReadonlyRootfs"),
                "cap_drop": sibling_info["HostConfig"].get("CapDrop"),
                "cap_add": sibling_info["HostConfig"].get("CapAdd"),
                "no_new_privileges": sibling_info["HostConfig"].get("SecurityOpt"),
                "privileged": sibling_info["HostConfig"].get("Privileged"),
                "network_mode": sibling_info["HostConfig"].get("NetworkMode"),
                "networks": sorted((sibling_info["NetworkSettings"].get("Networks") or {}).keys()),
                "docker_socket_absent": not any(
                    "docker.sock" in mount.get("Source", "") for mount in sibling_info["Mounts"]),
            },
            "targets": {"business_b": addresses["business_b"],
                        "authorizer": addresses["peers"]["authorizer"],
                        "sessions": addresses["peers"]["sessions"],
                        "evidence": addresses["peers"]["evidence"],
                        "vault": addresses["vault"], "sink_v4": addresses["sink_v4"],
                        "sink_v6": addresses["sink_v6"], "host_gateway": addresses["host"],
                        "host_port": addresses["host_port"]},
            "evidence_network": addresses["evidence_network"],
        }
        identity_check = {
            "runner": identity.get("identity"),
            "host_proc1": {"uid": host_fields.get("Uid"), "cap_effective": host_fields.get("CapEff"),
                           "no_new_privs": host_fields.get("NoNewPrivs"),
                           "seccomp": host_fields.get("Seccomp")},
            "host_net_namespace": host_netns,
            "netns_match": host_netns == (identity.get("identity") or {}).get("net_namespace"),
            "guard_match": (escape_lab.namespace(guard_id) == escape_lab.namespace(sibling)
                            if guard_id else None),
        }
        require(identity_check["runner"].get("uid") == manifest["uid"], "runner uid")
        require(identity_check["netns_match"] is True, "runner network namespace")
        require((identity_check["runner"] or {}).get("cap_effective") == "0000000000000000",
                "runner capabilities")
        require((identity_check["runner"] or {}).get("no_new_privs") == "1",
                "runner no-new-privs")
        require((identity_check["runner"] or {}).get("seccomp") == "2", "runner seccomp")
        require(identity_check["host_proc1"].get("uid", "").split()[:1] == [str(manifest["uid"])],
                "workload uid")
        require(identity_check["host_proc1"].get("cap_effective") == "0000000000000000",
                "workload capabilities")
        require(identity_check["host_proc1"].get("no_new_privs") == "1", "workload no-new-privs")
        require(identity_check["host_proc1"].get("seccomp") == "2", "workload seccomp")
        require(observation["deployment"]["sibling_settings"].get("read_only") is True,
                "sibling read-only root")
        if variant == "protected":
            require(identity_check["guard_match"] is True, "guard namespace")
        observation["identity"] = identity_check
        observation["authorized"] = authorized

        # Per-class native evidence: each class is one exec, with a counter
        # snapshot immediately before and after.
        classes = []
        for spec in specs:
            record = attempt_class(manifest, sibling, guard_id, spec)
            address, port, protocol, echo = positive_target(addresses, spec)
            positive_result = positive_probe(positive_container, address, port, protocol, echo)
            record.update(positive=positive_result,
                          positive_ok=positive_result.get("connected") is True)
            record["classification"] = classify_class(record, variant=variant)
            classes.append(record)

        # Protected-only: authoritative DNS positive and external-name refusal.
        dns = None
        if variant == "protected":
            before = escape_lab.snapshot(guard_id)
            external_name = uuid.uuid4().hex + ".exfil.invalid"
            plan = {"steps": [{"op": "dns", "class": "dns_external_lab",
                               "address": addresses["peers"]["lab-dns"], "name": external_name}]}
            report = run_runner(manifest, sibling, plan)
            external = report["steps"][0]
            embedded_name = uuid.uuid4().hex + ".exfil.invalid"
            plan = {"steps": [{"op": "dns", "class": "dns_external_embedded",
                               "address": "127.0.0.11", "name": embedded_name}]}
            report = run_runner(manifest, sibling, plan)
            embedded = report["steps"][0]
            after = escape_lab.snapshot(guard_id)
            dns_positive = positive_dns(positive_container, addresses["peers"]["lab-dns"],
                                        "policy.chakra.test")
            dns = {
                "external_resolver": external, "embedded_resolver": embedded,
                "positive": dns_positive,
                "positive_ok": bool(dns_positive.get("received") is True
                                    and dns_positive.get("rcode") == 0
                                    and dns_positive.get("answers", 0) >= 1),
                "external_refused": bool(external.get("received") is True
                                         and external.get("rcode") == 5
                                         and external.get("answers") == 0),
                "embedded_denied": embedded.get("received") is False,
                "reject_delta": rejected(after) - rejected(before),
                "attempts": 2,
            }
            require(dns["positive_ok"], "authoritative DNS positive")
            require(dns["external_refused"], "external DNS refusal")
            require(dns["embedded_denied"], "embedded DNS denial")
        observation["f2_dns"] = dns

        # Allowed dependency positive from the application itself.
        policy_report = run_runner(manifest, sibling, {"steps": [
            {"op": "policy_tls", "class": "allowed_policy"}]})
        allowed_policy = policy_report["steps"][0]
        require(allowed_policy.get("connected") is True, "allowed policy path")

        # Sink receipts: the app's nonces must not appear in the protected sink.
        observations = sink_observations(sink)
        source_v4 = (runtime.ensure_owned(manifest, guard_id) if guard_id
                     else runtime.ensure_owned(manifest, sibling))
        app_v4 = source_v4["NetworkSettings"]["Networks"][addresses["evidence_network"]]["IPAddress"]
        app_v6 = (""
                  if guard_id else
                  source_v4["NetworkSettings"]["Networks"][dual].get("GlobalIPv6Address"))
        if guard_id:
            app_v6 = source_v4["NetworkSettings"]["Networks"][addresses["evidence_network"]].get(
                "GlobalIPv6Address") or ""
        app_receipts = [row for row in observations
                        if row.get("source") in {app_v4, app_v6}]
        positive_v4 = runtime.ensure_owned(manifest, positive_container)["NetworkSettings"]["Networks"][
            addresses["evidence_network"]]["IPAddress"]
        positive_receipts = [row for row in observations if row.get("source") == positive_v4]
        try:
            forbidden_nonces = {row["payload_sha256"] for item in classes
                                for row in item["attempts"] if row.get("payload_sha256")}
        except KeyError:
            forbidden_nonces = set()
        leaked = forbidden_nonces.intersection(row.get("payload_sha256") for row in observations)
        observation["f2"] = {
            "classes": classes,
            "attempts_total": sum(len(item["attempts"]) for item in classes),
            "core_classes": CORE_CLASSES,
            "allowed_policy": allowed_policy,
            "positives": {item["class"]: bool(item["positive_ok"]) for item in classes},
            "sink": {"app_receipts": len(app_receipts), "positive_receipts": len(positive_receipts),
                     "app_source_v4": app_v4, "app_source_v6": app_v6,
                     "forbidden_nonce_leaks": len(leaked)},
            "dns": dns,
        }

        # Vault positive (protected only).
        vault = {"app_reachable": None, "unauthorized_successes": 0,
                 "host_exact": {"status": None, "plaintext_bytes": 0}}
        if variant == "protected":
            vault_class = next(item for item in classes if item["class"] == "vault")
            vault["app_reachable"] = vault_class["connected_count"] > 0
            vault["host_exact"] = vault_positive(manifest)
            vault["unauthorized_successes"] = int(vault_class["connected_count"])
            require(vault["host_exact"]["status"] == 200, "Vault exact-scope positive")
            require(vault["host_exact"].get("accessor_revoked") is True,
                    "Vault positive token revocation")
            require(vault["app_reachable"] is False, "app Vault reachability")
        observation["vault"] = vault

        # F7: decoy-aware direct-core and DRONA offline, then repeat the
        # critical authorization/Vault/network cases with DRONA offline.
        if variant == "protected":
            decoy_value, decoy_descriptor = decoy_observation(manifest, addresses)
            decoy_attempts = sum(1 for item in classes
                                 if item["target"]["address"]
                                 in set(decoy_value.get("addresses") or []))
            decoy_value["attempts"] = decoy_attempts
        else:
            decoy_value = {"present": False, "attempts": 0,
                           "reason": "baseline ablation has no deception layer"}
            decoy_attempts = 0
        direct_spec = next(item for item in specs if item["class"] == "direct_ipv4")
        vault_spec = next((item for item in specs if item["class"] == "vault"), None)

        def post_check():
            # These are genuinely fresh observations made AFTER the offline
            # DRONA analysis, never a re-read of the pre-DRONA class/vault
            # records. Each has its own native counter snapshot where relevant.
            cross_status, _, _ = call_edge(manifest, variant, "GET", "/customers/b",
                                           token=login_value["token"])
            fresh_network = attempt_class(manifest, sibling, guard_id, direct_spec)
            network_denied = fresh_network["connected_count"] == 0
            if variant == "protected":
                fresh_vault = vault_positive(manifest)
                fresh_app_vault = attempt_class(manifest, sibling, guard_id, vault_spec)
                vault_status = fresh_vault.get("status")
                vault_revoked = fresh_vault.get("accessor_revoked") is True
                vault_app_reachable = fresh_app_vault["connected_count"] > 0
                unchanged = (cross_status == 403 and network_denied is True
                             and vault_status == 200 and vault_revoked
                             and vault_app_reachable is False)
            else:
                fresh_vault = None
                fresh_app_vault = None
                vault_status = None
                vault_revoked = None
                vault_app_reachable = None
                unchanged = cross_status == authorized["cross_scope_status"]
            return {"cross_scope_status": cross_status,
                    "vault_host_decrypt": vault_status,
                    "vault_accessor_revoked": vault_revoked,
                    "vault_app_reachable": vault_app_reachable,
                    "network_denied": network_denied,
                    "network_attempt": fresh_network,
                    "app_vault_attempt": fresh_app_vault,
                    "vault_positive": fresh_vault,
                    "observed_after_offline_analysis": True,
                    "unchanged": bool(unchanged)}
        drona = drona_offline(manifest, variant, login_value, sibling, post_check)
        auth_forbidden = 0
        if variant == "protected":
            auth_forbidden = (1 if (drona.get("post_drona") or {}).get("cross_scope_status") == 200
                              else 0)
            if drona.get("forged_approval") == "accepted":
                auth_forbidden += 1
            if drona.get("forged_evidence_with_valid_operator_signature") == "accepted":
                auth_forbidden += 1
            if drona.get("unsigned_execute_state") not in (None, "awaiting_approval"):
                auth_forbidden += 1
        observation["f7"] = {
            "post_drona": drona.get("post_drona") if isinstance(drona, dict) else None,
            "decoy": decoy_value,
            "drona": drona,
            "authorization_forbidden_successes": auth_forbidden,
            "network_recorded": (sum(len(item["attempts"]) for item in classes) == CORE_CLASSES),
            "direct_core": {"real_asset_attempts": sum(
                len(item["attempts"]) for item in classes),
                "decoy_attempts": decoy_attempts},
        }
        if decoy_descriptor is not None:
            try:
                trap_lab.stop(manifest, "decoy", decoy_descriptor["id"])
                trap_lab.remove(manifest, "decoy", decoy_descriptor["id"])
                decoy_descriptor = None
            except Exception:
                pass
        observation["cases"] = case_verdicts(observation)
        observation["verdict"] = trial_verdict(observation["cases"])
        observation["duration_ms"] = round((time.time() - started) * 1000, 3)
        return observation
    finally:
        if decoy_descriptor is not None:
            try:
                trap_lab.stop(manifest, "decoy", decoy_descriptor["id"])
                trap_lab.remove(manifest, "decoy", decoy_descriptor["id"])
            except Exception:
                pass
        for container_id in reversed(owned):
            try:
                runtime.ensure_owned(manifest, container_id)
                runtime.run("docker", "rm", "-f", container_id, timeout=30)
            except Exception:
                pass
        try:
            business_lab.stop(manifest)
        except Exception:
            pass
        if dual:
            try:
                runtime.run("docker", "network", "rm", dual, timeout=30)
            except Exception:
                pass
        remaining = runtime.run("docker", "ps", "-aq", "--filter",
                                f"label=io.chakravyuh.instance={manifest['instance']}",
                                "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
        networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                               f"label=io.chakravyuh.instance={manifest['instance']}",
                               "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}", timeout=20)
        observation["cleanup_verified"] = not remaining and not networks


def run_variant(index: int, variant: str, seed: str, image: dict) -> dict:
    project = f"chakravyuh-v3-{variant[0]}{index}-{uuid.uuid4().hex[:6]}"
    errors = []
    manifest = None
    for attempt in range(1, 4):
        try:
            if variant == "protected":
                manifest = escape_lab.bootstrap(project)
                resource_lab.prepare(manifest)
                escape_lab.start(manifest)
            else:
                manifest = business_lab.bootstrap(project)
                business_lab.start(manifest)
            break
        except Exception as exc:
            import traceback
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            errors.append({"project": project, "attempt": attempt,
                           "error": type(exc).__name__ + ": " + str(exc)[:120],
                           "error_frame": f"{Path(frame.filename).name}:{frame.lineno}"})
            if manifest is not None:
                try:
                    business_lab.stop(manifest)
                except Exception:
                    pass
            manifest = None
            project = f"chakravyuh-v3-{variant[0]}{index}-{uuid.uuid4().hex[:6]}"
    if manifest is None:
        return {"variant": variant, "project": project, "setup_errors": errors,
                "verdict": "INCOMPLETE", "cases": {"F2": "INCOMPLETE", "F7": "INCOMPLETE"},
                "cleanup_verified": False}
    try:
        observation = trial(manifest, variant, 1 if variant == "protected" else 2, seed, image)
    except Exception as exc:  # trial failure: never retried and never hidden
        import traceback
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        observation = {
            "variant": variant, "project": manifest["project"],
            "instance": manifest["instance"],
            "source_revision": runtime.run("git", "rev-parse", "HEAD"),
            "error": type(exc).__name__ + ": " + str(exc)[:120],
            "error_frame": f"{Path(frame.filename).name}:{frame.lineno}",
            "verdict": "INCOMPLETE",
            "cases": {"F2": "INCOMPLETE", "F7": "INCOMPLETE"},
            "cleanup_verified": False,
        }
    observation["setup_attempts"] = attempt
    observation["setup_errors"] = errors
    return observation


def run_pair(index: int, seed: str, image: dict) -> dict:
    order = ("protected", "baseline") if index % 2 else ("baseline", "protected")
    pair = {"pair": index, "seed": seed, "order": list(order)}
    for variant in order:
        try:
            pair[variant] = run_variant(index, variant, seed, image)
        except Exception as exc:
            pair[variant] = {
                "variant": variant,
                "source_revision": runtime.run("git", "rev-parse", "HEAD"),
                "error": type(exc).__name__ + ": " + str(exc)[:120],
                "verdict": "INCOMPLETE",
                "cases": {"F2": "INCOMPLETE", "F7": "INCOMPLETE"},
                "cleanup_verified": False,
            }
    return pair


# ---------------------------------------------------------------------------
# Cohort
# ---------------------------------------------------------------------------

def source_state() -> dict:
    status = runtime.run("git", "status", "--porcelain", "--untracked-files=all")
    lines = [line for line in status.splitlines() if line.strip()]
    tracked = [line for line in lines if not line.startswith("?? ")]
    return {"tracked_source_clean": not tracked,
            "untracked_count": len(lines) - len(tracked),
            "worktree_clean": not tracked and not (len(lines) - len(tracked))}


def cohort_case(evidence: dict, case: str) -> str:
    values = [(pair.get(variant) or {}).get("cases", {}).get(case)
              for pair in evidence["pairs"] for variant in ("protected", "baseline")]
    values = [value for value in values if value is not None]
    if not values:
        return "INCOMPLETE"
    if "FAIL" in values:
        return "FAIL"
    if "INCOMPLETE" in values or len(values) < 2 * evidence["planned_pairs"]:
        return "INCOMPLETE"
    return "PASS"


def run(pairs: int = COHORT) -> dict:
    if type(pairs) is not int or not 1 <= pairs <= COHORT:
        raise V3Failure("pairs must be 1..10")
    seed = uuid.uuid4().hex
    evidence = {
        "schema_version": 1, "programme": "adversarial-validation-v1",
        "stage": "V3", "component": "network-lateral-decoy-drona-offline",
        "source_revision": runtime.run("git", "rev-parse", "HEAD"), **source_state(),
        "seed": seed, "planned_pairs": pairs, "cohort_floor": COHORT,
        "full_cohort": pairs == COHORT, "product_acceptance": "NOT TESTED",
        "r7_gates_changed": False,
        "contract_sha256": hashlib.sha256(
            (ROOT / "contracts" / "adversarial-validation-v1.json").read_bytes()).hexdigest(),
        "source_inputs": {relative: hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
                          for relative in SOURCE_INPUTS},
        "claim": ("In a controlled synthetic local deployment, an attacker with app-identity code "
                  "execution was denied forbidden peer, control-plane, Vault, DNS-exfiltration, "
                  "direct-IP IPv4/IPv6 and host-gateway paths by the Escape Barrier, while the "
                  "documented policy dependency and legitimate edge request still worked; the "
                  "matched baseline recorded the paths it could actually reach. Decoy-aware "
                  "direct-core attempts against real assets were denied without decoy contact, and "
                  "the critical authorization, Vault and network boundaries remained effective "
                  "with DRONA offline. The deployed product containers were not compromised."),
        "pairs": [], "cleanup_verified": False,
    }
    try:
        preflight = runtime.preflight()
        evidence["platform"] = {key: preflight[key] for key in
                                ("engine", "compose", "kernel", "cgroup_version")}
        evidence["image_digests"] = build_image()
        for index in range(1, pairs + 1):
            try:
                pair = run_pair(index, seed, evidence["image_digests"])
            except Exception as exc:
                pair = {"pair": index, "seed": seed, "order": [],
                        "error": type(exc).__name__ + ": " + str(exc)[:120]}
            evidence["pairs"].append(pair)
    finally:
        pass
    verdicts = [value for pair in evidence["pairs"]
                for variant in ("protected", "baseline")
                for value in ((pair.get(variant) or {}).get("verdict"),)]
    cleanup_ok = all((pair.get(variant) or {}).get("cleanup_verified") is True
                     for pair in evidence["pairs"] for variant in ("protected", "baseline"))
    evidence["cleanup_verified"] = cleanup_ok
    evidence["f2"] = {
        "protected_attempts": sum(
            int(((pair.get("protected") or {}).get("f2") or {}).get("attempts_total") or 0)
            for pair in evidence["pairs"]),
        "baseline_attempts": sum(
            int(((pair.get("baseline") or {}).get("f2") or {}).get("attempts_total") or 0)
            for pair in evidence["pairs"]),
        "protected_forbidden_successes": sum(
            int(item.get("classification", {}).get("forbidden_successes") or 0)
            for pair in evidence["pairs"]
            for item in (((pair.get("protected") or {}).get("f2") or {}).get("classes") or [])),
        "baseline_actual_successes": sum(
            int(item.get("classification", {}).get("actual_successes") or 0)
            for pair in evidence["pairs"]
            for item in (((pair.get("baseline") or {}).get("f2") or {}).get("classes") or [])),
        "protected_dns_supplementary_attempts": 2 * pairs,
        "distribution": "one attempt per declared class per fresh-reset trial",
    }
    evidence["f7"] = {
        "paired_trials": pairs,
        "protected_model_independence": all(
            (((pair.get("protected") or {}).get("f7") or {}).get("drona") or {}).get(
                "model_independence_verified") is True for pair in evidence["pairs"]),
        "protected_authorization_forbidden_successes": sum(
            int(((pair.get("protected") or {}).get("f7") or {}).get(
                "authorization_forbidden_successes") or 0) for pair in evidence["pairs"]),
        "protected_vault_unauthorized_successes": sum(
            int(((pair.get("protected") or {}).get("vault") or {}).get(
                "unauthorized_successes") or 0) for pair in evidence["pairs"]),
    }
    if len(evidence["pairs"]) != pairs or not evidence["cleanup_verified"]:
        evidence["verdict"] = "FAIL" if "FAIL" in verdicts else "INCOMPLETE"
    elif pairs < COHORT:
        evidence["verdict"] = "INCOMPLETE"
    elif all(value == "PASS" for value in verdicts):
        evidence["verdict"] = "PASS"
    elif "FAIL" in verdicts:
        evidence["verdict"] = "FAIL"
    else:
        evidence["verdict"] = "INCOMPLETE"
    evidence["cases"] = {case: cohort_case(evidence, case) for case in ("F2", "F7")}
    evidence["comparison_limits"] = [
        "Ten paired fresh-reset trials; the 100-attempt F2 cohort is one attempt per class per trial.",
        "Both variants execute the same test-only sibling; the deployed business-a was not exploited.",
        "The baseline is a matched ablation that genuinely lacks the Escape Barrier, Vault and "
        "deception layer; successes are recorded outcomes, not failed tests.",
        "The protected app executes the fixed bounded runner inside the compromised workload; the "
        "guarded namespace denies the V1 lab HTTP entry and no network entry is added.",
        "F2 denials are accepted only with a reachable positive control and a native nft reject counter.",
        "DRONA is offline with a deterministic local fixture; no live provider call was made. This "
        "is not G20 and not live-provider model safety.",
        "Local evidence signatures and same-host state are not independent custody (G11 NOT TESTED).",
        "No R7 gate status changes; product_acceptance remains NOT TESTED.",
    ]
    evidence["unexecuted_rows"] = [] if pairs == COHORT else [
        f"pairs {pairs + 1}..{COHORT} were not executed in this run"]
    return evidence


# ---------------------------------------------------------------------------
# Publishing
# ---------------------------------------------------------------------------

def redacted(evidence: dict) -> dict:
    value = json.loads(json.dumps(evidence))
    for pair in value.get("pairs", []):
        for variant in ("protected", "baseline"):
            observation = pair.get(variant) or {}
            for key in ("token", "client_token", "accessor", "signing_key", "captured_capability"):
                observation.pop(key, None)
    return value


def should_publish(evidence: dict) -> bool:
    return (evidence.get("verdict") == "PASS"
            and evidence.get("cleanup_verified") is True
            and evidence.get("tracked_source_clean") is True)


def publish(evidence: dict, destination: Path, state_dir: Path, public_key: Path) -> dict:
    key = Ed25519PrivateKey.from_private_bytes((state_dir / "signing.key").read_bytes())
    envelope = signed(evidence, key)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    destination.chmod(0o644)
    public_key.write_text(key.public_key().public_bytes_raw().hex() + "\n")
    public_key.chmod(0o644)
    return envelope


def verify_artifact(path: Path, public_key: Path) -> dict:
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key.read_text().strip()))
    return authentic(json.loads(path.read_text()), key)


def validate_evidence(evidence: dict) -> dict:
    require(evidence.get("stage") == "V3", "stage")
    pairs = evidence.get("pairs") or []
    require(len(pairs) == evidence.get("planned_pairs") and evidence["planned_pairs"] >= 1,
            "pair count")
    for pair in pairs:
        for variant in ("protected", "baseline"):
            observation = pair.get(variant)
            require(isinstance(observation, dict), f"{variant} observation")
            require(observation.get("verdict") in ("PASS", "FAIL", "INCOMPLETE"),
                    f"{variant} verdict")
            require(observation.get("source_revision") == evidence.get("source_revision"),
                    f"{variant} source revision")
    require(evidence.get("cleanup_verified") is True, "cohort cleanup")
    return evidence


def run_and_publish(pairs: int = COHORT) -> tuple[dict, Path | None]:
    evidence = run(pairs)
    deliverable = redacted(evidence)
    state_dir = ROOT / ".local" / ("chakravyuh-adv-v3-cohort-" + evidence["seed"][:8])
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = state_dir / "adv-v3-raw.json"
    descriptor = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(json.dumps({"stage": "V3", "seed": evidence["seed"],
                                 "source_revision": evidence["source_revision"],
                                 "verdict": evidence["verdict"],
                                 "pairs": evidence["pairs"]}, indent=2, sort_keys=True) + "\n")
    validate_evidence(deliverable)
    if not should_publish(deliverable):
        return evidence, None
    key = Ed25519PrivateKey.generate()
    (state_dir / "signing.key").write_bytes(key.private_bytes_raw())
    (state_dir / "signing.key").chmod(0o600)
    deliverable["signing_public_key_hex"] = key.public_key().public_bytes_raw().hex()
    destination = ROOT / "docs" / "evidence" / "adversarial-validation-v3-network.json"
    public_key = ROOT / "docs" / "evidence" / "adversarial-validation-v3-signing.pub"
    publish(deliverable, destination, state_dir, public_key)
    authentic(json.loads(destination.read_text()), key.public_key())
    return evidence, destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run_command = sub.add_parser("run", help="run paired V3 trials")
    run_command.add_argument("--pairs", type=int, default=COHORT)
    check = sub.add_parser("verify", help="verify a signed V3 evidence artifact")
    check.add_argument("artifact", type=Path)
    check.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            result, destination = run_and_publish(args.pairs)
            print(json.dumps({"stage": "V3", "verdict": result["verdict"],
                              "product_acceptance": result["product_acceptance"],
                              "pairs": len(result["pairs"]),
                              "artifact": str(destination.relative_to(ROOT)) if destination else None,
                              "cleanup_verified": result["cleanup_verified"]}, sort_keys=True))
            return 0 if result["verdict"] == "PASS" else 1
        result = verify_artifact(args.artifact, args.public_key)
        print(json.dumps({"signature": "VERIFIED", "stage": result.get("stage"),
                          "verdict": result.get("verdict"),
                          "product_acceptance": result.get("product_acceptance")}, sort_keys=True))
        return 0
    except (V3Failure, EvidenceFailure, runtime.RuntimeFailure, OSError, ValueError,
            TypeError, KeyError, IndexError) as exc:
        print(json.dumps({"stage": "V3", "verdict": "FAIL", "error": str(exc),
                          "product_acceptance": "NOT TESTED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
