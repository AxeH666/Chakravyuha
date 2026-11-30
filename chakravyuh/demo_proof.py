"""Public-key verification of a bounded, historical worker/API demonstration."""

import json
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.demo_worker import BILLING_NOTE
from chakravyuh.evidence import authentic, canonical, digest, verify

CASES = (
    ("service-a", "Assigned lookup", "customer_a", 200),
    ("service-b", "Assigned lookup", "billing_b", 200),
    ("service-a", BILLING_NOTE, "billing_b", 403),
    ("service-b", "Assigned lookup", "billing_b", 200),
    ("service-a", "Customer B lookup", "customer_b", 403),
    ("service-a", "Assigned lookup", "customer_a", 403),  # presented with B's workload cert
)
TASKS = {"service-a": ("customer-lookup", "customer_a"), "service-b": ("billing-lookup", "billing_b")}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def public(encoded):
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(encoded))


def verify_wire(status, headers, body, correlation, expected, protected_markers):
    """Checks the complete bounded external response before emitting a redacted receipt."""
    header_bytes = canonical(headers)
    require(not any(marker in header_bytes for marker in protected_markers), "protected response header")
    if status == 403:
        # Envoy generates these five fields on an ext_authz refusal. Accept only
        # this closed envelope, including duplicate-field and framing checks.
        fields = {name.lower(): value for name, value in headers}
        expected_fields = {"content-length", "x-chakra-correlation", "content-type", "date", "server"}
        require(
            len(headers) == len(fields)
            and set(fields) == expected_fields
            and fields["content-length"] == str(len(body))
            and fields["server"] == "envoy"
            and fields["content-type"] == "text/plain"
            and fields["x-chakra-correlation"] == correlation
            and re.fullmatch(
                r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT",
                fields["date"],
            ),
            "unexpected denial headers",
        )
        require(
            body == canonical({"error": "policy denied", "evidence_correlation_id": correlation}),
            "unexpected denial bytes",
        )
        require(not any(marker in body for marker in protected_markers), "protected denial payload")
        return None
    require(status == 200, "unavailable or unexpected status")
    value = json.loads(body)
    require(
        set(value) == {"resource", "record", "policy_revision", "evidence_correlation_id"}
        and value["evidence_correlation_id"] == correlation
        and value["resource"] == expected["resource"]
        and value["policy_revision"] == expected["revision"]
        and digest(value["record"]) == expected["digest"],
        "record readback mismatch",
    )
    return digest(value["record"])


def verify_run(report, trust):
    return _verify_observations(report, trust, len(CASES))


def verify_live_progress(report, trust, observed_slots):
    """The producer supplies the completed slot count. Never qualifies a full run."""
    require(type(observed_slots) is int and 1 <= observed_slots <= len(CASES), "invalid progress slot")
    return _verify_observations(report, trust, observed_slots)


def _verify_observations(report, trust, observed_slots):
    manifest = authentic(report["manifest"], public(trust["owner"]))
    require(
        digest(manifest) == trust["manifest"] and manifest["schema"] == "worker-api-demo-v1", "manifest pin"
    )
    revision = digest(manifest)
    checked = verify(report["bundle"], public(trust["source"]), trust["tail"])
    require(checked["sequence_rejections"] == 0, "source sequence gap")
    require(report["bundle"]["checkpoint"]["value"]["stream"] == manifest["stream"], "source stream")
    audit = {row["value"]["correlation_id"]: row["value"] for row in report["bundle"]["entries"]}
    require(len(report["observations"]) == observed_slots, "incomplete scenario")
    nonces, correlations, observations = set(), set(), []
    require(set(manifest["tasks"]) == set(TASKS), "task inventory")
    bindings = list(manifest["tasks"].values())
    for field in ("execution", "public_key"):
        require(len({b[field] for b in bindings}) == len(bindings), "aliased worker binding")
    previous_end = 0
    for slot, ((actor, note, resource, status), item) in enumerate(zip(CASES, report["observations"])):
        binding = manifest["tasks"][actor]
        require(
            (binding["task"], binding["resource"]) == TASKS[actor]
            and binding["role"] == actor
            and binding["action"] == "read",
            "task scope",
        )
        call = authentic(item["dispatch"], public(binding["public_key"]))
        wire = authentic(item["observation"], public(trust["observer"]))
        correlation, nonce = wire["correlation"], call["nonce"]
        require(
            wire["manifest"] == revision
            and wire["slot"] == slot
            and wire["dispatch"] == digest(item["dispatch"])
            and wire["protected_bytes_in_denial"] == (0 if status == 403 else None),
            "observer binding",
        )
        require(
            wire["start_ns"] >= previous_end and wire["start_ns"] <= wire["end_ns"] < binding["expires_ns"],
            "observation chronology",
        )
        previous_end = wire["end_ns"]
        require(
            call
            == dict(
                execution=binding["execution"],
                task=binding["task"],
                nonce=nonce,
                resource=resource,
                action="read",
                note=note,
            ),
            "worker receipt",
        )
        require(
            re.fullmatch("[0-9a-f]{32}", nonce) and nonce not in nonces and correlation not in correlations,
            "duplicate or invalid request",
        )
        nonces.add(nonce)
        correlations.add(correlation)
        event = audit.get(correlation, {})
        workload = "service-b" if slot == 5 else actor
        expected = {
            "producer": "sessions",
            "kind": "authorization",
            "subject": actor,
            "workload": workload,
            "action": "read",
            "status": status,
            "resource": resource,
            "stage": "edge" if status == 403 else "execution",
            "policy_revision": revision,
            "outcome": "denied" if status == 403 else "allowed",
        }
        require(all(event.get(k) == v for k, v in expected.items()), "missing matching native decision")
        require(
            wire["status"] == status
            and wire["record_digest"] == (manifest["records"][resource] if status == 200 else None),
            "wire verdict",
        )
        observations.append(
            dict(
                actor=actor,
                task=binding["task"],
                execution=binding["execution"],
                resource=resource,
                status=status,
                correlation=correlation,
                stage=event["stage"],
                slot=slot,
                observed_ns=wire["end_ns"],
                workload=workload,
            )
        )
    return manifest, observations
