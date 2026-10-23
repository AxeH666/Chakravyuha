"""Closed projections of matched Vault audit pairs; raw audit text stays private."""

import uuid

from chakravyuh.evidence import EvidenceFailure, sanitize
from chakravyuh.vault import ACTORS, KEYS


def project_pair(request, response, status, sequence):
    """A serialized observer supplies actual HTTP status, absent from Vault audit.

    The caller must isolate the bytes appended by that call and require one pair.
    This is not a general concurrent tailer or permission to trust client claims.
    """
    if (not isinstance(request, dict) or not isinstance(response, dict)
            or request.get("type") != "request" or response.get("type") != "response"
            or type(status) is not int or not 200 <= status <= 599):
        raise EvidenceFailure("invalid Vault audit pair")
    before, after = request.get("request"), response.get("request")
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise EvidenceFailure("missing Vault audit request")
    if (not isinstance(before.get("path"), str) or before.get("path") != after.get("path")
            or before.get("id") != after.get("id") or before.get("operation") != after.get("operation")):
        raise EvidenceFailure("mismatched Vault audit pair")
    try:
        identifier = uuid.UUID(before["id"])
        if str(identifier) != before["id"]:
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise EvidenceFailure("invalid Vault request id") from exc
    payload = response.get("response") or {}
    if not isinstance(payload, dict) or not isinstance(payload.get("data", {}), dict):
        raise EvidenceFailure("invalid Vault audit response")
    # Vault logical errors (for example rejected certificate login) can use
    # response.data.error without a top-level audit error.
    failed = bool(response.get("error") or payload.get("data", {}).get("error"))
    if failed != (status >= 400) or 300 <= status < 400:
        raise EvidenceFailure("contradictory Vault client and audit outcome")
    action, resource = "unsupported", "vault"
    path = before["path"]
    for key in KEYS:
        for verb in ("encrypt", "decrypt"):
            if path == f"transit/{verb}/{key}":
                action, resource = verb, key
        if path == f"transit/keys/{key}/rotate":
            action, resource = "key_rotate", key
    if path == "auth/cert/login": action = "login"
    elif path in ("auth/token/revoke-accessor", "auth/token/revoke-self"): action = "revoke"
    auth = response.get("auth") or payload.get("auth") or {}
    display = auth.get("display_name") if isinstance(auth, dict) else None
    subject = next((actor for actor in ACTORS if display == "cert-" + actor), "probe")
    event = {"kind": "vault_operation", "outcome": "denied" if status == 403 else "failed" if failed else "allowed",
             "resource": resource, "subject": subject, "sequence": sequence, "status": status,
             "latency_us": 0, "timing_status": "not_measured", "correlation_id": identifier.hex, "action": action}
    # Reuse the recorder's closed vocabulary; never forward arbitrary fields.
    sanitize(event)
    return event
