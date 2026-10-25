"""Deterministic, signed historical incident exports; never a live success claim.

Sources are owner-selected redacted signed streams. Export verification needs
separately pinned keys and tails, not keys supplied by the downloaded document.
No client can upload an artifact, choose a filesystem path or set an outcome.
"""
from dataclasses import dataclass
import hashlib
import html
import re

from cryptography.exceptions import InvalidSignature
from chakravyuh.evidence import canonical

DOMAIN = b"CHAKRAVYUH-INCIDENT-REPORT-v1\0"
OBSERVATION_DOMAIN = b"CHAKRAVYUH-INCIDENT-OBSERVATION-v1\0"
CATEGORIES = {"request", "vault", "network", "session", "runtime", "rotation", "drona"}


class ReportDenied(ValueError): pass


def digest(value): return hashlib.sha256(canonical(value)).hexdigest()


def verify_stream(entries, key, domain, tail):
    if not isinstance(entries, list) or not 0 <= len(entries) <= 16384:
        raise ReportDenied("stream bound")
    previous = "0" * 64
    for number, envelope in enumerate(entries, 1):
        if set(envelope) != {"value", "signature"} or len(canonical(envelope)) > 32768:
            raise ReportDenied("source envelope bound")
        value = envelope["value"]
        key.verify(bytes.fromhex(envelope["signature"]), domain + canonical(value))
        if value.get("ordinal", value.get("sequence")) != number or value.get("previous") != previous:
            raise ReportDenied("source chain mismatch")
        previous = digest(envelope)
    if tail != {"count": len(entries), "head": previous}: raise ReportDenied("source tail mismatch")
    return entries


@dataclass(frozen=True)
class Source:
    key: object
    domain: bytes
    category: str
    # Producer-specific validation/redaction gate is owner code, never HTTP input.
    validate: object


def observation(value, key):
    """Trusted independent observer only; not an HTTP ingest endpoint.

    Bytes are measured by the native request observer, not inferred from a deny
    status or claimed by DRONA. Exact response bodies are deliberately excluded.
    """
    validate_observation(value)
    return {"value": value, "signature": key.sign(OBSERVATION_DOMAIN + canonical(value)).hex()}


def validate_observation(value):
    fields = {"sequence", "previous", "recorded_ns", "correlation", "status", "in_scope_bytes", "out_of_scope_bytes", "classification"}
    if set(value) != fields or value["classification"] not in {"real_test", "synthetic", "no_record", "unknown"}:
        raise ReportDenied("observation schema")
    for field in ("sequence", "recorded_ns", "in_scope_bytes", "out_of_scope_bytes"):
        if type(value[field]) is not int or not 0 <= value[field] < 2**63: raise ReportDenied("observation number")
    if type(value["status"]) is not int or not 100 <= value["status"] <= 599: raise ReportDenied("observation status")
    if not re.fullmatch('[a-f0-9]{32}', value["correlation"]): raise ReportDenied("observation correlation")
    if value["classification"] == "no_record" and (value["in_scope_bytes"] or value["out_of_scope_bytes"]):
        raise ReportDenied("contradictory exposure")
    return True


def build(incident_id, snapshots, sources, key):
    """Snapshot loaders and their redaction validators are trusted owner inputs."""
    if not re.fullmatch('[a-f0-9]{32}', incident_id): raise ReportDenied("incident identity")
    if set(snapshots) - set(sources) or len(snapshots) > 16: raise ReportDenied("source registry")
    artifacts, coverage, timeline = {}, set(), []
    observer_seen = False
    exposure = {"status": "UNKNOWN", "in_scope_bytes": None, "out_of_scope_bytes": None}
    for name in sorted(snapshots):
        source = sources[name]; snapshot = snapshots[name]
        if source.category not in CATEGORIES: raise ReportDenied("source category")
        entries = verify_stream(snapshot["entries"], source.key, source.domain, snapshot["tail"])
        for entry in entries:
            if source.validate(entry["value"]) is not True: raise ReportDenied("source redaction/schema gate")
        artifacts[name] = {"entries": entries, "tail": snapshot["tail"], "category": source.category}
        if entries: coverage.add(source.category)
        from chakravyuh.evidence import DOMAIN as EVIDENCE_DOMAIN
        if source.domain == EVIDENCE_DOMAIN:
            kinds = {e["value"].get("kind") for e in entries}
            coverage.update(category for kind, category in (("vault_operation","vault"),("credential_use","session"),
                ("network_deny","network"),("runtime_observation","runtime")) if kind in kinds)
        for entry in entries:
            value = entry["value"]; event = value.get("decision", value)
            timeline.append({"source": name, "sequence": value.get("ordinal", value.get("sequence")),
                "recorded_ns": event.get("recorded_ns", value.get("received_ns")), "digest": digest(entry)})
        if source.domain == OBSERVATION_DOMAIN:
            # One separately pinned observation stream per incident avoids
            # double-counting the same request under multiple source aliases.
            if observer_seen: raise ReportDenied("duplicate exposure observer")
            observer_seen = True
            known = bool(entries) and all(e["value"]["classification"] != "unknown" for e in entries)
            exposure = {"status": "OBSERVED" if known else "UNKNOWN",
                "in_scope_bytes": sum(e["value"]["in_scope_bytes"] for e in entries) if known else None,
                "out_of_scope_bytes": sum(e["value"]["out_of_scope_bytes"] for e in entries) if known else None}
    value = {"schema": "incident-report-v1", "incident_id": incident_id,
        "observation": "historical snapshot; not current runtime state", "product_acceptance": "INCOMPLETE",
        "coverage": {name: "OBSERVED" if name in coverage else "UNKNOWN" for name in sorted(CATEGORIES)},
        "exposure": exposure, "timeline": timeline, "artifacts": artifacts}
    if len(canonical(value)) > 8 * 1024 * 1024: raise ReportDenied("export bound")
    return {"value": value, "signature": key.sign(DOMAIN + canonical(value)).hex()}


def verify(report, report_key, sources, pinned_tails):
    """Recompute every derived field without using report-provided trust anchors."""
    try:
        if set(report) != {"value", "signature"}: raise ReportDenied("report schema")
        value = report["value"]
        report_key.verify(bytes.fromhex(report["signature"]), DOMAIN + canonical(value))
        artifacts = value["artifacts"]
        if set(artifacts) != set(pinned_tails): raise ReportDenied("missing source")
        snapshots = {}
        for name, artifact in artifacts.items():
            if artifact["tail"] != pinned_tails[name]: raise ReportDenied("rollback or missing tail")
            snapshots[name] = {"entries": artifact["entries"], "tail": artifact["tail"]}
        class NoSignature:
            def sign(self, _): return b""
        expected = build(value["incident_id"], snapshots, sources, NoSignature())["value"]
        if value != expected: raise ReportDenied("contradictory derived fields")
        return {"integrity": "VERIFIED", "observation": "historical", "coverage": value["coverage"], "exposure": value["exposure"]}
    except (InvalidSignature, KeyError, TypeError, ValueError, RecursionError) as error:
        raise ReportDenied("incident export unverified") from error


def html_report(report):
    # JSON appears only as escaped text, never executable script or raw HTML.
    return ("<!doctype html><html lang=en><meta charset=utf-8><title>CHAKRAVYUH incident</title>"
        "<h1>Historical incident evidence</h1><p>Missing evidence is UNKNOWN. Product acceptance is incomplete.</p><pre>"
        + html.escape(canonical(report).decode(), quote=True) + "</pre></html>").encode()
