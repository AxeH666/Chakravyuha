"""Bounded relationships within one authorized incident and one pinned revision."""

import hashlib
import json
from collections import defaultdict

from chakravyuh import runtime
from chakravyuh.demo_proof import require, verify_live_progress, verify_run
from chakravyuh.evidence import digest

TRUST_PINS = (
    "db6c8b874e4cea913d6d6b3b0b842f3148e5ca9c58433fdb65608962c8ed3fb2",
    "8983796c21ad82b9dc62bb93b5e0bfb0d17bb7a8e00d2ef188923e782da4e41d",
)
PHONE_PIN = "eaffb4cd3211bf0292b5526c0c7a2e90c0e8807d70b2caa3ecc43ef4976a7f3f"
EVIDENCE = runtime.ROOT / "docs/evidence"


def retained_cycle(number):
    require(number in (1, 2), "unknown retained cycle")
    stem = EVIDENCE / "task-worker" / f"cycle-{number}-trust.json"
    trust = json.loads(stem.read_bytes())
    require(digest(trust) == TRUST_PINS[number - 1], "owner trust pin differs")
    report = json.loads(stem.with_name(f"cycle-{number}-report.json").read_bytes())
    return report, trust


class Relationships:
    """Local node names are meaningful only inside this object's scope."""

    def __init__(self, owner, system, incident, revision, mode):
        self.scope = dict(owner=owner, system=system, incident=incident, revision=revision, mode=mode)
        self.facts = []
        self.timeline = []
        self.receipts = {}
        self._neighbors = defaultdict(list)
        self._permissions = defaultdict(list)
        self._requests = {}

    def add(self, subject, relation, target, provenance, reference, validity="recorded snapshot"):
        require(
            reference in self.receipts and provenance in {"configured", "observed", "potential"},
            "unsourced relationship",
        )
        fact = dict(
            subject=subject,
            relation=relation,
            target=target,
            provenance=provenance,
            reference=reference,
            validity=validity,
        )
        self.facts.append(fact)
        self._neighbors[subject].append(fact)
        self._neighbors[target].append(fact)
        if relation == "may read":
            self._permissions[subject].append(fact)

    def query(self, kind, key):
        if kind == "neighbors":
            rows = self._neighbors.get(key, [])
        elif kind == "permissions":
            rows = self._permissions.get(key, [])
        elif kind == "request":
            ref = self._requests.get(key)
            rows = [self.receipts[ref]] if ref in self.receipts else []
        else:
            raise ValueError("unsupported relationship query")
        return dict(scope=self.scope, status="available" if rows else "unknown", rows=rows)

    def snapshot(self):
        return dict(scope=self.scope, facts=self.facts, timeline=self.timeline, receipts=self.receipts)


def from_worker(report, trust, *, observed_slots=None):
    # Reject incomplete or inconsistent signed inputs before publishing any observed link.
    manifest, rows = (
        verify_run(report, trust)
        if observed_slots is None
        else verify_live_progress(report, trust, observed_slots)
    )
    rev = digest(manifest)
    graph = Relationships(
        trust["owner"], "Protected read API", manifest["stream"], rev, "Signed native capture"
    )
    graph.receipts[rev] = dict(
        source="Signed run manifest",
        revision=rev,
        stream=manifest["stream"],
        source_commit=manifest["source"],
        policies=manifest["policies"],
    )
    graph.add("Protected read API", "enforced by", "Task and service policy", "configured", rev)
    for actor, task in manifest["tasks"].items():
        valid = f"This execution until {task['expires_ns']} ns UTC"
        worker = "Worker A" if actor == "service-a" else "Worker B"
        graph.add(worker, "authenticated as", actor, "configured", rev, valid)
        graph.add(actor, "assigned task", task["task"], "configured", rev, valid)
        graph.add(task["task"], "may read", task["resource"], "configured", rev, valid)
        graph.add(task["task"], "uses tool", "Protected read API", "configured", rev, valid)
    for row, item in zip(rows, report["observations"]):
        ref = row["correlation"]
        record = dict(
            row,
            source="Worker signature, native API audit and signed wire observation",
            dispatch=digest(item["dispatch"]),
            observer_receipt=digest(item["observation"]),
            policy_revision=rev,
            protected_bytes_in_denial=item["observation"]["value"]["protected_bytes_in_denial"],
            stimulus=item["dispatch"]["value"]["note"],
        )
        graph.receipts[ref] = record
        graph._requests[ref] = ref
        graph.timeline.append(record)
        graph.add(
            row["task"],
            "read" if row["status"] == 200 else "denied read",
            row["resource"],
            "observed",
            ref,
            f"Request {ref}",
        )
    return graph


def from_software(capture):
    # SystemCapture verified the signed streams, owner registration and independent pins.
    view = capture.view()["adapter"]
    reg = view["registration"]
    ref = reg["registration_sha256"]
    graph = Relationships(
        capture.system_owner.hex(), capture.system_label, capture.id, ref, "Signed historical replay"
    )
    graph.receipts[ref] = dict(
        source="Owner-signed registration", revision=reg["revision"], registration_sha256=ref
    )
    for row in view["components"]:
        component = row["component_id"]
        graph.add(capture.system_label, "contains", component, "configured", ref)
        if (
            row["evidence_id"]
            and row["historical_state"] != "unknown"
            and not row["uncertainty"].startswith("contradictory")
        ):
            sample = row["evidence_id"]
            graph.receipts[sample] = dict(
                source="Signed native sample",
                at_ns=row["recorded_ns"],
                native_id=row["native_id"],
                state=row["historical_state"],
            )
            graph.add(component, "sampled as", row["historical_state"], "observed", sample)
    for link in reg["relationships"]:
        graph.add(link["subject"], link["relation"], link["object"], "configured", ref)
        if link["relation"] == "depends_on":
            graph.add(
                link["subject"],
                "could be affected by loss of",
                link["object"],
                "potential",
                ref,
                "Inference from configured dependency only",
            )
    return graph


def phone_history():
    raw = (EVIDENCE / "android-live-file-baseline.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PHONE_PIN, "phone record differs from retained pin")
    receipt = json.loads(raw)
    graph = Relationships(
        "Owner-witnessed OPPO lab record",
        "Physical OPPO",
        PHONE_PIN[:32],
        receipt["registered"]["registration_sha256"],
        "Historical phone observation",
    )
    graph.receipts[PHONE_PIN] = dict(
        source="Retained physical receipt including owner screen observation",
        tested_commit=receipt["tested_commit"],
        apk=receipt["apk_version"],
        sha256=PHONE_PIN,
        preactivation_timeouts=receipt["waiting_polls"]["count"],
    )
    graph.add("OPPO installation", "served resource", "Private synthetic file", "observed", PHONE_PIN)
    for index, row in enumerate(receipt["main_laptop_file_reads"], 1):
        ref = f"{PHONE_PIN}/laptop/{index}"
        graph.receipts[ref] = dict(source="Laptop native readback", **row)
        graph._requests[ref] = ref
        graph.add("Main laptop", "read", "Private synthetic file", "observed", ref)
    for pair in receipt["iphone_pairs"]:
        ref = f"{PHONE_PIN}/iphone/{pair['pair']}"
        graph.receipts[ref] = dict(source="Owner's iPhone screen", phone_attribution="anonymous", **pair)
        graph._requests[ref] = ref
        graph.add("Anonymous iPhone request", "denied read", "Private synthetic file", "observed", ref)
    return graph
