"""Read projections from already verified, single-system source material."""

from collections import defaultdict
from dataclasses import dataclass, replace
import time

from chakravyuh.agent_authority import AUDIENCE
from chakravyuh.evidence import digest


RESULT_LIMIT = 64
VISIT_LIMIT = 256
SOURCE_LIMIT = 2048

ENDPOINTS = {
    "part_of": {("workload", "system"), ("network", "system"), ("resource", "system"),
                ("task", "agent"), ("agent", "system"), ("tool", "system"), ("device", "system")},
    "depends_on": {("workload", "workload"), ("workload", "network"), ("workload", "resource")},
    "attached_to": {("workload", "network"), ("workload", "resource")},
    "authorized_for": {("task", "resource")},
    "delegated_to": {("task", "task")},
    "invokes_tool": {("task", "tool")},
    "observed_using": {("task", "resource")},
    "denied_read": {("task", "resource")},
}


@dataclass(frozen=True)
class Fact:
    subject: str
    predicate: str
    object: str
    provenance: str
    evidence: str | None
    observed_ns: int | None = None
    valid_from_ns: int | None = None
    valid_until_ns: int | None = None
    operation: str | None = None

    def export(self):
        return {
            "subject": self.subject,
            "predicate": self.predicate,
            "object": self.object,
            "provenance": self.provenance,
            "evidence_sha256": self.evidence,
            "observed_ns": self.observed_ns,
            "valid_from_ns": self.valid_from_ns,
            "valid_until_ns": self.valid_until_ns,
            "operation": self.operation,
        }


class Snapshot:
    def __init__(self, identity, source, observation):
        self.identity = identity
        self.source = source
        self.observation = observation
        self.nodes = {}
        self.facts = set()
        self.unsupported = 0
        self.system = self.node("system", identity[1])

    def node(self, kind, native_reference, *, revision=None):
        logical = digest([*self.identity, kind, native_reference])
        value = {"id": logical, "kind": kind}
        if revision is not None:
            value["instance"] = digest([logical, revision])
        previous = self.nodes.get(logical)
        if previous is not None and previous != value:
            raise ValueError("contradictory object binding")
        self.nodes[logical] = value
        if len(self.nodes) > SOURCE_LIMIT:
            raise ValueError("relationship source capacity")
        return logical

    def relate(self, subject, predicate, target, evidence, *, provenance="configured",
               observed_ns=None, valid_from_ns=None, valid_until_ns=None, operation=None):
        types = self.nodes[subject]["kind"], self.nodes[target]["kind"]
        if types not in ENDPOINTS.get(predicate, ()):
            raise ValueError("unsupported relationship endpoints")
        self.facts.add(Fact(subject, predicate, target, provenance, evidence,
                            observed_ns, valid_from_ns, valid_until_ns, operation))
        if len(self.facts) > SOURCE_LIMIT:
            raise ValueError("relationship source capacity")

    def export(self, *, start=None, deadline, visible=None, minimize=False):
        allowed = self.nodes.keys() if visible is None else visible | {self.system}
        if start is not None and (start not in allowed or start not in self.nodes):
            raise LookupError("object unavailable")
        facts = (fact for fact in self.facts if fact.subject in allowed and fact.object in allowed)
        include_evidence = visible is None and not minimize
        if not include_evidence:
            facts = {replace(fact, evidence=None) for fact in facts}
        facts = sorted(facts, key=lambda fact: (
            fact.subject, fact.predicate, fact.object, fact.provenance, fact.evidence or "",
            fact.observed_ns or 0, fact.valid_from_ns or 0, fact.valid_until_ns or 0,
            fact.operation or ""))
        if start is None:
            candidates, truncated = facts, False
        else:
            adjacency = defaultdict(list)
            for fact in facts:
                adjacency[fact.subject].append(fact)
            frontier = [start]
            visited = {start}
            candidates = []
            visits = 0
            truncated = False
            for _ in range(3):
                next_frontier = []
                for subject in frontier:
                    for fact in adjacency[subject]:
                        visits += 1
                        if visits > VISIT_LIMIT:
                            truncated = True
                            break
                        if fact.object not in visited:
                            next_frontier.append(fact.object)
                            visited.add(fact.object)
                        candidates.append(fact)
                    if truncated:
                        break
                if truncated or not next_frontier:
                    break
                frontier = next_frontier
            else:
                truncated = any(adjacency.get(subject) for subject in frontier)
        references = {start or self.system}
        selected = []
        for fact in candidates:
            updated = references | {fact.subject, fact.object}
            if len(updated) + len(selected) + 1 > RESULT_LIMIT:
                truncated = True
                break
            references = updated
            selected.append(fact)
        if time.monotonic() >= deadline:
            raise TimeoutError("relationship query deadline")
        nodes = [self.nodes[ref] for ref in sorted(references)]
        if not include_evidence:
            nodes = [{"id": node["id"], "kind": node["kind"]} for node in nodes]
        return {
            "schema": "system-relationships-v1",
            "owner_id": self.identity[0],
            "system_id": self.identity[1],
            "observation": self.observation,
            "source_sha256": self.source if include_evidence else None,
            "nodes": nodes,
            "relationships": [fact.export() for fact in selected],
            "truncated": truncated,
            "depth_limit": 3,
            "unsupported_relationships": self.unsupported if include_evidence else None,
            "current_authority": "unknown",
        }


def docker_snapshot(identity, envelope, observation):
    value = envelope["value"]
    binding = digest(envelope)
    snapshot = Snapshot(identity, binding, observation)
    nodes = {}
    for item in value["components"]:
        kind = {"workload": "workload", "storage": "resource", "network": "network"}[item["kind"]]
        node = nodes[item["id"]] = snapshot.node(kind, item["id"], revision=item["binding_sha256"])
        snapshot.relate(node, "part_of", snapshot.system, binding)
    for item in value["relationships"]:
        subject, target = nodes[item["subject"]], nodes[item["object"]]
        types = snapshot.nodes[subject]["kind"], snapshot.nodes[target]["kind"]
        if types in ENDPOINTS[item["relation"]]:
            snapshot.relate(subject, item["relation"], target, binding)
        else:
            snapshot.unsupported += 1
    return snapshot


def android_file_snapshot(identity, resource_id, registration_digest, report_digest):
    snapshot = Snapshot(identity, report_digest, "historical")
    device = snapshot.node("device", "enrolled-installation", revision=registration_digest)
    resource = snapshot.node("resource", resource_id, revision=registration_digest)
    snapshot.relate(device, "part_of", snapshot.system, registration_digest)
    snapshot.relate(resource, "part_of", snapshot.system, registration_digest)
    return snapshot


def configured_roots(snapshot, value, reference, *, current=False):
    revision = digest(value)
    for grant in value["roots"].values():
        agent = snapshot.node("agent", grant["key"])
        binding = digest(grant) if current else revision
        task = snapshot.node("task", (binding, grant["agent"], grant["task"], grant["execution"]))
        target = snapshot.node("resource", grant["resource"])
        validity = {"valid_from_ns": grant["issued_ns"], "valid_until_ns": grant["expires_ns"]}
        snapshot.relate(agent, "part_of", snapshot.system, reference)
        snapshot.relate(task, "part_of", agent, reference, **validity)
        snapshot.relate(task, "authorized_for", target, reference, operation="read", **validity)


def configured_agent_snapshot(identity, configuration, pin, *, workload=None):
    snapshot = Snapshot(identity, pin, "configured")
    tool = snapshot.node("tool", AUDIENCE)
    snapshot.relate(tool, "part_of", snapshot.system, pin)
    configured_roots(snapshot, configuration, pin, current=True)
    if workload is not None:
        component, reference = workload
        node = snapshot.node("workload", component["id"], revision=component["binding_sha256"])
        snapshot.relate(node, "part_of", snapshot.system, reference)
    return snapshot


def agent_snapshot(identity, reporter, report):
    value = report["value"]["agent"]
    snapshot = Snapshot(identity, digest(report), "historical")
    verifier = reporter.verifier
    tool = snapshot.node("tool", AUDIENCE, revision=verifier.policy_revision)
    snapshot.relate(tool, "part_of", snapshot.system, snapshot.source)
    for envelope in verifier.registrations.values():
        configured_roots(snapshot, envelope["value"], digest(envelope))
    # AgentVerifier has already joined each native decision to an independently
    # signed wire observation and checked the grant against the recorded revision.
    events = {digest(entry): entry["value"]["decision"] for entry in
              report["value"]["common"]["value"]["artifacts"]["agent_native"]["entries"]}
    delegations = {(envelope["value"]["root"], digest(envelope["value"]["child"])): reference
                   for reference, envelope in verifier.delegations.items()}
    for row in value["requests"]:
        allowed = row["status"] == 200 and row["policy_decision"] == "allowed"
        denied = row["status"] == 403 and row["policy_decision"] == "denied" and row["protected_bytes"] == 0
        if row["native_attribution"] != "VERIFIED_NATIVE" or not (allowed or denied):
            continue
        native_reference = row["native_receipt_sha256"]
        event = events[native_reference]
        if event["action"] != "read":
            continue
        revision = row["task_revision"]
        if row["delegated"]:
            grant_pin = event["context"]["binding"]
            grant = verifier.grants[grant_pin]
            registration = verifier.registrations[revision]["value"]
            root = registration["roots"][row["root_task"]]
            receipt = delegations.get((digest(root), grant_pin))
            if receipt is None or registration["agents"].get(grant["agent"]) != grant["key"]:
                snapshot.unsupported += 1
                continue
            parent = snapshot.node("task", (revision, root["agent"], root["task"], root["execution"]))
            task = snapshot.node("task", (revision, grant["agent"], grant["task"], grant["execution"], grant_pin))
            actor = snapshot.node("agent", grant["key"])
            resource = snapshot.node("resource", grant["resource"])
            validity = {"valid_from_ns": grant["issued_ns"], "valid_until_ns": grant["expires_ns"]}
            snapshot.relate(actor, "part_of", snapshot.system, receipt)
            snapshot.relate(task, "part_of", actor, receipt, **validity)
            snapshot.relate(parent, "delegated_to", task, receipt, **validity)
            snapshot.relate(task, "authorized_for", resource, receipt, operation="read", **validity)
        else:
            task = snapshot.node("task", (revision, row["agent"], row["task"], row["execution"]))
        target = snapshot.node("resource", row["resource"])
        if allowed:
            snapshot.relate(task, "invokes_tool", tool, native_reference,
                            provenance="observed", observed_ns=row["observed_ns"])
        snapshot.relate(task, "observed_using" if allowed else "denied_read", target, row["wire_receipt_sha256"],
                        provenance="observed", observed_ns=row["observed_ns"], operation="read")
    return snapshot
