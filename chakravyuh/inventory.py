"""Owner-bound system inventory, independent of incident grants.

The local operator process supplies sources and read grants. Source bindings
and their health do not participate in native authorization or broker dispatch.
"""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import sqlite3
import time
from typing import Callable

from chakravyuh.adapters import registry
from chakravyuh.adapters.android_file_report import FileVerifier
from chakravyuh.agent_inventory import read_task_configuration
from chakravyuh.decision_log import RouterFailure
from chakravyuh.evidence import digest
from chakravyuh.incident_report import ReportDenied
from chakravyuh.ontology import (
    SOURCE_LIMIT, Snapshot, agent_snapshot, android_file_snapshot, configured_agent_snapshot, docker_snapshot,
)


MAX_SYSTEMS = 64
READ_SECONDS = 1.75


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("inventory deadline")
    return seconds


@dataclass(frozen=True)
class RelationshipScope:
    identity: tuple[str, str]
    objects: frozenset[str]


@dataclass(frozen=True)
class System:
    owner: str
    id: str
    label: str
    kind: str
    mode: str
    binding: Callable[[float], str]
    relationships: Callable[[float], Snapshot] | None = None

    @property
    def identity(self):
        return self.owner, self.id

    def describe(self, deadline):
        try:
            binding = self.binding(deadline)
            if not registry.identifier(binding, 64):
                raise ValueError("inventory source binding")
        except (OSError, RouterFailure, ReportDenied, ValueError, sqlite3.Error):
            binding = None
        remaining(deadline)
        if binding is None:
            enrollment = "unknown"
        elif self.mode == "historical":
            enrollment = "historical"
        else:
            enrollment = "registered"
        return {
            "owner_id": self.owner,
            "system_id": self.id,
            "label": self.label,
            "kind": self.kind,
            "enrollment": enrollment,
            "binding_sha256": binding,
            "protection": "unknown",
        }


def registered_docker(control, system_id, label):
    """Read the original authority index and verify its active revision on use."""
    if not isinstance(control, registry.Registry):
        raise TypeError("Docker registry required")
    owner = hashlib.sha256(control.owner_public.public_bytes_raw()).hexdigest()

    def enrollment(deadline):
        return registry.read_current(control.path, control.owner_public,
                                        system_id, verify=control.verify,
                                        timeout=remaining(deadline))

    def binding(deadline):
        return digest(enrollment(deadline))

    def relationships(deadline):
        return docker_snapshot((owner, system_id), enrollment(deadline), "configured")

    return System(owner, system_id, label, "docker", "registered", binding, relationships)


def registered_agent(path, *, owner_public, deployment, pin, label):
    """Project the locally activated task configuration before any incident."""
    if not registry.identifier(deployment) or not registry.identifier(pin, 64):
        raise ValueError("agent inventory configuration")
    owner = hashlib.sha256(owner_public.public_bytes_raw()).hexdigest()
    identity = owner, deployment
    path = Path(path).absolute()

    def configuration(deadline):
        remaining(deadline)
        value = read_task_configuration(path, owner_public, deployment, pin)
        remaining(deadline)
        return value

    def binding(deadline):
        configuration(deadline)
        return pin

    def relationships(deadline):
        return configured_agent_snapshot(identity, configuration(deadline), pin)

    return System(owner, deployment, label, "agent", "registered", binding, relationships)


def historical(report, *, kind):
    """Describe the verified snapshot selected by local startup."""
    owner = hashlib.sha256(report.system_owner).hexdigest()
    verified = report()
    binding = digest(verified)
    identity = owner, report.system_id
    if kind == "agent":
        def relationships(_):
            return agent_snapshot(identity, report, verified)
    elif kind == "docker":
        enrollment = max(report.registrations.values(), key=lambda item: item["value"]["revision"])

        def relationships(_):
            return docker_snapshot(identity, enrollment, "historical")
    else:
        raise ValueError("unsupported historical projection kind")
    return System(owner, report.system_id, report.system_label, kind, "historical",
                  lambda _: binding, relationships)


def historical_android_file(verifier, document, pins):
    """Read the scoped historical file envelope and immutable source tails."""
    if (not isinstance(verifier, FileVerifier) or verifier.value["mode"] != "HISTORICAL_REPLAY"
            or set(pins) != {"registration_sha256", "tails"}
            or pins["registration_sha256"] != digest(verifier.envelope)):
        raise ReportDenied("historical Android file registration required")
    verifier.verify_download(document, pins["tails"])
    owner = hashlib.sha256(verifier.owner.public_bytes_raw()).hexdigest()
    identity = owner, verifier.system_id
    binding = digest(document)
    resource = verifier.binding["resource_id"]
    registration = digest(verifier.value["file_registration"])

    def relationships(_):
        return android_file_snapshot(identity, resource, registration, binding)

    return System(owner, verifier.system_id, verifier.system_label, "android", "historical",
                  lambda _: binding, relationships)


class Inventory:
    def __init__(self, systems=()):
        self._systems = {}
        for system in systems:
            if (len(self._systems) >= MAX_SYSTEMS or not isinstance(system, System)
                    or not registry.identifier(system.owner, 64)
                    or not registry.identifier(system.id)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}", system.label)
                    or system.kind not in {"docker", "agent", "android"}
                    or system.mode not in {"registered", "historical"}
                    or (system.kind == "android" and system.mode != "historical")
                    or not callable(system.binding)
                    or (system.relationships is not None and not callable(system.relationships))
                    or system.identity in self._systems):
                raise ValueError("invalid inventory source")
            self._systems[system.identity] = system

    def permits(self, grants):
        return isinstance(grants, frozenset) and grants <= self._systems.keys()

    def permits_relationship_scopes(self, grants, scopes):
        if not isinstance(scopes, tuple) or len(scopes) > MAX_SYSTEMS:
            return False
        seen = set()
        for scope in scopes:
            if (not isinstance(scope, RelationshipScope) or not isinstance(scope.identity, tuple)
                    or len(scope.identity) != 2 or not registry.identifier(scope.identity[0], 64)
                    or not registry.identifier(scope.identity[1]) or scope.identity not in grants
                    or scope.identity in seen or not isinstance(scope.objects, frozenset)
                    or len(scope.objects) > SOURCE_LIMIT
                    or any(not registry.identifier(item, 64) for item in scope.objects)):
                return False
            seen.add(scope.identity)
        return not scopes or seen == grants

    def describe(self, grants, *, include_bindings=True):
        if not self.permits(grants):
            raise ValueError("invalid inventory grant")
        deadline = time.monotonic() + READ_SECONDS
        systems = [self._systems[identity].describe(deadline) for identity in sorted(grants)]
        if not include_bindings:
            for system in systems:
                system['binding_sha256'] = None
        return {
            "schema": "system-inventory-v1",
            "systems": systems,
        }

    def relationship_view(self, grants, identity, start=None, *, visible=None):
        if not self.permits(grants) or identity not in grants:
            raise PermissionError("inventory system denied")
        deadline = time.monotonic() + READ_SECONDS
        loader = self._systems[identity].relationships
        if loader is None:
            raise LookupError("relationship source unavailable")
        try:
            snapshot = loader(deadline)
        except (OSError, RouterFailure, ReportDenied, ValueError, sqlite3.Error) as error:
            raise TimeoutError("relationship source unavailable") from error
        if snapshot.identity != identity:
            raise TimeoutError("relationship source scope differs")
        return snapshot.export(start=start, deadline=deadline, visible=visible)

    def require_current_registration(self, identity, deadline):
        source = self._systems[identity]
        registration = source.describe(deadline)
        if registration["enrollment"] != "registered":
            raise TimeoutError("active feed registration unavailable")
        return registration["binding_sha256"]
