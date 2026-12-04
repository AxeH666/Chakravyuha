"""Owner-bound system inventory, independent of incident grants.

The local operator process supplies sources and read grants. Source bindings
and their health do not participate in native authorization or broker dispatch.
"""
from dataclasses import dataclass
import hashlib
import re
import sqlite3
import time
from typing import Callable

from chakravyuh.adapters import registry
from chakravyuh.decision_log import RouterFailure
from chakravyuh.evidence import digest
from chakravyuh.incident_report import ReportDenied


MAX_SYSTEMS = 64
READ_SECONDS = 1.75


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("inventory deadline")
    return seconds


@dataclass(frozen=True)
class System:
    owner: str
    id: str
    label: str
    kind: str
    mode: str
    binding: Callable[[float], str]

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

    def binding(deadline):
        envelope = registry.read_current(control.path, control.owner_public,
                                        system_id, verify=control.verify,
                                        timeout=remaining(deadline))
        return digest(envelope)

    return System(owner, system_id, label, "docker", "registered", binding)


def historical(report, *, kind):
    """Describe the verified snapshot selected by local startup."""
    owner = hashlib.sha256(report.system_owner).hexdigest()
    binding = digest(report())
    return System(owner, report.system_id, report.system_label, kind, "historical",
                  lambda _: binding)


class Inventory:
    def __init__(self, systems=()):
        self._systems = {}
        for system in systems:
            if (len(self._systems) >= MAX_SYSTEMS or not isinstance(system, System)
                    or not registry.identifier(system.owner, 64)
                    or not registry.identifier(system.id)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}", system.label)
                    or system.kind not in {"docker", "agent"}
                    or system.mode not in {"registered", "historical"}
                    or not callable(system.binding)
                    or system.identity in self._systems):
                raise ValueError("invalid inventory source")
            self._systems[system.identity] = system

    def permits(self, grants):
        return isinstance(grants, frozenset) and grants <= self._systems.keys()

    def describe(self, grants):
        if not self.permits(grants):
            raise ValueError("invalid inventory grant")
        deadline = time.monotonic() + READ_SECONDS
        return {
            "schema": "system-inventory-v1",
            "systems": [self._systems[identity].describe(deadline) for identity in sorted(grants)],
        }
