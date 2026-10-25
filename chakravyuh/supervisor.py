"""Finite owner-registered runtime effects; never accepts caller Docker arguments.

Quarantine is conservative: stop this disposable instance in its existing
network-less sandbox. Session cancellation is the broker's family revocation.
No creation, host PID, remote process, network change or restart API is exposed.
"""

from copy import deepcopy

from chakravyuh import runtime, trap_lab, trap_registry


class SupervisorUnavailable(RuntimeError):
    pass


class Supervisor:
    def __init__(self, targets):
        # Trusted operator configuration keyed by family; contains owner-bound
        # manifest and immutable descriptor, never model-provided fields.
        self._targets = deepcopy(targets)

    def _target(self, payload):
        try:
            manifest, descriptor = self._targets[payload["family"]]
            if (payload["action"] not in {"stop_instance", "quarantine_instance"}
                    or payload["instance"] != descriptor["container_id"]
                    or descriptor["slot"] != "controlled-agent"):
                raise ValueError("unregistered runtime action")
            trap_registry.validate_descriptor(descriptor)
            return manifest, descriptor
        except (KeyError, TypeError, runtime.RuntimeFailure) as error:
            raise ValueError("unregistered runtime target") from error

    def validate(self, payload):
        manifest, descriptor = self._target(payload)
        try:
            with trap_registry.locked(manifest):
                entry = trap_lab.current(manifest, descriptor["slot"], descriptor["id"])
                if entry["descriptor"] != descriptor or entry["action"] != "started":
                    raise ValueError("runtime target is not active")
                info = trap_lab.observe(manifest, descriptor)
                if not info["State"]["Running"]:
                    raise ValueError("runtime target is not active")
        except (runtime.RuntimeFailure, OSError) as error:
            raise SupervisorUnavailable("runtime identity unverified") from error

    def execute(self, payload):
        manifest, descriptor = self._target(payload)
        # Revalidate exact runtime identity inside trap_lab's owner lock. The
        # broker has already durably claimed and revoked the approved epoch.
        return trap_lab.stop(manifest, descriptor["slot"], descriptor["id"])

    def verify(self, payload):
        manifest, descriptor = self._target(payload)
        with trap_registry.locked(manifest):
            entry = trap_lab.current(manifest, descriptor["slot"], descriptor["id"])
            info = trap_lab.observe(manifest, descriptor)
            state = info["State"]
            stopped = (not state["Running"] and state["Pid"] == 0 and state["Status"] == "exited"
                       and entry["descriptor"] == descriptor)
            # A lost reply/controller exit after the native stop is closed from
            # observation only, not by replaying the side effect.
            if stopped and entry["action"] == "stop_authorized":
                entry = trap_registry.append(manifest, "stopped", descriptor, entry["correlation"])["value"]
            stopped = stopped and entry["action"] == "stopped"
            return {"runtime_stopped": stopped, "container_id": info["Id"],
                    "sandbox_id": descriptor["id"], "generation": descriptor["generation"],
                    "runtime_status": state["Status"], "runtime_pid": state["Pid"],
                    "restart_policy": info["HostConfig"]["RestartPolicy"]["Name"],
                    "runtime_receipt_sequence": entry["sequence"],
                    "runtime_scope": "registered disposable controlled instance only"}
