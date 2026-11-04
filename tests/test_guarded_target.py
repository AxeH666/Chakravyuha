"""Hermetic checks for the guarded-workload containment adapter.

Native same-workload acceptance is established by
``chakravyuh.exhibition_containment``; these tests only pin the refusal and
dispatch logic so a caller cannot substitute another container.
"""
import contextlib
import unittest
from unittest.mock import patch

from chakravyuh import guarded_target
from chakravyuh.guarded_target import GuardedTargetRefused, GuardedWorkloadSupervisor

MANIFEST = {"project": "chakravyuh-exh-test", "instance": "a" * 32,
            "uid": 1000, "gid": 1000, "escape_enabled": True}
CONTAINER = "c" * 64
GUARD = "b" * 64
IMAGE = "sha256:" + "d" * 64
GUARD_IMAGE = "sha256:" + "e" * 64
RUNTIME = "1" * 64
GUARD_RUNTIME = "2" * 64
NAMESPACE = "net:[4026532000]"


def record(**changes):
    value = {"schema": "guarded-workload-v1", "family": "f" * 32,
             "project": MANIFEST["project"], "instance": MANIFEST["instance"],
             "service": "business-a", "generation": 1, "container_id": CONTAINER,
             "image_id": IMAGE, "runtime_sha256": RUNTIME, "guard_id": GUARD,
             "guard_image_id": GUARD_IMAGE, "guard_runtime_sha256": GUARD_RUNTIME,
             "namespace": NAMESPACE, "restart_policy": "no", "registered_ns": 1}
    value.update(changes)
    return value


def guard_info(**changes):
    value = {"Id": GUARD, "Image": GUARD_IMAGE, "Config": {}, "HostConfig": {}, "Mounts": []}
    value.update(changes)
    return value


def workload_info(**changes):
    value = {"Id": CONTAINER, "Image": IMAGE,
             "Config": {"Labels": {"io.chakravyuh.owner": "local-poc",
                                   "io.chakravyuh.instance": MANIFEST["instance"],
                                   "com.docker.compose.project": MANIFEST["project"],
                                   "com.docker.compose.service": "business-a"},
                        "User": "1000:1000"},
             "HostConfig": {"NetworkMode": "container:" + GUARD,
                            "RestartPolicy": {"Name": "no"}, "CapAdd": None,
                            "CapDrop": ["ALL"]},
             "State": {"Running": True, "Pid": 123, "Status": "running"}, "Mounts": []}
    value.update(changes)
    return value


def live(info=None, guard=None, namespace=NAMESPACE, digest=RUNTIME, binding=None):
    """Patch the native observation helpers used by register/validate/verify."""
    return [
        patch.object(guarded_target.runtime, "load_manifest", return_value=MANIFEST),
        patch.object(guarded_target.escape_lab, "guard", return_value=guard or guard_info()),
        patch.object(guarded_target.runtime, "ensure_owned", return_value=info or workload_info()),
        patch.object(guarded_target.escape_lab, "namespace", return_value=namespace),
        patch.object(guarded_target.escape_lab, "workload_digest", return_value=digest),
        patch.object(guarded_target.trap_lab, "runtime_digest", return_value=GUARD_RUNTIME),
        patch.object(guarded_target.escape_lab, "workload_binding", return_value=binding),
    ]


class Base(unittest.TestCase):
    def stack(self, patches):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for item in patches:
            stack.enter_context(item)
        return stack


class RecordTests(Base):
    def test_valid_record_and_disallowed_service(self):
        guarded_target.validate_record(record(), ("business-a",))
        for change in ({"schema": "x"}, {"family": "nope"}, {"container_id": "x" * 64},
                       {"restart_policy": "always"}, {"service": "business-b"}):
            with self.assertRaises(GuardedTargetRefused):
                guarded_target.validate_record(record(**change), ("business-a",))
        with self.assertRaises(GuardedTargetRefused):
            guarded_target.validate_record(record(), ())

    def test_register_reads_live_identity_and_refuses_unguarded_workload(self):
        binding = {"container_id": CONTAINER, "image_id": IMAGE,
                   "runtime_sha256": RUNTIME, "running": True}
        self.stack(live(binding=binding) + [
            patch.object(guarded_target.escape_lab, "require", return_value={})])
        value = guarded_target.register(MANIFEST, "f" * 32)
        self.assertEqual(value["container_id"], CONTAINER)
        self.assertEqual(value["guard_id"], GUARD)
        self.assertEqual(value["namespace"], NAMESPACE)

    def test_register_refuses_unguarded_network(self):
        escaped = workload_info(HostConfig={"NetworkMode": "bridge",
                                            "RestartPolicy": {"Name": "no"},
                                            "CapAdd": None, "CapDrop": ["ALL"]})
        binding = {"container_id": CONTAINER, "image_id": IMAGE,
                   "runtime_sha256": RUNTIME, "running": True}
        self.stack(live(info=escaped, binding=binding) + [
            patch.object(guarded_target.escape_lab, "require", return_value={})])
        with self.assertRaises(GuardedTargetRefused):
            guarded_target.register(MANIFEST, "f" * 32)

    def test_register_refuses_capabilities_and_wrong_user(self):
        binding = {"container_id": CONTAINER, "image_id": IMAGE,
                   "runtime_sha256": RUNTIME, "running": True}

        def attempt(info):
            stack = contextlib.ExitStack()
            self.addCleanup(stack.close)
            for item in live(info=info, binding=binding) + [
                    patch.object(guarded_target.escape_lab, "require", return_value={})]:
                stack.enter_context(item)
            return guarded_target.register(MANIFEST, "f" * 32)

        attempt(workload_info())
        extra = workload_info(HostConfig={"NetworkMode": "container:" + GUARD,
                                         "RestartPolicy": {"Name": "no"},
                                         "CapAdd": ["SYS_ADMIN"], "CapDrop": ["ALL"]})
        kept = workload_info(HostConfig={"NetworkMode": "container:" + GUARD,
                                        "RestartPolicy": {"Name": "no"},
                                        "CapAdd": None, "CapDrop": []})
        root = workload_info(Config={"Labels": {"io.chakravyuh.owner": "local-poc",
                                               "io.chakravyuh.instance": MANIFEST["instance"],
                                               "com.docker.compose.project": MANIFEST["project"],
                                               "com.docker.compose.service": "business-a"},
                                    "User": "0:0"})
        for info in (extra, kept, root):
            with self.assertRaises(GuardedTargetRefused):
                attempt(info)

    def test_register_rejects_bad_scope(self):
        self.stack(live())
        for family, generation in (("nope", 1), ("f" * 32, 0), ("f" * 32, 513), ("f" * 31, 1)):
            with self.assertRaises(GuardedTargetRefused):
                guarded_target.register(MANIFEST, family, generation=generation)


class SupervisorTests(Base):
    def supervisor(self, value=None, **kwargs):
        self.stack(live(**kwargs))
        return GuardedWorkloadSupervisor(MANIFEST, {"f" * 32: value or record()})

    def test_unknown_or_mismatched_target_is_refused_without_effect(self):
        supervisor = self.supervisor()
        for payload in ({"family": "0" * 32, "instance": CONTAINER, "action": "stop_instance"},
                        {"family": "f" * 32, "instance": "0" * 64, "action": "stop_instance"},
                        {"family": "f" * 32, "instance": CONTAINER, "action": "revoke_family"}):
            with patch.object(guarded_target.escape_lab, "apply") as apply:
                with self.assertRaises(GuardedTargetRefused):
                    supervisor.execute(payload)
                apply.assert_not_called()
        with self.assertRaises(GuardedTargetRefused):
            GuardedWorkloadSupervisor(MANIFEST, {"f" * 32: record(service="business-b")})

    def test_validate_requires_live_guarded_running_identity(self):
        supervisor = self.supervisor()
        payload = {"family": "f" * 32, "instance": CONTAINER, "action": "stop_instance"}
        with patch.object(guarded_target.escape_lab, "require", return_value={}):
            supervisor.validate(payload)
            stopped = workload_info(State={"Running": False, "Pid": 0, "Status": "exited"})
            with patch.object(guarded_target.runtime, "ensure_owned", return_value=stopped):
                with self.assertRaises(GuardedTargetRefused):
                    supervisor.validate(payload)
            with patch.object(guarded_target.escape_lab, "workload_digest", return_value="9" * 64):
                with self.assertRaises(GuardedTargetRefused):
                    supervisor.validate(payload)

    def test_execute_uses_exact_registered_identity_only(self):
        supervisor = self.supervisor()
        payload = {"family": "f" * 32, "instance": CONTAINER, "action": "stop_instance"}
        receipt = {"outcome": "NAMESPACE_FENCED",
                   "receipt": {"value": {"binding": {"teardown": "workload-stopped"},
                                         "correlation": "0" * 32}}}
        stopped = workload_info(State={"Running": False, "Pid": 0, "Status": "exited"})
        with patch.object(guarded_target.escape_lab, "apply", return_value=receipt) as apply, \
                patch.object(guarded_target.runtime, "ensure_owned", return_value=stopped):
            result = supervisor.execute(payload)
        apply.assert_called_once_with(MANIFEST, "business-a", "quarantine", GUARD,
                                      expected_workload_id=CONTAINER)
        self.assertEqual(result["teardown"], "workload-stopped")

    def test_execute_stops_the_exact_workload_when_quarantine_left_it_running(self):
        supervisor = self.supervisor()
        payload = {"family": "f" * 32, "instance": CONTAINER, "action": "stop_instance"}
        receipt = {"outcome": "NAMESPACE_FENCED",
                   "receipt": {"value": {"binding": {"teardown": "kernel-destroy"},
                                         "correlation": "0" * 32}}}
        stopped = workload_info(State={"Running": False, "Pid": 0, "Status": "exited"})
        with patch.object(guarded_target.escape_lab, "apply", return_value=receipt), \
                patch.object(guarded_target.runtime, "ensure_owned",
                             side_effect=[workload_info(), stopped]), \
                patch.object(guarded_target.runtime, "run") as run:
            result = supervisor.execute(payload)
        run.assert_called_once_with("docker", "stop", "--time", "1", CONTAINER, timeout=10)
        self.assertEqual(result["stopped_container"], CONTAINER)

    def test_verify_requires_native_stopped_state_and_signed_quarantine(self):
        supervisor = self.supervisor()
        payload = {"family": "f" * 32, "instance": CONTAINER, "action": "stop_instance"}
        stopped = workload_info(State={"Running": False, "Pid": 0, "Status": "exited"})
        signed = {"sequence": 3, "native_sha256": "3" * 64,
                  "teardown": "workload-stopped", "stop_authorized": True}
        with patch.object(guarded_target.runtime, "ensure_owned", return_value=stopped), \
                patch.object(guarded_target, "_quarantine_record", return_value=signed), \
                patch.object(guarded_target.escape_lab, "snapshot", return_value={}), \
                patch.object(guarded_target.escape_policy, "digest", return_value="3" * 64):
            result = supervisor.verify(payload)
        self.assertTrue(result["runtime_stopped"])
        self.assertTrue(result["guard_quarantined"])
        self.assertTrue(result["same_workload"])
        self.assertEqual(result["registered_container_id"], CONTAINER)
        with patch.object(guarded_target.runtime, "ensure_owned", return_value=workload_info()), \
                patch.object(guarded_target, "_quarantine_record", return_value=signed), \
                patch.object(guarded_target.escape_lab, "snapshot", return_value={}), \
                patch.object(guarded_target.escape_policy, "digest", return_value="3" * 64):
            self.assertFalse(supervisor.verify(payload)["runtime_stopped"])
        with patch.object(guarded_target.runtime, "ensure_owned", return_value=stopped), \
                patch.object(guarded_target, "_quarantine_record", return_value=None):
            result = supervisor.verify(payload)
        self.assertTrue(result["runtime_stopped"])
        self.assertFalse(result["guard_quarantined"])
        with patch.object(guarded_target.runtime, "ensure_owned",
                          return_value=workload_info(Id="9" * 64)):
            with self.assertRaises(GuardedTargetRefused):
                supervisor.verify(payload)


if __name__ == "__main__":
    unittest.main()
