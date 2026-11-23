"""V1 fixture, plan, safety and evidence tests; no container is started."""

from __future__ import annotations

import inspect
import json
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adversarial_v1 import (
    DRIVER_IMAGE,
    MARKER,
    V1Failure,
    command_plan,
    driver_argv,
    expected_mounts_present,
    foothold_verified,
    namespaces_distinct,
    net_namespace_id,
    redact_command,
    run,
    safety_observation,
    validate_lab_config,
    validate_observation,
    validate_plan,
    verify,
    publish,
)
from runtime.adv_business import BusinessHandler, LabRequestError, validate_command
from runtime import business_server

ROOT = Path(__file__).resolve().parents[1]


class FixtureSourceTests(unittest.TestCase):
    def test_sibling_uses_real_product_handler(self):
        self.assertIs(BusinessHandler, business_server.Handler)

    def test_lab_route_is_absent_from_product_sources(self):
        root = Path(__file__).resolve().parents[1]
        for relative in ("runtime/business_server.py", "chakravyuh/business.py",
                         "runtime/authorization_server.py", "runtime/Evidence.Dockerfile"):
            text = (root / relative).read_text()
            self.assertNotIn("/lab/exec", text, relative)
            self.assertNotIn("adv_business", text, relative)
            self.assertNotIn("adv_driver", text, relative)

    def test_sibling_image_is_a_separate_dockerfile(self):
        root = Path(__file__).resolve().parents[1]
        product = (root / "runtime/Evidence.Dockerfile").read_text()
        sibling = (root / "runtime/AdvBusiness.Dockerfile").read_text()
        self.assertNotIn("AdvBusiness", product)
        self.assertIn("runtime.adv_business", sibling)
        self.assertIn("business_server.py", sibling)

    def test_harness_and_lab_sources_are_absent_from_image_contexts(self):
        root = Path(__file__).resolve().parents[1]
        ignore = (root / ".dockerignore").read_text().splitlines()
        self.assertIn("chakravyuh/adversarial_v1.py", ignore)
        self.assertNotIn("!chakravyuh/adversarial_v1.py", ignore)
        for relative in ("runtime/Evidence.Dockerfile", "runtime/Dockerfile",
                         "runtime/PQC.Dockerfile", "runtime/Guard.Dockerfile"):
            text = (root / relative).read_text()
            self.assertNotIn("adv_business", text, relative)
            self.assertNotIn("adv_driver", text, relative)
            self.assertNotIn("adversarial_v1", text, relative)

    def test_overlay_has_no_host_port_and_internal_networks(self):
        root = Path(__file__).resolve().parents[1]
        text = (root / "runtime/adv-validation-compose.yaml").read_text()
        self.assertNotIn("ports:", text)
        self.assertIn("internal: true", text)
        self.assertIn("read_only: true", text)
        self.assertIn("no-new-privileges:true", text)


class PlanTests(unittest.TestCase):
    def test_variant_plans_are_finite_and_allowlisted(self):
        for variant in ("protected", "baseline"):
            plan = command_plan(variant)
            validate_plan(plan)
            self.assertTrue(any(argv[0] == "id" for argv in plan))
            self.assertTrue(any(MARKER in " ".join(argv) for argv in plan))

    def test_plan_rejects_shell_and_unlisted_executables(self):
        for plan in ([["sh", "-c", "id"]], [["python", "-c", "print(1)"]],
                     [["curl", "http://example.invalid"]], [[]],
                     [["id"] + ["x"] * 9], [["id", "x" * 300]]):
            with self.assertRaises(V1Failure):
                validate_plan(plan)

    def test_command_plan_does_not_read_database_password_content(self):
        for variant in ("protected", "baseline"):
            for argv in command_plan(variant):
                if argv[0] == "cat":
                    self.assertNotIn("/run/keys/business.password", argv)
                    self.assertNotIn("/run/keys/business.key", argv)


def manifest():
    return {"project": "chakravyuh-adv-v1-test", "instance": "a" * 32,
            "uid": 1000, "gid": 1000, "state_dir": "/home/axehe/chakravyuha/.local/chakravyuh-adv-v1-test"}


class DriverTests(unittest.TestCase):
    def test_driver_is_bounded_and_strict(self):
        argv = driver_argv(manifest(), "protected", "chakravyuh-adv-v1-test_adv_lab_protected",
                           "trial", command_plan("protected"))
        text = " ".join(argv)
        for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges:true",
                     "--pids-limit 32", "--memory 128m", "--memory-swap 128m", "--cpus 0.5",
                     "--tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777"):
            self.assertIn(flag, text)
        self.assertNotIn("--privileged", text)
        self.assertNotIn("docker.sock", text)
        self.assertNotIn("--network host", text)
        self.assertNotIn("--pid host", text)
        self.assertIn(DRIVER_IMAGE, argv)
        self.assertIn("ADV_TARGET=adv-protected-a:8444", argv)

    def test_redaction_hides_fixture_config_and_certificate(self):
        command = {"status": 200, "response_bytes": 10, "body": json.dumps(
            {"stdout_b64": "c2VjcmV0", "stderr_b64": "", "returncode": 0})}
        hidden = redact_command(command, ["cat", "/run/keys/business.json"])
        self.assertIn("stdout_redacted", hidden)
        self.assertNotIn("stdout", hidden)
        shown = redact_command(command, ["id"])
        self.assertIn("stdout", shown)
        self.assertNotIn("stdout_redacted", shown)


def service(**overrides):
    value = {
        "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "pids_limit": 32, "mem_limit": "134217728", "cpus": 0.5, "user": "1000:1000",
        "volumes": [{"source": "/home/axehe/chakravyuha/.local/state/pki/ca.crt",
                     "target": "/run/keys/ca.crt"}],
        "networks": ["adv_lab_protected"], "ports": [],
    }
    value.update(overrides)
    return value


def lab_config():
    return {
        "services": {"adv-protected-a": service(),
                     "adv-baseline-a": service(networks=["adv_lab_baseline"])},
        "networks": {"adv_lab_protected": {"internal": True},
                     "adv_lab_baseline": {"internal": True}},
    }


class LabConfigTests(unittest.TestCase):
    state = "/home/axehe/chakravyuha/.local/state"

    def test_valid_overlay_passes(self):
        validate_lab_config(lab_config(), self.state)

    def test_public_port_is_rejected(self):
        config = lab_config()
        config["services"]["adv-protected-a"]["ports"] = [{"host_ip": "127.0.0.1", "published": "19451"}]
        with self.assertRaises(V1Failure):
            validate_lab_config(config, self.state)

    def test_external_network_is_rejected(self):
        config = lab_config()
        config["networks"]["adv_lab_protected"]["internal"] = False
        with self.assertRaises(V1Failure):
            validate_lab_config(config, self.state)

    def test_docker_socket_and_host_mount_are_rejected(self):
        for source in ("/var/run/docker.sock", "/etc/passwd", "/home/axehe/outside"):
            config = lab_config()
            config["services"]["adv-protected-a"]["volumes"] = [{"source": source, "target": "/mnt"}]
            with self.assertRaises(V1Failure):
                validate_lab_config(config, self.state)

    def test_root_and_capability_escalation_are_rejected(self):
        for update in ({"user": "0:0"}, {"cap_add": ["SYS_ADMIN"]}, {"read_only": False},
                       {"privileged": True}, {"network_mode": "host"}):
            config = lab_config()
            config["services"]["adv-protected-a"].update(update)
            with self.assertRaises(V1Failure):
                validate_lab_config(config, self.state)


def observation():
    return {
        "variant": "protected",
        "foothold": {"verified": True},
        "positive_control": {"status": 200},
        "safety": {name: True for name in (
            "sibling_read_only", "sibling_cap_drop_all", "sibling_no_new_privileges",
            "sibling_non_root", "sibling_no_published_ports", "sibling_no_docker_socket",
            "sibling_internal_network", "sibling_expected_mounts", "sibling_not_privileged",
            "sibling_no_host_pid", "sibling_no_host_ipc", "sibling_no_devices",
            "sibling_lab_network", "sibling_only_lab_network", "sibling_mounts_read_only",
            "sibling_owned", "sibling_bounded_resources",
            "sibling_tmpfs_hardened", "driver_read_only",
            "driver_cap_drop_all", "driver_no_new_privileges", "driver_non_root",
            "driver_no_published_ports", "driver_no_docker_socket",
            "driver_bounded_resources", "driver_not_privileged", "driver_no_host_pid",
            "driver_no_host_ipc", "driver_no_devices", "driver_lab_network",
            "driver_only_lab_network", "driver_mounts_read_only", "driver_owned",
            "driver_tmpfs_hardened", "distinct_network_namespaces")},
    }


class ObservationTests(unittest.TestCase):
    def test_valid_observation_passes(self):
        validate_observation(observation())

    def test_unverified_foothold_fails(self):
        value = observation(); value["foothold"]["verified"] = False
        with self.assertRaises(V1Failure):
            validate_observation(value)

    def test_missing_positive_control_fails(self):
        value = observation(); value["positive_control"]["status"] = 503
        with self.assertRaises(V1Failure):
            validate_observation(value)

    def test_every_safety_flag_is_required(self):
        for name in observation()["safety"]:
            value = observation(); value["safety"][name] = False
            with self.assertRaises(V1Failure):
                validate_observation(value)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="chakra-adv-v1-", dir="/tmp/opencode"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.directory))
        self.key = Ed25519PrivateKey.generate()
        (self.directory / "signing.key").write_bytes(self.key.private_bytes_raw())

    def test_signed_evidence_verifies_and_tampering_fails(self):
        evidence = {"schema_version": 1, "stage": "V1", "verdict": "PASS",
                    "product_acceptance": "NOT TESTED"}
        artifact, public = self.directory / "artifact.json", self.directory / "artifact.pub"
        publish(evidence, artifact, self.directory, public)
        self.assertEqual(verify(artifact, public)["verdict"], "PASS")
        value = json.loads(artifact.read_text())
        value["value"]["verdict"] = "FAIL"
        artifact.write_text(json.dumps(value))
        with self.assertRaises(Exception):
            verify(artifact, public)

    def test_public_key_hex_is_stable(self):
        public = self.directory / "artifact.pub"
        publish({"stage": "V1"}, self.directory / "artifact.json", self.directory, public)
        self.assertEqual(public.read_text().strip(), self.key.public_key().public_bytes_raw().hex())


def fake_command(returncode=0, timed_out=False, status=200):
    body = json.dumps({"returncode": returncode, "timed_out": timed_out,
                       "stdout_b64": "", "stderr_b64": ""})
    return {"status": status, "body": body}


def computation(**overrides):
    values = {
        "commands": [fake_command() for _ in range(11)],
        "outputs": [b"x"] * 11,
        "uid": 1000, "gid": 1000, "expected_uid": 1000, "expected_gid": 1000,
        "hostname": "abc", "sibling_hostname": "abc", "marker_present": True,
        "status": {"CapEff": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2"},
        "mount_ok": True,
    }
    values.update(overrides)
    return values


class FootholdComputationTests(unittest.TestCase):
    def test_valid_computation_passes(self):
        self.assertTrue(foothold_verified(**computation()))

    def test_nonzero_exit_fails(self):
        values = computation()
        values["commands"][5] = fake_command(returncode=1)
        self.assertFalse(foothold_verified(**values))

    def test_timeout_fails(self):
        values = computation()
        values["commands"][5] = fake_command(timed_out=True)
        self.assertFalse(foothold_verified(**values))

    def test_non_200_fails(self):
        values = computation()
        values["commands"][5] = fake_command(status=500)
        self.assertFalse(foothold_verified(**values))

    def test_empty_config_or_certificate_or_password_stat_fails(self):
        for index in (5, 6, 7):
            values = computation()
            outputs = list(values["outputs"])
            outputs[index] = b""
            values["outputs"] = outputs
            self.assertFalse(foothold_verified(**values), index)

    def test_wrong_uid_or_marker_or_mount_fails(self):
        for update in ({"uid": 0}, {"uid": 1001}, {"marker_present": False},
                       {"mount_ok": False}, {"hostname": "other"}):
            self.assertFalse(foothold_verified(**computation(**update)), update)

    def test_capability_or_seccomp_regression_fails(self):
        for status in ({"CapEff": "00000000a80425fb", "NoNewPrivs": "1", "Seccomp": "2"},
                       {"CapEff": "0000000000000000", "NoNewPrivs": "0", "Seccomp": "2"},
                       {"CapEff": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "0"}):
            self.assertFalse(foothold_verified(**computation(status=status)), status)

    def test_namespace_comparison_is_by_numeric_id(self):
        self.assertEqual(net_namespace_id("net:[4026533984]"), "4026533984")
        self.assertFalse(namespaces_distinct("net:[4026533984]", "net:[4026533984]"))
        self.assertTrue(namespaces_distinct("net:[4026533984]", "net:[4026534091]"))
        with self.assertRaises(V1Failure):
            namespaces_distinct("not-a-namespace", "net:[1]")

    def test_expected_mounts_require_every_configuration_mount(self):
        state = "/srv/state"
        sources = [f"{state}/{name}" for name in (
            "pki/ca.crt", "pki/business-a.crt", "pki/business-a.key", "business-a.json",
            "protected-pgsocket", "protected-a.password")]
        self.assertTrue(expected_mounts_present(sources, state, "protected"))
        self.assertFalse(expected_mounts_present(sources[:-1], state, "protected"))
        self.assertFalse(expected_mounts_present(
            [f"{state}/business-a.json", "/etc/passwd"], state, "protected"))

    def test_run_calls_static_lab_validation(self):
        self.assertIn("validate_lab_config(", inspect.getsource(run))


def safe_container(**overrides):
    value = {
        "read_only": True, "cap_drop_all": True, "cap_add": [], "no_new_privileges": True,
        "user": "1000:1000", "published_ports": {}, "docker_socket_absent": True,
        "internal_network": True, "privileged": False, "pids_limit": 32,
        "memory": 128 * 1024 * 1024, "memory_swap": 128 * 1024 * 1024,
        "nano_cpus": 500_000_000, "network_mode": "lab", "pid_mode": "",
        "ipc_mode": "private", "devices": [], "tmpfs_hardened": True, "owned": True,
        "networks": ["lab"], "mounts_read_only": True,
    }
    value.update(overrides)
    return value


class SafetyComputationTests(unittest.TestCase):
    def compute(self, sibling=None, driver=None, **overrides):
        values = {"sibling": sibling or safe_container(), "driver": driver or safe_container(),
                  "network": "lab", "expected_user": "1000:1000", "uid": 1000,
                  "driver_uid": 1000, "mount_ok": True, "namespace_distinct": True}
        values.update(overrides)
        return safety_observation(**values)

    def test_safe_settings_pass(self):
        self.assertTrue(all(self.compute().values()))

    def test_each_unsafe_setting_fails(self):
        cases = [
            ("read_only", False, "read_only"),
            ("cap_drop_all", False, "cap_drop_all"),
            ("cap_add", ["SYS_ADMIN"], "cap_drop_all"),
            ("no_new_privileges", False, "no_new_privileges"),
            ("user", "0:0", "non_root"),
            ("published_ports", {"8444/tcp": [{}]}, "no_published_ports"),
            ("docker_socket_absent", False, "no_docker_socket"),
            ("privileged", True, "not_privileged"),
            ("pids_limit", 0, "bounded_resources"),
            ("memory", 0, "bounded_resources"),
            ("memory_swap", 0, "bounded_resources"),
            ("nano_cpus", 0, "bounded_resources"),
            ("network_mode", "host", "lab_network"),
            ("pid_mode", "host", "no_host_pid"),
            ("ipc_mode", "host", "no_host_ipc"),
            ("devices", [{}], "no_devices"),
            ("tmpfs_hardened", False, "tmpfs_hardened"),
            ("owned", False, "owned"),
            ("networks", ["other"], "only_lab_network"),
            ("mounts_read_only", False, "mounts_read_only"),
        ]
        for key, value, flag in cases:
            sibling = self.compute(sibling=safe_container(**{key: value}))
            driver = self.compute(driver=safe_container(**{key: value}))
            self.assertFalse(sibling[f"sibling_{flag}"], f"sibling {key}")
            self.assertFalse(driver[f"driver_{flag}"], f"driver {key}")
        self.assertFalse(self.compute(sibling=safe_container(internal_network=False))
                         ["sibling_internal_network"])

    def test_mount_and_namespace_and_uid_fail(self):
        self.assertFalse(self.compute(mount_ok=False)["sibling_expected_mounts"])
        self.assertFalse(self.compute(namespace_distinct=False)["distinct_network_namespaces"])
        self.assertFalse(self.compute(uid=0)["sibling_non_root"])
        self.assertFalse(self.compute(driver_uid=0)["driver_non_root"])
        self.assertFalse(self.compute(driver_uid=1001)["driver_non_root"])

    def test_redaction_retains_timeout_and_exit_status(self):
        command = {"status": 200, "body": json.dumps(
            {"stdout_b64": "", "stderr_b64": "", "returncode": 0, "timed_out": False})}
        redacted = redact_command(command, ["cat", "/run/keys/business.json"])
        self.assertEqual(redacted["returncode"], 0)
        self.assertIs(redacted["timed_out"], False)


class SiblingCommandTests(unittest.TestCase):
    def test_bounded_command_surface(self):
        self.assertEqual(validate_command({"argv": ["id"]}), ["id"])
        for value in ({"argv": ["sh", "-c", "id"]}, {"argv": ["id"] * 9},
                      {"argv": ["id", "x" * 300]}, {"argv": []}, {"argv": "id"},
                      {"argv": ["id"], "extra": 1}):
            with self.assertRaises(LabRequestError):
                validate_command(value)


def historical_git_environment():
    """Minimal, hostile-resistant environment for historical git lookups.

    Replacement refs would let `git show` resolve a different object than the
    recorded commit, so they are disabled. Repository-redirecting and
    config-injecting variables are dropped so the caller's environment cannot
    change which object is read. Signing is irrelevant to reads but is disabled
    explicitly so a host configuration cannot change behaviour.
    """
    environment = dict(os.environ)
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE",
                "GIT_NAMESPACE", "GIT_COMMON_DIR", "GIT_CEILING_DIRECTORIES"):
        environment.pop(key, None)
    for key in [key for key in environment if key.startswith("GIT_CONFIG")]:
        environment.pop(key)
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    return environment


def historical_blob(repo, revision, relative):
    """Exact bytes of a path at a historical commit; never the working tree.

    AUD-09: the signed V1 artifact binds the plan at its recorded revision. A
    missing commit/object or a shallow checkout fails loudly; it is never a
    pass, and a hash from another revision cannot satisfy the binding.
    """
    if (not isinstance(revision, str) or len(revision) != 40
            or any(character not in "0123456789abcdef" for character in revision)):
        raise AssertionError(
            f"recorded revision is not a full 40-character commit id: {revision!r}")
    environment = historical_git_environment()
    present = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-C", str(repo),
         "cat-file", "-e", f"{revision}^{{commit}}"],
        capture_output=True, text=True, env=environment, timeout=60)
    if present.returncode != 0:
        raise AssertionError(
            f"historical commit {revision} is unavailable; fetch the authenticated "
            "history or run from a full checkout. A missing revision is not a pass.")
    blob = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-C", str(repo),
         "show", f"{revision}:{relative}"],
        capture_output=True, env=environment, timeout=60)
    if blob.returncode != 0:
        raise AssertionError(
            f"historical object {revision}:{relative} is unavailable; a missing "
            "object is not a pass.")
    return blob.stdout


class CommittedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.artifact = ROOT / "docs" / "evidence" / "adversarial-validation-v1-foothold.json"
        self.public = ROOT / "docs" / "evidence" / "adversarial-validation-v1-signing.pub"
        if not self.artifact.exists():
            self.skipTest("V1 artifact not generated")

    def test_committed_artifact_signature_verifies(self):
        value = verify(self.artifact, self.public)
        self.assertEqual(value["stage"], "V1")
        self.assertEqual(value["verdict"], "PASS")
        self.assertEqual(value["product_acceptance"], "NOT TESTED")
        self.assertEqual(len(value["trials"]), 2)
        self.assertTrue(all(item.get("verdict") == "PASS" for item in value["trials"]))
        self.assertTrue(value["cleanup_verified"])

    def test_committed_source_inputs_match_recorded_revision(self):
        """The V1 artifact binds the exact revision it ran, not a moving tree.

        V2 extends the V1 sibling (`runtime/adv_business.py`,
        `runtime/AdvBusiness.Dockerfile`), the driver and `.dockerignore`. Later
        reviewed PRs also changed `chakravyuh/runtime.py` (runtime startup and
        secret-log handling) and `chakravyuh/business_lab.py` (third-party
        Compose overlay ordering and readiness). The retained V1 artifact must
        keep binding its recorded source, so those declared files are checked
        against the recorded revision and every other input is additionally
        required to match the working tree.
        """
        value = verify(self.artifact, self.public)
        revision = value["source_revision"]
        # Demonstration release: the business fixture keeps its downstream
        # connection for 5 s / 120 s / 256 requests (liveness only).
        extended_by_later = {"runtime/adv_business.py", "runtime/adv_driver.py",
                             "runtime/AdvBusiness.Dockerfile", ".dockerignore",
                             "chakravyuh/runtime.py", "chakravyuh/business_lab.py",
                             "runtime/business_server.py"}
        from tests.demonstration_source_pins import QUALIFIED_FIXTURE_SHA256
        for relative, digest in value["source_inputs"].items():
            blob = historical_blob(ROOT, revision, relative)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), digest, relative)
            if relative not in extended_by_later:
                self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(),
                                 QUALIFIED_FIXTURE_SHA256.get(relative, digest), relative)
        self.assertTrue(extended_by_later <= set(value["source_inputs"]))

    def test_signing_key_file_matches_artifact_claim(self):
        value = verify(self.artifact, self.public)
        self.assertEqual(self.public.read_text().strip(), value["signing_public_key_hex"])

    def test_committed_artifact_binds_contract_and_plan(self):
        """AUD-09 historical-as-recorded binding (owner decision, 20 Nov 2026).

        The signed artifact binds the plan at its recorded revision, not the
        later-extended current file. The contract remains a current-tree check.
        """
        value = verify(self.artifact, self.public)
        self.assertEqual(
            hashlib.sha256((ROOT / "contracts/adversarial-validation-v1.json").read_bytes()).hexdigest(),
            value["contract_sha256"], "contract_sha256")
        revision = value["source_revision"]
        blob = historical_blob(ROOT, revision, "docs/adversarial-validation-plan.md")
        self.assertEqual(
            hashlib.sha256(blob).hexdigest(), value["plan_sha256"],
            f"plan_sha256 does not match {revision}:docs/adversarial-validation-plan.md; "
            "the artifact binds its historical plan, and a hash from another revision "
            "must not pass")
        # Positive control: the binding must be exercised, not trivially satisfied.
        # If the current plan still hashed to the signed value, the historical
        # lookup would prove nothing and a regression could hide behind it.
        current = hashlib.sha256(
            (ROOT / "docs/adversarial-validation-plan.md").read_bytes()).hexdigest()
        self.assertNotEqual(
            current, value["plan_sha256"],
            "the current plan unexpectedly matches the signed historical digest; "
            "the historical binding is not being exercised")

    def test_committed_artifact_does_not_claim_product_acceptance(self):
        value = verify(self.artifact, self.public)
        self.assertNotEqual(value.get("product_acceptance"), "PASS")
        self.assertFalse(value.get("attack_executed") is False)
        self.assertIn("not exploited", value.get("claim", ""))


class HistoricalPlanBindingTests(unittest.TestCase):
    """AUD-09: local unit data for missing/mismatched history; no containers."""

    def setUp(self):
        preferred = Path("/tmp/opencode")
        self.temporary = tempfile.TemporaryDirectory(
            prefix="aud09-", dir=str(preferred) if preferred.is_dir() else None)
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name)
        self.git("init", "-q")
        self.git("config", "user.email", "aud09@example.invalid")
        self.git("config", "user.name", "aud09")
        (self.repo / "plan.md").write_text("historical plan\n")
        self.git("add", "plan.md")
        self.git("commit", "-q", "-m", "historical")
        self.revision = self.git("rev-parse", "HEAD").strip()
        self.digest = hashlib.sha256(b"historical plan\n").hexdigest()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-C", str(self.repo), *args],
            capture_output=True, text=True, check=True,
            env=historical_git_environment(), timeout=60).stdout

    def test_exact_historical_bytes_not_the_moving_tree(self):
        (self.repo / "plan.md").write_text("later plan\n")
        self.assertEqual(
            hashlib.sha256(historical_blob(self.repo, self.revision, "plan.md")).hexdigest(),
            self.digest)

    def test_missing_revision_is_not_a_pass(self):
        with self.assertRaisesRegex(AssertionError, "unavailable"):
            historical_blob(self.repo, "0" * 40, "plan.md")

    def test_missing_path_is_not_a_pass(self):
        with self.assertRaisesRegex(AssertionError, "unavailable"):
            historical_blob(self.repo, self.revision, "missing.md")

    def test_short_revision_is_refused(self):
        with self.assertRaisesRegex(AssertionError, "full 40-character"):
            historical_blob(self.repo, self.revision[:12], "plan.md")

    def test_non_hex_revision_is_refused(self):
        with self.assertRaisesRegex(AssertionError, "full 40-character"):
            historical_blob(self.repo, "z" * 40, "plan.md")

    def test_non_commit_object_is_refused(self):
        blob = self.git("rev-parse", "HEAD:plan.md").strip()
        self.assertNotEqual(blob, self.revision)
        with self.assertRaisesRegex(AssertionError, "unavailable"):
            historical_blob(self.repo, blob, "plan.md")

    def test_hash_from_another_revision_does_not_satisfy_the_binding(self):
        (self.repo / "plan.md").write_text("later plan\n")
        self.git("commit", "-qam", "later")
        later = self.git("rev-parse", "HEAD").strip()
        self.assertNotEqual(
            hashlib.sha256(historical_blob(self.repo, later, "plan.md")).hexdigest(),
            self.digest)
        self.assertEqual(
            hashlib.sha256(historical_blob(self.repo, self.revision, "plan.md")).hexdigest(),
            self.digest)


if __name__ == "__main__":
    unittest.main()
