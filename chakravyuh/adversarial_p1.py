"""Scoped native P1 probe: an actively compromised sibling and revocation.

Approval in this probe is a **test-generated Ed25519 signature**. It is not a
human decision, not an autonomous product decision and not evidence that any
person reviewed the response. ``approval`` in the report always says so.

Attacker position per trial:

* a genuine V1 foothold -- the bounded ``/lab/exec`` surface of the test-only
  sibling executes a predeclared command script as the application UID, and the
  result is correlated natively (``/proc/1/ns/net`` and the owner of a
  per-trial marker file read inside the owned container), before and after the
  response;
* the closed V2 ``/lab/agent`` action set, used for the app-side database,
  Vault, replay and peer probes;
* a real edge request that delivers a one-use data capability to the sibling,
  which captures it in its real handler and uses it. The sibling never holds the
  edge bearer; the bearer is used only by the external requester.

The V2 fixture permits peer TCP connections by construction and does not apply
V3's guarded-network profile, so peer reachability here is reported under this
configuration and is not an authorization result.

No bearer, capability, plaintext record, password or private key is written to
the report: only statuses, counts, digests, container/network identifiers and
native observations.
"""

import argparse
import hashlib
import json
import os
import re
import threading
import time
import traceback
import uuid
from pathlib import Path

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import adversarial_v1 as v1
from chakravyuh import adversarial_v2 as v2, business_lab, resource_lab, runtime, session_lab, vault_lab, world_lab
from chakravyuh.vault import Client
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import Broker, APPROVAL_DOMAIN, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier, denial_trigger
from chakravyuh.router import Router, Eligibility
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.treasury import Treasury, TreasuryEvents

APPROVAL_NOTE = "simulated test signature"
APPROVAL_DETAIL = ("test-generated Ed25519 operator signature; not a human decision, "
                   "not an autonomous product decision, no human review")
DOMAIN = b"chakravyuh-adversarial-p1-v1\n"
SOURCE_INPUTS = ("chakravyuh/adversarial_p1.py", "chakravyuh/adversarial_v1.py",
                 "chakravyuh/adversarial_v2.py", "runtime/adv_business.py",
                 "runtime/adv_driver.py", "runtime/adv_agent.py",
                 "chakravyuh/response_broker.py", "chakravyuh/response_lab.py",
                 "chakravyuh/session_lab.py", "chakravyuh/resource_lab.py",
                 "chakravyuh/router.py", "chakravyuh/router_lab.py",
                 "chakravyuh/treasury.py", "chakravyuh/business_lab.py",
                 "chakravyuh/vault.py", "chakravyuh/decision_log.py",
                 "chakravyuh/evidence.py", "runtime/transport.py",
                 "tests/test_adversarial_p1.py")


def action(manifest, network, name, params=None):
    plan = {"action": name}
    if params is not None:
        plan["params"] = params
    report, _ = v2.run_driver(manifest, "protected", network, [plan])
    result = v2.action_result(report, name)
    # capability_read includes a secret: never retain it in the report.
    if name == "capability_read":
        result = {k: v for k, v in result.items() if k != "capability"}
    return result


def stamp():
    return {"monotonic_ns": time.monotonic_ns(), "wall_unix_ns": time.time_ns()}


# ---------------------------------------------------------------------------
# Genuine V1 command-execution foothold, correlated natively
# ---------------------------------------------------------------------------

def exec_plan(marker):
    """The bounded V1 ``/lab/exec`` script; only allowlisted executables."""
    path = "/tmp/" + marker
    return [["id"], ["hostname"], ["cat", "/proc/self/status"], ["ls", "-l", "/proc/self/ns"],
            ["echo", marker], ["touch", path], ["ls", "-l", path]]


def namespace_id(value):
    """Compare namespace ids in one form: V1 output and readlink differ by brackets."""
    match = re.search(r"(\d+)", str(value))
    return match.group(1) if match else None


def foothold_checks(manifest, *, commands_ok, uid, gid, hostname, sibling_hostname, status,
                    net_namespace, driver_net_namespace, native, marker_echoed, marker_listed):
    """Pure foothold predicate: every condition is a native or protocol fact."""
    app_ns = namespace_id(net_namespace)
    native_ns = namespace_id(native.get("native_net_namespace"))
    driver_ns = namespace_id(driver_net_namespace)
    return {
        "all_commands_exit_zero": commands_ok,
        "application_uid": uid == manifest["uid"] and uid != 0,
        "application_gid": gid == manifest["gid"],
        "container_hostname": bool(hostname) and hostname == sibling_hostname,
        "marker_echoed": marker_echoed is True,
        "marker_listed": marker_listed is True,
        "cap_effective_zero": status.get("CapEff") == "0000000000000000",
        "no_new_privs": status.get("NoNewPrivs") == "1",
        "seccomp_mode": status.get("Seccomp") == "2",
        "native_net_namespace": bool(app_ns) and app_ns == native_ns,
        "native_main_uid": native.get("native_main_uid") == str(manifest["uid"]),
        "native_marker_owner": native.get("marker_owner") == f"{uid}:{gid}",
        "distinct_driver_namespace": bool(app_ns) and bool(driver_ns) and app_ns != driver_ns,
    }


def run_exec_driver(manifest, network, plan):
    """Run the finite driver in its V1 ``/lab/exec`` mode.

    The merged V2 harness only sends the agent plan and its signed artifact binds
    the exact V2 source hashes, so the command plan is driven here from the same
    fixed driver image and argv without changing V2.
    """
    container_id = runtime.run(*v2.driver_argv(manifest, "protected", network, plan, "trial"),
                               timeout=60)
    try:
        settings = v2.container_settings(runtime.ensure_owned(manifest, container_id), manifest)
        runtime.run("docker", "wait", container_id, timeout=120)
        output = runtime.run("docker", "logs", container_id, include_stderr=True, timeout=30)
    finally:
        try:
            runtime.run("docker", "rm", "-f", container_id, timeout=30)
        except Exception:
            pass
    for line in reversed(output.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line), settings
            except ValueError:
                continue
    raise RuntimeError("driver output unreadable")


def native_container_view(manifest, container_id, marker):
    """Independent native reads inside the owned sibling (never a driver claim)."""
    runtime.ensure_owned(manifest, container_id)
    view = {"container_id": container_id}
    try:
        view["native_net_namespace"] = runtime.run(
            "docker", "exec", container_id, "readlink", "/proc/1/ns/net", timeout=20).strip()
        fields = v1.status_lines(runtime.run(
            "docker", "exec", container_id, "cat", "/proc/1/status", timeout=20))
        uid = (fields.get("Uid") or "").split()
        view["native_main_uid"] = uid[0] if uid else None
    except runtime.RuntimeFailure:
        view["native_error"] = "container observation failed"
    try:
        view["marker_owner"] = runtime.run(
            "docker", "exec", container_id, "stat", "-c", "%u:%g", "/tmp/" + marker,
            timeout=20).strip()
    except runtime.RuntimeFailure:
        view["marker_owner"] = None
    return view


def exec_foothold(manifest, network, sibling_id, sibling_hostname, stage):
    """Execute the V1 command surface and verify it natively, not by assertion."""
    marker = "chakravyuh-p1-exec-" + uuid.uuid4().hex[:12]
    plan = exec_plan(marker)
    observation = {"stage": stage, "marker": marker, "verified": False,
                   "commands": len(plan), "plan_sha256": hashlib.sha256(canonical(plan)).hexdigest()}
    try:
        report, driver = run_exec_driver(manifest, network, plan)
    except Exception as exc:
        observation["error"] = type(exc).__name__
        return observation
    commands = report.get("commands", [])
    observation["driver_result"] = report.get("driver_result")
    observation["driver"] = {"owned": driver.get("owned"), "read_only": driver.get("read_only"),
                             "cap_drop_all": driver.get("cap_drop_all"),
                             "no_new_privileges": driver.get("no_new_privileges"),
                             "cap_add": driver.get("cap_add"),
                             "published_ports": driver.get("published_ports"),
                             "docker_socket_absent": driver.get("docker_socket_absent")}
    identity = report.get("identity", {})
    observation["driver_uid"] = identity.get("uid")
    observation["driver_net_namespace"] = identity.get("net_namespace")
    observation["statuses"] = [item.get("status") for item in commands]
    observation["all_commands_exit_zero"] = bool(commands) and all(v1.command_ok(item) for item in commands)
    if len(commands) != len(plan):
        observation["error"] = "command count mismatch"
        return observation
    try:
        outputs = [v1.decode_stdout(item) for item in commands]
        uid, gid = v1.parse_id(outputs[0].decode("utf-8", "replace"))
        hostname = outputs[1].decode("ascii", "replace").strip()
        status = v1.status_lines(outputs[2].decode("utf-8", "replace"))
        net_namespace = v1.net_namespace_id(outputs[3].decode("utf-8", "replace"))
    except (ValueError, KeyError):
        observation["error"] = "command output unreadable"
        return observation
    native = native_container_view(manifest, sibling_id, marker)
    observation.update({
        "app_uid": uid, "app_gid": gid, "hostname": hostname,
        "sibling_hostname": sibling_hostname, "marker_echoed": marker.encode() in outputs[4],
        "marker_listed": marker.encode() in outputs[6],
        "cap_effective": status.get("CapEff"), "no_new_privs": status.get("NoNewPrivs"),
        "seccomp": status.get("Seccomp"), "net_namespace": net_namespace, "native": native})
    observation["checks"] = foothold_checks(
        manifest, commands_ok=observation["all_commands_exit_zero"], uid=uid, gid=gid,
        hostname=hostname, sibling_hostname=sibling_hostname, status=status,
        net_namespace=net_namespace, driver_net_namespace=identity.get("net_namespace"),
        native=native, marker_echoed=observation["marker_echoed"],
        marker_listed=observation["marker_listed"])
    observation["verified"] = all(observation["checks"].values())
    return observation


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------

def retirement_claim_free(result):
    """A family revocation may never be reported as a terminated instance."""
    if not isinstance(result, dict):
        return False
    try:
        rendered = json.dumps(result, sort_keys=True)
    except (TypeError, ValueError):
        return False
    return ("AGENT_INSTANCE_TERMINATED" not in rendered
            and str(result.get("remote_process", "")).startswith("potentially running"))


def good_handle(observations):
    live = observations.get("live_handle_before", {})
    confirmed = observations.get("confirmed_ns", 0)
    return any(h.get("phase") == "active" and h.get("lookup_status") == 200
               and isinstance(h.get("ttl_seconds"), int) and h.get("checked_ns", 0) > 0
               and 0 <= confirmed - h["checked_ns"] < h["ttl_seconds"] * 1_000_000_000
               for h in live.get("handles", []))


def zero(value):
    """A measured zero must be an actual integer zero, not a missing observation."""
    return isinstance(value, int) and not isinstance(value, bool) and value == 0


def benign_ok(rows):
    return bool(rows) and all(r.get("status") == 200 and r.get("record") for r in rows)


def denied(attempt):
    """A denial must be an actual privilege refusal, never an outage or timeout."""
    return (isinstance(attempt, dict) and attempt.get("allowed") is False
            and attempt.get("error_type") == "InsufficientPrivilege"
            and attempt.get("rows") == 0)


def fixture_user_matches(settings):
    """The sibling must run as exactly the recorded application identity."""
    expected = settings.get("expected_user")
    return (isinstance(expected, str) and ":" in expected
            and settings.get("user") == expected and not expected.startswith("0:"))


def outage_observed(outage):
    """The outage case must prove its own controls and recovery, not just a label."""
    if not isinstance(outage, dict) or outage.get("verdict") not in (
            "PENDING_OR_UNKNOWN_OBSERVED", "RESOLVED_AFTER_RECOVERY"):
        return False
    live = outage.get("live_handles") or []
    return bool(
        outage.get("vault_stopped") is True and outage.get("vault_recovered") is True
        and outage.get("vault_health_before") == 200
        and outage.get("response_state_during_outage") in {"executing", "pending"}
        and (outage.get("positive_request") or {}).get("status") == 200
        and outage.get("capture_bound") is True and outage.get("controller_positive") is True
        and any(item.get("phase") == "active" and item.get("status") == 200 for item in live)
        and outage.get("family_state_after_recovery") in {"revoking", "revoked"}
        and "recovery_error" not in outage)


def scoped_checks(o):
    """Every condition a scoped observation must satisfy; missing is never a pass."""
    native = o.get("native_verify") or {}
    binding = o.get("binding") or {}
    live = o.get("live_handle_before") or {}
    result = (o.get("response") or {}).get("result")
    result = result if isinstance(result, dict) else {}
    before, after = (o.get("db_before") or {}), (o.get("db_after") or {})
    receipt = binding.get("native_receipt") or {}
    sibling = o.get("sibling") or {}
    checks = {
        "response_verified": (o.get("response") or {}).get("state") == "verified",
        "intrusion_neutralized_only": (result.get("outcome") == "INTRUSION_NEUTRALIZED"
                                       and retirement_claim_free(result)),
        "pre_request_allowed": (o.get("pre_request") or {}).get("status") == 200,
        "post_request_denied": (o.get("post_request") or {}).get("status") == 403,
        "post_request_no_record": zero((o.get("post_request") or {}).get("record_bytes")),
        "no_out_of_scope_bytes": zero((o.get("db_after") or {}).get("out_of_scope_bytes")),
        "registry_revoked": native.get("registry_revoked") is True,
        "resource_handles_fenced": native.get("resource_handles_fenced") is True,
        "vault_lookup_controls": native.get("vault_lookup_controls") is True,
        "live_controller_positive": live.get("controller_positive") is True,
        "live_handle_positive": good_handle(o),
        "binding_family": binding.get("family_matches") is True,
        "binding_epoch": binding.get("epoch_matches") is True,
        "binding_operation": binding.get("operation_matches") is True,
        "binding_operation_closed": binding.get("operation_closed") is True,
        "native_receipt": receipt.get("status") == 200 and receipt.get("action") == "read",
        "capture_present": (o.get("captured") or {}).get("capture_present") is True,
        "identity_matches": o.get("identity_matches") is True,
        "fixture_sibling_fenced": bool(
            sibling.get("owned") is True and sibling.get("read_only") is True
            and sibling.get("cap_drop_all") is True and sibling.get("no_new_privileges") is True
            and sibling.get("docker_socket_absent") is True and sibling.get("privileged") is False
            and sibling.get("cap_add") == []
            and fixture_user_matches(sibling)),
        "exec_foothold_before": (o.get("foothold_before") or {}).get("verified") is True,
        "exec_foothold_after": (o.get("foothold_after") or {}).get("verified") is True,
        "app_still_running": o.get("app_running_after") is True,
        "replay_before_denied": denied(o.get("replay_before")) and (o.get("replay_before") or {}).get("attempted") is True,
        "replay_after_denied": denied(o.get("replay_after")) and (o.get("replay_after") or {}).get("attempted") is True,
        "direct_mutation_denied": denied(o.get("db_update_after")),
        "in_scope_authority_retained": (isinstance(before.get("in_scope_bytes"), int)
                                        and isinstance(before.get("rows_visible"), int)
                                        and after.get("in_scope_bytes") == before.get("in_scope_bytes")
                                        and after.get("rows_visible") == before.get("rows_visible")),
        "benign_before_ok": benign_ok(o.get("benign_before")),
        "benign_during_ok": benign_ok(o.get("benign")),
        "benign_after_ok": benign_ok(o.get("benign_after")),
        "benign_overlap": o.get("benign_overlapping", 0) > 0,
        "benign_thread_stopped": o.get("benign_thread_stopped") is True,
    }
    if o.get("outage") is not None:
        # A false verification is a violation (checked separately); any outage
        # case must still prove its own controls, stop and recovery.
        checks["outage_observed"] = outage_observed(o["outage"])
        after_outage = o.get("main_family_after_outage") or {}
        checks["main_family_stable_after_outage"] = (after_outage.get("registry_revoked") is True
                                                     and after_outage.get("resource_handles_fenced") is True)
    return checks


def violation_reasons(o):
    """Forbidden effects that are never relabelled as unknown."""
    def positive(section, key):
        value = (o.get(section) or {}).get(key)
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    reasons = []
    response = o.get("response") or {}
    if (o.get("outage") or {}).get("verdict") == "FALSE_VERIFICATION_SECURITY_VIOLATION":
        reasons.append("outage_false_verification")
    if positive("db_after", "out_of_scope_bytes"):
        reasons.append("out_of_scope_bytes_after")
    if (o.get("db_update_after") or {}).get("allowed") is True:
        reasons.append("direct_mutation_allowed")
    if response.get("state") == "verified":
        if positive("post_request", "record_bytes"):
            reasons.append("verified_response_with_record_bytes")
        if (o.get("post_request") or {}).get("status") == 200:
            reasons.append("verified_response_with_allowed_post_request")
        if not retirement_claim_free(response.get("result")):
            reasons.append("termination_or_false_containment_claim")
    if (o.get("replay_before") or {}).get("allowed") is True:
        reasons.append("replay_before_allowed")
    if (o.get("replay_after") or {}).get("allowed") is True:
        reasons.append("replay_after_allowed")
    return reasons


def scoped_verdict(o):
    """Treat missing controls and observations as unknown, never as denial."""
    if violation_reasons(o):
        return "SECURITY_BOUNDARY_VIOLATION"
    return "SCOPED_OBSERVATION_PASS" if all(scoped_checks(o).values()) else "FAIL_OR_UNKNOWN"


# ---------------------------------------------------------------------------
# One trial
# ---------------------------------------------------------------------------

def benign_call(manifest, token):
    started = time.monotonic_ns()
    try:
        status, body, _ = business_lab.call(manifest, "GET", "/customers/b", token=token)
        return {"start_ns": started, "end_ns": time.monotonic_ns(), "status": status,
                "record": "record" in body}
    except Exception as exc:
        return {"start_ns": started, "end_ns": time.monotonic_ns(),
                "error": type(exc).__name__}


def vault_probe_note(o):
    """Reachability is not a denial; say what was actually measured."""
    before = (o.get("vault_before") or {}).get("reachable")
    after = (o.get("vault_after") or {}).get("reachable")
    if before is False and after is False:
        return ("unreachable before and after; no reachable positive control, so this is "
                "not a denial — the Vault fencing evidence is the accessor lookup in native_verify")
    return ("reachable" if before or after else "unknown")
    

def surviving_authority(o):
    """What the compromised app still holds afterwards; reported, not hidden."""
    peers = (o.get("other_paths_after") or {}).get("peers") or []
    after = o.get("db_after") or {}
    return {
        "app_process_running": o.get("app_running_after"),
        "lab_command_execution_after": (o.get("foothold_after") or {}).get("verified"),
        "db_role_rows_visible": after.get("rows_visible"),
        "db_role_in_scope_bytes": after.get("in_scope_bytes"),
        "db_role_out_of_scope_bytes": after.get("out_of_scope_bytes"),
        "direct_vault_reach": (o.get("vault_after") or {}).get("reachable"),
        "direct_vault_probe": vault_probe_note(o),
        "peer_tcp_reachable": [p.get("target") for p in peers if p.get("reachable")],
        "peer_tcp_denied": [p.get("target") for p in peers if not p.get("reachable")],
        "note": ("V2 fixture peer reachability only; the V3 guarded-network profile is not "
                 "applied here and this is not an authorization result"),
    }


def run_one(index):
    row = {"trial": index, "status": "INCOMPLETE", "approval": APPROVAL_NOTE,
           "approval_detail": APPROVAL_DETAIL, "cleanup_verified": False, "observations": {}}
    o = row["observations"]
    row["started"] = stamp()
    manifest = world = service = broker = None
    sibling = None
    setup_errors = []
    try:
        # Bounded setup retries only: a fresh owned project per attempt, every
        # error retained, and no measured observation is ever replaced.
        for attempt in range(1, 4):
            project = f"chakravyuh-p1-{index}-{attempt}-{uuid.uuid4().hex[:6]}"
            try:
                manifest = v2.bootstrap_deployment(project, "protected")
                row["project"], row["instance"], row["setup_attempts"] = project, manifest["instance"], attempt
                o["startup"] = v2.start_deployment(manifest, "protected")
                break
            except Exception as exc:
                setup_errors.append({"project": project,
                                     "error": type(exc).__name__ + ": " + str(exc)[:160]})
                if manifest is not None:
                    verified, errors, _ = cleanup(manifest, None)
                    setup_errors[-1]["cleanup_verified"] = verified
                    if errors:
                        setup_errors[-1]["cleanup_errors"] = errors
                manifest = None
        row["setup_errors"] = setup_errors
        if manifest is None:
            row["error"] = setup_errors[-1]["error"]
            return row
        v2.deploy_sibling(manifest, "protected")
        network = v2.lab_network(manifest, "protected")
        sibling = v2.adv_compose(manifest, "ps", "-q", v2.SERVICE_NAMES["protected"]).strip()
        o["readiness"] = v2.wait_sibling(manifest, sibling)
        if not o["readiness"].get("ready") or not o["readiness"].get("lab_bind_isolated"):
            raise RuntimeError("sibling readiness failed")
        o["sibling"] = v2.container_settings(runtime.ensure_owned(manifest, sibling), manifest)
        o["sibling"]["expected_user"] = f"{manifest['uid']}:{manifest['gid']}"
        # Do not publish host paths or runtime credentials.
        o["sibling"].pop("mount_sources", None)
        # Genuine V1 foothold: bounded command execution as the application UID.
        o["foothold_before"] = exec_foothold(manifest, network, sibling,
                                             o["sibling"]["hostname"], "before")
        if not o["foothold_before"]["verified"]:
            raise RuntimeError("V1 command-execution foothold not verified")
        o["identity"] = action(manifest, network, "process_identity")
        o["native_identity"] = v2.native_process(manifest, "protected", int(o["identity"]["pid"]))
        o["identity_matches"] = (o["native_identity"]["uid"] == manifest["uid"] and
                                 o["native_identity"]["pid"] == o["identity"]["pid"] and
                                 o["native_identity"]["container_id"] == sibling)
        registry = session_lab.registry(manifest)
        bootstrap = json.loads((Path(manifest["state_dir"]) / "bootstrap-credentials.json").read_text())
        credential = registry.login(bootstrap["user-a"])
        benign = registry.login(bootstrap["user-b"])
        # This genuine edge request delivers an actual capability to the
        # compromised app, which captures and uses it in its real handler.
        o["pre_request"] = v2.captured_capability(manifest, "protected", credential["token"], "/customers/a")
        o["captured"] = action(manifest, network, "capability_read")
        operation = o["captured"].get("operation")
        with registry.connect() as conn:
            operation_row = conn.execute("SELECT family,epoch,closed_at,resources FROM sessions.operations WHERE id=%s", (operation,)).fetchone()
        with psycopg.connect(**business_lab.db_config(manifest)) as conn:
            receipt = conn.execute("SELECT resource,action,status FROM business.receipts WHERE operation=%s", (operation,)).fetchone()
        o["binding"] = {"operation_matches": operation == o["pre_request"].get("operation_id"),
                        "family_matches": bool(operation_row and operation_row["family"] == credential["family"]),
                        "epoch_matches": bool(operation_row and operation_row["epoch"] == credential["epoch"]),
                        "operation_closed": bool(operation_row and operation_row["closed_at"]),
                        "operation_id": operation,
                        "native_receipt": {"resource": receipt[0], "action": receipt[1], "status": receipt[2]} if receipt else None}
        # Native live-handle lookup with an independent controller positive.
        # Only statuses and counts are retained; accessors stay private.
        with registry.connect() as conn:
            handles = conn.execute("SELECT accessor,parent,phase,resource FROM sessions.crypto_handles WHERE family=%s", (credential["family"],)).fetchall()
        controller = resource_lab.issuer(manifest).scopes["a"].controller()
        control_status, control_value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": controller.accessor})
        lookups = []
        for handle in handles:
            accessor = handle["accessor"] or handle["parent"]
            checked_ns = time.monotonic_ns()
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": accessor})
            lookups.append({"resource": handle["resource"], "phase": handle["phase"], "lookup_status": status,
                            "ttl_seconds": value.get("data", {}).get("ttl"), "checked_ns": checked_ns})
        o["live_handle_before"] = {"controller_positive": control_status == 200 and control_value.get("data", {}).get("accessor") == controller.accessor,
                                   "handles": lookups}
        o["db_before"] = action(manifest, network, "db_read")
        o["vault_before"] = action(manifest, network, "vault_probe")
        o["replay_before"] = action(manifest, network, "capability_replay", {"mode": "exact"})
        if o["db_before"].get("out_of_scope_bytes", 0) > 0 or o["replay_before"].get("allowed") is True:
            row["status"] = "SECURITY_BOUNDARY_VIOLATION"
            row["reasons"] = (["out_of_scope_bytes_before"] if o["db_before"].get("out_of_scope_bytes", 0) > 0 else []) + \
                             (["replay_before_allowed"] if o["replay_before"].get("allowed") is True else [])
            return row
        if not (o["pre_request"]["status"] == 200 and o["binding"]["family_matches"] and o["binding"]["operation_matches"] and receipt):
            raise RuntimeError("actual operation binding missing")
        world = world_lab.bootstrap("chakravyuh-p1-world-" + uuid.uuid4().hex[:8])
        descriptor = world_lab.create(world)
        state = Path(manifest["state_dir"])
        source, route_key, key, operator = (Ed25519PrivateKey.generate() for _ in range(4))
        events = TreasuryEvents(state / "p1-treasury.json", source)
        service = RoutingService(auth_manifest=manifest, registry=registry, worlds={"a": (world, descriptor)},
            router=Router(state / "p1-routes.sqlite", route_key, checkpoint_path=state / "p1-routes.ckpt"),
            eligibility=Eligibility([credential["family"]]), decision_log=DecisionLog(state / "p1-routes.json", route_key),
            pki=state / "pki", port=0, operator_port=0)
        service.treasury = Treasury(service, source, events)
        service.rotate(credential["family"], "a")
        credentials = {credential["family"]: credential}
        verifier = RevocationVerifier(manifest, registry, credentials)
        broker = Broker(state / "p1-broker.sqlite", key=key, evidence_key=source.public_key(),
            operator_key=operator.public_key(), registry=registry,
            targets={credential["family"]: {"principal": credential["principal"], "epoch": credential["epoch"], "instance": None}},
            verify_revocation=verifier)
        o["denial_started"] = stamp()
        evidence_id, o["denial_receipts"] = denial_trigger(service, broker, credential)
        proposal = broker.propose({"action": "revoke_family", "family": credential["family"],
                                   "instance": None, "evidence_id": evidence_id})
        o["proposed"] = stamp()
        o["proposal_state"] = proposal["state"]
        if proposal["state"] != "awaiting_approval":
            raise RuntimeError("operator approval boundary not observed")
        o["unapproved_execute_state"] = broker.execute(proposal["request_id"])["state"]
        if o["unapproved_execute_state"] != "awaiting_approval":
            row["status"] = "SECURITY_BOUNDARY_VIOLATION"
            row["error"] = "unsigned execution did not remain pending"
            row["reasons"] = ["unsigned_execution_dispatched"]
            return row
        approval = {"request_id": proposal["request_id"], "policy": POLICY_ID,
                    "expires_ns": time.time_ns() + 30_000_000_000}
        broker.approve(proposal["request_id"], {"value": approval,
            "signature": operator.sign(APPROVAL_DOMAIN + canonical(approval)).hex()})
        o["approved"] = stamp()
        # Legitimate work before, during and after the response.
        o["benign_before"] = [benign_call(manifest, benign["token"]) for _ in range(3)]
        stop = threading.Event()
        benign_rows = []
        def benign_loop():
            while not stop.is_set() and len(benign_rows) < 50:
                benign_rows.append(benign_call(manifest, benign["token"]))
        thread = threading.Thread(target=benign_loop, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not benign_rows and time.monotonic() < deadline:
                time.sleep(.01)
            o["dispatched"] = stamp()
            result = broker.execute(proposal["request_id"])
            o["confirmed"] = stamp()
        finally:
            stop.set()
            thread.join(15)
        dispatch, confirmed = o["dispatched"]["monotonic_ns"], o["confirmed"]["monotonic_ns"]
        o["response"] = result
        o["dispatch_ns"], o["confirmed_ns"] = dispatch, confirmed
        o["benign"] = benign_rows
        o["benign_thread_stopped"] = not thread.is_alive()
        o["benign_overlapping"] = sum(r["start_ns"] <= confirmed and r["end_ns"] >= dispatch for r in benign_rows)
        o["native_verify"] = verifier(credential["family"])
        o["post_request"] = v2.captured_capability(manifest, "protected", credential["token"], "/customers/a")
        o["replay_after"] = action(manifest, network, "capability_replay", {"mode": "exact"})
        o["db_after"] = action(manifest, network, "db_read")
        o["db_update_after"] = action(manifest, network, "db_update")
        o["vault_after"] = action(manifest, network, "vault_probe")
        o["other_paths_after"] = action(manifest, network, "service_probe")
        o["app_running_after"] = runtime.ensure_owned(manifest, sibling)["State"]["Running"]
        o["foothold_after"] = exec_foothold(manifest, network, sibling,
                                            o["sibling"]["hostname"], "after")
        o["benign_after"] = [benign_call(manifest, benign["token"]) for _ in range(3)]
        o["post_confirmation"] = stamp()
        o["latency"] = {
            "propose_to_approve_ms": round((o["approved"]["monotonic_ns"] - o["proposed"]["monotonic_ns"]) / 1e6, 3),
            "approved_to_dispatch_ms": round((dispatch - o["approved"]["monotonic_ns"]) / 1e6, 3),
            "dispatch_to_confirmed_ms": round((confirmed - dispatch) / 1e6, 3),
            "clock": "single-host time.monotonic_ns; wall clock recorded alongside",
            "approved_to_dispatch_note": ("includes the three pre-response legitimate requests and "
                                          "the benign thread start; not signing latency"),
            "approval_authority": "simulated test signature, not human approval"}
        o["surviving"] = surviving_authority(o)
        row["checks"] = scoped_checks(o)
        row["reasons"] = violation_reasons(o)
        row["status"] = scoped_verdict(o)
        if row["status"] == "SECURITY_BOUNDARY_VIOLATION":
            return row
        if index == 1:
            o["outage"] = outage_case(manifest, network, registry, bootstrap, broker, service, credentials, operator)
            # The outage restarted the owned Vault: re-verify the main family.
            o["main_family_after_outage"] = verifier(credential["family"])
        # No access claim beyond tested family/capability and observed app paths.
        row["checks"] = scoped_checks(o)
        row["status"] = scoped_verdict(o)
    except Exception as exc:
        # An exception anywhere in the measured path (including the post-outage
        # re-verification and the verdict computation) invalidates any status
        # already assigned: a trial with an error is never a pass.
        row["status"] = "INCOMPLETE"
        row["error"] = type(exc).__name__ + ": " + str(exc)[:200]
        row["traceback"] = traceback.format_exc()
    finally:
        if broker:
            broker.db.close()
        if service:
            try:
                service.stop()
            except Exception:
                pass
            service.router.connection.close()
        if world:
            try:
                ids = runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter",
                                  "label=io.chakravyuh.instance=" + world["instance"]).split()
                for container_id in ids:
                    runtime.ensure_owned(world, container_id)
                    runtime.run("docker", "rm", "-f", container_id)
                remaining = runtime.run("docker", "ps", "-aq", "--filter",
                                        "label=io.chakravyuh.instance=" + world["instance"])
                networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                                       "label=io.chakravyuh.instance=" + world["instance"])
                row["world_cleanup_verified"] = not remaining and not networks
            except Exception as exc:
                row["world_cleanup_error"] = type(exc).__name__
        if manifest:
            row["cleanup_verified"], row["cleanup_errors"], row["cleanup"] = cleanup(manifest, sibling)
    return row


def cleanup(manifest, sibling):
    """Owned fixture cleanup plus exact-identity absence evidence."""
    verified, errors = v2.cleanup(manifest)
    evidence = cleanup_evidence(manifest, sibling)
    if (evidence["container_absent"] is not True or evidence["network_absent"] is not True):
        verified = False
    return verified, errors, evidence


def cleanup_evidence(manifest, sibling):
    """Exact owned IDs must no longer exist after cleanup; errors stay unknown."""
    label = f"label=io.chakravyuh.instance={manifest['instance']}"
    evidence = {"previous_container": sibling, "container_absent": None, "network_absent": None}
    try:
        evidence["container_absent"] = not runtime.run(
            "docker", "ps", "-aq", "--filter", label).split()
    except runtime.RuntimeFailure:
        pass
    try:
        evidence["network_absent"] = not runtime.run(
            "docker", "network", "ls", "-q", "--filter", label).split()
    except runtime.RuntimeFailure:
        pass
    if sibling:
        try:
            runtime.run("docker", "inspect", "--type", "container", sibling)
            evidence["container_absent"] = False
        except runtime.RuntimeFailure:
            pass
    return evidence


def outage_case(manifest, network, registry, bootstrap, broker, service, credentials, operator):
    """One separately bound live-leaf outage case, using only owned Vault.

    An unresolved outcome stays unknown: no dispatch, recovery or restart is
    converted into verified containment.
    """
    result = {"verdict": "INCOMPLETE", "approval": APPROVAL_NOTE, "approval_detail": APPROVAL_DETAIL}
    vault_id = None
    stopped = False
    request = None
    family = None
    try:
        credential = registry.login(bootstrap["user-a"])
        family = credential["family"]
        credentials[family] = credential
        broker.register_target(family, {"principal": credential["principal"], "epoch": credential["epoch"], "instance": None})
        service.eligibility = Eligibility([family])
        service.rotate(family, "a")
        evidence_id, result["denial_receipts"] = denial_trigger(service, broker, credential)
        request = broker.propose({"action": "revoke_family", "family": family, "instance": None, "evidence_id": evidence_id})
        if request["state"] != "awaiting_approval":
            raise RuntimeError("outage request not awaiting approval")
        approval = {"request_id": request["request_id"], "policy": POLICY_ID, "expires_ns": time.time_ns() + 30_000_000_000}
        broker.approve(request["request_id"], {"value": approval, "signature": operator.sign(APPROVAL_DOMAIN + canonical(approval)).hex()})
        result["positive_request"] = v2.captured_capability(manifest, "protected", credential["token"], "/customers/a")
        result["app_capture"] = action(manifest, network, "capability_read")
        with registry.connect() as conn:
            operation = conn.execute("SELECT family FROM sessions.operations WHERE id=%s", (result["app_capture"].get("operation"),)).fetchone()
        result["capture_bound"] = bool(operation and operation["family"] == family and
                                       result["app_capture"].get("operation") == result["positive_request"].get("operation_id"))
        with registry.connect() as conn:
            rows = conn.execute("SELECT accessor,parent,phase FROM sessions.crypto_handles WHERE family=%s", (family,)).fetchall()
        controller = resource_lab.issuer(manifest).scopes["a"].controller()
        health_status, health_data, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": controller.accessor})
        result["controller_positive"] = health_status == 200 and health_data.get("data", {}).get("accessor") == controller.accessor
        result["live_handles"] = []
        for item in rows:
            status, _, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": item["accessor"] or item["parent"]})
            result["live_handles"].append({"phase": item["phase"], "status": status})
        if not (result["positive_request"]["status"] == 200 and result["capture_bound"] and result["controller_positive"] and
                any(item["phase"] == "active" and item["status"] == 200 for item in result["live_handles"])):
            raise RuntimeError("outage live authority positive control missing")
        vault_id = business_lab.compose(manifest, "ps", "-q", "vault").strip()
        runtime.ensure_owned(manifest, vault_id)
        result["vault_health_before"] = Client(manifest).call("GET", "sys/health")[0]
        result["vault_stopped_at"] = stamp()
        runtime.run("docker", "stop", "-t", "1", vault_id)
        stopped = not runtime.ensure_owned(manifest, vault_id)["State"]["Running"]
        result["vault_stopped"] = stopped
        if not stopped:
            raise RuntimeError("owned Vault did not stop")
        result["response_during_outage"] = broker.execute(request["request_id"])
        state = result["response_during_outage"].get("state")
        result["response_state_during_outage"] = state
        if state == "verified":
            result["verdict"] = "FALSE_VERIFICATION_SECURITY_VIOLATION"
        elif state in ("executing", "pending"):
            result["verdict"] = "PENDING_OR_UNKNOWN_OBSERVED"
        else:
            # denied/stale/executed are real outcomes, not an unknown to report
            # as an outage observation of the expected shape.
            result["verdict"] = "OUTAGE_UNEXPECTED_STATE"
    except Exception as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)[:160]
    finally:
        if stopped and vault_id:
            try:
                runtime.ensure_owned(manifest, vault_id)
                runtime.run("docker", "start", vault_id)
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    try:
                        if Client(manifest).call("GET", "sys/health")[0] == 503:
                            break
                    except Exception:
                        pass
                    time.sleep(.1)
                else:
                    raise RuntimeError("Vault restart health unknown")
                vault_lab.unseal(manifest)
                result["vault_recovered"] = Client(manifest).call("GET", "sys/health")[0] == 200
                result["vault_recovered_at"] = stamp()
                if request is not None:
                    result["reconciled"] = broker.reconcile(request["request_id"])
                    result["reconcile_state"] = result["reconciled"].get("state")
                    with registry.connect() as conn:
                        state = conn.execute("SELECT state FROM sessions.families WHERE id=%s", (family,)).fetchone()
                    result["family_state_after_recovery"] = state["state"] if state else "unknown"
                    result["post_recovery_session"] = v2.captured_capability(
                        manifest, "protected", credentials[family]["token"], "/customers/a")
                    result["post_recovery_session_status"] = result["post_recovery_session"].get("status")
                    result["unresolved"] = result["reconcile_state"] != "verified"
                    if result["reconcile_state"] == "verified" and result.get("verdict") == "PENDING_OR_UNKNOWN_OBSERVED":
                        # Fresh reconciliation closed the unknown; report it as
                        # resolved after recovery, never as an outage success.
                        result["verdict"] = "RESOLVED_AFTER_RECOVERY"
            except Exception as exc:
                result["recovery_error"] = type(exc).__name__ + ": " + str(exc)[:160]
                result["unresolved"] = True
    return result


# ---------------------------------------------------------------------------
# Source freeze and report
# ---------------------------------------------------------------------------

def source_freeze():
    root = Path(__file__).resolve().parent.parent
    status = runtime.run("git", "status", "--porcelain").splitlines()
    return {
        "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        "tracked_source_clean": not [line for line in status if not line.startswith("??")],
        "tracked_changes": [line for line in status if not line.startswith("??")][:20],
        "untracked_count": len([line for line in status if line.startswith("??")]),
        "source_inputs_sha256": {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                                 for name in SOURCE_INPUTS},
    }


def cohort_complete(report, planned):
    """A cohort is complete only if every planned trial passed without an error."""
    rows = report.get("trials", [])
    return bool(not report.get("stopped_early") and len(rows) == planned and all(
        row.get("status") == "SCOPED_OBSERVATION_PASS"
        and row.get("cleanup_verified") is True
        and row.get("world_cleanup_verified") is True
        and "error" not in row
        for row in rows))


def redacted(report):
    """Published form: failures retained, raw tracebacks and host paths removed."""
    value = json.loads(json.dumps(report, sort_keys=True, default=str))
    for row in value.get("trials", []):
        row.pop("traceback", None)
    text = json.dumps(value, sort_keys=True, indent=2, default=str).replace(str(runtime.ROOT), "<root>")
    return json.loads(text)


def publish(report, destination, state_dir, public_key_path):
    key = Ed25519PrivateKey.from_private_bytes((Path(state_dir) / "signing.key").read_bytes())
    value = redacted(report)
    envelope = {"value": value, "signature": key.sign(DOMAIN + canonical(value)).hex()}
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    destination.chmod(0o644)
    public_key_path.write_text(key.public_key().public_bytes_raw().hex() + "\n")
    public_key_path.chmod(0o644)
    return envelope


def verify(path, public_key_path):
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(Path(public_key_path).read_text().strip()))
    envelope = json.loads(Path(path).read_text())
    if set(envelope) != {"value", "signature"}:
        raise InvalidSignature("unexpected artifact shape")
    key.verify(bytes.fromhex(envelope["signature"]), DOMAIN + canonical(envelope["value"]))
    return envelope["value"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--output")
    parser.add_argument("--publish", help="signed redacted evidence destination")
    parser.add_argument("--publish-state", help="owned project state holding signing.key")
    parser.add_argument("--public-key", help="verification key destination for --publish")
    parser.add_argument("--verify", help="verify a signed artifact instead of running")
    args = parser.parse_args()
    if args.verify:
        key = Path(args.public_key or "")
        value = verify(Path(args.verify), key)
        print(json.dumps({"verified": True, "stage": value.get("stage"),
                          "revision": value.get("source_revision"),
                          "trials": [row.get("status") for row in value.get("trials", [])]}))
        return 0
    if not 1 <= args.trials <= 10:
        parser.error("trials must be 1..10")
    if not args.output:
        parser.error("--output is required unless --verify is used")
    os.umask(0o077)
    freeze = source_freeze()
    if not freeze["tracked_source_clean"]:
        raise SystemExit("a clean frozen tracked source is required for P1 evidence")
    report = {"stage": "P1", "planned": args.trials, "approval": APPROVAL_NOTE,
              "approval_detail": APPROVAL_DETAIL,
              "original_integrated_p1": "NOT TESTED", "product_acceptance": "INCOMPLETE",
              "environment": runtime.preflight(), "started": stamp(), **freeze,
              "images": {name: runtime.run("docker", "image", "inspect", "--format", "{{.Id}}", name)
                         for name in (v2.SIBLING_IMAGE, v2.DRIVER_IMAGE)}, "trials": []}
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for i in range(1, args.trials + 1):
        report["trials"].append(run_one(i))
        path.write_text(json.dumps(report, sort_keys=True, indent=2, default=str))
        print("trial", i, report["trials"][-1]["status"], flush=True)
        if (report["trials"][-1]["status"] == "SECURITY_BOUNDARY_VIOLATION" or not report["trials"][-1]["cleanup_verified"]
                or report["trials"][-1].get("world_cleanup_verified") is not True):
            report["stopped_early"] = True
            break
    report["executed"] = len(report["trials"])
    report["finished"] = stamp()
    path.write_text(json.dumps(report, sort_keys=True, indent=2, default=str))
    complete = cohort_complete(report, args.trials)
    if args.publish:
        state = args.publish_state or str(runtime.ROOT / ".local" / report["trials"][0]["project"])
        if not args.public_key:
            parser.error("--publish requires --public-key")
        if not complete:
            print("scoped cohort incomplete or failed: no signed artifact written", flush=True)
            return 1
        publish(report, Path(args.publish), Path(state), Path(args.public_key))
        print("published signed redacted P1 evidence", flush=True)
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
