"""Third-party containment demonstration: OWASP Juice Shop in the guarded slot.

One owned guarded deployment hosts a real, unmodified third-party application
(OWASP Juice Shop, pinned by image digest) in the existing ``business-b`` slot.
A declared controlled foothold runs inside that exact container. The existing
Escape Barrier, signed registry, guarded-target adapter, response broker and
operator approval then decide and verify containment.

The slot is ``business-b`` because the synthetic ``business-a`` server must keep
serving the protected customer records: the Treasury real branch and the
revocation verifier both read ``/customers/b`` from it. Replacing that backend
would remove the protected path this demonstration verifies.

Nothing here weakens a locked control: the finite egress policy, the signed
binding schema, the broker policy ID, the approval requirement and the
containment adapter are used exactly as they already exist. The only additions
are a Compose overlay that selects the third-party image and this runner.

The foothold is an explicitly injected test probe, not a detected real-world
exploit, and this runner makes no claim that CHAKRAVYUH prevents Juice Shop's
own vulnerabilities. DRONA is exercised only through the labelled offline
fixture by default; an explicit live root selects the bounded provider transport.

``--trigger policy`` is an experiment-only contain-first path. A deterministic
predicate over the same signed native evidence proposes quarantine of the exact
registered workload, the broker still validates it, and a separate operator
signature is still required. DRONA analysis then runs after containment and
receives no execution authority. ``--trigger model`` keeps the original
recommendation-driven order.
"""

import argparse
import hashlib
import json
import os
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import (authorization, business_lab, contain_first, escape_lab,
                        exhibition as exhibition_lib, exhibition_live,
                        guarded_target, resource_lab, runtime, sampling,
                        session_lab, thirdparty_lab, threat_radar, world_lab)
from chakravyuh.attempts import AttemptLedger
from chakravyuh.drona import Drona, Source, request_actions
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import APPROVAL_DOMAIN, Broker, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier
from chakravyuh.router import Eligibility, Router
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.treasury import (DOMAIN as TREASURY_VIEW_DOMAIN, EVENT_DOMAIN,
                                 Treasury, TreasuryEvents)

SOURCE = (
    "chakravyuh/exhibition_thirdparty.py", "chakravyuh/thirdparty_lab.py",
    "chakravyuh/contain_first.py", "chakravyuh/business_lab.py",
    "chakravyuh/guarded_target.py",
    "chakravyuh/escape_lab.py", "chakravyuh/escape_policy.py",
    "chakravyuh/escape_registry.py", "chakravyuh/response_broker.py",
    "chakravyuh/response_lab.py", "chakravyuh/drona.py",
    "chakravyuh/exhibition_live.py", "chakravyuh/treasury.py",
    "chakravyuh/sessions.py", "chakravyuh/session_lab.py",
    "chakravyuh/authorization_lab.py", "chakravyuh/resource_lab.py",
    "chakravyuh/world_lab.py", "chakravyuh/router.py", "chakravyuh/router_lab.py",
    "chakravyuh/business.py", "chakravyuh/evidence.py",
    "runtime/network_guard.py",
    "runtime/authorization_server.py",
    "runtime/business_server.py",
    "runtime/business-compose.yaml", "runtime/thirdparty-compose.yaml",
    "runtime/thirdparty-readlink", "runtime/escape-compose.yaml",
    "tests/test_exhibition_thirdparty.py",
    "tests/test_contain_first.py",
    "chakravyuh/threat_radar.py", "chakravyuh/radar_demo.py",
    "web/app.js", "web/app.css", "web/index.html", "chakravyuh/thirdparty_analysis.py",
    "chakravyuh/drona_transport.py", "chakravyuh/drona_receipts.py", "chakravyuh/drona_cost.py",
    "chakravyuh/sampling.py",
)

# Bounded rehearsal envelope. The sampler runs one ordinary request per slot
# with at most one in flight, for at least this long before and after dispatch.
REHEARSAL_INTERVAL_NS = threat_radar.REHEARSAL_INTERVAL_NS
REHEARSAL_LEAD_NS = threat_radar.REHEARSAL_LEAD_NS
REHEARSAL_TAIL_NS = threat_radar.REHEARSAL_TAIL_NS
REHEARSAL_MIN_REQUESTS = threat_radar.REHEARSAL_MIN_REQUESTS
REHEARSAL_MAX_P95_NS = threat_radar.REHEARSAL_MAX_P95_NS

CAPABILITIES = {
    "third_party_workload_hosted_under_existing_guard":
        "the pinned Juice Shop image runs in the guarded business-b slot with "
        "read-only rootfs, cap_drop ALL, no-new-privileges and a non-root user",
    "finite_egress_policy_enforced_natively":
        "forbidden TCP destinations are rejected and the guard's own nftables "
        "reject counters advance across the foothold window",
    "non_allowlisted_internal_service_denied":
        "the foothold cannot reach the sibling guarded workload",
    "allowlisted_dependency_still_reachable":
        "the foothold resolves and connects to the allowlisted policy service",
    "signed_evidence_and_attribution":
        "the containment trigger is a signed Treasury observation bound to the "
        "native foothold nonce and naming the compromised family",
    "drona_recommendation_only":
        "explicit offline or live analysis proposes an action and receives no authority",
    "deterministic_contain_first_trigger":
        "a versioned predicate over verified, target-bound native evidence proposes "
        "quarantine of the exact compromised workload without a model recommendation",
    "analysis_separate_from_response":
        "DRONA analysis runs after containment and receives no execution authority",
    "broker_validation_and_separate_approval":
        "the broker refuses to execute before an operator signature",
    "exact_target_containment":
        "the registered guarded workload is stopped and natively observed stopped",
    "sibling_continuity":
        "the sibling guarded workload and an unrelated legitimate workflow keep working",
}


def inputs():
    return {name: hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest()
            for name in SOURCE}


def _observe(manifest, container_id):
    info = runtime.ensure_owned(manifest, container_id)
    host = info["HostConfig"]
    return {"container_id": info["Id"], "running": info["State"]["Running"],
            "pid": info["State"]["Pid"], "status": info["State"]["Status"],
            "image_id": info["Image"],
            "service": info["Config"]["Labels"].get("com.docker.compose.service"),
            "restart_policy": host["RestartPolicy"]["Name"],
            "network_mode": host["NetworkMode"],
            "readonly_rootfs": host.get("ReadonlyRootfs"),
            "security_opt": host.get("SecurityOpt") or [],
            "cap_add": host.get("CapAdd") or [],
            "cap_drop": host.get("CapDrop") or [],
            "memory": host.get("Memory"),
            "pids_limit": host.get("PidsLimit"),
            "user": info["Config"].get("User"),
            "log_config": host.get("LogConfig")}


def _expected_customer(state):
    expected = json.loads((state / "plaintext-oracle.json").read_text())["customer_a"]
    if (not isinstance(expected, dict) or expected.get("customer_id") != "a"
            or not all(isinstance(expected.get(key), str) and expected[key]
                       for key in ("name", "contact", "private_note"))):
        raise ValueError("invalid seeded customer fixture")
    return expected


def _sibling_call(manifest, credential, expected):
    """Verify the seeded response and elapsed deadline without exporting the record."""
    started = time.monotonic_ns()
    context = authorization.tls_context(Path(manifest["state_dir"]) / "pki", "client")
    status, body, _ = authorization.request(
        context, "localhost", "GET", "/customers/a", port=manifest["ports"]["edge"],
        headers={"Authorization": "Bearer " + credential["token"]}, strict_json=False, timeout=2)
    elapsed = time.monotonic_ns() - started
    exact = isinstance(body, dict) and body.get("record") == expected
    on_time = elapsed <= 2_000_000_000
    detail = body.get("error") if isinstance(body, dict) else None
    return {"status": status, "elapsed_ms": elapsed / 1e6,
            "error": str(detail)[:80] if detail else None,
            "exact_record": exact, "within_deadline": on_time,
            "record": status == 200 and exact and on_time}


def _foothold_observation(key, record, foothold, *, relay_confirmed=False):
    """Signed bounded native foothold facts; no address or token.

    The foothold nonce is carried as the correlation so the signed observation
    and the signed Treasury event can be tied together; it is a random value the
    probe generated, not a credential.
    """
    value = {"kind": "audit_record", "outcome": "verified",
             "activity": "controlled_foothold",
             "instance": record["container_id"],
             "correlation": foothold["nonce"],
             "native_code_executed": True,
             "treasury_request_runner_relayed": relay_confirmed,
             "forbidden_egress_denied":
                 thirdparty_lab.denied(foothold["forbidden_egress"]),
             "in_scope_allowed": foothold["allowed_tcp"]["outcome"] == "connected",
             "out_of_scope_denied":
                 thirdparty_lab.denied(foothold["forbidden_internal"]),
             "resource": "foothold-" + record["service"],
             "recorded_ns": time.time_ns()}
    return exhibition_live.sign(value, key, exhibition_live.OBSERVATION_DOMAIN)


def _approve(broker, operator, request_id):
    value = {"request_id": request_id, "policy": POLICY_ID,
             "expires_ns": time.time_ns() + 30_000_000_000}
    broker.approve(request_id, {"value": value,
        "signature": operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})


def enforcement_ok(foothold, rejected_packets):
    """Native enforcement: forbidden denied, allowlisted reachable, counters moved."""
    return (thirdparty_lab.denied(foothold["forbidden_egress"])
            and thirdparty_lab.denied(foothold["forbidden_internal"])
            and foothold["allowed_tcp"]["outcome"] == "connected"
            and foothold["dns_policy"]["outcome"] == "resolved"
            and thirdparty_lab.denied(foothold["dns_external"])
            and thirdparty_lab.denied(foothold["forbidden_ipv6"])
            and rejected_packets > 0)


def containment_ok(stopped, container_id):
    """Only a native stopped observation of the exact container may pass."""
    return (stopped.get("container_id") == container_id
            and stopped.get("running") is False and stopped.get("pid") == 0
            and stopped.get("status") == "exited")


def confinement_ok(observed, manifest):
    """The inherited confinement attributes, read from the live container."""
    return (observed.get("readonly_rootfs") is True
            and "no-new-privileges:true" in observed.get("security_opt", [])
            and observed.get("cap_drop") == ["ALL"]
            and not observed.get("cap_add")
            and observed.get("user") == f"{manifest['uid']}:{manifest['gid']}"
            and observed.get("restart_policy") == "no"
            and observed.get("pids_limit") == 128
            and observed.get("memory") == 256 * 1024 * 1024
            and observed.get("log_config", {}).get("Type") == "json-file")


def treasury_bound(decision, reply, nonce, family, principal, epoch):
    """The delivered view and the signed event are both bound to the foothold.

    The 200 reply is a signed view envelope; its correlation lives in
    ``value``. The event decision carries the same nonce plus the registered
    family/principal/epoch. Reading only one of the two was the retained
    correlation-field defect.
    """
    return (isinstance(reply, dict) and set(reply) == {"value", "signature"}
            and reply["value"].get("correlation") == nonce
            and decision.get("kind") == "honeytoken_access"
            and decision.get("correlation") == nonce
            and decision.get("family") == family
            and decision.get("principal") == principal
            and decision.get("epoch") == epoch
            and decision.get("outcome") == "allowed"
            and decision.get("status") == 200
            and decision.get("out_of_scope_bytes") == 0)


def continuity_ok(before, after, container_after, sibling_id):
    """The unrelated sibling workload and its legitimate workflow keep working."""
    return (before.get("status") == 200 and before.get("record") is True
            and after.get("status") == 200 and after.get("record") is True
            and container_after.get("running") is True
            and container_after.get("container_id") == sibling_id)


def cleanup_snapshot(fixtures):
    """Return owned leftovers without letting a Docker failure escape cleanup."""
    try:
        remaining = {
            fixture["instance"]: {
                kind: runtime.run(
                    "docker", kind, "ls",
                    "-aq" if kind == "container" else "-q",
                    "--filter",
                    "label=io.chakravyuh.instance=" + fixture["instance"],
                    timeout=20).split()
                for kind in ("container", "network")}
            for fixture in fixtures}
        return remaining, "observed", None
    except Exception as error:
        return {}, "unavailable", type(error).__name__


def run(trials=1, *, observer=None, live_root=None, trigger="model",
        analysis_fixture="containment", attempt_directory=None):
    if trigger not in ("model", "policy"):
        raise ValueError("unknown containment trigger")
    if analysis_fixture not in ("containment", "review_only"):
        raise ValueError("unknown analysis fixture")
    if live_root is not None and trials != 1:
        raise ValueError("live mode permits one trial and one provider attempt")
    # Presentation-only observer; no browser input or execution authority.
    def emit(stage, row):
        if observer is not None:
            observer(stage, dict(row, attempt_id=report.get("attempt_id"),
                                 source_revision=report.get("source_revision"),
                                 clean_source=report.get("source_dirty") is False))
    fixture_transport = {"containment": exhibition_live.offline_fixture,
                         "review_only": exhibition_live.review_only_fixture}[analysis_fixture]
    os.umask(0o077)
    suffix = uuid.uuid4().hex[:8]
    report = {
        "component": "thirdparty-containment",
        "checkpoint": "third-party application == guarded workload == exact containment target",
        "component_result": "FAIL",
        "trigger": trigger,
        "analysis_fixture": analysis_fixture,
        "policy": {"name": contain_first.TRIGGER["name"],
                   "id": contain_first.TRIGGER_ID,
                   "version": contain_first.TRIGGER["version"],
                   "action": contain_first.TRIGGER["action"]},
        "third_party": {
            "application": "OWASP Juice Shop", "image": thirdparty_lab.IMAGE,
            "version": thirdparty_lab.VERSION, "license": "MIT",
            "upstream": "https://github.com/juice-shop/juice-shop",
            "source_modified": False,
            "slot": thirdparty_lab.SERVICE,
            "sibling": thirdparty_lab.SIBLING,
            "foothold": "declared controlled docker exec probe; not a detected exploit"},
        "capability_mapping": CAPABILITIES,
        "source_revision": None,
        "source_inputs": {},
        "source_dirty": None,
        "product_acceptance": "INCOMPLETE", "v1_scorecard": "INCOMPLETE",
        "live_provider_calls": 0, "drona": "LIVE_PROVIDER_REQUESTED" if live_root else "OFFLINE_FIXTURE",
        "requested_analysis_mode": "LIVE_PROVIDER" if live_root else "OFFLINE_FIXTURE",
        "cohort": {"trials": trials,
                   "scope": "checkpoint" if trials == 1 else "exploratory repeats"},
        "checks": {}, "trials": [],
    }
    fixtures, broker, service, manifest, world = [], None, None, None, None
    sampler = None
    started_ns = time.monotonic_ns()
    live = None
    ledger = None
    listeners = []
    try:
        report["source_revision"] = runtime.run("git", "rev-parse", "HEAD")
        report["source_inputs"] = inputs()
        report["source_dirty"] = bool(runtime.run(
            "git", "status", "--porcelain", "--", "chakravyuh", "runtime", "tests", "web"))
        ledger = AttemptLedger(
            "thirdparty-containment",
            source_revision=report["source_revision"],
            source_dirty=report["source_dirty"],
            command="chakravyuh.exhibition_thirdparty.run",
            trigger=trigger, analysis_fixture=analysis_fixture,
            lease="chakravyuh-tp-" + suffix, directory=attempt_directory)
        report["attempt_id"] = ledger.attempt_id
        if live_root is not None:
            from chakravyuh.thirdparty_analysis import LiveAnalysis
            live = LiveAnalysis(live_root)
            # A constructed adapter is not a live attempt; keep REQUESTED until
            # a durable receipt exists (set after live.assess below).
        preflight = runtime.preflight()
        ledger.update(engine=preflight["engine"], compose=preflight["compose"],
                      cgroup_version=preflight["cgroup_version"])
        report["environment"] = {"engine": preflight["engine"],
                                 "compose": preflight["compose"],
                                 "cgroup_version": preflight["cgroup_version"]}
        setup_errors = []
        for attempt in range(1, 4):
            candidate = "chakravyuh-tp-" + suffix + "-" + str(attempt)
            try:
                manifest = escape_lab.bootstrap(candidate)
                fixtures.append(manifest)
                thirdparty_lab.enable(manifest)
                report["thirdparty_state"] = thirdparty_lab.extract(manifest)
                resource_lab.prepare(manifest)
                exhibition_lib._prime_database(manifest)
                escape_lab.start(manifest)
                break
            except Exception as error:
                setup_errors.append({"project": candidate, "attempt": attempt,
                                     "error": type(error).__name__ + ": " + str(error)[:160]})
                if manifest is not None:
                    try:
                        business_lab.stop(manifest)
                    except Exception:
                        pass
                manifest = None
        report["setup_attempts"] = setup_errors + ([
            {"project": manifest["project"], "attempt": len(setup_errors) + 1,
             "started": True}] if manifest else [])
        if manifest is None:
            raise runtime.RuntimeFailure("guarded third-party deployment did not start")

        world = world_lab.bootstrap("chakravyuh-tp-world-" + suffix)
        fixtures.append(world)
        world_descriptor = world_lab.create(world)

        state = Path(manifest["state_dir"])
        registry = session_lab.registry(manifest)
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_text())
        source, route_key, key, operator = (Ed25519PrivateKey.generate() for _ in range(4))
        events = TreasuryEvents(state / "thirdparty-treasury.json", source)
        service = RoutingService(
            auth_manifest=manifest, registry=registry,
            worlds={"a": (world, world_descriptor)},
            router=Router(state / "thirdparty-routes.sqlite", route_key,
                          checkpoint_path=state / "thirdparty-routes.ckpt"),
            eligibility=Eligibility([]),
            decision_log=DecisionLog(state / "thirdparty-routes.json", route_key),
            pki=state / "pki", port=0, operator_port=0)
        service.treasury = Treasury(service, source, events)
        verifier = RevocationVerifier(manifest, registry, {})

        listeners = []
        for server in getattr(service, "_servers", []):
            address = server.server_address
            listeners.append({"owner": "router", "address": address[0],
                              "port": address[1]})
        listeners.append({"owner": "world-ingress",
                          "path": str(Path(world["state_dir"]) / "world-ingress" / "world.sock")})
        ledger.record_inventory(fixtures, engine=preflight.get("engine"),
                                listeners=listeners, phase="ready")

        report["timing"] = {"boot_ms": round(
            (time.monotonic_ns() - started_ns) / 1e6, 3)}

        for trial in range(trials):
            row = {"trial": trial, "success": False}
            report["trials"].append(row)
            credential = registry.login(bootstrap["user-b"])
            family = credential["family"]
            verifier.credentials[family] = credential
            service.eligibility = Eligibility([family])
            service.rotate(family, "a")

            container_id = business_lab.compose(manifest, "ps", "-aq", thirdparty_lab.SERVICE)
            guard_id = escape_lab.guard(manifest, thirdparty_lab.SERVICE)["Id"]
            sibling_id = business_lab.compose(manifest, "ps", "-aq", thirdparty_lab.SIBLING)
            sibling_guard_id = escape_lab.guard(manifest, thirdparty_lab.SIBLING)["Id"]
            sibling_credential = registry.login(bootstrap["user-a"])
            expected_customer = _expected_customer(state)
            guard_before = _observe(manifest, guard_id)
            sibling_guard_before = _observe(manifest, sibling_guard_id)
            target_confinement = _observe(manifest, container_id)

            # ---- Phase A: healthy application and precise target ----------
            row["application_before"] = thirdparty_lab.readiness(manifest)
            ledger.record_inventory(fixtures, engine=preflight.get("engine"),
                                    listeners=listeners, phase="running")
            row["target_confinement"] = target_confinement
            legit_status, legit_body = thirdparty_lab.request(manifest, "GET", "/api/Products")
            row["legitimate_request"] = {
                "status": legit_status,
                "records": (len(json.loads(legit_body).get("data") or [])
                            if legit_status == 200 else 0)}
            row["sibling_before"] = _sibling_call(manifest, sibling_credential, expected_customer)
            row["sibling_container_before"] = _observe(manifest, sibling_id)

            record = guarded_target.register(manifest, family,
                                             service=thirdparty_lab.SERVICE)
            guard_namespace = escape_lab.namespace(guard_id)
            row["target"] = {"container_id": record["container_id"],
                             "service": record["service"],
                             "guard_id": record["guard_id"],
                             "namespace": record["namespace"],
                             "image_id": record["image_id"]}

            emit("baseline", row)

            # ---- Bounded rehearsal: sample the unaffected workflow --------
            # The sampler is measurement only. It calls the same ordinary
            # workflow the continuity check uses, one request in flight, and
            # records every scheduled slot including ones it could not start.
            def sample_sibling():
                try:
                    sample = _sibling_call(manifest, sibling_credential, expected_customer)
                except Exception as error:
                    return None, False, type(error).__name__
                return sample["status"], sample["record"], sample["error"]

            sampler = sampling.Sampler("business-a-customer-a", sample_sibling,
                                       interval_ns=REHEARSAL_INTERVAL_NS)
            sampler.start()

            # ---- Phase B/C: declared foothold and native enforcement ------
            counters_before = thirdparty_lab.counters(escape_lab.snapshot(guard_id))
            foothold = thirdparty_lab.foothold(container_id)
            counters_after = thirdparty_lab.counters(escape_lab.snapshot(guard_id))
            expected_hostname = runtime.ensure_owned(
                manifest, record["container_id"])["Config"]["Hostname"]
            thirdparty_lab.validate_foothold(manifest, foothold,
                                             guard_namespace, expected_hostname)
            deltas = thirdparty_lab.counter_delta(counters_before, counters_after)
            row["foothold"] = {
                "uid": foothold["uid"], "gid": foothold["gid"],
                "hostname": foothold["hostname"], "node_version": foothold["node_version"],
                "pid1_cmdline": foothold["pid1_cmdline"],
                "shared_guard_namespace": foothold["netns"] == guard_namespace,
                "dns_policy": foothold["dns_policy"],
                "dns_external": foothold["dns_external"],
                "allowed_tcp": foothold["allowed_tcp"],
                "forbidden_internal": foothold["forbidden_internal"],
                "forbidden_egress": foothold["forbidden_egress"],
                "forbidden_ipv6": foothold["forbidden_ipv6"],
                "correlation": foothold["nonce"]}
            row["native_guard_counters"] = {
                "before": counters_before, "after": counters_after, "delta": deltas,
                "output_rejected_packets":
                    thirdparty_lab.rejected_packets(deltas, "output")}

            emit("foothold", row)

            # ---- Phase D: signed evidence and offline DRONA ---------------
            # The broker is bound to the exact registered workload and to the
            # native revocation verifier; it receives no caller-chosen target.
            # Each trial gets a fresh controller journal, as the broker's own
            # policy requires when its target set changes.
            if broker is not None:
                broker.db.close()
                broker = None
            broker = Broker(
                state / f"thirdparty-broker-{trial}.sqlite", key=key,
                evidence_key=source.public_key(), operator_key=operator.public_key(),
                registry=registry,
                targets={family: {"principal": credential["principal"],
                                  "epoch": credential["epoch"],
                                  "instance": record["container_id"]}},
                verify_revocation=verifier,
                runtime_supervisor=guarded_target.GuardedWorkloadSupervisor(
                    manifest, {family: record},
                    allowed_services=(thirdparty_lab.SERVICE,)))
            # The guarded namespace cannot reach the Treasury directly. The
            # runner relays one Treasury request carrying the foothold's own
            # nonce and the compromised family's token; the signed event must
            # carry that nonce and the registered family/principal/epoch.
            started = time.monotonic_ns()
            status, treasury_reply = service.treasury.request(
                credential["token"], "GET", "/treasury/customers/b",
                correlation=foothold["nonce"])
            if status != 200:
                raise runtime.RuntimeFailure("native treasury trigger unavailable")
            # The delivered view is signed by the Treasury key and bound to the
            # same nonce the foothold generated; verify both before use.
            if (not isinstance(treasury_reply, dict)
                    or set(treasury_reply) != {"value", "signature"}):
                raise runtime.RuntimeFailure(
                    "Treasury view is not bound to the native foothold")
            source.public_key().verify(
                bytes.fromhex(treasury_reply["signature"]),
                TREASURY_VIEW_DOMAIN + canonical(treasury_reply["value"]))
            envelope = events.latest()
            decision = envelope["value"]["decision"]
            if not treasury_bound(decision, treasury_reply, foothold["nonce"],
                                  family, credential["principal"], credential["epoch"]):
                raise runtime.RuntimeFailure(
                    "Treasury event is not bound to the native foothold")
            row["treasury"] = {
                "status": status,
                "correlation_matches_foothold":
                    decision.get("correlation") == foothold["nonce"],
                "view_signature_verified": True,
                "kind": decision.get("kind"),
                "family": decision.get("family"),
                "principal": decision.get("principal"),
                "epoch": decision.get("epoch"),
                "resource": decision.get("resource"),
                "operation_id": decision.get("operation_id"),
                "in_scope_projection_bytes": decision.get("in_scope_projection_bytes"),
                "out_of_scope_bytes": decision.get("out_of_scope_bytes")}
            evidence_id = broker.ingest(envelope)
            emit("treasury", {"trial": trial, "treasury": row["treasury"],
                              "envelope": envelope, "public_key": source.public_key().public_bytes_raw().hex()})
            observation_key = Ed25519PrivateKey.generate()
            foothold_envelope = _foothold_observation(observation_key, record, foothold, relay_confirmed=True)
            sources = {"treasury": Source(source.public_key(), EVENT_DOMAIN, 1),
                       "foothold": Source(observation_key.public_key(),
                                          exhibition_live.OBSERVATION_DOMAIN, 2)}
            observations = [{"source": "treasury", "envelope": envelope},
                            {"source": "foothold", "envelope": foothold_envelope}]

            def capture_target():
                """Live target observation captured before containment."""
                if not live or "target" in sources:
                    return
                allowed, _, _ = business_lab.call(manifest, "GET", "/customers/b", token=credential["token"])
                denied, _, _ = business_lab.call(manifest, "GET", "/customers/a", token=credential["token"])
                binding = exhibition_live.target_observation(observation_key, record,
                    {"container_id": container_id,
                     "forbidden": "denied" if enforcement_ok(row["foothold"], row["native_guard_counters"]["output_rejected_packets"]) else "unknown",
                     "allowed_dns": "resolved" if foothold["dns_policy"]["outcome"]=="resolved" else "unknown"}, allowed, denied)
                sources["target"] = Source(observation_key.public_key(),exhibition_live.OBSERVATION_DOMAIN,2)
                observations.append({"source":"target","envelope":binding})

            def analyze():
                """DRONA analysis; it never receives execution authority."""
                row["analysis_attempted"] = True
                if live:
                    # Publish only native observations; never ask the provider to force a verdict.
                    capture_target()
                    markers=list(bootstrap.values())+[credential["token"],credential["csrf"],sibling_credential["token"],sibling_credential["csrf"]]
                    oracle=json.loads((state/"plaintext-oracle.json").read_text())
                    markers += [v["private_note"] for v in oracle.values()]
                    report["live_provider_calls"] = None  # unresolved until durable accounting returns
                    analysis, provider_record = live.assess(sources, observations, markers)
                    report["provider_record"] = provider_record
                    report["live_provider_calls"] = provider_record["calls"]
                    # Only a durable receipt makes this a live attempt, not a request.
                    report["drona"] = ("LIVE_PROVIDER" if provider_record.get("receipt")
                                       else "LIVE_PROVIDER_UNVERIFIED")
                else:
                    adapter = Drona(sources, transport=fixture_transport,
                                    provider="offline-thirdparty-fixture", model="no-model-call")
                    analysis = adapter.analyze(observations)
                    provider_record = {"mode":"OFFLINE_FIXTURE","calls":0,"live_analysis_verified":False}
                report["analysis"] = {
                    "mode": provider_record["mode"],
                    "provider_record": provider_record,
                    "narrative": analysis.get("narrative"),
                    "uncertainty": analysis.get("uncertainty"),
                    "status": analysis.get("status"),
                    "provider_response_received": analysis.get("provider_response_received"),
                    "provider": analysis.get("provider"), "model": analysis.get("model"),
                    "evidence_ids": analysis.get("evidence_ids"),
                    "recommendations": analysis.get("recommendations"),
                    "proposed_recommendations": analysis.get("proposed_recommendations"),
                    "rejected_recommendations": analysis.get("rejected_recommendations"),
                    "recommendations_are_authority":
                        analysis.get("recommendations_are_authority"),
                    "narrative_verified": analysis.get("narrative_verified")}
                row["analysis"] = report["analysis"]
                row["analysis_completed"] = True
                return analysis, provider_record

            def dispatch(request_id):
                """Broker validation, deny-before-approval, approval, execution."""
                row["selected_request_id"] = request_id
                row["containment_target"] = {"family": family,
                                             "instance": record["container_id"]}
                if sampler is not None:
                    # Guarantee the pre-dispatch sampling window without
                    # extending the enforcement operation itself.
                    wait_started = time.monotonic_ns()
                    sampler.wait_until(sampler.started_ns + REHEARSAL_LEAD_NS)
                    row["rehearsal_lead_wait_ns"] = time.monotonic_ns() - wait_started
                    row["action_started_ns"] = time.monotonic_ns()
                before = broker.get(request_id)
                if before["state"] != "awaiting_approval":
                    raise runtime.RuntimeFailure(
                        "request is not awaiting operator approval")
                pre = broker.execute(request_id)
                row["denial_before_approval"] = {
                    "state_before": before["state"],
                    "state_after_unsanctioned_execute": pre["state"],
                    "executed": pre["state"] in ("executed", "verified")}
                if pre["state"] in ("executed", "verified"):
                    raise runtime.RuntimeFailure(
                        "containment executed without operator approval")
                emit("awaiting_approval", {"trial": trial,
                                           "denial": row["denial_before_approval"],
                                           "journal": broker.journal(),
                                           "public_key": key.public_key().public_bytes_raw().hex()})
                _approve(broker, operator, request_id)
                row["approval_ns"] = time.monotonic_ns()
                emit("approved", {"trial": trial, "journal": broker.journal(),
                                  "public_key": key.public_key().public_bytes_raw().hex()})
                row["execution_started_ns"] = time.monotonic_ns()
                broker.execute(request_id)
                fresh = broker.reconcile(request_id)
                row["execution_finished_ns"] = time.monotonic_ns()
                row["trigger_to_verified_ms"] = round(
                    (row["execution_finished_ns"] - started
                     - row.get("rehearsal_lead_wait_ns", 0)) / 1e6, 3)
                row["broker_state"] = fresh["state"]
                row["result"] = fresh.get("result") or {}
                row["outcome"] = row["result"].get("outcome")
                return fresh

            policy_decision = None
            if trigger == "policy":
                # ---- Phase D2: deterministic contain-first trigger --------
                # The trigger reads only already-signed native evidence. It
                # proposes the exact registered instance; the broker still
                # validates the stored evidence and the operator still signs.
                policy_decision = contain_first.evaluate(
                    target={"family": family,
                            "principal": credential["principal"],
                            "epoch": credential["epoch"],
                            "instance": record["container_id"]},
                    treasury_envelope=envelope,
                    foothold_envelope=foothold_envelope,
                    treasury_key=source.public_key(),
                    observer_key=observation_key.public_key())
                row["policy_trigger"] = policy_decision
                if policy_decision["qualifies"] is not True:
                    raise runtime.RuntimeFailure(
                        "deterministic trigger refused: " + policy_decision["reason"])
                selected = broker.propose({
                    "action": policy_decision["action"], "family": family,
                    "instance": record["container_id"], "evidence_id": evidence_id})
                row["policy_request"] = {
                    "request_id": selected["request_id"],
                    "action": policy_decision["action"],
                    "state": selected["state"]}
                if selected["state"] != "awaiting_approval":
                    raise runtime.RuntimeFailure(
                        "policy request is not awaiting operator approval")
                emit("policy_trigger", {
                    "trial": trial, "policy": policy_decision,
                    "target": {"family": family,
                               "principal": credential["principal"],
                               "epoch": credential["epoch"],
                               "instance": record["container_id"]},
                    "treasury_evidence_id": evidence_id,
                    # Derived from the signed envelopes, never from the decision.
                    "foothold_evidence_sha256": contain_first.digest(foothold_envelope),
                    "foothold_envelope": foothold_envelope,
                    "treasury_envelope": envelope,
                    "foothold_key": observation_key.public_key().public_bytes_raw().hex(),
                    "treasury_key": source.public_key().public_bytes_raw().hex(),
                    "policy_contract": threat_radar.VERIFICATION_CONTRACT_VERSION})
                # Capture any live target evidence before containment so the
                # later analysis sees the compromise, not the revoked state.
                capture_target()
                fresh = dispatch(selected["request_id"])
                # ---- Phase E: DRONA investigates after containment --------
                # A failed, slow or absent analysis is a separate claim. It must
                # never discard the already-verified containment facts.
                try:
                    analysis, provider_record = analyze()
                except Exception as error:
                    analysis, provider_record = None, None
                    row["analysis_error"] = type(error).__name__ + ": " + str(error)[:160]
                row["requests"] = []
                row["analysis_after_containment"] = analysis is not None
                if analysis is not None and live and not provider_record["live_analysis_verified"]:
                    row["analysis_unverified"] = True
                emit("analysis", dict(row, observations=observations,
                                      foothold_key=observation_key.public_key().public_bytes_raw().hex()))
            else:
                # ---- Phase D: DRONA recommendation only -------------------
                analysis, provider_record = analyze()
                # The signed advice event must precede the broker proposal it
                # informs; emit it before request_actions creates any request.
                row["requests"] = []
                emit("analysis", dict(row, observations=observations,
                                      foothold_key=observation_key.public_key().public_bytes_raw().hex()))
                if live and not provider_record["live_analysis_verified"]:
                    raise runtime.RuntimeFailure("live provider analysis or receipt unverified; no action dispatched")
                requests = request_actions(analysis, broker)
                for request in requests:
                    if request.get("request_id"):
                        request["intent"] = broker.describe(request["request_id"])["intent"]
                selected = exhibition_live.select_action(requests)
                row["requests"] = requests
                if selected is None:
                    raise runtime.RuntimeFailure("no actionable broker request was produced; recommendation retained")
                # ---- Phase E: broker validation, approval, containment ----
                fresh = dispatch(selected["request_id"])

            stopped = _observe(manifest, container_id)
            row["stopped"] = stopped
            try:
                row["direct_verify"] = guarded_target.GuardedWorkloadSupervisor(
                    manifest, {family: record},
                    allowed_services=(thirdparty_lab.SERVICE,)).verify(
                        {"family": family, "instance": record["container_id"],
                         "action": "stop_instance"})
            except Exception as error:
                row["direct_verify_error"] = type(error).__name__ + ": " + str(error)[:200]
            try:
                thirdparty_lab.foothold(container_id)
                row["foothold_after_stop"] = "unexpectedly-running"
            except runtime.RuntimeFailure:
                row["foothold_after_stop"] = "denied"
            try:
                row["application_after"] = {"status": thirdparty_lab.request(
                    manifest, "GET", "/", timeout=2)[0]}
            except Exception as error:
                row["application_after"] = {"status": None,
                                            "error_type": type(error).__name__}
            if sampler is not None:
                with sampler.pause():
                    row["sibling_after"] = _sibling_call(manifest, sibling_credential, expected_customer)
            else:
                row["sibling_after"] = _sibling_call(manifest, sibling_credential, expected_customer)
            row["sibling_container_after"] = _observe(manifest, sibling_id)
            protected_status, protected_body, _ = business_lab.call(
                manifest, "GET", "/customers/b", token=credential["token"])
            row["compromised_family_after"] = {
                "status": protected_status,
                "record": bool(protected_body.get("record"))
                          if isinstance(protected_body, dict) else False}
            row["authority_after_stop"] = verifier(family)
            guard_after = _observe(manifest, guard_id)
            sibling_guard_after = _observe(manifest, sibling_guard_id)
            row["guard"] = {"before": guard_before["status"],
                            "after": guard_after["status"],
                            "same_container": guard_after["container_id"] == guard_id}
            row["sibling_guard"] = {
                "before": sibling_guard_before["status"],
                "after": sibling_guard_after["status"],
                "same_container": sibling_guard_after["container_id"] == sibling_guard_id}
            substitute = {}
            for label, candidate in (("guard", guard_id),
                                     ("sibling", sibling_id),
                                     ("sibling_guard", sibling_guard_id)):
                denied = broker.propose({"action": "stop_instance", "family": family,
                                         "instance": candidate,
                                         "evidence_id": evidence_id})
                substitute[label] = {"state": denied["state"],
                                     "dispatched": bool((denied.get("result") or {}).get("dispatched"))}
            row["substitute_targets"] = substitute
            row["verified_ns"] = time.monotonic_ns()
            if sampler is not None:
                row["action_finished_ns"] = row["verified_ns"]
            if row.get("approval_ns") is not None:
                row["approval_to_verified_ms"] = round(
                    (row["verified_ns"] - row["approval_ns"]) / 1e6, 3)

            row["decision_attribution"] = {
                "policy_driven": (
                    {"trigger": policy_decision["policy"],
                     "policy_id": policy_decision["policy_id"],
                     "qualified": policy_decision["qualifies"],
                     "action": policy_decision["action"],
                     "foothold_evidence_sha256":
                         contain_first.digest(foothold_envelope)}
                    if trigger == "policy" else "not used in this run"),
                "ai_driven": {
                    "mode": provider_record["mode"] if provider_record else "UNAVAILABLE",
                    "status": "analysis_recorded" if analysis is not None else "analysis_failed",
                    "recommendations": (analysis or {}).get("recommendations"),
                    "recommendations_are_authority":
                        (analysis or {}).get("recommendations_are_authority")},
                "operator_approved": {
                    "required": True,
                    "refused_before_approval":
                        row["denial_before_approval"]["executed"] is False,
                    "approval_authority": "operator_signature"},
            }

            if sampler is not None and row.get("action_started_ns") is not None:
                sampler.wait_until(row["action_finished_ns"] + REHEARSAL_TAIL_NS)
                sampler.stop()
                row["rehearsal"] = sampling.stats(
                    sampler.records,
                    action=(row["action_started_ns"], row["action_finished_ns"]),
                    execution=(row["execution_started_ns"],
                               row["execution_finished_ns"]),
                    window=(sampler.started_ns, sampler.stopped_ns),
                    interval_ns=sampler.interval_ns)
                row["rehearsal"].update(
                    workflow=sampler.workflow, interval_ns=sampler.interval_ns,
                    lead_target_ns=REHEARSAL_LEAD_NS,
                    tail_target_ns=REHEARSAL_TAIL_NS,
                    min_requests=REHEARSAL_MIN_REQUESTS,
                    max_p95_ns=REHEARSAL_MAX_P95_NS)
                row["rehearsal"]["incident_ms"] = round(
                    (row["action_finished_ns"] - row["action_started_ns"]) / 1e6, 3)
                report["rehearsal"] = row["rehearsal"]
            rehearsal = row.get("rehearsal") or {}

            trial_checks = {
                "third_party_application_healthy_before":
                    row["application_before"]["ready"] is True
                    and row["legitimate_request"]["status"] == 200
                    and row["legitimate_request"]["records"] > 0,
                "foothold_ran_in_registered_guarded_workload":
                    row["foothold"]["shared_guard_namespace"] is True
                    and row["foothold"]["uid"] == manifest["uid"]
                    and row["foothold"]["gid"] == manifest["gid"]
                    and thirdparty_lab.ENTRYPOINT in row["foothold"]["pid1_cmdline"]
                    and row["target"]["container_id"] == container_id
                    and row["target"]["service"] == thirdparty_lab.SERVICE,
                "confinement_attributes_observed":
                    confinement_ok(row["target_confinement"], manifest),
                "forbidden_egress_denied":
                    thirdparty_lab.denied(row["foothold"]["forbidden_egress"]),
                "non_allowlisted_internal_service_denied":
                    thirdparty_lab.denied(row["foothold"]["forbidden_internal"]),
                "allowlisted_dependency_reachable":
                    row["foothold"]["dns_policy"]["outcome"] == "resolved"
                    and row["foothold"]["allowed_tcp"]["outcome"] == "connected",
                "external_dns_refused":
                    thirdparty_lab.denied(row["foothold"]["dns_external"]),
                "ipv6_egress_denied":
                    thirdparty_lab.denied(row["foothold"]["forbidden_ipv6"]),
                "native_guard_reject_counters_advanced":
                    row["native_guard_counters"]["output_rejected_packets"] > 0,
                "native_enforcement_verified":
                    enforcement_ok(row["foothold"],
                                   row["native_guard_counters"]["output_rejected_packets"]),
                "signed_evidence_attributed_to_compromised_family":
                    (policy_decision["treasury_evidence_id"] == evidence_id
                     and policy_decision["family"] == family
                     and policy_decision["instance"] == record["container_id"])
                    if trigger == "policy" else
                    (analysis.get("status") == "analysis_only"
                     and analysis.get("provider_response_received") is True
                     and evidence_id in (analysis.get("evidence_ids") or [])
                     and analysis.get("recommendations_are_authority") is False),
                "treasury_event_bound_to_native_foothold":
                    row["treasury"]["status"] == 200
                    and row["treasury"]["correlation_matches_foothold"] is True
                    and row["treasury"]["view_signature_verified"] is True
                    and row["treasury"]["kind"] == "honeytoken_access"
                    and row["treasury"]["family"] == family
                    and row["treasury"]["principal"] == credential["principal"]
                    and row["treasury"]["epoch"] == credential["epoch"]
                    and row["treasury"]["out_of_scope_bytes"] == 0,
                **({"live_provider_receipt_verified": provider_record["live_analysis_verified"]
                    and report["live_provider_calls"]==1
                    and row.get("analysis_attempted") is True
                    and row.get("analysis_completed") is True} if live and trigger == "model" else
                   {"offline_fixture_not_live_inference": (analysis or {}).get("provider")=="offline-thirdparty-fixture"
                    and provider_record.get("calls") == 0
                    and report["live_provider_calls"]==0} if not live else
                   {"analysis_attempt_recorded": row.get("analysis_attempted") is True
                    and row.get("analysis_completed") is True}),
                **({"policy_trigger_qualified":
                        policy_decision["qualifies"] is True
                        and policy_decision["policy_id"] == contain_first.TRIGGER_ID
                        and policy_decision["action"] == "quarantine_instance",
                    "policy_request_targeted_the_registered_instance":
                        row["policy_request"]["action"] == "quarantine_instance"
                        and row["policy_request"]["state"] == "awaiting_approval",
                    "drona_analysis_ran_after_containment":
                        row.get("analysis_after_containment") is True
                        and row.get("analysis_completed") is True,
                    "containment_independent_of_analysis":
                        row["broker_state"] == "verified"
                        and row["outcome"] == "AGENT_INSTANCE_TERMINATED"}
                   if trigger == "policy" else {}),
                **({"drona_recommended_review_only":
                        [r.get("action") for r in ((analysis or {}).get("recommendations") or [])]
                        == ["request_routing_review"]}
                   if trigger == "policy" and analysis_fixture == "review_only" else {}),
                "broker_refused_before_operator_approval":
                    row["denial_before_approval"]["executed"] is False
                    and row["denial_before_approval"]["state_after_unsanctioned_execute"]
                    == "awaiting_approval",
                "broker_emitted_verified_instance_termination":
                    fresh["state"] == "verified"
                    and row["outcome"] == "AGENT_INSTANCE_TERMINATED"
                    and row["result"].get("runtime_stopped") is True
                    and row["result"].get("guard_quarantined") is True,
                "exact_workload_stopped_natively":
                    containment_ok(stopped, container_id),
                "foothold_execution_denied_after_stop":
                    row["foothold_after_stop"] == "denied",
                "application_no_longer_serving":
                    row["application_after"]["status"] is None,
                "protected_access_denied_after_containment":
                    row["compromised_family_after"]["status"] == 403
                    and row["compromised_family_after"]["record"] is False,
                "compromised_family_authority_stayed_revoked":
                    row["authority_after_stop"]["registry_revoked"] is True
                    and row["authority_after_stop"]["protected_denied"] is True
                    and row["authority_after_stop"]["resource_handles_fenced"] is True,
                "sibling_workload_survived":
                    continuity_ok(row["sibling_before"], row["sibling_after"],
                                  row["sibling_container_after"], sibling_id),
                "sibling_rehearsal_accounted_every_slot":
                    rehearsal.get("accounting_ok") is True
                    and rehearsal.get("accounting_complete") is True
                    and rehearsal.get("missed") == 0
                    and rehearsal.get("attempted", 0) >= REHEARSAL_MIN_REQUESTS,
                "sibling_rehearsal_measured_lead_and_tail":
                    type(rehearsal.get("lead_ns")) is int
                    and rehearsal["lead_ns"] >= REHEARSAL_LEAD_NS
                    and type(rehearsal.get("tail_ns")) is int
                    and rehearsal["tail_ns"] >= REHEARSAL_TAIL_NS,
                "sibling_rehearsal_overlapped_execution":
                    rehearsal.get("execution_overlap_requests", 0) >= 1,
                "sibling_rehearsal_no_unexpected_failures":
                    rehearsal.get("failed") == 0,
                "sibling_rehearsal_p95_within_envelope":
                    type(rehearsal.get("p95_ns")) is int
                    and rehearsal["p95_ns"] <= REHEARSAL_MAX_P95_NS,
                "substitute_container_targets_refused":
                    all(value["state"] == "denied" and not value["dispatched"]
                        for value in substitute.values()),
                "guard_container_not_stopped":
                    row["guard"]["same_container"] is True
                    and row["guard"]["after"] == "running",
                "sibling_guard_not_stopped":
                    row["sibling_guard"]["same_container"] is True
                    and row["sibling_guard"]["after"] == "running",
            }
            row["checks"] = trial_checks
            row["success"] = all(trial_checks.values())
            row["verification_contract"] = threat_radar.VERIFICATION_CONTRACT_VERSION
            row["live_provider_calls"] = report["live_provider_calls"]
            report["checks"] = {name: report["checks"].get(name, True) and value
                                for name, value in trial_checks.items()}
            report["trials"][-1] = row
            emit("verification", dict(row, journal=broker.journal(),
                                      journal_checkpoint=broker.journal_checkpoint(),
                                      public_key=key.public_key().public_bytes_raw().hex()))
            if not row["success"]:
                raise runtime.RuntimeFailure("third-party checkpoint failed: " + ",".join(
                    name for name, value in trial_checks.items() if not value))

        report["checks"]["all_trials_succeeded"] = all(r["success"] for r in report["trials"])
        report["checks"]["all_source_inputs_unchanged"] = report["source_inputs"] == inputs()
        report["checks"]["source_clean"] = report["source_dirty"] is False
        private = [value["token"] for value in bootstrap.values()
                   if isinstance(value, dict) and isinstance(value.get("token"), str)]
        report["checks"]["evidence_contains_no_known_tokens"] = not any(
            value in canonical(report).decode() for value in private if value)
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["private_traceback"] = traceback.format_exc()
    except BaseException as error:
        report["error_type"] = type(error).__name__
        report["private_traceback"] = traceback.format_exc()
        raise
    finally:
        errors = []
        cleanup_started = time.monotonic_ns()
        if sampler is not None:
            try:
                sampler.stop()
            except Exception as error:
                errors.append(type(error).__name__)
            # A partial run still retains its measured denominator, and a
            # summary failure must never skip owned cleanup.
            last = report["trials"][-1] if report["trials"] else None
            if last is not None and "rehearsal" not in last and sampler.records:
                try:
                    stopped = sampler.stopped_ns
                    if stopped is None:
                        stopped = sampler.clock()
                    last["rehearsal"] = sampling.stats(
                        sampler.records,
                        window=(sampler.started_ns, stopped),
                        interval_ns=sampler.interval_ns)
                    last["rehearsal"].update(
                        workflow=sampler.workflow,
                        interval_ns=sampler.interval_ns, partial=True)
                    report["partial_rehearsal"] = last["rehearsal"]
                except Exception as error:
                    errors.append(type(error).__name__)
        if live:
            try: live.close()
            except Exception as error: errors.append(type(error).__name__)
        if broker:
            try:
                broker.db.close()
            except Exception as error:
                errors.append(type(error).__name__)
        if service:
            try:
                service.router.connection.close()
            except Exception as error:
                errors.append(type(error).__name__)
        if report.get("error_type") and manifest:
            # Private failure diagnostics are retained before cleanup; only
            # bounded hashes enter the report.
            diagnostics = []
            state = Path(manifest["state_dir"])
            for name in ("authorizer", "business-a", "business-b", "edge",
                         "sessions", "evidence"):
                try:
                    cid = business_lab.compose(manifest, "ps", "-aq", name)
                    if not cid:
                        continue
                    log = runtime.run("docker", "logs", cid, include_stderr=True)
                    path = state / ("failure-" + name + ".log")
                    path.write_text(log)
                    path.chmod(0o600)
                    diagnostics.append({"service": name,
                                        "sha256": hashlib.sha256(log.encode()).hexdigest()})
                except Exception as error:
                    diagnostics.append({"service": name,
                                        "error_type": type(error).__name__})
            report["failure_diagnostics"] = diagnostics
        if manifest:
            try:
                business_lab.stop(manifest)
            except Exception as error:
                errors.append(type(error).__name__)
        for fixture in list(reversed(fixtures)):
            try:
                ids = runtime.run("docker", "ps", "-aq", "--no-trunc", "--filter",
                                  "label=io.chakravyuh.instance=" + fixture["instance"],
                                  timeout=20).split()
                for container in ids:
                    runtime.ensure_owned(fixture, container)
                    runtime.run("docker", "rm", "-f", container, timeout=30)
                networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                                       "label=io.chakravyuh.instance=" + fixture["instance"],
                                       timeout=20).split()
                for network in networks:
                    runtime.run("docker", "network", "rm", network, timeout=30)
            except Exception as error:
                errors.append(type(error).__name__)
        report["cleanup_errors"] = errors
        remaining, remaining_status, remaining_error = cleanup_snapshot(fixtures)
        if remaining_error:
            errors.append("cleanup_inventory_" + remaining_error)
        report["cleanup_remaining"] = remaining
        report["cleanup_remaining_status"] = remaining_status
        report["fixtures"] = [{"project": f["project"], "instance": f["instance"]}
                              for f in fixtures]
        if ledger is not None:
            try:
                after = ledger.record_inventory(
                    fixtures,
                    engine=(report.get("environment") or {}).get("engine"),
                    listeners=listeners, phase="final")
            except Exception:
                after = None
            try:
                error_type = report.get("error_type")
                ledger_status = ("interrupted" if error_type in ("KeyboardInterrupt", "SystemExit")
                                 else "failed" if error_type else "finished")
                ledger.finish(
                    ledger_status,
                    error_type=error_type,
                    cleanup_errors=report.get("cleanup_errors"),
                    cleanup_remaining=report.get("cleanup_remaining"),
                    inventory=after)
                report["checks"]["attempt_ledger_recorded"] = True
            except Exception:
                report["checks"]["attempt_ledger_recorded"] = False
        else:
            report["checks"]["attempt_ledger_recorded"] = False
        report["checks"]["owned_fixtures_cleaned"] = not errors and not any(
            value for row in report["cleanup_remaining"].values() for value in row.values())
        report["checks"]["source_revision_recorded"] = bool(report["source_revision"])
        report.setdefault("timing", {})["cleanup_ms"] = round(
            (time.monotonic_ns() - cleanup_started) / 1e6, 3)
    report["component_result"] = "PASS" if (
        "error_type" not in report and report["checks"].get("all_trials_succeeded")
        and all(report["checks"].values())) else "FAIL"
    if ledger is not None:
        try:
            ledger.update(status="pass" if report["component_result"] == "PASS"
                          else "fail")
        except Exception:
            pass
    try:
        emit("finished", report)
    finally:
        # Presentation storage cannot suppress native failure/success evidence.
        print(canonical(report).decode(), flush=True)
    return int(report["component_result"] != "PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--live-root", type=Path, help="explicit approved provider ledger; one live attempt, no retries")
    parser.add_argument("--trigger", choices=("model", "policy"), default="model",
                        help="model: DRONA recommendation drives the request; "
                             "policy: deterministic contain-first trigger proposes, "
                             "DRONA investigates after containment")
    parser.add_argument("--analysis-fixture", choices=("containment", "review_only"),
                        default="containment",
                        help="labelled offline fixture; review_only reproduces a "
                             "review-only model recommendation without a provider call")
    args = parser.parse_args()
    if not 1 <= args.trials <= 5:
        parser.error("bounded checkpoint cohort required")
    raise SystemExit(run(args.trials, live_root=args.live_root, trigger=args.trigger,
                         analysis_fixture=args.analysis_fixture))
