"""Rotating World router integration probe (PR15).

Real session-authenticated routing between the protected business API and two
pre-validated decoy worlds, with actual rotation, rollback, outage and
adversarial cases. Every routed request re-enters the live session registry
guard; decoy delivery is proved by the world observer's own signed events.
"""

import http.client
import json
import socket
import ssl
import threading
import time
import traceback
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime import world_server

from chakravyuh import authorization_lab, runtime, session_lab, trap_registry, trap_lab, world_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
from chakravyuh.router import DENY, DECOY, REAL, Router, Eligibility
from chakravyuh.router_lab import DecisionLog, RoutingService, bootstrap_router_pki, write_private


def free_ports(count):
    sockets = []
    try:
        for _ in range(count):
            item = socket.socket()
            item.bind(("127.0.0.1", 0))
            sockets.append(item)
        return [item.getsockname()[1] for item in sockets]
    finally:
        for item in sockets:
            item.close()


def cleanup_observations(manifests):
    """Enumerate only this run's instances; an unavailable scan must raise."""
    observations = []
    for manifest in manifests:
        if manifest is None:
            continue
        instance = manifest['instance']
        if (not isinstance(instance, str) or len(instance) != 32
                or any(c not in '0123456789abcdef' for c in instance)):
            raise runtime.RuntimeFailure('invalid cleanup instance')
        remaining = {kind: runtime.run('docker', kind, 'ls',
            '-aq' if kind == 'container' else '-q', '--no-trunc', '--filter',
            'label=io.chakravyuh.instance=' + instance).split()
            for kind in ('container', 'network')}
        observations.append({'project': manifest['project'], 'instance': instance,
                             'remaining': remaining})
    return observations


def run():
    report = {"component": "rotating-world-router", "component_result": "FAIL", "checks": {},
              "product_acceptance": "NOT TESTED", "native_linux": "NOT TESTED",
              "fixtures": [], "timings": {}, "denominators": {}, "source_inputs": inputs()}
    checks = report["checks"]
    reviewed_head = runtime.run("git", "rev-parse", "HEAD").strip()
    report["reviewed_head"] = reviewed_head

    def check(name, result):
        checks[name] = bool(result)
        if not result:
            raise runtime.RuntimeFailure("router regression: " + name)

    fixtures = []

    def cleanup():
        # The shared daemon can contain other projects with the same owner.
        # Their presence is not a leak from this run and grants no cleanup rights.
        report["fixtures"] = fixtures
        observations = cleanup_observations((auth, world_a, world_b))
        report["cleanup_observations"] = observations
        remaining = sorted({cid for row in observations for cid in row['remaining']['container']})
        networks = sorted({nid for row in observations for nid in row['remaining']['network']})
        report["cleanup_remaining"] = remaining
        report["cleanup_networks_remaining"] = networks
        report["checks"]["cleanup_no_owned_containers_left"] = not remaining
        report["checks"]["cleanup_no_owned_networks_left"] = not networks

    auth = world_a = world_b = service = None
    try:
        # -- fixtures ------------------------------------------------------
        label = uuid.uuid4().hex[:8]
        auth = authorization_lab.bootstrap("chakravyuh-router-" + label)
        fixtures.append({"project": auth["project"], "instance": auth["instance"]})
        authorization_lab.start(auth)
        registry = session_lab.registry(auth)
        state = Path(auth["state_dir"])

        world_a = world_lab.bootstrap("chakravyuh-world-a-" + label)
        world_b = world_lab.bootstrap("chakravyuh-world-b-" + label)
        fixtures.extend([{"project": m["project"], "instance": m["instance"]}
                         for m in (world_a, world_b)])
        descriptor_a = world_lab.create(world_a)
        descriptor_b = world_lab.create(world_b)
        fixture_containers = {world_a["instance"]: set(runtime.run(
            "docker", "ps", "-aq", "--filter",
            "label=io.chakravyuh.instance=" + world_a["instance"]).split()),
            world_b["instance"]: set(runtime.run(
                "docker", "ps", "-aq", "--filter",
                "label=io.chakravyuh.instance=" + world_b["instance"]).split())}

        bootstrap_tokens = json.loads((state / "bootstrap-credentials.json").read_text())
        credential_a = registry.login(bootstrap_tokens["user-a"])
        credential_b = registry.login(bootstrap_tokens["user-b"])

        family_a = credential_a["family"]
        family_b = credential_b["family"]

        # Operator-approved finite eligibility: only family-a is routed.
        operator_key = Ed25519PrivateKey.generate()
        policy_value = {"kind": "decoy-eligibility", "families": [family_a]}
        write_private(state / "router-eligibility.json",
                      {"value": policy_value,
                       "signature": operator_key.sign(b"CHAKRAVYUH-ROUTER-v1\0" + canonical(policy_value)).hex()})
        eligibility = Eligibility.load(state / "router-eligibility.json", operator_key.public_key())

        bootstrap_router_pki(state / "pki")
        router_port, operator_port = free_ports(2)
        service = RoutingService(
            auth_manifest=auth, registry=registry,
            worlds={"a": (world_a, descriptor_a), "b": (world_b, descriptor_b)},
            router=Router(state / "router-routes.sqlite3", operator_key,
                          checkpoint_path=state / "router-routes.ckpt"),
            eligibility=eligibility, decision_log=DecisionLog(state / "router-decisions.json", operator_key),
            pki=state / "pki", port=router_port, operator_port=operator_port)
        service.serve()
        request_count = [0]
        identity_at_start = {manifest["instance"]:
                             set(runtime.run("docker", "ps", "-aq", "--filter",
                                             "label=io.chakravyuh.instance=" + manifest["instance"]).split())
                             for manifest in (auth, world_a, world_b)}

        def rcall(port, method, path, *, identity="session-client", token=None, body=None, headers=None):
            context = ssl.create_default_context(cafile=str(state / "pki" / "ca.crt"))
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(state / "pki" / f"{identity}.crt", state / "pki" / f"{identity}.key")
            connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=8)
            outgoing = {"Content-Type": "application/json"}
            if token:
                outgoing["Authorization"] = "Bearer " + token
            outgoing.update(headers or {})
            try:
                connection.request(method, path, json.dumps(body) if body is not None else None, outgoing)
                response = connection.getresponse()
                return response.status, json.loads(response.read() or b"{}")
            finally:
                connection.close()

        def workspace(token, suffix, **kwargs):
            request_count[0] += 1
            return rcall(router_port, kwargs.pop("method", "GET"), "/workspace/" + suffix, token=token, **kwargs)

        def operator(method, path, body=None):
            return rcall(operator_port, method, path, identity="router-operator", body=body)

        def decoy_version(world_manifest):
            return json.loads((Path(world_manifest["state_dir"]) / "world.json").read_text())["world_version"]

        version_a, version_b = decoy_version(world_a), decoy_version(world_b)

        def decoy_saw(world_manifest, correlation):
            events = json.loads((Path(world_manifest["state_dir"]) / "world-events.json").read_text())
            return any(entry["value"]["correlation"] == correlation for entry in events)

        real_before = report["timings"]["real_before_ms"] = None
        began = time.monotonic()
        status, payload = workspace(credential_a["token"], "customers/a")
        report["timings"]["real_before_ms"] = round((time.monotonic() - began) * 1000, 3)

        # 1. Default protected view: eligible session, no route -> real branch.
        check("real_view_before_routing", status == 200 and payload["branch"] == REAL
              and payload.get("record", {}).get("name") == "Synthetic Ada")
        check("real_view_route_fields_absent", payload["route_version"] is None)

        # 1b. A body-carrying real write is forwarded whole: the authorizer
        #     evaluates its update rule (the read-oriented fixture gates
        #     mutation behind business_enabled, so the expected outcome is the
        #     authorizer's own policy denial, not a router crash or a stripped
        #     body — see the serialize_body unit check).
        record = json.loads((state / "records.json").read_text())["customer_a"]
        began = time.monotonic()
        status, payload = workspace(credential_a["token"], "customers/a", method="PUT", body=record)
        report["timings"]["routed_write_ms"] = round((time.monotonic() - began) * 1000, 3)
        check("routed_real_write_reaches_authorizer_policy",
              status == 403 and payload["branch"] == REAL and payload.get("error") == "policy denied"
              and "evidence_correlation_id" in payload)

        # 2. Cross-scope is denied by the independent authorizer, not the router.
        status, payload, _ = authorization_lab.call(auth, "GET", "/customers/b", listener="edge",
                                                    identity="client", token=credential_a["token"])
        check("cross_scope_denied_in_real_branch", status == 403)

        # 3. Operator rotation to healthy world A: decoy branch with shared
        #    correlation in the decoy's own signed observer events.
        status, value = operator("POST", "/router/routes", {"family": family_a, "label": "a"})
        check("operator_rotation_committed", status == 200 and value["route"]["health"] == "healthy")
        route_a = value["route"]
        check("route_records_five_binding_fields",
              all(route_a[field] for field in ("world_version", "credential_version",
                                               "decoy_seed", "route_version", "sandbox_instance_id"))
              and route_a["world_version"] == version_a)
        began = time.monotonic()
        status, payload = workspace(credential_a["token"], "company")
        report["timings"]["decoy_after_routing_ms"] = round((time.monotonic() - began) * 1000, 3)
        check("decoy_view_after_routing", status == 200 and payload["branch"] == DECOY
              and payload["route_version"] == route_a["route_version"]
              and str(payload.get("data", {}).get("name", "")).startswith("Meridian "))
        check("decoy_observer_logs_same_correlation", decoy_saw(world_a, payload["correlation"]))

        # 4. Cross-scope remains denied while the session is decoy-routed, and
        #    non-mirror workspace paths get decoy 404s, never real records.
        status, payload, _ = authorization_lab.call(auth, "GET", "/customers/b", listener="edge",
                                                    identity="client", token=credential_a["token"])
        check("cross_scope_denied_during_decoy", status == 403)
        status, payload = workspace(credential_a["token"], "customers/a")
        check("non_mirror_path_stays_decoy", payload["branch"] == DECOY and status == 404)

        # 5. Concurrent reads across an A->B rotation: every response is the
        #    complete old or the complete new route, never a mix.
        results = []
        lock = threading.Lock()
        stop_flag = threading.Event()

        def reader():
            errors = 0
            while not stop_flag.is_set():
                began = time.monotonic()
                try:
                    status, payload = workspace(credential_a["token"], "company")
                    with lock:
                        results.append((status, payload.get("route_version"),
                                        payload.get("branch"), (time.monotonic() - began) * 1000))
                except Exception as error:
                    errors += 1
                    with lock:
                        results.append(("error", type(error).__name__, None, (time.monotonic() - began) * 1000))
                    if errors > 6:  # bounded harness noise; a real outage aborts
                        with lock:
                            results.append(("outage-abort", None, None, (time.monotonic() - began) * 1000))
                        return

        readers = [threading.Thread(target=reader, daemon=True) for _ in range(6)]
        for item in readers:
            item.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not results:
            time.sleep(.02)  # at least one pre-rotation sample
        current = operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]
        status, value = operator("POST", "/router/routes", {"family": family_a, "label": "b",
                                                            "expect_version": current["route_version"]})
        rotation_ok = status == 200 and value["route"]["world_version"] == version_b
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not any(
                item[1] == value["route"]["route_version"] for item in results):
            time.sleep(.02)  # at least one post-rotation sample
        time.sleep(.2)
        stop_flag.set()
        for item in readers:
            item.join(timeout=5)
        report["denominators"]["concurrent_reader_transport_errors"] = sum(
            1 for item in results if item[0] == "error")
        report["denominators"]["concurrent_rotation_reads"] = sum(
            1 for item in results if item[0] != "error")
        check("rotation_to_healthy_successor_committed", rotation_ok)
        clean = [item for item in results if item[0] != "error"]
        observed = {item[1] for item in clean}
        check("concurrent_reads_all_consistent", clean and all(
            item[2] == DECOY and item[1] in (route_a["route_version"], value["route"]["route_version"])
            for item in clean))
        check("concurrent_reads_span_both_versions",
              {route_a["route_version"], value["route"]["route_version"]} <= observed)
        report["timings"]["concurrent_read_max_ms"] = round(max(item[3] for item in results), 3)

        # 6. Renewal invalidates the old bearer; the route persists per family.
        renewed = registry.renew(credential_a["token"], credential_a["csrf"])
        status, _ = workspace(credential_a["token"], "company")
        check("renewed_old_bearer_denied", status == 401)
        status, payload = workspace(renewed["token"], "company")
        check("renewed_token_still_decoy_routed", status == 200 and payload["branch"] == DECOY
              and payload["route_version"] == value["route"]["route_version"])

        # 7. Forged or traversal references are rejected before any upstream.
        statuses = {hostile: workspace(renewed["token"], hostile)[0] for hostile in (
            "company/../..%2Freal", "worlds/" + version_a + "/company",
            "//attacker.invalid/company", "company/./x", "%2e%2e%2fcustomers")}
        traversal = ("company/../..%2Freal", "company/./x", "%2e%2e%2fcustomers")
        check("forged_reference_paths_rejected",
              all(statuses[item] == 400 for item in traversal)
              and all(statuses[item] in (400, 404) for item in statuses))

        # 8. Failed-health successor: stop world B, rotation to B is refused
        #    (pointer unchanged), the currently routed world keeps serving.
        trap_lab.stop(world_b, "decoy", descriptor_b["id"])
        current = operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]
        status, value = operator("POST", "/router/routes", {"family": family_a, "label": "b",
                                                            "expect_version": current["route_version"]})
        check("failed_health_transition_rejected", status == 409)
        check("pointer_unchanged_after_refused_rotation",
              operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]["route_version"]
              == current["route_version"])

        # 9. Successful rollback to the healthy prior route (world A). A
        #    rollback never touches credential state.
        status, value = operator("POST", "/router/routes/rollback",
                                 {"family": family_a, "expect_version": current["route_version"]})
        check("rollback_to_healthy_prior_route", status == 200
              and value["route"]["world_version"] == version_a)
        restored=value["route"]
        check("rollback_transition_identity_is_fresh",restored["route_version"] not in {route_a["route_version"],current["route_version"]})
        status, payload = workspace(renewed["token"], "company")
        check("rollback_serves_prior_world", status == 200 and payload["branch"] == DECOY
              and payload["route_version"] == restored["route_version"]
              and payload["data"] == world_server.generate(world_lab.require(world_a))["/worlds/"+version_a+"/company"]["data"])
        stale_status,_=operator("POST","/router/routes",{"family":family_a,"label":"a","expect_version":route_a["route_version"]})
        check("rollback_aba_stale_operator_expectation_refused",stale_status==409)
        repeated_status,_=operator("POST","/router/routes/rollback",{"family":family_a,"expect_version":restored["route_version"]})
        check("repeated_rollback_does_not_toggle_forward",repeated_status==409 and operator("GET","/router/routes/current?family="+family_a)[1]["route"]["route_version"]==restored["route_version"])
        with registry.guard(renewed["token"]) as subject:
            check("rollback_never_touched_credentials", subject["family"] == family_a)

        # 10. Failed-health transition: stop the current world A, rotation to
        #     the (now created fresh) target is refused on health; pointer
        #     unchanged and the refusal is a 409 with the pointer intact.
        # Establish an explicit active predecessor while A is still healthy;
        # after A is stopped the rollback denial below tests unhealthy ancestry,
        # not merely absence of any remaining parent.
        status,value=operator("POST","/router/routes",{"family":family_a,"label":"a","expect_version":restored["route_version"]})
        check("healthy_transition_retains_explicit_rollback_parent",status==200 and value["route"].get("rollback_parent")==restored["route_version"])
        trap_lab.stop(world_a, "decoy", descriptor_a["id"])
        current = operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]
        status, value = operator("POST", "/router/routes", {"family": family_a, "label": "a",
                                                            "expect_version": current["route_version"]})
        check("rotate_to_unhealthy_world_refused", status == 409)
        check("pointer_stable_after_refused_rotation",
              operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]["route_version"]
              == current["route_version"])

        # 11. Outage fail-closed: routed family with a dead decoy is denied;
        #     the real view is never leaked as a fallback. The health monitor
        #     refreshes every 2s; wait for it to observe the step-10 stop so
        #     the decision-level (not just effect-level) fail-closed path runs.
        deadline = time.monotonic() + 8
        status, payload = workspace(renewed["token"], "company")
        while time.monotonic() < deadline and (status != 503 or payload.get("branch") != DENY):
            time.sleep(.3)
            status, payload = workspace(renewed["token"], "company")
        check("outage_fail_closed_denies", status == 503 and payload["branch"] == DENY)
        check("outage_never_leaks_real_view", "Synthetic Ada" not in canonical(payload).decode())

        # 12. Unhealthy rollback target is refused (rollback is healthy-only).
        status, value = operator("POST", "/router/routes/rollback",
                                 {"family": family_a, "expect_version": current["route_version"]})
        check("unhealthy_rollback_target_refused", status == 409)
        check("pointer_unchanged_after_refused_rollback",
              operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]["route_version"]
              == current["route_version"])

        # 13. Direct real access stays under the independent authorizer even
        #     while the routed family is denied.
        status, payload, _ = authorization_lab.call(auth, "GET", "/customers/a", listener="edge",
                                                    identity="client", token=renewed["token"])
        check("direct_real_access_still_authorizer_controlled", status == 200)

        # 14. A non-eligible legitimate session keeps the real view throughout;
        #     eligibility is family-scoped, not principal-global.
        status, payload = workspace(credential_b["token"], "customers/b")
        check("other_legitimate_session_unaffected", status == 200 and payload["branch"] == REAL
              and payload.get("record", {}).get("name") == "Synthetic Bela")

        # 15. Revoked session cannot resurrect its route; a re-login creates a
        #     new family that is not auto-eligible.
        registry.revoke(family=family_a)
        status, _ = workspace(renewed["token"], "company")
        check("revoked_family_denied", status == 401)
        new_credential = registry.login(bootstrap_tokens["user-a"])
        status, payload = workspace(new_credential["token"], "customers/a")
        check("new_family_not_auto_eligible", status == 200 and payload["branch"] == REAL
              and payload.get("record", {}).get("name") == "Synthetic Ada")

        # 16. Hostile headers cannot choose a branch, upstream or world version:
        #     the real-session response stays real, and a forged token is denied.
        status, payload = workspace(new_credential["token"], "customers/a",
                                    headers={"Host": "attacker.invalid", "X-Upstream": "decoy",
                                             "X-World-Version": version_b, "X-Route-To": "/ingress/world.sock"})
        report["diagnostics"] = {"hostile_header_response": {"status": status, "payload": payload}}
        check("hostile_headers_cannot_select_backend", status == 200 and payload["branch"] == REAL
              and payload.get("record", {}).get("name") == "Synthetic Ada")
        status, payload = workspace("f" * 64, "company")
        check("forged_token_denied", status == 401)

        # 17. Operator retire un-routes explicitly; hostile certificate roles
        #     cannot reach the wrong API surface; the decision log verifies.
        status, payload = operator("POST", "/router/routes/retire",
                                   {"family": family_a, "expect_version": current["route_version"]})
        check("operator_retire_unroutes_family", status == 200
              and operator("GET", "/router/routes/current?family=" + family_a)[1]["route"]["state"] == "retired")
        status, payload = rcall(operator_port, "POST", "/router/routes",
                                identity="session-client", body={"family": family_a, "label": "b"})
        check("session_certificate_cannot_mutate_routes", status == 403)
        status, payload = rcall(router_port, "GET", "/workspace/customers/a", identity="router-operator",
                                token=new_credential["token"])
        check("operator_certificate_cannot_use_workspace", status == 403)
        check("decision_log_chain_and_signatures_verify",
              service.decision_log.verify(operator_key.public_key()))
        checkpoint_path = state / "router-routes.ckpt"
        check("route_checkpoint_anchored", checkpoint_path.exists())
        if checkpoint_path.exists():
            checkpoint = json.loads(checkpoint_path.read_text())
            actual_head = service.router._head()
            actual_count = service.router.connection.execute(
                "SELECT count(*) AS n FROM history").fetchone()[0]
            check("route_checkpoint_count_tracks_transitions",
                  checkpoint.get("head") == actual_head and checkpoint.get("count") == actual_count
                  and actual_count >= 4)

        # 18. Routing never moved or restarted real infrastructure: the decoy
        #     and protected containers keep their exact recorded identities.
        same_ids = all(
            set(runtime.run("docker", "ps", "-aq", "--filter",
                            "label=io.chakravyuh.instance=" + manifest["instance"]).split())
            == identity_at_start[manifest["instance"]]
            for manifest in (auth, world_a, world_b))
        check("real_shell_containers_keep_identity", same_ids)
        report["fixture_containers"] = {m["instance"]: sorted(ids)
                                        for m, ids in ((auth, identity_at_start[auth["instance"]]),
                                                       (world_a, fixture_containers[world_a["instance"]]),
                                                       (world_b, fixture_containers[world_b["instance"]]))}
        report["denominators"]["routed_workspace_requests"] = request_count[0]
        report["run_timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        checks["checks_completed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["diagnostic"] = traceback.format_exc()
    finally:
        try:
            if service is not None:
                service.stop()
        except Exception:
            pass
        for manifest in (world_a, world_b):
            if manifest is None:
                continue
            try:
                entry = trap_registry.latest(trap_registry.read(manifest), "decoy")
                if entry["action"] == "started":
                    trap_lab.stop(manifest, "decoy", entry["descriptor"]["id"])
                trap_lab.remove(manifest, "decoy", entry["descriptor"]["id"])
            except Exception:
                pass
        if auth is not None:
            try:
                authorization_lab.stop(auth)
            except Exception:
                pass
        try:
            cleanup()
        except Exception:
            report["cleanup_remaining"] = "cleanup scan failed"
            report["cleanup_networks_remaining"] = "cleanup scan failed"
            report["checks"]["cleanup_no_owned_containers_left"] = False
            report["checks"]["cleanup_no_owned_networks_left"] = False
    complete = report["checks"].get("checks_completed", False) and \
        report["checks"].get("cleanup_no_owned_containers_left", False) and \
        report["checks"].get("cleanup_no_owned_networks_left", False)
    report["component_result"] = "PASS" if complete and not report.get("error_type") else "FAIL"
    print(canonical(report).decode())
    return 0 if report["component_result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(run())
