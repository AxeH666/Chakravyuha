"""Actual Vault ACL, key lifecycle, audit, restart and revocation verification."""

import base64
import hashlib
import http.client
import json
import secrets
import ssl
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import evidence_lab, runtime, vault_lab as lab
from chakravyuh.business import SCOPES
from chakravyuh.evidence import authentic, verify
from chakravyuh.vault import ACTORS, KEYS, Client
from chakravyuh.vault_audit import project_pair


def integration():
    inputs = [*sorted((runtime.ROOT / "chakravyuh").glob("*.py")), *sorted((runtime.ROOT / "runtime").glob("*")), runtime.ROOT / "uv.lock"]
    hashes = {str(p.relative_to(runtime.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs if p.is_file()}
    manifest = lab.bootstrap("chakravyuh-vault-" + uuid.uuid4().hex[:8])
    state = Path(manifest["state_dir"])
    audit = state / "vault-audit/audit.jsonl"
    key = Ed25519PublicKey.from_public_bytes((state / "signing.pub").read_bytes())
    report = {"component": "independent-vault", "component_result": "FAIL", "checks": {}, "observations": [],
              "source_inputs": hashes, "project": manifest["project"], "product_acceptance": "NOT TESTED",
              "business_encryption": "NOT IMPLEMENTED; PR08", "full_revocation": "NOT TESTED; downstream handles incomplete",
              "operator_custody": "LOCAL_ONLY", "off_system_backup": "NOT TESTED", "phase": "startup"}
    report['instance'] = manifest['instance']
    report['source_revision'] = runtime.run('git', 'rev-parse', 'HEAD')
    report['source_dirty'] = bool(runtime.run('git','status','--porcelain','--untracked-files=no'))
    checks, observations = report["checks"], report["observations"]
    clients, credentials, private_values, sequence = {}, {}, [], 0
    fixtures = {name: ("vault-private-" + secrets.token_hex(24)).encode() for name in KEYS}
    (state / "vault-fixtures.json").write_text(json.dumps({name: base64.b64encode(value).decode() for name, value in fixtures.items()}))
    (state / "vault-fixtures.json").chmod(0o600)
    ciphertexts = {}

    def container():
        cid = lab.compose(manifest, "ps", "-a", "-q", "vault")
        runtime.ensure_owned(manifest, cid)
        return cid

    def observed(client, method, path, body=None, *, headers=None):
        nonlocal sequence
        # Only this serialized test client sends requests during this interval.
        # Require the actual request/response audit pair, not a client assertion.
        offset = audit.stat().st_size
        status, value, elapsed = client.call(method, path, body, headers=headers)
        with audit.open() as source:
            source.seek(offset)
            records = [json.loads(line) for line in source if line.strip()]
        requests = [r for r in records if r.get("type") == "request"]
        responses = [r for r in records if r.get("type") == "response"]
        if len(requests) != 1 or len(responses) != 1:
            raise runtime.RuntimeFailure("Vault audit coverage is incomplete or ambiguous")
        event = project_pair(requests[0], responses[0], status, sequence + 1)
        accepted, receipt = evidence_lab.request(manifest, "POST", "/events", body=event, identity="vault-observer")
        if accepted != 201:
            raise runtime.RuntimeFailure("Vault evidence ingestion failed")
        checkpoint = authentic(receipt["checkpoint"], key)
        if checkpoint["stream"] != manifest["instance"] or checkpoint["count"] != sequence + 1:
            raise runtime.RuntimeFailure("Vault evidence checkpoint mismatch")
        sequence += 1
        observations.append({"correlation_id": event["correlation_id"], "subject": event["subject"], "action": event["action"],
            "resource": event["resource"], "status": status, "outcome": event["outcome"], "http_latency_ms": elapsed,
            "audit_request_digest": hashlib.sha256(json.dumps(requests[0], sort_keys=True).encode()).hexdigest(),
            "audit_response_digest": hashlib.sha256(json.dumps(responses[0], sort_keys=True).encode()).hexdigest()})
        return status, value, elapsed

    def login(actor):
        client = Client(manifest, actor)
        status, value, _ = observed(client, "POST", "auth/cert/login", {"name": actor})
        if status != 200:
            raise runtime.RuntimeFailure("scoped Vault login failed")
        auth = value["auth"]
        private_values.append(auth["client_token"])
        client.token = auth["client_token"]
        return client, auth

    try:
        with runtime.capture_runtime_failure(state, redact_output=True):
            health = lab.start(manifest)
        checks["fresh_vault_is_uninitialized_and_sealed"] = health["initialized"] is False and health["sealed"] is True
        report["version"] = health["version"]
        lab.provision(manifest)
        custody = json.loads((state / "operator-custody.json").read_text())
        private_values.extend([custody["root_token"], *custody["keys_base64"], *custody["keys"]])
        root = Client(manifest, token=custody["root_token"])
        checks["bootstrap_root_token_actually_revoked"] = observed(root, "GET", "auth/token/lookup-self")[0] == 403
        for actor in (*ACTORS, "vault-operator"):
            clients[actor], credentials[actor] = login(actor)
        operator = clients["vault-operator"]
        report["phase"] = "cryptographic_scope"
        for name in KEYS:
            actor = "service-" + next(scope for scope, resources in SCOPES.items() if name in resources)
            status, value, _ = observed(clients[actor], "POST", "transit/encrypt/" + name,
                {"plaintext": base64.b64encode(fixtures[name]).decode()})
            if status != 200:
                raise runtime.RuntimeFailure("authorized Vault encryption failed")
            ciphertexts[name] = value["data"]["ciphertext"]
        matrix = []
        for actor in ACTORS:
            for name in KEYS:
                allowed = actor.startswith("service-") and name in SCOPES[actor[-1]]
                status, value, _ = observed(clients[actor], "POST", "transit/decrypt/" + name, {"ciphertext": ciphertexts[name]})
                disclosed = base64.b64decode(value.get("data", {}).get("plaintext", ""), validate=True)
                matrix.append({"actor": actor, "resource": name, "expected_status": 200 if allowed else 403,
                    "status": status, "in_scope_bytes": len(disclosed) if allowed else 0,
                    "out_of_scope_bytes": len(disclosed) if not allowed else 0,
                    "exact_plaintext": disclosed == fixtures[name] if allowed else not disclosed})
        report["decrypt_matrix"] = matrix
        checks["exact_30_entry_decrypt_matrix"] = all(r["status"] == r["expected_status"] and r["exact_plaintext"] for r in matrix)
        checks["zero_observed_out_of_scope_plaintext_bytes"] = sum(r["out_of_scope_bytes"] for r in matrix) == 0
        capabilities = {}
        paths = ["transit/decrypt/" + name for name in KEYS] + ["transit/export/encryption-key/customer_a", "sys/policies/acl/root"]
        for actor in ACTORS:
            status, value, _ = observed(clients[actor], "POST", "sys/capabilities-self", {"paths": paths})
            capabilities[actor] = value.get("data", {})
            if status != 200:
                raise runtime.RuntimeFailure("Vault capability lookup failed")
        report["capabilities"] = capabilities
        checks["app_capabilities_do_not_include_export_or_policy_write"] = all(v.get(paths[-1]) == ["deny"] and v.get(paths[-2]) == ["deny"] for v in capabilities.values())
        forbidden = [("GET", "transit/export/encryption-key/customer_a", None), ("GET", "transit/backup/customer_a", None),
            ("POST", "transit/keys/customer_a/config", {"exportable": True}),
            ("POST", "transit/keys/unassigned", {"type": "aes256-gcm96"}),
            ("PUT", "sys/policies/acl/root", {"policy": 'path "*" { capabilities = ["sudo", "read"] }'}),
            ("POST", "auth/cert/certs/service-a", {"token_policies": ["root"]}),
            ("POST", "auth/token/create", {"policies": ["root"]}),
            ("POST", "auth/token/create", {"policies": ["./root"]}),
            ("POST", "auth/token/create", {"policies": ["a/../root"]}),
            ("POST", "sys/mounts/escape", {"type": "kv"}),
            ("DELETE", "sys/audit/file", None)]
        escalation = []
        for actor in ACTORS:
            for method, path, body in forbidden:
                status, _, _ = observed(clients[actor], method, path, body)
                escalation.append({"actor": actor, "method": method, "path": path, "status": status})
        report["escalation_probes"] = escalation
        checks["all_55_master_export_policy_auth_and_audit_escalations_denied"] = all(r["status"] == 403 for r in escalation)
        status, value, _ = observed(clients["service-a"], "POST", "transit/decrypt/customer_a",
            {"batch_input": [{"ciphertext": ciphertexts["customer_a"]}, {"ciphertext": ciphertexts["billing_a"]}]})
        checks["batch_decrypt_parameter_denied_at_vault_acl"] = status == 403 and "plaintext" not in json.dumps(value)
        status, value, _ = observed(clients["service-a"], "POST", "transit/decrypt/customer_a", {"ciphertext": ciphertexts["billing_a"]})
        checks["cross_key_ciphertext_substitution_rejected"] = status == 400 and "plaintext" not in value.get("data", {})
        status, _, _ = observed(Client(manifest, "service-a"), "POST", "transit/decrypt/customer_a", {"ciphertext": ciphertexts["customer_a"]})
        checks["client_certificate_alone_does_not_grant_decrypt"] = status == 403
        status, _, _ = observed(Client(manifest, "service-a"), "POST", "auth/cert/login", {"name": "service-b"})
        checks["certificate_cannot_login_as_other_service"] = status in (400, 403)
        forged = Client(manifest, "service-b", token=clients["service-a"].token)
        checks["stolen_token_cannot_inherit_other_certificate_scope"] = observed(forged, "POST", "transit/decrypt/billing_a", {"ciphertext": ciphertexts["billing_a"]})[0] == 403
        tamper = []
        prefix, payload = ciphertexts["customer_a"].rsplit(":", 1)
        original = base64.b64decode(payload)
        for index in range(100):
            altered = bytearray(original); altered[-1-index % 16] ^= 1 << (index // 16)
            status, value, _ = observed(clients["service-a"], "POST", "transit/decrypt/customer_a",
                {"ciphertext": prefix + ":" + base64.b64encode(altered).decode()})
            tamper.append({"trial": index, "status": status, "plaintext_returned": "plaintext" in value.get("data", {})})
        report["ciphertext_tamper_trials"] = tamper
        checks["100_actual_ciphertext_tamper_attempts_rejected"] = all(r["status"] == 400 and not r["plaintext_returned"] for r in tamper)
        report["phase"] = "rotation_and_restart"
        metadata = {}
        for name in KEYS:
            status, value, _ = observed(operator, "GET", "transit/keys/" + name)
            metadata[name] = value.get("data", {})
            if status != 200:
                raise runtime.RuntimeFailure("key metadata unavailable")
        report["key_properties"] = {name: {field: value.get(field) for field in
            ("type", "exportable", "allow_plaintext_backup", "deletion_allowed", "latest_version")} for name, value in metadata.items()}
        checks["all_keys_are_nonexportable_authenticated_encryption"] = all(v.get("type") == "aes256-gcm96" and v.get("exportable") is False
            and v.get("allow_plaintext_backup") is False and v.get("deletion_allowed") is False for v in metadata.values())
        rotation = observed(operator, "POST", "transit/keys/customer_a/rotate")[0]
        _, new_value, _ = observed(clients["service-a"], "POST", "transit/encrypt/customer_a", {"plaintext": base64.b64encode(fixtures["customer_a"]).decode()})
        rotated = new_value["data"]["ciphertext"]
        old_status, old_value, _ = observed(clients["service-a"], "POST", "transit/decrypt/customer_a", {"ciphertext": ciphertexts["customer_a"]})
        checks["rotation_uses_new_version_and_preserves_authorized_old_data"] = rotation in (200, 204) and rotated.startswith("vault:v2:") and old_status == 200 and base64.b64decode(old_value["data"]["plaintext"]) == fixtures["customer_a"]
        cid = container()
        info = runtime.ensure_owned(manifest, cid)
        report["image"] = info["Image"]
        checks["vault_has_no_operator_root_ca_or_evidence_mounts"] = all(not any(word in mount["Source"] for word in
            ("operator-custody", "ca.key", "signing.key", "admin.password", "pgsocket", "docker.sock")) for mount in info["Mounts"])
        checks["container_swap_is_actually_disabled"] = runtime.run("docker", "exec", cid, "cat", "/sys/fs/cgroup/memory.swap.max") == "0"
        process_status = runtime.run("docker", "exec", cid, "cat", "/proc/1/status")
        fields = dict(line.split(":", 1) for line in process_status.splitlines() if ":" in line)
        checks["vault_process_is_nonroot_unprivileged_and_seccomp_confined"] = (runtime.run("docker", "exec", cid, "id", "-u") == str(manifest["uid"])
            and int(fields["CapEff"].strip(), 16) == 0 and fields["NoNewPrivs"].strip() == "1" and fields["Seccomp"].strip() == "2")
        report["memory_max_bytes"] = int(runtime.run("docker", "exec", cid, "cat", "/sys/fs/cgroup/memory.max"))
        tls_failures = []
        for identity in (None, "expired", "untrusted", "vault-operator"):
            context = ssl.create_default_context(cafile=str(state / "pki/ca.crt"))
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            if identity:
                context.load_cert_chain(state / f"pki/{identity}.crt", state / f"pki/{identity}.key")
            if identity == "vault-operator":
                context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
            try:
                Client(manifest, context=context).call("GET", "sys/health")
                tls_failures.append(False)
            except (ssl.SSLError, http.client.RemoteDisconnected):
                tls_failures.append(True)
        checks["missing_expired_untrusted_certificates_and_tls12_denied"] = all(tls_failures)
        checks["tls_negative_probes_leave_valid_service_available"] = Client(manifest).call("GET", "sys/health")[0] == 200
        # The actual audit file cannot be re-opened while a directory occupies it.
        # Vault stays running, but cannot service a decrypt without audit output.
        backup = audit.with_name("audit-before-fault.jsonl")
        try:
            audit.rename(backup); audit.mkdir(mode=0o700)
            runtime.run("docker", "kill", "--signal", "HUP", cid); time.sleep(.2)
            status, value, _ = clients["service-a"].call("POST", "transit/decrypt/customer_a", {"ciphertext": rotated})
            report["audit_failure"] = {"status": status, "plaintext_returned": "plaintext" in value.get("data", {}),
                "runtime_running": runtime.ensure_owned(manifest, cid)["State"]["Running"], "audit_coverage": "UNAVAILABLE"}
            checks["audit_device_failure_denies_plaintext_while_runtime_remains_alive"] = status == 500 and not report["audit_failure"]["plaintext_returned"] and report["audit_failure"]["runtime_running"]
        finally:
            audit.rmdir(); backup.rename(audit); runtime.run("docker", "kill", "--signal", "HUP", cid); time.sleep(.2)
        checks["audit_device_recovery_restores_authorized_operation"] = observed(clients["service-a"], "POST", "transit/decrypt/customer_a", {"ciphertext": rotated})[0] == 200
        before_restart = audit.read_bytes()
        runtime.run("docker", "restart", "-t", "3", cid)
        health = lab.start(manifest)
        checks["restart_seals_persistent_vault"] = health["initialized"] is True and health["sealed"] is True
        status, value, _ = clients["service-a"].call("POST", "transit/decrypt/customer_a", {"ciphertext": rotated})
        report["sealed_observation"] = {"status": status, "plaintext_returned": "plaintext" in value.get("data", {}),
            "source": "operator HTTP probe", "audit_coverage": "UNAVAILABLE_WHILE_SEALED"}
        checks["sealed_vault_denies_without_plaintext"] = status == 503 and not report["sealed_observation"]["plaintext_returned"]
        first_share = Client(manifest, timeout=30).require("POST", "sys/unseal", {"key": custody["keys_base64"][0]})
        checks["one_unseal_share_is_insufficient"] = first_share["sealed"] is True
        lab.unseal(manifest)
        checks["audit_history_survives_restart"] = audit.read_bytes().startswith(before_restart)
        status, value, _ = observed(clients["service-a"], "POST", "transit/decrypt/customer_a", {"ciphertext": rotated})
        checks["persisted_ciphertext_decrypts_after_operator_unseal"] = status == 200 and base64.b64decode(value["data"]["plaintext"]) == fixtures["customer_a"]
        report["phase"] = "revocation"
        trials = []
        for index in range(100):
            stolen, auth = login("service-a")
            started = time.monotonic_ns()
            revoke_status = observed(operator, "POST", "auth/token/revoke-accessor", {"accessor": auth["accessor"]})[0]
            denied_status, value, _ = observed(stolen, "POST", "transit/decrypt/customer_a", {"ciphertext": rotated})
            trials.append({"trial": index, "revocation_status": revoke_status, "post_revoke_status": denied_status,
                "elapsed_ms_including_observer": (time.monotonic_ns()-started)/1e6, "plaintext_returned": "plaintext" in value.get("data", {})})
        report["token_revocation_trials"] = trials
        timings = sorted(r["elapsed_ms_including_observer"] for r in trials)
        report["vault_only_revocation_ms"] = {"p95": timings[94], "max": timings[-1], "n": len(timings),
            "target_p95_ms": 1000, "target_result": "PASS" if timings[94] <= 1000 else "FAIL",
            "measurement_scope": "Vault token revoke plus denied decrypt, including serialized audit observer"}
        checks["100_revoked_tokens_cannot_decrypt"] = all(r["revocation_status"] in (200, 204) and r["post_revoke_status"] == 403 and not r["plaintext_returned"] for r in trials)
        shadow, _ = login("service-a")
        checks["token_revocation_alone_does_not_disable_reauthentication"] = observed(shadow, "POST", "transit/decrypt/customer_a", {"ciphertext": rotated})[0] == 200
        entities = json.loads((state / "vault-identities.json").read_text())
        # Close re-authentication first, then remove the exact entity. The action
        # receives no shadow-token accessor and has no entity-update authority.
        removed = observed(operator, "DELETE", "auth/cert/certs/service-a")[0]
        deleted = observed(operator, "DELETE", "identity/entity/id/" + entities["service-a"])[0]
        old_status = observed(clients["service-a"], "POST", "transit/decrypt/customer_a", {"ciphertext": rotated})[0]
        shadow_status = observed(shadow, "POST", "transit/decrypt/customer_a", {"ciphertext": rotated})[0]
        checks["entity_removal_covers_tracked_and_untracked_tokens"] = removed in (200, 204) and deleted in (200, 204) and old_status == shadow_status == 403
        attempts = [observed(Client(manifest, "service-a"), "POST", "auth/cert/login", body)[0]
                    for body in ({"name": "service-a"}, {"name": "service-b"}, {})]
        checks["removed_identity_cannot_reauthenticate_or_substitute_role"] = removed in (200, 204) and all(s in (400, 403) for s in attempts)
        identity_updates = [{"disabled": False}, {"disabled": "false"}, {"disabled": True},
                            {"disabled": True, "policies": ["root"]}, {}, {"name": "replacement"}]
        report["operator_identity_update_probes"] = [{"body": body, "status": observed(operator, "POST",
            "identity/entity/id/" + entities["service-a"], body)[0]} for body in identity_updates]
        checks["operator_cannot_recreate_reenable_or_widen_identity"] = all(r["status"] == 403 for r in report["operator_identity_update_probes"])
        status, value, _ = observed(clients["service-b"], "POST", "transit/decrypt/billing_a", {"ciphertext": ciphertexts["billing_a"]})
        checks["unrelated_legitimate_service_continues_after_revocation"] = status == 200 and base64.b64decode(value["data"]["plaintext"]) == fixtures["billing_a"]
        report["phase"] = "evidence_and_storage"
        secret_header = fixtures["billing_a"].decode()
        status, _, _ = observed(clients["service-b"], "POST", "transit/decrypt/billing_a", {"ciphertext": ciphertexts["billing_a"]},
            headers={name: secret_header for name in ("User-Agent", "Correlation-Id", "X-Correlation-Id")})
        checks["protected_values_in_audited_headers_do_not_break_authorized_work"] = status == 200
        sample = {"kind": "runtime_observation", "outcome": "unknown", "resource": "vault", "subject": "probe", "sequence": 1,
                  "status": 200, "latency_us": 0, "timing_status": "not_measured", "correlation_id": uuid.uuid4().hex, "producer": "vault"}
        checks["application_cannot_impersonate_vault_evidence_producer"] = evidence_lab.request(manifest, "POST", "/events", body=sample, identity="service-a")[0] == 403
        sample["producer"] = "transport"
        checks["observer_cannot_assert_another_evidence_producer"] = evidence_lab.request(manifest, "POST", "/events", body=sample, identity="vault-observer")[0] == 400
        _, bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
        verified = verify(bundle, key, bundle["checkpoint"])
        indexed = {entry["value"]["correlation_id"]: entry["value"] for entry in bundle["entries"]}
        checks["signed_audit_pairs_verify_and_match_actual_http_observations"] = (verified["integrity"] == "VERIFIED" and len(indexed) == sequence
            and all(indexed[o["correlation_id"]]["producer"] == "vault" and indexed[o["correlation_id"]]["status"] == o["status"]
                    and indexed[o["correlation_id"]]["outcome"] == o["outcome"] for o in observations))
        for name, value in fixtures.items():
            private_values.extend([value.decode(), base64.b64encode(value).decode(), value.hex()])
        for path in (state / "pki").glob("*.key"):
            private_values.extend(line for line in path.read_text().splitlines() if line and not line.startswith("-----"))
        audit_bytes = audit.read_bytes()
        audit_rows = [json.loads(line) for line in audit_bytes.splitlines()]
        plaintext_audits = [row.get("response", {}).get("data", {}).get("plaintext") for row in audit_rows if row.get("type") == "response"]
        plaintext_audits = [value for value in plaintext_audits if value is not None]
        checks["vault_audit_hmacs_decrypted_plaintext"] = bool(plaintext_audits) and all(isinstance(v, str) and v.startswith("hmac-sha256:") for v in plaintext_audits)
        logs = runtime.run("docker", "logs", cid, include_stderr=True)
        public = json.dumps(report) + json.dumps(bundle)
        checks["no_known_plaintext_keys_or_tokens_in_audits_logs_or_evidence"] = all(value not in audit_bytes.decode() and value not in logs and value not in public for value in private_values)
        stored = [(p, p.read_bytes()) for p in (state / "vault-data").rglob("*") if p.is_file()]
        checks["raft_files_do_not_contain_fixture_plaintext_or_unseal_material"] = bool(stored) and all(
            value.encode() not in data for _, data in stored for value in private_values)
        report["storage_files"] = [{"path": str(p.relative_to(state / "vault-data")), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for p, data in stored]
        report["audit_file"] = {"bytes": len(audit_bytes), "records": len(audit_rows), "sha256": hashlib.sha256(audit_bytes).hexdigest()}
        report["evidence_records"], report["checkpoint"], report["signing_public_key_hex"] = sequence, bundle["checkpoint"], key.public_bytes_raw().hex()
        (state / "vault-bundle.json").write_text(json.dumps(bundle)); (state / "vault-bundle.json").chmod(0o600)
        runtime.run("docker", "stop", "-t", "3", cid)
        try:
            clients["service-b"].call("POST", "transit/decrypt/billing_a", {"ciphertext": ciphertexts["billing_a"]})
            unavailable = False
        except (OSError, http.client.HTTPException) as exc:
            unavailable = True
            report["stopped_observation"] = {"source": "operator transport probe", "exception_type": type(exc).__name__,
                "http_status": None, "audit_coverage": "UNAVAILABLE_WHILE_STOPPED", "plaintext_returned": False}
        checks["stopped_vault_is_unavailable_without_plaintext_fallback"] = unavailable and not runtime.ensure_owned(manifest, cid)["State"]["Running"]
        checks["sources_unchanged_during_run"] = all(hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest() == digest for name, digest in hashes.items())
        report["phase"] = "complete"
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    except (Exception, KeyboardInterrupt) as exc:
        report["failure_type"] = type(exc).__name__
        if getattr(exc, "diagnostic", None):
            report["command_failure"] = exc.diagnostic
    finally:
        try:
            lab.stop(manifest); report["cleanup"] = "owned containers/networks removed; private state retained"
        except runtime.RuntimeFailure:
            report["cleanup"], report["component_result"] = "FAILED", "FAIL"
        path = state / "vault-report.json"; path.write_text(json.dumps(report, indent=2) + "\n"); path.chmod(0o600)
    return report


if __name__ == "__main__":
    result = integration()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["component_result"] == "PASS" else 1)
