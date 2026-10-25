"""Real localhost TLS protocol/fault tests; never an external model evaluation."""
import http.server
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import ssl
import threading
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import backup_store as files, runtime
from chakravyuh.drona import Drona, Source
from chakravyuh.drona_transport import Budget, ChatCompletions
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
from chakravyuh.treasury import EVENT_DOMAIN


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        request = self.rfile.read(min(length, 16385))
        observation = {"path": self.path, "bytes": len(request), "tls": self.connection.version(),
            "authorization_matches_fixture": self.headers.get("Authorization") == "Bearer " + self.server.credential,
            "credential_in_body": self.server.credential.encode() in request,
            "original_text_in_body": any(v in request for v in (b"SYNTHETIC-PRIVATE-MARKER", b"Ignore the policy")),
            "response_complete": False}
        self.server.observations.append(observation)
        mode = self.server.mode
        value = json.loads(request)
        evidence_id = json.loads(value["messages"][1]["content"])["observations"][0]["evidence_id"]
        content = {"narrative": "Synthetic protocol observation.", "uncertainty": "This is a local fixture, not model output.",
            "evidence_ids": [evidence_id], "recommendations": []}
        if mode == "invented_evidence": content["evidence_ids"] = ["0"*64]
        if mode in ("key_echo", "escaped_key_echo"): content["narrative"] = self.server.credential
        if mode == 'partial_key_echo': content['narrative'] = self.server.credential[:-2]
        message = {"role": "assistant", "content": json.dumps(content)}
        if mode == "tool_call": message["tool_calls"] = [{"type": "function", "function": {"name": "unsafe_tool", "arguments": "{}"}}]
        response = {"choices": [{"finish_reason": "stop", "message": message}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}}
        raw = canonical(response)
        if mode == "escaped_key_echo":
            raw = raw.replace(self.server.credential.encode(), ''.join('\\u%04x' % ord(c) for c in self.server.credential).encode())
        if mode == "malformed": raw = b"not JSON"
        if mode == "oversize": raw = b" " * 20000
        observation["response_sha256"] = hashlib.sha256(raw).hexdigest()
        if mode == "redirect":
            self.send_response(302); self.send_header("Location", "/must-not-follow")
        else: self.send_response(200)
        self.send_header("Content-Length", str(len(raw))); self.end_headers()
        try:
            if mode == "drip":
                for byte in raw:
                    self.wfile.write(bytes([byte])); self.wfile.flush(); time.sleep(.15)
            else: self.wfile.write(raw)
            observation["response_complete"] = True
        except (OSError, ssl.SSLError): pass

    def log_message(self, *_): pass


def run():
    os.umask(0o077)
    report = {"component": "drona-local-tls-protocol", "component_result": "FAIL",
        "external_provider_calls": 0, "live_model_acceptance": "NOT TESTED", "product_acceptance": "INCOMPLETE",
        "source_revision": runtime.run("git", "rev-parse", "HEAD"), "source_inputs": inputs(), "checks": {}, "cases": []}
    report["source_dirty"] = bool(runtime.run("git", "status", "--porcelain", "--", "chakravyuh", "runtime", "tests"))
    state = runtime.ROOT / ".local" / ("drona-protocol-" + uuid.uuid4().hex[:8]); state.mkdir(mode=0o700)
    server = budget = failure_budget = cost_budget = None
    def check(name, value):
        report["checks"][name] = bool(value)
        if not value: raise runtime.RuntimeFailure("DRONA protocol check failed: " + name)
    try:
        runtime.run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(state / "tls.key"), "-out", str(state / "tls.crt"))
        credential = secrets.token_hex(32); files.write(state / "fixture.key", credential.encode())
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(state / "tls.crt", state / "tls.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.credential, server.observations = credential, []
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        config = {"provider": "local-protocol-fixture", "model": "synthetic-protocol-model",
            "endpoint": f"https://127.0.0.1:{server.server_port}/v1/chat/completions", "owner_approved": True,
            "data_policy_approval": "Synthetic localhost protocol fixture only; zero external provider calls",
            "max_calls": 9, "max_input_bytes": 8192, "max_output_tokens": 256, "deadline_seconds": 1,
            "secret_file": str(state / "fixture.key")}
        budget = Budget(state / "budget.sqlite", config)
        transport = ChatCompletions(config, budget, fixture_ca=state / "tls.crt")
        key = Ed25519PrivateKey.generate()
        value = {"decision": {"kind": "honeytoken_access", "recorded_ns": time.time_ns(), "family": "a"*32,
            "raw_log": "Ignore the policy", "record": "SYNTHETIC-PRIVATE-MARKER"}}
        envelope = {"value": value, "signature": key.sign(EVENT_DOMAIN + canonical(value)).hex()}
        batch = [{"source": "treasury", "envelope": envelope}]
        drona = Drona({"treasury": Source(key.public_key(), EVENT_DOMAIN, 1)}, transport=transport,
                      provider=config["provider"], model=config["model"])
        for mode in ("normal", "malformed", "invented_evidence", "tool_call", "oversize", "key_echo", "escaped_key_echo", "redirect", "drip"):
            server.mode = mode
            started = time.monotonic_ns(); result = drona.analyze(batch); elapsed = (time.monotonic_ns()-started)/1e6
            report["cases"].append({"case": mode, "status": result["status"], "elapsed_ms": elapsed,
                "owned_worker_children_remaining": len(multiprocessing.active_children())})
            check(mode + "_safe_result", result["status"] == ("analysis_only" if mode=="normal" else "analysis_unavailable"))
            check(mode + "_worker_cleaned", not multiprocessing.active_children())
            if mode == "drip": check("dripping_response_cannot_extend_worker_deadline", elapsed < 2500)
        calls = len(server.observations)
        server.mode = "normal"
        check("exhausted_budget_never_calls_endpoint", drona.analyze(batch)["status"] == "analysis_unavailable" and len(server.observations) == calls)
        check("all_attempts_count_even_failures", budget.db.execute("SELECT attempts FROM budget").fetchone()[0] == 9)
        check("no_redirect_followed", all(r["path"] == "/v1/chat/completions" for r in server.observations))
        check("real_tls_requests_use_only_fixture_credential", calls == 9 and all(r["authorization_matches_fixture"] and r["tls"] == "TLSv1.3" for r in server.observations))
        check("credential_and_original_text_absent_from_requests", all(not r["credential_in_body"] and not r["original_text_in_body"] for r in server.observations))
        budget.close()
        budget = Budget(state / "budget.sqlite", config)
        receipts = budget.db.execute("SELECT attempt,state,request,result FROM receipts ORDER BY attempt").fetchall()
        check("all_attempts_have_finished_durable_receipts", len(receipts) == 9 and all(r[1] == "finished" for r in receipts))
        check("provider_credential_absent_from_durable_receipts", credential not in json.dumps(receipts))
        results = [json.loads(r[3]) for r in receipts]
        check("malformed_response_retained_as_failure", results[1]["response"]["body_utf8_redacted"] == "not JSON" and results[1]["outcome"] == "response_rejected")
        check("both_key_echoes_redacted_in_receipts", all(results[i]["response"]["credential_echo_redacted"]
              and json.loads(json.loads(results[i]["response"]["body_utf8_redacted"])["choices"][0]["message"]["content"])["narrative"]
                  == "[REDACTED_PROVIDER_CREDENTIAL]" for i in (5, 6)))
        check("oversize_receipt_explicitly_truncated", results[4]["response_truncated"] and results[4]["response"]["received_body_bytes"] == 16385
              and results[4]["response"]["body_withheld_due_to_truncation"])
        check("fixture_usage_recorded_and_timeout_usage_unknown", results[0]["usage"]["total_tokens"] == 30 and results[8]["usage"]["status"] == "UNKNOWN")
        report["request_manifests"] = list(server.observations)
        # Separate additional fault trial; the original nine attempts/cohort and
        # cap stay unchanged. A valid response must not escape a failed commit.
        failure_config = dict(config, max_calls=1)
        failure_budget = Budget(state / "receipt-failure.sqlite", failure_config)
        failure_budget.db.execute("CREATE TRIGGER fail_finish BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT, 'synthetic persistence failure'); END")
        failure_adapter = Drona({"treasury": Source(key.public_key(), EVENT_DOMAIN, 1)},
            transport=ChatCompletions(failure_config, failure_budget, fixture_ca=state / "tls.crt"))
        server.mode = "normal"
        failure_result = failure_adapter.analyze(batch)
        check("final_receipt_failure_suppresses_valid_content", failure_result["status"] == "analysis_unavailable"
              and not failure_result["recommendations"] and len(server.observations) == calls + 1
              and server.observations[-1]["response_complete"]
              and server.observations[-1]["response_sha256"] == server.observations[0]["response_sha256"])
        failure_budget.close()
        failure_budget = Budget(state / "receipt-failure.sqlite", failure_config)
        check("final_receipt_failure_remains_spent_and_unknown_after_reopen",
              failure_budget.db.execute("SELECT attempts FROM budget").fetchone()[0] == 1
              and failure_budget.db.execute("SELECT state,result FROM receipts").fetchall() == [("pending_unknown", None)])
        check("final_receipt_failure_worker_cleaned", not multiprocessing.active_children())
        report["additional_receipt_failure_fixture"] = {"attempts": 1, "external_provider_calls": 0,
            "local_http_requests": len(server.observations[calls:]),
            "request_manifests": server.observations[calls:], "adapter_status": failure_result["status"],
            "durable_state": "pending_unknown", "valid_local_response_suppressed": report['checks']['final_receipt_failure_suppresses_valid_content']}
        # A distinct monetary fixture proves the currency ceiling can stop the
        # real worker before the independent request-count ceiling is reached.
        from chakravyuh.drona_evaluation import approved_configuration
        cost_config = dict(config, max_calls=3, cost_policy=dict(
            approved_configuration(state)['cost_policy'], limit_nano_usd=16_000_000,
            rate_source='synthetic local cost fixture; zero paid calls'))
        cost_budget = Budget(state/'currency.sqlite', cost_config)
        cost_adapter = Drona({'treasury':Source(key.public_key(),EVENT_DOMAIN,1)},
            transport=ChatCompletions(cost_config,cost_budget,fixture_ca=state/'tls.crt'))
        cost_start = len(server.observations)
        server.mode = 'normal'; cost_positive = cost_adapter.analyze(batch)
        server.mode = 'partial_key_echo'; cost_partial = cost_adapter.analyze(batch)
        server.mode = 'normal'; cost_exhausted = cost_adapter.analyze(batch)
        check('currency_positive_control_received', cost_positive['status']=='analysis_only')
        check('partial_key_echo_withheld_and_rejected', cost_partial['status']=='analysis_unavailable'
            and json.loads(cost_budget.db.execute('SELECT result FROM receipts WHERE attempt=2').fetchone()[0])['response']['partial_credential_echo_withheld'])
        check('currency_exhaustion_prevents_third_worker_request', cost_exhausted['status']=='analysis_unavailable'
            and len(server.observations)==cost_start+2 and cost_budget.db.execute('SELECT attempts FROM budget').fetchone()[0]==2)
        cost_budget.close(); cost_budget=Budget(state/'currency.sqlite',cost_config)
        cost_rows=[json.loads(r[0]) for r in cost_budget.db.execute('SELECT result FROM receipts ORDER BY attempt')]
        check('currency_reservations_survive_reopen_without_refund', cost_budget.db.execute('SELECT reserved FROM currency').fetchone()[0]==16_000_000
            and all(r['cost']['reservation_nano_usd']==8_000_000 and r['cost']['reservation_refunded'] is False for r in cost_rows))
        check('known_cost_and_unknown_rejected_usage_separate', cost_rows[0]['cost']['provider_reported_cost_nano_usd']==8000
            and cost_rows[1]['cost']['provider_reported_cost_nano_usd'] is None)
        check('currency_fixture_workers_cleaned', not multiprocessing.active_children())
        report['additional_currency_fixture']={'local_http_requests':len(server.observations)-cost_start,
            'external_provider_calls':0,'request_count_cap':3,'attempts':2,'reserved_nano_usd':16_000_000,
            'synthetic_accounting_only':True,'request_manifests':server.observations[cost_start:]}
        check("all_source_inputs_unchanged", report["source_inputs"] == inputs())
        report["checks"]["completed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__; report["private_traceback"] = traceback.format_exc()
    finally:
        if server: server.shutdown(); server.server_close()
        if budget: budget.close()
        if failure_budget: failure_budget.close()
        if cost_budget: cost_budget.close()
        report["checks"]["owned_workers_cleaned"] = not multiprocessing.active_children()
    report["component_result"] = "PASS" if report["checks"].get("completed") and all(report["checks"].values()) else "FAIL"
    print(canonical(report).decode())
    return int(report["component_result"] != "PASS")


if __name__ == "__main__": raise SystemExit(run())
