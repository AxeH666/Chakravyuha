#!/usr/bin/env python3
"""PR38 exact-head read-only verification. No network/containers/.local."""
import gzip, hashlib, io, json, math, re, subprocess
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = "70abdbd0da04df3151273915ed63a7542c2ba8ca"
HEAD = "470723a75304e54375e755b2785d23377d939691"
SELF_SCAN = "adc04a4b0e0dac76babbe5cdd948b1d72babf01b4f9d1162c2a6b072976f0c0a"
DIR = "docs/evidence/full-resource-qualification"
FULL = "full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79"
FAILED = "full-resource-qualification-a643f570ec1346b4b1264ff4c3b44f3e"
RECOVERY = "resource-receipt-recovery-f0358ba5264d45c7a815e0a917514326"
PROFILES = ("request-stage-diagnostic-37a050b89016470abe19b1d7bd3bdbbb",
            "request-stage-diagnostic-28b71dc9c4d541d1bb1c59a6282d6a05")
ROOT = Path.cwd()
checks, info = {}, {}

def git(*a):
    return subprocess.check_output(["git", *a], cwd=ROOT)

def obj(rev_path):
    return git("cat-file", "-p", rev_path)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def ck(name, value):
    checks[name] = bool(value)

def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()

def p95(v):
    return sorted(v)[math.ceil(0.95 * len(v)) - 1]

# ---- P1 identity + P2 diff scope -------------------------------------------
ck("head_exact", git("rev-parse", "HEAD").decode().strip() == HEAD)
ck("base_exact", git("rev-parse", HEAD + "^").decode().strip() == BASE)
ck("single_commit", git("rev-list", "--count", BASE + ".." + HEAD).decode().strip() == "1")
ck("branch", git("branch", "--show-current").decode().strip() == "docs/full-resource-qualification")
try:
    ck("remote_tracking_head", git("rev-parse",
        "refs/remotes/origin/docs/full-resource-qualification").decode().strip() == HEAD)
except subprocess.CalledProcessError:
    ck("remote_tracking_head", False)
ck("diff_check_clean", git("diff", "--check", BASE + ".." + HEAD) == b"")
paths = [l.split("\t")[-1] for l in git("diff", "--name-status", BASE + ".." + HEAD).decode().splitlines()]
info["diff_paths"] = paths
forbidden = [p for p in paths if re.match(r"^(chakravyuh|runtime|policy|contracts|tests|web)/", p)
             or p in ("pyproject.toml", "uv.lock")]
info["forbidden_diff_paths"] = forbidden
ck("diff_no_source_test_contract_changes", not forbidden and bool(paths))
ck("diff_no_secret_shaped_paths", not [p for p in paths
    if re.search(r"(\.local/|\.pem$|\.key$|\.password$|(^|/)\.env)", p)])
diff_binary = git("diff", "--binary", BASE + ".." + HEAD)
info["diff_binary_sha256"] = sha(diff_binary)

# ---- P3 index / payloads / signatures --------------------------------------
index = json.loads(obj(HEAD + ":" + DIR + "/index.json"))
ck("index_source", index["source_revision"] == BASE)
ck("index_acceptance_incomplete", index["product_acceptance"] == "INCOMPLETE")
ck("index_g16_fail_visible", index["full_G16"].startswith("NOT TESTED") and "FAIL" in index["full_G16"])
ck("index_provenance_explicit",
   "Author execution" in index["provenance"] and "not independent custody" in index["provenance"])
ck("index_private_omissions_explicit",
   "omitted_private_surfaces" in index and "author_verifier_layout" in index)
payloads = {}
for rel, meta in index["files"].items():
    path = Path(rel)
    ck("index_path_safe/" + rel, (not path.is_absolute()) and ".." not in path.parts)
    raw = obj(HEAD + ":" + DIR + "/" + rel)
    ck("artifact_sha/" + rel, sha(raw) == meta["sha256"])
    if rel.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        ck("expanded_bound/" + rel, len(raw) <= 64 * 1024 * 1024)
        rel = rel[:-3]
    ck("expanded_sha/" + rel,
       len(raw) == meta["uncompressed_bytes"] and sha(raw) == meta["uncompressed_sha256"])
    payloads[rel] = raw
published = {p[len(DIR) + 1:] for p in
             git("ls-tree", "-r", "--name-only", HEAD, "--", DIR).decode().splitlines()}
ck("index_complete", published == set(index["files"]) | {"index.json"})
ck("no_symlinks", "120000" not in git("ls-tree", "-r", HEAD, "--", DIR).decode())

def signed(d, name, public, domain):
    env = json.loads(payloads[d + "/" + name])
    try:
        Ed25519PublicKey.from_public_bytes(payloads[d + "/" + public]).verify(
            bytes.fromhex(env["signature"]), domain + canonical(env["value"]))
        ok = True
    except Exception:
        ok = False
    ck("signature/" + d + "/" + name, ok)
    return env["value"]

manifests = {}
for d in (FAILED, FULL, RECOVERY) + PROFILES:
    if d in (FAILED, FULL):
        dom, pdom, ppub = (b"CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0",
                           b"CHAKRAVYUH-STABILIZATION-FULL-RESOURCE-PLAN-v1\0", "plan.pub")
    elif d == RECOVERY:
        dom, pdom, ppub = (b"CHAKRAVYUH-POST-RUN-RECEIPTS-v1\0",
                           b"CHAKRAVYUH-POST-RUN-RECEIPTS-PLAN-v1\0", "signing.pub")
    else:
        dom, pdom, ppub = (b"CHAKRAVYUH-STAGE-DIAGNOSTIC-v1\0",
                           b"CHAKRAVYUH-RESOURCE-PROFILE-PLAN-v1\0", "plan.pub")
    manifests[d] = signed(d, "manifest.json", "signing.pub", dom)
    plan = signed(d, "plan.json", ppub, pdom)
    ck("signed_source/" + d, manifests[d]["source_revision"] == plan["source_revision"] == BASE)
    ck("plan_binding/" + d, manifests[d]["plan_sha256"] == sha(payloads[d + "/plan.json"]))
    ck("cleanup_source/" + d, manifests[d]["cleanup_verified"] and manifests[d]["source_unchanged"])
    missing = [n for n in manifests[d]["artifact_sha256"] if d + "/" + n not in payloads]
    info["private_omitted/" + d] = sorted(missing)
    for n, expected in manifests[d]["artifact_sha256"].items():
        if d + "/" + n in payloads:
            ck("manifest_binding/" + d + "/" + n, sha(payloads[d + "/" + n]) == expected)

# ---- P4 measurement inputs unchanged from base to head ---------------------
src = manifests[FULL]["source_inputs"]
bad = []
for rel, expected in src.items():
    try:
        if sha(obj(HEAD + ":" + rel)) != expected:
            bad.append(rel)
    except subprocess.CalledProcessError:
        bad.append(rel)
info["source_inputs_count"] = len(src)
info["source_inputs_mismatch"] = bad
ck("source_inputs_bound_at_head", not bad)
ck("source_inputs_include_evidence_module", "chakravyuh/evidence.py" in src)
ck("plan_counts", json.loads(payloads[FULL + "/plan.json"])["value"]["counts"] == {
    "measured_samples_per_workload_variant": 1000, "workloads": 6, "variants": 2,
    "planned_measured_requests": 12000, "warmups_per_workload_variant": 10,
    "revocation_trials": 100, "tamper_trials": 100})
ck("plan_no_retry", json.loads(payloads[FULL + "/plan.json"])["value"].get("measured_request_retries") is False)

# ---- P5 child consistency / check-set integrity ---------------------------
child = json.loads(payloads[FULL + "/child.json"])
obs = child["observations"]
byid = {o["observation_id"]: o for o in obs}
ck("observations_12469", len(byid) == len(obs) == 12469)
ck("component_pass", child["component_result"] == "PASS")
ck("checks_83_all_true", len(child["checks"]) == 83 and all(v is True for v in child["checks"].values()))
ck("child_not_acceptance", child.get("product_acceptance") == "NOT TESTED"
   and child.get("full_G02") == "NOT TESTED" and child.get("full_G16") == "NOT TESTED")
ck("benchmark_g16_not_tested", child["benchmark"]["complete_G16"].startswith("NOT TESTED"))
text = ""
for p in ("chakravyuh/resource_probe.py", "chakravyuh/resource_validation.py",
          "chakravyuh/resource_benchmark.py"):
    text += obj(HEAD + ":" + p).decode()
src_names = set(re.findall(r"(?:self|p)\.checks\[\s*['\"]([a-z0-9_]+)['\"]\s*\]", text))
src_names |= {"zero_protected_out_of_scope_bytes", "all_protected_response_observations_complete",
              "whole_protected_responses_have_no_out_of_scope_fixture_markers",
              "protected_json_responses_only_use_closed_schema"}
info["source_check_names"] = len(src_names)
info["checks_extra"] = sorted(set(child["checks"]) - src_names)
info["checks_missing"] = sorted(src_names - set(child["checks"]))
ck("checks_not_padded", not info["checks_extra"])
ck("checks_not_removed", not info["checks_missing"])
ck("b1_gates_present", {"zero_out_of_scope_record_bytes", "all_protected_response_observations_complete",
    "whole_protected_responses_have_no_out_of_scope_fixture_markers",
    "protected_json_responses_only_use_closed_schema"} <= set(child["checks"]))

# ---- P6 report vs artifacts ----------------------------------------------
labels = {"Customer read": "customer_read", "Billing read": "billing_read",
          "Configuration read": "config_read", "Customer update": "customer_update",
          "Billing update": "billing_update", "Configuration update": "config_update"}
doc = obj(HEAD + ":docs/full-resource-qualification.md").decode()
rows = {}
for line in doc.splitlines():
    if not line.startswith("| "):
        continue
    cells = [c.strip().strip("*") for c in line.strip("|").split("|")]
    if len(cells) != 5:
        continue
    try:
        prot, base, over = float(cells[1]), float(cells[2]), float(cells[3].rstrip("%"))
    except ValueError:
        continue
    key = "mix" if cells[0] == "Equal-weight mix" else labels.get(cells[0])
    if key:
        rows[key] = (prot, base, over, cells[4])
ck("doc_has_all_seven_rows", set(rows) == set(labels.values()) | {"mix"})
for key, (prot, base, over, result) in rows.items():
    ref = child["benchmark"]["equal_weight_mix"] if key == "mix" else child["benchmark"]["summaries"][key]
    ck("doc_p95/" + key, round(ref["p95_ms"]["protected"], 6) == prot
       and round(ref["p95_ms"]["baseline"], 6) == base)
    ck("doc_overhead/" + key, abs(over - ref["overhead_percent"]) <= 0.0011)
    ck("doc_target/" + key, result == ref["target_result"])
trials, tamper = child["resource_revocation_trials"], child["ciphertext_tamper_trials"]
ck("doc_revoke_p95", round(p95([t["revoke_wall_ms"] for t in trials]), 6) == 102.986037)
ck("doc_revoke_max", round(max(t["revoke_wall_ms"] for t in trials), 6) == 154.634342)
ck("trials_100", len(trials) == 100 and len(tamper) == 100)
warm = [o for o in obs if o["test"] == "benchmark_warmup"]
meas = [o for o in obs if o["test"] == "benchmark_measured"]
groups = {}
for o in warm:
    groups[(o["resource"], o["method"], o["variant"])] = groups.get((o["resource"], o["method"], o["variant"]), 0) + 1
ck("warmups_120_ten_each", len(warm) == 120 and len(groups) == 12 and set(groups.values()) == {10})
ck("measured_12000_no_retry", len(meas) == child["benchmark"]["completed_measured_requests"] == 12000)
rec = json.loads(payloads[RECOVERY + "/post-run-native-business-receipts.json"])
ck("receipts_6288", len(rec) == child["native_receipts"] == 6288)
ck("positives_6284", len([o for o in obs if o["variant"] == "protected" and o["status"] == 200]) == 6284)
ck("correlations_6408", len([o for o in obs if o["correlation_id"]]) == 6408)
pairs = json.loads(payloads["resource-vault-pairs.json"])
ck("pairs_41184", len(pairs) == child["native_vault_audit"]["pair_count"] == 41184)
rv = json.loads(payloads["full-resource-retained-verification-1792981132230121127.json"])
info["retained_result"] = rv.get("result")
info["retained_check_count"] = rv.get("check_count")
ck("retained_verified", rv.get("result") ==
   "VERIFIED retained component evidence; latency target FAIL; full acceptance incomplete")
ck("retained_53422", rv.get("check_count") == 53422 and rv.get("failed_checks") == [])
ck("retained_not_independent", rv.get("author_executed") is True
   and rv.get("native_replay") is False and rv.get("independent_custody") is False)
prof = manifests[PROFILES[1]]
ck("profiles_38_rows_18_readiness_1", len(prof["profiles"]) == 38
   and len(prof["profiled_rows"]) == 18 and len(prof["readiness_rows"]) == 1
   and prof["only_command_changed"] is True and prof["diagnostic_result"] == "COLLECTED")
failed_prof = manifests[PROFILES[0]]
ck("failed_profile_retained", failed_prof.get("diagnostic_result") != "COLLECTED"
   and not failed_prof["profiled_rows"])
prof_text = json.dumps(prof, sort_keys=True)
info["profile_totals_in_signed_manifest"] = {
    n: (n in prof_text) for n in ("1008.246", "539.763", "112.895", "978.392")}
failed_child = json.loads(payloads[FAILED + "/child.json"])
ck("startup_failure_retained", not failed_child["observations"]
   and manifests[FAILED]["native_result"] != "PASS")

# ---- secret-shaped scan + scan-record reconciliation ----------------------
patterns = [rb"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----", rb"\bfw_[A-Za-z0-9_-]{20,}",
            rb"\bsk-[A-Za-z0-9]{20,}", rb"\bhvs\.[A-Za-z0-9]{20,}",
            rb"\bghp_[A-Za-z0-9]{36}", rb"AKIA[0-9A-Z]{16}"]
blob = b"\n".join(payloads.values()) + diff_binary
info["secret_shaped_hits"] = {p.decode(): len(re.findall(p, blob)) for p in patterns}
ck("no_secret_shaped_material", sum(info["secret_shaped_hits"].values()) == 0)
info["local_absolute_path_in_artifacts"] = b"/home/axehe" in blob
kv = json.loads(payloads["known-value-payload-scan.json"])
info["scan_recorded"] = kv["candidate_diff_sha256"]
info["scan_matches_head_diff"] = kv["candidate_diff_sha256"] == info["diff_binary_sha256"]
info["scan_matches_self_review"] = kv["candidate_diff_sha256"] == SELF_SCAN
ck("scan_record_hygiene", kv["known_value_count"] == 2163 and kv["known_secret_hits"] == 0)
ck("scan_binds_head_or_reconciled",
   info["scan_matches_head_diff"] or info["scan_matches_self_review"])
ck("scan_consistent_with_self_review", info["scan_matches_self_review"])

result = {"reviewed_head": HEAD, "base": BASE, "checks_total": len(checks),
          "checks_failed": sorted(k for k, v in checks.items() if not v), "info": info}
print(json.dumps(result, indent=2))
raise SystemExit(0 if all(checks.values()) else 1)
