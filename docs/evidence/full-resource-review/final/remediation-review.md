I'll verify the new head, then inspect the committed remediation.

## PR38 final exact-head review — `f2b8f1be01c182ca437056491e53c1b1056299b6`

**Base:** `70abdbd0da04df3151273915ed63a7542c2ba8ca` · **Branch:** `docs/full-resource-qualification` · **Commits:** 2
(`470723a7…` first reviewed head; `f2b8f1be…` remediation). Local HEAD, `refs/heads/…` and the remote-tracking ref all resolve to `f2b8f1be…`; `.git/logs` records exactly those two commits.

### Verdict: **BLOCKED — final approval withheld pending the updated final-head program output**

No blocking *content* defect is confirmed in the remediation; the remaining blockers are the two facts I still cannot compute under my unchanged read-only permissions: (a) the new head’s diff/source scope, and (b) the producer’s final-scan combined-input replay (`diff + 53 expanded indexed payloads = 5f59f9d1…`). If the program below returns all checks true, I will record **PASS-with-non-blocking-findings at `f2b8f1be…`**. This review and any subsequent execution are independent *review logic/assessment*, not independent native execution or custody.

---

## 1. Assessment of the unchanged first program at `470723a7…`

The retained record is internally consistent: `docs/evidence/full-resource-review/index.json:5-9` binds `pr38_verify.py` = `8d178f92…`, `stdout.json` = `633cfe20…`, `stderr.txt` = empty SHA, `result.json` = `fa1d329e…`; `result.json` reports `exit_code:1`, `head:470723a7…`, `program_sha256:8d178f92…`. I spot-checked the committed program against what I supplied (same `ck(...)` set, same scan predicates) — no check was removed, renamed or filtered, and `stderr.txt` is empty (`docs/evidence/full-resource-review/stderr.txt`).

What those 272 passes establish (all primary-executed, my logic):

- Diff scope at the first head: no `chakravyuh/`, `runtime/`, `policy/`, `contracts/`, `tests/`, `web/`, `pyproject.toml` or `uv.lock` path; `forbidden_diff_paths: []`.
- Measurement inputs: `source_inputs_bound_at_head: true`, 174 inputs, `source_inputs_mismatch: []` — the producer’s `inputs()` set (which includes `chakravyuh/evidence.py`, the module the verifier imports) is byte-identical to base.
- Report arithmetic: all seven table rows (`doc_p95/*`, `doc_overhead/*`, `doc_target/*`), `doc_revoke_p95` and `doc_revoke_max` passed against `child.json`; this closes the numeric half of my B1.
- Check-set integrity: `src_names = 83`, `checks_extra: []`, `checks_missing: []`, `checks_83_all_true`, B1 gates present.
- Retained evidence: `retained_verified`, `retained_53422`, `retained_not_independent`, `receipts_6288`, `positives_6284`, `correlations_6408`, `pairs_41184`, `startup_failure_retained`.
- Exposure/secret scan: `no_secret_shaped_material` (0 hits for all six patterns across all payloads + diff).

The two failures were **my** scope assumption, not evidence defects: `scan_binds_head_or_reconciled` and `scan_consistent_with_self_review` asserted one hash for two different byte sequences. The immediate consequence is correctly recorded in `docs/reviews/pr38-first-independent-review.md:3-7`, `LIMITATIONS.md:1185-1191` and `IMPLEMENTATION_PLAN.md:1048-1053`, with my verbatim review retained and my `no_business_retry` narrative error corrected separately (the program itself checked `measured_request_retries:false`, which passed).

## 2. Remediation assessment

**N1 (scan provenance) — substantially closed.** `scan-invocations.json:6-60` records the initial invocation, 47 file arguments, input construction and the explicit limit “no committed-head binding is claimed”; `:62-72` records the first-head diff-only invocation at `470723a7…` with `adc04a4b…`, which my program independently recomputed. `known-value-first-head-diff-scan.json:1` carries the same hash. `known-value-scanner-snapshot.py` is now committed and hash-bound (`scan-invocations.json:3` = index `a94a21c3…`). The final-head attestation is producer-side but its *public* input binding is replayable, which is what the updated program does. Residual limits are stated (`docs/full-resource-qualification.md:102-109`): the initial staging diff was not retained; a new head needs its own scan; not universal absence.

**N2 (profile totals) — closed as reproducible derivation.** `tools/verify_resource_qualification.py:173-190` selects the 19 profiles containing `resource_access.prepare` and sums `retained_functions` for `vault.py:call`, `psycopg/connection.py:wait`, `resource_access.py:prepare` and the native `do_handshake` label, then compares to the published numbers and prints them. Author output confirms 19 / 1008.246 / 539.763 / 978.392 / 112.895 / 61 (`pr38-remediation-final-verifier.stdout`), and `docs/full-resource-qualification.md:138-149` documents the rule and states it is not an invented request latency. `profile_totals_in_signed_manifest` remains false — the totals are derived, not signed fields — which is now correct and disclosed.

**N3 (collector checkpoint) — closed as a documented limitation**, not fixed: `tools/verify_resource_qualification.py:214`, `docs/full-resource-qualification.md:98-100` and the verifier output now state that the same-bundle checkpoint proves internal consistency with the Git-bound artifact, not authorship or whole-tail rollback resistance.

**N4/N5/N6** — scan records are now semantically bound (`:194-203`); the report requires the pinned `.venv`/application dependencies (`:19-20`); absolute fixture paths remain in signed historical bytes, with the redaction trade-off stated. No new credential content.

**No weakening detected statically:** existing section `tools/verify_resource_qualification.py:1-172` is unchanged in substance, profile/scan logic is added, and index entries for all 49 first-head artifacts look unchanged. The program below verifies both by AST-extracted `require()` messages and byte equality.

## 3. Remaining findings at the new head (subject to the program’s confirmation)

- **NON-BLOCKING — final-head scan record is review-input only.** `pr38-remediation-scan-attestation.json` cannot live inside the commit it measures; only the first-head binding is committed (`scan-invocations.json:62-72`). If the project wants a durable public record, commit the attestation in the follow-up review record and state the self-reference limit.
- **NON-BLOCKING — scan hit count remains producer-only.** The 2163 private known values are not available to a reviewer; only the *input hash* and public payload set are independently checkable. Stated in `docs/full-resource-qualification.md:107-109`.
- **OBSERVATION — absolute `.local` paths in newly authored metadata.** `scan-invocations.json:11-57` publishes `/home/axehe/...` paths. The signed-byte-preservation rationale does not strictly apply to this new unsigned file; relative paths would have avoided the disclosure. Non-secret.
- **OBSERVATION — profile classification rule is producer-chosen** (`fragment`/`endswith`), now explicit and mechanical; it is reproduced, not independently derived, and remains instrumented/non-additive.
- **OBSERVATION — execution evidence is not linked from the docs map.** `docs/README.md:97` links the review document but nothing references `docs/evidence/full-resource-review/index.json`; consider one line in `docs/README.md`.
- Unchanged: 83 component checks ≠ G16/overall acceptance; G16 latency 1633.391 % FAIL, G02/G16 NOT TESTED, native Linux/custody/live-key gaps, startup and telemetry limitations, and the EA-01 dispositions I accepted in the first review all stand.

---

## 4. Exact updated read-only verification program (text)

Run from the repository root: `.venv/bin/python /tmp/opencode/pr38_final_verify.py pr38-remediation-scan-attestation.json`
(the second argument is the approved attachment; read-only, no network/containers/`.local`). Exit 0 = all hard checks true.

```python
#!/usr/bin/env python3
"""PR38 final exact-head verification (f2b8f1b). Read-only; no network/.local."""
import ast, gzip, hashlib, io, json, math, re, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = "70abdbd0da04df3151273915ed63a7542c2ba8ca"
FIRST = "470723a75304e54375e755b2785d23377d939691"
HEAD = "f2b8f1be01c182ca437056491e53c1b1056299b6"
SCAN_SELF = "adc04a4b0e0dac76babbe5cdd948b1d72babf01b4f9d1162c2a6b072976f0c0a"
REVIEW_PROGRAM = "8d178f92fa68ee07994e05904d6f78ff3f7a820321519ac7748ed3a450576bca"
DIR = "docs/evidence/full-resource-qualification"
REVIEW = "docs/evidence/full-resource-review"
FULL = "full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79"
FAILED = "full-resource-qualification-a643f570ec1346b4b1264ff4c3b44f3e"
RECOVERY = "resource-receipt-recovery-f0358ba5264d45c7a815e0a917514326"
PROFILES = ("request-stage-diagnostic-37a050b89016470abe19b1d7bd3bdbbb",
            "request-stage-diagnostic-28b71dc9c4d541d1bb1c59a6282d6a05")
ATT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("pr38-remediation-scan-attestation.json")
ROOT = Path.cwd()
checks, info = {}, {}

def git(*a): return subprocess.check_output(["git", *a], cwd=ROOT)
def obj(p): return git("cat-file", "-p", p)
def sha(b): return hashlib.sha256(b).hexdigest()
def ck(n, v): checks[n] = bool(v)
def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()
def p95(v): return sorted(v)[math.ceil(0.95 * len(v)) - 1]

# ---- identity, diff scope --------------------------------------------------
ck("head_exact", git("rev-parse", "HEAD").decode().strip() == HEAD)
ck("base_exact", git("rev-parse", HEAD + "^^").decode().strip() == BASE)
ck("first_head_parent", git("rev-parse", HEAD + "^").decode().strip() == FIRST)
ck("two_commits", git("rev-list", "--count", BASE + ".." + HEAD).decode().strip() == "2")
ck("branch", git("branch", "--show-current").decode().strip() == "docs/full-resource-qualification")
ck("remote_tracking_head", git("rev-parse",
   "refs/remotes/origin/docs/full-resource-qualification").decode().strip() == HEAD)
ck("diff_check_clean", git("diff", "--check", BASE + ".." + HEAD) == b"")
paths = [l.split("\t")[-1] for l in git("diff", "--name-status", BASE + ".." + HEAD).decode().splitlines()]
info["diff_paths"] = paths
forbidden = [p for p in paths if re.match(r"^(chakravyuh|runtime|policy|contracts|tests|web)/", p)
             or p in ("pyproject.toml", "uv.lock")]
info["forbidden_diff_paths"] = forbidden
ck("diff_no_source_test_contract_changes", not forbidden and bool(paths))
ck("diff_no_secret_shaped_paths", not [p for p in paths
   if re.search(r"(\.local/|\.pem$|\.key$|\.password$|(^|/)\.env)", p)])
second = [l.split("\t")[-1] for l in git("diff", "--name-status", FIRST + ".." + HEAD).decode().splitlines()]
info["second_commit_paths"] = second
ck("second_commit_docs_tool_only",
   all(p.startswith("docs/") or p == "tools/verify_resource_qualification.py" for p in second))
diff_binary = git("diff", "--binary", BASE + ".." + HEAD)
info["diff_binary_sha256"] = sha(diff_binary)

# ---- index, payloads, signatures ------------------------------------------
index = json.loads(obj(HEAD + ":" + DIR + "/index.json"))
ck("index_source", index["source_revision"] == BASE)
ck("index_acceptance_incomplete", index["product_acceptance"] == "INCOMPLETE")
ck("index_g16_fail_visible", index["full_G16"].startswith("NOT TESTED") and "FAIL" in index["full_G16"])
ck("index_provenance_explicit",
   "Author execution" in index["provenance"] and "not independent custody" in index["provenance"])
ck("index_private_omissions_explicit",
   "omitted_private_surfaces" in index and "author_verifier_layout" in index)
info["index_file_count"] = len(index["files"])
payloads, expanded = {}, {}
for rel, meta in index["files"].items():
    path = Path(rel)
    ck("index_path_safe/" + rel, (not path.is_absolute()) and ".." not in path.parts)
    raw = obj(HEAD + ":" + DIR + "/" + rel)
    ck("artifact_sha/" + rel, sha(raw) == meta["sha256"])
    if rel.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        ck("expanded_bound/" + rel, len(raw) <= 64 * 1024 * 1024)
        key = rel[:-3]
    else:
        key = rel
    ck("expanded_sha/" + key,
       len(raw) == meta["uncompressed_bytes"] and sha(raw) == meta["uncompressed_sha256"])
    payloads[key] = raw
    expanded[rel] = raw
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
    info["private_omitted/" + d] = sorted(
        n for n in manifests[d]["artifact_sha256"] if d + "/" + n not in payloads)
    for n, expected in manifests[d]["artifact_sha256"].items():
        if d + "/" + n in payloads:
            ck("manifest_binding/" + d + "/" + n, sha(payloads[d + "/" + n]) == expected)

# first-head artifacts byte-identical at the new head
first_index = json.loads(obj(FIRST + ":" + DIR + "/index.json"))
changed = [r for r in first_index["files"]
           if sha(obj(FIRST + ":" + DIR + "/" + r)) != sha(obj(HEAD + ":" + DIR + "/" + r))]
info["first_head_artifacts_changed"] = sorted(changed)
ck("first_head_artifacts_unchanged", not changed)

# ---- measurement inputs unchanged from base to final head ------------------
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
plan_value = json.loads(payloads[FULL + "/plan.json"])["value"]
ck("plan_counts", plan_value["counts"] == {
    "measured_samples_per_workload_variant": 1000, "workloads": 6, "variants": 2,
    "planned_measured_requests": 12000, "warmups_per_workload_variant": 10,
    "revocation_trials": 100, "tamper_trials": 100})
ck("plan_no_measured_retry", plan_value.get("measured_request_retries") is False)

# ---- public verifier checks not removed/weakened ---------------------------
def require_msgs(text):
    out = []
    for node in ast.walk(ast.parse(text)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "require" and len(node.args) == 2):
            a = node.args[1]
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                out.append(a.value)
    return out
old_tool = obj(FIRST + ":tools/verify_resource_qualification.py").decode()
new_tool = obj(HEAD + ":tools/verify_resource_qualification.py").decode()
old_req, new_req = require_msgs(old_tool), require_msgs(new_tool)
info["tool_requires_added"] = sorted(set(new_req) - set(old_req))
info["tool_requires_removed"] = sorted(set(old_req) - set(new_req))
ck("tool_no_check_removed", not info["tool_requires_removed"])
ck("tool_check_count_not_reduced", len(new_req) >= len(old_req))
ck("tool_profile_derivation_present", "resource_access.py:" in new_tool
   and "reported profile cumulative totals" in new_req)
ck("tool_checkpoint_limit_text", "whole-tail rollback resistance" in new_tool)

# ---- child consistency / check-set integrity ------------------------------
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

# ---- report vs artifacts ---------------------------------------------------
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

# ---- profiles: reproduce the 19-profile totals from retained entries ------
prof = manifests[PROFILES[1]]
ck("profiles_38_rows_18_readiness_1", len(prof["profiles"]) == 38
   and len(prof["profiled_rows"]) == 18 and len(prof["readiness_rows"]) == 1
   and prof["only_command_changed"] is True and prof["diagnostic_result"] == "COLLECTED")
failed_prof = manifests[PROFILES[0]]
ck("failed_profile_retained", failed_prof.get("diagnostic_result") != "COLLECTED"
   and not failed_prof["profiled_rows"])
execp = [p for p in prof["profiles"] if any(
    "/resource_access.py:" in r["function"] and r["function"].endswith(":prepare")
    for r in p["retained_functions"])]
ck("profile_execution_subset_19", len(execp) == 19)
totals = {}
for label, frag, end in (("vault_call", "/chakravyuh/vault.py:", ":call"),
                         ("database_wait", "/psycopg/connection.py:", ":wait"),
                         ("resource_prepare", "/resource_access.py:", ":prepare"),
                         ("native_tls_handshake",
                          "<method 'do_handshake' of '_ssl._SSLSocket' objects>", "")):
    rows = [r for p in execp for r in p["retained_functions"]
            if frag in r["function"] and r["function"].endswith(end)]
    totals[label] = {"cumulative_ms": round(sum(r["cumulative_seconds"] * 1000 for r in rows), 3),
                     "calls": sum(r["calls"] for r in rows)}
info["profile_totals_derived"] = totals
ck("profile_totals_reproduced",
   {k: v["cumulative_ms"] for k, v in totals.items()} == {
       "vault_call": 1008.246, "database_wait": 539.763,
       "resource_prepare": 978.392, "native_tls_handshake": 112.895}
   and totals["native_tls_handshake"]["calls"] == 61)
m = re.search(r"Vault call time totals(\d+\.\d+)ms", doc)
n = re.search(r"database wait time(\d+\.\d+)ms", doc)
q = re.search(r"native TLS handshake time(\d+\.\d+)ms \((\d+) calls\)", doc)
r = re.search(r"Resource preparation totals(\d+\.\d+)ms", doc)
ck("doc_profile_totals", bool(m and n and q and r)
   and abs(float(m.group(1)) - 1008.246) < 1e-9 and abs(float(n.group(1)) - 539.763) < 1e-9
   and abs(float(q.group(1)) - 112.895) < 1e-9 and q.group(2) == "61"
   and abs(float(r.group(1)) - 978.392) < 1e-9)
ck("doc_19_profiles", "19 contain resource preparation" in doc)
ck("doc_scan_scope_text", "47 raw inputs" in doc
   and "not claimed to bind a committed head" in doc)
ck("doc_checkpoint_limit", "same bundle" in doc and "whole-tail rollback" in doc)
ck("doc_pinned_env", "pinned `.venv`" in doc)

# ---- scan scopes (scope-accurate, replaces the two wrong first-head checks) -
scan = json.loads(payloads["scan-invocations.json"])
payload_scan = json.loads(payloads["known-value-payload-scan.json"])
diff_scan = json.loads(payloads["known-value-first-head-diff-scan.json"])
diff_first = git("diff", "--binary", BASE + ".." + FIRST)
info["first_head_diff_sha256"] = sha(diff_first)
ck("scan_first_head_diff_recomputed", sha(diff_first) == SCAN_SELF)
ck("scan_first_head_record",
   diff_scan["candidate_diff_sha256"] == scan["final_diff_scan"]["candidate_diff_sha256"] == sha(diff_first))
ck("scan_first_head_bound_head",
   scan["final_diff_scan"]["head"] == FIRST and scan["final_diff_scan"]["base"] == BASE
   and len(scan["final_diff_scan"]["command"]) == 2)
ck("scan_initial_payload_scope",
   payload_scan["candidate_diff_sha256"] == scan["initial_payload_scan"]["candidate_diff_sha256"]
   != sha(diff_first))
ck("scan_initial_47_inputs", len(scan["initial_payload_scan"]["command"]) == 49)
ck("scan_initial_limits",
   "not separately retained" in scan["initial_payload_scan"]["input_construction"]
   and "no committed-head binding is claimed" in scan["initial_payload_scan"]["binding_limit"])
ck("scan_records_distinct",
   payload_scan["candidate_diff_sha256"] != diff_scan["candidate_diff_sha256"])
ck("scan_counts_zero", all(s["known_value_count"] == 2163 and s["known_secret_hits"] == 0
                            for s in (payload_scan, diff_scan)))
snap = payloads["known-value-scanner-snapshot.py"].decode()
ck("scan_snapshot_bound", sha(payloads["known-value-scanner-snapshot.py"]) == scan["scanner_sha256"])
ck("scan_snapshot_construction",
   "'git','diff','main','--cached','--binary'" in snap and "patch += b''.join(" in snap)

# ---- final-head producer scan attestation: replay diff + 53 payloads ------
info["attestation_path"] = str(ATT)
if ATT.is_file():
    att = json.loads(ATT.read_text())
    ck("attestation_head", att["head"] == HEAD and att["base"] == BASE)
    ck("attestation_diff_matches", sha(diff_binary) == att["committed_diff_sha256"])
    order = [i["public_path"][len(DIR) + 1:] for i in att["inputs"]]
    ck("attestation_input_set",
       len(order) == len(set(order)) == len(index["files"]) and set(order) == set(index["files"]))
    good = True
    for item, rel in zip(att["inputs"], order):
        raw = expanded.get(rel)
        if raw is None or not (item["raw_sha256"] == sha(raw) and item["bytes"] == len(raw)):
            good = False
            break
    ck("attestation_input_bytes", good)
    combined = sha(diff_binary + b"".join(expanded[r] for r in order if r in expanded))
    info["attestation_combined_replay"] = combined
    ck("attestation_combined_replay",
       combined == att["combined_input_sha256_recomputed"]
       == att["producer_scan"]["candidate_diff_sha256"])
    ck("attestation_counts", att["producer_scan"]["known_value_count"] == 2163
       and att["producer_scan"]["known_secret_hits"] == 0)
    ck("attestation_scope_text", "not universal or independent scan" in att["semantics"]
       and "Private known values were used by producer only" in att["semantics"])
else:
    info["attestation_missing"] = True
    for name in ("attestation_head", "attestation_diff_matches", "attestation_input_set",
                 "attestation_input_bytes", "attestation_combined_replay",
                 "attestation_counts", "attestation_scope_text"):
        ck(name, False)

# ---- secret-shaped scan over every payload + final diff -------------------
patterns = [rb"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----", rb"\bfw_[A-Za-z0-9_-]{20,}",
            rb"\bsk-[A-Za-z0-9]{20,}", rb"\bhvs\.[A-Za-z0-9]{20,}",
            rb"\bghp_[A-Za-z0-9]{36}", rb"AKIA[0-9A-Z]{16}"]
blob = b"\n".join(payloads.values()) + diff_binary
info["secret_shaped_hits"] = {p.decode(): len(re.findall(p, blob)) for p in patterns}
ck("no_secret_shaped_material", sum(info["secret_shaped_hits"].values()) == 0)
info["local_absolute_path_in_artifacts"] = b"/home/axehe" in blob

# ---- retained first-review execution record -------------------------------
rr = json.loads(obj(HEAD + ":" + REVIEW + "/index.json"))
ck("review_record_file_set", set(rr["files"]) == {"pr38_verify.py", "stdout.json", "stderr.txt", "result.json"})
for name, expected in rr["files"].items():
    ck("review_record/" + name, sha(obj(HEAD + ":" + REVIEW + "/" + name)) == expected)
ck("review_record_program", rr["files"].get("pr38_verify.py") == REVIEW_PROGRAM)
ck("review_record_head", rr.get("reviewed_head") == FIRST)
rst = json.loads(obj(HEAD + ":" + REVIEW + "/stdout.json"))
ck("review_record_274", rst["checks_total"] == 274 and rst["checks_failed"] ==
   ["scan_binds_head_or_reconciled", "scan_consistent_with_self_review"])
exec_result = json.loads(obj(HEAD + ":" + REVIEW + "/result.json"))
ck("review_record_execution", exec_result["exit_code"] == 1 and exec_result["head"] == FIRST
   and exec_result["program_sha256"] == REVIEW_PROGRAM)
ck("review_record_stderr_empty", obj(HEAD + ":" + REVIEW + "/stderr.txt") == b"")
rvw = obj(HEAD + ":docs/reviews/pr38-first-independent-review.md").decode()
pre = rvw.split("## Verbatim first review")[0]
ck("review_doc_preamble", FIRST in pre and "272/274" in pre and "BLOCKED" in pre)
ck("review_doc_no_premature_approval", "PASS-WITH-NON-BLOCKING" not in pre.upper()
   and "APPROVED" not in pre.upper())
ck("review_doc_correction", "belongs to the original FAILED plan" in pre)
ck("review_doc_verbatim", "## Verbatim first review" in rvw and "scan_binds_head_or_reconciled" in rvw)
readme = obj(HEAD + ":docs/README.md").decode()
ck("readme_links_review", "reviews/pr38-first-independent-review.md" in readme)

info["head"] = HEAD
result = {"reviewed_head": HEAD, "base": BASE, "checks_total": len(checks),
          "checks_failed": sorted(k for k, v in checks.items() if not v), "info": info}
print(json.dumps(result, indent=2))
raise SystemExit(0 if all(checks.values()) else 1)
```

## 5. Merge position

Not merged-ready on my present evidence. The remediation is substantive and honest, and the first-head execution closes every substantive check I raised; what remains is the final-head recomputation above. **If that program returns all checks true**, I will issue **PASS-with-non-blocking-findings at `f2b8f1be01c182ca437056491e53c1b1056299b6`** with the findings in §3 retained, and explicitly not G16/G02 acceptance, not a formal benchmark, and not independent native execution/custody. If any of `attestation_diff_matches`, `attestation_combined_replay`, `attestation_input_set`, `source_inputs_bound_at_head` or `diff_no_source_test_contract_changes` fails, the verdict stays **BLOCKED** and must not be merged on this head.