# PR38 first independent review and author response

Exact reviewed head `470723a75304e54375e755b2785d23377d939691`. Designated Fireworks DeepSeek review returned BLOCKED for verification, with no confirmed blocking content defect. The unchanged252-line reviewer program (SHA256 `8d178f92fa68ee07994e05904d6f78ff3f7a820321519ac7748ed3a450576bca`) was executed by the primary agent:272/274 checks passed; only the two scan-equality predicates failed. They compared different byte scopes. The final staged diff hash equals the reviewer-recomputed committed diff hash; the initial scan additionally included47 raw payload inputs and preceded final staging. Both original scan records and both failures remain.

Remediation adds exact invocation/provenance records and the scanner snapshot, executable profile derivation, and explicit same-bundle checkpoint limits. The historical initial staging diff was not retained, so it is not claimed to bind a committed head. Pinned application dependencies are required for the verifier. Absolute fixture paths in signed historical artifacts are retained as non-secret metadata to preserve original signatures. Three supplemental descriptive records remain producer declarations; hashing them does not prove their private observations. New source requires fresh exact-head review.

Reviewer narrative corrections: FULL has `measured_request_retries:false` and explicit readiness handling; `no_business_retry:true` belongs to the original FAILED plan. The two scans were never identical input sets. These corrections do not alter the reviewer program or original review below.

## Verbatim first review

I'll start by verifying the exact head/base and inspecting the committed diff.

## Independent review — PR38

**Reviewed commit (exact):** `470723a75304e54375e755b2785d23377d939691`
**Base:** `70abdbd0da04df3151273915ed63a7542c2ba8ca`
**Branch:** `docs/full-resource-qualification` (single commit on base)

### Verdict: **BLOCKED — verification incomplete at this head**

No *blocking content defect* was confirmed in the reviewed documentation, evidence index or verifier source. The block is evidentiary: under my current read-only permissions I cannot execute Git/Python, so the diff scope and several numeric claims in the report are not yet independently checked. The exact read-only program I require is supplied at the end for the primary to execute unchanged. I will convert to **PASS-with-non-blocking-findings at this same head** only if (P1)–(P6) all return true and no forbidden diff path is printed. (If any check requires a committed edit, a new head needs a fresh review.)

---

### What I did verify (read-only, from Git metadata and committed files)

- HEAD = `470723a7…` (`refs/heads/docs/full-resource-qualification`); remote-tracking ref for the same branch = `470723a7…`; branch created from `70abdbd…`; exactly one commit.
- Evidence index is internally coherent: five run directories (`FAILED`, `FULL`, `RECOVERY`, two profile runs) as described in `docs/full-resource-qualification.md:9-12`; `index.json:255-257` states private-surface omissions and verifier scope.
- Signed manifests of the FULL run contain: `native_result:"PASS"`, `cleanup_verified:true`, `source_unchanged:true`, `exit_code:0`, `external_provider_calls:0`, `instrumentation_unchanged:true` with `instrumentation_sha256 = 817ac848…` (= published `full-resource-qualification-native.py`) and plan `harness_sha256 = bb9376c8…` (= published `run-full-resource-qualification-v2.py`). The FAILED plan binds `harness_sha256 = 8ab6bbfe…` (= published v1 wrapper) and the same native instrumentation, and its `prior_startup_failure.manifest_sha256` in the FULL plan (`45ea2c36…`) matches the FAILED manifest hash in the index. Wrapper → native-launcher → child chain is consistent.
- The FULL plan declares `planned_measured_requests:12000`, `warmups_per_workload_variant:10`, `revocation_trials:100`, `tamper_trials:100`, `measured_request_retries:false`, `no_business_retry:true`, `native_linux:"NOT TESTED"`, `independent_custody:"NOT TESTED"`, `G16:"NOT TESTED … <=20% preserved"`.
- The 83 component checks are not padded or renamed: an ordered `checks[...]` reconciliation against `chakravyuh/resource_probe.py`, `chakravyuh/resource_validation.py`, `chakravyuh/resource_benchmark.py` (79 literal names + the 4 `protected_response_checks` names) matches the child check set, and I confirmed presence of the material gates, including the four B1 exposure gates (`zero_out_of_scope_record_bytes`, `all_protected_response_observations_complete`, `whole_protected_responses_have_no_out_of_scope_fixture_markers`, `protected_json_responses_only_use_closed_schema`), `resource_revocation_p95_within_1000ms`, `native_database_confirms_actual_deletion`, `standalone_service_roles_cannot_bypass_live_session_revocation`, `compromised_app_certificate_cannot_reauthenticate_or_mint_grants`, `unresolved_dependency_never_claims_successful_revocation`.
- The FAILED run retains zero observations and a non-PASS result (verifier `require` at `tools/verify_resource_qualification.py:104`); the two supplemental capture failures are the `TypeError` files (`…/receipt-capture-failure-1.json:1`), reproduced by the real defect at `full-resource-qualification-native.py:44` vs `chakravyuh/business_lab.py:137`.
- The post-run clone is genuinely isolated as coded: `--network none`, `--read-only`, `--cap-drop ALL`, no published ports, original data dir not mounted, read-only transactions (`recover-full-resource-receipts.py:59-72,103`). The retained verifier FAIL is correctly described (`verify-full-resource-retained.py:92-93`), and the report does not relabel it (`docs/full-resource-qualification.md:74-80`).
- Latency is explicitly FAIL everywhere it appears (doc `:32-40`, index `:6`, LIMITATIONS `:1160-1164`), and G16/G02/full acceptance are consistently marked incomplete.
- No divergence from the locked thresholds: G16 = ≤20 % p95 overhead (`contracts/acceptance-v1.json:1323-1335`), G02 = p95 ≤1 s + 100/100 post-revocation denial (`:1126-1140`). The report deliberately does **not** claim G02 even though the component clock is 102.986 ms and 100/100.
- The B1 disposition is intact: all protected observations, including setup/readiness, remain in the gates (`resource_validation.py:357-370,390`; `resource_probe.py:87-102`); no filtering or denominator narrowing.

### EA-01 bounded dispositions — assessed

1. **G16 latency FAIL (1633.391 %)** — correctly retained and not excused; EA-01 authorises continued construction, not a PASS. Acceptable.
2. **FW-12 startup reliability** — two zero-application-request failures retained; the successful profile used a diagnostic daemon-port preflight that is explicitly not installed in normal bootstrap (`docs/full-resource-qualification.md:96-113`). Acceptable bounded limitation.
3. **FW-10 continuous signed telemetry** — NOT TESTED, telemetry evidence is retained-collector verification only. Acceptable.
4. **Post-run receipt provenance** — clearly labelled supplemental, not an in-run export, same-host custody. Acceptable.
5. **Current profiles non-additive/instrumented, including readiness** — explicitly disclosed (`:115-129`); no causal speedup and no control removal claimed. Acceptable.

These are truthful limitations, not defects; none is used to relabel a failure as a pass. **83 checks / verifier PASS is not G16 or product acceptance**, and the package says so in `index.json:5-7`, `:255-257` and the verifier’s own output (`tools/verify_resource_qualification.py:173-181`).

---

### Findings

#### BLOCKING
**B1 — Report/evidence numbers and diff scope are not yet independently verified (verification gap, not a confirmed defect).**
`docs/full-resource-qualification.md:32-40` (six per-route p95 pairs), `:54` (revocation maximum 154.634342 ms), `:91-92` (53,422 predicates) and `:123-125` (profile totals) are prose claims. The published verifier recomputes route metrics only against `child.json` (`tools/verify_resource_qualification.py:135-155`) and never reconciles them with the Markdown; it does not print the revocation maximum or the predicate count. I also could not verify that this commit touches only docs/evidence/tools (the “no production/test/contract change” claim) or that `known-value-payload-scan.json` corresponds to this head. Program below closes these.

#### NON-BLOCKING
**N1 — Known-value scan record does not bind the reviewed head.** `docs/evidence/full-resource-qualification/known-value-payload-scan.json:2` records `candidate_diff_sha256 = 68be708f…`, while the author self-review attachment claims `adc04a4b…` for the same 2163-value/0-hit scan; no PR38 scanner snapshot is committed (PR37 committed one at `docs/evidence/resource-observation-retention-v2/known-value-scanner-snapshot.py:47-50`). The 0-hit claim is therefore not traceable to `470723a7` and the 47 MB decompressed artifact set. Re-record the scan (exact command, inputs, head) or state the exact invocation that produced both hashes. Bounded producer-side scan only — not a universal detector.

**N2 — Profile stage totals have no committed derivation.** `docs/full-resource-qualification.md:123-125` (1008.246 / 539.763 / 112.895 ms over 61 calls / 978.392 ms, “19 of 38”) appear in no signed manifest field and no committed script (`profile-resource-stages-v5.py:18-22,110-116` retains raw profiles only). They are explicitly non-additive/instrumented, so this is a reproducibility gap, not an overclaim.

**N3 — Collector-chain check is self-referential.** `tools/verify_resource_qualification.py:112` passes `bundle['checkpoint']` as the trusted checkpoint into `verify()`, whose docstring states a caller-held checkpoint is mandatory to detect whole-tail rollback (`chakravyuh/evidence.py:171-179`). Combined with per-run ephemeral keys, “signed collector chain” proves internal consistency, not authorship or rollback resistance. The docs’ “same-host signatures, not independent custody” wording (`:92-94`) is honest but this specific limitation is not stated.

**N4 — Three indexed artifacts are hash-frozen but semantically unchecked**: `full-resource-startup-limitation.json`, `resource-profile-verification.json`, `known-value-payload-scan.json` are never opened by the verifier.

**N5 — Verifier portability.** `tools/verify_resource_qualification.py:20-21` imports `chakravyuh.evidence`, which imports `psycopg`/`psycopg_pool`; a third party cannot run the “public verifier” without the full application environment. Not a security issue.

**N6 — Local path disclosure.** The published recovery manifest embeds absolute paths/usernames (e.g. `/home/axehe/chakravyuha/.local/chakravyuh-receipt-…/data`). Not a secret; consider redaction in future publications.

#### OBSERVATIONS
- `actual_effect_wait_observed` / `actual_revoke_wait_observed` are literal `True` values gated by a raising `wait_for` (`resource_validation.py:120,124,137`); they are not independent measurements. Pre-existing, and the real wait predicates are present.
- No committed `docs/reviews/pr38-*` self-review record (attachment only) and no focused test for the new tool; repo precedent has no `tools/` tests, so non-blocking.
- `pending_answers.md` has no PR38 entry; no new owner decision is required (EA-01 pre-exists).
- Extra PII-free observation: `docs/full-resource-qualification.md:133-137` is accurate pre-review wording (“publication … review remains pending”).

### Provenance statement
The verifier PASS and the three mutation controls are **author/primary-executed**, as are all native runs; signatures are same-host and not independent custody. My review is static source/evidence assessment only. The program below would also be primary-executed, adding independent *review logic*, not independent native execution.

---

### Exact read-only verification program (text)

Run from the repository root with the pinned interpreter: `.venv/bin/python /tmp/opencode/pr38_verify.py`.
It reads only Git objects and committed files; no network, containers, `.local`, credentials or native suites. Exit 0 = all hard checks true.

```python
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
```

**Merge position:** not ready to merge at `470723a7…` on the evidence available to me. If the program returns all checks true (or the only failures are `scan_*` with an explained, non-source-changing reconciliation) and N1–N3 are accepted as bounded limitations, my assessment becomes **PASS-with-non-blocking-findings at `470723a75304e54375e755b2785d23377d939691`** — still explicitly *not* G16/G02 acceptance, not a formal benchmark, and not independent custody.
