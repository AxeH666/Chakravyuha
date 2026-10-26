## PR38 final verdict — `f2b8f1be01c182ca437056491e53c1b1056299b6`

**Base:** `70abdbd0da04df3151273915ed63a7542c2ba8ca` · **Branch:** `docs/full-resource-qualification` · **Commits:** 2 · **Source frozen at head** (local/HEAD, branch ref, remote-tracking ref and the pushed ref all equal `f2b8f1be…`; `.git/logs` shows only `470723a7…` → `f2b8f1be…`).

### Verdict: **PASS-with-non-blocking-findings** at `f2b8f1be01c182ca437056491e53c1b1056299b6`

This is evidence/assessment approval under EA-01, **not** G16/G02 acceptance, not a formal benchmark, and not independent native execution or custody. The original first program’s failure and the final program’s 325/328 result are **retained unchanged**; the three failed predicates are adjudicated below as *my verifier-assumption errors*, not content defects. Nothing in the producer evidence is relabelled.

---

## 1. The original results, retained

- First head `470723a7…`: unchanged 252-line program (`8d178f92…`), 272/274, exit 1, `stdout/stderr/result` bound in `docs/evidence/full-resource-review/index.json:5-9`, empty stderr, two scan-scope failures retained (`docs/reviews/pr38-first-independent-review.md:3-7`, `LIMITATIONS.md:1185-1191`, `IMPLEMENTATION_PLAN.md:1048-1053`).
- Frozen head `f2b8f1be…`: unchanged 387-line program (`7490db69…`), **328 checks, 325 pass, exit 1**, failures exactly `doc_scan_scope_text`, `scan_initial_limits`, `second_commit_docs_tool_only`. I do not convert this to 328/328.
- The attached `info` payload has exactly the key set my program prints, and the passing set includes the substantive gates; the reported `attestation_path` `/tmp/opencode/…` is consistent with an attachment read, not a private path.

## 2. Adjudication of the three failures (independent, against committed files)

**F1 — `second_commit_docs_tool_only`: my allowlist bug, not a scope violation.**
My predicate allowed only `docs/**` + the tool; the second commit also touches root `IMPLEMENTATION_PLAN.md` and `LIMITATIONS.md` (stdout `second_commit_paths`). Root documentation was explicitly part of the reviewed remediation. The substantive scope gate — the whole-PR `diff_no_source_test_contract_changes` — **passed with `forbidden_diff_paths: []`**, and `source_inputs_bound_at_head` passed on all 174 inputs with no mismatch, which independently proves no `chakravyuh/`, `runtime/`, `policy/`, `contracts/`, `tests/`, `uv.lock` change anywhere in the PR. I read both edited regions at this head: `LIMITATIONS.md:1185-1191` (“BLOCKED on verification, no confirmed blocking content defect … no acceptance status changes”) and `IMPLEMENTATION_PLAN.md:1048-1053` (“do not merge on the first verdict”), and they are appended after the unchanged earlier paragraphs (`LIMITATIONS.md:1155-1182`, `IMPLEMENTATION_PLAN.md:1037-1045`). No limitation text was weakened; the edits are accurate and conservative. **Verifier assumption error.**

**F2 — `doc_scan_scope_text`: my substring crossed a line break, not a missing statement.**
My predicate searched the raw text for `"not claimed to bind a committed head"`. The committed report reads: “…an earlier staging diff that was not separately retained; it is not claimed to bind a committed / head.” (`docs/full-resource-qualification.md:104-106`) — the statement spans the newline. Whitespace-normalised, the intended statement is present, and it matches `scan-invocations.json:59-60`. **Verifier assumption error.**

**F3 — `scan_initial_limits`: my predicate looked in the wrong field, not an undisclosed limit.**
`input_construction` (`scan-invocations.json:59`) states the staged-diff construction and “concatenation of the47 raw input file bytes”; the retention/head-binding limit is in the adjacent `binding_limit` (`:60`): “Initial staging diff itself was not retained; no committed-head binding is claimed … This historical scan is not the final-head diff scan.” The report states the same fact (“not separately retained”, `docs/full-resource-qualification.md:104-105`). Both facts are disclosed; no staging snapshot is fabricated. **Verifier assumption error.**

## 3. What the 325 passing predicates establish (primary-executed, my logic)

- Final-scan attestation replay: `sha256(git diff --binary base..head) = 0daeb698…`, combined `diff + 53 expanded indexed payloads = 5f59f9d1…` equals both the attestation and the producer scan record; all 53 input hashes/byte counts match the index (`attestation_*` all passed). This is the independent diff/public-input binding I required.
- First-head diff scan recomputed at `adc04a4b…`; initial 47-input payload scan recorded distinctly with its staging limit (`scan_*` all passed).
- 174 measurement source inputs unchanged; 49 first-head artifacts byte-identical (`first_head_artifacts_changed: []`); 53 complete indexed payloads; signatures/plan bindings verified.
- Public verifier: no `require()` message removed, 8 added, profile-derivation and checkpoint-limit text present (`tool_requires_removed: []`).
- Report vs artifacts: seven table rows, revocation p95/max, warmups 120/10-each, 12,000 measured, 6,288 receipts/6,284 positives/6,408 correlations/41,184 pairs, retained verifier 53,422 and `state` retention, startup failure retained.
- Profile derivation reproduced from retained entries: 19 profiles, 1008.246/539.763/978.392/112.895 ms, 61 handshakes, matching `docs/full-resource-qualification.md:138-149`.
- 83-check set unchanged (`checks_extra: []`, `checks_missing: []`), B1 gates present; secret-shaped scan 0 across all payloads + diff.

## 4. Findings

**BLOCKING:** none.

**NON-BLOCKING (carried, unchanged):**
- Final-head scan attestation is review-input only and cannot bind the head it measures (`scan-invocations.json:62-72`; doc `:102-109`). Commit it in the post-review record with the self-reference limit stated.
- Scan hit count (0/2163) remains producer-only; only input hashes are independently reproducible.
- Profile totals are reproduced by a published, producer-chosen classification rule; still instrumented, overlapping, non-additive.
- Same-bundle collector checkpoint is a documented limitation, not rollback resistance (`tools/verify_resource_qualification.py:214`; doc `:98-100`).
- Absolute `.local`/`/home/axehe` paths remain in signed artifacts (preservation rationale) and in newly authored `scan-invocations.json:11-57` (no preservation rationale applies there).
- The final 387-line program/stdout/result and the delta output are not committed at this frozen head and cannot be self-bound; retain them in the next docs commit.
- `docs/evidence/full-resource-review/` and the final execution record are not linked from `docs/README.md`/`docs/README` map.
- Unchanged: 83 checks ≠ G16/acceptance; latency 1633.391 % **FAIL**; G02/G16 NOT TESTED; native Linux, independent custody, live DRONA key gaps; EA-01 dispositions from the first review stand.

**OBSERVATIONS:** my three failed predicates are review defects, not PR defects, and should be recorded as such alongside the unchanged 325/328; `actual_effect_wait_observed`/`actual_revoke_wait_observed` remain literal booleans gated by `wait_for` (`chakravyuh/resource_validation.py:120-137`) — pre-existing.

## 5. Delta program (record confirmation of the three adjudicated predicates)

Run from the repo root; arguments are the approved attachments. Read-only, no network/containers/`.local`.

`.venv/bin/python /tmp/opencode/pr38_delta.py <pr38_final_program.py> <stdout.json> <result.json>`

```python
#!/usr/bin/env python3
"""PR38 delta: verify original failed set + adjudicate the 3 predicates. Read-only."""
import hashlib, json, re, subprocess, sys
from collections import Counter
from pathlib import Path

BASE = "70abdbd0da04df3151273915ed63a7542c2ba8ca"
FIRST = "470723a75304e54375e755b2785d23377d939691"
HEAD = "f2b8f1be01c182ca437056491e53c1b1056299b6"
PROGRAM_SHA = "7490db6932fd9d63425fdc1d37ad482144355af448d26837158e4ea959fea38b"
FULL = "full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79"
DIR = "docs/evidence/full-resource-qualification"
ROOT = Path.cwd()
checks, info = {}, {}

def git(*a): return subprocess.check_output(["git", *a], cwd=ROOT)
def obj(p): return git("cat-file", "-p", p)
def sha(b): return hashlib.sha256(b).hexdigest()
def ck(n, v): checks[n] = bool(v)

prog, out, res = (Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))

# --- exact head / original result retained --------------------------------
ck("head_exact", git("rev-parse", "HEAD").decode().strip() == HEAD)
ck("base_exact", git("rev-parse", HEAD + "^^").decode().strip() == BASE)
ck("two_commits", git("rev-list", "--count", BASE + ".." + HEAD).decode().strip() == "2")
ck("branch", git("branch", "--show-current").decode().strip() == "docs/full-resource-qualification")
ck("remote_tracking_head", git("rev-parse",
   "refs/remotes/origin/docs/full-resource-qualification").decode().strip() == HEAD)
info["working_tree"] = git("status", "--porcelain").decode().splitlines()
ck("program_hash", sha(prog.read_bytes()) == PROGRAM_SHA)
o = json.loads(out.read_text()); r = json.loads(res.read_text())
ck("original_result_retained",
   o["reviewed_head"] == HEAD and o["checks_total"] == 328 and r["exit_code"] == 1
   and r["head"] == HEAD and r["program_sha256"] == PROGRAM_SHA)
ck("original_failed_set_retained",
   sorted(o["checks_failed"]) == ["doc_scan_scope_text", "scan_initial_limits",
                                  "second_commit_docs_tool_only"])

# --- F1: documentation scope + additive-only root-doc edits ----------------
paths = [l.split("\t")[-1] for l in git("diff", "--name-status", BASE + ".." + HEAD).decode().splitlines()]
second = [l.split("\t")[-1] for l in git("diff", "--name-status", FIRST + ".." + HEAD).decode().splitlines()]
forbidden = [p for p in paths if re.match(r"^(chakravyuh|runtime|policy|contracts|tests|web)/", p)
             or p in ("pyproject.toml", "uv.lock")]
ck("whole_pr_no_source_test_contract_change", not forbidden)
roots = {"IMPLEMENTATION_PLAN.md", "LIMITATIONS.md", "Future Work.md",
         "pending_answers.md", "README.md"}
ck("second_commit_doc_scope_only",
   all(p.startswith("docs/") or p == "tools/verify_resource_qualification.py" or p in roots
       for p in second))
for path in ("LIMITATIONS.md", "IMPLEMENTATION_PLAN.md"):
    old = Counter(l for l in obj(FIRST + ":" + path).decode().splitlines() if l.strip())
    new = Counter(l for l in obj(HEAD + ":" + path).decode().splitlines() if l.strip())
    removed = [l for l in old if old[l] > new[l]]
    info["removed_lines/" + path] = removed[:10]
    ck("root_doc_only_extended/" + path, not removed)
lim = obj(HEAD + ":LIMITATIONS.md").decode()
imp = obj(HEAD + ":IMPLEMENTATION_PLAN.md").decode()
ck("limitations_states_blocked_review",
   "PR38 first review at `470723a` BLOCKED on verification" in lim
   and "no confirmed blocking content defect" in lim)
ck("plan_states_no_merge_on_first_verdict", "PR38 review remediation" in imp
   and "do not merge on the first verdict" in imp)

# --- F2: doc statement after whitespace normalisation ----------------------
doc = obj(HEAD + ":docs/full-resource-qualification.md").decode()
norm = re.sub(r"\s+", " ", doc)
ck("doc_scan_scope_normalized",
   "not claimed to bind a committed head" in norm and "47 raw inputs" in norm
   and "not separately retained" in norm)
ck("doc_checkpoint_and_env_limits", "whole-tail rollback" in norm and "pinned `.venv`" in norm)

# --- F3: initial-scan record fields ----------------------------------------
scan = json.loads(obj(HEAD + ":" + DIR + "/scan-invocations.json"))
ic = scan["initial_payload_scan"]["input_construction"]
bl = scan["initial_payload_scan"]["binding_limit"]
ck("scan_initial_construction_fields",
   "git diff main --cached --binary" in ic and "47 raw input file bytes" in ic)
ck("scan_initial_binding_limit_fields",
   "not retained" in bl and "no committed-head binding is claimed" in bl
   and "not the final-head diff scan" in bl)
ck("scan_initial_47_args", len(scan["initial_payload_scan"]["command"]) == 49)
ck("scan_records_distinct",
   scan["initial_payload_scan"]["candidate_diff_sha256"]
   != scan["final_diff_scan"]["candidate_diff_sha256"])

# --- substantive gates must still hold (not dropped) -----------------------
manifest = json.loads(obj(HEAD + ":" + DIR + "/" + FULL + "/manifest.json"))["value"]
bad = []
for rel, expected in manifest["source_inputs"].items():
    try:
        if sha(obj(HEAD + ":" + rel)) != expected:
            bad.append(rel)
    except subprocess.CalledProcessError:
        bad.append(rel)
info["source_inputs_mismatch"] = bad
ck("source_inputs_bound_at_head", not bad)
ck("first_head_scan_binding", sha(git("diff", "--binary", BASE + ".." + FIRST)) ==
   scan["final_diff_scan"]["candidate_diff_sha256"] ==
   "adc04a4b0e0dac76babbe5cdd948b1d72babf01b4f9d1162c2a6b072976f0c0a")

result = {"reviewed_head": HEAD, "checks_total": len(checks),
          "checks_failed": sorted(k for k, v in checks.items() if not v), "info": info}
print(json.dumps(result, indent=2))
raise SystemExit(0 if all(checks.values()) else 1)
```

## 6. Merge position

**Merge-ready under EA-01 at `f2b8f1be01c182ca437056491e53c1b1056299b6`**, with every limitation above retained: the 325/328 result stands as recorded, the three failed predicates are adjudicated as reviewer-check errors (not content defects), and the merged state remains component qualification — latency **FAIL 1633.391 %**, G02/G16 **NOT TESTED**, no standard-Linux, custody, or live-DRONA claim. The delta program is submitted for retention; if its output is not all-true, this verdict must be withdrawn and the head re-reviewed.