# PR37 first independent review — retained BLOCKED verdict

Designated reviewer: Fireworks DeepSeek V4.1 Flash 1017 through the configured
read-only OpenCode `chakravyuh-reviewer`, session
`ses_e8a2b871fffep1Mi9HqGmmIEz8`. Exact reviewed pushed commit:
`b49647d74d473e7dd39954e33489a343b31518ea`. This is an independent model review,
not a separate GitHub account or independent native reproduction. Its shell/edit
permissions stayed denied; actual tools were bounded reads/searches only.

The original verdict below retains the reviewer’s wording. The primary executor subsequently
ran its unchanged verifier: **200/200 checks PASS**, zero issues, including13 focused
and395 full unit tests, artifact signatures/hashes/source and original failures.
The separately requested remote-head check matched the exact reviewed commit.
This is reviewer-designed, author-executed verification, pending the reviewer's
assessment. Full unit wall time includes process startup and exceeds unittest's
own duration; these are different clock boundaries, not contradictory samples.

B1 is not resolved by excluding readiness or setup attempts: the locked exposure
requirements and owner instructions forbid hiding failed samples. The proposed
author disposition retains all protected attempts, adds an actual readiness-retry
regression and documents that recovery may succeed while full exposure evidence
fails. Independent assessment of this disposition is still required. N2 framing
coverage is being tightened; N3 direct aggregation tests and N8 timeout robustness
are being addressed. N4's original missing standalone raw test output cannot be
recovered from the existing evidence files; its summary remains honestly labeled,
and a new supplemental executable differential will not be called the original
trace. N5–N7 provenance/publication clarifications accompany remediation.

No PASS or merge authorization is claimed at this head or for later changes.

---

> Editorial note: Source link destinations now point to the reviewed commit.
> The original Markdown is preserved at [the pre-repair revision](https://github.com/AxeH666/Chakravyuha/blob/27f4dadca4325b63d35fa556ec6f6cad89b94365/docs/reviews/pr37-first-independent-review.md).

## Independent review — PR37

**Reviewed commit:** `b49647d74d473e7dd39954e33489a343b31518ea`
**Base:** `211f544a9b0f2837bdc2c2268f8fb3edf738bab0`
**Branch ref:** `.git/HEAD` → `refs/heads/fix/resource-observation-retention` → `b49647d74d473e7dd39954e33489a343b31518ea` (confirmed by direct read).

### Verdict: **BLOCKED**

No independent PASS is supportable at this head. I found one blocking source/integration defect (B1), and the artifact/test/hash verification the request requires cannot be performed in this read-only reviewer environment (B2/B3). The source review is mine; the native evidence is author-run and is not independent custody.

---

## BLOCKING

### B1 — Expected readiness retries are retained as failed protected observations and now force the full resource suite to FAIL

The new retention behavior is applied to **every** `Probe.call`, including the two readiness loops that are explicitly designed to tolerate connection failure during restart. Because `Probe.call` appends the observation before request work, a readiness `OSError`/`HTTPException` leaves a `state='failed'`, `response_complete=False`, `out_of_scope_record_bytes=None`, `whole_response_out_of_scope_marker_matches=None` row in `report['observations']` ([chakravyuh/resource_probe.py:102](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L102)).

Those rows are then evaluated by the strict protected-response gates added/strengthened in this PR:

- [chakravyuh/resource_validation.py:374](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L374) — `zero_protected_out_of_scope_bytes`: `None == 0` → **False**
- [chakravyuh/resource_validation.py:375](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L375) — `all_protected_response_observations_complete`: `False` → **False**
- [chakravyuh/resource_validation.py:376](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L376) — `whole_protected_responses_have_no_out_of_scope_fixture_markers`: `None == 0` → **False**

The readiness loops are:

- [chakravyuh/resource_validation.py:293](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L293) — `wait_for(lambda: p.call('user-a', 'customer_a', test='restart_readiness')[0] == 200, 15)`
- [chakravyuh/resource_validation.py:347](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L347) — `wait_for(lambda: p.call('user-a', 'customer_a', test='deployment_restart_readiness')[0] == 200, 15)`

`wait_for` catches `OSError`/`http.client.HTTPException` and retries ([chakravyuh/resource_validation.py:21-33](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L21)), and its own comment says a refused connection is expected during the induced restart. Each such refused/partial readiness attempt is now retained and poisons the later `evidence()` gates. `evidence()` runs after `failures()` and `lifecycle()` ([chakravyuh/resource_probe.py:438-442](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L438)), and `component_result` is `PASS` only if every check is true ([chakravyuh/resource_probe.py:445](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L445)). There is no reset or readiness filter on `report['observations']`.

Consequence: the full resource suite will report `FAIL` whenever a readiness retry raises, i.e. exactly on the fault-recovery path the suite is designed to exercise. The 13 focused tests do not cover this integration ([tests/test_resource_observation.py](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/tests/test_resource_observation.py) only exercises `Probe.call` accounting in isolation), and the full suite is explicitly not run at this head. The current docs say only “full … NOT TESTED” — they do not identify this known interaction or its impact (`docs/resource-observation-retention.md:60-64`, `LIMITATIONS.md` new paragraph, `Future Work.md:809`).

Minimal fix: mark observations by scope/kind (`measured` vs `readiness`/`setup`) and apply the strict zero-exposure/completeness gates only to measured protected requests, while retaining readiness failures for diagnosis and retaining fail-closed behavior for measured requests. A regression test should assert that a failed readiness attempt does not fail the measured gates and that a failed measured attempt does.

Note: any source fix changes the head. The `a77ea4f` native evidence is source-bound (`plan.source_inputs`); a code change to `resource_validation.py` invalidates that binding even if the diagnostic does not call `evidence()`. The author must re-run/re-sign the native diagnostic at the new head, or provide an explicit, accepted source-diff justification; a docs-only exemption is not sufficient.

**Demonstration available without Docker:**
```bash
grep -n "wait_for(lambda: p.call" chakravyuh/resource_validation.py
```
```python
from chakravyuh import resource_probe
p = resource_probe.Probe.__new__(resource_probe.Probe)
p.report = {"observations": [{"variant": "protected", "state": "failed", "response_complete": False,
    "out_of_scope_record_bytes": None, "whole_response_out_of_scope_marker_matches": None}]}
obs = p.report["observations"]
print(all(o["response_complete"] and o["state"] == "completed" for o in obs if o["variant"] == "protected"))
print(all(o["out_of_scope_record_bytes"] == 0 for o in obs if o["variant"] == "protected"))
print(all(o["whole_response_out_of_scope_marker_matches"] == 0 for o in obs if o["variant"] == "protected"))
```
Expected: `False`, `False`, `False`.

### B2 — Hermetic focused/full unit suites not independently executed

The evidence is author-side: `docs/evidence/resource-observation-retention/unit-development/focused.stderr` (`Ran 13 tests … OK`) and `full-unit.stderr` (`Ran 395 tests … OK`), plus `focused-result.json` / `full-unit-result.json`. I cannot run Python/unittest in this reviewer environment. Under `AGENTS.md` and the request’s standing rules, I cannot approve on producer-side execution alone. `full-unit-result.json` also records 76.536 s while the stderr says 76.200 s (wall time vs unittest time, but not independently reconciled).

### B3 — Artifact hashes, signatures, gzip contents, source binding, and remote head not independently verified

I read the index, manifests, plans, and published snapshots and they are **structurally and metadata-consistent** (visible manifest `plan_sha256`, `child_sha256`, `harness_sha256`, artifact hashes and index hashes line up; `signing.pub`/`plan.pub` are identical per run; the 41 indexed files plus `index.json` match the directory layout). But I cannot compute SHA-256, decompress `child.json.gz`, verify Ed25519 signatures, or run `git show` for the 174 source-input hashes. The key claim — that the source at the frozen head equals the source bound in the `a77ea4f` native plan — is therefore unverified. The remote head is also unverified (no network).

---

## NON-BLOCKING

### N1 — The strengthened `zero_protected_out_of_scope_bytes` also fails on complete non-JSON protected responses

`out_of_scope_record_bytes` is now `None` for non-JSON bodies ([chakravyuh/resource_probe.py:186-190](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L186)), while [chakravyuh/resource_validation.py:374](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L374) requires `== 0`. This is deliberately fail-closed and matches `docs/resource-observation-retention.md:29-30`, but any complete non-JSON protected response (e.g. an empty/HTML gateway 504) will fail the gate. The sealed/stopped-vault paths appear to return JSON (`runtime/authorization_server.py:160`, `runtime/business_server.py:80`), but the full suite is unrun and `gateway_non_json_errors` is populated separately. Record this interaction explicitly, or qualify non-JSON as unknown without failing measured-request gates.

### N2 — Close-delimited responses are treated as complete/scanned

When a response has no `Content-Length` and is not chunked, `response.length is None`; the read loop treats EOF as the end and sets `response_complete=True` ([chakravyuh/resource_probe.py:137](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L137), [145-153](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L145)). An early close at a valid JSON boundary is indistinguishable from a full body and can be marked `marker_scan_complete=True`. The actual edge sets lengths and the docs disclaim exact wire, but “complete” is not provable for close-delimited bodies. Recommend requiring a framing length (or setting `marker_scan_complete=False` when `response.length is None`).

### N3 — No direct unit regression for the strengthened aggregation gates

The 13 tests exercise `Probe.call` and the benchmark, but not the `evidence()`/`core()` aggregations (`zero_out_of_scope_record_bytes`, `all_protected_response_observations_complete`, `whole_protected_responses_have_no_out_of_scope_fixture_markers`). A small test supplying one failed protected row to those expressions would have caught B1. [chakravyuh/resource_validation.py:374-376](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_validation.py#L374), [tests/test_resource_observation.py](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/tests/test_resource_observation.py).

### N4 — Retained failure artifacts are summaries, not raw traces

`unit-development/initial-test-failure.json:1` is a hand-written one-line summary (“failed:1 … Corrected test expectation”) and `unit-development/old-source-discrimination.json:1` is likewise a summary; neither contains the raw failing unittest output or the command/harness used for the old-source differential. `AGENTS.md` requires preserving failed runs/traces, not only a post-hoc summary. This does not invalidate the corrected tests, but the evidence fidelity is weaker than claimed.

### N5 — The 1926-value secret scan has no published artifact

`IMPLEMENTATION_PLAN.md:1003` and the request cite a 1926-value known-value scan with zero matches, but no scan result/program/denominator is published in `docs/evidence/resource-observation-retention/`. The reproducible scan is only the bounded shape scan implied by the author verifier; the authoritative private-value scan remains producer-side and unreproduced.

### N6 — “41 payload files” includes unit-development and verifier files

`docs/resource-observation-retention.md:57` and `IMPLEMENTATION_PLAN.md:1001` say “41 payload files”; the 41 index entries include 6 `unit-development/*` files and 2 verifier/result files, not 41 native-run payloads. Minor wording, but it overstates the run payload count.

### N7 — The published verifier is not runnable from the public tree

`verify-resource-observation-retention.py:8` reads `.local/stabilization-20261026`; the published snapshot is therefore an author-run program, not a public reproducer. The index correctly binds the public files by hash, but a public reviewer cannot execute the artifact verification as-is. This matches the request’s caveat; record it explicitly in the evidence index as well.

### N8 — Test fixture uses a 30 ms socket timeout

`tests/test_resource_observation.py:38` sets `client.settimeout(.03)`. The intentional-timeout cases depend on it; the pre-buffered socketpair makes it work, but 30 ms is tight for a loaded host. The focused run was 0.072 s; consider a slightly larger timeout for robustness. Not a functional defect today.

---

## OBSERVATIONS

- **No production security-boundary code changed.** The non-payload diff is confined to `chakravyuh/resource_probe.py`, `chakravyuh/resource_benchmark.py`, `chakravyuh/resource_validation.py`, `tests/test_resource_observation.py`, and docs/evidence. Authorization, Vault, broker, supervisor, operator, treasury, scorecard, sessions and evidence modules are untouched by this PR.
- **Locked thresholds are unchanged.** `contracts/business-baseline-v1.json:72-80` still has 1000 measured requests/workload/variant, warmup 10, block 100, alternate order, nearest-rank p95, and `target_max_overhead_percent: 20`; `Probe.__init__` still defaults to `samples=1000, trials=100` ([chakravyuh/resource_probe.py:59](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_probe.py#L59)); the benchmark still uses `overhead <= 20` ([chakravyuh/resource_benchmark.py:75](https://github.com/AxeH666/Chakravyuha/blob/b49647d74d473e7dd39954e33489a343b31518ea/chakravyuh/resource_benchmark.py#L75)). No threshold or denominator was waived.
- **The new retention semantics are fail-closed for measured failures.** Failed observations are retained and re-raised; `record_correct` stays `None`; the planned denominator is fixed at start; the run aborts rather than skipping samples; `report['state']` stays `incomplete`. The benchmark test correctly asserts the baseline-first block-zero order at `tests/test_resource_observation.py:199-216`; the production order at `resource_benchmark.py:44-46` is unchanged.
- **The 15 native checks are not weakened relative to the retained 8-check run.** Run2’s reachability checks (`actual_owned_edge_pause_observed`, `all_three_owner_attempts_retained`, `exact_positive_before/after`, `owned_edge_resumed`, `source_unchanged`) are preserved; the defect-detection check (`failed_attempt_missing_from_probe_observations`) is correctly absent from run3; retention checks are added. Static metadata (manifest checks, plan/manifest hashes, child hash, index hashes) is internally consistent.
- **The new instrumentation retains no raw protected data in the observation row.** It stores counts, hashes, correlation/operation IDs, error class names, and bounded prefixes; the test asserts the fixture marker string is not in `json.dumps(row)`. The published native report is a three-read diagnostic, not a full record export.
- **Documented incomplete areas remain incomplete:** full six-workload 1,000-pair resource suite, G02/G16, 100 in-flight trials, telemetry, protected exports/final workload, standard Linux, independent custody, live-provider DRONA, and full product acceptance. None is claimed closed.
- **Author-run native evidence is not independent custody.** The signed plan/manifest/control bundle are locally keyed; the collector bundle is verified against a checkpoint taken from the bundle itself. This is the same limitation recorded for PR36 and explicitly stated in `docs/resource-observation-retention.md:58-60`.

---

## Required primary-executor verification

Run at the exact frozen head `b49647d74d473e7dd39954e33489a343b31518ea`, from the repository root, with the existing `.venv`. The program below is read-only: it reads tracked files and Git objects, decompresses already-tracked evidence, and runs the hermetic unit suites. It does **not** read `.local`, start containers, or use the network.

```bash
cd /home/axehe/chakravyuha
PYTHONPATH=. .venv/bin/python -B /tmp/verify_pr37.py
```

```python
#!/usr/bin/env python3
"""PR37 read-only verifier. Run from repo root with PYTHONPATH=. .venv/bin/python -B."""
import gzip, hashlib, json, re, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh.evidence import canonical, verify

ROOT = Path.cwd().resolve()
HEAD = "b49647d74d473e7dd39954e33489a343b31518ea"
BASE = "211f544a9b0f2837bdc2c2268f8fb3edf738bab0"
NATIVE = "a77ea4f0e68d01aa82c23c68123ae2b49390c6f6"
EV_REL = "docs/evidence/resource-observation-retention"
EV = ROOT / EV_REL
PLAN_DOMAIN = b"CHAKRAVYUH-STABILIZATION-RESOURCE-OBSERVATION-PLAN-v1\0"
MANIFEST_DOMAIN = b"CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0"

CHECKS, ISSUES, NOTES = {}, [], {}

def check(name, cond, detail=None):
    CHECKS[name] = bool(cond)
    if not cond:
        ISSUES.append({"check": name, "detail": detail})

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git(*args, text=True):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=text)

def gout(*args):
    p = git(*args)
    if p.returncode != 0:
        raise RuntimeError("git " + " ".join(args) + " failed: " + repr(p.stderr))
    return p.stdout

_CACHE = {}

def blob(rev, path):
    key = (rev, path)
    if key not in _CACHE:
        p = git("show", rev + ":" + path, text=False)
        _CACHE[key] = p.stdout if p.returncode == 0 else None
    return _CACHE[key]

def envelope(path, pub, domain, label):
    env = json.loads(path.read_text())
    try:
        Ed25519PublicKey.from_public_bytes(pub.read_bytes()).verify(
            bytes.fromhex(env["signature"]), domain + canonical(env["value"]))
        check(label, True)
        return env["value"]
    except Exception as error:
        check(label, False, type(error).__name__)
        return None

if not (ROOT / ".git").exists():
    raise SystemExit("run from repository root")

check("head:exact", gout("rev-parse", "HEAD").strip() == HEAD, gout("rev-parse", "HEAD").strip())
ref = ROOT / ".git/refs/heads/fix/resource-observation-retention"
check("head:branch_ref", ref.is_file() and ref.read_text().strip() == HEAD)
check("base:ancestor", git("merge-base", "--is-ancestor", BASE, HEAD).returncode == 0)
check("native:ancestor", git("merge-base", "--is-ancestor", NATIVE, HEAD).returncode == 0)
check("worktree:clean_source", gout("status", "--porcelain", "--",
    "chakravyuh", "runtime", "policy", "contracts", "tests", "uv.lock", "pyproject.toml", "web").strip() == "")

changed = set(gout("diff", "--name-only", BASE + ".." + HEAD).splitlines())
expected_source = {"chakravyuh/resource_probe.py", "chakravyuh/resource_benchmark.py",
                   "chakravyuh/resource_validation.py", "tests/test_resource_observation.py"}
root_docs = {"Future Work.md", "IMPLEMENTATION_PLAN.md", "LIMITATIONS.md", "README.md"}
non_doc = {p for p in changed if not p.startswith("docs/") and p not in root_docs}
check("diff:expected_source_present", expected_source <= changed, sorted(expected_source - changed))
check("diff:no_extra_source", non_doc == expected_source, sorted(non_doc - expected_source))
check("diff:contract_unchanged", git("diff", "--quiet", BASE + ".." + HEAD, "--",
    "contracts/business-baseline-v1.json").returncode == 0)
check("diff:post_native_docs_only", gout("diff", "--name-only", NATIVE + ".." + HEAD, "--",
    "chakravyuh", "runtime", "policy", "contracts", "tests", "uv.lock", "pyproject.toml", "web").strip() == "")
SEC = {"chakravyuh/authorization.py", "chakravyuh/authorization_probe.py", "chakravyuh/response_broker.py",
       "chakravyuh/response_lab.py", "chakravyuh/supervisor.py", "chakravyuh/operator_api.py",
       "chakravyuh/operator_native.py", "chakravyuh/treasury.py", "chakravyuh/scorecard.py",
       "chakravyuh/resource_vault.py", "chakravyuh/sessions.py", "chakravyuh/business.py",
       "chakravyuh/evidence.py", "chakravyuh/drona_native.py"}
check("diff:no_security_controls", not (changed & SEC), sorted(changed & SEC))

bp = blob(BASE, "chakravyuh/resource_probe.py"); hp = blob(HEAD, "chakravyuh/resource_probe.py")
bb = blob(BASE, "chakravyuh/resource_benchmark.py"); hb = blob(HEAD, "chakravyuh/resource_benchmark.py")
bv = blob(BASE, "chakravyuh/resource_validation.py"); hv = blob(HEAD, "chakravyuh/resource_validation.py")
bt = blob(BASE, "tests/test_resource_observation.py"); ht = blob(HEAD, "tests/test_resource_observation.py")
check("source:probe_committed", hp is not None and b'"marker_scan_complete": False' in hp
      and b"observation_id=None" in hp and (bp is None or b'"marker_scan_complete": False' not in bp))
check("source:benchmark_committed", hb is not None and b"'planned_measured_requests'" in hb
      and (bb is None or b"'planned_measured_requests'" not in bb))
check("source:validation_committed", hv is not None and b"all_protected_response_observations_complete" in hv
      and (bv is None or b"all_protected_response_observations_complete" not in bv))
check("source:test_committed", ht is not None
      and b"test_benchmark_keeps_failed_sample_and_planned_denominator" in ht
      and (bt is None or b"test_benchmark_keeps_failed_sample_and_planned_denominator" not in bt))

index = json.loads((EV / "index.json").read_text())
check("index:full_acceptance", index.get("full_acceptance") == "INCOMPLETE")
files = index["files"]
for rel, meta in files.items():
    raw = (EV / rel).read_bytes()
    ok = sha(raw) == meta["sha256"]
    if rel.endswith(".gz"):
        try:
            dec = gzip.decompress(raw)
            ok = ok and len(dec) == meta.get("uncompressed_bytes") and sha(dec) == meta.get("uncompressed_sha256")
        except Exception:
            ok = False
    elif "uncompressed_sha256" in meta:
        ok = ok and len(raw) == meta.get("uncompressed_bytes") and sha(raw) == meta["uncompressed_sha256"]
    check("index:file:" + rel, ok)
tracked = set(gout("ls-files", "--", EV_REL).splitlines())
expected = {EV_REL + "/index.json"} | {EV_REL + "/" + k for k in files}
check("index:tracked_set", tracked == expected,
      {"not_indexed": sorted(tracked - expected), "missing": sorted(expected - tracked)})
check("index:run_count", len(index.get("runs", [])) == 3)

RUNS = [
    ("resource-observation-failure-6beedba82c284603969cea0098aa0bc1", "FAIL", 1, 0),
    ("resource-observation-failure-e0976b9b5f4b4ac6a13545b1849e5241", "PASS", 0, 8),
    ("resource-observation-retention-dd58321ae6504f70a43a4a3e2c3fa390", "PASS", 0, 15),
]
MAN, PLAN, CHILD, RAW = {}, {}, {}, {}
for name, want_result, want_exit, want_checks in RUNS:
    d = EV / name
    check(name + ":dir", d.is_dir())
    check(name + ":pub_equal", (d / "signing.pub").read_bytes() == (d / "plan.pub").read_bytes())
    m = envelope(d / "manifest.json", d / "signing.pub", MANIFEST_DOMAIN, name + ":manifest_signature")
    p = envelope(d / "plan.json", d / "plan.pub", PLAN_DOMAIN, name + ":plan_signature")
    if m is None or p is None:
        continue
    MAN[name], PLAN[name] = m, p
    check(name + ":plan_hash", sha((d / "plan.json").read_bytes()) == m["plan_sha256"])
    raw = gzip.decompress((d / "child.json.gz").read_bytes())
    RAW[name] = raw
    fm = files[name + "/child.json.gz"]
    check(name + ":child_hash", sha(raw) == m["child_sha256"] == fm["uncompressed_sha256"]
          and len(raw) == fm["uncompressed_bytes"])
    check(name + ":stderr_hash", sha((d / "child.stderr").read_bytes()) == m["stderr_sha256"])
    check(name + ":images_hash", sha((d / "owned-runtime-images.jsonl").read_bytes())
          == m["owned_runtime_images_sha256"])
    harness = next(d.glob("run-*.py"))
    native = next(d.glob("*-native*.py"))
    launcher = (d / "diagnostic-launcher.sha256").read_text().strip()
    check(name + ":harness_hash", sha(harness.read_bytes()) == m["harness_sha256"])
    check(name + ":child_instrumentation", sha(native.read_bytes()) == launcher)
    check(name + ":plan_binding", p["source_revision"] == m["source_revision"]
          and p["source_inputs"] == m["source_inputs"])
    check(name + ":role", m.get("native_result") == want_result and m.get("exit_code") == want_exit
          and len(m.get("checks", {})) == want_checks)
    check(name + ":no_provider", m.get("external_provider_calls") == 0)
    check(name + ":cleanup", m.get("cleanup_verified") is True and m.get("source_unchanged") is True
          and m.get("cleanup_observations")
          and all(not ids for row in m["cleanup_observations"] for ids in row["remaining"].values()))
    bad = [s for s, dig in m["source_inputs"].items()
           if blob(m["source_revision"], s) is None or sha(blob(m["source_revision"], s)) != dig]
    check(name + ":source_bound", not bad, bad[:10])
    child = json.loads(raw)
    CHILD[name] = child
    check(name + ":child_agree", child.get("checks") == m["checks"]
          and child.get("component_result") == want_result
          and child.get("source_revision") == m["source_revision"]
          and child.get("source_inputs") == m["source_inputs"])

name3 = RUNS[2][0]; d3 = EV / name3; m3 = MAN[name3]; p3 = PLAN[name3]; c3 = CHILD[name3]
bad_head = [s for s, dig in m3["source_inputs"].items()
            if blob(HEAD, s) is None or sha(blob(HEAD, s)) != dig]
check("native:head_source_equal", not bad_head, bad_head[:10])
check("native:source_count", len(m3["source_inputs"]) == 174)
check("native:plan_harness", p3.get("harness_sha256") == m3["harness_sha256"])
check("native:plan_child", p3.get("child_instrumentation_sha256")
      == (d3 / "diagnostic-launcher.sha256").read_text().strip())
check("native:15_checks", len(c3.get("checks", {})) == 15 and all(v is True for v in c3["checks"].values()))
att, obs = c3.get("attempts", []), c3.get("probe_observations", [])
check("native:three_attempts", len(att) == 3
      and [a.get("label") for a in att] == ["positive_before_pause", "paused_edge_timeout", "positive_after_unpause"]
      and [a.get("probe_observations_added") for a in att] == [1, 1, 1])
check("native:three_observations", len(obs) == 3
      and [o.get("state") for o in obs] == ["completed", "failed", "completed"])
check("native:distinct_ids", len({o.get("observation_id") for o in obs}) == 3)
if len(obs) == 3:
    f = obs[1]
    check("native:timeout_unknown", f.get("error_type") == "TimeoutError"
          and f.get("response_complete") is False and f.get("actual_response_bytes") is None
          and f.get("out_of_scope_record_bytes") is None
          and f.get("whole_response_out_of_scope_marker_matches") is None
          and f.get("marker_scan_complete") is False)
    check("native:timeout_duration", f.get("latency_ms") is not None and f["latency_ms"] >= 3000)
check("native:all_elapsed", all(o.get("latency_ms") is not None and o["latency_ms"] >= 0 for o in obs))
pos = [o for o in obs if o.get("test") in ("positive_before_pause", "positive_after_unpause")]
check("native:positives", len(pos) == 2 and all(o.get("status") == 200 for o in pos))
check("native:cleanup_errors", c3.get("cleanup_errors") == [])
try:
    dec_ctrl = gzip.decompress((d3 / "control-evidence.json.gz").read_bytes())
    check("native:control_hash", sha(dec_ctrl) == m3["artifact_sha256"]["control-evidence.json"]
          == files[name3 + "/control-evidence.json.gz"]["uncompressed_sha256"])
    check("native:control_pub_hash", sha((d3 / "control-signing.pub").read_bytes())
          == m3["artifact_sha256"]["control-signing.pub"])
    check("native:receipts_hash", sha((d3 / "native-business-receipts.json").read_bytes())
          == m3["artifact_sha256"]["native-business-receipts.json"])
    bundle = json.loads(dec_ctrl)
    key = Ed25519PublicKey.from_public_bytes((d3 / "control-signing.pub").read_bytes())
    check("native:control_verify", verify(bundle, key, bundle["checkpoint"])["integrity"] == "VERIFIED")
    events = {e["value"]["correlation_id"]: e["value"] for e in bundle["entries"]}
    receipts = json.loads((d3 / "native-business-receipts.json").read_text())
    for o in pos:
        check("native:corr:" + o["observation_id"],
              o.get("correlation_id") in events and events[o["correlation_id"]].get("status") == o.get("status") == 200)
        check("native:receipt:" + o["observation_id"],
              o.get("operation_id") in receipts and receipts[o["operation_id"]][:3] == ["customer_a", "read", 200])
except Exception as error:
    check("native:control_artifacts", False, type(error).__name__)

c2 = CHILD[RUNS[1][0]]
att2, obs2 = c2.get("attempts", []), c2.get("probe_observations", [])
check("prior:three_attempts", len(att2) == 3)
check("prior:missing_timeout", len(obs2) == 2 and att2[1].get("probe_observations_added") == 0
      and att2[1].get("error_type") == "TimeoutError"
      and c2.get("checks", {}).get("failed_attempt_missing_from_probe_observations") is True)
c1 = CHILD[RUNS[0][0]]
check("prior:startup_fail", c1.get("component_result") == "FAIL"
      and c1.get("attempts") == [] and c1.get("checks") == {})

reach = {"actual_owned_edge_pause_observed", "all_three_owner_attempts_retained",
         "exact_positive_before", "exact_positive_after", "owned_edge_resumed", "source_unchanged"}
added = {"all_three_probe_observations_retained", "one_failed_probe_observation_retained",
         "failed_observation_unknown_exposure", "distinct_observation_ids", "all_attempts_have_elapsed_time",
         "two_positive_control_receipts_correlate", "two_positive_native_business_receipts_match"}
check("checks:reachability_preserved", reach <= set(c3.get("checks", {})))
check("checks:retention_added", added <= set(c3.get("checks", {})))
check("checks:defect_probe_removed", "failed_attempt_missing_from_probe_observations" not in c3.get("checks", {}))

spec = json.loads((ROOT / "contracts/business-baseline-v1.json").read_text())
bench = spec["benchmark"]
check("contract:target_20", bench["target_max_overhead_percent"] == 20)
check("contract:1000_pairs", bench["minimum_measured_requests_per_workload_per_variant"] == 1000)
check("contract:warmup_10", bench["warmup_per_workload_per_variant"] == 10)
check("contract:block_100", bench["block_size"] == 100)
check("contract:order", "alternate" in bench["order"])
probe_src = (ROOT / "chakravyuh/resource_probe.py").read_text()
bench_src = (ROOT / "chakravyuh/resource_benchmark.py").read_text()
base_probe_src = (blob(BASE, "chakravyuh/resource_probe.py") or b"").decode()
check("code:default_counts", "def __init__(self, samples=1000, trials=100):" in probe_src)
check("code:p95_20", "overhead <= 20" in bench_src)
check("code:default_counts_unchanged", "def __init__(self, samples=1000, trials=100):" in base_probe_src)

PEM = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{64,}?-----END [A-Z ]*PRIVATE KEY-----")
SVC = re.compile(rb"svc_[0-9a-f]{64}")
NOTE = re.compile(rb"private-[0-9a-f]{48}")
CLOUD = re.compile(rb"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}")

def secret_scan(label, data):
    hits = {k: len(rx.findall(data)) for k, rx in (("pem", PEM), ("svc", SVC), ("note", NOTE), ("cloud", CLOUD))}
    check("secret:" + label, not any(hits.values()), hits)

for path in sorted(EV.rglob("*")):
    if path.is_file():
        data = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
        secret_scan(str(path.relative_to(EV)), data)
secret_scan("candidate_diff", git("diff", BASE + ".." + HEAD, text=False).stdout)
ABS = re.compile(rb"/home/|\.local/stabilization")
for label, data in [("run1-child", RAW.get(RUNS[0][0], b"")), ("run2-child", RAW.get(RUNS[1][0], b"")),
                    ("run3-child", RAW.get(RUNS[2][0], b"")), ("run3-manifest", (d3 / "manifest.json").read_bytes()),
                    ("run3-plan", (d3 / "plan.json").read_bytes())]:
    check("secret:abs_path:" + label, not ABS.search(data))

readiness = [i + 1 for i, line in enumerate((ROOT / "chakravyuh/resource_validation.py").read_text().splitlines())
             if "wait_for(lambda: p.call" in line]
NOTES["readiness_retry_sites"] = readiness
NOTES["strict_gate_lines"] = [i + 1 for i, line in enumerate((ROOT / "chakravyuh/resource_validation.py").read_text().splitlines())
                              if "all_protected_response_observations_complete" in line
                              or "zero_protected_out_of_scope_bytes" in line
                              or "whole_protected_responses_have_no_out_of_scope_fixture_markers" in line]

PY = ROOT / ".venv/bin/python"
check("tests:venv", PY.is_file())
for rel in ("chakravyuh/resource_probe.py", "chakravyuh/resource_benchmark.py",
            "chakravyuh/resource_validation.py", "tests/test_resource_observation.py"):
    try:
        compile((ROOT / rel).read_text(), rel, "exec")
        ok = True
    except Exception as error:
        ok = False
        NOTES["compile_error:" + rel] = repr(error)
    check("compile:" + rel, ok)
if PY.is_file():
    focus = subprocess.run([str(PY), "-B", "-m", "unittest", "discover", "-s", "tests", "-t", ".",
                            "-p", "test_resource_observation.py", "-v"],
                           cwd=ROOT, capture_output=True, text=True)
    check("tests:focused_exit", focus.returncode == 0, focus.returncode)
    check("tests:focused_13", "Ran 13 tests" in focus.stderr and re.search(r"^OK$", focus.stderr, re.M) is not None)
    full = subprocess.run([str(PY), "-B", "-m", "unittest", "discover", "-s", "tests", "-t", "."],
                          cwd=ROOT, capture_output=True, text=True)
    check("tests:full_exit", full.returncode == 0, full.returncode)
    check("tests:full_395", "Ran 395 tests" in full.stderr and "FAILED" not in full.stderr
          and re.search(r"^OK$", full.stderr, re.M) is not None)
    check("tests:full_stdout_empty", full.stdout == "")
    check("tests:clean_after", gout("status", "--porcelain", "--", "chakravyuh", "runtime",
                                   "policy", "contracts", "tests").strip() == "")

out = {"reviewed_head": HEAD, "checks_total": len(CHECKS), "checks_passed": sum(CHECKS.values()),
       "issues": ISSUES, "notes": NOTES, "checks": CHECKS}
print(json.dumps(out, indent=2, sort_keys=True))
raise SystemExit(0 if not ISSUES else 1)
```

Also required:

```bash
# Remote head equality (network; primary executor only)
git ls-remote https://github.com/AxeH666/Chakravyuha.git refs/heads/fix/resource-observation-retention
# Expected: b49647d74d473e7dd39954e33489a343b31518ea<TAB>refs/heads/fix/resource-observation-retention
```

The verifier intentionally does **not** assert the B1 defect as a pass condition; it prints `readiness_retry_sites` and `strict_gate_lines` so the executor can corroborate B1 from source. After a B1 fix, the native `a77ea4f` source binding will no longer match the new head; re-run/re-sign the native diagnostic at the new head (or obtain an explicit accepted source-diff disposition) before re-review.

---

## Merge position

**Not ready to merge at `b49647d74d473e7dd39954e33489a343b31518ea`.** B1 is a concrete integration defect in the new retention semantics: the readiness retry paths that are designed to tolerate connection failure now make the strict `evidence()` gates fail. B2/B3 mean the required independent test/hash/signature/source-binding verification has not been performed.

If B1 is fixed and the verifier returns all checks true at the new frozen head (including `native:head_source_equal`, 13 focused tests, 395 full tests, signed plan/manifest/child/control artifacts, original failed runs, and the remote head), there is otherwise **no blocking security-boundary or authorization defect in the reviewed source**: the change is confined to resource measurement, is fail-closed for measured failures, preserves every denominator/threshold, and does not touch production enforcement. A PASS-with-non-blocking-findings would then be supportable under EA-01, with every limitation above preserved; any subsequent source change requires a fresh review of the new head. This review does not claim complete PoC acceptance.