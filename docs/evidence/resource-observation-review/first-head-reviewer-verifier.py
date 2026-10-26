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
