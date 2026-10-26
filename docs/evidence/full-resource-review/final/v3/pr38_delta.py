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
