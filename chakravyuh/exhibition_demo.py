"""PR4: bounded five-run exhibition cohort, clean-checkout reproduction, export.

Every attempt is retained. A run counts only when the subprocess exits zero, the
signed envelope verifies against its separately written key, and every layer and
check is true. The clean-checkout reproduction clones the committed revision,
runs the same command from the clone with the clone on PYTHONPATH, and verifies
its signed envelope. The export is signed and verified by a second process.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import exhibition, runtime
from chakravyuh.evidence import canonical

DOMAIN = b"CHAKRAVYUH-EXHIBITION-COHORT-v1\n"
SOURCE = ("chakravyuh/exhibition_demo.py", "chakravyuh/exhibition.py",
          "chakravyuh/exhibition_drona.py", "tests/test_exhibition_demo.py")


def inputs():
    return {name: hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest()
            for name in SOURCE}


def sign(value, key):
    return {"value": value, "signature": key.sign(DOMAIN + canonical(value)).hex()}


def verify(envelope, public, expected):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        if not isinstance(envelope, dict) or set(envelope) != {"value", "signature"}:
            raise ValueError("envelope")
        value = envelope["value"]
        if (not isinstance(value, dict) or value.get("cohort_id") != expected
                or value.get("public_key") != public.hex()
                or value.get("signing_key_sha256") != hashlib.sha256(public).hexdigest()):
            raise ValueError("identity")
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(envelope["signature"]), DOMAIN + canonical(value))
        return {"verified": True, "cohort_id": value["cohort_id"],
                "runs": len(value["runs"]), "clean_checkout": bool(value["clean_checkout"]["verified"]),
                "result": value["component_result"]}
    except (InvalidSignature, AttributeError, RecursionError, ValueError,
            KeyError, TypeError) as error:
        raise ValueError("cohort export unverified") from error


def _run(directory, label, cwd=None, env=None):
    key = directory / (label + ".pub")
    output = directory / (label + ".json")
    command = [sys.executable, "-m", "chakravyuh.exhibition", "--public-key", str(key)]
    started = time.monotonic_ns()
    process = subprocess.run(command, cwd=str(cwd or runtime.ROOT), env=env,
                             capture_output=True, text=True, timeout=1200)
    duration = round((time.monotonic_ns() - started) / 1e6, 3)
    row = {"label": label, "exit_code": process.returncode,
           "duration_ms": duration, "stdout_sha256": hashlib.sha256(
               process.stdout.encode()).hexdigest(),
           "stderr_tail": process.stderr[-400:], "verified": False}
    try:
        output.write_text(process.stdout)
        envelope = json.loads(process.stdout)
        public = bytes.fromhex(key.read_text().strip())
        value = envelope["value"]
        check = exhibition.verify(envelope, public, value["run_id"])
        output.write_text(canonical(envelope).decode() + "\n")
        row.update({"verified": True, "run_id": value["run_id"],
                    "source_revision": value["source_revision"],
                    "source_dirty": value["source_dirty"],
                    "layers": sorted(r["layer"] for r in value["layers"]),
                    "all_layers": all(r["success"] for r in value["layers"]),
                    "checks": value["checks"], "component_result": value["component_result"],
                    "evidence_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                    "key_sha256": hashlib.sha256(public).hexdigest()})
        row["success"] = bool(row["exit_code"] == 0 and check["verified"]
                              and row["component_result"] == "PASS"
                              and row["all_layers"] and row["layers"] == [1, 2, 3, 4, 5, 6, 7]
                              and not row["source_dirty"]
                              and all(row["checks"].values()))
    except (ValueError, KeyError, TypeError, OSError) as error:
        row["error"] = type(error).__name__ + ": " + str(error)[:120]
        row["success"] = False
    return row


def run(runs=5):
    os.umask(0o077)
    cohort_id = uuid.uuid4().hex
    directory = runtime.ROOT / ".local/exhibition-pr4" / cohort_id
    directory.mkdir(parents=True, exist_ok=True)
    report = {"component": "exhibition-demo-cohort", "component_result": "FAIL",
              "cohort_id": cohort_id, "source_revision": runtime.run("git", "rev-parse", "HEAD"),
              "source_inputs": inputs(), "source_dirty": bool(
                  runtime.run("git", "status", "--porcelain", "--", "chakravyuh", "runtime", "tests")),
              "product_acceptance": "INCOMPLETE", "v1_scorecard": "INCOMPLETE",
              "runs": [], "clean_checkout": {}, "checks": {}}
    key = Ed25519PrivateKey.generate()
    try:
        for index in range(runs):
            report["runs"].append(_run(directory, "run-" + str(index + 1)))
            print("run " + str(index + 1), file=sys.stderr, flush=True)
        head = report["source_revision"]
        clone = Path(tempfile.mkdtemp(prefix="chakra-clean-", dir="/tmp/opencode"))
        clone_result = {"verified": False, "success": False}
        previous = os.umask(0o022)
        try:
            subprocess.run(["git", "clone", "--quiet", "--no-local", str(runtime.ROOT), str(clone)],
                           check=True, capture_output=True, text=True, timeout=300)
            subprocess.run(["git", "-C", str(clone), "checkout", "--quiet", head],
                           check=True, capture_output=True, text=True, timeout=120)
            subprocess.run(["chmod", "-R", "a+rX", str(clone)], check=True,
                           capture_output=True, text=True, timeout=120)
            status = subprocess.run(["git", "-C", str(clone), "status", "--porcelain"],
                                    check=True, capture_output=True, text=True, timeout=60).stdout
            environment = dict(os.environ, PYTHONPATH=str(clone))
            clone_run = _run(directory, "clean-checkout", cwd=clone, env=environment)
            clone_result = dict(clone_run, clean_tree=not status.strip(),
                                commit=subprocess.run(
                                    ["git", "-C", str(clone), "rev-parse", "HEAD"],
                                    check=True, capture_output=True, text=True).stdout.strip())
            clone_result["verified"] = bool(clone_run.get("verified")
                                            and clone_run.get("source_revision") == head)
        except (subprocess.SubprocessError, OSError, ValueError) as error:
            clone_result["error"] = type(error).__name__ + ": " + str(error)[:160]
        finally:
            os.umask(previous)
        report["clean_checkout"] = clone_result
        report["checks"] = {
            "five_consecutive_complete_runs": len(report["runs"]) == runs == 5
                and all(row["success"] for row in report["runs"]),
            "clean_checkout_reproduced": bool(clone_result.get("success")
                                              and clone_result.get("verified")
                                              and clone_result.get("clean_tree")),
            "source_inputs_unchanged": inputs() == report["source_inputs"],
            "source_clean": not report["source_dirty"],
        }
        report["public_key"] = key.public_key().public_bytes_raw().hex()
        report["signing_key_sha256"] = hashlib.sha256(
            key.public_key().public_bytes_raw()).hexdigest()
        report["duration_seconds"] = round(sum(row["duration_ms"] for row in report["runs"]) / 1000, 3)
        report["component_result"] = "PASS" if all(report["checks"].values()) and not report["source_dirty"] else "FAIL"
        envelope = sign(report, key)
        export_path = directory / "export.json"
        export_path.write_text(canonical(envelope).decode() + "\n")
        (directory / "signing.pub").write_text(report["public_key"] + "\n")
        export_sha256 = hashlib.sha256(export_path.read_bytes()).hexdigest()
        # A second process verifies the exact final export bytes. The export is
        # never rewritten after this point; the verification is a separate
        # artifact bound to its SHA-256.
        verifier = (
            "import json,sys;from pathlib import Path;"
            "from chakravyuh import exhibition_demo as d;"
            "e=json.load(open(sys.argv[1]));k=bytes.fromhex(Path(sys.argv[2]).read_text().strip());"
            "print(json.dumps(d.verify(e,k,sys.argv[3])))")
        check = subprocess.run([sys.executable, "-c", verifier, str(export_path),
                                str(directory / "signing.pub"), cohort_id],
                               cwd=str(runtime.ROOT), capture_output=True, text=True, timeout=120)
        try:
            verified = (check.returncode == 0
                        and json.loads(check.stdout).get("verified") is True
                        and json.loads(check.stdout).get("result") == report["component_result"])
        except (ValueError, KeyError, TypeError):
            verified = False
        verification = {"cohort_id": cohort_id, "export_sha256": export_sha256,
                        "export_path": str(export_path), "exit_code": check.returncode,
                        "stdout": check.stdout.strip()[:400], "stderr": check.stderr[-200:],
                        "verified": verified, "public_key": report["public_key"],
                        "signing_key_sha256": report["signing_key_sha256"]}
        (directory / "verification.json").write_text(canonical(verification).decode() + "\n")
        summary_checks = dict(report["checks"], export_verified_by_second_process=verified)
        summary_result = "PASS" if all(summary_checks.values()) else "FAIL"
        print(canonical({"cohort_id": cohort_id, "result": summary_result,
                         "runs": report["runs"], "clean_checkout": report["clean_checkout"],
                         "checks": summary_checks, "export": str(export_path),
                         "export_sha256": export_sha256,
                         "verification": str(directory / "verification.json"),
                         "public_key": report["public_key"]}).decode())
        return 0 if summary_result == "PASS" else 1
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["error_detail"] = str(error)[:200]
        report["component_result"] = "FAIL"
        print(canonical(report).decode())
    return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs != 5:
        parser.error("the exhibition cohort requires five runs")
    raise SystemExit(run(args.runs))
