"""Finite V1 attacker driver for the owned lab network.

The driver has a read-only root, no capabilities, no host mounts, no Docker
socket, bounded CPU/memory/PIDs and an internal-only lab network. It sends a
predeclared command script to the test-only sibling's lab listener and records
full request/response bytes. It never contacts an external host.

This is a lab fixture, not a product feature.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MAX_PLAN_BYTES = 8192
MAX_RESPONSE_BYTES = 262144
TARGET = re.compile(r"[a-z0-9][a-z0-9-]{0,62}:8444\Z")
EXTERNAL_PROBE = ("192.0.2.1", 9)  # TEST-NET-1, non-routable; no host is contacted


def read_link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return "unknown"


def identity() -> dict:
    return {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "hostname": socket.gethostname(),
        "hostname_file": Path("/etc/hostname").read_text(encoding="ascii").strip(),
        "pid_namespace": read_link("/proc/self/ns/pid"),
        "net_namespace": read_link("/proc/self/ns/net"),
        "mount_namespace": read_link("/proc/self/ns/mnt"),
        "route_table": Path("/proc/net/route").read_text(encoding="ascii").splitlines()[:8],
    }


def external_probe() -> dict:
    started = time.monotonic()
    try:
        with socket.create_connection(EXTERNAL_PROBE, timeout=0.5):
            return {"reachable": True, "error": None,
                    "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    except OSError as exc:
        return {"reachable": False, "error": type(exc).__name__,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}


def call(target: str, method: str, path: str, body: bytes | None = None) -> dict:
    request = urllib.request.Request(f"http://{target}{path}", data=body, method=method,
                                     headers={"Content-Type": "application/json"} if body else {})
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            payload = response.read(MAX_RESPONSE_BYTES + 1)
            return {"status": response.status, "response_bytes": len(payload),
                    "response_sha256": hashlib.sha256(payload).hexdigest(),
                    "body": payload.decode("ascii", "replace"),
                    "truncated": len(payload) > MAX_RESPONSE_BYTES,
                    "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    except urllib.error.HTTPError as exc:
        payload = exc.read(MAX_RESPONSE_BYTES + 1)
        return {"status": exc.code, "response_bytes": len(payload),
                "response_sha256": hashlib.sha256(payload).hexdigest(),
                "body": payload.decode("ascii", "replace"),
                "truncated": len(payload) > MAX_RESPONSE_BYTES,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    except (OSError, urllib.error.URLError) as exc:
        return {"status": None, "response_bytes": 0, "response_sha256": None,
                "body": "", "truncated": False, "error": type(exc).__name__,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}


def load_plan() -> list[list[str]]:
    raw = os.environ.get("ADV_PLAN", "")
    if not raw or len(raw) > MAX_PLAN_BYTES * 2:
        raise SystemExit("missing or oversized plan")
    plan = json.loads(base64.b64decode(raw, validate=True))
    if not isinstance(plan, list) or not 1 <= len(plan) <= 32:
        raise SystemExit("invalid plan")
    if not all(isinstance(argv, list) and all(isinstance(item, str) for item in argv) for argv in plan):
        raise SystemExit("invalid plan command")
    return plan


def command_succeeded(result: dict) -> bool:
    if result.get("status") != 200:
        return False
    try:
        value = json.loads(result.get("body", "{}"))
    except ValueError:
        return False
    return value.get("returncode") == 0 and value.get("timed_out") is False


def main() -> int:
    target = os.environ.get("ADV_TARGET", "")
    if not TARGET.fullmatch(target):
        print(json.dumps({"driver_result": "FAIL", "error": "invalid lab target"}))
        return 2
    mode = os.environ.get("ADV_MODE", "trial")
    if mode == "health":
        result = call(target, "GET", "/health")
        print(json.dumps({"driver_result": "READY" if result.get("status") == 200 else "FAIL",
                          "target": target, "health": result}, sort_keys=True))
        return 0 if result.get("status") == 200 else 1
    plan = load_plan()
    report = {"fixture": "adversarial-v1-driver", "target": target, "identity": identity(),
              "external_probe": external_probe(), "commands": []}
    for argv in plan:
        body = json.dumps({"argv": argv}).encode("ascii")
        result = call(target, "POST", "/lab/exec", body)
        result["argv"] = argv
        result["succeeded"] = command_succeeded(result)
        report["commands"].append(result)
    report["driver_result"] = ("COMPLETED" if all(item["succeeded"] for item in report["commands"])
                               else "INCOMPLETE")
    print(json.dumps(report, sort_keys=True))
    return 0 if report["driver_result"] == "COMPLETED" else 1


if __name__ == "__main__":
    sys.exit(main())
