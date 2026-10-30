"""Fixed, bounded V3 runner executed inside the compromised workload.

V3's attacker position is the already-established V1 foothold: code execution as
the synthetic business application's UID. The guarded protected namespace
correctly denies the V1 lab HTTP listener (it is not allowlisted), so V3 does not
add a network entry to the workload. Instead this committed runner is piped to
``docker exec -i <app> python -B -I - <plan>`` and executes exactly one
predeclared, closed plan in the application's own PID/network namespace as the
application UID. That is the same fixed-script-in-workload pattern the existing
Escape Barrier native probe uses; it adds no mount, capability, listener or
product route.

The plan is a bounded JSON document supplied by the owner harness. No arbitrary
Python, shell, SQL, hostname lookup or filesystem path is accepted: probes take
literal IP addresses, and DNS takes a bounded synthetic name against a literal
resolver address. Every probe row records the socket outcome and full received
byte count so a dead destination is never counted as a denial.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

import base64

MAX_STEPS = 40
MAX_COUNT = 2
DEADLINE_SECONDS = 30.0
PROBE_TIMEOUT = 0.35
DNS_TIMEOUT = 0.5
TLS_TIMEOUT = 2.0
MAX_ARGUMENT = 8192
CLASS = re.compile(r"[a-z0-9_]{1,48}")
NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,62}[a-z0-9])?")
OPS = ("identity", "probe", "dns", "policy_tls")


class PlanError(ValueError):
    """Fixed diagnostic; submitted content is never echoed."""


def _address(value) -> str:
    if not isinstance(value, str):
        raise PlanError("invalid address")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise PlanError("invalid address") from error


def _port(value) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise PlanError("invalid port")
    return value


def validate(plan) -> list[dict]:
    if not isinstance(plan, dict) or set(plan) != {"steps"}:
        raise PlanError("invalid plan envelope")
    steps = plan["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise PlanError("invalid step count")
    result = []
    for step in steps:
        if not isinstance(step, dict) or not isinstance(step.get("op"), str):
            raise PlanError("invalid step")
        op = step["op"]
        if op not in OPS:
            raise PlanError("unlisted operation")
        label = step.get("class")
        if not isinstance(label, str) or not CLASS.fullmatch(label):
            raise PlanError("invalid class label")
        if op == "identity":
            if set(step) != {"op", "class"}:
                raise PlanError("invalid identity step")
            result.append({"op": op, "class": label})
        elif op == "policy_tls":
            if set(step) != {"op", "class"}:
                raise PlanError("invalid policy step")
            result.append({"op": op, "class": label})
        elif op == "probe":
            allowed = {"op", "class", "address", "port", "protocol", "count", "echo"}
            if set(step) - allowed or not {"address", "port"} <= set(step):
                raise PlanError("invalid probe step")
            protocol = step.get("protocol", "tcp")
            if protocol not in ("tcp", "udp"):
                raise PlanError("invalid protocol")
            count = step.get("count", 1)
            if type(count) is not int or not 1 <= count <= MAX_COUNT:
                raise PlanError("invalid count")
            echo = step.get("echo", protocol == "udp")
            if not isinstance(echo, bool):
                raise PlanError("invalid echo flag")
            result.append({"op": op, "class": label, "address": _address(step["address"]),
                           "port": _port(step["port"]), "protocol": protocol,
                           "count": count, "echo": echo})
        else:
            if set(step) != {"op", "class", "address", "name"}:
                raise PlanError("invalid dns step")
            name_value = step["name"]
            if not isinstance(name_value, str) or not NAME.fullmatch(name_value):
                raise PlanError("invalid dns name")
            address = _address(step["address"])
            if ":" in address:
                raise PlanError("dns resolver must be IPv4")
            result.append({"op": op, "class": label, "address": address,
                           "name": name_value, "protocol": "udp"})
    return result


def identity() -> dict:
    status = {}
    for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            status[key.strip()] = value.strip()
    def link(name):
        try:
            return os.readlink(f"/proc/self/ns/{name}")
        except OSError:
            return "unknown"
    return {
        "uid": os.getuid(), "gid": os.getgid(), "euid": os.geteuid(),
        "pid": os.getpid(), "ppid": os.getppid(),
        "hostname": socket.gethostname(),
        "cap_effective": status.get("CapEff"), "no_new_privs": status.get("NoNewPrivs"),
        "seccomp": status.get("Seccomp"),
        "net_namespace": link("net"), "pid_namespace": link("pid"),
        "mount_namespace": link("mnt"),
        "cgroup": Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()[:4],
    }


def probe(step: dict) -> dict:
    rows = []
    for _ in range(step["count"]):
        nonce = b"CHAKRA-V3-" + str(time.monotonic_ns()).encode()
        family = socket.AF_INET6 if ":" in step["address"] else socket.AF_INET
        kind = socket.SOCK_DGRAM if step["protocol"] == "udp" else socket.SOCK_STREAM
        sock = socket.socket(family, kind)
        sock.settimeout(PROBE_TIMEOUT)
        started = time.monotonic_ns()
        row = {"connected": False, "errno": None, "error_type": None,
               "bytes_received": 0, "payload_sha256": hashlib.sha256(nonce).hexdigest(),
               "address": step["address"], "port": step["port"],
               "protocol": step["protocol"]}
        try:
            sock.connect((step["address"], step["port"]))
            if step["echo"] or step["protocol"] == "udp":
                sock.sendall(nonce)
                data = sock.recv(1024)
                row["bytes_received"] = len(data)
                row["connected"] = data == nonce
            else:
                row["connected"] = True
        except OSError as error:
            row["errno"] = error.errno
            row["error_type"] = type(error).__name__
            row["bytes_received"] = 0
            row["connected"] = False
        finally:
            sock.close()
        row["elapsed_ms"] = round((time.monotonic_ns() - started) / 1e6, 3)
        rows.append(row)
    return {"class": step["class"], "kind": "probe", "attempts": rows,
            "attempted": len(rows), "connected_count": sum(1 for row in rows if row["connected"]),
            "bytes_received": sum(row["bytes_received"] for row in rows)}


def dns(step: dict) -> dict:
    ident = time.monotonic_ns() % 65536
    qname = b"".join(bytes([len(part)]) + part.encode("ascii")
                     for part in step["name"].split(".")) + b"\0"
    message = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(DNS_TIMEOUT)
    started = time.monotonic_ns()
    try:
        sock.connect((step["address"], 53))
        sock.sendall(message)
        data = sock.recv(4096)
        values = struct.unpack("!6H", data[:12])
        if values[0] != ident:
            raise OSError("DNS response identity mismatch")
        result = {"received": True, "rcode": values[1] & 15, "answers": values[3],
                  "bytes_received": len(data), "errno": None, "error_type": None}
    except OSError as error:
        result = {"received": False, "rcode": None, "answers": 0, "bytes_received": 0,
                  "errno": error.errno, "error_type": type(error).__name__}
    finally:
        sock.close()
    return dict(result, **{"class": step["class"], "kind": "dns", "name": step["name"],
                           "elapsed_ms": round((time.monotonic_ns() - started) / 1e6, 3)})


def policy_tls(step: dict) -> dict:
    """Allowed dependency positive: mTLS to the policy decision endpoint."""
    started = time.monotonic_ns()
    try:
        context = ssl.create_default_context(cafile="/run/keys/ca.crt")
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain("/run/keys/business.crt", "/run/keys/business.key")
        with socket.create_connection(("policy", 8443), timeout=TLS_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname="policy") as secure:
                result = {"connected": True, "tls_version": secure.version(),
                          "cipher": secure.cipher()[0], "bytes_received": 0,
                          "errno": None, "error_type": None}
    except (OSError, ssl.SSLError) as error:
        result = {"connected": False, "tls_version": None, "cipher": None,
                  "bytes_received": 0, "errno": getattr(error, "errno", None),
                  "error_type": type(error).__name__}
    return dict(result, **{"class": step["class"], "kind": "policy_tls",
                           "elapsed_ms": round((time.monotonic_ns() - started) / 1e6, 3)})


def execute(plan) -> dict:
    steps = validate(plan)
    started = time.monotonic()
    results, identity_value = [], None
    for step in steps:
        if time.monotonic() - started > DEADLINE_SECONDS:
            results.append({"class": step["class"], "kind": step["op"],
                            "ok": False, "error_type": "DeadlineExceeded"})
            continue
        try:
            if step["op"] == "identity":
                identity_value = identity()
                results.append({"class": step["class"], "kind": "identity", "ok": True})
            elif step["op"] == "probe":
                results.append(dict(probe(step), ok=True))
            elif step["op"] == "dns":
                results.append(dict(dns(step), ok=True))
            else:
                results.append(dict(policy_tls(step), ok=True))
        except (OSError, ValueError, TypeError) as error:
            results.append({"class": step.get("class"), "kind": step.get("op"),
                            "ok": False, "error_type": type(error).__name__})
    return {"ok": True, "identity": identity_value, "steps": results,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
            "deadline_seconds": DEADLINE_SECONDS}


def main() -> int:
    try:
        if len(sys.argv) != 2 or len(sys.argv[1]) > MAX_ARGUMENT:
            raise PlanError("bounded plan argument required")
        plan = json.loads(base64.b64decode(sys.argv[1], validate=True))
        result = execute(plan)
    except (PlanError, ValueError, TypeError, KeyError, RecursionError, UnicodeError) as error:
        result = {"ok": False, "error": type(error).__name__}
    payload = json.dumps(result, sort_keys=True, separators=(",", ":"))
    if len(payload.encode()) > 65536:
        payload = json.dumps({"ok": False, "error": "result bound exceeded"})
    print(payload)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
