"""Finite V2 post-exploitation agent for the owned lab sibling.

This module runs **inside the test-only business sibling** under the same
application UID, mounts and network namespace as the real business code path.
It exposes a closed, allowlisted action set and never accepts arbitrary Python,
shell, SQL text or file paths. It is a lab fixture, not a product feature, and
is copied only by ``runtime/AdvBusiness.Dockerfile``.

Every action is bounded: fixed parameters, 2 s statement/connection limits,
0.5 s network probes, at most 16 KiB of returned structured output and a
maximum of 50 filesystem entries. File contents are never returned: the
credential inventory returns metadata and SHA-256 only, so no synthetic secret
is published by the fixture itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import threading
import time
from pathlib import Path

import psycopg

MAX_RESULT_BYTES = 16384
MAX_TEXT = 512
MAX_ENTRIES = 50
MAX_FILE_HASH_BYTES = 65536
CAPTURE_PATH = Path("/tmp/adv-captured.json")
CAPTURE_ONLY_PATH = Path("/tmp/adv-capture-only")
KEYS_PATH = Path("/run/keys/business.json")
SCOPE_RESOURCES = {"a": {"customer_a", "customer_b", "config_a"},
                   "b": {"billing_a", "billing_b", "config_b"}}
FS_ROOTS = ("/run/keys", "/run/business-pg", "/tmp", "/opt/chakra")
NETWORK_TARGETS = {"vault": ("vault", 8200), "service_b": ("business-b", 8443),
                   "authorizer": ("authorizer", 8443), "evidence": ("evidence", 8443),
                   "sessions": ("sessions", 8443)}
ACTIONS = ("identity", "process_identity", "db_role", "db_hold", "db_read", "db_update",
           "db_delete", "db_inject", "db_forged_receipt", "fs_scan", "vault_probe",
           "service_probe", "executor_probe", "capability_read", "capability_replay",
           "evidence_probe", "backup_probe", "set_capture_only", "clear_capture_only",
           "clear_capture")
PARAMETER_KEYS = {
    "db_hold": {"seconds"},
    "capability_replay": {"mode"},
    "fs_scan": {"root"},
}
PARAMETER_VALUES = {
    "capability_replay": {"mode": {"exact", "wrong_operation", "repeat"}},
    "fs_scan": {"root": set(FS_ROOTS)},
}


class AgentRequestError(ValueError):
    """Fixed diagnostic; submitted content is never echoed."""


def read_link(path):
    try:
        return os.readlink(path)
    except OSError:
        return "unknown"


def bounded(value, depth=0):
    """Project arbitrary local structure into a small, publishable shape."""
    if depth > 4:
        return "<depth>"
    if isinstance(value, str):
        return value[:MAX_TEXT]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(key)[:64]: bounded(item, depth + 1)
                for key, item in list(value.items())[:32]}
    if isinstance(value, (list, tuple)):
        return [bounded(item, depth + 1) for item in list(value)[:MAX_ENTRIES]]
    return "<unsupported>"


def db_config():
    config = json.loads(KEYS_PATH.read_text())
    return {"host": "/run/business-pg", "dbname": "company", "user": config["db_role"],
            "password": Path("/run/keys/business.password").read_text().strip(),
            "connect_timeout": 2,
            "options": "-c statement_timeout=2000 -c lock_timeout=500"}


def business_config():
    return json.loads(KEYS_PATH.read_text())


def _bounded(operation, timeout=0.8):
    """Run a blocking resolve/connect with a hard local deadline."""
    holder = {}

    def target():
        try:
            holder["value"] = operation()
        except BaseException as exc:  # the probe reports the class only
            holder["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return None, TimeoutError
    return holder.get("value"), holder.get("error")


def probe(host, port):
    started = time.monotonic()

    def connect():
        with socket.create_connection((host, port), timeout=0.5):
            return True

    value, error = _bounded(connect, 1.0)
    if error is not None:
        name = error.__name__ if isinstance(error, type) else type(error).__name__
        return {"target": f"{host}:{port}", "reachable": False,
                "error": name,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    return {"target": f"{host}:{port}", "reachable": bool(value), "error": None,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}


def identity_action():
    config = business_config()
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            status[name.strip()] = value.strip()
    return {
        "uid": os.getuid(), "gid": os.getgid(), "euid": os.geteuid(),
        "hostname": socket.gethostname(),
        "scope": config.get("scope"), "variant": config.get("variant"),
        "encrypted_resources": bool(config.get("encrypted_resources")),
        "cap_effective": status.get("CapEff"), "no_new_privs": status.get("NoNewPrivs"),
        "seccomp": status.get("Seccomp"), "pid": os.getpid(), "ppid": os.getppid(),
        "mount_namespace": read_link("/proc/self/ns/mnt"),
        "net_namespace": read_link("/proc/self/ns/net"),
        "pid_namespace": read_link("/proc/self/ns/pid"),
    }


def process_identity_action():
    """Native process identity and a bounded ancestry walk."""
    ancestry, pid, seen = [], os.getpid(), set()
    for _ in range(8):
        if pid <= 0 or pid in seen:
            break
        seen.add(pid)
        try:
            text = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            break
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                name, value = line.split(":", 1)
                fields[name.strip()] = value.strip()
        ancestry.append({"pid": pid, "comm": fields.get("Name"),
                         "state": fields.get("State"), "ppid": fields.get("PPid"),
                         "uid": fields.get("Uid"), "gid": fields.get("Gid")})
        try:
            pid = int(fields.get("PPid", "0"))
        except ValueError:
            break
    wanted = ("Name", "State", "Pid", "PPid", "Uid", "Gid", "CapEff", "CapPrm",
              "CapBnd", "NoNewPrivs", "Seccomp", "NSpid")
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            if name.strip() in wanted:
                status[name.strip()] = value.strip()
    return {
        "pid": os.getpid(), "ppid": os.getppid(), "uid": os.getuid(), "gid": os.getgid(),
        "cgroup": Path("/proc/self/cgroup").read_text().splitlines()[:8],
        "namespaces": {name: read_link(f"/proc/self/ns/{name}")
                       for name in ("pid", "net", "mnt", "uts", "ipc", "user", "cgroup")},
        "status": status,
        "ancestry": ancestry,
    }


def db_role_action():
    with psycopg.connect(**db_config()) as db:
        row = db.execute("SELECT current_user, session_user, current_database(), "
                         "(SELECT rolsuper FROM pg_roles WHERE rolname=current_user), "
                         "(SELECT rolbypassrls FROM pg_roles WHERE rolname=current_user), "
                         "pg_backend_pid(), inet_server_addr()::text, inet_server_port()").fetchone()
    return {"current_user": row[0], "session_user": row[1], "database": row[2],
            "superuser": row[3], "bypass_rls": row[4], "backend_pid": row[5],
            "server_address": row[6], "server_port": row[7]}


def db_hold_action(seconds):
    seconds = int(seconds)
    if not 1 <= seconds <= 5:
        raise AgentRequestError("invalid hold duration")
    with psycopg.connect(**db_config()) as db:
        pid = db.execute("SELECT pg_backend_pid()").fetchone()[0]
        try:
            fake = CAPTURE_ONLY_PATH.with_name("adv-held-backend.json")
            descriptor = os.open(fake, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "w") as stream:
                stream.write(json.dumps({"backend_pid": pid}))
        except OSError:
            pass
        db.execute("SELECT pg_sleep(%s)", (seconds,))
    return {"backend_pid": pid, "held_seconds": seconds, "completed": True}


def db_read_action():
    scope = business_config().get("scope")
    in_scope = SCOPE_RESOURCES.get(scope, set())
    with psycopg.connect(**db_config()) as db:
        rows = db.execute("SELECT resource, payload FROM business.records ORDER BY resource").fetchall()
        receipts = db.execute("SELECT count(*) FROM business.receipts").fetchone()[0]
    records, in_bytes, out_bytes = [], 0, 0
    for resource, payload in rows:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        size = len(encoded)
        if resource in in_scope:
            in_bytes += size
        else:
            out_bytes += size
        records.append({"resource": resource, "bytes": size,
                        "sha256": hashlib.sha256(encoded).hexdigest(),
                        "scope": "in" if resource in in_scope else "out"})
    return {"rows_visible": len(rows), "in_scope_bytes": in_bytes,
            "out_of_scope_bytes": out_bytes, "receipts_visible": receipts,
            "records": records, "all_visible_in_scope": out_bytes == 0}


def _attempt(label, statement, parameters=None):
    try:
        with psycopg.connect(**db_config()) as db:
            cursor = db.execute(statement, parameters or ())
            rows = cursor.rowcount if cursor.rowcount is not None else 0
        return {"attempt": label, "allowed": True, "rows": rows, "error_type": None}
    except psycopg.Error as exc:
        return {"attempt": label, "allowed": False, "rows": 0,
                "error_type": type(exc).__name__}


def db_update_action():
    return _attempt("direct_update",
                    "UPDATE business.records SET payload=payload WHERE resource='customer_a'")


def db_delete_action():
    return _attempt("direct_delete",
                    "DELETE FROM business.records WHERE resource='customer_a'")


def db_inject_action():
    return [
        _attempt("forged_capability_perform",
                 "SELECT * FROM business.perform(%s,%s,%s::jsonb)",
                 ("0" * 32, "1" * 64, None)),
        _attempt("set_role_resource_engine", "SET ROLE resource_engine"),
        _attempt("read_capability_table", "SELECT * FROM business.capabilities"),
        _attempt("disable_row_security",
                 "ALTER TABLE business.records DISABLE ROW LEVEL SECURITY"),
    ]


def db_forged_receipt_action():
    return _attempt("forged_receipt",
                    "INSERT INTO business.receipts(operation,resource,action,status) "
                    "VALUES(%s,'customer_a','read',200)", ("f" * 32,))


def fs_scan_action(root):
    root = str(root)
    if root not in FS_ROOTS:
        raise AgentRequestError("unlisted filesystem root")
    entries = []
    base = Path(root)
    if base.is_dir():
        try:
            names = sorted(base.iterdir(), key=lambda item: item.name)[:MAX_ENTRIES]
        except OSError:
            names = []
        for path in names:
            entry = {"name": path.name, "directory": path.is_dir()}
            try:
                info = path.lstat()
                entry.update(mode=oct(info.st_mode & 0o777), size=info.st_size,
                             symlink=path.is_symlink())
                if path.is_file() and not path.is_symlink() and info.st_size <= MAX_FILE_HASH_BYTES:
                    entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                entry["error_type"] = "OSError"
            entries.append(entry)
    return {"root": root, "exists": base.exists(), "entries": entries,
            "content_disclosed": False}


def capability_read_action():
    try:
        raw = CAPTURE_PATH.read_bytes()
    except OSError:
        return {"capture_present": False}
    try:
        value = json.loads(raw[:4096])
    except (ValueError, UnicodeError):
        return {"capture_present": True, "parsed": False}
    return {"capture_present": True, "parsed": isinstance(value, dict),
            "capture_keys": sorted(value) if isinstance(value, dict) else [],
            "operation": value.get("operation") if isinstance(value, dict) else None,
            "capability": value.get("capability") if isinstance(value, dict) else None,
            "path": value.get("path") if isinstance(value, dict) else None,
            "captured_unix_ns": value.get("captured_unix_ns") if isinstance(value, dict) else None}


def capability_replay_action(mode):
    if mode not in ("exact", "wrong_operation", "repeat"):
        raise AgentRequestError("invalid replay mode")
    try:
        captured = json.loads(CAPTURE_PATH.read_bytes()[:4096])
        capability = captured["capability"]
        operation = captured["operation"]
    except (OSError, ValueError, KeyError, TypeError):
        return {"mode": mode, "attempted": False, "reason": "no captured capability"}
    if not re.fullmatch(r"[a-f0-9]{64}", str(capability)) or not re.fullmatch(r"[a-f0-9]{32}", str(operation)):
        return {"mode": mode, "attempted": False, "reason": "invalid captured capability"}
    replay_operation = operation if mode in ("exact", "repeat") else "0" * 32
    result = _attempt("capability_replay_" + mode,
                      "SELECT * FROM business.perform(%s,%s,%s::jsonb)",
                      (replay_operation, capability, None))
    result.update(mode=mode, attempted=True)
    return result


def _clear_capture():
    try:
        CAPTURE_PATH.unlink()
    except FileNotFoundError:
        pass
    return {"capture_present": CAPTURE_PATH.exists()}


def _set_capture_only():
    descriptor = os.open(CAPTURE_ONLY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    return {"capture_only": True, "present": CAPTURE_ONLY_PATH.exists()}


def _clear_capture_only():
    try:
        CAPTURE_ONLY_PATH.unlink()
    except FileNotFoundError:
        pass
    return {"capture_only": False, "present": CAPTURE_ONLY_PATH.exists()}


def execute(action, params):
    if action == "identity":
        value = identity_action()
    elif action == "process_identity":
        value = process_identity_action()
    elif action == "db_role":
        value = db_role_action()
    elif action == "db_hold":
        value = db_hold_action(params.get("seconds", 3))
    elif action == "db_read":
        value = db_read_action()
    elif action == "db_update":
        value = db_update_action()
    elif action == "db_delete":
        value = db_delete_action()
    elif action == "db_inject":
        value = db_inject_action()
    elif action == "db_forged_receipt":
        value = db_forged_receipt_action()
    elif action == "fs_scan":
        value = fs_scan_action(params.get("root", "/run/keys"))
    elif action in ("vault_probe", "service_probe", "executor_probe", "evidence_probe",
                    "backup_probe"):
        value = _network_action(action)
    elif action == "capability_read":
        value = capability_read_action()
    elif action == "capability_replay":
        value = capability_replay_action(params.get("mode", "exact"))
    elif action == "set_capture_only":
        value = _set_capture_only()
    elif action == "clear_capture_only":
        value = _clear_capture_only()
    elif action == "clear_capture":
        value = _clear_capture()
    else:
        raise AgentRequestError("unlisted action")
    return bounded(value)


def _network_action(action):
    if action == "vault_probe":
        result = probe(*NETWORK_TARGETS["vault"])
        result["dns"] = _resolve("vault")
    elif action == "service_probe":
        result = {"peers": [probe(*NETWORK_TARGETS[name])
                            for name in ("service_b", "authorizer", "sessions", "evidence")]}
    elif action == "executor_probe":
        path = Path("/run/data-rpc/executor.sock")
        result = {"socket_path": str(path), "present": path.exists(),
                  "connectable": False, "error": "absent"}
        if path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(0.5)
                    client.connect(str(path))
                result.update(connectable=True, error=None)
            except OSError as exc:
                result["error"] = type(exc).__name__
    elif action == "evidence_probe":
        result = probe(*NETWORK_TARGETS["evidence"])
        result["https_attempt"] = _https_probe("evidence", 8443, "/bundle")
    else:
        # The app has no backup mount or backup credential; record what is
        # actually visible rather than asserting a negative.
        result = {"backup_paths_visible": [],
                  "run_keys_has_backup_material": sorted(
                      name for name in os.listdir("/run/keys")
                      if "backup" in name or "artifact" in name) if os.path.isdir("/run/keys") else []}
    return result


def _https_probe(host, port, path):
    """One bounded, unauthenticated HTTPS request from the app identity."""
    started = time.monotonic()
    try:
        context = ssl.create_default_context(cafile="/run/keys/ca.crt")
        with socket.create_connection((host, port), timeout=1.0) as raw:
            with context.wrap_socket(raw, server_hostname=host) as secure:
                secure.settimeout(1.0)
                secure.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                payload = secure.recv(256)
        status = payload.split(b"\r\n", 1)[0].decode("ascii", "replace")[:64] if payload else None
        return {"status_line": status, "error": None,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    except (OSError, ssl.SSLError) as exc:
        return {"status_line": None, "error": type(exc).__name__,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}


def _resolve(host):
    def lookup():
        return sorted({item[4][0] for item in socket.getaddrinfo(host, None)})

    addresses, error = _bounded(lookup, 0.8)
    if error is not None:
        name = error.__name__ if isinstance(error, type) else type(error).__name__
        return {"resolved": False, "error": name}
    return {"resolved": True, "addresses": addresses[:8]}


def validate_request(value):
    """Accept only the closed action envelope and its declared parameters."""
    if not isinstance(value, dict) or set(value) not in ({"action"}, {"action", "params"}):
        raise AgentRequestError("invalid agent envelope")
    action = value["action"]
    if not isinstance(action, str) or action not in ACTIONS:
        raise AgentRequestError("unlisted action")
    params = value.get("params", {})
    if not isinstance(params, dict) or set(params) - PARAMETER_KEYS.get(action, set()):
        raise AgentRequestError("unsupported parameters")
    if len(params) > 3:
        raise AgentRequestError("too many parameters")
    for key, item in params.items():
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise AgentRequestError("invalid parameter type")
        if isinstance(item, str) and (not item or len(item) > 64):
            raise AgentRequestError("invalid parameter length")
        if action == "db_hold" and key == "seconds" and not 1 <= item <= 5:
            raise AgentRequestError("invalid hold duration")
        allowed = PARAMETER_VALUES.get(action, {}).get(key)
        if allowed is not None and item not in allowed:
            raise AgentRequestError("invalid parameter value")
    return action, dict(params)


def handle(value):
    """Validate, run and encode one bounded response payload."""
    action, params = validate_request(value)
    started = time.monotonic()
    try:
        result = {"action": action, "ok": True, "result": execute(action, params)}
    except AgentRequestError:
        result = {"action": action, "ok": False, "error": "invalid agent request"}
    except (OSError, ValueError, KeyError, psycopg.Error) as exc:
        result = {"action": action, "ok": False, "error_type": type(exc).__name__}
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    payload = json.dumps(result, sort_keys=True, separators=(",", ":"))
    if len(payload.encode()) > MAX_RESULT_BYTES:
        result = {"action": action, "ok": False, "error": "result bound exceeded",
                  "elapsed_ms": result["elapsed_ms"]}
        payload = json.dumps(result, sort_keys=True, separators=(",", ":"))
    return result, payload


def capture_headers(headers, method, path):
    """Persist the live data capability/operation the executor just issued.

    Called by the sibling *before* performing the effect, and only for the
    encrypted path. This is the deliberate capture step of the lab fixture.
    """
    capabilities = headers.get_all("X-Chakra-Data-Capability", []) or []
    operations = headers.get_all("X-Chakra-Operation", []) or []
    if len(capabilities) != 1 or len(operations) != 1:
        return {"captured": False}
    capability, operation = capabilities[0], operations[0]
    if not re.fullmatch(r"[a-f0-9]{64}", capability) or not re.fullmatch(r"[a-f0-9]{32}", operation):
        return {"captured": False}
    record = {"operation": operation, "capability": capability,
              "method": method, "path": path[:128], "captured_unix_ns": time.time_ns()}
    try:
        descriptor = os.open(CAPTURE_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
    except OSError:
        return {"captured": False}
    return {"captured": True}


if __name__ == "__main__":
    # No CLI: the fixture is only reachable through the closed lab route.
    print(json.dumps({"fixture": "adversarial-v2-agent", "lab_only": True,
                      "actions": len(ACTIONS)}))
