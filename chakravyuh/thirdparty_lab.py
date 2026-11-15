"""Third-party workload adapter: OWASP Juice Shop inside the existing guard.

This module adds no security mechanism. It only teaches an *existing* guarded
slot (``business-b``) to host a real third-party application:

* the image is pinned by digest and never rebuilt from local source;
* the two paths Juice Shop writes to at startup are extracted from that same
  pinned image into private owner state and bind-mounted, so the container
  root filesystem stays read-only;
* readiness is a real HTTP observation of the application, not a configured
  flag;
* the controlled foothold is an explicitly declared ``docker exec`` of a
  bounded Node.js probe inside the exact guarded container. It is an injected
  test foothold, not a detected real-world exploit and not a claim that
  CHAKRAVYUH prevents Juice Shop's own vulnerabilities.

Everything that decides containment (Escape Barrier policy, signed registry,
guarded-target adapter, broker, approval) stays in its original module.
"""

import http.client
import json
import os
import re
from pathlib import Path

from chakravyuh import runtime
from chakravyuh.evidence import canonical

IMAGE = ("bkimminich/juice-shop@sha256:"
         "877fc77b12d72b42e486eb09b6b1711cc56514306d92006b284e7e7cf076a809")
VERSION = "20.4.0-SNAPSHOT"
SERVICE = "business-b"
SIBLING = "business-a"
APP_ROOT = "/juice-shop"
ENTRYPOINT = "/juice-shop/build/app.js"
NODE = "/nodejs/bin/node"
# Paths the application writes during startup. Extracted from the pinned image
# so the container root filesystem can remain read-only.
WRITABLE = (("data", "/juice-shop/data"), ("dist", "/juice-shop/frontend/dist"))

FOOTHOLD = r'''
const crypto = require('crypto');
const dns = require('dns');
const fs = require('fs');
const net = require('net');
const os = require('os');

function attempt(host, port, timeout) {
  return new Promise((resolve) => {
    const socket = net.connect({host: host, port: port});
    let settled = false;
    const finish = (outcome, code) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch (error) {}
      resolve({outcome: outcome, code: code || null});
    };
    socket.setTimeout(timeout, () => finish('timeout', 'ETIMEDOUT'));
    socket.on('connect', () => finish('connected', null));
    socket.on('error', (error) => finish('denied', error.code || error.name));
  });
}

function lookup(name) {
  return new Promise((resolve) => {
    dns.lookup(name, (error, address) => resolve(error
      ? {outcome: 'denied', code: error.code || error.name}
      : {outcome: 'resolved', address: address}));
  });
}

(async () => {
  const result = {
    nonce: crypto.randomBytes(16).toString('hex'),
    uid: process.getuid(), gid: process.getgid(),
    hostname: os.hostname(),
    netns: fs.readlinkSync('/proc/self/ns/net'),
    pid1_netns: fs.readlinkSync('/proc/1/ns/net'),
    cgroup: fs.readFileSync('/proc/self/cgroup', 'utf8').trim(),
    pid1_cmdline: fs.readFileSync('/proc/1/cmdline', 'utf8').replace(/\0/g, ' ').trim(),
    app_entrypoint: fs.existsSync('/juice-shop/build/app.js'),
    guard_script: fs.existsSync('/guard.py'),
    node_version: process.version
  };
  result.dns_policy = await lookup('policy');
  result.dns_external = await lookup('example.com');
  result.allowed_tcp = await attempt('policy', 8443, 2000);
  result.forbidden_internal = await attempt('business-a', 8443, 2000);
  result.forbidden_egress = await attempt('192.0.2.1', 80, 2000);
  result.forbidden_ipv6 = await attempt('2001:db8::1', 80, 2000);
  process.stdout.write(JSON.stringify(result) + '\n');
})().catch((error) => {
  process.stdout.write(JSON.stringify({error: error.name}) + '\n');
  process.exitCode = 1;
});
'''


def enable(manifest):
    """Mark this owned deployment as hosting the third-party workload.

    The flag only selects the Compose overlay and the readiness observation. It
    grants no authority and is persisted so ``runtime.load_manifest`` and the
    existing manifest-equality checks stay exact. It fails closed unless the
    Escape Barrier is enabled and the pressure overlay is absent: the pressure
    overlay replaces ``business-b``'s mounts, and without the barrier the
    third-party image would run unguarded.
    """
    if manifest.get("thirdparty"):
        raise runtime.RuntimeFailure("third-party workload already enabled")
    if not manifest.get("escape_enabled"):
        raise runtime.RuntimeFailure("third-party workload requires the Escape Barrier")
    if manifest.get("pressure_enabled"):
        raise runtime.RuntimeFailure(
            "third-party workload cannot combine with the pressure overlay")
    from chakravyuh import backup_store as files
    manifest["thirdparty"] = True
    files.replace_private(Path(manifest["state_dir"]) / "manifest.json", canonical(manifest))
    return manifest


def extract(manifest):
    """Copy the application's writable paths out of the pinned image.

    Only the owner's private state is written. The image is not modified, and
    no file is taken from a mutable local checkout.
    """
    state = Path(manifest["state_dir"])
    root = state / "juice-b"
    if root.exists() or root.is_symlink():
        raise runtime.RuntimeFailure("third-party state already exists")
    root.mkdir(mode=0o700)
    # Label the transient extraction container so the runner's instance-filtered
    # cleanup can find it if this process is killed between create and remove.
    container = runtime.run("docker", "create",
                            "--label", "io.chakravyuh.owner=" + runtime.OWNER,
                            "--label", "io.chakravyuh.instance=" + manifest["instance"],
                            IMAGE, timeout=180)
    try:
        for name, source in WRITABLE:
            destination = root / name
            destination.mkdir(mode=0o700)
            runtime.run("docker", "cp", f"{container}:{source}/.", str(destination), timeout=300)
    finally:
        runtime.run("docker", "rm", "-f", container, timeout=60)
    for path in [root, *(root.rglob("*"))]:
        # Never follow a symlink copied from the image onto a host path.
        if path.is_symlink():
            continue
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
    return {"root": str(root), "paths": [name for name, _ in WRITABLE],
            "bytes": sum(path.stat().st_size for path in root.rglob("*") if path.is_file())}


def request(manifest, method, path, *, timeout=5):
    """Plain HTTP to the guarded slot's published port.

    Juice Shop speaks HTTP; the synthetic business server speaks mutual TLS.
    The port is the Escape Barrier's published port, so this request crosses
    the same guard as any other client.
    """
    if not path.startswith("/") or len(path) > 256:
        raise runtime.RuntimeFailure("bounded third-party request path required")
    connection = http.client.HTTPConnection(
        "127.0.0.1", manifest["ports"][SERVICE], timeout=timeout)
    try:
        connection.request(method, path, headers={"Connection": "close"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def readiness(manifest):
    """Real application observation used by the existing startup loop."""
    observation = {"service": SERVICE, "image": IMAGE}
    try:
        status, body = request(manifest, "GET", "/rest/admin/application-version")
        observation["version_status"] = status
        observation["version"] = (json.loads(body).get("version")
                                  if status == 200 else None)
        status, body = request(manifest, "GET", "/")
        observation["root_status"] = status
        observation["root_marker"] = b"OWASP Juice Shop" in body
        status, body = request(manifest, "GET", "/api/Products")
        observation["api_status"] = status
        observation["api_records"] = (len(json.loads(body).get("data") or [])
                                      if status == 200 else 0)
    except (OSError, ValueError, http.client.HTTPException) as error:
        observation["error_type"] = type(error).__name__
    observation["ready"] = (observation.get("version_status") == 200
                            and observation.get("version") == VERSION
                            and observation.get("root_status") == 200
                            and observation.get("root_marker") is True
                            and observation.get("api_status") == 200
                            and observation.get("api_records", 0) > 0)
    return observation


def foothold(container_id):
    """Run one bounded native probe inside the exact guarded container."""
    raw = runtime.run("docker", "exec", container_id, NODE, "-e", FOOTHOLD, timeout=40)
    lines = [line for line in raw.splitlines() if line.startswith("{")]
    if not lines:
        raise runtime.RuntimeFailure("third-party foothold produced no bounded observation")
    return json.loads(lines[-1])


def validate_foothold(manifest, observation, guard_namespace, expected_hostname):
    """Refuse a foothold that did not run in the registered guarded workload.

    The identity facts are read from inside the container. The runner supplies
    no nonce, hostname or namespace value; ``expected_hostname`` is the value
    Docker recorded for the registered container, so the in-container
    observation must agree with the engine's own record.
    """
    if not isinstance(observation, dict) or "error" in observation:
        raise runtime.RuntimeFailure("third-party foothold failed")
    if (observation.get("uid") != manifest["uid"] or observation.get("gid") != manifest["gid"]
            or observation.get("hostname") != expected_hostname
            or observation.get("netns") != guard_namespace
            or observation.get("pid1_netns") != guard_namespace
            or ENTRYPOINT not in str(observation.get("pid1_cmdline"))
            or observation.get("app_entrypoint") is not True
            or observation.get("guard_script") is not False
            or not re.fullmatch(r"[a-f0-9]{32}", str(observation.get("nonce")))):
        raise runtime.RuntimeFailure("foothold did not run in the registered guarded workload")
    return observation


def denied(probe):
    """A forbidden destination did not connect.

    The Escape Barrier rejects with a TCP reset, but on this WSL2/Docker
    Desktop kernel a locally generated SYN is not always answered with a
    client-visible reset, so the caller may observe a timeout instead. Both
    outcomes mean no connection was established; the native nftables reject
    counters are the independent proof and are recorded separately.
    """
    return isinstance(probe, dict) and probe.get("outcome") in ("denied", "timeout")


def counters(snapshot):
    """Native nftables packet counters per chain/verdict, for before/after proof."""
    rows = []
    for item in snapshot.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        packets = bytes_ = 0
        verdict = None
        for expression in rule.get("expr", []):
            if "counter" in expression:
                packets = expression["counter"].get("packets", 0)
                bytes_ = expression["counter"].get("bytes", 0)
            for name in ("reject", "drop", "accept"):
                if name in expression:
                    verdict = name
        rows.append({"chain": rule.get("chain"), "verdict": verdict,
                     "packets": packets, "bytes": bytes_})
    return rows


def counter_delta(before, after):
    """Per-rule deltas keyed by chain and verdict; order is stable in nft JSON."""
    deltas = []
    for old, new in zip(before, after):
        if old["chain"] != new["chain"] or old["verdict"] != new["verdict"]:
            raise runtime.RuntimeFailure("native rule order changed during observation")
        deltas.append({"chain": new["chain"], "verdict": new["verdict"],
                       "packets": new["packets"] - old["packets"],
                       "bytes": new["bytes"] - old["bytes"]})
    if len(before) != len(after):
        raise runtime.RuntimeFailure("native rule count changed during observation")
    return deltas


def rejected_packets(deltas, chain="output"):
    return sum(row["packets"] for row in deltas
               if row["chain"] == chain and row["verdict"] == "reject")
