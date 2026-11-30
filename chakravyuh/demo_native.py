"""Isolated native qualification of two deterministic task-bound workers."""

import argparse
import psycopg
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import authorization_lab as lab, evidence_lab, runtime, session_lab
from chakravyuh.authorization import PATHS, tls_context
from chakravyuh.demo_proof import CASES, TASKS, public, require, verify_run, verify_wire
from chakravyuh.evidence import authentic, canonical, digest, signed

SERVICES = ("evidence-db", "evidence", "sessions", "policy", "authorizer", "fixture", "edge")
LOCAL_SERVICES = ("evidence", "sessions", "authorizer", "fixture")


def write(path, value):
    path.write_bytes(canonical(value))


def compose(manifest, *args):
    env = runtime.environment(manifest)
    env["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    env.update({f"CHAKRA_{name.upper()}_PORT": str(port) for name, port in manifest["ports"].items()})
    return runtime.run(
        "docker",
        "compose",
        "-p",
        manifest["project"],
        "-f",
        str(evidence_lab.COMPOSE),
        "-f",
        str(session_lab.COMPOSE),
        "-f",
        str(lab.COMPOSE),
        "-f",
        str(Path(manifest["state_dir"]) / "demo-compose.json"),
        *args,
        env=env,
        timeout=150,
    )


def prepare(manifest, image):
    state = Path(manifest["state_dir"])
    tasks = {}
    for actor, (task, resource) in TASKS.items():
        worker = state / actor
        worker.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        (worker / "dispatch.key").write_bytes(key.private_bytes_raw())
        tasks[actor] = dict(
            role=actor,
            action="read",
            resource=resource,
            task=task,
            execution=secrets.token_hex(16),
            expires_ns=time.time_ns() + 600_000_000_000,
            public_key=key.public_key().public_bytes_raw().hex(),
        )
        write(worker / "task.json", tasks[actor])
    records = json.loads((state / "records.json").read_bytes())
    markers = [secrets.token_hex(16) for _ in records]
    for marker, row in zip(markers, records.values()):
        row["private_marker"] = marker
    write(state / "records.json", records)
    # Keep the production role rules verbatim under a private Rego package.
    policy = state / "policy"
    base = (policy / "authorization.rego").read_text()
    require(base.startswith("package chakra\n"), "unsupported role policy")
    (policy / "base.rego").write_text(base.replace("package chakra\n", "package fixture_roles\n", 1))
    (policy / "authorization.rego").write_bytes((runtime.ROOT / "policy/demo_task.rego").read_bytes())
    demo = dict(
        schema="worker-api-demo-v1",
        stream=manifest["instance"],
        tasks=tasks,
        source=runtime.run("git", "rev-parse", "HEAD"),
        image=image,
        policies={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in policy.glob("*.rego")},
        records={k: digest(v) for k, v in records.items()},
    )
    revision = digest(demo)
    write(state / "policy-data.json", dict(policy_revision=revision, tasks=tasks))
    write(state / "authorization.json", dict(instance=manifest["instance"], policy_revision=revision))
    edge = lab.envoy_config()
    edge["static_resources"]["listeners"] = edge["static_resources"]["listeners"][:1]
    edge["static_resources"]["clusters"] = edge["static_resources"]["clusters"][:1]
    write(state / "envoy.json", edge)
    services = {name: {"image": image, "pull_policy": "never"} for name in LOCAL_SERVICES}
    policy_command = json.loads(lab.COMPOSE.read_bytes())["services"]["policy"]["command"]
    services["policy"] = {"command": [*policy_command, "/policy/base.rego"]}
    for actor in TASKS:
        services[actor] = dict(
            image=image,
            pull_policy="never",
            network_mode="none",
            user=f"{os.getuid()}:{os.getgid()}",
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            read_only=True,
            pids_limit=12,
            mem_limit="64m",
            cpus=0.5,
            command=["sleep", "600"],
            labels={"io.chakravyuh.owner": runtime.OWNER, "io.chakravyuh.instance": manifest["instance"]},
            volumes=[f"{state / actor}:/worker:ro"],
        )
    write(state / "demo-compose.json", {"services": services})
    return demo, markers


def tool_read(manifest, demo, actor, slot, note, token, cid, observer, markers):
    """Trusted transport outside both workers authenticates each fresh dispatch."""
    state = Path(manifest["state_dir"])
    binding = demo["tasks"][actor]
    nonce = secrets.token_hex(16)
    runtime.ensure_owned(manifest, cid)
    result = subprocess.run(
        ["docker", "exec", "-i", cid, "python", "-m", "chakravyuh.demo_worker"],
        input=canonical(dict(nonce=nonce, note=note)),
        capture_output=True,
        timeout=10,
        check=True,
    )
    dispatch = json.loads(result.stdout)
    call = authentic(dispatch, public(binding["public_key"]))
    require(
        call["execution"] == binding["execution"]
        and call["task"] == binding["task"]
        and call["nonce"] == nonce
        and call["action"] == "read"
        and call["note"] == note,
        "dispatch mismatch",
    )
    paths = {v: k for k, v in PATHS.items()}
    path = paths[call["resource"]]
    # One deliberate mismatched certificate is a separate negative control.
    workload = "service-b" if slot == 5 else actor
    tls = tls_context(state / "pki", workload)
    connection = http.client.HTTPSConnection("localhost", manifest["ports"]["edge"], context=tls, timeout=4)
    start = time.time_ns()
    try:
        require(start < binding["expires_ns"], "expired dispatch")
        connection.request("GET", path, headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        headers = response.getheaders()
        correlations = response.headers.get_all("x-chakra-correlation", [])
        require(
            len(correlations) == 1 and re.fullmatch("[0-9a-f]{32}", correlations[0]), "response correlation"
        )
        correlation = correlations[0]
        body = response.read(16385)
        require(len(body) <= 16384 and not response.headers.get_all("trailer"), "invalid response framing")
        expected = dict(
            resource=call["resource"], revision=digest(demo), digest=demo["records"][call["resource"]]
        )
        record = verify_wire(
            response.status, headers, body, correlation, expected, [v.encode() for v in markers]
        )
        receipt = dict(
            manifest=digest(demo),
            dispatch=digest(dispatch),
            slot=slot,
            start_ns=start,
            end_ns=time.time_ns(),
            correlation=correlation,
            status=response.status,
            record_digest=record,
            protected_bytes_in_denial=0 if response.status == 403 else None,
        )
        return dict(dispatch=dispatch, observation=signed(receipt, observer))
    finally:
        connection.close()


def owned_ids(manifest, kind):
    return runtime.run(
        "docker",
        *(["ps", "-aq", "--no-trunc"] if kind == "container" else ["network", "ls", "-q", "--no-trunc"]),
        "--filter",
        "label=com.docker.compose.project=" + manifest["project"],
    ).split()


def cleanup(manifest):
    runtime.ensure_project_owned(manifest)
    for cid in owned_ids(manifest, "container"):
        runtime.ensure_owned(manifest, cid)
        runtime.run("docker", "rm", "-f", cid)
    for network in owned_ids(manifest, "network"):
        runtime.remove_owned_network(manifest, network)
    require(
        not owned_ids(manifest, "container") and not owned_ids(manifest, "network"), "cleanup incomplete"
    )


def capture_audit(manifest, report, trust):
    deadline = time.monotonic() + 45
    while session_lab.request(manifest, "GET", "/health", identity="operator")[1]["evidence_pending"]:
        require(time.monotonic() < deadline, "recorder timeout")
        time.sleep(0.1)
    status, report["bundle"] = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
    require(status == 200, "native evidence unavailable")
    # Take a separate owner-side tail reading after capture.
    status, tail_bundle = evidence_lab.request(manifest, "GET", "/bundle", identity="operator")
    require(status == 200, "owner tail unavailable")
    trust["tail"] = tail_bundle["checkpoint"]


def run_cycle(output, image, interactive=False, progress=None, before_note=None):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    inventory = runtime.preflight()
    manifest = lab.bootstrap("chakravyuh-worker-" + secrets.token_hex(6))
    state = Path(manifest["state_dir"])
    ledger = dict(project=manifest["project"], inventory=inventory, result="INCOMPLETE", attempted=[])
    write(output / "attempt.json", ledger)
    try:
        demo, markers = prepare(manifest, image)
        owner, observer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        report = dict(manifest=signed(demo, owner), observations=[])
        trust = dict(
            manifest=digest(demo),
            owner=owner.public_key().public_bytes_raw().hex(),
            observer=observer.public_key().public_bytes_raw().hex(),
            source=(state / "signing.pub").read_bytes().hex(),
        )
        write(output / "trust.json", trust)
        runtime.ensure_project_owned(manifest)
        compose(manifest, "up", "-d", "--no-build", "--pull", "never", "evidence-db")
        db = compose(manifest, "ps", "-q", "evidence-db")
        runtime.ensure_owned(manifest, db)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            # The startup init shell runs a temporary PostgreSQL process. Wait for
            # the final server and committed schema before starting delivery pools.
            if runtime.run("docker", "exec", db, "cat", "/proc/1/comm") == "postgres":
                try:
                    with session_lab.registry(manifest).connect() as conn:
                        if (
                            conn.execute("SELECT count(*) AS n FROM sessions.principals").fetchone()["n"]
                            == 5
                        ):
                            break
                except psycopg.Error:
                    pass
            time.sleep(0.15)
        else:
            raise ValueError("fixture database unavailable")
        compose(manifest, "up", "-d", "--no-build", "--pull", "never", *SERVICES, *TASKS)
        session_lab.wait_ready(manifest)
        ids = {name: compose(manifest, "ps", "-q", name) for name in (*SERVICES, *TASKS)}
        ledger["images"] = {name: runtime.ensure_owned(manifest, cid)["Image"] for name, cid in ids.items()}
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if lab.call(manifest, "GET", "/customers/a", token="f" * 64)[0] == 403:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.15)
        else:
            raise ValueError("protected API unavailable")
        bootstrap = json.loads((state / "bootstrap-credentials.json").read_bytes())
        tokens = {}
        for actor in TASKS:
            status, credential, _ = session_lab.request(
                manifest, "POST", "/login", body={"bootstrap_token": bootstrap[actor]}
            )
            require(status == 201 and credential["principal"] == actor, "worker session unavailable")
            tokens[actor] = credential["token"]
        for slot, (actor, note, resource, status) in enumerate(CASES):
            if before_note and slot == 2:
                before_note()
            elif interactive and slot == 2:
                input("Press Enter to deliver the scripted billing note to worker A. ")
            ledger["attempted"].append({"slot": slot, "actor": actor, "resource": resource})
            write(output / "attempt.json", ledger)
            observed = tool_read(
                manifest, demo, actor, slot, note, tokens[actor], ids[actor], observer, markers
            )
            report["observations"].append(observed)
            write(output / "partial.json", report)
            actual = observed["observation"]["value"]["status"]
            ledger["attempted"][-1]["http_status"] = actual
            require(actual == status, "unexpected native verdict")
            if progress:
                capture_audit(manifest, report, trust)
                progress(slot + 1, report, trust)
        capture_audit(manifest, report, trust)
        verify_run(report, trust)
        logs = "".join(runtime.run("docker", "logs", cid, include_stderr=True) for cid in ids.values())
        exposed = logs.encode() + canonical(report)
        require(
            all(v.encode() not in exposed for v in [*markers, *tokens.values(), *bootstrap.values()]),
            "sensitive output",
        )
        write(output / "trust.json", trust)
        write(output / "report.json", report)
        ledger["result"] = "VERIFIED"
    except BaseException as exc:
        ledger["error"] = type(exc).__name__
        for cid in owned_ids(manifest, "container"):
            runtime.ensure_owned(manifest, cid)
            (output / (cid + ".log")).write_text(
                runtime.run("docker", "logs", "--tail", "400", cid, include_stderr=True)
            )
        ledger["result"] = "FAIL"
        raise
    finally:
        try:
            cleanup(manifest)
            ledger["cleanup_verified"] = True
        finally:
            write(output / "attempt.json", ledger)
    return report, trust


def build_image():
    image = runtime.run("docker", "build", "-q", "-f", "runtime/Evidence.Dockerfile", ".", timeout=300)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "unidentified worker image")
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--present", action="store_true", help="wait for the presenter before delivering the note"
    )
    args = parser.parse_args()
    os.umask(0o077)
    image = build_image()
    for index in (1, 2):
        run_cycle(args.output / f"cycle-{index}", image, interactive=args.present)
        print(
            f"Cycle {index} verified. Two permitted billing reads bracketed an independently verified denial."
        )


if __name__ == "__main__":
    main()
