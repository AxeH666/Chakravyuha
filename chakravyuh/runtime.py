"""Owned Docker runtime foundation, TLS bootstrap and real integration probes."""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "runtime" / "compose.yaml"
IMAGE = "chakravyuh-runtime:pr02"
OWNER = "local-poc"
PROJECT = re.compile(r"chakravyuh-[a-z0-9-]{1,40}\Z")


class RuntimeFailure(RuntimeError):
    pass


_failure_capture = contextvars.ContextVar('runtime_failure_capture', default=None)


@contextlib.contextmanager
def capture_runtime_failure(directory, *, redact_output=False):
    """Capture bounded command errors privately for an owned fixture startup."""
    token = _failure_capture.set((Path(directory), redact_output))
    try:
        yield
    finally:
        _failure_capture.reset(token)


def _command_failure(args, started, *, code=None, timed_out=False, stderr=None, stdout=None):
    capture = _failure_capture.get()
    if capture is None:
        return None
    directory, redact_output = capture
    from chakravyuh import backup_store as files
    files.private(directory, directory=True)
    # Do not persist argv: it may contain secrets. Preserve only an executable
    # basename and Docker's fixed subcommand, plus bounded private stderr.
    command = Path(args[0]).name
    if command not in ('docker', 'openssl', 'git', 'python', 'python3'):
        command = 'other'
    subcommand = args[1] if command == 'docker' and len(args) > 1 and args[1] in ('compose', 'exec', 'inspect', 'ps') else None
    if redact_output:
        # Select diagnostic phrases from Docker output, never interpolate argv,
        # paths, credentials, addresses or arbitrary service text into reports.
        phrases = ('ports are not available', 'address already in use', 'port is already allocated',
                   'access permissions', 'bind', 'permission denied', 'mounts denied',
                   'no such file or directory', 'no such container', 'no such image',
                   'network is ambiguous', 'network not found', 'connection refused',
                   'context deadline exceeded', 'unhealthy', 'failed to start')
        result = dict(executable=command, subcommand=subcommand, exit_code=code, timed_out=timed_out)
        if subcommand == 'compose' and '-p' in args:
            action = args[args.index('-p') + 2:][:1]
            if action and action[0] in ('create', 'start', 'up', 'config', 'ps'):
                result['compose_action'] = action[0]
        for name, data in (('stdout', stdout), ('stderr', stderr)):
            raw = data.encode() if isinstance(data, str) else data or b''
            bounded = raw[:65536].lower()
            result[name] = dict(bytes=len(raw), truncated=len(raw) > len(bounded),
                                recognized_output=[p for p in phrases if p.encode() in bounded])
        return result
    raw = (stderr or b'')
    if isinstance(raw, str): raw = raw.encode('utf-8', errors='replace')
    kept = raw[:65536]
    path = directory / ('startup-command-failure-' + uuid.uuid4().hex + '.stderr')
    files.write(path, kept)
    return {'executable':command, 'docker_subcommand':subcommand, 'exit_code':code,
            'timed_out':timed_out, 'duration_ms':round((time.monotonic()-started)*1000),
            'private_stderr':str(path), 'stderr_bytes':len(kept),
            'stderr_truncated':len(raw)>len(kept), 'stderr_sha256':hashlib.sha256(kept).hexdigest()}


def _safe_command_failure(*args, **kwargs):
    try:
        return _command_failure(*args, **kwargs)
    except Exception as error:
        return {'capture_error_type':type(error).__name__}


def run(*args: str, env: dict | None = None, timeout: int = 60,
        include_stderr: bool = False) -> str:
    if args[:1] == ('docker',) and ('CHAKRA_FROZEN_INPUTS' in os.environ
                                    or 'CHAKRA_FROZEN_INPUTS_SHA256' in os.environ):
        from chakravyuh import frozen_fixture
        return frozen_fixture.execute(args, lambda *cmd: _run(
            *cmd, env=env, timeout=timeout, include_stderr=include_stderr))
    return _run(*args, env=env, timeout=timeout, include_stderr=include_stderr)


def _run(*args, env, timeout, include_stderr):
    started = time.monotonic()
    try:
        process = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True,
                                 timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        error = RuntimeFailure("local runtime command unavailable or timed out")
        error.diagnostic = _safe_command_failure(args, started, timed_out=isinstance(exc, subprocess.TimeoutExpired),
                                            stderr=getattr(exc, 'stderr', None), stdout=getattr(exc, 'stdout', None))
        raise error from exc
    if process.returncode:
        # Captured stderr may include private file paths/values. Do not emit it.
        error = RuntimeFailure(f"{args[0]} command failed (exit {process.returncode})")
        error.diagnostic = _safe_command_failure(args, started, code=process.returncode, stderr=process.stderr, stdout=process.stdout)
        raise error
    return (process.stdout + (process.stderr if include_stderr else "")).strip()


def preflight() -> dict:
    version = json.loads(run("docker", "version", "--format", "{{json .}}"))
    info = json.loads(run("docker", "info", "--format", "{{json .}}"))
    options = info.get("SecurityOptions", [])
    if info.get("OSType") != "linux" or info.get("CgroupVersion") != "2":
        raise RuntimeFailure("Linux containers and cgroup v2 are required")
    if not any("seccomp" in option for option in options):
        raise RuntimeFailure("daemon does not report seccomp support")
    return {"engine": version["Server"]["Version"],
            "compose": run("docker", "compose", "version", "--short"),
            "os": info["OperatingSystem"], "kernel": info["KernelVersion"],
            "cgroup_version": info["CgroupVersion"], "security_options": options,
            "containment_verified": False, "product_acceptance": "NOT TESTED"}


def excluded_port_ranges():
    """Read Windows TCP exclusions if this checkout can access the host tooling."""
    netsh = Path('/mnt/c/Windows/System32/netsh.exe')
    if not netsh.is_file():
        return []
    try:
        output = run(str(netsh), 'int', 'ipv4', 'show', 'excludedportrange', 'protocol=tcp', timeout=20)
    except RuntimeFailure:
        return []
    return [(int(low), int(high)) for low, high in
            re.findall(r'^\s*(\d+)\s+(\d+)\s*\*?\s*$', output, re.MULTILINE)]


def bootstrap(project: str, port: int = 18443) -> dict:
    if not PROJECT.fullmatch(project) or os.getuid() == 0 or not 1024 <= port <= 65535:
        raise RuntimeFailure("use a CHAKRAVYUH project name, non-root user and unprivileged port")
    from chakravyuh.freeze_preflight import before_bootstrap
    preflight_pin = before_bootstrap()
    state = ROOT / ".local" / project
    if state.exists():
        raise RuntimeFailure("state already exists; reuse it or choose a new owned project")
    state.mkdir(parents=True, mode=0o700)
    pki = state / "pki"
    pki.mkdir(mode=0o700)
    previous = os.umask(0o077)
    try:
        run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "7",
            "-subj", "/CN=CHAKRAVYUH local test CA", "-keyout", str(pki / "ca.key"),
            "-out", str(pki / "ca.crt"))
        for name, cn, usage, days in (
            ("server", "localhost", "serverAuth", "2"),
            ("client", "chakra-probe", "clientAuth", "2"),
            ("wrong-identity", "not-the-authorized-probe", "clientAuth", "2"),
            ("expired", "chakra-probe", "clientAuth", "0"),
        ):
            run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={cn}",
                "-keyout", str(pki / f"{name}.key"), "-out", str(pki / f"{name}.csr"))
            extensions = pki / f"{name}.ext"
            extensions.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                  f"extendedKeyUsage={usage}\nsubjectAltName=DNS:{cn},IP:127.0.0.1\n")
            run("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"),
                "-CA", str(pki / "ca.crt"), "-CAkey", str(pki / "ca.key"), "-CAcreateserial",
                "-days", days, "-extfile", str(extensions), "-out", str(pki / f"{name}.crt"))
        run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "2",
            "-subj", "/CN=untrusted-client", "-keyout", str(pki / "untrusted.key"),
            "-out", str(pki / "untrusted.crt"))
        manifest = {"schema_version": 1, "project": project, "instance": uuid.uuid4().hex,
                    "state_dir": str(state), "uid": os.getuid(), "gid": os.getgid(), "port": port}
        (state / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        if 'CHAKRA_FROZEN_INPUTS' in os.environ:
            from chakravyuh.attempt_proof import record_setup
            record_setup(manifest, preflight_pin)
    finally:
        os.umask(previous)
    return manifest


def load_manifest(project: str) -> dict:
    if not PROJECT.fullmatch(project):
        raise RuntimeFailure("invalid project name")
    try:
        manifest = json.loads((ROOT / ".local" / project / "manifest.json").read_text())
    except (OSError, ValueError) as exc:
        raise RuntimeFailure("bootstrap the project first") from exc
    if not isinstance(manifest, dict) or manifest.get("project") != project or manifest.get("state_dir") != str(ROOT / ".local" / project):
        raise RuntimeFailure("project manifest does not match this checkout")
    if manifest.get("uid") != os.getuid() or os.getuid() == 0:
        raise RuntimeFailure("project must be managed by its non-root bootstrap owner")
    if (manifest.get("schema_version") != 1 or manifest.get("gid") != os.getgid()
            or not isinstance(manifest.get("instance"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", manifest["instance"])
            or type(manifest.get("port")) is not int or not 1024 <= manifest["port"] <= 65535):
        raise RuntimeFailure("invalid runtime manifest")
    return manifest


def environment(manifest: dict) -> dict:
    env = os.environ.copy()
    env.update(CHAKRA_STATE_DIR=manifest["state_dir"], CHAKRA_INSTANCE=manifest["instance"],
               CHAKRA_UID=str(manifest["uid"]), CHAKRA_GID=str(manifest["gid"]),
               CHAKRA_PORT=str(manifest["port"]))
    return env


def compose(manifest: dict, *args: str) -> str:
    return run("docker", "compose", "-f", str(COMPOSE), "-p", manifest["project"], *args,
               env=environment(manifest), timeout=120)


def ensure_owned(manifest: dict, container_id: str) -> dict:
    data = json.loads(run("docker", "inspect", container_id))[0]
    labels = data.get("Config", {}).get("Labels", {})
    if labels.get("io.chakravyuh.owner") != OWNER or labels.get("io.chakravyuh.instance") != manifest["instance"]:
        raise RuntimeFailure("refusing operation on a container outside this owned instance")
    return data


def remove_owned_network(manifest, network):
    """Resolve a listed ID and verify its instance before removal."""
    if not re.fullmatch('[0-9a-f]{12,64}', network):
        raise RuntimeFailure('invalid network ID')
    rows = json.loads(run('docker', 'network', 'inspect', network))
    if len(rows) != 1:
        raise RuntimeFailure('ambiguous network identity')
    row = rows[0]
    labels = row.get('Labels') or {}
    if (not re.fullmatch('[0-9a-f]{64}', row['Id']) or not row['Id'].startswith(network)
            or labels.get('io.chakravyuh.owner') != OWNER
            or labels.get('io.chakravyuh.instance') != manifest['instance']
            or labels.get('com.docker.compose.project') != manifest['project']):
        raise RuntimeFailure('network cleanup ownership mismatch')
    if row.get('Containers') != {}:
        raise RuntimeFailure('network attachments present or unknown')
    return _run('docker', 'network', 'rm', row['Id'], timeout=30, env=None, include_stderr=False)


def ensure_project_owned(manifest: dict) -> None:
    ids = run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={manifest['project']}").split()
    for container_id in ids:
        ensure_owned(manifest, container_id)
    networks = run("docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={manifest['project']}").split()
    for network_id in networks:
        labels = json.loads(run("docker", "network", "inspect", network_id))[0].get("Labels", {})
        if labels.get("io.chakravyuh.owner") != OWNER or labels.get("io.chakravyuh.instance") != manifest["instance"]:
            raise RuntimeFailure("refusing operation on a network outside this owned instance")


def start(manifest: dict) -> str:
    preflight()
    ensure_project_owned(manifest)
    # Desktop may materialize absent bind sources despite create_host_path=false.
    # Refuse before contacting Compose; server certificate loading also fails closed.
    for name in ("ca.crt", "server.crt", "server.key"):
        path = Path(manifest["state_dir"]) / "pki" / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise RuntimeFailure("required transport certificate/key is missing or invalid")
        if name.endswith(".key") and path.stat().st_mode & 0o077:
            raise RuntimeFailure("private key must not be group/world accessible")
    compose(manifest, "up", "-d", "--build")
    container_id = compose(manifest, "ps", "-q", "transport")
    ensure_owned(manifest, container_id)
    return container_id


def stop(manifest: dict) -> None:
    ensure_project_owned(manifest)
    compose(manifest, "down", "--timeout", "3")


def request(manifest: dict, identity: str | None = "client", tls12: bool = False,
            server_name: str = "localhost") -> tuple[int, str]:
    pki = Path(manifest["state_dir"]) / "pki"
    context = ssl.create_default_context(cafile=str(pki / "ca.crt"))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2 if tls12 else ssl.TLSVersion.TLSv1_3
    if identity:
        context.load_cert_chain(pki / f"{identity}.crt", pki / f"{identity}.key")
    with socket.create_connection(("127.0.0.1", manifest["port"]), timeout=2) as raw:
        with context.wrap_socket(raw, server_hostname=server_name) as secure:
            negotiated = secure.version()
            secure.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = http.client.HTTPResponse(secure)
            response.begin()
            response.read()
            return response.status, negotiated


def wait_ready(manifest: dict) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            if request(manifest)[0] == 200:
                return
        except (OSError, http.client.HTTPException):
            time.sleep(.1)
    raise RuntimeFailure("transport did not become ready")


def probe_run(manifest: dict, name: str, network: str, *args: str, detached: bool = False) -> str:
    command = ["docker", "run", "--name", name, "--label", f"io.chakravyuh.owner={OWNER}",
               "--label", f"io.chakravyuh.instance={manifest['instance']}",
               "--network", network, "--user", f"{manifest['uid']}:{manifest['gid']}",
               "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
               "--memory", "128m", "--memory-swap", "128m", "--pids-limit", "32", "--cpus", "0.5"]
    command += ["-d"] if detached else ["--rm"]
    return run(*command, IMAGE, "python", "probe.py", *args)


def verify() -> dict:
    inventory = preflight()
    project = "chakravyuh-check-" + uuid.uuid4().hex[:10]
    # Port 0 is used only to ask the OS for a free unprivileged loopback port.
    # Another process winning the bind race causes safe test failure.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    manifest = bootstrap(project, port)
    sink_id = None
    probe_network = None
    report = {"schema_version": 1, "component": "runtime-transport-foundation",
              "purpose": "component_integration", "product_acceptance": "NOT TESTED",
              "component_result": "FAIL",
              "project": project, "inventory": inventory, "checks": {},
              "limitations": ["No actual business DB/Vault exists yet; sink listeners are synthetic.",
                              "This is not the complete Trap Chamber/Escape Barrier or 100-trial gate.",
                              "Native Linux and independent storage validation are deferred."]}
    checks = report["checks"]
    try:
        container_id = start(manifest)
        wait_ready(manifest)
        data = ensure_owned(manifest, container_id)
        report["image_id"] = data["Image"]
        checks["authorized_mtls_tls13"] = request(manifest) == (200, "TLSv1.3")
        for key, options in (
            ("missing_client_certificate_denied", {"identity": None}),
            ("untrusted_client_certificate_denied", {"identity": "untrusted"}),
            ("expired_client_certificate_denied", {"identity": "expired"}),
            ("tls12_downgrade_denied", {"tls12": True}),
            ("wrong_server_identity_denied", {"server_name": "wrong-host.invalid"}),
        ):
            try:
                request(manifest, **options)
                checks[key] = False
            except ssl.SSLError:
                checks[key] = True
        checks["wrong_client_identity_denied"] = request(manifest, "wrong-identity")[0] == 403
        with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
            raw.sendall(b"GET /health HTTP/1.0\r\n\r\n")
            try:
                checks["plaintext_denied"] = not raw.recv(64).startswith(b"HTTP/")
            except ConnectionResetError:
                checks["plaintext_denied"] = True
        runtime = json.loads(run("docker", "exec", container_id, "python", "probe.py", "inspect"))
        report["runtime_observation"] = runtime
        checks["non_root"] = runtime["Uid"].split()[0] == str(manifest["uid"]) != "0"
        checks["no_new_privileges"] = runtime["NoNewPrivs"] == "1"
        checks["seccomp_filter_active"] = runtime["Seccomp"] == "2"
        checks["capabilities_empty"] = int(runtime["CapEff"], 16) == 0
        checks["readonly_root_denies_write"] = runtime["root_write_errno"] in (13, 30)
        checks["raw_socket_denied"] = runtime["raw_socket_errno"] in (1, 13)
        checks["docker_socket_absent"] = runtime["docker_socket_present"] is False
        checks["memory_limit_observed"] = runtime["memory.max"] == str(128 * 1024 * 1024)
        checks["pids_limit_observed"] = runtime["pids.max"] == "32"
        checks["cpu_limit_observed"] = runtime["cpu.max"] == "50000 100000"
        published = data["NetworkSettings"]["Ports"].get("8443/tcp")
        checks["loopback_only_publication"] = bool(published) and all(
            binding["HostIp"] == "127.0.0.1"
            for binding in published)
        mount_sources = {m["Source"] for m in data["Mounts"]}
        checks["ca_private_key_not_mounted"] = not any(path.endswith("ca.key") for path in mount_sources)
        probe_network = run("docker", "network", "create", "--internal", "--label",
                            f"io.chakravyuh.owner={OWNER}", "--label",
                            f"io.chakravyuh.instance={manifest['instance']}", project + "-probe")
        sink_id = probe_run(manifest, project + "-sink", probe_network, "sink", detached=True)
        sink = ensure_owned(manifest, sink_id)
        sink_ip = next(iter(sink["NetworkSettings"]["Networks"].values()))["IPAddress"]
        attempts = []
        for index, target_port in enumerate((5432, 8200, 18080)):
            positive = json.loads(probe_run(manifest, project + f"-positive-{index}", probe_network,
                                           "connect", "--host", sink_ip, "--port", str(target_port)))
            negative = json.loads(probe_run(manifest, project + f"-negative-{index}", "none",
                                           "connect", "--host", sink_ip, "--port", str(target_port)))
            attempts.append({"synthetic_sink_port": target_port, "positive": positive, "negative": negative})
        report["network_attempts"] = attempts
        checks["reachable_positive_control"] = all(x["positive"].get("marker") == "CHAKRA_SYNTHETIC_REACHABLE_SINK" for x in attempts)
        checks["network_none_denied_reachable_sinks"] = all(
            not x["negative"]["connected"] and x["negative"].get("network_denied") is True for x in attempts)
        isolated = json.loads(probe_run(manifest, project + "-namespace", "none", "inspect"))
        report["isolated_namespace_observation"] = isolated
        checks["isolated_namespace_loopback_only"] = isolated["interfaces"] == ["lo"]
        checks["authorized_work_survives_negative_probes"] = request(manifest) == (200, "TLSv1.3")
        logs = run("docker", "logs", container_id, include_stderr=True)
        private_key = (Path(manifest["state_dir"]) / "pki/server.key").read_text()
        checks["private_key_absent_from_logs"] = all(
            line not in logs for line in private_key.splitlines() if line)
        stop(manifest)
        key = Path(manifest["state_dir"]) / "pki/server.key"
        parked = key.with_suffix(".key.parked")
        key.rename(parked)
        try:
            try:
                start(manifest)
                checks["missing_secret_startup_denied"] = False
            except RuntimeFailure as exc:
                checks["missing_secret_startup_denied"] = (
                    str(exc) == "required transport certificate/key is missing or invalid"
                    and not compose(manifest, "ps", "-aq") and not key.exists())
        finally:
            parked.rename(key)
        report["source_inputs"] = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                                   for path in [COMPOSE, ROOT / "runtime/Dockerfile", ROOT / "runtime/transport.py",
                                                ROOT / "runtime/probe.py", ROOT / ".dockerignore",
                                                ROOT / "chakravyuh/__init__.py",
                                                ROOT / "chakravyuh/transport_budget.py", Path(__file__)]}
        report["component_result"] = "PASS" if all(checks.values()) else "FAIL"
    finally:
        cleanup_errors = []
        # Attempt every independent cleanup even if the daemon rejects one.
        try:
            if sink_id:
                ensure_owned(manifest, sink_id)
                run("docker", "rm", "-f", sink_id)
        except RuntimeFailure:
            cleanup_errors.append("sink")
        try:
            if probe_network:
                run("docker", "network", "rm", probe_network)
        except RuntimeFailure:
            cleanup_errors.append("probe_network")
        try:
            # A partial start can create a container before start() returns.
            stop(manifest)
        except RuntimeFailure:
            cleanup_errors.append("compose_project")
        if cleanup_errors:
            report["component_result"] = "FAIL"
            report["cleanup_errors"] = cleanup_errors
        report["cleanup"] = ("incomplete" if cleanup_errors else
                             "owned containers/networks removed; private local PKI retained")
        path = Path(manifest["state_dir"]) / "report.json"
        path.write_text(json.dumps(report, indent=2) + "\n")
        path.chmod(0o600)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preflight", "bootstrap", "up", "down", "verify"))
    parser.add_argument("--project", default="chakravyuh-dev")
    parser.add_argument("--port", type=int, default=18443)
    args = parser.parse_args()
    try:
        if args.command == "preflight":
            result = preflight()
        elif args.command == "bootstrap":
            manifest = bootstrap(args.project, args.port)
            result = {"project": manifest["project"], "status": "local PKI created; no containers started"}
        elif args.command == "verify":
            result = verify()
        else:
            manifest = load_manifest(args.project)
            if args.command == "up":
                container_id = start(manifest)
                wait_ready(manifest)
                result = {"project": args.project, "container_id": container_id,
                          "status": "transport fixture ready", "product_acceptance": "NOT TESTED"}
            else:
                stop(manifest)
                result = {"project": args.project, "status": "owned project stopped; private state retained"}
        print(json.dumps(result, indent=2))
        return 1 if result.get("component_result") == "FAIL" else 0
    except (RuntimeFailure, OSError, ValueError, http.client.HTTPException) as exc:
        message = str(exc) if isinstance(exc, RuntimeFailure) else "runtime verification failed; inspect private local state"
        print(json.dumps({"component_result": "FAIL", "product_acceptance": "NOT TESTED", "error": message}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
