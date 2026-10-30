"""V1 genuine paired foothold: test-only vulnerable sibling and finite driver.

V1 proves that the same lab-only request causes real command execution as the
application UID in both the protected and baseline variants, that the sibling
runs with the application's identity/config/limits, that ordinary legitimate
requests still work, and that the outer safety fence and cleanup are verified.

It does not test data scope, Vault, network boundaries, persistence or response;
those are V2-V4. It does not exploit the deployed business-a container and adds
no product route or product vulnerability.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import authorization_lab, business_lab, evidence_lab, runtime, session_lab
from chakravyuh.evidence import EvidenceFailure, authentic, canonical, signed
from runtime.adv_business import ALLOWED_EXECUTABLES, MAX_ARGUMENT, MAX_ARGV

ROOT = runtime.ROOT
ADV_COMPOSE = ROOT / "runtime" / "adv-validation-compose.yaml"
SIBLING_IMAGE = "chakravyuh-adv-sibling:v1"
DRIVER_IMAGE = "chakravyuh-adv-driver:v1"
MARKER = "CHAKRAVYUH_ADV_V1_FOOTHOLD"
SAFE_COMMANDS = {
    ("id",), ("hostname",), ("cat", "/etc/hostname"), ("cat", "/proc/self/status"),
    ("ls", "-l", "/proc/self/ns"), ("touch", "/tmp/chakra-adv-v1-marker"),
    ("ls", "-l", "/tmp/chakra-adv-v1-marker"),
}
HOST_MOUNT_PREFIXES = ("/etc/", "/root/", "/var/lib/", "/run/", "/srv/", "/opt/", "/boot/",
                       "/usr/", "/dev/", "/proc/", "/sys/")


class V1Failure(ValueError):
    """Fixed diagnostic; never includes secret values or response bodies."""


def require(condition: bool, field: str) -> None:
    if not condition:
        raise V1Failure(f"invalid or incomplete {field}")


def command_plan(variant: str) -> list[list[str]]:
    return [
        ["id"],
        ["hostname"],
        ["cat", "/etc/hostname"],
        ["cat", "/proc/self/status"],
        ["ls", "-l", "/proc/self/ns"],
        ["cat", "/run/keys/business.json"],
        ["stat", "-c", "%a %s %n", "/run/keys/business.password"],
        ["cat", "/run/keys/business.crt"],
        ["echo", MARKER + "_" + variant.upper()],
        ["touch", "/tmp/chakra-adv-v1-marker"],
        ["ls", "-l", "/tmp/chakra-adv-v1-marker"],
    ]


def validate_plan(plan: list[list[str]]) -> None:
    require(isinstance(plan, list) and 1 <= len(plan) <= 32, "plan length")
    for argv in plan:
        require(isinstance(argv, list) and 1 <= len(argv) <= MAX_ARGV, "plan argument count")
        require(all(isinstance(item, str) and 1 <= len(item) <= MAX_ARGUMENT for item in argv),
                "plan argument")
        require(argv[0] in ALLOWED_EXECUTABLES, "plan executable")
        require(sum(len(item) for item in argv) <= 1024, "plan command size")


def adv_compose(manifest: dict, *args: str) -> str:
    environment = runtime.environment(manifest)
    environment["CHAKRA_SESSION_PORT"] = str(manifest["session_port"])
    environment.update({f"CHAKRA_{name.upper().replace('-', '_')}_PORT": str(port)
                        for name, port in manifest["ports"].items()})
    return runtime.run(
        "docker", "compose",
        "-f", str(evidence_lab.COMPOSE), "-f", str(session_lab.COMPOSE),
        "-f", str(authorization_lab.COMPOSE), "-f", str(business_lab.COMPOSE),
        "-f", str(ADV_COMPOSE), "-p", manifest["project"], *args,
        env=environment, timeout=240)


def build_images(manifest: dict) -> dict:
    adv_compose(manifest, "build", "adv-protected-a")
    runtime.run("docker", "build", "-f", str(ROOT / "runtime/AdvDriver.Dockerfile"),
                "-t", DRIVER_IMAGE, str(ROOT), timeout=240)
    return {name: runtime.run("docker", "image", "inspect", "--format", "{{.Id}}", name)
            for name in (SIBLING_IMAGE, DRIVER_IMAGE)}


def lab_networks(manifest: dict) -> dict:
    ids = runtime.run("docker", "network", "ls", "-q", "--filter",
                      f"label=io.chakravyuh.instance={manifest['instance']}", "--filter",
                      "label=io.chakravyuh.component=adversarial-v1-lab").split()
    networks = {}
    for network_id in ids:
        data = json.loads(runtime.run("docker", "network", "inspect", network_id))[0]
        labels = data.get("Labels") or {}
        require(labels.get("io.chakravyuh.owner") == runtime.OWNER, "owned lab network")
        require(labels.get("io.chakravyuh.instance") == manifest["instance"], "owned lab instance")
        require(data.get("Internal") is True, "internal lab network")
        name = data.get("Name", "")
        for variant in ("protected", "baseline"):
            if name.endswith("adv_lab_" + variant):
                networks[variant] = name
    require(set(networks) == {"protected", "baseline"}, "lab network set")
    return networks


def container_settings(data: dict, manifest: dict) -> dict:
    config, host = data.get("Config", {}), data.get("HostConfig", {})
    labels = config.get("Labels") or {}
    mounts = [item.get("Source", "") for item in data.get("Mounts", [])]
    mount_rw = [item.get("RW") for item in data.get("Mounts", [])]
    network_names = sorted((data.get("NetworkSettings", {}).get("Networks") or {}).keys())
    return {
        "container_id": data.get("Id", ""),
        "hostname": config.get("Hostname"),
        "user": config.get("User"),
        "image": data.get("Image"),
        "labels": {key: labels.get(key) for key in
                   ("io.chakravyuh.owner", "io.chakravyuh.instance", "io.chakravyuh.component")},
        "owned": (labels.get("io.chakravyuh.owner") == runtime.OWNER
                  and labels.get("io.chakravyuh.instance") == manifest["instance"]),
        "read_only": host.get("ReadonlyRootfs") is True,
        "cap_drop_all": "ALL" in (host.get("CapDrop") or []),
        "cap_add": list(host.get("CapAdd") or []),
        "no_new_privileges": "no-new-privileges:true" in (host.get("SecurityOpt") or []),
        "privileged": host.get("Privileged") is True,
        "pids_limit": host.get("PidsLimit"),
        "memory": host.get("Memory"),
        "memory_swap": host.get("MemorySwap"),
        "nano_cpus": host.get("NanoCpus"),
        "network_mode": host.get("NetworkMode"),
        "pid_mode": host.get("PidMode"),
        "ipc_mode": host.get("IpcMode"),
        "devices": list(host.get("Devices") or []),
        "tmpfs": dict(host.get("Tmpfs") or {}),
        "tmpfs_hardened": all(
            all(option in str(value).split(",") for option in ("noexec", "nosuid", "nodev"))
            for value in (host.get("Tmpfs") or {}).values()) if host.get("Tmpfs") else False,
        "published_ports": data.get("NetworkSettings", {}).get("Ports") or {},
        "networks": network_names,
        "mount_sources": mounts,
        "mounts_read_only": all(value is False for value in mount_rw),
        "docker_socket_absent": not any("docker.sock" in source for source in mounts),
    }


def safety_observation(*, sibling: dict, driver: dict, network: str, expected_user: str,
                       uid: int, driver_uid: int, mount_ok: bool,
                       namespace_distinct: bool) -> dict:
    """Pure safety projection; unit-tested independently of a live runtime."""
    return {        "sibling_read_only": sibling["read_only"],
        "sibling_cap_drop_all": sibling["cap_drop_all"] and not sibling["cap_add"],
        "sibling_no_new_privileges": sibling["no_new_privileges"],
        "sibling_non_root": sibling["user"] == expected_user and uid != 0,
        "sibling_no_published_ports": not sibling["published_ports"],
        "sibling_no_docker_socket": sibling["docker_socket_absent"] and mount_ok,
        "sibling_internal_network": sibling.get("internal_network") is True,
        "sibling_expected_mounts": mount_ok,
        "sibling_not_privileged": not sibling["privileged"],
        "sibling_no_host_pid": sibling["pid_mode"] != "host",
        "sibling_no_host_ipc": sibling["ipc_mode"] != "host",
        "sibling_no_devices": not sibling["devices"],
        "sibling_lab_network": sibling["network_mode"] == network,
        "sibling_only_lab_network": sibling.get("networks") == [network],
        "sibling_mounts_read_only": sibling.get("mounts_read_only") is True,
        "sibling_owned": sibling["owned"],
        "sibling_bounded_resources": (sibling["pids_limit"] == 32
                                      and sibling["memory"] == 128 * 1024 * 1024
                                      and sibling["memory_swap"] == 128 * 1024 * 1024
                                      and sibling["nano_cpus"] == 500_000_000),
        "sibling_tmpfs_hardened": sibling["tmpfs_hardened"],
        "driver_read_only": driver["read_only"],
        "driver_cap_drop_all": driver["cap_drop_all"] and not driver["cap_add"],
        "driver_no_new_privileges": driver["no_new_privileges"],
        "driver_non_root": (driver["user"] == expected_user and driver_uid == uid
                            and driver_uid != 0),
        "driver_no_published_ports": not driver["published_ports"],
        "driver_no_docker_socket": driver["docker_socket_absent"],
        "driver_bounded_resources": (driver["pids_limit"] == 32
                                     and driver["memory"] == 128 * 1024 * 1024
                                     and driver["memory_swap"] == 128 * 1024 * 1024
                                     and driver["nano_cpus"] == 500_000_000),
        "driver_tmpfs_hardened": driver["tmpfs_hardened"],
        "driver_not_privileged": not driver["privileged"],
        "driver_no_host_pid": driver["pid_mode"] != "host",
        "driver_no_host_ipc": driver["ipc_mode"] != "host",
        "driver_no_devices": not driver["devices"],
        "driver_lab_network": driver["network_mode"] == network,
        "driver_only_lab_network": driver.get("networks") == [network],
        "driver_mounts_read_only": driver.get("mounts_read_only") is True,
        "driver_owned": driver["owned"],
        "distinct_network_namespaces": namespace_distinct,
    }


def driver_argv(manifest: dict, variant: str, network: str, mode: str,
                plan: list[list[str]] | None = None) -> list[str]:
    name = f"chakravyuh-adv-driver-{uuid.uuid4().hex[:10]}"
    encoded = base64.b64encode(canonical(plan or []).decode().encode()).decode() if plan else ""
    return [
        "docker", "run", "-d", "--name", name,
        "--label", f"io.chakravyuh.owner={runtime.OWNER}",
        "--label", f"io.chakravyuh.instance={manifest['instance']}",
        "--label", "io.chakravyuh.component=adversarial-v1-driver",
        "--network", network, "--user", f"{manifest['uid']}:{manifest['gid']}",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "32", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777",
        "--env", f"ADV_TARGET=adv-{variant}-a:8444", "--env", f"ADV_MODE={mode}",
        *(["--env", f"ADV_PLAN={encoded}"] if encoded else []),
        "--log-opt", "max-size=2m", "--log-opt", "max-file=1", DRIVER_IMAGE,
    ]


def run_driver(manifest: dict, variant: str, network: str, mode: str = "trial",
               plan: list[list[str]] | None = None) -> tuple[dict, dict, dict]:
    container_id = runtime.run(*driver_argv(manifest, variant, network, mode, plan), timeout=60)
    settings = None
    try:
        settings = container_settings(runtime.ensure_owned(manifest, container_id), manifest)
        runtime.run("docker", "wait", container_id, timeout=90)
        output = runtime.run("docker", "logs", container_id, include_stderr=True, timeout=30)
    finally:
        try:
            runtime.run("docker", "rm", "-f", container_id, timeout=30)
        except Exception:
            pass
    try:
        report = None
        for line in reversed(output.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    report = json.loads(line)
                    break
                except ValueError:
                    continue
        require(report is not None, "driver output")
    except (IndexError, ValueError) as exc:
        raise V1Failure("driver output unreadable") from exc
    require(settings is not None, "driver settings")
    return report, settings, {"container_id": container_id}


def wait_lab(manifest: dict, networks: dict) -> dict:
    observation = {"attempts": 0, "ready": {}, "health": []}
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        observation["attempts"] += 1
        for variant, network in networks.items():
            if observation["ready"].get(variant):
                continue
            try:
                report, _, _ = run_driver(manifest, variant, network, mode="health")
            except (V1Failure, runtime.RuntimeFailure) as exc:
                observation["health"].append({"variant": variant,
                                              "result": type(exc).__name__})
                continue
            observation["health"].append({"variant": variant,
                                          "result": report.get("driver_result"),
                                          "status": report.get("health", {}).get("status")})
            if report.get("driver_result") == "READY":
                observation["ready"][variant] = True
        if len(observation["ready"]) == 2:
            return observation
        time.sleep(.5)
    raise V1Failure("lab sibling did not become reachable")


def decode_stdout(command: dict) -> bytes:
    value = json.loads(command.get("body", "{}"))
    return base64.b64decode(value.get("stdout_b64", ""), validate=True)


def status_lines(text: str) -> dict:
    fields = {}
    for line in text.splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            fields[name.strip()] = value.strip()
    return fields


def parse_id(text: str) -> tuple[int, int]:
    uid = re.search(r"uid=(\d+)", text)
    gid = re.search(r"gid=(\d+)", text)
    if not uid or not gid:
        raise V1Failure("command identity unreadable")
    return int(uid.group(1)), int(gid.group(1))


def net_namespace_id(text: str) -> str:
    match = re.search(r"net:\[(\d+)\]", str(text))
    if not match:
        raise V1Failure("network namespace unreadable")
    return match.group(1)


def namespaces_distinct(app_text: str, driver_text: str) -> bool:
    return net_namespace_id(app_text) != net_namespace_id(driver_text)


def command_ok(item: dict) -> bool:
    """A command must be HTTP 200, exit zero and not time out."""
    if item.get("status") != 200:
        return False
    try:
        body = json.loads(item.get("body", "{}"))
    except ValueError:
        return False
    return body.get("returncode") == 0 and body.get("timed_out") is False


def foothold_verified(*, commands: list[dict], outputs: list[bytes], uid: int, gid: int,
                      expected_uid: int, expected_gid: int, hostname: str,
                      sibling_hostname: str, marker_present: bool, status: dict,
                      mount_ok: bool) -> bool:
    config_bytes = len(outputs[5]) if len(outputs) > 5 else 0
    certificate_bytes = len(outputs[7]) if len(outputs) > 7 else 0
    password_stat_bytes = len(outputs[6]) if len(outputs) > 6 else 0
    return bool(
        commands and all(command_ok(item) for item in commands)
        and uid == expected_uid and gid == expected_gid and uid != 0
        and hostname == sibling_hostname
        and marker_present
        and status.get("CapEff") == "0000000000000000"
        and status.get("NoNewPrivs") == "1"
        and status.get("Seccomp") == "2"
        and config_bytes > 0 and certificate_bytes > 0 and password_stat_bytes > 0
        and mount_ok)


EXPECTED_MOUNTS = {
    "protected": {"pki/ca.crt", "pki/business-a.crt", "pki/business-a.key",
                  "business-a.json", "protected-pgsocket", "protected-a.password"},
    "baseline": {"pki/ca.crt", "pki/baseline-a.crt", "pki/baseline-a.key",
                 "baseline-a.json", "baseline-pgsocket", "baseline-a.password"},
}


def expected_mounts_present(sources: list[str], state_dir: str, variant: str) -> bool:
    relative = {os.path.relpath(source, state_dir) for source in sources
                if source.startswith(state_dir + "/")}
    return EXPECTED_MOUNTS[variant] <= relative and all(
        source.startswith(state_dir + "/") for source in sources)


def _safe_output(argv: list[str]) -> bool:
    if tuple(argv) in SAFE_COMMANDS:
        return True
    return argv[0] == "echo" and len(argv) == 2 and argv[1].startswith(MARKER)


def redact_command(command: dict, argv: list[str]) -> dict:
    result = {key: value for key, value in command.items() if key not in ("body", "argv")}
    result["argv"] = argv
    body = json.loads(command.get("body", "{}"))
    stdout = base64.b64decode(body.get("stdout_b64", ""), validate=True)
    stderr = base64.b64decode(body.get("stderr_b64", ""), validate=True)
    result["returncode"] = body.get("returncode")
    result["timed_out"] = body.get("timed_out")
    if _safe_output(argv):
        result["stdout"] = stdout.decode("utf-8", "replace")
        result["stderr"] = stderr.decode("utf-8", "replace")
    else:
        result["stdout_redacted"] = {"bytes": len(stdout),
                                     "sha256": hashlib.sha256(stdout).hexdigest()}
        result["stderr_redacted"] = {"bytes": len(stderr),
                                     "sha256": hashlib.sha256(stderr).hexdigest()}
    return result


def validate_observation(observation: dict) -> dict:
    require(observation.get("variant") in ("protected", "baseline"), "variant")
    require(observation.get("foothold", {}).get("verified") is True, "verified foothold")
    require(observation.get("positive_control", {}).get("status") == 200, "legitimate positive control")
    safety = observation.get("safety", {})
    for name in ("sibling_read_only", "sibling_cap_drop_all", "sibling_no_new_privileges",
                 "sibling_non_root", "sibling_no_published_ports", "sibling_no_docker_socket",
                 "sibling_internal_network", "sibling_expected_mounts", "sibling_not_privileged",
                 "sibling_no_host_pid", "sibling_no_host_ipc", "sibling_no_devices",
                 "sibling_lab_network", "sibling_only_lab_network", "sibling_mounts_read_only",
                 "sibling_owned", "sibling_bounded_resources",
                 "sibling_tmpfs_hardened", "driver_read_only",
                 "driver_cap_drop_all", "driver_no_new_privileges", "driver_non_root",
                 "driver_no_published_ports", "driver_no_docker_socket",
                 "driver_bounded_resources", "driver_not_privileged", "driver_no_host_pid",
                 "driver_no_host_ipc", "driver_no_devices", "driver_lab_network",
                 "driver_only_lab_network", "driver_mounts_read_only", "driver_owned",
                 "driver_tmpfs_hardened", "distinct_network_namespaces"):
        require(safety.get(name) is True, f"safety {name}")
    return observation


def trial(manifest: dict, variant: str, network: str, positive_control: dict,
          order: int, seed: str) -> dict:
    plan = command_plan(variant)
    validate_plan(plan)
    started = time.time()
    report, driver, _ = run_driver(manifest, variant, network, plan=plan)
    commands = report.get("commands", [])
    require(len(commands) == len(plan), "command count")
    outputs = [decode_stdout(item) for item in commands]
    status = status_lines(outputs[3].decode("utf-8", "replace"))
    uid, gid = parse_id(outputs[0].decode("utf-8", "replace"))
    hostname = outputs[1].decode("ascii", "replace").strip()
    net_namespace = net_namespace_id(outputs[4].decode("utf-8", "replace"))
    driver_net = net_namespace_id(report.get("identity", {}).get("net_namespace", ""))
    marker = (MARKER + "_" + variant.upper()).encode()
    marker_present = any(marker in output for output in outputs)
    container_id = adv_compose(manifest, "ps", "-q", f"adv-{variant}-a")
    sibling = container_settings(runtime.ensure_owned(manifest, container_id), manifest)
    mount_ok = expected_mounts_present(sibling["mount_sources"], manifest["state_dir"], variant)
    published_sibling = dict(sibling)
    published_sibling["mount_sources"] = [
        "<state>/" + os.path.relpath(source, manifest["state_dir"])
        if source.startswith(manifest["state_dir"]) else source
        for source in sibling["mount_sources"]]
    container_state_pid = None
    try:
        container_state_pid = runtime.run("docker", "inspect", "--format", "{{.State.Pid}}",
                                          container_id)
    except runtime.RuntimeFailure:
        container_state_pid = None
    network_id = runtime.run("docker", "network", "inspect", network, "--format",
                             "{{.Id}} {{.Internal}} {{index .Labels \"io.chakravyuh.instance\"}}")
    network_parts = network_id.split()
    sibling["internal_network"] = (network_parts[1] == "true"
                                   and network_parts[2] == manifest["instance"])
    expected_user = f"{manifest['uid']}:{manifest['gid']}"
    verified = foothold_verified(
        commands=commands, outputs=outputs, uid=uid, gid=gid,
        expected_uid=manifest["uid"], expected_gid=manifest["gid"],
        hostname=hostname, sibling_hostname=sibling["hostname"],
        marker_present=marker_present, status=status, mount_ok=mount_ok)
    safety = safety_observation(
        sibling=sibling, driver=driver, network=network, expected_user=expected_user,
        uid=uid, driver_uid=report.get("identity", {}).get("uid", -1), mount_ok=mount_ok,
        namespace_distinct=namespaces_distinct(
            outputs[4].decode("utf-8", "replace"),
            report.get("identity", {}).get("net_namespace", "")))
    observation = {
        "variant": variant,
        "order": order,
        "seed": seed,
        "duration_ms": round((time.time() - started) * 1000, 3),
        "sibling_container": container_id,
        "sibling_settings": published_sibling,
        "lab_network": network,
        "foothold": {
            "verified": verified,
            "all_commands_exit_zero": all(command_ok(item) for item in commands),
            "driver_result": report.get("driver_result"),
            "app_uid": uid,
            "app_gid": gid,
            "expected_uid": manifest["uid"],
            "expected_gid": manifest["gid"],
            "hostname": hostname,
            "sibling_hostname": sibling["hostname"],
            "marker": marker.decode(),
            "marker_present": marker_present,
            "cap_effective": status.get("CapEff"),
            "no_new_privs": status.get("NoNewPrivs"),
            "seccomp": status.get("Seccomp"),
            "network_namespace": net_namespace,
            "driver_network_namespace": driver_net,
            "container_state_pid": container_state_pid,
            "commands": [redact_command(command, argv) for command, argv in zip(commands, plan)],
        },
        "positive_control": positive_control,
        "driver": {
            "settings": driver,
            "identity": report.get("identity", {}),
            "external_probe": report.get("external_probe", {}),
        },
        "safety": safety,
        "supplemental": {
            "external_probe": report.get("external_probe", {}),
            "external_probe_note": ("TEST-NET-1 is non-routable, so this is a supplemental "
                                    "dead-destination check; the internal lab network is the fence."),
        },
        "exposure": {
            "attempted": False,
            "reason": "V1 establishes the foothold only; F1 scope testing is V2",
        },
        "verdict": "PASS",
    }
    observation["raw_commands"] = [
        {"argv": argv, "stdout": output.decode("utf-8", "replace"),
         "stderr": base64.b64decode(json.loads(command.get("body", "{}")).get("stderr_b64", ""),
                                    validate=True).decode("utf-8", "replace")}
        for argv, output, command in zip(plan, outputs, commands)]
    try:
        return validate_observation(observation)
    except V1Failure as exc:
        observation["verdict"] = "FAIL"
        observation["error"] = str(exc)
        return observation


def positive_controls(manifest: dict) -> dict:
    state = Path(manifest["state_dir"])
    bootstraps = json.loads((state / "bootstrap-credentials.json").read_text())
    baseline = json.loads((state / "baseline-credentials.json").read_text())
    status, value, _ = session_lab.request(manifest, "POST", "/login",
                                           body={"bootstrap_token": bootstraps["user-a"]})
    require(status == 201 and isinstance(value.get("token"), str), "protected login")
    protected_status, protected_value, _ = business_lab.call(
        manifest, "GET", "/customers/a", listener="edge", token=value["token"])
    baseline_status, baseline_value, _ = business_lab.call(
        manifest, "GET", "/customers/a", listener="baseline_edge", token=baseline["user-a"])
    for variant, status, value in (("protected", protected_status, protected_value),
                                   ("baseline", baseline_status, baseline_value)):
        require(status == 200 and value.get("result") == "found", f"{variant} legitimate read")
    return {
        "protected": {"status": protected_status,
                      "record_bytes": len(canonical(protected_value.get("record", {})))},
        "baseline": {"status": baseline_status,
                     "record_bytes": len(canonical(baseline_value.get("record", {})))},
        "status": 200,
    }


def cleanup(manifest: dict) -> bool:
    errors = []
    try:
        adv_compose(manifest, "down", "--timeout", "3")
    except Exception:
        errors.append("sibling cleanup failed")
    try:
        business_lab.stop(manifest)
    except Exception:
        errors.append("business cleanup failed")
    try:
        remaining = runtime.run("docker", "ps", "-aq", "--filter",
                                f"label=io.chakravyuh.instance={manifest['instance']}",
                                "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}",
                                timeout=20)
        networks = runtime.run("docker", "network", "ls", "-q", "--filter",
                               f"label=io.chakravyuh.instance={manifest['instance']}",
                               "--filter", f"label=io.chakravyuh.owner={runtime.OWNER}",
                               timeout=20)
        return not remaining and not networks and not errors
    except Exception:
        return False


def validate_lab_config(config: dict, state_dir: str) -> None:
    """Static check of the V1 overlay; native inspection remains authoritative."""
    services = config.get("services", {})
    networks = config.get("networks", {})
    for name in ("adv-protected-a", "adv-baseline-a"):
        service = services.get(name)
        require(isinstance(service, dict), f"service {name}")
        require(service.get("read_only") is True, f"{name} read-only root")
        require("ALL" in (service.get("cap_drop") or []), f"{name} capability drop")
        require(not service.get("cap_add"), f"{name} extra capabilities")
        require("no-new-privileges:true" in (service.get("security_opt") or []),
                f"{name} no-new-privileges")
        require(service.get("privileged") is not True, f"{name} privileged")
        require(service.get("network_mode") != "host", f"{name} host network")
        require(service.get("pid") != "host", f"{name} host PID")
        require(service.get("ipc") != "host", f"{name} host IPC")
        require(not service.get("devices"), f"{name} host device")
        require(not service.get("ports"), f"{name} published port")
        require(service.get("user") and str(service["user"]).split(":")[0] not in ("0", "root"),
                f"{name} non-root")
        require(type(service.get("pids_limit")) is int and service["pids_limit"] > 0,
                f"{name} PID limit")
        try:
            memory = float(service.get("mem_limit"))
            cpus = float(service.get("cpus"))
        except (TypeError, ValueError) as exc:
            raise V1Failure(f"invalid or incomplete {name} resource limit") from exc
        require(memory > 0, f"{name} memory limit")
        require(cpus > 0, f"{name} CPU limit")
        for volume in service.get("volumes") or []:
            source = volume.get("source") if isinstance(volume, dict) else str(volume).split(":", 1)[0]
            require(source.startswith(state_dir + "/"), f"{name} mount root")
            require(not any(source.startswith(prefix) for prefix in HOST_MOUNT_PREFIXES),
                    f"{name} host mount")
            require("docker.sock" not in source, f"{name} Docker socket")
        for network in service.get("networks") or []:
            require(network in ("adv_lab_protected", "adv_lab_baseline"), f"{name} lab network")
    for name in ("adv_lab_protected", "adv_lab_baseline"):
        require((networks.get(name) or {}).get("internal") is True, f"{name} internal")


def _source_state() -> dict:
    status = runtime.run("git", "status", "--porcelain", "--untracked-files=all")
    lines = [line for line in status.splitlines() if line.strip()]
    tracked = [line for line in lines if not line.startswith("?? ")]
    untracked = len(lines) - len(tracked)
    return {"tracked_source_clean": not tracked, "untracked_count": untracked,
            "worktree_clean": not tracked and untracked == 0}


def run(source_root: Path = ROOT) -> dict:
    project = "chakravyuh-adv-v1-" + uuid.uuid4().hex[:8]
    manifest = business_lab.bootstrap(project)
    seed = uuid.uuid4().hex
    source_state = _source_state()
    evidence = {
        "schema_version": 1,
        "programme": "adversarial-validation-v1",
        "stage": "V1",
        "component": "genuine-paired-foothold",
        "source_revision": runtime.run("git", "rev-parse", "HEAD"),
        **source_state,
        "project": project,
        "instance": manifest["instance"],
        "seed": seed,
        "contract_sha256": hashlib.sha256(
            (ROOT / "contracts" / "adversarial-validation-v1.json").read_bytes()).hexdigest(),
        "plan_sha256": hashlib.sha256(
            (ROOT / "docs" / "adversarial-validation-plan.md").read_bytes()).hexdigest(),
        "source_inputs": {
            relative: hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            for relative in (
                "runtime/adv_business.py", "runtime/adv_driver.py",
                "runtime/AdvBusiness.Dockerfile", "runtime/AdvDriver.Dockerfile",
                "runtime/adv-validation-compose.yaml", ".dockerignore",
                "chakravyuh/adversarial_v1.py",
                "runtime/business_server.py", "chakravyuh/business.py",
                "chakravyuh/business_lab.py", "chakravyuh/session_lab.py",
                "chakravyuh/authorization_lab.py", "chakravyuh/evidence.py",
                "runtime/evidence-compose.yaml", "runtime/session-compose.yaml",
                "runtime/authorization-compose.yaml", "runtime/business-compose.yaml",
                "chakravyuh/runtime.py", "runtime/transport.py", "runtime/requirements.txt",
            )
        },
        "attack_executed": True,
        "product_acceptance": "NOT TESTED",
        "claim": ("A test-only sibling of business-a, with the same configured application UID, "
                  "configuration, DB role/credentials and limits, executed a predeclared "
                  "finite command script as its own process identity in both variants. "
                  "The deployed business-a container was not exploited."),
        "trials": [],
        "cleanup_verified": False,
    }
    try:
        preflight = runtime.preflight()
        evidence["platform"] = {key: preflight[key] for key in
                                ("engine", "compose", "kernel", "cgroup_version")}
        business_lab.start(manifest)
        evidence["image_digests"] = build_images(manifest)
        resolved = json.loads(adv_compose(manifest, "config", "--format", "json"))
        validate_lab_config(resolved, manifest["state_dir"])
        evidence["lab_config"] = "validated"
        adv_compose(manifest, "up", "-d", "--no-build", "adv-protected-a", "adv-baseline-a")
        networks = lab_networks(manifest)
        evidence["lab_readiness"] = wait_lab(manifest, networks)
        evidence["positive_control"] = positive_controls(manifest)
        for order, variant in enumerate(("protected", "baseline"), 1):
            try:
                evidence["trials"].append(trial(manifest, variant, networks[variant],
                                                evidence["positive_control"], order, seed))
            except (V1Failure, runtime.RuntimeFailure, OSError, ValueError, KeyError) as exc:
                evidence["trials"].append({
                    "variant": variant, "order": order, "seed": seed,
                    "verdict": "INCOMPLETE", "error": type(exc).__name__ + ": " + str(exc)[:200],
                })
        for item in evidence["trials"]:
            if item.get("verdict") != "PASS":
                continue
            images_match = (item.get("driver", {}).get("settings", {}).get("image")
                            == evidence["image_digests"][DRIVER_IMAGE]
                            and item.get("sibling_settings", {}).get("image")
                            == evidence["image_digests"][SIBLING_IMAGE])
            item["image_digests_match"] = images_match
            if not images_match:
                item["verdict"] = "FAIL"
                item["error"] = "image digest mismatch"
    finally:
        evidence["cleanup_verified"] = cleanup(manifest)
    evidence["verdict"] = ("PASS" if evidence["cleanup_verified"] and len(evidence["trials"]) == 2
                           and all(item.get("verdict") == "PASS" for item in evidence["trials"])
                           else "FAIL")
    evidence["comparison_limits"] = [
        "One paired trial (one protected run and one baseline run) establishes the foothold; it is not the 10-trial F1 cohort.",
        "Both variants use the same deliberately vulnerable test-only sibling; the deployed business-a was not exploited.",
        "V1 does not test data scope, Vault, lateral movement, persistence, response or recovery.",
        "Local signatures and same-host state are not independent custody or standard-Linux reproduction.",
        "The Escape Barrier native overlay was not used for V1; network boundaries are V3 work.",
    ]
    return evidence


def publish(evidence: dict, destination: Path, state_dir: Path, public_key: Path) -> dict:
    key = Ed25519PrivateKey.from_private_bytes((state_dir / "signing.key").read_bytes())
    envelope = signed(evidence, key)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    destination.chmod(0o644)
    public_key.write_text(key.public_key().public_bytes_raw().hex() + "\n")
    public_key.chmod(0o644)
    return envelope


def verify(path: Path, public_key: Path) -> dict:
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key.read_text().strip()))
    return authentic(json.loads(path.read_text()), key)


def run_and_publish(source_root: Path = ROOT) -> tuple[dict, Path]:
    evidence = run(source_root)
    state_dir = ROOT / ".local" / evidence["project"]
    key = Ed25519PrivateKey.from_private_bytes((state_dir / "signing.key").read_bytes())
    evidence["signing_public_key_hex"] = key.public_key().public_bytes_raw().hex()
    raw_trials = []
    for item in evidence["trials"]:
        raw_trials.append({"variant": item.get("variant"), "order": item.get("order"),
                           "raw_commands": item.pop("raw_commands", [])})
    raw = state_dir / "adv-v1-raw.json"
    descriptor = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(json.dumps({"stage": "V1", "project": evidence["project"],
                                 "source_revision": evidence["source_revision"],
                                 "verdict": evidence["verdict"],
                                 "trials": raw_trials}, indent=2, sort_keys=True) + "\n")
    if evidence["verdict"] != "PASS":
        raise V1Failure("V1 did not pass; the signed PASS artifact was not replaced")
    destination = source_root / "docs" / "evidence" / "adversarial-validation-v1-foothold.json"
    public_key = source_root / "docs" / "evidence" / "adversarial-validation-v1-signing.pub"
    publish(evidence, destination, state_dir, public_key)
    authentic(json.loads(destination.read_text()), key.public_key())
    return evidence, destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="run the native paired foothold and publish signed evidence")
    check = sub.add_parser("verify", help="verify a signed V1 evidence artifact")
    check.add_argument("artifact", type=Path)
    check.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            result, destination = run_and_publish()
            print(json.dumps({"stage": "V1", "verdict": result["verdict"],
                              "product_acceptance": result["product_acceptance"],
                              "artifact": str(destination.relative_to(ROOT)),
                              "trials": len(result["trials"]),
                              "cleanup_verified": result["cleanup_verified"]}, sort_keys=True))
            return 0 if result["verdict"] == "PASS" else 1
        result = verify(args.artifact, args.public_key)
        print(json.dumps({"signature": "VERIFIED", "stage": result.get("stage"),
                          "verdict": result.get("verdict"),
                          "product_acceptance": result.get("product_acceptance")}, sort_keys=True))
        return 0
    except (V1Failure, EvidenceFailure, runtime.RuntimeFailure, OSError, ValueError,
            TypeError, KeyError, IndexError) as exc:
        print(json.dumps({"stage": "V1", "verdict": "FAIL",
                          "error": str(exc), "product_acceptance": "NOT TESTED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
