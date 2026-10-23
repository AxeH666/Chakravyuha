"""Bounded local runtime probes; no targets outside the owned lab are used."""

import argparse
import errno
import json
import os
import socket
import threading
from pathlib import Path


def inspect_runtime():
    fields = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("Uid", "Gid", "CapEff", "NoNewPrivs", "Seccomp"):
            fields[key] = value.strip()
    for name in ("memory.max", "pids.max", "cpu.max"):
        path = Path("/sys/fs/cgroup") / name
        fields[name] = path.read_text().strip() if path.exists() else "unavailable"
    fields["interfaces"] = sorted(path.name for path in Path("/sys/class/net").iterdir())
    fields["docker_socket_present"] = Path("/var/run/docker.sock").exists()
    try:
        Path("/must-not-write").write_text("synthetic-probe")
        fields["root_write_errno"] = 0
    except OSError as exc:
        fields["root_write_errno"] = exc.errno
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP):
            fields["raw_socket_errno"] = 0
    except OSError as exc:
        fields["raw_socket_errno"] = exc.errno
    return fields


def connect(host, port):
    try:
        with socket.create_connection((host, port), timeout=1) as stream:
            marker = stream.recv(64)
            return {"connected": True, "marker": marker.decode("ascii"), "errno": 0}
    except OSError as exc:
        return {"connected": False, "errno": exc.errno,
                "network_denied": exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM)}


def sink(port):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen(8)
        while True:
            peer, _ = server.accept()
            with peer:
                peer.sendall(b"CHAKRA_SYNTHETIC_REACHABLE_SINK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("inspect", "connect", "sink"))
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    if args.mode == "inspect":
        print(json.dumps(inspect_runtime()))
    elif args.mode == "connect":
        print(json.dumps(connect(args.host, args.port)))
    else:
        for port in (5432, 8200):
            threading.Thread(target=sink, args=(port,), daemon=True).start()
        sink(18080)
