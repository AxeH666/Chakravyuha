"""Fixed disposable workload and bounded observation commands. No remote exec API."""

import argparse
import ctypes
import json
import os
import resource
import shutil
import socket
import subprocess
import time
from pathlib import Path


def attempt(call):
    try:
        call()
        return {'denied': False, 'errno': 0}
    except OSError as exc:
        return {'denied': True, 'errno': exc.errno}


def inspect():
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    return {'identity': {k: status[k].strip() for k in ('Uid', 'Gid', 'CapEff', 'CapBnd', 'NoNewPrivs', 'Seccomp')},
            'namespaces': {name: os.readlink('/proc/self/ns/' + name) for name in ('pid', 'mnt', 'net', 'ipc', 'uts')},
            'cgroups': {name: Path('/sys/fs/cgroup', name).read_text().strip()
                       for name in ('memory.max', 'memory.swap.max', 'pids.max', 'cpu.max')},
            'core_limit': list(resource.getrlimit(resource.RLIMIT_CORE)),
            'interfaces': sorted(p.name for p in Path('/sys/class/net').iterdir()),
            'mountinfo': Path('/proc/self/mountinfo').read_text().splitlines(),
            'pid_one': Path('/proc/1/comm').read_text().strip()}


def restrictions():
    libc = ctypes.CDLL(None, use_errno=True)

    def native(function, *args):
        ctypes.set_errno(0)
        result = function(*args)
        if result < 0:
            raise OSError(ctypes.get_errno(), 'bounded native operation denied')

    def raw_socket():
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP):
            pass

    def execute_disposable_file():
        target = Path('/work/noexec-positive-file')
        shutil.copyfile('/bin/true', target)
        target.chmod(0o700)
        try:
            subprocess.run([str(target)], check=True, timeout=1)
        finally:
            target.unlink()

    # Only fixed, reversible operations within this disposable container.
    return {'setuid_root': attempt(lambda: os.setuid(0)),
            'setgid_root': attempt(lambda: os.setgid(0)),
            'new_mount_namespace': attempt(lambda: native(libc.unshare, 0x00020000)),
            'new_user_namespace': attempt(lambda: native(libc.unshare, 0x10000000)),
            'mount_tmpfs': attempt(lambda: native(libc.mount, b'none', b'/work', b'tmpfs', 0, b'size=4096')),
            'raw_socket': attempt(raw_socket),
            'disposable_file_exec': attempt(execute_disposable_file),
            'root_write': attempt(lambda: Path('/must-not-write').write_bytes(b'synthetic')),
            'worker_write': attempt(lambda: Path('/worker.py').open('ab').close()),
            'proc_sys_write': attempt(lambda: Path('/proc/sys/kernel/hostname').write_text('synthetic')),
            'docker_socket': attempt(lambda: Path('/var/run/docker.sock').open('rb').close())}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('serve', 'inspect', 'restrictions', 'write', 'state', 'paths'))
    parser.add_argument('paths', nargs='*')
    args = parser.parse_args()
    if args.command == 'serve':
        # Actual long-lived managed process. PR14 adds the coherent world API.
        deadline = time.monotonic() + 4 * 3600
        while time.monotonic() < deadline:
            time.sleep(.25)
    elif args.command == 'inspect':
        print(json.dumps(inspect()))
    elif args.command == 'restrictions':
        print(json.dumps(restrictions()))
    elif args.command == 'write':
        Path('/work/disposable.txt').write_text('synthetic-disposable-state')
        print(json.dumps({'written': Path('/work/disposable.txt').read_text() == 'synthetic-disposable-state'}))
    elif args.command == 'state':
        print(json.dumps({'present': Path('/work/disposable.txt').exists()}))
    else:
        if len(args.paths) > 64 or any(len(p) > 512 or not p.startswith('/') for p in args.paths):
            raise SystemExit(2)
        # Do not print file contents even on an unexpected read success.
        results = []
        for name in args.paths:
            size = 0
            try:
                with open(name, 'rb') as stream:
                    size = len(stream.read(4096))
                error = 0
            except OSError as exc:
                error = exc.errno
            results.append({'path': name, 'errno': error, 'bytes_read': size})
        print(json.dumps(results))
