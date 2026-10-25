"""Owner-controlled synthetic world lifecycle; observer receipts outside the decoy."""
import argparse
import hashlib
import http.client
import socket
import stat
import struct
import json
import os
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import backup_store as files, runtime, trap_lab, trap_registry
from chakravyuh.transport_budget import Deadline, Response
from chakravyuh.evidence import canonical
from runtime import world_server as engine

WORKER = runtime.ROOT / 'runtime/world_server.py'
DOMAIN = b'CHAKRAVYUH-WORLD-OBSERVATION-V1\x00'


class WorldConnection(http.client.HTTPConnection):
    """Pin a local socket inode and bound all I/O even when the decoy lies."""
    response_class = Response

    def __init__(self, path, timeout=3):
        super().__init__(str(path), timeout=timeout)
        self.deadline = Deadline(timeout)
        self.receiving, self.received = False, None

    def connect(self):
        path = Path(self.host)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        inode = None
        raw = socket.socket(socket.AF_UNIX)
        try:
            directory_info = os.fstat(directory)
            if directory_info.st_uid != os.getuid() or directory_info.st_mode & 0o077:
                raise runtime.RuntimeFailure('private ingress directory required')
            inode = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
            info = os.fstat(inode)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise runtime.RuntimeFailure('private Unix socket inode required')
            self.deadline.bind(raw)
            # Connecting via this retained inode closes the lstat/connect race:
            # replacement of the pathname cannot redirect the owner to a peer.
            raw.connect('/proc/self/fd/' + str(inode))
            self.sock = raw
        except BaseException:
            raw.close()
            raise
        finally:
            if inode is not None:
                os.close(inode)
            os.close(directory)

    def getresponse(self):
        self.receiving = True
        try:
            self.received = super().getresponse()
            return self.received
        finally:
            self.receiving = False

    def close(self):
        if self.receiving:
            super().close()
            return
        try:
            if self.received is not None:
                self.received.close()
            super().close()
        finally:
            self.deadline.close()


class ReverseWorldConnection(WorldConnection):
    """The owner accepts a connection; no untrusted socket path is followed."""
    def connect(self):
        path = Path(self.host)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        listener = socket.socket(socket.AF_UNIX)
        created = None
        accepted = None
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise runtime.RuntimeFailure('private ingress directory required')
            self.deadline.bind(listener)
            # Ingress is private on the host and read-only inside the decoy.
            # Existing paths are errors, never unlinked or followed here.
            # Scope a restrictive umask around bind so the owner-created
            # endpoint is never briefly world-reachable (R14-05); the decoy
            # cannot create files or sockets on this host-backed mount.
            previous_umask = os.umask(0o077)
            try:
                listener.bind('/proc/self/fd/' + str(directory) + '/' + path.name)
            finally:
                os.umask(previous_umask)
            created = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            os.chmod(path.name, 0o600, dir_fd=directory, follow_symlinks=False)
            listener.listen(1)
            accepted, _ = listener.accept()
            self.deadline.bind(accepted)
            # The decoy runs as the owner account. This Linux reports peer
            # credentials as (pid, uid, gid); verify the owning uid/gid pair
            # without assuming the uid/gid field order, never a foreign peer.
            credentials = struct.unpack('3i', accepted.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if sorted(credentials[1:]) != sorted((os.getuid(), os.getgid())):
                raise runtime.RuntimeFailure('unexpected world peer identity')
            self.sock = accepted
        except BaseException:
            if accepted is not None:
                accepted.close()
            raise
        finally:
            listener.close()
            if created is not None:
                current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != (created.st_dev, created.st_ino):
                    os.close(directory)
                    raise runtime.RuntimeFailure('owner listener inode changed')
                os.unlink(path.name, dir_fd=directory)
            os.close(directory)


def state(manifest):
    return Path(manifest['state_dir'])


def require(manifest):
    root = state(manifest)
    spec = engine.validate(json.loads(files.private(root / 'world.json').read_text()))
    if manifest.get('world_version') != spec['world_version']:
        raise runtime.RuntimeFailure('world binding disagrees with owner manifest')
    return spec


def bootstrap(project, seed=None):
    return enable(trap_lab.bootstrap(project), seed)


def enable(manifest, seed=None):
    if manifest.get('world_enabled'):
        raise runtime.RuntimeFailure('world already initialized')
    root = state(manifest)
    seed = uuid.uuid4().hex if seed is None else seed
    spec = {'schema': engine.SCHEMA, 'decoy_seed': seed, 'world_version': engine.version(seed),
            'credential_version': 1, 'route_version': 1, 'sandbox_instance_id': uuid.uuid4().hex}
    engine.validate(spec)
    files.write(root / 'world.json', spec)
    files.write(root / 'world-provenance.json', engine.provenance(spec))
    (root / 'world-ingress').mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    files.write(root / 'world-observer.key', key.private_bytes_raw())
    files.write(root / 'world-observer.pub', key.public_key().public_bytes_raw())
    files.write(root / 'world-events.json', [])
    manifest.update(world_enabled=True, world_version=spec['world_version'])
    files.replace_private(root / 'manifest.json', canonical(manifest))
    return manifest


def create(manifest):
    files.private(state(manifest) / 'world-ingress', directory=True)
    descriptor = trap_lab.create(manifest, 'decoy')
    try:
        status, value = request(manifest, descriptor, 'GET', '/worlds/' + require(manifest)['world_version'])
        if status != 200:
            raise runtime.RuntimeFailure('world health observation failed')
        return descriptor
    except BaseException:
        trap_lab.stop(manifest, 'decoy', descriptor['id'])
        trap_lab.remove(manifest, 'decoy', descriptor['id'])
        raise


def request(manifest, descriptor, method, path, body=None, *, correlation=None, actor="owner_probe", family=None):
    """Finite transport observer; routing/authentication is added in PR15."""
    if method not in ('GET', 'POST') or not isinstance(path, str) or len(path) > 256:
        raise ValueError('invalid world request')
    if actor not in {"owner_probe", "owner_health", "owner_preview", "routed_session", "treasury_session"}:
        raise ValueError("world observer actor")
    session_actor=actor in {"routed_session", "treasury_session"}
    if (session_actor and (not isinstance(family,str) or len(family)!=32 or any(c not in '0123456789abcdef' for c in family))) or (not session_actor and family is not None):
        raise ValueError("world observer family binding")
    correlation = correlation or uuid.uuid4().hex
    with trap_registry.locked(manifest):
        entry = trap_lab.current(manifest, 'decoy', descriptor['id'])
        if entry['action'] != 'started' or entry['descriptor'] != descriptor:
            raise runtime.RuntimeFailure('world is not active')
        if not trap_lab.observe(manifest, descriptor)['State']['Running']:
            raise runtime.RuntimeFailure('world process stopped')
        payload = canonical(body) if body is not None else None
        if payload is not None and len(payload) > 256:
            raise ValueError('world request body bound')
        connection = ReverseWorldConnection(state(manifest) / 'world-ingress/world.sock', timeout=3)
        start = time.monotonic_ns()
        try:
            connection.request(method, path, body=payload, headers={'X-Correlation-ID': correlation, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(16385)
            connection.deadline.remaining()
            if len(raw) > 16384:
                raise runtime.RuntimeFailure('world response bound')
            status = response.status
            value = json.loads(raw)
        finally:
            connection.close()
        if status in (200, 404, 409, 429) and (value.get('binding') != require(manifest) or value.get('correlation_id') != correlation):
            raise runtime.RuntimeFailure('world response binding unverified')
        # Sign only what this trusted caller observed; no decoy private key.
        root = state(manifest)
        events = json.loads(files.private(root / 'world-events.json').read_text())
        if len(events) >= 4096:
            raise runtime.RuntimeFailure('observer event bound reached')
        event = {'sequence': len(events) + 1, 'previous': hashlib.sha256(canonical(events[-1])).hexdigest() if events else '0'*64,
                 'instance': descriptor['id'], 'world_version': require(manifest)['world_version'],
                 'correlation': correlation, 'actor': actor, 'family_alias': hashlib.sha256(family.encode()).hexdigest()[:12] if family else None, 'method': method, 'path_sha256': hashlib.sha256(path.encode()).hexdigest(),
                 'status': status, 'response_sha256': hashlib.sha256(raw).hexdigest(),
                 'elapsed_ms': (time.monotonic_ns() - start) / 1e6, 'classification': 'synthetic'}
        key = Ed25519PrivateKey.from_private_bytes(files.private(root / 'world-observer.key').read_bytes())
        events.append({'value': event, 'signature': key.sign(DOMAIN + canonical(event)).hex()})
        files.replace_private(root / 'world-events.json', canonical(events))
        # Atomic local anchor is operator-held, not independent off-system custody.
        checkpoint_path = root / 'world-checkpoint.json'
        checkpoint = {'count': len(events), 'head': hashlib.sha256(canonical(events[-1])).hexdigest()}
        if checkpoint_path.exists():
            files.replace_private(checkpoint_path, canonical(checkpoint))
        else:
            files.write(checkpoint_path, checkpoint)
        return status, value


def verify_events(manifest):
    root = state(manifest)
    events = json.loads(files.private(root / 'world-events.json').read_text())
    checkpoint = json.loads(files.private(root / 'world-checkpoint.json').read_text())
    public = Ed25519PublicKey.from_public_bytes(files.private(root / 'world-observer.pub').read_bytes())
    previous = '0'*64
    for number, row in enumerate(events, 1):
        value = row['value']
        public.verify(bytes.fromhex(row['signature']), DOMAIN + canonical(value))
        if value['sequence'] != number or value['previous'] != previous or value['instance'] != require(manifest)['sandbox_instance_id']:
            raise runtime.RuntimeFailure('world evidence chain mismatch')
        previous = hashlib.sha256(canonical(row)).hexdigest()
    if checkpoint != {'count': len(events), 'head': previous}:
        raise runtime.RuntimeFailure('world evidence checkpoint mismatch')
    return {'count': len(events), 'head': previous, 'scope': 'owner observation, local custody only'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('bootstrap', 'up', 'read', 'down'))
    parser.add_argument('--project', default='chakravyuh-world')
    parser.add_argument('--seed')
    parser.add_argument('--path')
    args = parser.parse_args()
    manifest = bootstrap(args.project, args.seed) if args.command == 'bootstrap' else runtime.load_manifest(args.project)
    if args.command == 'bootstrap':
        result = {'project': manifest['project'], 'world_version': manifest['world_version']}
    elif args.command == 'up':
        result = create(manifest)
    else:
        descriptor = trap_registry.latest(trap_registry.read(manifest), 'decoy')['descriptor']
        if args.command == 'read':
            result = request(manifest, descriptor, 'GET', args.path or '/worlds/' + manifest['world_version'])
        else:
            trap_lab.stop(manifest, 'decoy', descriptor['id'])
            result = trap_lab.remove(manifest, 'decoy', descriptor['id'])
    print(json.dumps(result, indent=2))
