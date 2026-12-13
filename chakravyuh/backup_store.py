"""Owner-operated encrypted repositories; no runtime service receives these mounts."""

import hashlib
import json
import os
import re
import secrets
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from chakravyuh import runtime
from chakravyuh.evidence import canonical

IMAGE = 'restic/restic:0.19.1@sha256:136600b6ff6843d61d355f7f71f460a166429f35de6fd11b568fece3c9a4d510'
DOMAIN = b'CHAKRAVYUH-BACKUP-v1\0'
AUDIT_DOMAIN = b'CHAKRAVYUH-BACKUP-AUDIT-v1\0'
AUDIT_ACTIONS = {'backup_created', 'restore_auth_fenced', 'source_resume_authorized', 'source_resumed',
                 'artifact_launch_authorized', 'artifact_launch_completed', 'artifact_launch_rejected'}
AUDIT_FIELDS = {'schema', 'sequence', 'action', 'correlation', 'instance', 'snapshot',
                'destination', 'previous', 'storage_scope'}
FILES = {'records.json', 'vault.snap', 'configuration.json'}
ARTIFACT_FILES = FILES | {'artifacts.json'}
MAX_FILE = 32 * 1024 * 1024


def private(path, *, directory=False, root=None):
    path = Path(path)
    root = runtime.ROOT if root is None else Path(root)
    base = root / '.local'
    if not path.is_absolute() or '..' in path.parts or path == base or not path.is_relative_to(base):
        raise runtime.RuntimeFailure('local owned backup path required')
    for item in (path, *path.parents):
        if item == root:
            break
        info = item.lstat()
        # The inventory parent may be searchable; every actual state/custody
        # directory beneath it is private, and no ancestor is group-writable.
        forbidden = 0o022 if item == base else 0o077
        if item.is_symlink() or info.st_uid != os.getuid() or info.st_mode & forbidden:
            raise runtime.RuntimeFailure('private backup path required')
    if not (path.is_dir() if directory else path.is_file()):
        raise runtime.RuntimeFailure('invalid backup path type')
    return path


def write(path, data):
    """Exclusive creation prevents accidental overwrite of custody or evidence."""
    with open(path, 'xb') as stream:
        os.chmod(path, 0o600)
        stream.write(data if isinstance(data, bytes) else canonical(data))
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(Path(path).parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_private(path, data):
    path = private(path)
    temporary = path.with_name(path.name + '.next-' + uuid.uuid4().hex)
    try:
        write(temporary, data)
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


def roots(project):
    if not runtime.PROJECT.fullmatch(project):
        raise runtime.RuntimeFailure('invalid backup project')
    return (runtime.ROOT / '.local' / 'backup-repositories' / project,
            runtime.ROOT / '.local' / 'recovery-custody' / project)


def initialize(manifest):
    repo, custody = roots(manifest['project'])
    for path in (repo, custody):
        path.parent.mkdir(mode=0o700, exist_ok=True)
        private(path.parent, directory=True)
        path.mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    write(custody / 'repository.password', secrets.token_hex(32).encode())
    write(custody / 'signing.key', key.private_bytes_raw())
    write(custody / 'signing.pub', key.public_key().public_bytes_raw())
    write(custody / 'source.json', {'schema': 'backup-source-v1', 'project': manifest['project'],
                                  'instance': manifest['instance']})
    run(manifest, 'init', '--repository-version', '2')
    return repo, custody


def run(manifest, *args, source=None, destination=None, repo=None, password=None):
    default_repo, custody = roots(manifest['project'])
    repo = private(repo or default_repo, directory=True)
    password = private(password or custody / 'repository.password')
    state = private(Path(manifest['state_dir']), directory=True)
    cidfile = state / ('restic-' + uuid.uuid4().hex + '.cid')
    command = ['docker', 'run', '--rm', '--cidfile', str(cidfile), '--network', 'none',
        '--user', f"{os.getuid()}:{os.getgid()}", '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges:true', '--pids-limit', '64', '--memory', '512m',
        '--memory-swap', '512m', '--cpus', '1', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777',
        '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
        '--label', 'io.chakravyuh.instance=' + manifest['instance'],
        '--mount', f'type=bind,src={repo},dst=/repository',
        '--mount', f'type=bind,src={password},dst=/run/password,readonly']
    if source is not None:
        command += ['--mount', f'type=bind,src={private(source, directory=True)},dst=/payload,readonly']
    if destination is not None:
        command += ['--mount', f'type=bind,src={private(destination, directory=True)},dst=/restore']
    command += [IMAGE, '--repo', '/repository', '--password-file', '/run/password', '--no-cache', *args]
    try:
        return runtime.run(*command, timeout=120)
    finally:
        # A client timeout does not prove the container stopped. Inspect only
        # our exact recorded ID and remove that owned instance if still present.
        if cidfile.exists():
            cid = cidfile.read_text().strip()
            if not re.fullmatch(r'[a-f0-9]{64}', cid):
                raise runtime.RuntimeFailure('backup runtime identity unknown')
            live = runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'id=' + cid).split()
            if live:
                runtime.ensure_owned(manifest, cid)
                runtime.run('docker', 'rm', '-f', cid)
            cidfile.unlink()


def seal_payload(directory, metadata, key, *, artifacts=False):
    directory = private(directory, directory=True)
    expected = ARTIFACT_FILES if artifacts else FILES
    if {p.name for p in directory.iterdir()} != expected:
        raise runtime.RuntimeFailure('unexpected backup payload files')
    files = {}
    for name in sorted(expected):
        path = private(directory / name)
        if not 0 < path.stat().st_size <= MAX_FILE:
            raise runtime.RuntimeFailure('backup payload exceeds bound')
        files[name] = {'size': path.stat().st_size, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    value = dict(metadata, schema='chakravyuh-backup-v2' if artifacts else 'chakravyuh-backup-v1', files=files)
    envelope = {'value': value, 'signature': key.sign(DOMAIN + canonical(value)).hex()}
    write(directory / 'manifest.json', envelope)
    return envelope


def verify_payload(directory, public_key):
    directory = private(directory, directory=True)
    names = {p.name for p in directory.iterdir()}
    if names not in (FILES | {'manifest.json'}, ARTIFACT_FILES | {'manifest.json'}):
        raise runtime.RuntimeFailure('unexpected restored files')
    path = private(directory / 'manifest.json')
    if path.stat().st_size > 32768:
        raise runtime.RuntimeFailure('backup manifest exceeds bound')
    try:
        envelope = json.loads(path.read_text())
        if set(envelope) != {'value', 'signature'}:
            raise ValueError
        value = envelope['value']
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(envelope['signature']), DOMAIN + canonical(value))
        expected = {'chakravyuh-backup-v1': FILES, 'chakravyuh-backup-v2': ARTIFACT_FILES}.get(value['schema'])
        if expected is None or set(value['files']) != expected or names != expected | {'manifest.json'}:
            raise ValueError
        for name in expected:
            path = private(directory / name)
            entry = value['files'][name]
            if (set(entry) != {'size', 'sha256'} or type(entry['size']) is not int
                    or not 0 < entry['size'] <= MAX_FILE or path.stat().st_size != entry['size']
                    or hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']):
                raise ValueError
        return value
    except (KeyError, ValueError, TypeError, InvalidSignature, RecursionError) as exc:
        raise runtime.RuntimeFailure('backup integrity verification failed') from exc


def backup(manifest, directory):
    output = run(manifest, 'backup', '--json', '/payload', source=directory)
    summaries = [row for line in output.splitlines() if (row := json.loads(line)).get('message_type') == 'summary']
    if len(summaries) != 1 or not re.fullmatch(r'[a-f0-9]{64}', summaries[0].get('snapshot_id', '')):
        raise runtime.RuntimeFailure('backup completion unverified')
    run(manifest, 'check', '--read-data')
    return summaries[0]['snapshot_id']


def audit(manifest, action, correlation, *, snapshot=None, destination=None):
    """Owner-only signed hash chain; caller holds the source owner lock.

    This is local custody, not off-system evidence protection. Its closed
    projection never admits secret text or an arbitrary exception payload.
    """
    if action not in AUDIT_ACTIONS:
        raise runtime.RuntimeFailure('invalid backup audit action')
    if not re.fullmatch(r'[a-f0-9]{32}', correlation):
        raise runtime.RuntimeFailure('invalid backup audit correlation')
    if snapshot is not None and not re.fullmatch(r'[a-f0-9]{64}', snapshot):
        raise runtime.RuntimeFailure('invalid backup audit snapshot')
    if destination is not None and not re.fullmatch(r'[a-f0-9]{32}', destination):
        raise runtime.RuntimeFailure('invalid backup audit destination')
    _, custody = roots(manifest['project'])
    key = Ed25519PrivateKey.from_private_bytes(private(custody / 'signing.key').read_bytes())
    path = custody / 'audit.jsonl'
    entries = verify_audit(path, key.public_key().public_bytes_raw()) if path.exists() else []
    value = {'schema': 'backup-audit-v1', 'sequence': len(entries) + 1, 'action': action,
        'correlation': correlation, 'instance': manifest['instance'], 'snapshot': snapshot,
        'destination': destination, 'previous': hashlib.sha256(canonical(entries[-1])).hexdigest() if entries else '0' * 64,
        'storage_scope': 'local_only'}
    envelope = {'value': value, 'signature': key.sign(AUDIT_DOMAIN + canonical(value)).hex()}
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'ab') as stream:
        stream.write(canonical(envelope) + b'\n')
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)
    return envelope


def verify_audit(path, public_key):
    path = private(path)
    if path.stat().st_size > 4 * 1024 * 1024:
        raise runtime.RuntimeFailure('backup audit exceeds bound')
    entries = []
    previous = '0' * 64
    try:
        for line in path.read_bytes().splitlines():
            envelope = json.loads(line)
            if not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}:
                raise ValueError
            value = envelope['value']
            if (not isinstance(value, dict) or set(value) != AUDIT_FIELDS
                    or value['schema'] != 'backup-audit-v1' or value['action'] not in AUDIT_ACTIONS
                    or type(value['sequence']) is not int or value['storage_scope'] != 'local_only'):
                raise ValueError
            for field, size in (('correlation', 32), ('instance', 32), ('previous', 64),
                                ('snapshot', 64), ('destination', 32)):
                item = value[field]
                if field in ('snapshot', 'destination') and item is None:
                    continue
                if not isinstance(item, str) or not re.fullmatch('[a-f0-9]{' + str(size) + '}', item):
                    raise ValueError
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                bytes.fromhex(envelope['signature']), AUDIT_DOMAIN + canonical(value))
            if value['sequence'] != len(entries) + 1 or value['previous'] != previous:
                raise ValueError
            previous = hashlib.sha256(canonical(envelope)).hexdigest()
            entries.append(envelope)
    except (KeyError, ValueError, TypeError, InvalidSignature, RecursionError) as exc:
        raise runtime.RuntimeFailure('backup audit verification failed') from exc
    return entries


def restore(manifest, snapshot, destination):
    if not re.fullmatch(r'[a-f0-9]{64}', snapshot):
        raise runtime.RuntimeFailure('exact snapshot id required')
    destination = private(destination, directory=True)
    if any(destination.iterdir()):
        raise runtime.RuntimeFailure('restore destination must be empty')
    run(manifest, 'check', '--read-data')
    run(manifest, 'restore', snapshot, '--target', '/restore', '--verify', destination=destination)
    return destination / 'payload'
