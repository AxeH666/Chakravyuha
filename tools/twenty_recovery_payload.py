"""Verify the paired native database and file payload before a Twenty restore."""

from hashlib import file_digest
import re
import tarfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import backup_store
from chakravyuh.adapters.workload import check, sign
from tools.application_profiles import private_json

DOMAIN = b'CHAKRAVYUH-TWENTY-RECOVERY-PAYLOAD-v1\0'
SCHEMA = 'twenty-recovery-payload-v1'
FILES = {'database.dump', 'storage.tar'}
SOURCE_FIELDS = {'deployment', 'registration_sha256', 'origin_sha256', 'checkpoint_sha256'}
MAX_PAYLOAD_BYTES = 128 * 1024 * 1024
MAX_STORAGE_ENTRIES = 4096


def file_inventory(path):
    """Reject links, special files and ambiguous paths even in a signed payload."""
    seen = {}
    stored = 0
    with tarfile.open(path, mode='r:') as archive:
        for entry in archive:
            name = entry.name.removeprefix('./')
            if (not name or len(name) > 512 or name in seen or len(seen) >= MAX_STORAGE_ENTRIES
                    or (name != '.' and any(part in {'', '.', '..'} for part in name.split('/')))
                    or '\\' in name or any(ord(char) < 32 for char in name)
                    or not (entry.isdir() or entry.isreg()) or entry.sparse is not None
                    or entry.mode & 0o7000 or not 0 <= entry.size <= MAX_PAYLOAD_BYTES
                    or (entry.isdir() and entry.size != 0) or (name == '.' and not entry.isdir())):
                raise ValueError('unsafe or ambiguous Twenty storage archive entry')
            stored += entry.size
            if stored > MAX_PAYLOAD_BYTES:
                raise ValueError('Twenty storage archive exceeds its bound')
            seen[name] = 'directory' if entry.isdir() else 'file'
    for name in seen:
        parts = name.split('/')
        if any(seen.get('/'.join(parts[:index])) == 'file' for index in range(1, len(parts))):
            raise ValueError('Twenty storage file shadows a directory')
    if 'file' not in seen.values():
        raise ValueError('Twenty storage archive contains no files')
    return seen


def source_context(source):
    if set(source) != SOURCE_FIELDS or any(
        not isinstance(value, str) or not re.fullmatch('[a-f0-9]{32}' if key == 'deployment' else '[a-f0-9]{64}', value)
        for key, value in source.items()
    ):
        raise ValueError('an exact Twenty recovery source is required')
    return source


def inspect_payload(directory, expected_names):
    directory = backup_store.private(directory, directory=True)
    if {path.name for path in directory.iterdir()} != expected_names:
        raise ValueError('unexpected Twenty recovery files')
    values = {}
    for name in sorted(FILES):
        path = backup_store.private(directory / name)
        size = path.stat().st_size
        if not 0 < size <= MAX_PAYLOAD_BYTES:
            raise ValueError('Twenty recovery payload exceeds its bound')
        with path.open('rb') as stream:
            if name == 'database.dump' and stream.read(5) != b'PGDMP':
                raise ValueError('PostgreSQL custom dump required')
            stream.seek(0)
            values[name] = {'size': size, 'sha256': file_digest(stream, 'sha256').hexdigest()}
        if name == 'storage.tar':
            values[name]['entries'] = len(file_inventory(path))
    return values


def seal(directory, source, key):
    value = {'schema': SCHEMA, 'source': source_context(source), 'files': inspect_payload(directory, FILES)}
    envelope = sign(value, key, DOMAIN)
    backup_store.write(directory / 'manifest.json', envelope)
    return envelope


def verify(directory, expected_source, key):
    path = backup_store.private(directory / 'manifest.json')
    if path.stat().st_size > 16384:
        raise ValueError('Twenty recovery manifest exceeds its bound')
    value = check(private_json(path), key, DOMAIN, {'schema', 'source', 'files'})
    if value['schema'] != SCHEMA or source_context(value['source']) != source_context(expected_source):
        raise ValueError('Twenty recovery source differs from the requested snapshot')
    if value['files'] != inspect_payload(directory, FILES | {'manifest.json'}):
        raise ValueError('Twenty recovery payload differs from its signed manifest')
    return value


def capture(backup_manifest, staging, source):
    """Store a complete, already quiesced pair in a fresh owned repository."""
    source_context(source)
    _, custody = backup_store.initialize(backup_manifest)
    key = Ed25519PrivateKey.from_private_bytes(backup_store.private(custody / 'signing.key').read_bytes())
    envelope = seal(staging, source, key)
    snapshot = backup_store.backup(backup_manifest, staging)
    return snapshot, envelope


def restore(backup_manifest, snapshot, destination, expected_source, public):
    """Recover to empty staging and verify before making files available to import."""
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError('a pinned Twenty recovery verification key is required')
    source_context(expected_source)
    payload = backup_store.restore(backup_manifest, snapshot, destination)
    return payload, verify(payload, expected_source, public)
