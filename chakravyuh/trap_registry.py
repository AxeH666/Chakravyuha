"""Owner-custodied append-only sandbox identities; never mounted in a workload."""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import backup_store as files, runtime
from chakravyuh.evidence import canonical

DOMAIN = b'CHAKRAVYUH-TRAP-REGISTRY-v1\0'
ZERO = '0' * 64
SLOTS = ('decoy', 'controlled-agent')
NEXT = {None: {'registered'}, 'registered': {'start_authorized'},
        'start_authorized': {'started'}, 'started': {'stop_authorized'},
        'stop_authorized': {'stopped'}, 'stopped': {'remove_authorized'},
        'remove_authorized': {'removed'}, 'removed': set()}
FIELDS = {'schema', 'sequence', 'previous', 'instance', 'action', 'correlation', 'descriptor', 'recorded_ns'}
DESCRIPTOR_FIELDS = {'id', 'slot', 'generation', 'container_id', 'image_id', 'runtime_sha256', 'worker_sha256'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def paths(manifest):
    # Reload the owner-bound manifest; caller dictionaries cannot choose paths.
    verified = runtime.load_manifest(manifest['project'])
    if verified != manifest:
        raise runtime.RuntimeFailure('sandbox manifest changed')
    return (Path(manifest['state_dir']) / 'trap',
            runtime.ROOT / '.local' / 'trap-custody' / manifest['project'])


def initialize(manifest):
    state, custody = paths(manifest)
    custody.parent.mkdir(mode=0o700, exist_ok=True)
    files.private(custody.parent, directory=True)
    state.mkdir(mode=0o700); custody.mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    files.write(custody / 'signing.key', key.private_bytes_raw())
    files.write(custody / 'signing.pub', key.public_key().public_bytes_raw())
    files.write(state / 'registry.jsonl', b'')
    files.write(custody / 'checkpoint.json', {'sequence': 0, 'head': ZERO})
    files.write(custody / 'owner.lock', b'')


@contextlib.contextmanager
def locked(manifest):
    _, custody = paths(manifest)
    fd = os.open(files.private(custody / 'owner.lock'), os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)


def validate_descriptor(value):
    if not isinstance(value, dict) or set(value) != DESCRIPTOR_FIELDS:
        raise runtime.RuntimeFailure('invalid sandbox descriptor')
    for field, expression in (('id', r'[a-f0-9]{32}'), ('container_id', r'[a-f0-9]{64}'),
                              ('image_id', r'sha256:[a-f0-9]{64}'),
                              ('runtime_sha256', r'[a-f0-9]{64}'), ('worker_sha256', r'[a-f0-9]{64}')):
        if not isinstance(value[field], str) or not re.fullmatch(expression, value[field]):
            raise runtime.RuntimeFailure('invalid sandbox identity')
    if (value['slot'] not in SLOTS or type(value['generation']) is not int
            or not 1 <= value['generation'] <= 512):
        raise runtime.RuntimeFailure('invalid sandbox generation')


def verify(data, public, checkpoint, instance):
    """Verify exact schema, signatures, transitions, immutable IDs and external tail."""
    try:
        if len(data) > 8 * 1024 * 1024 or (data and not data.endswith(b'\n')):
            raise ValueError('registry bound or incomplete record')
        if (not isinstance(checkpoint, dict) or set(checkpoint) != {'sequence', 'head'}
                or type(checkpoint['sequence']) is not int or not 0 <= checkpoint['sequence'] <= 8192
                or not isinstance(checkpoint['head'], str) or not re.fullmatch(r'[a-f0-9]{64}', checkpoint['head'])):
            raise ValueError('checkpoint schema')
        key = Ed25519PublicKey.from_public_bytes(public)
        records, instances, generations, containers = [], {}, {}, set()
        previous = ZERO
        for line in data.splitlines():
            if len(records) >= 8192 or len(line) > 8192:
                raise ValueError('registry capacity')
            envelope = json.loads(line)
            if (not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}
                    or not isinstance(envelope['signature'], str)
                    or not re.fullmatch(r'[a-f0-9]{128}', envelope['signature'])):
                raise ValueError('envelope schema')
            if line != canonical(envelope):
                raise ValueError('noncanonical or duplicate registry fields')
            value = envelope['value']
            key.verify(bytes.fromhex(envelope['signature']), DOMAIN + canonical(value))
            if (not isinstance(value, dict) or set(value) != FIELDS or value['schema'] != 'trap-event-v1'
                    or type(value['sequence']) is not int or value['sequence'] != len(records) + 1
                    or value['previous'] != previous or value['instance'] != instance
                    or type(value['recorded_ns']) is not int or not 0 < value['recorded_ns'] < 2**63
                    or not isinstance(value['correlation'], str)
                    or not re.fullmatch(r'[a-f0-9]{32}', value['correlation'])):
                raise ValueError('event schema')
            descriptor = value['descriptor']; validate_descriptor(descriptor)
            old = instances.get(descriptor['id'])
            action = value['action']
            if not isinstance(action, str) or action not in NEXT[old['action'] if old else None]:
                raise ValueError('invalid lifecycle transition')
            if old and old['descriptor'] != descriptor:
                raise ValueError('mutable sandbox identity')
            if old and action in ('start_authorized', 'started', 'stopped', 'removed') and value['correlation'] != old['correlation']:
                raise ValueError('lifecycle observation correlation mismatch')
            if not old:
                slot = descriptor['slot']; prior = generations.get(slot)
                if (descriptor['container_id'] in containers or descriptor['generation'] != (prior['generation'] + 1 if prior else 1)
                        or (prior and instances[prior['id']]['action'] != 'removed')):
                    raise ValueError('replacement without verified retirement')
                generations[slot] = descriptor; containers.add(descriptor['container_id'])
            instances[descriptor['id']] = value
            records.append(envelope); previous = digest(canonical(envelope))
        if checkpoint != {'sequence': len(records), 'head': previous}:
            raise ValueError('registry checkpoint mismatch')
        return records
    except (InvalidSignature, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise runtime.RuntimeFailure('sandbox registry verification failed') from exc


def read(manifest):
    state, custody = paths(manifest)
    path = files.private(state / 'registry.jsonl')
    if path.stat().st_size > 8 * 1024 * 1024:
        raise runtime.RuntimeFailure('sandbox registry capacity reached')
    return verify(path.read_bytes(), files.private(custody / 'signing.pub').read_bytes(),
                  json.loads(files.private(custody / 'checkpoint.json').read_bytes()), manifest['instance'])


def append(manifest, action, descriptor, correlation):
    """Caller holds owner lock. A crash between data and checkpoint fails closed."""
    state, custody = paths(manifest)
    records = read(manifest)
    value = {'schema': 'trap-event-v1', 'sequence': len(records) + 1,
             'previous': digest(canonical(records[-1])) if records else ZERO,
             'instance': manifest['instance'], 'action': action, 'correlation': correlation,
             'descriptor': descriptor, 'recorded_ns': time.time_ns()}
    key = Ed25519PrivateKey.from_private_bytes(files.private(custody / 'signing.key').read_bytes())
    envelope = {'value': value, 'signature': key.sign(DOMAIN + canonical(value)).hex()}
    line = canonical(envelope) + b'\n'
    checkpoint = {'sequence': len(records) + 1, 'head': digest(canonical(envelope))}
    # Validate before mutation, including the independently pinned signing key.
    data = files.private(state / 'registry.jsonl').read_bytes()
    verify(data + line, files.private(custody / 'signing.pub').read_bytes(), checkpoint, manifest['instance'])
    fd = os.open(state / 'registry.jsonl', os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    with os.fdopen(fd, 'ab') as stream:
        stream.write(line); stream.flush(); os.fsync(stream.fileno())
    files.replace_private(custody / 'checkpoint.json', canonical(checkpoint))
    return envelope


def latest(records, slot):
    if slot not in SLOTS:
        raise runtime.RuntimeFailure('unsupported sandbox slot')
    return next((r['value'] for r in reversed(records) if r['value']['descriptor']['slot'] == slot), None)
