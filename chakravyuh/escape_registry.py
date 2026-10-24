"""Signed, owner-custodied network decisions and native observations."""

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
from chakravyuh.escape_policy import MODES, SLOTS

DOMAIN = b'CHAKRAVYUH-ESCAPE-REGISTRY-v1\0'
ZERO = '0' * 64
FIELDS = {'schema', 'sequence', 'previous', 'instance', 'action', 'correlation', 'binding', 'recorded_ns'}
BINDING = {'slot', 'container_id', 'image_id', 'runtime_sha256', 'namespace', 'mode',
           'rules_sha256', 'native_sha256', 'peers', 'workload', 'stop_authorized', 'teardown'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def paths(manifest):
    if runtime.load_manifest(manifest['project']) != manifest:
        raise runtime.RuntimeFailure('network manifest changed')
    return (Path(manifest['state_dir']) / 'escape',
            runtime.ROOT / '.local/escape-custody' / manifest['project'])


def initialize(manifest):
    state, custody = paths(manifest)
    custody.parent.mkdir(mode=0o700, exist_ok=True)
    files.private(custody.parent, directory=True)
    state.mkdir(mode=0o700); custody.mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    files.write(custody / 'signing.key', key.private_bytes_raw())
    files.write(custody / 'signing.pub', key.public_key().public_bytes_raw())
    files.write(custody / 'checkpoint.json', {'sequence': 0, 'head': ZERO})
    files.write(custody / 'owner.lock', b'')
    files.write(state / 'registry.jsonl', b'')


@contextlib.contextmanager
def locked(manifest):
    _, custody = paths(manifest)
    fd = os.open(files.private(custody / 'owner.lock'), os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)


def validate_binding(value):
    if not isinstance(value, dict) or set(value) != BINDING:
        raise ValueError('network binding schema')
    for field, pattern in (('container_id', '[a-f0-9]{64}'), ('image_id', 'sha256:[a-f0-9]{64}'),
                           ('runtime_sha256', '[a-f0-9]{64}'), ('rules_sha256', '[a-f0-9]{64}'),
                           ('native_sha256', '[a-f0-9]{64}'), ('namespace', r'net:\[[0-9]{1,20}\]')):
        if not isinstance(value[field], str) or not re.fullmatch(pattern, value[field]):
            raise ValueError('invalid network identity')
    if value['slot'] not in SLOTS or value['mode'] not in MODES:
        raise ValueError('network target/mode')
    if type(value['stop_authorized']) is not bool or value['teardown'] not in (
            'pending', 'not-requested', 'no-established-sockets', 'kernel-destroy', 'workload-stopped'):
        raise ValueError('network teardown authorization')
    workload = value['workload']
    if workload is not None:
        if not isinstance(workload, dict) or set(workload) != {'container_id', 'image_id', 'runtime_sha256', 'running'}:
            raise ValueError('network workload binding')
        for field, expression in (('container_id', '[a-f0-9]{64}'), ('image_id', 'sha256:[a-f0-9]{64}'),
                                  ('runtime_sha256', '[a-f0-9]{64}')):
            if not isinstance(workload[field], str) or not re.fullmatch(expression, workload[field]):
                raise ValueError('network workload identity')
        if type(workload['running']) is not bool:
            raise ValueError('network workload state')
    if value['stop_authorized'] and (value['mode'] != 'quarantine' or not workload or not workload['running']):
        raise ValueError('invalid scoped stop authorization')
    import ipaddress
    if not isinstance(value['peers'], dict) or set(value['peers']) != {'policy', 'lab-dns'}:
        raise ValueError('network peers')
    for peer in value['peers'].values():
        if (not isinstance(peer, dict) or set(peer) != {'container_id', 'ip'}
                or not isinstance(peer['container_id'], str)
                or not re.fullmatch('[a-f0-9]{64}', peer['container_id'])):
            raise ValueError('network peer identity')
        if str(ipaddress.IPv4Address(peer['ip'])) != peer['ip']:
            raise ValueError('network peer address')


def verify(data, public, checkpoint, instance):
    try:
        if len(data) > 8*1024*1024 or (data and not data.endswith(b'\n')):
            raise ValueError('network registry bounds')
        if (not isinstance(checkpoint, dict) or set(checkpoint) != {'sequence', 'head'}
                or type(checkpoint['sequence']) is not int or not 0 <= checkpoint['sequence'] <= 4096
                or not isinstance(checkpoint['head'], str) or not re.fullmatch('[a-f0-9]{64}', checkpoint['head'])):
            raise ValueError('network checkpoint schema')
        key = Ed25519PublicKey.from_public_bytes(public)
        records, previous, pending = [], ZERO, None
        for line in data.splitlines():
            if len(records) >= 4096 or len(line) > 8192:
                raise ValueError('network registry capacity')
            envelope = json.loads(line)
            if (not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}
                    or not isinstance(envelope['signature'], str)
                    or not re.fullmatch('[a-f0-9]{128}', envelope['signature'])
                    or canonical(envelope) != line):
                raise ValueError('network envelope schema')
            value = envelope['value']
            key.verify(bytes.fromhex(envelope['signature']), DOMAIN + canonical(value))
            if (not isinstance(value, dict) or set(value) != FIELDS or value['schema'] != 'escape-event-v1'
                    or type(value['sequence']) is not int or value['sequence'] != len(records) + 1
                    or value['previous'] != previous or value['instance'] != instance
                    or type(value['recorded_ns']) is not int or not 0 < value['recorded_ns'] < 2**63
                    or not isinstance(value['correlation'], str)
                    or not re.fullmatch('[a-f0-9]{32}', value['correlation'])):
                raise ValueError('network event schema')
            validate_binding(value['binding'])
            if value['action'] == 'authorized' and pending is None:
                if value['binding']['native_sha256'] != ZERO or value['binding']['teardown'] != 'pending':
                    raise ValueError('premature native verification')
                pending = value
            elif value['action'] == 'verified' and pending:
                expected = dict(value['binding'], native_sha256=ZERO, teardown='pending')
                if (expected != pending['binding'] or value['binding']['native_sha256'] == ZERO
                        or value['correlation'] != pending['correlation']):
                    raise ValueError('network observation mismatch')
                binding = value['binding']
                if (binding['teardown'] == 'pending'
                        or (binding['mode'] == 'active') != (binding['teardown'] == 'not-requested')
                        or (binding['teardown'] == 'workload-stopped' and not binding['stop_authorized'])):
                    raise ValueError('unapproved teardown observation')
                pending = None
            else:
                raise ValueError('network transition invalid')
            records.append(envelope); previous = digest(line)
        if checkpoint != {'sequence': len(records), 'head': previous}:
            raise ValueError('network tail mismatch')
        return records
    except (InvalidSignature, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise runtime.RuntimeFailure('network registry verification failed') from exc


def read(manifest):
    state, custody = paths(manifest)
    path = files.private(state / 'registry.jsonl')
    if path.stat().st_size > 8*1024*1024:
        raise runtime.RuntimeFailure('network registry capacity')
    return verify(path.read_bytes(), files.private(custody / 'signing.pub').read_bytes(),
                  json.loads(files.private(custody / 'checkpoint.json').read_bytes()), manifest['instance'])


def append(manifest, action, binding, correlation):
    """Caller holds owner lock. Partial commit is unverified and blocks reuse."""
    state, custody = paths(manifest); records = read(manifest)
    value = {'schema': 'escape-event-v1', 'sequence': len(records) + 1,
        'previous': digest(canonical(records[-1])) if records else ZERO, 'instance': manifest['instance'],
        'action': action, 'correlation': correlation, 'binding': binding, 'recorded_ns': time.time_ns()}
    key = Ed25519PrivateKey.from_private_bytes(files.private(custody / 'signing.key').read_bytes())
    envelope = {'value': value, 'signature': key.sign(DOMAIN + canonical(value)).hex()}
    line = canonical(envelope) + b'\n'
    checkpoint = {'sequence': len(records) + 1, 'head': digest(canonical(envelope))}
    data = files.private(state / 'registry.jsonl').read_bytes()
    verify(data + line, files.private(custody / 'signing.pub').read_bytes(), checkpoint, manifest['instance'])
    fd = os.open(state / 'registry.jsonl', os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    with os.fdopen(fd, 'ab') as stream:
        stream.write(line); stream.flush(); os.fsync(stream.fileno())
    files.replace_private(custody / 'checkpoint.json', canonical(checkpoint))
    return envelope


def latest(manifest, slot):
    if slot not in SLOTS:
        raise runtime.RuntimeFailure('unsupported network slot')
    records = read(manifest)
    if records and records[-1]['value']['action'] != 'verified':
        raise runtime.RuntimeFailure('unfinished network operation requires reconciliation')
    return next((row['value'] for row in reversed(records) if row['value']['binding']['slot'] == slot), None)
