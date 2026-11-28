"""Owner-local command and evidence exchange for the Android package broker."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters.android_admission import admission_identity, check_binding, key_bytes
from chakravyuh.adapters.android_package import (
    APPROVAL, GRANT, GRANT_FIELDS, PackageBroker, PREFLIGHT, PRE_FIELDS, PROOF_FIELDS, READBACK, RESTORE,
)
from chakravyuh.adapters.workload import sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import canonical, digest
from tools.android_camera_setup import write_private


ROLE_DOMAINS = {
    'owner': {'grant': (GRANT, GRANT_FIELDS)},
    'operator': {'approval': (APPROVAL, {'request_id', 'policy', 'expires_ns'})},
    'verifier': {'preflight': (PREFLIGHT, PRE_FIELDS), 'readback': (READBACK, PROOF_FIELDS)},
}
ROLES = ('owner', 'operator', 'broker', 'verifier')


def camera_authority(camera):
    path = _private(camera / 'admission.db').as_uri() + '?mode=ro'
    connection = sqlite3.connect(path, uri=True)
    try:
        row = connection.execute(
            'SELECT binding.identity,enrollment.key,enrollment.expires,lifecycle.retired '
            'FROM binding JOIN enrollment USING(slot) JOIN lifecycle USING(slot) WHERE slot=1',
        ).fetchone()
        if row is None:
            raise ValueError('Android camera enrollment missing')
        stored, encoded_key, expires, retired = row
        return {'authority': stored, 'key_sha256': sha256(encoded_key).hexdigest(),
                'expires_ns': expires, 'retired': bool(retired)}
    finally:
        connection.close()


def camera_pin_matches(camera, pin, binding_id, now, action):
    try:
        if digest(_decode(_private(camera / 'binding.json').read_bytes())) != binding_id:
            return False
        observed = camera_authority(camera)
        return (not observed['retired'] and observed['authority'] == pin['authority']
                and observed['key_sha256'] == pin['key_sha256']
                and (action == RESTORE or now < observed['expires_ns']))
    except (OSError, ValueError, KeyError, sqlite3.Error):
        return False


def initialize(args):
    camera = _private(args.camera_fixture.absolute(), directory=True)
    source = _private(camera / 'binding.json')
    binding = _decode(source.read_bytes())
    check_binding(binding)
    camera_owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(
        _private(camera / 'owner.pub').read_text(encoding='ascii').strip(),
    ))
    control = _decode(_private(camera / 'control.json').read_bytes())
    expected = admission_identity(digest(binding), camera_owner, control)
    pin = camera_authority(camera)
    if pin['authority'] != expected or pin['retired']:
        raise ValueError('active exact camera enrollment required')
    args.fixture.mkdir(mode=0o700)
    write_private(args.fixture / 'binding.json', canonical(binding))
    write_private(args.fixture / 'camera-fixture', str(camera).encode())
    write_private(args.fixture / 'camera-authority.json',
                  canonical({'authority': pin['authority'], 'key_sha256': pin['key_sha256']}))
    public = {}
    for role in ROLES:
        directory = args.fixture / role
        directory.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        write_private(directory / 'signing.key', key.private_bytes_raw())
        public[role] = key.public_key().public_bytes_raw().hex()
    write_private(args.fixture / 'public.json', canonical(public))
    print(canonical({'broker': public['broker'], 'binding_sha256': digest(binding),
                     'profile_id': binding['profile_id'], 'revision': binding['revision'],
                     'signer_sha256': binding['signer_sha256']}).decode())


def sign_role(args):
    domain, fields = ROLE_DOMAINS[args.role][args.event]
    text = sys.stdin.buffer.read(2049)
    value = _decode(text)
    if len(text) > 2048 or not isinstance(value, dict) or set(value) != fields:
        raise ValueError('finite Android approval or observation required')
    role_dir = _private(_private(args.fixture, directory=True) / args.role, directory=True)
    key = Ed25519PrivateKey.from_private_bytes(_private(role_dir / 'signing.key').read_bytes())
    print(canonical(sign(value, key, domain)).decode())


def serve(args):
    fixture = _private(args.fixture.absolute(), directory=True)
    public = _decode(_private(fixture / 'public.json').read_bytes())
    if set(public) != set(ROLES):
        raise ValueError('invalid Android broker role keys')
    keys = {name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(value)) for name, value in public.items()}
    writer = serialization.load_der_public_key(bytes.fromhex(args.writer_key))
    key_bytes(writer)
    keys['writer'] = writer
    directory = _private(fixture / 'broker', directory=True)
    private = Ed25519PrivateKey.from_private_bytes(_private(directory / 'signing.key').read_bytes())
    binding = _decode(_private(fixture / 'binding.json').read_bytes())
    camera = _private(Path(_private(fixture / 'camera-fixture').read_text()), directory=True)
    pin = _decode(_private(fixture / 'camera-authority.json').read_bytes())
    clock = DeadlineEpoch()
    with open_broker(directory, binding, private, keys, clock, camera, pin) as broker:
        print(canonical({'broker_epoch': clock.challenge(), 'policy': broker.policy_id,
                         'binding_sha256': broker.binding_id}).decode(), flush=True)
        methods = {
            'ingest': (broker.ingest, {'envelope'}), 'propose': (broker.propose, {'payload'}),
            'approve': (broker.approve, {'request_id', 'envelope'}),
            'execute': (broker.execute, {'request_id'}), 'ticket': (broker.ticket, {'request_id'}),
            'reconcile': (broker.reconcile, {'request_id', 'receipt', 'observation'}),
            'get': (broker.get, {'request_id'}), 'checkpoint': (broker.journal_checkpoint, set()),
        }
        while raw := sys.stdin.buffer.readline(8193):
            try:
                if len(raw) > 8192:
                    raise ValueError('oversized Android broker command')
                message = _decode(raw)
                operation, fields = methods[message['method']]
                args = message['arguments']
                if set(message) != {'method', 'arguments'} or not isinstance(args, dict) or set(args) != fields:
                    raise ValueError('finite Android broker command required')
                result = operation(**args)
            except (ValueError, KeyError, TypeError, OSError):
                result = {'state': 'refused_or_unverified'}
            print(canonical(result).decode(), flush=True)
            if len(raw) > 8192:
                break


@contextmanager
def open_broker(directory, binding, private, keys, clock, camera, pin):
    def admitted(binding_id, now, action):
        return camera_pin_matches(camera, pin, binding_id, now, action)

    broker = PackageBroker(directory / 'broker.db', binding=binding, key=private, keys=keys, clock=clock,
                           admitted=admitted)
    try:
        yield broker
    finally:
        broker.db.close()
        clock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init')
    init.add_argument('--fixture', type=Path, required=True)
    init.add_argument('--camera-fixture', type=Path, required=True)
    init.set_defaults(run=initialize)
    process = sub.add_parser('serve')
    process.add_argument('--fixture', type=Path, required=True)
    process.add_argument('--writer-key', required=True)
    process.set_defaults(run=serve)
    sign_parser = sub.add_parser('sign')
    sign_parser.add_argument('--fixture', type=Path, required=True)
    sign_parser.add_argument('--role', choices=tuple(ROLE_DOMAINS), required=True)
    sign_parser.add_argument('--event', choices=('grant', 'approval', 'preflight', 'readback'), required=True)
    sign_parser.set_defaults(run=sign_role)
    args = parser.parse_args()
    args.run(args)


if __name__ == '__main__':
    main()
