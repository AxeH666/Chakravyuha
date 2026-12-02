"""Private-pipe roles for the bounded Android file grant qualification."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chakravyuh.adapters.android_file_policy import (
    APPROVAL, OWNER, OWNER_FIELDS, PREFLIGHT, PRE_FIELDS, PROOF, PROOF_FIELDS, POLICY_ID,
    FileBroker, FilePolicyStore, FileReadAuthority, scope_for,
)
from chakravyuh.adapters.android_file_registration import verify_registration
from chakravyuh.adapters.registry import read_current, lifecycle
from chakravyuh.adapters.workload import sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied
from tools.android_camera_setup import write_private

ROLES = ('owner', 'operator', 'broker', 'writer', 'verifier')
SIGNING = {'owner': {'grant': (OWNER, OWNER_FIELDS)},
           'operator': {'approval': (APPROVAL, {'policy', 'request_id', 'expires_ns'})},
           'verifier': {'preflight': (PREFLIGHT, PRE_FIELDS), 'readback': (PROOF, PROOF_FIELDS)}}


def load(path):
    return json.loads(_private(Path(path)).read_bytes())


def initialize(args):
    enrollment = _private(args.enrollment.resolve(), directory=True)
    root = args.fixture.resolve()
    root.mkdir(mode=0o700)
    owner = ed25519.Ed25519PrivateKey.from_private_bytes(_private(enrollment/'owner.key').read_bytes())
    owner_public = owner.public_key()
    binding = load(enrollment/'binding.json')
    registration = read_current(enrollment/'registry.sqlite', owner_public, binding['system_id'], verify=verify_registration)
    material = root/'material'
    material.mkdir(mode=0o700)
    source = _private(enrollment/'file-demo-named', directory=True)
    for role in ('reader', 'iphone', 'policy'):
        destination = material/role
        destination.mkdir(mode=0o700)
        for name in ('key.pem', 'cert.pem'):
            path = source/role/name
            if path.exists():
                write_private(destination/name, _private(path).read_bytes())
    config = dict(line.split('=', 1) for line in _private(source/'demo.properties').read_text().splitlines())
    if config['binding'] != digest(binding):
        raise BrokerDenied('named client material differs from enrolled file')
    role = material/'authorizer'
    role.mkdir(mode=0o700)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ChakraVyuh fixture read authority')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
            .not_valid_after(now+timedelta(days=2))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .sign(key, hashes.SHA256()))
    write_private(role/'key.pem', key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write_private(role/'cert.pem', cert.public_bytes(serialization.Encoding.PEM))
    config['authorizer'] = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    config['policy_revision'] = digest(dict(schema='android-file-channel-bootstrap-v1',
                                           **{k: v for k, v in config.items() if k != 'policy_revision'}))
    write_private(material/'demo.properties', ''.join(f'{k}={v}\n' for k, v in config.items()).encode('ascii'))
    public = {}
    for name in ROLES:
        directory = root/name
        directory.mkdir(mode=0o700)
        signer = owner if name == 'owner' else ed25519.Ed25519PrivateKey.generate()
        write_private(directory/'signing.key', signer.private_bytes_raw())
        public[name] = signer.public_key().public_bytes_raw().hex()
    iphone = x509.load_pem_x509_certificate(_private(material/'iphone/cert.pem').read_bytes())
    scope = scope_for(registration, owner_public, iphone.fingerprint(hashes.SHA256()).hex())
    write_private(root/'scope.json', canonical(scope))
    write_private(root/'public.json', canonical(public))
    write_private(root/'enrollment-path', str(enrollment).encode())
    write_private(root/'binding.json', canonical(binding))
    # Initialization is owner provisioning. Runtime roles load only their own
    # signing key; the read authority receives public writer/broker/operator keys.
    clock = DeadlineEpoch()
    try:
        FilePolicyStore(root/'policy.sqlite', scope=scope,
                        keys={k: ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(v)) for k, v in public.items()},
                        writer_key=ed25519.Ed25519PrivateKey.from_private_bytes(_private(root/'writer/signing.key').read_bytes()),
                        clock=clock, admitted=lambda *_: True, enrollment_guard=lambda: lifecycle(enrollment/'registry.sqlite'))
    finally:
        clock.close()
    print(canonical({'scope_id': digest(scope), 'material': str(material), 'policy': POLICY_ID}).decode())


def context(root):
    root = _private(Path(root).resolve(), directory=True)
    keys = {name: ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
            for name, value in load(root/'public.json').items()}
    if set(keys) != set(ROLES):
        raise BrokerDenied('file authority public roles differ')
    scope = load(root/'scope.json')
    binding = load(root/'binding.json')
    enrollment = _private(Path(_private(root/'enrollment-path').read_text()), directory=True)
    def admitted(expected, _now):
        try:
            current = read_current(enrollment/'registry.sqlite', keys['owner'], binding['system_id'], verify=verify_registration)
            return expected == scope and scope_for(current, keys['owner'], scope['client_sha256']) == scope
        except (OSError, ValueError, BrokerDenied):
            return False
    return root, keys, scope, binding, admitted


def serve(args):
    if not 1 <= args.duration_seconds <= 3600:
        raise BrokerDenied('bounded fixture authority duration required')
    root, keys, scope, binding, admitted = context(args.fixture)
    clock = DeadlineEpoch()
    broker = None
    live_until = time.time_ns()+args.duration_seconds*1_000_000_000
    try:
        if args.role == 'broker':
            key = ed25519.Ed25519PrivateKey.from_private_bytes(_private(root/'broker/signing.key').read_bytes())
            broker = FileBroker(root/'broker.sqlite', scope=scope, keys=keys, key=key, clock=clock, admitted=admitted)
            methods = {'ingest': (broker.ingest, {'envelope'}), 'propose': (broker.propose, {'payload'}),
                       'approve': (broker.approve, {'request_id', 'envelope'}), 'execute': (broker.execute, {'request_id'}),
                       'ticket': (broker.ticket, {'request_id'}), 'get': (broker.get, {'request_id'}),
                       'checkpoint': (broker.journal_checkpoint, set()),
                       'reconcile': (broker.reconcile, {'request_id', 'receipt', 'observation'}),
                       'reconcile_absent': (broker.reconcile_absent, {'request_id', 'absence', 'observation'})}
        elif args.role == 'writer':
            key = ed25519.Ed25519PrivateKey.from_private_bytes(_private(root/'writer/signing.key').read_bytes())
            writer = FilePolicyStore(root/'policy.sqlite', scope=scope, keys=keys, writer_key=key,
                                     clock=clock, admitted=admitted, enrollment_guard=lambda: lifecycle(
                                         Path(_private(root/'enrollment-path').read_text())/'registry.sqlite'))
            methods = {'apply': (writer.apply, {'envelope'}), 'observe': (lambda: writer.observe(writer.path), set()),
                       'receipt': (writer.receipt, {'request_id'}), 'absence': (writer.absence, {'envelope'})}
        else:
            key = serialization.load_pem_private_key(_private(root/'material/policy/key.pem').read_bytes(), None)
            cert = x509.load_pem_x509_certificate(_private(root/'material/reader/cert.pem').read_bytes())
            issuer = FileReadAuthority(path=root/'policy.sqlite', scope=scope, keys=keys, key=key, clock=clock,
                                      binding_id=digest(binding), laptop_sha256=cert.fingerprint(hashes.SHA256()).hex(),
                                      admitted=admitted, live_until_ns=live_until)
            methods = {'respond': (issuer.respond, {'frame', 'channel'})}
        print(canonical(dict(role=args.role, epoch=clock.challenge(), scope_id=digest(scope), policy=POLICY_ID)).decode(), flush=True)
        while raw := sys.stdin.buffer.readline(16385):
            try:
                clock.check(clock.nonce, live_until)
                if len(raw) > 16384:
                    raise BrokerDenied('oversized file role command')
                message = json.loads(raw)
                method, fields = methods[message['method']]
                values = message['arguments']
                if set(message) != {'method', 'arguments'} or not isinstance(values, dict) or set(values) != fields:
                    raise BrokerDenied('finite file role command required')
                result = method(**values)
                print(canonical({'result': result}).decode(), flush=True)
            except (OSError, ValueError, TypeError, KeyError, BrokerDenied):
                print(canonical({'error': 'refused_or_unverified'}).decode(), flush=True)
            if len(raw) > 16384:
                break
    finally:
        if broker is not None:
            broker.db.close()
        clock.close()


def sign_role(args):
    root, keys, _scope, _binding, _admitted = context(args.fixture)
    domain, fields = SIGNING[args.role][args.event]
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise BrokerDenied('oversized file signing input')
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != fields:
        raise BrokerDenied('finite file signing input required')
    if 'scope_id' in value and value['scope_id'] != digest(_scope):
        raise BrokerDenied('signing input outside enrolled file')
    if 'policy' in value and value['policy'] != POLICY_ID:
        raise BrokerDenied('signing input outside file policy')
    key = ed25519.Ed25519PrivateKey.from_private_bytes(_private(root/args.role/'signing.key').read_bytes())
    if key.public_key().public_bytes_raw() != keys[args.role].public_bytes_raw():
        raise BrokerDenied('file signing identity differs')
    print(canonical(sign(value, key, domain)).decode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    prepare = sub.add_parser('prepare')
    prepare.add_argument('--fixture', type=Path, required=True)
    prepare.add_argument('--enrollment', type=Path, required=True)
    prepare.set_defaults(run=initialize)
    role = sub.add_parser('serve')
    role.add_argument('--fixture', type=Path, required=True)
    role.add_argument('--role', choices=('broker', 'writer', 'issuer'), required=True)
    role.add_argument('--duration-seconds', type=int, default=300)
    role.set_defaults(run=serve)
    signer = sub.add_parser('sign')
    signer.add_argument('--fixture', type=Path, required=True)
    signer.add_argument('--role', choices=tuple(SIGNING), required=True)
    signer.add_argument('--event', choices=('grant', 'approval', 'preflight', 'readback'), required=True)
    signer.set_defaults(run=sign_role)
    args = parser.parse_args()
    args.run(args)


if __name__ == '__main__':
    main()
