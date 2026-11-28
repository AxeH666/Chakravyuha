"""Create a disposable Android camera fixture and sign an exact enrollment approval."""

import argparse
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import IPv4Address
import os
from pathlib import Path
import secrets
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from chakravyuh.adapters.android_admission import APPROVAL, check_binding, key_bytes, SECONDS
from chakravyuh.adapters.workload import sign
from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import identifier


def write_private(path, content):
    with open(path, 'xb', opener=private_create) as file:
        file.write(content)


def private_create(path, flags):
    return os.open(path, flags, 0o600)


def initialize(args):
    binding = {
        'system_id': secrets.token_hex(16), 'revision': 1, 'profile_id': args.profile,
        'package': args.package, 'signer_sha256': args.signer, 'collection': secrets.token_hex(16),
        'minimum_app_version': args.minimum_app_version,
    }
    check_binding(binding)
    args.fixture.mkdir(mode=0o700)
    owner_dir = args.fixture / 'owner'
    owner_dir.mkdir(mode=0o700)
    (args.fixture / 'approvals').mkdir(mode=0o700)
    owner = ed25519.Ed25519PrivateKey.generate()
    write_private(owner_dir / 'approval.key', owner.private_bytes_raw())
    write_private(args.fixture / 'owner.pub', owner.public_key().public_bytes_raw().hex().encode('ascii'))
    write_private(args.fixture / 'binding.json', canonical(binding))

    control_dir = args.fixture / 'control'
    control_dir.mkdir(mode=0o700)
    control_key = ec.generate_private_key(ec.SECP256R1())
    control_token = secrets.token_hex(32)
    write_private(control_dir / 'upload.key', control_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    write_private(control_dir / 'token', control_token.encode('ascii'))
    write_private(args.fixture / 'control.json', canonical({
        'collection': secrets.token_hex(16), 'token_sha256': sha256(control_token.encode('ascii')).hexdigest(),
        'public_key': key_bytes(control_key.public_key()).hex(),
    }))

    tls_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'CHAKRAVYUH Android lab')])
    tls_cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(args.address)]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(tls_key, hashes.SHA256()))
    write_private(args.fixture / 'tls.pem', tls_cert.public_bytes(serialization.Encoding.PEM))
    write_private(args.fixture / 'tls.key', tls_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    print('Local fixture created. The phone must trust this exact lab certificate.')
    print('Certificate SHA-256:', tls_cert.fingerprint(hashes.SHA256()).hex())


def approve(args):
    if not identifier(args.nonce, 64) or not identifier(args.key_sha256, 64):
        raise ValueError('exact challenge and observed work-profile key fingerprint required')
    if not time.time_ns() < args.expires_ns <= time.time_ns() + 120 * SECONDS:
        raise ValueError('approval requires a still-live lab challenge')
    fixture = _private(args.fixture, directory=True)
    binding = _decode(_private(fixture / 'binding.json').read_bytes())
    check_binding(binding)
    owner_dir = _private(fixture / 'owner', directory=True)
    owner = ed25519.Ed25519PrivateKey.from_private_bytes(_private(owner_dir / 'approval.key').read_bytes())
    approval = sign({'binding_sha256': digest(binding), 'nonce': args.nonce, 'key_sha256': args.key_sha256,
                     'expires_ns': args.expires_ns}, owner, APPROVAL)
    directory = _private(fixture / 'approvals', directory=True)
    write_private(directory / f'{args.nonce}.json', canonical(approval))
    print('Exact work-profile enrollment approval saved.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    init = sub.add_parser('init')
    init.add_argument('--fixture', required=True, type=Path)
    init.add_argument('--profile', required=True)
    init.add_argument('--address', required=True, type=IPv4Address)
    init.add_argument('--package', required=True)
    init.add_argument('--signer', required=True)
    init.add_argument('--minimum-app-version', default=1, type=int)
    init.set_defaults(run=initialize)
    approval = sub.add_parser('approve')
    approval.add_argument('--fixture', required=True, type=Path)
    approval.add_argument('--nonce', required=True)
    approval.add_argument('--key-sha256', required=True)
    approval.add_argument('--expires-ns', required=True, type=int)
    approval.set_defaults(run=approve)
    args = parser.parse_args()
    args.run(args)


if __name__ == '__main__':
    main()
