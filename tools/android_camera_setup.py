"""Create a disposable Android camera fixture and sign an exact enrollment approval."""

import argparse
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import http.client
from ipaddress import IPv4Address
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from chakravyuh.adapters.android_admission import (
    APPROVAL, CameraAdmission, check_binding, key_bytes, MAX_IMAGE, SECONDS, UPLOAD,
)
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


def retire(args):
    fixture = _private(args.fixture, directory=True)
    binding = _decode(_private(fixture / 'binding.json').read_bytes())
    control = _decode(_private(fixture / 'control.json').read_bytes())
    owner = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(
        _private(fixture / 'owner.pub').read_text(encoding='ascii').strip(),
    ))
    admission = CameraAdmission(_private(fixture / 'admission.db'), binding, owner, None, control=control)
    try:
        admission.retire()
    finally:
        admission.clock.close()
    print('Fixture permanently retired. Pending admissions and upload grants are disabled.')


def write_control_marker(args):
    fixture = _private(args.fixture, directory=True)
    control_dir = _private(fixture / 'control', directory=True)
    scope = _decode(_private(fixture / 'control.json').read_bytes())
    token = _private(control_dir / 'token').read_text(encoding='ascii').strip()
    key = serialization.load_pem_private_key(_private(control_dir / 'upload.key').read_bytes(), password=None)
    with _private(args.synthetic_marker).open('rb') as file:
        marker = file.read(MAX_IMAGE + 1)
    if not 4 <= len(marker) <= MAX_IMAGE or not marker.startswith(b'\xff\xd8') or not marker.endswith(b'\xff\xd9'):
        raise ValueError('bounded synthetic JPEG marker required')
    tls = ssl.create_default_context(cafile=str(_private(fixture / 'tls.pem')))

    def post(route, body):
        connection = http.client.HTTPSConnection(str(args.address), args.port, timeout=5, context=tls)
        try:
            connection.request('POST', '/android/v1/' + route, canonical(body), {'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(4097)
            if response.status != 200 or len(raw) > 4096:
                raise ValueError('positive control request refused')
            return _decode(raw)
        finally:
            connection.close()

    challenge = post('upload-challenge', {'token': token})
    scoped_request = {'nonce': challenge['nonce'], 'binding_sha256': challenge['binding_sha256'],
                      'collection': scope['collection'], 'image_sha256': sha256(marker).hexdigest()}
    signature = key.sign(UPLOAD + canonical(scoped_request), ec.ECDSA(hashes.SHA256()))
    receipt = post('upload', {'token': token, 'nonce': scoped_request['nonce'],
                             'collection': scope['collection'], 'image': marker.hex(),
                             'signature': signature.hex()})
    if receipt != {'image_id': scoped_request['nonce'], 'image_sha256': scoped_request['image_sha256']}:
        raise ValueError('positive control receipt differs')
    print(canonical(receipt).decode('ascii'))


def readback(args):
    fixture = _private(args.fixture, directory=True)
    if args.request is not None and not identifier(args.request, 64):
        raise ValueError('invalid test request ID')
    address = _private(fixture / 'admission.db').absolute().as_uri() + '?mode=ro'
    connection = sqlite3.connect(address, uri=True)
    try:
        db_read = connection.execute('SELECT id,collection,digest,body FROM images ORDER BY id')
        images = []
        for image_id, collection, stored, body in db_read:
            observed = sha256(body).hexdigest()
            if stored != observed:
                raise ValueError('stored image digest differs')
            if args.request is None or image_id == args.request:
                images.append({'image_id': image_id, 'collection': collection, 'image_sha256': observed})
        print(canonical({'count': len(images), 'images': images}).decode('ascii'))
    finally:
        connection.close()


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
    retire_parser = sub.add_parser('retire')
    retire_parser.add_argument('--fixture', required=True, type=Path)
    retire_parser.set_defaults(run=retire)
    control = sub.add_parser('control')
    control.add_argument('--fixture', required=True, type=Path)
    control.add_argument('--address', required=True, type=IPv4Address)
    control.add_argument('--port', default=9443, type=int)
    control.add_argument('--synthetic-marker', required=True, type=Path)
    control.set_defaults(run=write_control_marker)
    verify = sub.add_parser('readback')
    verify.add_argument('--fixture', required=True, type=Path)
    verify.add_argument('--request')
    verify.set_defaults(run=readback)
    args = parser.parse_args()
    args.run(args)


if __name__ == '__main__':
    main()
