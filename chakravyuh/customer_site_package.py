"""Build and verify the offline customer-site setup input package."""

import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import authentic, canonical, signed
from chakravyuh.release_manifest import source_binding
from chakravyuh.router import RouterFailure


DOMAIN = b'CHAKRAVYUH-LOCAL-CUSTOMER-SITE-PACKAGE-v1\0'
SCHEMA = 'customer-site-package-v1'
MANIFEST = 'site-manifest.json'
INPUTS = ('THIRD_PARTY_NOTICES.md', 'docs/backup-recovery.md', 'docs/customer-site-package.md',
          'docs/linux-validation.md', 'docs/operator-api.md', 'pyproject.toml', 'uv.lock')
TRUST_ROLES = {'customer_owner', 'independent_vault', 'evidence_custody', 'native_verifier'}
MAX_INPUT = 1024 * 1024
MAX_MANIFEST = 16384
MAX_PACKAGE = len(INPUTS) * MAX_INPUT + MAX_MANIFEST + 8192
PROFILE = 'customer-controlled-standard-linux'
PRODUCT_ACCEPTANCE = 'INCOMPLETE'


def validate_site(site, release_key):
    if (type(site) is not dict or set(site) != {'site_id', 'operator_port', 'trust_pins'}
            or not isinstance(site['site_id'], str) or not re.fullmatch('[a-f0-9]{32}', site['site_id'])
            or type(site['operator_port']) is not int or not 1024 <= site['operator_port'] <= 65535):
        raise ValueError('bounded site identity and nonprivileged loopback port required')
    pins = site['trust_pins']
    if (type(pins) is not dict or set(pins) != TRUST_ROLES
            or any(not isinstance(pin, str) or not re.fullmatch('[a-f0-9]{64}', pin) for pin in pins.values())
            or len(set(pins.values())) != len(TRUST_ROLES)
            or sha256(release_key.public_bytes_raw()).hexdigest() in pins.values()):
        raise ValueError('distinct customer trust fingerprints required')


def validate_source(source, expected_commit):
    if (type(source) is not dict or set(source) != {'commit', 'tree'}
            or any(not isinstance(item, str) or not re.fullmatch('[a-f0-9]{40}', item)
                   for item in source.values())
            or source['commit'] != expected_commit):
        raise ValueError('exact independently selected package revision required')


def git_input(root, commit, name):
    ref = f'{commit}:{name}'
    size = int(subprocess.check_output(['git', 'cat-file', '-s', ref], cwd=root, timeout=10))
    if not 0 < size <= MAX_INPUT:
        raise ValueError('package input exceeds its size bound')
    data = subprocess.check_output(['git', 'cat-file', 'blob', ref], cwd=root, timeout=10)
    if len(data) != size:
        raise ValueError('package input size changed')
    return data


def file_record(data):
    return {'bytes': len(data), 'sha256': sha256(data).hexdigest()}


def build(root, site, signer, output):
    validate_site(site, signer.public_key())
    binding = source_binding(root)
    if binding['dirty']:
        raise ValueError('clean source checkout required')
    source = {name: binding[name] for name in ('commit', 'tree')}
    validate_source(source, binding['commit'])
    inputs = {name: git_input(root, binding['commit'], name) for name in INPUTS}
    manifest = {'schema': SCHEMA, 'profile': PROFILE, 'use': 'LOCAL_DEVELOPMENT',
                'activation': 'WITHHELD', 'product_acceptance': PRODUCT_ACCEPTANCE,
                'source': source, 'site': site,
                'inputs': {name: file_record(data) for name, data in inputs.items()}}
    data = encode_package(inputs, signed(manifest, signer, domain=DOMAIN))
    if len(data) > MAX_PACKAGE:
        raise ValueError('package size limit')
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return manifest


def encode_package(inputs, envelope):
    stream = io.BytesIO()
    with ZipFile(stream, mode='w') as archive:
        for name, data in (*inputs.items(), (MANIFEST, canonical(envelope))):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, data)
    return stream.getvalue()


def verify(package_path, trusted_key, expected_commit):
    descriptor = os.open(package_path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_PACKAGE:
            raise ValueError('bounded regular site package required')
        data = stream.read(MAX_PACKAGE + 1)
    if len(data) != info.st_size:
        raise ValueError('package bytes changed or exceeded the size bound')
    with ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        if (len(members) != len(INPUTS) + 1 or {item.filename for item in members} != {*INPUTS, MANIFEST}
                or any(item.compress_type != ZIP_STORED or item.flag_bits & 1
                       or not 0 < item.file_size <= (MAX_MANIFEST if item.filename == MANIFEST else MAX_INPUT)
                       or item.file_size != item.compress_size for item in members)):
            raise ValueError('package file inventory differs')
        envelope = _decode(archive.read(MANIFEST))
        manifest = authentic(envelope, trusted_key, domain=DOMAIN)
        if (set(manifest) != {'schema', 'profile', 'use', 'activation', 'product_acceptance', 'source', 'site', 'inputs'}
                or (manifest['schema'], manifest['profile'], manifest['use'], manifest['activation'],
                    manifest['product_acceptance']) != (SCHEMA, PROFILE, 'LOCAL_DEVELOPMENT',
                                                         'WITHHELD', PRODUCT_ACCEPTANCE)):
            raise ValueError('unsupported local packaging profile')
        validate_source(manifest['source'], expected_commit)
        validate_site(manifest['site'], trusted_key)
        inputs = {name: archive.read(name) for name in INPUTS}
        if manifest['inputs'] != {name: file_record(content) for name, content in inputs.items()}:
            raise ValueError('signed setup input differs')
    if data != encode_package(inputs, envelope):
        raise ValueError('package wrapping differs from the signed input inventory')
    return {'integrity': 'PASS', 'package_sha256': sha256(data).hexdigest(), 'manifest': manifest}


def read_key(path):
    with path.open('rb') as stream:
        return stream.read(33)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    builder = commands.add_parser('build')
    builder.add_argument('--site', type=Path, required=True)
    builder.add_argument('--signing-key', type=Path, required=True)
    builder.add_argument('--output', type=Path, required=True)
    checker = commands.add_parser('verify')
    checker.add_argument('--package', type=Path, required=True)
    checker.add_argument('--trusted-key', type=Path, required=True)
    checker.add_argument('--expected-source', required=True)
    args = parser.parse_args()
    try:
        if args.command == 'build':
            with args.site.open('rb') as configuration:
                data = configuration.read(MAX_MANIFEST + 1)
            if len(data) > MAX_MANIFEST:
                raise ValueError('site configuration exceeds its size bound')
            site = _decode(data)
            signer = Ed25519PrivateKey.from_private_bytes(read_key(_private(args.signing_key)))
            root = Path(__file__).resolve().parents[1]
            result = build(root, site, signer, args.output)
        else:
            trusted_key = Ed25519PublicKey.from_public_bytes(read_key(args.trusted_key))
            result = verify(args.package, trusted_key, args.expected_source)
    except (OSError, ValueError, TypeError, KeyError, BadZipFile, RouterFailure, RecursionError, subprocess.SubprocessError):
        parser.exit(1, 'Site package check failed. Activation remains withheld.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
