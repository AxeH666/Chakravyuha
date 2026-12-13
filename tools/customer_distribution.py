#!/usr/bin/env python3
"""Build and install the signed local customer-console distribution."""

import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo


DOMAIN = b'CHAKRAVYUH-CUSTOMER-DISTRIBUTION-v2\0'
SCHEMA = 'customer-distribution-v2'
PROFILE = 'LOCAL_HISTORICAL_CONSOLE'
MANIFEST = 'distribution.json'
MAX_BUNDLE = 8 * 1024 * 1024
MAX_INPUT = 1024 * 1024
MAX_MANIFEST = 32768
UV_VERSION = '0.10.9'
ED25519_SPKI = bytes.fromhex('302a300506032b6570032100')
MODULES = (
    '__init__.py', 'adapters/__init__.py', 'adapters/android_admission.py',
    'adapters/android_file_cohort.py', 'adapters/android_file_evidence.py',
    'adapters/android_file_policy.py', 'adapters/android_file_registration.py',
    'adapters/android_file_report.py', 'adapters/docker.py', 'adapters/registry.py',
    'adapters/report.py', 'adapters/workload.py', 'agent_authority.py', 'agent_authority_runtime.py',
    'agent_inventory.py', 'agent_recovery.py', 'agent_report.py', 'agent_response.py',
    'artifact_store.py', 'authority_clock.py', 'authorization.py', 'authorization_lab.py',
    'backup_store.py', 'business.py', 'customer_administration.py', 'customer_console.py', 'customer_site_package.py',
    'dashboard.py', 'decision_log.py', 'demo_proof.py', 'demo_relations.py', 'demo_worker.py',
    'drona.py', 'evidence.py', 'evidence_lab.py', 'feed_health.py', 'incident_report.py',
    'inventory.py', 'ontology.py', 'operator_api.py', 'release_manifest.py', 'response_broker.py',
    'router.py', 'router_lab.py', 'runtime.py', 'session_lab.py', 'sessions.py', 'transport_budget.py',
    'trap_lab.py', 'trap_registry.py', 'treasury.py', 'world_lab.py',
)
CONSOLE_INPUTS = tuple('chakravyuh/' + path for path in MODULES) + (
    'THIRD_PARTY_NOTICES.md', 'docs/customer-site-package.md', 'docs/qualification-infrastructure.md',
    'docs/operator-api.md', 'docs/backup-recovery.md', 'docs/linux-validation.md',
    'docs/customer-distribution.md', 'pyproject.toml', 'uv.lock', 'runtime/transport.py',
    'runtime/world_server.py', 'tools/customer_distribution.py',
)
ENROLLMENT_INPUTS = ('tools/customer_twenty_enrollment.py', 'docs/evidence/adapter-d1-twenty-baseline.json')
INPUTS = CONSOLE_INPUTS + ENROLLMENT_INPUTS
CONSOLE_ENTRYPOINT = b'''#!/bin/sh
set -eu
prefix=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
exec "$prefix/.venv/bin/python" -IB -c '
import runpy
import sys
root = sys.argv.pop(1)
sys.path.insert(0, root)
runpy.run_module("chakravyuh.customer_console", run_name="__main__")
' "$prefix" "$@"
'''

ADMIN_ENTRYPOINT = CONSOLE_ENTRYPOINT.replace(b'chakravyuh.customer_console', b'chakravyuh.customer_administration')
EXECUTABLES = {'bin/chakra-console': CONSOLE_ENTRYPOINT, 'bin/chakra-console-admin': ADMIN_ENTRYPOINT}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def fingerprint(content):
    return sha256(content).hexdigest()


def file_record(data):
    return {'bytes': len(data), 'sha256': fingerprint(data)}


def read_regular(path, maximum, *, private=False):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= maximum
                or (private and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
            raise ValueError('invalid distribution input file')
        data = stream.read(maximum + 1)
    if len(data) != info.st_size:
        raise ValueError('distribution input changed size')
    return data


def encode(files, envelope):
    stream = io.BytesIO()
    with ZipFile(stream, 'w') as bundle:
        for name, data in (*files.items(), (MANIFEST, canonical(envelope))):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            bundle.writestr(entry, data)
    return stream.getvalue()


def write(path, data, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def build(root, signer_path, output):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from chakravyuh.release_manifest import source_binding, _git_environment

    signer = Ed25519PrivateKey.from_private_bytes(read_regular(signer_path, 32, private=True))
    binding = source_binding(root)
    if binding['dirty']:
        raise ValueError('clean source checkout required')
    environment = _git_environment()
    commit = binding['commit']
    tree = subprocess.check_output(['git', 'rev-parse', f'{commit}^{{tree}}'],
                                   cwd=root, env=environment, timeout=10, text=True).strip()
    source = {'commit': commit, 'tree': tree}
    if tree != binding['tree']:
        raise ValueError('source changed while reading its binding')
    files = {}
    for name in INPUTS:
        ref = f"{source['commit']}:{name}"
        size = int(subprocess.check_output(['git', 'cat-file', '-s', ref], cwd=root, env=environment, timeout=10))
        if not 0 <= size <= MAX_INPUT:
            raise ValueError('source input exceeds size bound')
        data = subprocess.check_output(['git', 'cat-file', 'blob', ref], cwd=root, env=environment, timeout=10)
        if len(data) != size:
            raise ValueError('source input changed size')
        files[name] = data
    files.update(EXECUTABLES)
    manifest = {'schema': SCHEMA, 'profile': PROFILE, 'source': source, 'activation': 'WITHHELD',
                'python': 'CPython 3.12', 'uv': UV_VERSION, 'product_acceptance': 'INCOMPLETE',
                'files': {name: file_record(data) for name, data in files.items()}}
    signature = signer.sign(DOMAIN + canonical(manifest)).hex()
    package = encode(files, {'value': manifest, 'signature': signature})
    if len(package) > MAX_BUNDLE:
        raise ValueError('distribution exceeds size limit')
    write(output, package)
    return {'source': source, 'sha256': fingerprint(package), 'bytes': len(package), 'files': len(files)}


def authenticate(envelope, public_key):
    if (type(envelope) is not dict or set(envelope) != {'value', 'signature'}
            or type(envelope['value']) is not dict
            or not isinstance(envelope['signature'], str) or not re.fullmatch('[a-f0-9]{128}', envelope['signature'])
            or len(public_key) != 32):
        raise ValueError('invalid distribution signature material')
    openssl = shutil.which('openssl')
    if openssl is None:
        raise ValueError('OpenSSL with Ed25519 support is required')
    with TemporaryDirectory(prefix='chakra-verify-') as temp:
        temp = Path(temp)
        write(temp/'trust.der', ED25519_SPKI + public_key)
        write(temp/'manifest', DOMAIN + canonical(envelope['value']))
        write(temp/'signature', bytes.fromhex(envelope['signature']))
        result = subprocess.run([openssl, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER',
            '-inkey', str(temp/'trust.der'), '-rawin', '-in', str(temp/'manifest'),
            '-sigfile', str(temp/'signature')], capture_output=True, timeout=10)
        if result.returncode != 0:
            raise ValueError('distribution signature refused')
    return envelope['value']


def verify(package_path, trust_path, expected):
    return verify_payload(package_path, read_regular(trust_path, 32), expected)


def verify_payload(package_path, public_key, expected):
    raw = read_regular(package_path, MAX_BUNDLE)
    with ZipFile(io.BytesIO(raw)) as bundle:
        members = bundle.infolist()
        # The original signed console has its own exact inventory and can still be replayed.
        inputs = INPUTS if ENROLLMENT_INPUTS[0] in bundle.namelist() else CONSOLE_INPUTS
        required = (*inputs, *EXECUTABLES)
        if (len(members) != len(required) + 1 or {entry.filename for entry in members} != {*required, MANIFEST}
                or any(entry.compress_type != ZIP_STORED or entry.flag_bits & 1
                       or entry.file_size != entry.compress_size
                       or entry.file_size > (MAX_MANIFEST if entry.filename == MANIFEST else MAX_INPUT)
                       for entry in members)):
            raise ValueError('invalid distribution member inventory')
        envelope = json.loads(bundle.read(MANIFEST))
        manifest = authenticate(envelope, public_key)
        source = manifest['source']
        if (type(source) is not dict or set(source) != {'commit', 'tree'}
                or any(not isinstance(value, str) or not re.fullmatch('[a-f0-9]{40}', value)
                       for value in source.values()) or source['commit'] != expected):
            raise ValueError('distribution differs from independently selected source')
        files = {name: bundle.read(name) for name in required}
    expected_manifest = {'schema': SCHEMA, 'profile': PROFILE, 'source': source, 'activation': 'WITHHELD',
        'python': 'CPython 3.12', 'uv': UV_VERSION, 'product_acceptance': 'INCOMPLETE',
        'files': {name: file_record(body) for name, body in files.items()}}
    if (manifest != expected_manifest or any(files[name] != body for name, body in EXECUTABLES.items())
            or raw != encode(files, envelope)):
        raise ValueError('distribution differs from signed executable inventory')
    return manifest, files, fingerprint(raw)


def install_receipt(manifest, digest):
    return {'integrity': 'PASS', 'profile': manifest['profile'], 'artifact_sha256': digest,
            'source': manifest['source'], 'activation': manifest['activation'],
            'product_acceptance': manifest['product_acceptance']}


def verify_installed(package_path, public_key, expected, prefix):
    """Check the receipt and installed payload from an independently trusted bootstrap."""
    manifest, files, digest = verify_payload(package_path, public_key, expected)
    receipt = install_receipt(manifest, digest)
    check_installed_files(prefix, files, receipt)
    return receipt


def check_installed_files(prefix, files, receipt):
    prefix = prefix.absolute()
    private_directory(prefix)
    for name, expected_bytes in (*files.items(), ('install-receipt.json', canonical(receipt))):
        target = prefix / name
        for parent in target.parents:
            if parent == prefix:
                break
            private_directory(parent)
        if read_regular(target, max(1, len(expected_bytes)), private=True) != expected_bytes:
            raise ValueError('installed file differs from verified payload')
        if stat.S_IMODE(target.lstat().st_mode) != (0o700 if name in EXECUTABLES else 0o600):
            raise ValueError('installed file mode differs')


def private_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or path.resolve(strict=True) != path):
        raise ValueError('canonical private directory required')


def pinned_uv():
    if sys.platform != 'linux' or sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12):
        raise ValueError('the local installation profile requires Linux and CPython 3.12')
    uv = shutil.which('uv')
    if uv is None or subprocess.check_output([uv, '--version'], timeout=5).decode().split()[:2] != ['uv', UV_VERSION]:
        raise ValueError('pinned uv is required')
    return uv


def sync_dependencies(prefix, cache, uv):
    environment = {'PATH': os.environ['PATH'], 'HOME': str(Path.home()),
                   'UV_PROJECT_ENVIRONMENT': str(prefix / '.venv')}
    subprocess.run([uv, '--no-config', '--offline', '--cache-dir', str(cache), 'sync', '--frozen',
                    '--no-dev', '--no-install-project', '--no-build', '--link-mode', 'copy',
                    '--no-python-downloads', '--python', sys.executable],
                   cwd=prefix, env=environment, capture_output=True, timeout=120, check=True)
    return environment


def install(package_path, trust_path, expected, prefix, cache):
    manifest, files, digest = verify(package_path, trust_path, expected)
    uv = pinned_uv()
    prefix = prefix.absolute()
    if (prefix.parent.resolve(strict=True) != prefix.parent or prefix.parent.stat().st_uid != os.getuid()
            or prefix.parent.stat().st_mode & 0o022):
        raise ValueError('installation requires an owned, non-writable-by-others parent')
    cache = cache.resolve(strict=True)
    if not cache.is_dir():
        raise ValueError('offline dependency cache is required')
    prefix.mkdir(mode=0o700)
    try:
        for name, content in files.items():
            path = prefix / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            write(path, content, 0o700 if name in EXECUTABLES else 0o600)
        environment = sync_dependencies(prefix, cache, uv)
        (prefix / '.local').mkdir(mode=0o700)
        # Check the actual installed interpreter and import closure before recording success.
        for executable in EXECUTABLES:
            subprocess.run([str(prefix / executable), '--help'], cwd=prefix,
                           env=environment, capture_output=True, timeout=10, check=True)
        receipt = install_receipt(manifest, digest)
        write(prefix / 'install-receipt.json', canonical(receipt))
        return receipt
    except BaseException:
        shutil.rmtree(prefix)
        raise


def twenty(args):
    """Use the trusted bootstrap before any installed code can handle the owner key."""
    manifest, files, digest = verify(args.package, args.trusted_key, args.expected_source)
    if not all(name in files for name in ENROLLMENT_INPUTS):
        raise ValueError('this signed package has no Twenty enrollment tool')
    check_installed_files(args.prefix, files, install_receipt(manifest, digest))
    uv = pinned_uv()
    # Use only authenticated modules and a fresh offline runtime. Unsigned files in the
    # install (including Python startup hooks) never run with the owner's key.
    with TemporaryDirectory(prefix='chakra-observe-') as directory:
        root = Path(directory)
        for name, body in files.items():
            target = root / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write(target, body)
        environment = sync_dependencies(root, args.cache_dir.resolve(strict=True), uv)
        command = [str(root/'.venv/bin/python'), '-IB', '-c',
                   'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); '
                   'runpy.run_module("tools.customer_twenty_enrollment",run_name="__main__")',
                   str(root), args.operation]
        for option in ('package', 'site_package', 'prefix', 'registry', 'selection', 'owner_key'):
            command.extend(['--' + option.replace('_', '-'), str(getattr(args, option).absolute())])
        command.extend(['--release-key', str(args.trusted_key.absolute()), '--expected-source',
                        args.expected_source, '--system', args.system, '--site-sha256', args.site_sha256])
        subprocess.run(command, cwd=root, env=environment, timeout=30, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    builder = commands.add_parser('build')
    builder.add_argument('--signing-key', type=Path, required=True)
    builder.add_argument('--output', type=Path, required=True)
    for command in ('verify', 'verify-installed', 'install', 'twenty'):
        action = commands.add_parser(command)
        action.add_argument('--package', type=Path, required=True)
        action.add_argument('--trusted-key', type=Path, required=True)
        action.add_argument('--expected-source', required=True)
        if command in {'verify-installed', 'install', 'twenty'}:
            action.add_argument('--prefix', type=Path, required=True)
        if command in {'install', 'twenty'}:
            action.add_argument('--cache-dir', type=Path, required=True)
        if command == 'twenty':
            action.add_argument('operation', choices=('select', 'observe'))
            action.add_argument('--site-sha256', required=True, help='site archive digest from the trusted handoff')
            action.add_argument('--system', required=True)
            for option in ('site-package', 'registry', 'selection', 'owner-key'):
                action.add_argument('--' + option, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == 'build':
            output = build(Path(__file__).resolve().parents[1], args.signing_key, args.output)
        elif args.command == 'twenty':
            twenty(args)
            return
        elif args.command == 'verify':
            manifest, _, digest = verify(args.package, args.trusted_key, args.expected_source)
            output = {key: manifest[key] for key in ('source', 'profile', 'activation', 'product_acceptance')}
            output.update(integrity='PASS', artifact_sha256=digest)
        elif args.command == 'verify-installed':
            output = verify_installed(args.package, read_regular(args.trusted_key, 32),
                                      args.expected_source, args.prefix)
        else:
            output = install(args.package, args.trusted_key, args.expected_source, args.prefix, args.cache_dir)
    except (ValueError, TypeError, KeyError, OSError, BadZipFile, subprocess.SubprocessError):
        parser.exit(1, 'Distribution refused. Check source and key pins, package integrity, the private prefix and pinned offline dependencies.\n')
    print(json.dumps(output, sort_keys=True))


if __name__ == '__main__':
    main()
