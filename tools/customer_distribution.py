#!/usr/bin/env python3
"""Build and install the signed local customer-console distribution."""

import argparse
from contextlib import contextmanager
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
from tempfile import NamedTemporaryFile, TemporaryDirectory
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
AUTHORITY_INPUTS = ('tools/customer_twenty_authority.py', 'tools/customer_twenty_response.py',
                    'chakravyuh/adapters/application_ingress.py', 'chakravyuh/adapters/credential_response.py')
WRITER_INPUTS = ('runtime/__init__.py', 'runtime/twenty_credential_writer.py', 'runtime/docker_adapter_host.py')
RECEIPT_INPUTS = ('tools/customer_twenty_receipt.py', 'chakravyuh/adapters/credential_evidence.py')
BROKER_INPUTS = ('tools/customer_twenty_broker.py',)
REGISTRATION_INPUTS = ('tools/customer_twenty_registration.py',)
ORIGIN_INPUTS = ('chakravyuh/adapters/twenty_origin.py',)
RETIREMENT_INPUTS = ('tools/customer_twenty_retirement.py',)
VIEW_INPUTS = ('web/index.html', 'web/app.js', 'web/app.css')
HANDOFF_INPUTS = ('chakravyuh/adapters/site_activation.py',)
WRITER_ARCHIVE = 'twenty-runtime.zip'
INPUTS = (CONSOLE_INPUTS + ENROLLMENT_INPUTS + AUTHORITY_INPUTS + WRITER_INPUTS + RECEIPT_INPUTS
          + BROKER_INPUTS + REGISTRATION_INPUTS + ORIGIN_INPUTS + RETIREMENT_INPUTS + VIEW_INPUTS + HANDOFF_INPUTS)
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


def authenticate(envelope, public_key, *, in_memory=False):
    if (type(envelope) is not dict or set(envelope) != {'value', 'signature'}
            or type(envelope['value']) is not dict
            or not isinstance(envelope['signature'], str) or not re.fullmatch('[a-f0-9]{128}', envelope['signature'])
            or len(public_key) != 32):
        raise ValueError('invalid distribution signature material')
    if in_memory:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                bytes.fromhex(envelope['signature']), DOMAIN + canonical(envelope['value']))
        except InvalidSignature as exc:
            raise ValueError('distribution signature refused') from exc
        return envelope['value']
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
    return verify_archive(read_regular(package_path, MAX_BUNDLE), public_key, expected)


def verify_archive(raw, public_key, expected, *, in_memory=False):
    with ZipFile(io.BytesIO(raw)) as bundle:
        members = bundle.infolist()
        # Each signed release uses the complete ordered inventory through its newest capability.
        inputs = CONSOLE_INPUTS
        cumulative = CONSOLE_INPUTS
        for group in (ENROLLMENT_INPUTS, AUTHORITY_INPUTS, WRITER_INPUTS, RECEIPT_INPUTS,
                      BROKER_INPUTS, REGISTRATION_INPUTS, ORIGIN_INPUTS, RETIREMENT_INPUTS, VIEW_INPUTS, HANDOFF_INPUTS):
            cumulative += group
            marker = group[1] if group == WRITER_INPUTS else group[0]
            if marker in bundle.namelist():
                inputs = cumulative
        required = (*inputs, *EXECUTABLES)
        if (len(members) != len(required) + 1 or {entry.filename for entry in members} != {*required, MANIFEST}
                or any(entry.compress_type != ZIP_STORED or entry.flag_bits & 1
                       or entry.file_size != entry.compress_size
                       or entry.file_size > (MAX_MANIFEST if entry.filename == MANIFEST else MAX_INPUT)
                       for entry in members)):
            raise ValueError('invalid distribution member inventory')
        envelope = json.loads(bundle.read(MANIFEST))
        manifest = authenticate(envelope, public_key, in_memory=in_memory)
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


def verify_installed(package_path, public_key, expected, prefix, *, site_sha256=None, cache=None):
    """Check the receipt and installed payload from an independently trusted bootstrap."""
    manifest, files, digest = verify_payload(package_path, public_key, expected)
    receipt = install_receipt(manifest, digest)
    check_installed_files(prefix, files, receipt)
    if site_sha256 is not None:
        site = check_installed_site(prefix, site_sha256, public_key, manifest, files, digest, cache)
        return dict(receipt, site_install=site)
    return receipt


def check_installed_site(prefix, site_sha256, public_key, manifest, files, digest, cache):
    directory = prefix.absolute()/'.local'
    private_directory(directory)
    path = directory/'site.zip'
    for item in (path, directory/'site-install.json'):
        info = item.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid():
            raise ValueError('private installed site files required')
    _, site = checked_site(path, site_sha256, public_key, manifest, files, digest, cache)
    if read_regular(directory/'site-install.json', 16384, private=True) != canonical(site):
        raise ValueError('site install receipt differs')
    return site


def check_installed_files(prefix, files, receipt):
    prefix = prefix.absolute()
    private_directory(prefix)
    if WRITER_INPUTS[1] in files:
        archive = prefix / WRITER_ARCHIVE
        if (fingerprint(read_regular(archive, MAX_BUNDLE, private=True)) != receipt['artifact_sha256']
                or stat.S_IMODE(archive.lstat().st_mode) != 0o600):
            raise ValueError('installed native runtime differs from the verified archive')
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
                   'UV_PROJECT_ENVIRONMENT': '.venv'}
    subprocess.run([uv, '--no-config', '--offline', '--cache-dir', str(cache), 'sync', '--frozen',
                    '--no-dev', '--no-install-project', '--no-build', '--link-mode', 'copy',
                    '--no-python-downloads', '--python', sys.executable],
                   cwd=prefix, env=environment, capture_output=True, timeout=120, check=True)
    return environment


def install_dependencies(destination, files, cache, uv):
    # uv resolves its cwd to a pathname. Build away from the operator's movable
    # installation tree and copy a relocatable venv through the held directory.
    with TemporaryDirectory(prefix='chakra-deps-', dir='/tmp') as temporary:
        build = Path(temporary)
        for name in ('pyproject.toml', 'uv.lock'):
            write(build/name, files[name])
        environment = {'PATH': os.environ['PATH'], 'HOME': str(Path.home())}
        subprocess.run([uv, '--no-config', '--offline', '--cache-dir', str(cache),
                        'venv', '--relocatable', '--no-python-downloads', '--python', sys.executable, '.venv'],
                       cwd=build, env=environment, capture_output=True, timeout=120, check=True)
        sync_dependencies(build, cache, uv)
        shutil.copytree(build/'.venv', destination/'.venv', symlinks=True)
    return environment


def checked_site(path, pin, release_key, manifest, files, release_digest, cache):
    """Authenticate the exact site handoff with the verifier carried by this release."""
    if not isinstance(pin, str) or not re.fullmatch('[a-f0-9]{64}', pin):
        raise ValueError('independent site package digest required')
    if cache is None:
        raise ValueError('offline dependency cache required for site verification')
    # Seven bounded site inputs plus ZIP and manifest overhead (current v1 profile).
    raw = read_regular(path, 8 * 1024 * 1024)
    if fingerprint(raw) != pin:
        raise ValueError('selected site package digest differs')
    with TemporaryDirectory(prefix='chakra-site-') as directory:
        root = Path(directory)
        write(root/'site.zip', raw)
        write(root/'release.pub', release_key)
        result = run_authenticated(files, cache, 'chakravyuh.customer_site_package', ['verify'],
                                   dict(package=root/'site.zip', trusted_key=root/'release.pub',
                                        expected_source=manifest['source']['commit']), capture=True)
    verified = json.loads(result.stdout)
    site = verified['manifest']
    if (verified['integrity'] != 'PASS' or verified['package_sha256'] != pin
            or site['source'] != manifest['source'] or site['activation'] != 'WITHHELD'
            or any(record != manifest['files'][name] for name, record in site['inputs'].items()
                   if name in manifest['files'])):
        raise ValueError('site and executable release differ')
    receipt = dict(site_package_sha256=pin, distribution_sha256=release_digest, site=site['site'], source=site['source'],
                   activation=site['activation'], product_acceptance=site['product_acceptance'])
    return raw, receipt


def check_install_parent(path, handle):
    info = os.fstat(handle)
    if (path.resolve(strict=True) != path or not os.path.samestat(info, path.stat())
            or info.st_uid != os.getuid() or info.st_mode & 0o022):
        raise ValueError('installation requires a stable, owned, non-writable-by-others parent')


@contextmanager
def installation_parent(path):
    handle = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        check_install_parent(path, handle)
        yield handle
    finally:
        os.close(handle)


def publish_private(directory, handle, name, data):
    """Publish complete bytes into a held private directory without replacing a file."""
    anchored = Path('/proc/self/fd')/str(handle)
    check_install_parent(directory, handle)
    private_directory(directory)
    with NamedTemporaryFile(dir=anchored, prefix='.publish-') as pending:
        pending.write(data)
        pending.flush()
        os.fsync(pending.fileno())
        os.link(pending.name, anchored/name)
    os.fsync(handle)
    check_install_parent(directory, handle)
    private_directory(directory)


def require_unused(prefix):
    try:
        prefix.lstat()
    except FileNotFoundError:
        return
    raise FileExistsError


def preflight(package_path, trust_path, expected, prefix, cache, *, site_package=None, site_sha256=None):
    """Rehearse the exact offline install in a private sibling of the intended prefix."""
    phase = 'destination'
    try:
        target = prefix.absolute()
        with installation_parent(target.parent) as parent:
            require_unused(target)
            anchored_parent = Path('/proc/self/fd')/str(parent)
            available = shutil.disk_usage(anchored_parent).free
            with TemporaryDirectory(prefix='.chakra-preflight-', dir=anchored_parent) as temporary:
                directory = Path(temporary)
                visible = directory.resolve(strict=True)
                if visible.parent != target.parent or not os.path.samestat(os.fstat(parent), visible.parent.stat()):
                    raise ValueError('staging parent moved')
                phase = 'release verification'
                public = read_regular(trust_path, 32)
                trusted = directory/'release.pub'
                package = directory/'release.zip'
                write(trusted, public)
                write(package, read_regular(package_path, MAX_BUNDLE))
                manifest, _, artifact = verify_payload(package, public, expected)
                phase = 'site selection'
                if (site_package is None) != (site_sha256 is None):
                    raise ValueError('incomplete site selection')
                staged_site = None
                if site_package is not None:
                    raw = read_regular(site_package, MAX_BUNDLE)
                    if fingerprint(raw) != site_sha256:
                        raise ValueError('site digest differs')
                    staged_site = directory/'site.zip'
                    write(staged_site, raw)
                phase = 'local tooling'
                pinned_uv()
                if not cache.is_dir():
                    raise ValueError('offline cache missing')
                phase = 'offline install and readback'
                trial = visible/'installation'
                receipt = install(package, trusted, expected, trial, cache,
                                  site_package=staged_site, site_sha256=site_sha256)
                verified = verify_installed(package, public, expected, trial, site_sha256=site_sha256, cache=cache)
                if verified != receipt or receipt['artifact_sha256'] != artifact:
                    raise ValueError('staged release changed')
            phase = 'destination'
            check_install_parent(target.parent, parent)
            require_unused(target)
    except (ValueError, TypeError, KeyError, OSError, BadZipFile, subprocess.SubprocessError):
        return {'preflight': 'BLOCKED', 'phase': phase}
    return {'preflight': 'READY_FOR_OFFLINE_INSTALL', 'source': manifest['source'],
            'profile': manifest['profile'], 'release_sha256': artifact, 'site_sha256': site_sha256,
            'python_version': sys.version.split()[0], 'uv_version': UV_VERSION,
            'available_bytes_before_rehearsal': available, 'activation': 'WITHHELD',
            'product_acceptance': 'INCOMPLETE'}


def install(package_path, trust_path, expected, prefix, cache, *, site_package=None, site_sha256=None):
    release_key = read_regular(trust_path, 32)
    manifest, files, digest = verify_payload(package_path, release_key, expected)
    if (site_package is None) != (site_sha256 is None):
        raise ValueError('site package and independent site digest must be selected together')
    uv = pinned_uv()
    prefix = prefix.absolute()
    cache = cache.resolve(strict=True)
    if not cache.is_dir():
        raise ValueError('offline dependency cache is required')
    site = checked_site(site_package, site_sha256, release_key, manifest, files, digest, cache) if site_package else None
    with installation_parent(prefix.parent) as parent:
        os.mkdir(prefix.name, mode=0o700, dir_fd=parent)
        handle = os.open(prefix.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            created = os.fstat(handle)
            owned = Path('/proc/self/fd')/str(handle)
            if not os.path.samestat(created, prefix.lstat()):
                raise ValueError('installation directory moved')
            for name, content in files.items():
                path = owned / name
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                write(path, content, 0o700 if name in EXECUTABLES else 0o600)
            if WRITER_INPUTS[1] in files:
                archive = read_regular(package_path, MAX_BUNDLE)
                if fingerprint(archive) != digest:
                    raise ValueError('signed archive changed during installation')
                write(owned / WRITER_ARCHIVE, archive)
            environment = install_dependencies(owned, files, cache, uv)
            (owned / '.local').mkdir(mode=0o700)
            for module in ('chakravyuh.customer_console', 'chakravyuh.customer_administration'):
                if not os.path.samestat(created, prefix.lstat()):
                    raise ValueError('installation directory moved')
                program = ('import runpy,sys; sys.path.insert(0, "."); '
                           'runpy.run_module(sys.argv.pop(1), run_name="__main__")')
                subprocess.run(['./.venv/bin/python', '-IB', '-c', program, module, '--help'], cwd=owned,
                               env=environment, capture_output=True, timeout=10, check=True)
            receipt = install_receipt(manifest, digest)
            if site:
                raw, site_receipt = site
                write(owned/'.local/site.zip', raw)
                write(owned/'.local/site-install.json', canonical(site_receipt))
            if not os.path.samestat(created, prefix.lstat()):
                raise ValueError('installation directory moved')
            write(owned / 'install-receipt.json', canonical(receipt))
            check_install_parent(prefix.parent, parent)
            if not os.path.samestat(created, prefix.lstat()):
                raise ValueError('installation directory moved')
            return dict(receipt, site_install=site_receipt) if site else receipt
        except BaseException:
            try:
                current = os.stat(prefix.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is not None and os.path.samestat(os.fstat(handle), current):
                shutil.rmtree(prefix.name, dir_fd=parent)
            raise
        finally:
            os.close(handle)


def authority_arguments(parser):
    parser.add_argument('operation', choices=('grant-preview', 'grant-sign', 'owner-preview', 'owner-sign', 'approver-preview', 'approver-sign'))
    for option in ('package', 'trusted-key', 'prefix', 'site-package', 'registry', 'selection', 'inputs'):
        parser.add_argument('--' + option, type=Path, required=True)
    parser.add_argument('--expected-source', required=True)
    parser.add_argument('--system', required=True)
    parser.add_argument('--expires-ns', type=int)
    parser.add_argument('--registration-review-sha256', help='digest retained from successor registration')
    parser.add_argument('--origin-sha256', help='trusted digest of the measured guarded origin')
    parser.add_argument('--binding-revision', help='currently selected ingress policy revision')
    parser.add_argument('--reviewed-sha256')
    parser.add_argument('--signing-key', type=Path)
    parser.add_argument('--output', type=Path)


def twenty(args):
    """Use the trusted bootstrap before any installed code can handle the owner key."""
    manifest, files, digest = verify(args.package, args.trusted_key, args.expected_source)
    if not all(name in files for name in ENROLLMENT_INPUTS):
        raise ValueError('this signed package has no Twenty enrollment tool')
    is_authority = args.command == 'twenty-authority'
    if is_authority and args.operation.startswith('grant-') and ORIGIN_INPUTS[0] not in files:
        raise ValueError('this release cannot issue a guarded owner grant')
    if is_authority and not all(name in files for name in AUTHORITY_INPUTS):
        raise ValueError('this signed package has no Twenty authority tool')
    check_installed_files(args.prefix, files, install_receipt(manifest, digest))
    module = 'tools.customer_twenty_authority' if is_authority else 'tools.customer_twenty_enrollment'
    options = vars(args).copy()
    if not is_authority:
        options['release_key'] = options.pop('trusted_key')
    for name in ('command', 'operation', 'cache_dir'):
        del options[name]
    run_authenticated(files, args.cache_dir, module, [args.operation], options)


def registration_arguments(parser):
    parser.add_argument('operation', choices=('preview', 'register', 'inspect-current', 'retire-preview', 'retire'))
    for name in ('package', 'trusted-key', 'prefix', 'registry', 'owner-key'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--expected-source', required=True)
    parser.add_argument('--site-sha256', required=True)
    parser.add_argument('--system', required=True)
    parser.add_argument('--inventory', type=Path, help='native inventory for preview and register')
    parser.add_argument('--selection', type=Path, help='owner-signed selection for inspection or retirement')
    parser.add_argument('--native-review', type=Path, help='retained publication review for read-only inspection')
    parser.add_argument('--native-review-sha256', help='trusted digest from registration publication')
    parser.add_argument('--bootstrap-review', type=Path, help='retained private bootstrap review object')
    parser.add_argument('--bootstrap-review-sha256', help='trusted digest from bootstrap publication')
    parser.add_argument('--retired-selection', type=Path, help='owner-signed selection of the retired bootstrap registration')
    parser.add_argument('--reviewed-sha256')


def twenty_registration(args):
    key = read_regular(args.trusted_key, 32)
    manifest, files, release_digest = verify_payload(args.package, key, args.expected_source)
    if args.operation in ('retire-preview', 'retire') and RETIREMENT_INPUTS[0] not in files:
        raise ValueError('this release has no selected registration retirement command')
    if REGISTRATION_INPUTS[0] not in files:
        raise ValueError('this release has no native owner registration command')
    check_installed_files(args.prefix, files, install_receipt(manifest, release_digest))
    check_installed_site(args.prefix, args.site_sha256, key, manifest, files, release_digest, args.cache_dir)
    options = {k: v for k, v in vars(args).items() if k not in {'command', 'operation', 'cache_dir'}}
    run_authenticated(files, args.cache_dir, 'tools.customer_twenty_registration', [args.operation], options)


def run_authenticated(files, cache, module, arguments, options, *, timeout=30, capture=False):
    """Execute inside a fresh offline environment populated only from authenticated bytes."""
    uv = pinned_uv()
    with TemporaryDirectory(prefix='chakra-observe-') as directory:
        root = Path(directory)
        for name, body in files.items():
            target = root / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write(target, body)
        environment = sync_dependencies(root, cache.resolve(strict=True), uv)
        command = [str(root/'.venv/bin/python'), '-IB', '-c',
                   'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); '
                   'runpy.run_module(sys.argv.pop(1),run_name="__main__")',
                   str(root), module, *arguments]
        for option, value in options.items():
            if value is None:
                continue
            flag = '--' + option.replace('_', '-')
            command.extend([flag, str(value.absolute() if isinstance(value, Path) else value)])
        return subprocess.run(command, cwd=root, env=environment, timeout=timeout, check=True, stdout=subprocess.PIPE if capture else None)


def broker_arguments(parser):
    for option in ('package', 'trusted-key', 'prefix', 'site-package', 'registry', 'selection', 'inputs'):
        parser.add_argument('--' + option, type=Path, required=True)
    parser.add_argument('--expected-source', required=True)
    parser.add_argument('--system', required=True)
    parser.add_argument('--activation-profile', choices=('customer-handoff-v1',))


def twenty_broker(args):
    manifest, files, artifact = verify(args.package, args.trusted_key, args.expected_source)
    if BROKER_INPUTS[0] not in files:
        raise ValueError('this signed release has no Twenty broker command')
    if getattr(args, 'activation_profile', None) is not None and not all(name in files for name in HANDOFF_INPUTS):
        raise ValueError('this signed release has no managed activation lifecycle')
    check_installed_files(args.prefix, files, install_receipt(manifest, artifact))
    options = {key: value for key, value in vars(args).items() if key not in ('cache_dir', 'command')}
    run_authenticated(files, args.cache_dir, 'tools.customer_twenty_broker', [], options, timeout=None)


def verify_twenty_receipt(args):
    _, files, _ = verify(args.package, args.trusted_key, args.expected_source)
    if RECEIPT_INPUTS[0] not in files:
        raise ValueError('this verifier package has no offline receipt reader')
    options = {name: getattr(args, name) for name in ('evidence', 'evidence_key', 'evidence_source', 'site', 'system', 'workspace')}
    pin = 'trust_sha256' if getattr(args, 'command', None) == 'pack-twenty-receipt' else 'snapshot_sha256'
    options[pin] = getattr(args, pin)
    if getattr(args, 'retirement_sha256', None) is not None:
        options['retirement_sha256'] = args.retirement_sha256
    run_authenticated(files, args.cache_dir, 'tools.customer_twenty_receipt', [], options)


def serve_twenty_writer(archive, expected_digest, trust_path, expected_source, *, check_only):
    """Run the exact installed bytes on the approved Linux container interpreter."""
    import fcntl
    import importlib

    if not sys.flags.isolated:
        raise ValueError('the native writer needs isolated Python (-IB)')
    data = read_regular(archive, MAX_BUNDLE, private=True)
    if fingerprint(data) != expected_digest:
        raise ValueError('native writer archive digest differs')
    _, files, _ = verify_archive(data, read_regular(trust_path, 32), expected_source, in_memory=True)
    if WRITER_INPUTS[1] not in files:
        raise ValueError('signed release has no installed writer')
    # Pin the checked bytes for the lifetime of all imports, including lazy ones.
    with os.fdopen(os.memfd_create('twenty-runtime', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING), 'wb') as stream:
        stream.write(data)
        stream.flush()
        fcntl.fcntl(stream, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        path = f'/proc/self/fd/{stream.fileno()}'
        sys.path.insert(0, path)
        try:
            module = importlib.import_module('runtime.twenty_credential_writer')
            if module.__file__ != path + '/runtime/twenty_credential_writer.py':
                raise ValueError('writer was not loaded from the pinned archive')
            if check_only:
                return {'writer_import': 'PASS', 'artifact_sha256': expected_digest}
            module.main(installed_release=expected_digest)
        finally:
            sys.path.remove(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    writer = commands.add_parser('serve-twenty-writer')
    writer.add_argument('--archive', type=Path, required=True)
    writer.add_argument('--sha256', required=True, help='artifact digest from independently verified install')
    writer.add_argument('--trusted-key', type=Path, required=True)
    writer.add_argument('--expected-source', required=True)
    writer.add_argument('--check-only', action='store_true')
    builder = commands.add_parser('build')
    builder.add_argument('--signing-key', type=Path, required=True)
    builder.add_argument('--output', type=Path, required=True)
    for command in ('verify', 'verify-installed', 'install', 'preflight', 'twenty'):
        action = commands.add_parser(command)
        action.add_argument('--package', type=Path, required=True)
        action.add_argument('--trusted-key', type=Path, required=True)
        action.add_argument('--expected-source', required=True)
        if command in {'verify-installed', 'install', 'preflight', 'twenty'}:
            action.add_argument('--prefix', type=Path, required=True)
        if command in {'install', 'preflight', 'twenty'}:
            action.add_argument('--cache-dir', type=Path, required=True)
        if command in {'install', 'verify-installed', 'preflight', 'twenty'}:
            action.add_argument('--site-sha256', required=command == 'twenty', help='site archive digest from the trusted handoff')
        if command in {'install', 'preflight'}:
            action.add_argument('--site-package', type=Path)
        if command == 'verify-installed':
            action.add_argument('--cache-dir', type=Path)
        if command == 'twenty':
            action.add_argument('operation', choices=('select', 'observe'))
            action.add_argument('--system', required=True)
            action.add_argument('--registration-output', type=Path)
            for option in ('site-package', 'registry', 'selection', 'owner-key'):
                action.add_argument('--' + option, type=Path, required=True)
    registration = commands.add_parser('twenty-registration')
    registration_arguments(registration)
    registration.add_argument('--cache-dir', type=Path, required=True)
    for command, pin in (('verify-twenty-receipt', 'snapshot-sha256'), ('pack-twenty-receipt', 'trust-sha256')):
        reader = commands.add_parser(command)
        for name in ('package', 'trusted-key', 'cache-dir', 'evidence', 'evidence-key'):
            reader.add_argument('--' + name, type=Path, required=True)
        for name in ('expected-source', 'evidence-source', pin, 'site', 'system', 'workspace'):
            reader.add_argument('--' + name, required=True)
        reader.add_argument('--retirement-sha256', help='independently retained digest of successor-retirement.json')
    broker = commands.add_parser('twenty-broker')
    broker_arguments(broker)
    broker.add_argument('--cache-dir', type=Path, required=True)
    authority = commands.add_parser('twenty-authority')
    authority_arguments(authority)
    authority.add_argument('--cache-dir', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == 'serve-twenty-writer':
            output = serve_twenty_writer(args.archive, args.sha256, args.trusted_key, args.expected_source,
                                         check_only=args.check_only)
        elif args.command == 'build':
            output = build(Path(__file__).resolve().parents[1], args.signing_key, args.output)
        elif args.command == 'twenty-registration':
            twenty_registration(args)
            return
        elif args.command == 'twenty-broker':
            twenty_broker(args)
            return
        elif args.command in {'verify-twenty-receipt', 'pack-twenty-receipt'}:
            verify_twenty_receipt(args)
            return
        elif args.command in {'twenty', 'twenty-authority'}:
            twenty(args)
            return
        elif args.command == 'verify':
            manifest, _, digest = verify(args.package, args.trusted_key, args.expected_source)
            output = {key: manifest[key] for key in ('source', 'profile', 'activation', 'product_acceptance')}
            output.update(integrity='PASS', artifact_sha256=digest)
        elif args.command == 'preflight':
            output = preflight(args.package, args.trusted_key, args.expected_source, args.prefix,
                               args.cache_dir, site_package=args.site_package, site_sha256=args.site_sha256)
            if output['preflight'] == 'BLOCKED':
                print(json.dumps(output, sort_keys=True))
                raise SystemExit(1)
        elif args.command == 'verify-installed':
            output = verify_installed(args.package, read_regular(args.trusted_key, 32),
                                      args.expected_source, args.prefix, site_sha256=args.site_sha256, cache=args.cache_dir)
        else:
            output = install(args.package, args.trusted_key, args.expected_source, args.prefix, args.cache_dir,
                             site_package=args.site_package, site_sha256=args.site_sha256)
    except (ValueError, TypeError, KeyError, OSError, BadZipFile, subprocess.SubprocessError):
        parser.exit(1, 'Distribution refused. Check source and key pins, package integrity, the private prefix and pinned offline dependencies.\n')
    print(json.dumps(output, sort_keys=True))


if __name__ == '__main__':
    main()
