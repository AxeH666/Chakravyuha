"""Install locked dependencies and qualify the first guarded Twenty protection result."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from urllib.request import urlopen
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')
QUALIFIER = ('tools/qualify_twenty_segmented_origin.py', '--response')
FULL_DEMO = ('--treasury', '--world-isolation', '--worker-pressure', '--world-routing', '--recovery')
MAX_RECIPE_BYTES = 262144


def owned_directory():
    local = ROOT / '.local'
    base = local / 'onboarding'
    for path, forbidden in ((local, 0o022), (base, 0o077)):
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & forbidden:
            raise ValueError('private onboarding state required')
    directory = base / uuid4().hex
    directory.mkdir(mode=0o700)
    return directory


def upstream_recipe(deployment, local_source=None):
    commit = deployment['upstream_commit']
    if not re.fullmatch('[a-f0-9]{40}', commit):
        raise ValueError('pinned Twenty release commit required')
    path = f'https://raw.githubusercontent.com/twentyhq/twenty/{commit}/packages/twenty-docker/docker-compose.yml'
    if local_source is not None:
        with local_source.open('rb') as source:
            content = source.read(MAX_RECIPE_BYTES + 1)
    else:
        with urlopen(path, timeout=25) as source:
            if source.geturl() != path:
                raise ValueError('pinned Twenty recipe redirected')
            content = source.read(MAX_RECIPE_BYTES + 1)
    if (len(content) > MAX_RECIPE_BYTES
            or sha256(content).hexdigest() != deployment['configuration_sha256']['upstream/compose.yml']):
        raise ValueError('Twenty Compose file does not match the qualified release')
    return content


def image_references(python, deployment, env, full):
    program = '''import json
from tools.twenty_origin_guard import GUARD_IMAGE
from tools.qualify_workload_stop import IMAGE
from tools.twenty_ingress_lab import ENVOY, OPA
from chakravyuh.artifact_store import IMAGE as WORLD
from chakravyuh.backup_store import IMAGE as BACKUP
print(json.dumps({'local': [GUARD_IMAGE, IMAGE], 'remote': [ENVOY, OPA], 'extra': [WORLD, BACKUP]}))'''
    assets = json.loads(subprocess.check_output([python, '-c', program], env=env, cwd=ROOT, timeout=15))
    remote = [*assets['remote'], *(row['image'] for row in deployment['compose_override']['services'].values())]
    if full:
        vault = re.search(r'^\s+image: (hashicorp/vault:[^\s]+)$', (ROOT/'runtime/vault-compose.yaml').read_text(), re.M)
        if vault is None:
            raise ValueError('pinned Vault image is required for the complete demonstration')
        remote += [*assets['extra'], vault.group(1)]
    if any(not re.fullmatch(r'[a-zA-Z0-9./_:-]+@sha256:[a-f0-9]{64}', image)
           for image in [*assets['local'], *remote]):
        raise ValueError('only digest-pinned setup images are permitted')
    return assets['local'], sorted(set(remote))


def prepare_images(python, deployment, env, full, run):
    local, remote = image_references(python, deployment, env, full)
    missing = []
    reused = []
    pulled = []
    for image in [*local, *remote]:
        probe = subprocess.run([*DOCKER, 'image', 'inspect', image, '--format', '{{.Id}}'],
                               text=True, capture_output=True, timeout=20, check=False)
        identity = probe.stdout.strip()
        if (probe.returncode == 0 and re.fullmatch(r'sha256:[a-f0-9]{64}', identity)
                and (image not in local or identity == image.rsplit('@', 1)[1])):
            reused.append(image)
        else:
            missing.append(image)
    if any(image in local for image in missing):
        raise ValueError('qualified local guard and evidence images must be provisioned before setup')
    for image in missing:
        run((*DOCKER, 'pull', image), 'image pulls', timeout=900)
        pulled.append(image)
    return {'reused': reused, 'pulled': pulled}


def response_archive(period, commit, dirty, *, launched_ns=0):
    if period.get('status') != 'PASS' or not re.fullmatch('[a-f0-9]{32}', period.get('attempt', '')):
        raise ValueError('native qualification did not return a passing attempt')
    root = ROOT / '.local/twenty-segmented'
    ledger = json.loads((root/'attempts'/(period['attempt']+'.json')).read_bytes())
    if (ledger.get('status') != 'PASS' or ledger.get('source_revision') != commit
            or ledger.get('source_dirty') is not dirty or ledger.get('guarded_verified') is not True
            or type(ledger.get('created_ns')) is not int or ledger['created_ns'] < launched_ns
            or ledger.get('cleanup_status') != 'complete' or ledger.get('native_writer_claims') != 1):
        raise ValueError('native onboarding evidence does not match the qualified checkout or cleanup')
    fixture = ledger['fixture']
    matches = []
    for path in root.glob('*/deployment.json'):
        if json.loads(path.read_bytes()) == fixture and (path.parent/'response/credential-trial.json').is_file():
            matches.append(path.parent/'response')
    if len(matches) != 1:
        raise ValueError('one matching private protection archive required')
    if not ledger['response_cleanup_remaining'] or any(
            value for group in ledger['response_cleanup_remaining'].values() for value in group.values()):
        raise ValueError('response cleanup was incomplete')
    return matches[0], ledger


def main():
    start = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', type=Path, help='use a local copy of the exact pinned Compose recipe')
    parser.add_argument('--fresh-dependencies', action='store_true', help='use an empty private uv cache for this run')
    parser.add_argument('--full-demo', action='store_true', help='include Vault, routed world, pressure and native restore')
    args = parser.parse_args()
    directory = owned_directory()
    env = dict(os.environ)
    env.pop('VIRTUAL_ENV', None)
    env.update(UV_PROJECT_ENVIRONMENT=str(ROOT/'.venv'), PYTHONPATH=str(ROOT))
    if args.fresh_dependencies:
        env['UV_CACHE_DIR'] = str(directory/'uv-cache')
    python = str(ROOT/'.venv/bin/python')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True, timeout=10).strip()
    dirty = bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, timeout=10))
    result = {'schema': 'twenty-onboarding-v1', 'commit': commit, 'source_dirty': dirty,
              'fresh_virtualenv': not (ROOT/'.venv').exists(), 'fresh_dependency_cache': args.fresh_dependencies,
              'full_demo': args.full_demo, 'status': 'FAIL', 'phases': {}}

    def run(command, label, *, timeout=120):
        with (directory/'commands.log').open('ab', opener=lambda path, flags: os.open(path, flags, 0o600)) as log:
            receipt = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, timeout=timeout, check=False)
            log.write(receipt.stdout)
            log.write(receipt.stderr)
        if receipt.returncode:
            raise RuntimeError(label + ' failed')
        return receipt.stdout

    def phase(label, operation):
        began = time.monotonic()
        result['last_phase'] = label
        try:
            return operation()
        finally:
            result['phases'][label] = round(time.monotonic() - began, 3)

    try:
        result['docker_engine'] = phase('Docker preflight', lambda: run(
            (*DOCKER, 'version', '--format', '{{.Server.Version}}'), 'Docker preflight').decode().strip())
        result['docker_compose'] = run((*DOCKER, 'compose', 'version', '--short'), 'Compose preflight').decode().strip()
        phase('Locked Python install', lambda: run(('uv', 'sync', '--frozen'), 'Locked Python install', timeout=600))
        deployment = json.loads((ROOT/'docs/evidence/adapter-d1-twenty-baseline.json').read_bytes())['deployment']
        recipe = phase('Pinned Compose acquisition', lambda: upstream_recipe(deployment, args.upstream))
        compose_path = directory/'twenty-compose.yml'
        compose_path.write_bytes(recipe)
        result['compose_sha256'] = sha256(recipe).hexdigest()
        result['images'] = phase('Pinned image preflight', lambda: prepare_images(python, deployment, env, args.full_demo, run))
        features = FULL_DEMO if args.full_demo else ()
        launched_ns = time.time_ns()
        raw = phase('Owned deployment and response', lambda: run(
            (python, *QUALIFIER, *features, '--upstream', str(compose_path)), 'Owned deployment and response', timeout=None))
        attempt = json.loads(raw.splitlines()[-1])
        result['attempt'] = attempt.get('attempt')
        archive, ledger = response_archive(attempt, commit, dirty, launched_ns=launched_ns)
        phase('Independent archive verification', lambda: run(
            (python, 'tools/verify_twenty_response.py', '--trial', str(archive/'credential-trial.json'),
             '--trust', str(archive/'owner-trust.json')), 'Independent archive verification'))
        if args.full_demo and (ledger.get('world_route_coherence_verified') != 100
                               or ledger.get('guarded_pressure_verified_effects') != 8
                               or ledger.get('twenty_recovery_verified') is not True):
            raise ValueError('combined demonstration evidence was incomplete')
        result['verified_scope'] = 'native exact Twenty key revocation and sibling readback'
        result['native_startup_seconds'] = ledger['startup_seconds']
        result['native_enrollment_seconds'] = ledger['enrollment_and_observation_seconds']
        result['status'] = 'PASS'
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError, IndexError) as error:
        result['error_type'] = type(error).__name__
    finally:
        result['elapsed_seconds'] = round(time.monotonic() - start, 3)
        path = directory/'measurement.json'
        with path.open('x', opener=lambda filename, flags: os.open(filename, flags, 0o600)) as report:
            json.dump(result, report, indent=2)
            report.write('\n')
        print(json.dumps({'status': result['status'], 'measurement': str(path.relative_to(ROOT)),
                          'elapsed_seconds': result['elapsed_seconds'], 'phase': result.get('last_phase')}))
    return int(result['status'] != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
