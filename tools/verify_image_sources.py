#!/usr/bin/env python3
"""Serial cold-build diagnostics using committed public sources and owned fixtures.

Two contexts carry identical committed bytes with either ordinary or restrictive
checkout modes. Synthetic ignored files test context exclusions. This is source
qualification on the current Docker host, not portable security acceptance.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
OWNER = 'local-poc'
IMAGES = {
    'base': ('runtime/Dockerfile', ['transport', 'probe', 'chakravyuh.transport_budget']),
    'evidence': ('runtime/Evidence.Dockerfile', ['runtime.evidence_server', 'runtime.session_server',
        'runtime.authorization_server', 'runtime.business_server', 'runtime.data_executor']),
    'pqc': ('runtime/PQC.Dockerfile', ['pqc_endpoint']),
}
PROBE = r'''
import hashlib, importlib, json, os, stat
from pathlib import Path
import sys
root = Path('/opt/chakra')
result = {'uid': os.getuid(), 'files': {}, 'directories': {}, 'imports': [], 'write_denied': {}}
for name in sys.argv[1:]:
    importlib.import_module(name)
    result['imports'].append(name)
for p in sorted(root.rglob('*')):
    info = p.lstat()
    name = str(p.relative_to(root))
    if p.is_dir():
        result['directories'][name] = stat.S_IMODE(info.st_mode)
    elif p.is_file() and not p.is_symlink():
        result['files'][name] = {'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
            'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}
        try:
            with p.open('ab'): pass
            result['write_denied'][name] = False
        except PermissionError:
            result['write_denied'][name] = True
        except OSError as error:
            result['write_denied'][name] = error.errno == 30
    else:
        raise AssertionError('unexpected source tree entry')
print(json.dumps(result, sort_keys=True))
'''


def run():
    os.umask(0o077)
    run_id = uuid.uuid4().hex
    state = ROOT / '.local' / ('image-source-' + run_id)
    state.mkdir(mode=0o700, parents=True)
    report = {'component': 'cold-image-source-qualification', 'checks': {}, 'builds': [],
        'component_result': 'FAIL', 'product_acceptance': 'INCOMPLETE',
        'standard_linux': 'NOT TESTED', 'state_dir': str(state), 'run_id': run_id}
    containers, images = [], []
    observations = []

    def command(args, timeout=180):
        try:
            p = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            observations.append({'command': args, 'timeout_seconds': timeout,
                'stdout': (error.stdout or b'').decode(errors='replace'),
                'stderr': (error.stderr or b'').decode(errors='replace')})
            raise
        observations.append({'command': args, 'exit': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr})
        return p

    def required(args, timeout=180):
        p = command(args, timeout)
        if p.returncode: raise RuntimeError('fixture command failed; retained private log')
        return p.stdout.strip()

    def check(name, value):
        report['checks'][name] = bool(value)
        if not value: raise AssertionError(name)

    def labels_owned(kind, identity):
        labels = json.loads(required(['docker', kind, 'inspect', '--format', '{{json .Config.Labels}}', identity]))
        if labels.get('io.chakravyuh.owner') != OWNER or labels.get('io.chakravyuh.instance') != run_id:
            raise RuntimeError('refusing cleanup outside owned fixture')

    try:
        revision = required(['git', 'rev-parse', 'HEAD'])
        report['source_revision'] = revision
        check('tracked_source_clean', not required(['git', 'status', '--porcelain', '--',
            'chakravyuh', 'runtime', '.dockerignore', 'tools/verify_image_sources.py']))
        names = required(['git', 'ls-files', 'chakravyuh/*.py', 'runtime/*.py',
            'runtime/*Dockerfile', 'runtime/requirements.txt', '.dockerignore']).splitlines()
        sources = {name: subprocess.check_output(['git', 'show', revision + ':' + name], cwd=ROOT) for name in names}
        hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in sources.items()}
        report['source_inputs'] = hashes
        report['probe_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        report['engine'] = required(['docker', 'version', '--format', '{{.Server.Version}}'])
        report['docker_os'] = required(['docker', 'info', '--format', '{{.OperatingSystem}}'])
        label_args = ['--label', 'io.chakravyuh.owner=' + OWNER,
                      '--label', 'io.chakravyuh.instance=' + run_id]
        for scenario, mode in (('ordinary', 0o644), ('restrictive', 0o600)):
            context = state / scenario
            context.mkdir()
            for name, raw in sources.items():
                p = context / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(raw); p.chmod(mode)
            # These are synthetic markers, not credentials or actual host caches.
            for name in ('chakravyuh/__pycache__/host-fixture.pyc',
                         'chakravyuh/host-fixture.pyc', 'chakravyuh/host-fixture.pyo',
                         'runtime/__pycache__/host-fixture.pyc', '.local/fixture-only', '.env'):
                p = context / name; p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('synthetic excluded build-context marker\n')
            for p in context.rglob('*'):
                if p.is_dir(): p.chmod(0o755 if scenario == 'ordinary' else 0o700)
            for kind, (dockerfile, modules) in IMAGES.items():
                tag = 'chakravyuh-image-source:' + run_id + '-' + scenario + '-' + kind
                iidfile = state / (scenario + '-' + kind + '.iid')
                required(['docker', 'build', '--no-cache', *label_args,
                    '--label', 'io.chakravyuh.fixture=' + scenario + '-' + kind, '--iidfile', str(iidfile),
                    '-f', str(context / dockerfile), '-t', tag, str(context)], timeout=360)
                iid = iidfile.read_text().strip()
                images.append(iid)
                cid = required(['docker', 'create', *label_args, '--network', 'none', '--read-only',
                    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--user', '1000:1000',
                    '--pids-limit', '32', '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
                    iid, 'python', '-c', PROBE, *modules])
                containers.append(cid)
                p = command(['docker', 'start', '-a', cid])
                native = json.loads(required(['docker', 'container', 'inspect', '--format', '{{json .State}}', cid]))
                entry = {'scenario': scenario, 'kind': kind, 'image_id': iid, 'container_id': cid,
                         'exit_code': native['ExitCode'], 'running': native['Running'], 'observation': None}
                report['builds'].append(entry)
                check(scenario + '_' + kind + '_process_success', p.returncode == 0 and native['ExitCode'] == 0 and not native['Running'])
                observed = json.loads(p.stdout); entry['observation'] = observed
                prefix = scenario + '_' + kind + '_'
                check(prefix + 'nonroot_imports', observed['uid'] == 1000 and observed['imports'] == modules)
                check(prefix + 'public_modes', all(v == 0o755 for v in observed['directories'].values())
                    and all(v['mode'] == 0o644 and v['uid'] == 0 and v['gid'] == 0 for v in observed['files'].values()))
                check(prefix + 'source_writes_denied', bool(observed['write_denied']) and all(observed['write_denied'].values()))
                check(prefix + 'host_caches_excluded', not any('__pycache__' in n or n.endswith(('.pyc', '.pyo')) or 'fixture' in n and 'authorization_fixture' not in n for n in observed['files']))
                expected = {}
                if kind == 'base':
                    expected = {n.removeprefix('runtime/'): hashes[n] for n in ('runtime/transport.py', 'runtime/probe.py')}
                    expected.update({n: hashes[n] for n in ('chakravyuh/__init__.py', 'chakravyuh/transport_budget.py')})
                elif kind == 'pqc':
                    expected = {'pqc_endpoint.py': hashes['chakravyuh/pqc_endpoint.py'], 'requirements.txt': hashes['runtime/requirements.txt']}
                else:
                    expected = {n: h for n, h in hashes.items() if n.startswith('chakravyuh/')}
                    expected.update({n: hashes[n] for n in ('runtime/transport.py', 'runtime/evidence_server.py',
                        'runtime/session_server.py', 'runtime/authorization_server.py', 'runtime/authorization_fixture.py',
                        'runtime/business_server.py', 'runtime/data_executor.py')})
                    expected['requirements.txt'] = hashes['runtime/requirements.txt']
                check(prefix + 'exact_committed_public_files', {n: v['sha256'] for n, v in observed['files'].items()} == expected)
        for kind in IMAGES:
            observations_for_kind = [b['observation'] for b in report['builds'] if b['kind'] == kind]
            check(kind + '_source_tree_equal_across_checkout_modes', observations_for_kind[0] == observations_for_kind[1])
        check('source_revision_unchanged', required(['git', 'rev-parse', 'HEAD']) == revision)
        report['checks']['completed'] = True
    except Exception as error:
        report['error_type'] = type(error).__name__
    finally:
        errors = []
        for kind, ids in (('container', containers), ('image', images)):
            for identity in ids:
                try:
                    labels_owned(kind, identity)
                    required(['docker', kind, 'rm', *(['-f'] if kind == 'container' else []), identity])
                except Exception as error: errors.append({'kind': kind, 'id': identity, 'error_type': type(error).__name__})
        report['cleanup_errors'] = errors
        remaining = {}
        for kind in ('container', 'image'):
            p = command(['docker', kind, 'ls', '-aq', '--filter', 'label=io.chakravyuh.instance=' + run_id])
            remaining[kind] = p.stdout.split() if p.returncode == 0 else ['unknown']
        report['cleanup_remaining'] = remaining
        report['checks']['owned_cleanup_verified'] = not errors and not any(remaining.values())
        report['component_result'] = 'PASS' if report['checks'].get('completed') and all(report['checks'].values()) else 'FAIL'
        (state / 'commands.json').write_text(json.dumps(observations, indent=2) + '\n')
        (state / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps({'report': str(state / 'report.json'), 'component_result': report['component_result'],
            'checks': report['checks'], 'error_type': report.get('error_type')}))
    return int(report['component_result'] != 'PASS')


if __name__ == '__main__':
    sys.exit(run())
