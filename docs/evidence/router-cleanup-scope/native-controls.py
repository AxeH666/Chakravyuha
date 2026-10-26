"""Actual router suite with independent owned cleanup-scope positive controls."""
import hashlib
import contextlib
import json
import os
import sys
import time
import traceback
import uuid
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from chakravyuh import backup_store as files, router_probe, runtime
from chakravyuh.resource_probe import inputs

os.umask(0o077)
directory = files.private(Path(sys.argv[1]).absolute(), directory=True)
assert sys.argv[2] == 'router_probe'
files.write(directory / 'diagnostic-launcher.sha256', hashlib.sha256(Path(__file__).read_bytes()).hexdigest().encode())
report = {'component': 'router-cleanup-scope-controls', 'component_result': 'FAIL',
          'source_inputs': inputs(), 'source_revision': runtime.run('git', 'rev-parse', 'HEAD'),
          'checks': {}, 'product_acceptance': 'NOT TESTED', 'native_linux': 'NOT TESTED'}
controls = []
images = {}
original_owned = runtime.ensure_owned

def owned(manifest, cid):
    info = original_owned(manifest, cid)
    record = images.setdefault(manifest['instance'], {'project': manifest['project'],
        'instance': manifest['instance'], 'containers': {}})
    record['containers'][info['Id']] = {'id': info['Id'], 'name': info['Name'],
        'image_id': info['Image'], 'configured_image': info['Config']['Image']}
    return info

runtime.ensure_owned = owned

def check(name, value):
    report['checks'][name] = bool(value)
    if not value:
        raise runtime.RuntimeFailure('cleanup control failed: ' + name)

def fixture(role):
    project = 'chakravyuh-cleanup-' + role + '-' + uuid.uuid4().hex[:8]
    state = runtime.ROOT / '.local' / project
    state.mkdir(mode=0o700)
    manifest = {'project': project, 'instance': uuid.uuid4().hex, 'state_dir': str(state)}
    files.write(state / 'manifest.json', manifest)
    controls.append(manifest)
    labels = ['--label', 'io.chakravyuh.owner=' + runtime.OWNER,
              '--label', 'io.chakravyuh.instance=' + manifest['instance']]
    network = runtime.run('docker', 'network', 'create', '--internal', *labels, project + '-network')
    cid = runtime.run('docker', 'create', '--name', project + '-container', '--network', 'none',
        '--user', f'{os.getuid()}:{os.getgid()}', '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges:true', '--memory', '64m', '--memory-swap', '64m',
        '--pids-limit', '8', '--cpus', '.1', '--log-driver', 'none', *labels,
        '--entrypoint', '/bin/sh', files.IMAGE, '-c', 'sleep 1800')
    runtime.ensure_owned(manifest, cid)
    return manifest, cid, network

def network_owned(manifest, nid):
    info = json.loads(runtime.run('docker', 'network', 'inspect', nid))[0]
    assert info['Id'] == nid
    assert info['Labels']['io.chakravyuh.owner'] == runtime.OWNER
    assert info['Labels']['io.chakravyuh.instance'] == manifest['instance']
    return info

try:
    unrelated, control_cid, control_nid = fixture('unrelated')
    runtime.run('docker', 'start', control_cid)
    before = runtime.ensure_owned(unrelated, control_cid)
    check('control_unrelated_running_before', before['State']['Running'] and before['State']['Pid'] > 0)
    network_owned(unrelated, control_nid)
    tested, test_cid, test_nid = fixture('tested')
    observed = router_probe.cleanup_observations([tested])
    check('control_detects_actual_owned_stopped_container_and_network', observed[0]['remaining'] ==
          {'container': [test_cid], 'network': [test_nid]})
    report['owned_leftover_positive'] = observed
    runtime.ensure_owned(tested, test_cid)
    runtime.run('docker', 'rm', '-f', test_cid)
    observed = router_probe.cleanup_observations([tested])
    check('control_network_alone_still_fails_cleanup', observed[0]['remaining'] ==
          {'container': [], 'network': [test_nid]})
    report['network_only_positive'] = observed
    network_owned(tested, test_nid)
    runtime.run('docker', 'network', 'rm', test_nid)
    observed = router_probe.cleanup_observations([tested])
    check('control_empty_test_instance_ignores_separate_same_owner', observed[0]['remaining'] ==
          {'container': [], 'network': []})
    report['empty_test_instance'] = observed
    with (directory / 'original-router-report.json').open('x') as stream:
        with contextlib.redirect_stdout(stream):
            native_exit = router_probe.run()
    native = json.loads((directory / 'original-router-report.json').read_bytes())
    report['original_router_exit_code'] = native_exit
    report['original_router_sha256'] = hashlib.sha256((directory / 'original-router-report.json').read_bytes()).hexdigest()
    report['router'] = native
    # Preserve all original checks and failure result, not just selected assertions.
    report['checks'].update(native['checks'])
    check('control_original_router_suite_passed', native_exit == 0 and native['component_result'] == 'PASS'
          and bool(native['checks']) and all(v is True for v in native['checks'].values()))
    after = runtime.ensure_owned(unrelated, control_cid)
    network_owned(unrelated, control_nid)
    check('control_unrelated_same_container_still_running', after['Id'] == before['Id']
          and after['State']['Running'] and after['State']['Pid'] == before['State']['Pid'])
    own_instances = {row['instance'] for row in native['cleanup_observations']}
    check('control_only_three_actual_router_instances_scanned', len(own_instances) == 3
          and not own_instances.intersection(m['instance'] for m in controls)
          and all(not ids for row in native['cleanup_observations'] for ids in row['remaining'].values()))
    report['separate_fixture_observations'] = {'manifest': unrelated, 'container_id': control_cid,
        'network_id': control_nid, 'running_before': before['State']['Running'],
        'running_after': after['State']['Running'], 'pid_before': before['State']['Pid'],
        'pid_after': after['State']['Pid']}
    check('control_source_inputs_unchanged', inputs() == report['source_inputs'])
    report['component_result'] = 'PASS'
except Exception as error:
    report['error_type'] = type(error).__name__
    files.write(directory / 'private-error.txt', traceback.format_exc().encode())
finally:
    observations = []
    for manifest in reversed(controls):
        try:
            observed = router_probe.cleanup_observations([manifest])[0]
            for cid in observed['remaining']['container']:
                runtime.ensure_owned(manifest, cid)
                runtime.run('docker', 'rm', '-f', cid)
            for nid in observed['remaining']['network']:
                network_owned(manifest, nid)
                runtime.run('docker', 'network', 'rm', nid)
            observations.extend(router_probe.cleanup_observations([manifest]))
        except Exception as error:
            report['cleanup_error_type'] = type(error).__name__
    report['control_cleanup'] = observations
    clean = bool(controls) and len(observations) == len(controls) and all(
        not ids for row in observations for ids in row['remaining'].values())
    report['checks']['control_exact_fixture_cleanup_verified'] = clean
    if not clean:
        report['component_result'] = 'FAIL'
    runtime.ensure_owned = original_owned
    rows = [dict(row, containers=list(row['containers'].values())) for row in images.values()]
    files.write(directory / 'owned-runtime-images.jsonl', ''.join(json.dumps(row) + '\n' for row in rows).encode())
    print(json.dumps(report, indent=2))
raise SystemExit(0 if report['component_result'] == 'PASS' else 1)
