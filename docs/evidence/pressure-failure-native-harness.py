"""Owner-only actual dependency fault; never part of normal acceptance cohorts."""
import hashlib
import json
import os
import subprocess
import sys
import threading
import traceback
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
os.umask(0o077)
directory = Path(sys.argv[1])
from chakravyuh import pressure_probe, business_lab, runtime, trap_lab
from chakravyuh.authorization import tls_context

original_run = subprocess.run
def observed_run(*args, **kwargs):
    result = original_run(*args, **kwargs)
    if result.returncode:
        with (directory / 'failed-commands-private.jsonl').open('a') as stream:
            stream.write(json.dumps({'args': result.args, 'returncode': result.returncode,
                'stdout': result.stdout, 'stderr': result.stderr}, default=str) + '\n')
    return result
subprocess.run = observed_run
(directory / 'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())

probe = pressure_probe.Probe(recovery=False)
result = {'component_result': 'FAIL', 'scope': 'Deliberately paused owned database; evidence-retention diagnostic, not normal load or acceptance',
          'cases': [], 'checks': {}}
try:
    probe.manifest = pressure_probe.lab.bootstrap(probe.project)
    probe.state = Path(probe.manifest['state_dir'])
    probe.bootstraps = json.loads((probe.state / 'bootstrap-credentials.json').read_text())
    probe.baseline_tokens = json.loads((probe.state / 'baseline-credentials.json').read_text())
    probe.oracle = json.loads((probe.state / 'plaintext-oracle.json').read_text())
    probe.original_oracle = json.loads(json.dumps(probe.oracle))
    probe.contexts = {name: tls_context(probe.state / 'pki', name) for name in ('client', 'service-a', 'service-b')}
    pressure_probe.backup_lab.prepare(probe.manifest)
    pressure_probe.artifact_lab.seed(probe.manifest)
    pressure_probe.lab.start(probe.manifest)
    database = business_lab.compose(probe.manifest, 'ps', '-q', 'protected-db')
    runtime.ensure_owned(probe.manifest, database)
    original_call = probe.call
    for method, field, subject, resource, check in (
        ('resources', 'resource_benign', 'user-b', 'customer_b', 'legitimate_sibling_survives_all_sacrificial_resource_pressure'),
        ('compromised_workload_pressure', 'compromised_workload_benign', 'service-b', 'billing_a', 'legitimate_other_service_survives_actual_compromised_business_pressure'),
    ):
        case = {'method': method, 'field': field, 'actual_calls': []}
        result['cases'].append(case)
        probe.login(subject)
        status, value, _ = original_call(subject, resource, test='pre_fault_positive_control')
        case['positive_before'] = status == 200 and value.get('record') == probe.oracle[resource]
        if not case['positive_before']:
            raise RuntimeError('positive control failed')
        first = threading.Event()
        def fault_call(*args, **kwargs):
            inject = not first.is_set()
            if inject:
                first.set()
                runtime.ensure_owned(probe.manifest, database)
                runtime.run('docker', 'pause', database)
                case['paused_observed'] = runtime.ensure_owned(probe.manifest, database)['State']['Paused']
            try:
                status, value, elapsed = original_call(*args, **kwargs)
                case['actual_calls'].append({'status': status, 'exact': value.get('record') == probe.oracle[resource],
                    'elapsed_ms': elapsed, 'correlation': value.get('evidence_correlation_id'), 'fault_injected': inject})
                return status, value, elapsed
            except Exception as error:
                case['actual_calls'].append({'error_type': type(error).__name__, 'fault_injected': inject})
                raise
            finally:
                if inject:
                    runtime.ensure_owned(probe.manifest, database)
                    runtime.run('docker', 'unpause', database)
                    case['resumed_observed'] = not runtime.ensure_owned(probe.manifest, database)['State']['Paused']
        probe.call = fault_call
        try:
            getattr(probe, method)()
            case['raised'] = False
        except runtime.RuntimeFailure as error:
            case['raised'] = True
            case['failure_name'] = str(error)
        finally:
            probe.call = original_call
        case['failed_expected_check'] = probe.checks.get(check) is False
        case['report_field_present'] = field in probe.report
        case['reported_rows'] = probe.report.get(field)
        case['actual_failure_observed'] = any(row.get('status') != 200 or not row.get('exact') for row in case['actual_calls'])
        case['all_rows_retained'] = case['reported_rows'] == [{k:v for k,v in row.items() if k != 'fault_injected'} for row in case['actual_calls']]
        status, value, _ = original_call(subject, resource, test='post_fault_positive_control')
        case['positive_after'] = status == 200 and value.get('record') == probe.oracle[resource]
        if probe.trap:
            trap_lab.stop(probe.manifest, 'decoy', probe.trap['id'])
            trap_lab.remove(probe.manifest, 'decoy', probe.trap['id'])
            probe.trap = None
        result['checks'][method + '_actual_fault_and_recovery'] = all(case.get(k) is True for k in
            ('positive_before', 'paused_observed', 'resumed_observed', 'raised', 'failed_expected_check', 'actual_failure_observed', 'positive_after'))
        result['checks'][method + '_all_failure_rows_retained'] = case['all_rows_retained']
    result['component_result'] = 'PASS' if all(result['checks'].values()) else 'FAIL'
except Exception as error:
    result['error_type'] = type(error).__name__
    (directory / 'fault-error-private.txt').write_text(traceback.format_exc())
finally:
    if probe.manifest:
        # Resume even when an observation fails, before exact owned cleanup.
        for cid in runtime.run('docker', 'container', 'ls', '-aq', '--filter', 'label=io.chakravyuh.instance=' + probe.manifest['instance']).split():
            info = runtime.ensure_owned(probe.manifest, cid)
            if info['State']['Paused']:
                runtime.run('docker', 'unpause', cid)
        if probe.trap:
            trap_lab.stop(probe.manifest, 'decoy', probe.trap['id'])
            trap_lab.remove(probe.manifest, 'decoy', probe.trap['id'])
        images = []
        for cid in runtime.run('docker', 'container', 'ls', '-aq', '--filter', 'label=io.chakravyuh.instance=' + probe.manifest['instance']).split():
            info = runtime.ensure_owned(probe.manifest, cid)
            images.append({'id': cid, 'name': info['Name'], 'image_id': info['Image'], 'configured_image': info['Config']['Image']})
        (directory / 'owned-runtime-images.jsonl').write_text(json.dumps({'project': probe.project,
            'instance': probe.manifest['instance'], 'containers': images, 'status': 'CAPTURED'}) + '\n')
        business_lab.stop(probe.manifest)
    result['probe_report'] = probe.report
    print(json.dumps(result, indent=2))
raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
