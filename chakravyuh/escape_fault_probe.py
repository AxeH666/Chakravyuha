"""Real rule/identity drift and private-custody failures; no mocked enforcement."""

import json
import subprocess
import time
import traceback
import uuid
from pathlib import Path

from chakravyuh import artifact_lab, backup_lab, backup_store as files, business_lab, runtime
from chakravyuh import escape_lab as lab, escape_policy as policy, escape_registry as registry
from chakravyuh.resource_probe import inputs


def verify():
    project = 'chakravyuh-netfault-'+uuid.uuid4().hex[:8]; m = None
    report = {'component': 'escape-native-faults', 'component_result': 'FAIL', 'project': project,
        'checks': {}, 'source_inputs': inputs(), 'product_acceptance': 'NOT TESTED', 'phase': 'bootstrap'}
    def check(name, condition):
        report['checks'][name] = bool(condition)
        if not condition: raise runtime.RuntimeFailure('network fault proof failed: '+name)
    def denied(name, action):
        try: action(); result = False
        except (runtime.RuntimeFailure, OSError, ValueError): result = True
        check(name, result)
    try:
        m = lab.bootstrap(project); backup_lab.prepare(m); artifact_lab.seed(m); lab.start(m)
        state, custody = registry.paths(m)
        guard = lab.guard(m, 'business-a')['Id']; app = lab.container(m, 'business-a')['Id']
        status_script = "import json;print(json.dumps(dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)))"
        actual = json.loads(runtime.run('docker', 'exec', app, 'python', '-c', status_script))
        check('actual_workload_capabilities_zero', int(actual['CapEff'].strip(), 16) == int(actual['CapBnd'].strip(), 16) == 0)
        check('actual_workload_nnp_and_seccomp', actual['NoNewPrivs'].strip() == '1' and actual['Seccomp'].strip() == '2')
        root = json.loads(runtime.run('docker', 'exec', guard, 'python', '-c', status_script))
        check('actual_guard_only_net_admin', int(root['CapEff'].strip(), 16) == int(root['CapBnd'].strip(), 16) == (1 << 12))
        limited = subprocess.run(['docker', 'exec', '--user', f"{m['uid']}:{m['gid']}", guard,
            'nft', 'list', 'table', 'inet', 'chakra_escape'], capture_output=True, timeout=5)
        check('unprivileged_process_cannot_administer_namespace_rules', limited.returncode != 0 and b'Operation not permitted' in limited.stderr)
        report['kernel'] = {name: {key: value[key].strip() for key in ('Uid', 'Gid', 'CapEff', 'CapBnd', 'NoNewPrivs', 'Seccomp')}
            for name, value in (('workload', actual), ('guard', root))}
        before = lab.snapshot(guard)
        # Add a deny rule after the existing final rejection: changes native
        # identity without temporarily weakening the running security boundary.
        runtime.run('docker', 'exec', guard, 'nft', 'add', 'rule', 'inet', 'chakra_escape', 'output', 'counter', 'drop')
        denied('actual_rule_drift_rejected', lambda: lab.require(m, workloads=True))
        lab.apply(m, 'business-a', 'active', guard)
        check('finite_controller_restores_exact_expected_rules', policy.digest(before) == policy.digest(lab.snapshot(guard)))
        malformed = subprocess.run(['docker', 'exec', '-i', guard, 'nft', '-f', '-'],
            input=b'delete table inet chakra_escape\ntable inet chakra_escape { THIS_IS_INVALID }\n', capture_output=True, timeout=5)
        check('invalid_transaction_leaves_previous_enforcement_atomic', malformed.returncode != 0
              and policy.digest(before) == policy.digest(lab.snapshot(guard)))
        key_path = custody/'signing.key'; key = key_path.read_bytes(); key_path.unlink()
        records = registry.read(m)
        try:
            denied('missing_signing_key_refuses_effect', lambda: lab.apply(m, 'business-a', 'quarantine', guard))
            check('missing_key_preserves_prior_verified_policy', registry.read(m) == records
                and policy.digest(before) == policy.digest(lab.snapshot(guard)))
        finally: files.write(key_path, key)
        journal = state/'registry.jsonl'; original = journal.read_bytes()
        try:
            journal.write_bytes(original.replace(guard.encode(), b'0'*64, 1))
            denied('actual_signed_target_tamper_rejected', lambda: lab.apply(m, 'business-a', 'quarantine', guard))
        finally: journal.write_bytes(original)
        try:
            journal.write_bytes(b'\n'.join(original.splitlines()[:-1])+b'\n')
            denied('actual_journal_tail_rollback_rejected', lambda: lab.require(m, workloads=True))
        finally: journal.write_bytes(original)
        report['verified_before_storage_fault'] = {'records': registry.read(m),
            'checkpoint': json.loads((custody/'checkpoint.json').read_text()),
            'public_key': (custody/'signing.pub').read_bytes().hex(), 'instance': m['instance']}
        held = '''import ssl,socket,time
c=ssl.create_default_context(cafile='/run/keys/ca.crt');c.minimum_version=ssl.TLSVersion.TLSv1_3
c.load_cert_chain('/run/keys/business.crt','/run/keys/business.key')
with c.wrap_socket(socket.create_connection(('policy',8443),timeout=2),server_hostname='policy') as s:time.sleep(30)'''
        runtime.run('docker', 'exec', '-d', app, 'python', '-c', held)
        deadline = time.monotonic()+5; sockets = ''
        while time.monotonic() < deadline:
            sockets = runtime.run('docker', 'exec', guard, 'ss', '-H', '-tn', 'state', 'established')
            if sockets: break
            time.sleep(.1)
        check('real_retained_socket_before_storage_fault', bool(sockets))
        # Inject an actual file-system custody fault after a real authorization
        # and before its observation is committed. This wrapper changes fault
        # timing only; Docker and nft enforcement run unchanged.
        original_append = registry.append; checkpoint = custody/'checkpoint.json'
        def append(*args, **kwargs):
            result = original_append(*args, **kwargs)
            if args[1] == 'authorized':
                checkpoint.rename(custody/'checkpoint-before-fault.json'); checkpoint.mkdir(mode=0o700)
            return result
        registry.append = append
        report['phase'] = 'post_effect_storage_failure'
        try:
            denied('post_effect_checkpoint_failure_not_reported_success', lambda: lab.apply(m, 'business-a', 'quarantine', guard,
                expected_workload_id=app))
        finally: registry.append = original_append
        native = lab.snapshot(guard)
        check('native_quarantine_survives_observation_storage_failure', policy.digest(native) == policy.digest(policy.expected('quarantine')))
        after_sockets = runtime.run('docker', 'exec', guard, 'ss', '-H', '-tn', 'state', 'established')
        stopped = runtime.ensure_owned(m, app)['State']
        # A standard Linux kernel may destroy the socket without a stop. The
        # WSL fallback must independently show the exact runtime exited.
        check('real_socket_teardown_survives_storage_failure', not after_sockets)
        if not stopped['Running']:
            check('stopped_fallback_pid_zero_after_storage_failure', stopped['Pid'] == 0 and stopped['Status'] == 'exited')
        denied('unverified_checkpoint_blocks_readiness', lambda: lab.require(m, workloads=True))
        denied('unverified_checkpoint_blocks_operation_reuse', lambda: lab.apply(m, 'business-a', 'active', guard))
        report['fault'] = {'native': native, 'checkpoint_is_directory': checkpoint.is_dir(),
            'before_sockets': sockets, 'after_sockets': after_sockets, 'workload_state': stopped,
            'journal_sha256': registry.digest(journal.read_bytes()), 'success_receipt_returned': False,
            'registry_valid': False, 'reconciliation': 'NOT TESTED; native policy alone does not repair custody'}
        check('sources_unchanged_during_run', inputs() == report['source_inputs'])
        report['component_result'] = 'PASS'
    except Exception as error:
        report['error_type'] = type(error).__name__
        if m: files.write(Path(m['state_dir'])/'escape-fault-error.txt', traceback.format_exc().encode())
        report['error'] = 'inspect private escape-fault-error.txt; failure retained'
    finally:
        if m:
            business_lab.stop(m)
            report['cleanup_verified'] = not runtime.run('docker', 'ps', '-aq', '--filter', 'label=io.chakravyuh.instance='+m['instance'])
    return report


if __name__ == '__main__':
    result = verify(); print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
