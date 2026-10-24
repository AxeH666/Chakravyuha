"""Actual registry-storage/key faults and runtime drift, confined to owned sandboxes."""

import json
import time
import traceback
import uuid

from chakravyuh import backup_store as files, runtime, trap_lab as lab, trap_registry as registry
from chakravyuh.resource_probe import inputs


def verify():
    m = lab.bootstrap('chakravyuh-trap-fault-' + uuid.uuid4().hex[:8])
    state, custody = registry.paths(m)
    result = {'component': 'trap-native-faults', 'component_result': 'FAIL', 'checks': {},
        'project': m['project'], 'source_inputs': inputs(), 'product_acceptance': 'NOT TESTED'}

    def check(name, value):
        result['checks'][name] = bool(value)
        if not value: raise runtime.RuntimeFailure('sandbox fault check failed')

    def denied(call):
        try: call(); return False
        except (OSError, ValueError, runtime.RuntimeFailure): return True

    def ids():
        return runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter',
            'label=io.chakravyuh.instance=' + m['instance']).split()

    try:
        key = custody / 'signing.key'; saved = key.read_bytes(); key.unlink()
        try:
            check('missing_signing_key_create_fails', denied(lambda: lab.create(m, 'decoy')))
            check('failed_registration_leaves_no_container_or_false_event', not ids() and not registry.read(m))
        finally: files.write(key, saved)
        d = lab.create(m, 'decoy')
        before = (state / 'registry.jsonl').read_bytes()
        key.unlink()
        try:
            check('missing_signing_key_stop_fails_before_effect', denied(lambda: lab.stop(m, 'decoy', d['id'])))
            check('unconfirmed_stop_not_claimed', lab.observe(m, d)['State']['Running']
                and (state / 'registry.jsonl').read_bytes() == before)
        finally: files.write(key, saved)
        # Actual Docker update changes the native runtime configuration. The
        # immutable registration must reject it until the owner restores it.
        runtime.run('docker', 'update', '--pids-limit', '33', d['container_id'])
        try:
            check('native_runtime_drift_rejected', denied(lambda: lab.probe(m, 'decoy', d['id'], 'inspect')))
        finally: runtime.run('docker', 'update', '--pids-limit', '32', d['container_id'])
        check('native_runtime_repair_restores_exact_identity', lab.observe(m, d)['State']['Running'])
        # Each operation is serialized under the owner lock. Two simultaneous
        # reset calls with the same expected ID cannot both replace the instance.
        from concurrent.futures import ThreadPoolExecutor
        def reset_once():
            try: return lab.reset(m, 'decoy', d['id'])
            except runtime.RuntimeFailure: return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: reset_once(), range(2)))
        replacements = [value for value in outcomes if value is not None]
        check('concurrent_reset_has_exactly_one_new_generation', len(replacements) == 1
            and replacements[0]['generation'] == 2 and len(ids()) == 1)
        new = replacements[0]
        lab.stop(m, 'decoy', new['id']); lab.remove(m, 'decoy', new['id'])
        check('normal_recovery_after_native_faults', not ids())
        result['registry_entries'] = registry.read(m)
        # A test-only timing wrapper creates a real checkpoint-path outage after
        # start authorization. Docker really starts; completion persistence then
        # fails. No security operation or observation is replaced with a mock.
        original, original_observe = registry.append, lab.observe
        running_observations = []
        checkpoint = custody / 'checkpoint.json'; held = custody / 'checkpoint.held'
        def fault_after_authorization(manifest, action, descriptor, correlation):
            receipt = original(manifest, action, descriptor, correlation)
            if action == 'start_authorized':
                checkpoint.rename(held); checkpoint.mkdir(mode=0o700)
            return receipt
        def observe_real_start(manifest, descriptor):
            info = original_observe(manifest, descriptor)
            if info['State']['Running']:
                running_observations.append({'container_id': info['Id'], 'state': info['State']})
            return info
        registry.append = fault_after_authorization
        lab.observe = observe_real_start
        started = time.monotonic()
        try:
            check('post_start_persistence_failure_reported', denied(lambda: lab.create(m, 'controlled-agent')))
        finally:
            registry.append = original; lab.observe = original_observe
            if checkpoint.is_dir(): checkpoint.rmdir(); held.rename(checkpoint)
        result['post_start_fault_cleanup_ms'] = (time.monotonic() - started)*1000
        result['post_start_native_observations'] = running_observations
        rows = registry.read(m)
        check('post_start_failure_cleans_actual_container_without_false_started_event', not ids()
            and len(running_observations) == 1 and running_observations[0]['state']['Pid'] > 0
            and registry.latest(rows, 'controlled-agent')['action'] == 'start_authorized')
        check('uncertain_generation_not_silently_reused', denied(lambda: lab.create(m, 'controlled-agent')))
        result['final_registry_entries'] = rows
        check('source_inputs_unchanged', result['source_inputs'] == inputs())
        result['component_result'] = 'PASS'
    except Exception as exc:
        result['error_type'] = type(exc).__name__; result['traceback'] = traceback.format_exc()
    finally:
        remaining = ids()
        for cid in remaining:
            runtime.ensure_owned(m, cid); runtime.run('docker', 'rm', '-f', cid)
        result['cleanup'] = {'emergency_removals': len(remaining), 'remaining': ids()}
        if result['cleanup']['remaining']: result['component_result'] = 'FAIL'
    return result


if __name__ == '__main__':
    report = verify(); print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['component_result'] == 'PASS' else 1)
