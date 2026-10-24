"""Actual backup migration, downgrade refusal and fresh guarded recovery."""

import json
import time
import traceback
import uuid
from pathlib import Path

from chakravyuh import artifact_lab, backup_lab as backup, backup_store as files, business_lab
from chakravyuh import escape_lab as lab, escape_registry as registry, runtime, session_lab, vault_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs


def verify():
    project = 'chakravyuh-netrestore-'+uuid.uuid4().hex[:8]
    source = restored = None
    report = {'component': 'escape-barrier-backup-recovery', 'component_result': 'FAIL',
        'project': project, 'phase': 'bootstrap', 'checks': {}, 'source_inputs': inputs(),
        'product_acceptance': 'NOT TESTED', 'independent_storage': 'NOT TESTED', 'native_linux': 'NOT TESTED'}
    def check(name, condition):
        report['checks'][name] = bool(condition)
        if not condition: raise runtime.RuntimeFailure('network recovery check failed: '+name)
    def denied(name, action):
        try: action(); result = False
        except (runtime.RuntimeFailure, OSError, ValueError): result = True
        check(name, result)
    def login(m):
        credentials = json.loads((Path(m['state_dir'])/'bootstrap-credentials.json').read_text())
        return session_lab.registry(m).login(credentials['user-a'])['token']
    try:
        source = backup.bootstrap(project, artifacts=True)
        backup.prepare(source); artifact_lab.seed(source); backup.start(source)
        state = Path(source['state_dir'])
        expected = json.loads((state/'plaintext-oracle.json').read_text())['customer_a']
        token = login(source)
        check('legacy_positive_legitimate', business_lab.call(source, 'GET', '/customers/a', token=token)[0] == 200)
        report['phase'] = 'legacy_snapshot'
        old = backup.capture(source); report['legacy_snapshot'] = old['snapshot']
        backup.resume(source); business_lab.stop(source)
        lab.enable(source)
        # Whole-deployment down seals Vault. Preserve the existing explicit
        # owner unseal ceremony; network startup never silently unseals keys.
        vault_lab.start(source, vault_only=True); vault_lab.unseal(source)
        lab.start(source)
        lab.require(source, workloads=True)
        stale_project = project+'-downgrade'
        report['phase'] = 'downgrade_refusal'
        denied('valid_legacy_backup_cannot_remove_required_boundary',
            lambda: backup.recover(backup.recovery_context(project), old['snapshot'], stale_project))
        check('downgrade_refused_before_destination_created', not (runtime.ROOT/'.local'/stale_project).exists())
        token = login(source)  # Fresh captured identity; restoration must fence it before expiry.
        guarded = backup.capture(source); report['guarded_backup'] = guarded
        denied('maintenance_cannot_be_bypassed_by_network_start', lambda: lab.start(source))
        # A full owned deployment down during maintenance requires fresh guard
        # creation and policy verification in the audited resume path.
        business_lab.stop(source)
        report['phase'] = 'maintenance_resume'
        vault_lab.start(source, vault_only=True); vault_lab.unseal(source)
        backup.resume(source); lab.require(source, workloads=True)
        status, value, _ = business_lab.call(source, 'GET', '/customers/a', token=token)
        check('maintenance_resume_preserves_identity_and_exact_data', status == 200 and value.get('record') == expected)
        before = {slot: registry.latest(source, slot)['binding'] for slot in ('business-a', 'business-b')}
        report['phase'] = 'fresh_restore'; started = time.monotonic_ns()
        restored = backup.recover(backup.recovery_context(project), guarded['snapshot'], project+'-fresh')
        check('fresh_recovery_requires_barrier', restored.get('escape_enabled') is True)
        check('application_not_started_before_boundary', business_lab.compose(restored, 'ps', '--services').split() == ['vault'])
        denied('generic_start_cannot_bypass_fresh_guard', lambda: business_lab.start(restored))
        lab.start(restored); lab.require(restored, workloads=True)
        new_token = login(restored)
        status, value, _ = business_lab.call(restored, 'GET', '/customers/a', token=new_token)
        check('guarded_restore_exact_plaintext', status == 200 and value.get('record') == expected)
        old_status = business_lab.call(restored, 'GET', '/customers/a', token=token)[0]
        source_status = business_lab.call(source, 'GET', '/customers/a', token=token)[0]
        check('still_valid_source_token_rejected_after_restore', old_status == 403 and source_status == 200)
        after = {slot: registry.latest(restored, slot)['binding'] for slot in ('business-a', 'business-b')}
        check('restored_guard_ids_and_namespaces_are_fresh', all(before[slot]['container_id'] != after[slot]['container_id']
            and before[slot]['namespace'] != after[slot]['namespace'] for slot in before))
        report['restore'] = {'elapsed_ms': (time.monotonic_ns()-started)/1e6, 'old_token_status': old_status,
            'same_token_source_status': source_status,
            'plaintext_sha256': registry.digest(canonical(value['record'])), 'source_bindings': before, 'restored_bindings': after}
        # Owner-custodied requirement also prevents manifest flag downgrade.
        original = (state/'manifest.json').read_bytes()
        try:
            disabled = dict(source, escape_enabled=False)
            files.replace_private(state/'manifest.json', canonical(disabled))
            denied('manifest_flag_cannot_disable_required_barrier', lambda: business_lab.start(disabled))
        finally: files.replace_private(state/'manifest.json', original)
        report['registries'] = []
        for m in (source, restored):
            _, custody = registry.paths(m)
            report['registries'].append({'project': m['project'], 'instance': m['instance'],
                'records': registry.read(m), 'checkpoint': json.loads((custody/'checkpoint.json').read_text()),
                'public_key': (custody/'signing.pub').read_bytes().hex()})
        check('sources_unchanged_during_run', inputs() == report['source_inputs'])
        report['component_result'] = 'PASS'
    except Exception as error:
        report['error_type'] = type(error).__name__
        if source: files.write(Path(source['state_dir'])/'escape-recovery-error.txt', traceback.format_exc().encode())
        report['error'] = 'inspect private escape-recovery-error.txt; failure retained'
    finally:
        cleaned = []
        for m in (restored, source):
            if m:
                business_lab.stop(m)
                cleaned.append({'project': m['project'], 'remaining': runtime.run('docker', 'ps', '-aq',
                    '--filter', 'label=io.chakravyuh.instance='+m['instance']).split()})
        report['cleanup'] = cleaned
    return report


if __name__ == '__main__':
    result = verify(); print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
