"""Actual forged-reply, ciphertext-substitution and held-transaction probes."""
import hashlib
import http.client
import json
import time
import uuid
from pathlib import Path
import psycopg
from chakravyuh import resource_lab as lab, business_lab as business, session_lab, runtime
from chakravyuh.authorization import tls_context
from chakravyuh.resource_access import ResourceAccess

def integration():
    inputs = [*sorted((runtime.ROOT / 'chakravyuh').glob('*.py')), *sorted((runtime.ROOT / 'runtime').glob('*')), runtime.ROOT / 'tests/fixtures/resource_rogue.py', runtime.ROOT / 'uv.lock']
    source_inputs = {str(p.relative_to(runtime.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs if p.is_file()}
    m = lab.bootstrap('chakravyuh-resource-hostile-' + uuid.uuid4().hex[:8])
    state = Path(m['state_dir'])
    report = {'project': m['project'], 'result': 'FAIL', 'phase': 'startup', 'modes': {}, 'checks': {},
        'product_acceptance': 'NOT TESTED', 'full_G02': 'NOT TESTED'}
    report['source_inputs'] = source_inputs
    checks = report['checks']
    rogue = None
    original = None
    try:
        lab.prepare(m)
        lab.start(m)
        bootstraps = json.loads((state / 'bootstrap-credentials.json').read_text())
        original = business.compose(m, 'ps', '-q', 'business-a')
        runtime.ensure_owned(m, original)
        runtime.run('docker', 'stop', '-t', '3', original)
        context = tls_context(state / 'pki', 'client')
        script = (runtime.ROOT / 'tests/fixtures/resource_rogue.py').read_text()

        def audit_decrypts():
            return sum((x.get('type') == 'request' and x.get('request', {}).get('path') == 'transit/decrypt/customer_a' for x in map(json.loads, (state / 'vault-audit/audit.jsonl').read_text().splitlines())))
        for mode in ('fabricate', 'substitute', 'uncommitted'):
            report['phase'] = mode
            auth = session_lab.request(m, 'POST', '/login', body={'bootstrap_token': bootstraps['user-a']})[1]
            rogue = business.compose(m, 'run', '-d', '--no-deps', '--use-aliases', '--service-ports', '-e', 'CHAKRA_RESOURCE_ATTACK=' + mode, 'business-a', 'python', '-c', script).splitlines()[-1]
            runtime.ensure_owned(m, rogue)
            deadline = time.monotonic() + 15
            while True:
                try:
                    conn = http.client.HTTPSConnection('localhost', m['ports']['business-a'], context=context, timeout=0.5)
                    conn.connect()
                    conn.close()
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.1)
            before = audit_decrypts()
            status, value, _ = business.call(m, 'GET', '/customers/a', token=auth['token'])
            captured = json.loads(runtime.run('docker', 'exec', rogue, 'cat', '/tmp/resource-attack-control/captured.json'))
            (state / f'hostile-{mode}-private.json').write_text(json.dumps(captured))
            (state / f'hostile-{mode}-private.json').chmod(384)
            checks[mode + '_cannot_return_fabricated_or_uncommitted_plaintext'] = status == 503 and 'record' not in value and ('untrusted_extra_field' not in value)
            checks[mode + '_does_not_reach_decrypt'] = audit_decrypts() == before
            checks[mode + '_app_never_receives_vault_token'] = captured['vault_token_present'] is False
            revoked = session_lab.request(m, 'POST', '/revoke', body={'family': auth['family']}, identity='operator')[1]
            report['modes'][mode] = {'http_status': status, 'registry_state': revoked['registry_state'], 'active_operations': revoked['active_operations']}
            if mode == 'uncommitted':
                checks['uncommitted_effect_blocks_successful_revocation_claim'] = revoked['registry_state'] == 'revoking' and revoked['active_operations'] == 1
                runtime.run('docker', 'exec', rogue, 'touch', '/tmp/resource-attack-control/release')
                deadline = time.monotonic() + 5
                while True:
                    try:
                        ended = runtime.run('docker', 'exec', rogue, 'cat', '/tmp/resource-attack-control/transaction-ended')
                        break
                    except runtime.RuntimeFailure:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(0.1)
                checks['held_effect_actually_commits_after_release'] = ended == 'committed'
                registry = session_lab.registry(m)
                access = ResourceAccess(registry, dict(business.db_config(m), user='resource_controller', password=(state / 'resource-controller.password').read_text()), lab.issuer(m))
                try:
                    receipt = access.close(captured['operation'])
                    registry.finish_operation(captured['operation'])
                    checks['independent_reconciliation_matches_actual_receipt'] = bool(receipt) and (
                        receipt.resource, receipt.action, receipt.status) == ('customer_a', 'read', 200)
                finally:
                    access.pool.close()
                revoked = session_lab.request(m, 'POST', '/revoke', body={'family': auth['family']}, identity='operator')[1]
                checks['only_verified_fences_allow_final_revocation'] = revoked['registry_state'] == 'revoked' and revoked['active_operations'] == 0
            else:
                checks[mode + '_rejected_response_leaves_no_active_authority'] = revoked['registry_state'] == 'revoked' and revoked['active_operations'] == 0
            try:
                with psycopg.connect(**business.db_config(m, role='app_a')) as db:
                    db.execute('SELECT * FROM business.perform(%s,%s,NULL)', (captured['operation'], captured['capability']))
                checks[mode + '_captured_capability_reuse_denied'] = False
            except psycopg.errors.InsufficientPrivilege:
                checks[mode + '_captured_capability_reuse_denied'] = True
            checks[mode + '_revoked_session_denied'] = business.call(m, 'GET', '/customers/a', token=auth['token'])[0] == 403
            runtime.run('docker', 'stop', '-t', '3', rogue)
            runtime.ensure_owned(m, rogue)
            runtime.run('docker', 'rm', rogue)
            rogue = None
        runtime.run('docker', 'start', original)
        auth = session_lab.request(m, 'POST', '/login', body={'bootstrap_token': bootstraps['user-a']})[1]
        deadline = time.monotonic() + 10
        while True:
            try:
                status, value, _ = business.call(m, 'GET', '/customers/a', token=auth['token'])
                if status == 200:
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise runtime.RuntimeFailure('restored app unavailable')
            time.sleep(0.1)
        checks['legitimate_work_recovers_with_exact_data'] = value['record'] == json.loads((state / 'plaintext-oracle.json').read_text())['customer_a']
        # Crash-table row 1: registration committed (phase=preparing, initial
        # context) with no capability and no journaled authority, then the
        # executor died. Reconciliation must complete the lifecycle so the
        # revocation drain terminates — never wedge the family in 'revoking'.
        row1_registry = session_lab.registry(m)
        row1_auth = session_lab.request(m, 'POST', '/login', body={'bootstrap_token': bootstraps['service-a']})[1]
        row1_operation = row1_registry.begin_operation(row1_auth['token'],
            {'target': 'customer_a', 'action': 'read', 'phase': 'preparing'})
        row1_access = ResourceAccess(row1_registry, dict(business.db_config(m), user='resource_controller',
            password=(state / 'resource-controller.password').read_text()), lab.issuer(m))
        try:
            row1_receipt = row1_access.close(row1_operation)
        finally:
            row1_access.pool.close()
        row1_revoked = session_lab.request(m, 'POST', '/revoke', body={'family': row1_auth['family']}, identity='operator')[1]
        checks['row1_crash_without_capability_completes_lifecycle'] = (
            row1_receipt is None and row1_revoked['registry_state'] == 'revoked'
            and row1_revoked['active_operations'] == 0)
        checks['row1_recovery_emits_no_receipt'] = not row1_receipt
        checks['sources_unchanged_during_run'] = all((hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest() == digest for name, digest in source_inputs.items()))
        report['phase'] = 'complete'
        report['result'] = 'PASS' if all(checks.values()) else 'FAIL'
    except Exception as exc:
        report['failure_type'] = type(exc).__name__
        (state / 'hostile-error-private.txt').write_text(str(exc))
        (state / 'hostile-error-private.txt').chmod(384)
    finally:
        try:
            if rogue:
                runtime.ensure_owned(m, rogue)
                runtime.run('docker', 'stop', '-t', '3', rogue)
                runtime.run('docker', 'rm', rogue)
            business.stop(m)
            report['cleanup'] = 'owned containers removed'
        except Exception as exc:
            report['cleanup'] = type(exc).__name__
            report['result'] = 'FAIL'
        (state / 'hostile-smoke.json').write_text(json.dumps(report))
        (state / 'hostile-smoke.json').chmod(384)
    return report
if __name__ == '__main__':
    result = integration()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['result'] == 'PASS' else 1)
