import base64
import json
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg

from chakravyuh import business_lab as business, resource_lab as lab, runtime, session_lab
from chakravyuh.resource_access import ResourceAccess
from chakravyuh.vault import Client

r = json.loads(Path('/tmp/pr08-independent-resource.json').read_text())
m = runtime.load_manifest(r['project'])
state = Path(m['state_dir'])
report = {'source_head': runtime.run('git', 'rev-parse', 'HEAD'), 'checks': {}, 'role_attempts': []}
checks = report['checks']
access = None
try:
    lab.start(m)
    from chakravyuh import vault_lab
    vault_lab.unseal(m)
    issuers = lab.issuer(m)
    issuer = issuers.scopes['a']
    controller = issuer.controller()
    name = 'one-decrypt-customer_a'
    cases = [
        ('body_role_override', {'role_name': 'one-decrypt-billing_a', 'policies': ['one-decrypt-billing_a']}),
        ('entity_alias_override', {'entity_alias': 'vault-operator'}),
        ('explicit_max_ttl_override', {'explicit_max_ttl': '1h', 'ttl': '1h'}),
        ('mixed_issuer_policy', {'policies': [name, 'crypto-issuer-a']}),
        ('arbitrary_token_id', {'id': 'review-' + secrets.token_hex(24)}),
        ('no_explicit_policy', {'policies': []}),
    ]
    for label, changes in cases:
        payload = dict(policies=[name], num_uses=1, ttl='30s', renewable=False, no_default_policy=True)
        payload.update(changes)
        status, value, _ = controller.call('POST', 'auth/token/create/' + name, payload)
        auth = value.get('auth')
        bounded = bool(auth and auth.get('policies') == [name] and auth.get('token_policies') == [name]
            and auth.get('num_uses') == 1 and auth.get('renewable') is False and auth.get('orphan') is False
            and auth.get('token_type') == 'service' and 0 < auth.get('lease_duration', 0) <= 30)
        report['role_attempts'].append({'case': label, 'status': status, 'credential_returned': bool(auth), 'bounded': bounded})
        if auth:
            issuer.revoke(auth['accessor'])
    checks['additional_native_role_overrides_denied_or_bounded'] = all(
        (x['status'] in (400, 403) and not x['credential_returned']) or (x['status'] == 200 and x['bounded'])
        for x in report['role_attempts'])

    registry = session_lab.registry(m)
    bootstrap = json.loads((state / 'bootstrap-credentials.json').read_text())
    def login():
        status, credential, _ = session_lab.request(m, 'POST', '/login', body={'bootstrap_token': bootstrap['user-a']})
        assert status == 201
        return credential
    access = ResourceAccess(registry, dict(business.db_config(m), user='resource_controller',
        password=(state / 'resource-controller.password').read_text()), issuers)
    credential = login()
    operation = registry.begin_operation(credential['token'])
    issued, release = threading.Event(), threading.Event()
    capture = {}
    original_issue = issuers.issue
    def held_issue(*args, **kwargs):
        auth = original_issue(*args, **kwargs)
        capture['auth'] = auth
        issued.set()
        if not release.wait(3):
            raise runtime.RuntimeFailure('review barrier timed out')
        return auth
    issuers.issue = held_issue
    def prepare():
        try:
            with registry.guard(credential['token']) as identity:
                return access.prepare(identity, operation, 'customer_a', 'read', None)
        except runtime.RuntimeFailure:
            return None
    with psycopg.connect(**business.db_config(m), autocommit=True) as owner, ThreadPoolExecutor(max_workers=2) as workers:
        preparing = workers.submit(prepare)
        assert issued.wait(3)
        before, _, _ = issuer.controller().call('POST', 'auth/token/lookup-accessor', {'accessor': capture['auth']['accessor']})
        checks['concurrent_prepare_issued_actual_live_child'] = before == 200
        closing = workers.submit(access.close, operation)
        deadline = time.monotonic() + .3
        waiting = False
        while time.monotonic() < deadline:
            waiting = owner.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='resource_controller' AND wait_event_type='Lock' AND query LIKE 'UPDATE business.capabilities SET closed=true%')").fetchone()[0]
            if waiting:
                break
            time.sleep(.005)
        checks['close_waits_for_actual_preparation_lock'] = waiting and not closing.done()
        release.set()
        result = preparing.result(timeout=3)
        receipt = closing.result(timeout=3)
        issuers.issue = original_issue
        native = owner.execute('SELECT closed,used FROM business.capabilities WHERE operation=%s', (operation,)).fetchone()
        checks['concurrent_close_fences_preparation_without_false_effect'] = native == (True, False) and receipt is None
        ciphertext = owner.execute("SELECT payload FROM business.records WHERE resource='customer_a'").fetchone()[0]
    status, value, _ = Client(m, 'business-a', token=capture['auth']['client_token']).call('POST', 'transit/decrypt/customer_a', ciphertext)
    checks['concurrent_close_rejects_captured_child_before_expiry'] = status == 403 and 'plaintext' not in value.get('data', {})
    registry.finish_operation(operation)
    revoked = session_lab.request(m, 'POST', '/revoke', body={'family': credential['family']}, identity='operator')[1]
    checks['reconciled_preparation_then_allows_confirmed_revocation'] = revoked['registry_state'] == 'revoked' and revoked['active_operations'] == 0

    credential = login()
    operation = registry.begin_operation(credential['token'])
    with registry.guard(credential['token']) as identity:
        headers, _, _ = access.prepare(identity, operation, 'customer_a', 'read', None)
    def attempted_expired_effect():
        try:
            with psycopg.connect(**business.db_config(m, role='app_a')) as db:
                db.execute('SELECT * FROM business.perform(%s,%s,NULL)', (operation, headers['X-Chakra-Data-Capability']))
            return False
        except psycopg.errors.InsufficientPrivilege:
            return True
    with psycopg.connect(**business.db_config(m), autocommit=True) as owner, ThreadPoolExecutor(max_workers=1) as worker:
        owner.execute("UPDATE business.capabilities SET expires_at=clock_timestamp()+interval '100 milliseconds' WHERE operation=%s", (operation,))
        owner.execute('BEGIN')
        owner.execute('SELECT operation FROM business.capabilities WHERE operation=%s FOR UPDATE', (operation,))
        attempting = worker.submit(attempted_expired_effect)
        deadline = time.monotonic() + .3
        waiting = False
        while time.monotonic() < deadline:
            owner.execute('SELECT pg_stat_clear_snapshot()')
            waiting = owner.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='app_a' AND wait_event_type='Lock' AND query LIKE 'SELECT * FROM business.perform%')").fetchone()[0]
            if waiting:
                break
            time.sleep(.005)
        checks['expiry_probe_observes_actual_native_lock_wait'] = waiting
        time.sleep(.2)
        owner.execute('COMMIT')
        checks['native_expiry_rechecked_after_capability_lock_wait'] = attempting.result(timeout=3)
        checks['expired_attempt_has_no_native_receipt'] = owner.execute('SELECT count(*) FROM business.receipts WHERE operation=%s', (operation,)).fetchone()[0] == 0
    access.close(operation)
    registry.finish_operation(operation)
    checks['sources_still_exact_reviewed_head'] = runtime.run('git', 'rev-parse', 'HEAD') == report['source_head']
    report['result'] = 'PASS' if all(checks.values()) else 'FAIL'
except Exception as exc:
    report['result'], report['failure_type'] = 'FAIL', type(exc).__name__
finally:
    if access is not None:
        access.pool.close()
    business.stop(m)
    report['cleanup'] = 'owned containers removed; private state retained'
    Path('/tmp/pr08-independent-extra.json').write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
