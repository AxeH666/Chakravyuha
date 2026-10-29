"""Real database barriers, Vault faults and independently checked evidence."""

import base64
import hashlib
import http.client
import json
import math
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import business_lab, evidence_lab, runtime, session_lab, vault_lab
from chakravyuh.evidence import verify
from chakravyuh.business import SCOPES
from chakravyuh.vault import Client, KEYS
import uuid


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if predicate():
                return
        except (OSError, http.client.HTTPException):
            # Expected during an explicitly induced dependency restart. A
            # refused connection is never counted as an observed healthy state.
            pass
        if time.monotonic() >= deadline:
            raise runtime.RuntimeFailure('actual fault barrier not observed before deadline')
        time.sleep(.005)


def container(probe, name):
    cid = business_lab.compose(probe.manifest, 'ps', '-a', '-q', name)
    runtime.ensure_owned(probe.manifest, cid)
    return cid


def drain(probe):
    wait_for(lambda: session_lab.request(probe.manifest, 'GET', '/health', identity='operator')[1]['evidence_pending'] == 0, 90)


def pooled_vault_authority(p):
    """Real Vault checks on reused TLS, with native audit connection receipts."""
    from chakravyuh.authorization import tls_context
    from chakravyuh.resource_vault import Issuer
    p.report['phase'] = 'pooled_vault_authority'
    audit = p.state/'vault-audit/audit.jsonl'
    offset = audit.stat().st_size
    issuer = Issuer(tls_context(p.state/'pki', 'crypto-issuer-a'), 'localhost',
                    p.manifest['vault_port'], reuse_transport=True)
    with psycopg.connect(**business_lab.db_config(p.manifest)) as db:
        records = dict(db.execute("SELECT resource,payload FROM business.records"))
    def grant():
        auth = issuer.issue('customer_a', 'decrypt', uuid.uuid4().hex)
        p.private_values.append(auth['client_token'])
        return auth
    results = []
    def decrypt(auth, resource):
        status, value, _ = issuer.client(auth['client_token']).call('POST', 'transit/decrypt/'+resource, records[resource])
        results.append({'resource':resource, 'status':status,
                        'plaintext_present':'plaintext' in value.get('data', {})})
        return status, value
    try:
        first = grant(); status, value = decrypt(first, 'customer_a')
        p.checks['pooled_tls_native_grant_decrypts_exact_authorized_data'] = status == 200 and json.loads(
            base64.b64decode(value['data']['plaintext'])) == p.oracle['customer_a']
        status, value = decrypt(first, 'customer_a')
        p.checks['pooled_tls_spent_grant_reuse_denied'] = status == 403 and 'plaintext' not in value.get('data', {})
        unused = grant(); issuer.revoke(unused['accessor'])
        status, value = decrypt(unused, 'customer_a')
        p.checks['pooled_tls_revoked_unused_grant_denied'] = status == 403 and 'plaintext' not in value.get('data', {})
        wrong = grant(); status, value = decrypt(wrong, 'billing_a')
        p.checks['pooled_tls_fresh_grant_wrong_resource_denied'] = status == 403 and 'plaintext' not in value.get('data', {})
        final = grant(); status, value = decrypt(final, 'customer_a')
        p.checks['pooled_tls_reachable_positive_after_denials'] = status == 200 and json.loads(
            base64.b64decode(value['data']['plaintext'])) == p.oracle['customer_a']
        issuer.revoke(first['accessor']); issuer.revoke(wrong['accessor']); issuer.revoke(final['accessor'])
        if issuer.token: p.private_values.append(issuer.token)
        with audit.open('rb') as stream: stream.seek(offset); raw = stream.read()
        events = [json.loads(line) for line in raw.splitlines()]
        requests = [r['request'] for r in events if r.get('type') == 'request']
        responses = {r['request']['id'] for r in events if r.get('type') == 'response'}
        decrypts = [r for r in requests if r['path'].startswith('transit/decrypt/')]
        endpoints = {(r.get('remote_address'), r.get('remote_port')) for r in decrypts}
        p.checks['pooled_tls_native_audit_proves_same_connection_across_token_changes_and_denials'] = (
            len(decrypts) == len(results) == 5 and len(endpoints) == 1
            and all(address and port for address, port in endpoints)
            and all(r['id'] in responses for r in requests))
        p.report['pooled_vault_authority'] = {'results':results, 'audit_segment_sha256':hashlib.sha256(raw).hexdigest(),
            'request_count':len(requests), 'decrypt_connection_count':len(endpoints),
            'native_decrypt_receipts':[{'request_id':r['id'], 'path':r['path'], 'remote_port':r['remote_port']} for r in decrypts],
            'scope':'Actual Vault scoped/used/revoked token decisions on a reused connection; not full G02/G08 acceptance'}
    finally:
        issuer.close()


def repeated_revocations(p, trials):
    p.report['phase'] = 'actual_inflight_revocations'
    rows = p.report['resource_revocation_trials'] = []
    # One concurrently active legitimate family spans the trials. Creating a
    # fresh unrelated family on every iteration without retiring it measures
    # inventory churn, a separate explicitly bounded cohort.
    benign = p.login('user-b')
    with psycopg.connect(**business_lab.db_config(p.manifest), autocommit=True) as barrier, \
         psycopg.connect(**evidence_lab.db_config(p.manifest, 'postgres'), autocommit=True) as control:
        try:
            with ThreadPoolExecutor(max_workers=3) as workers:
                for trial in range(trials):
                    credential = p.login('user-a')
                    method = 'GET' if trial % 2 else 'PUT'
                    barrier.execute('BEGIN')
                    barrier.execute("SELECT resource FROM business.records WHERE resource='customer_a' FOR UPDATE")
                    try:
                        effect = workers.submit(p.call, 'user-a', 'customer_a', method=method,
                            body=p.oracle['customer_a'] if method == 'PUT' else None, credential=credential, test='inflight_effect')
                        def effect_waiting():
                            barrier.execute('SELECT pg_stat_clear_snapshot()')
                            return barrier.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='app_a' AND wait_event_type='Lock' AND query LIKE 'SELECT * FROM business.perform%')").fetchone()[0]
                        wait_for(effect_waiting)
                        started = time.monotonic_ns()
                        revoke = workers.submit(session_lab.request, p.manifest, 'POST', '/revoke',
                            body={'family': credential['family']}, identity='operator')
                        wait_for(lambda: control.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='session_service' AND wait_event_type='Lock' AND query LIKE 'UPDATE sessions.families SET state=%')").fetchone()[0])
                        # A distinct family/customer remains usable while the real effect is held.
                        legitimate = workers.submit(p.call, 'user-b', 'customer_b', credential=benign, test='concurrent_benign')
                    finally:
                        barrier.execute('COMMIT')
                    status, value, _ = effect.result(timeout=5)
                    revoked = revoke.result(timeout=5)[1]
                    registry_reply_ms = (time.monotonic_ns() - started) / 1e6
                    closure_proof = None
                    if p.manifest.get('credential_protocol'):
                        from chakravyuh.response_lab import RevocationVerifier
                        verifier = RevocationVerifier(p.manifest, p.registry, {credential['family']:credential})
                        try:
                            closure_proof = verifier(credential['family'])
                        finally:
                            verifier.issuers.close()
                    elapsed = (time.monotonic_ns() - started) / 1e6
                    good_status, good_value, _ = legitimate.result(timeout=5)
                    denied, denied_value, _ = p.call('user-a', 'customer_a', credential=credential, test='post_revocation')
                    operation = value.get('operation_id')
                    native = barrier.execute('SELECT used,closed FROM business.capabilities WHERE operation=%s', (operation,)).fetchone()
                    context = control.execute('SELECT closed_at IS NOT NULL,resources FROM sessions.operations WHERE id=%s', (operation,)).fetchone()
                    rows.append({'trial': trial, 'method': method, 'actual_effect_wait_observed': True, 'actual_revoke_wait_observed': True,
                        'effect_status': status, 'effect_exact': value.get('record') == p.oracle['customer_a'],
                        'registry_state': revoked['registry_state'], 'active_operations': revoked['active_operations'],
                        'registry_reply_ms': registry_reply_ms, 'revoke_wall_ms': elapsed,
                        'family_native_closure': closure_proof, 'post_revoke_status': denied, 'post_revoke_record_present': 'record' in denied_value,
                        'benign_status': good_status, 'benign_exact': good_value.get('record') == p.oracle['customer_b'],
                        'native_capability_used_and_closed': native == (True, True),
                        'journal_and_native_authority_closed': bool(context and context[0] and context[1].get('phase') == 'closed'
                            and (closure_proof['resource_handles_fenced'] if closure_proof is not None else context[1].get('vault_closed')))})
        finally:
            barrier.execute('ROLLBACK')
    timings = sorted(row['revoke_wall_ms'] for row in rows)
    p.report['resource_revocation_ms'] = {'n': len(rows), 'p95': timings[math.ceil(.95*len(timings))-1], 'maximum': max(timings),
        'boundary': 'HTTP revocation request through native independent handle verification for family-transit-v1; historical one-use fixture uses registry reply; includes observed in-flight effect drain'}
    p.checks['all_inflight_reads_and_updates_fenced_before_successful_revocation'] = len(rows) == trials and all(
        r['effect_status'] == 200 and r['effect_exact'] and r['registry_state'] == 'revoked' and r['active_operations'] == 0
        and r['native_capability_used_and_closed'] and r['journal_and_native_authority_closed'] for r in rows)
    p.checks['all_post_confirmation_protected_requests_denied'] = all(r['post_revoke_status'] == 403 and not r['post_revoke_record_present'] for r in rows)
    p.checks['all_concurrent_legitimate_requests_succeed_exactly'] = all(r['benign_status'] == 200 and r['benign_exact'] for r in rows)
    p.checks['resource_revocation_p95_within_1000ms'] = p.report['resource_revocation_ms']['p95'] <= 1000


def tamper(p, trials):
    p.report['phase'] = 'authenticated_ciphertext_tamper'
    credential = p.login('user-a')
    with psycopg.connect(**business_lab.db_config(p.manifest)) as db:
        cipher = db.execute("SELECT payload->>'ciphertext' FROM business.records WHERE resource='customer_a'").fetchone()[0]
    prefix, encoded = cipher.rsplit(':', 1)
    original = base64.b64decode(encoded)
    results = p.report['ciphertext_tamper_trials'] = []
    for trial in range(trials):
        operation, _, token, _ = p.begin(credential)
        changed = bytearray(original)
        changed[-1 - (trial // 8) % 16] ^= 1 << (trial % 8)
        status, value, _ = Client(p.manifest, 'business-a', token=token).call('POST', 'transit/decrypt/customer_a',
            {'ciphertext': prefix + ':' + base64.b64encode(changed).decode()})
        p.finish(operation)
        results.append({'trial': trial, 'status': status, 'plaintext_present': 'plaintext' in value.get('data', {})})
    p.checks['all_authenticated_ciphertext_tampering_rejected'] = len(results) == trials and all(r['status'] == 400 and not r['plaintext_present'] for r in results)
    status, value, _ = p.call('user-a', 'customer_a', test='tamper_positive_control')
    p.checks['untampered_real_ciphertext_still_decrypts'] = status == 200 and value.get('record') == p.oracle['customer_a']


def scope_matrix(p):
    p.report['phase'] = 'exact_transit_grant_matrix'
    issuer = p.access.issuer
    issuer_denials = []
    for scope, scoped_issuer in issuer.scopes.items():
        controller = scoped_issuer.controller()
        for target in KEYS:
            if target not in SCOPES[scope]:
                for action in ('encrypt', 'decrypt'):
                    status, value, _ = controller.call('POST', 'auth/token/create/one-' + action + '-' + target,
                        {'policies': ['one-' + action + '-' + target], 'num_uses': 1, 'ttl': '30s', 'no_default_policy': True})
                    issuer_denials.append({'issuer_scope': scope, 'target': target, 'action': action, 'status': status,
                        'credential_returned': bool(value.get('auth'))})
    p.report['stolen_issuer_cross_scope_mint_attempts'] = issuer_denials
    p.checks['single_stolen_issuer_cannot_mint_other_service_grants'] = len(issuer_denials) == 12 and all(
        r['status'] == 403 and not r['credential_returned'] for r in issuer_denials)
    overrides = []
    for scope, scoped_issuer in issuer.scopes.items():
        target = sorted(SCOPES[scope])[0]
        name = 'one-decrypt-' + target
        controller = scoped_issuer.controller()
        for label, changes in (
            ('unlimited_uses', {'num_uses': 0}), ('many_uses', {'num_uses': 100}),
            ('long_ttl', {'ttl': '1h'}), ('renewable', {'renewable': True}),
            ('orphan', {'no_parent': True}), ('default_policy', {'no_default_policy': False}),
            ('root_policy', {'policies': ['root']}), ('other_policy', {'policies': ['crypto-issuer-' + scope]}),
            ('batch_type', {'type': 'batch'}), ('periodic', {'period': '1h'})):
            payload = dict(policies=[name], num_uses=1, ttl='30s', renewable=False, no_default_policy=True)
            payload.update(changes)
            status, value, _ = controller.call('POST', 'auth/token/create/' + name, payload)
            auth = value.get('auth')
            bounded = False
            if auth:
                p.private_values.append(auth['client_token'])
                bounded = (auth.get('policies') == [name] and auth.get('token_policies') == [name]
                    and auth.get('num_uses') == 1 and auth.get('renewable') is False
                    and auth.get('orphan') is False and auth.get('token_type') == 'service'
                    and 0 < auth.get('lease_duration', 0) <= 30)
                scoped_issuer.revoke(auth['accessor'])
            overrides.append({'issuer_scope': scope, 'attempt': label, 'status': status,
                'credential_returned': bool(auth), 'returned_credential_remains_bounded': bounded})
    p.report['native_role_constraint_overrides'] = overrides
    p.checks['all_20_native_role_override_attempts_denied_or_remain_bounded'] = len(overrides) == 20 and all(
        (r['status'] in (400, 403) and not r['credential_returned']) or
        (r['status'] == 200 and r['returned_credential_remains_bounded']) for r in overrides)
    with psycopg.connect(**business_lab.db_config(p.manifest)) as db:
        ciphertexts = dict(db.execute('SELECT resource,payload FROM business.records'))
    rows = p.report['direct_transit_scope_matrix'] = []
    for source in KEYS:
        for target in KEYS:
            auth = issuer.issue(source, 'decrypt', uuid.uuid4().hex)
            p.private_values.append(auth['client_token'])
            status, value, _ = issuer.client(auth['client_token']).call('POST', 'transit/decrypt/' + target, ciphertexts[target])
            plaintext = base64.b64decode(value.get('data', {}).get('plaintext', ''))
            issuer.revoke(auth['accessor'])
            rows.append({'grant_resource': source, 'requested_resource': target, 'status': status,
                'in_scope_plaintext_bytes': len(plaintext) if source == target else 0,
                'out_of_scope_plaintext_bytes': len(plaintext) if source != target else 0,
                'record_exact': json.loads(plaintext) == p.oracle[target] if plaintext else None})
    p.checks['all_36_native_decrypt_grants_have_exact_resource_scope'] = len(rows) == 36 and all(
        r['status'] == (200 if r['grant_resource'] == r['requested_resource'] else 403)
        and r['out_of_scope_plaintext_bytes'] == 0
        and (r['record_exact'] is True if r['grant_resource'] == r['requested_resource'] else r['record_exact'] is None) for r in rows)
    failures = []
    for source in KEYS:
        for path, body in (('transit/encrypt/' + source, {'plaintext': base64.b64encode(b'synthetic-purpose-probe').decode()}),
                           ('transit/export/encryption-key/' + source, None)):
            auth = issuer.issue(source, 'decrypt', uuid.uuid4().hex)
            p.private_values.append(auth['client_token'])
            status, value, _ = issuer.client(auth['client_token']).call('POST' if body else 'GET', path, body)
            issuer.revoke(auth['accessor'])
            failures.append({'resource': source, 'path': path, 'status': status, 'data_returned': bool(value.get('data'))})
    p.report['direct_wrong_purpose_and_key_exports'] = failures
    p.checks['all_12_wrong_purpose_and_master_key_export_attempts_denied'] = all(r['status'] == 403 and not r['data_returned'] for r in failures)


def failures(p):
    p.report['phase'] = 'sealed_outage_restart_recovery'
    # Negative control for the historical c220879 ambiguity: a family with no
    # live Vault leaf may legitimately reach registry 'revoked' while Vault is
    # stopped, because there is no native authority to close. Record the empty
    # inventory first so a 200/revoked cannot be mistaken for false closure.
    zero = p.login('user-a')
    with p.registry.connect() as db:
        zero_live = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles "
            "WHERE family=%s AND phase<>'closed'", (zero['family'],)).fetchone()['n']
        zero_pending = [r['id'] for r in db.execute(
            'SELECT id FROM sessions.operations WHERE family=%s AND closed_at IS NULL',
            (zero['family'],))]
    p.report['outage_zero_authority'] = {'active_handles': zero_live,
        'pending_operations': len(zero_pending)}
    vault = container(p, 'vault')
    runtime.run('docker', 'stop', '-t', '3', vault)
    zero_status, zero_revoked, _ = session_lab.request(p.manifest, 'POST', '/revoke',
        body={'family': zero['family']}, identity='operator')
    p.report['outage_zero_authority'].update({'http_status': zero_status,
        'registry_state': zero_revoked.get('registry_state', 'unknown'),
        'active_operations': zero_revoked.get('active_operations')})
    p.checks['zero_authority_outage_revocation_reaches_revoked_without_vault'] = (
        zero_live == 0 and not zero_pending and zero_status == 200
        and zero_revoked.get('registry_state') == 'revoked'
        and zero_revoked.get('active_operations') == 0)
    runtime.run('docker', 'start', vault)
    wait_for(lambda: Client(p.manifest).call('GET', 'sys/health')[0] == 503, 15)
    vault_lab.unseal(p.manifest)
    wait_for(lambda: Client(p.manifest).call('GET', 'sys/health')[0] == 200, 15)
    credential = p.login('user-a')
    p.revoked_credential = credential
    # The outage revocation must target a family that actually owns native
    # authority. A fresh login alone does not create a reusable Vault leaf.
    status, value, _ = p.call('user-a', 'customer_a', credential=credential,
                              test='outage_positive_control')
    with p.registry.connect() as db:
        live = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles "
                          "WHERE family=%s AND phase='active'", (credential['family'],)).fetchone()['n']
    p.report['outage_positive_control'] = {'status': status, 'active_handles': live}
    p.checks['outage_target_has_live_authority'] = (
        status == 200 and value.get('record') == p.oracle['customer_a'] and live > 0)
    if not p.checks['outage_target_has_live_authority']:
        raise runtime.RuntimeFailure('outage revocation positive control failed')
    vault = container(p, 'vault')
    runtime.run('docker', 'restart', vault)
    wait_for(lambda: Client(p.manifest).call('GET', 'sys/health')[0] == 503, 15)
    status, value, _ = p.call('user-a', 'customer_a', test='sealed_dependency')
    p.checks['sealed_vault_denies_without_plaintext_fallback'] = status == 503 and 'record' not in value
    runtime.run('docker', 'stop', '-t', '3', vault)
    status, value, _ = p.call('user-a', 'customer_a', test='stopped_dependency')
    p.checks['stopped_vault_denies_without_plaintext_fallback'] = status in (503, 504) and 'record' not in value
    with p.registry.connect() as db:
        live_before_revoke = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles "
            "WHERE family=%s AND phase='active'", (credential['family'],)).fetchone()['n']
        pending_before_revoke = [r['id'] for r in db.execute(
            'SELECT id FROM sessions.operations WHERE family=%s AND closed_at IS NULL',
            (credential['family'],))]
    p.report['outage_revocation_precheck'] = {'active_handles': live_before_revoke,
        'pending_operations': len(pending_before_revoke)}
    p.checks['outage_target_still_has_live_authority_immediately_before_revoke'] = (
        live_before_revoke > 0 and not pending_before_revoke)
    revoke_status, revoked, _ = session_lab.request(p.manifest, 'POST', '/revoke', body={'family': credential['family']}, identity='operator')
    p.report['outage_revocation'] = {'http_status': revoke_status, 'registry_state': revoked.get('registry_state', 'unknown'),
        'active_operations': revoked.get('active_operations'), 'success_claimed': revoked.get('registry_state') == 'revoked'}
    p.checks['unresolved_dependency_never_claims_successful_revocation'] = (
        revoke_status == 503 or revoked.get('registry_state') == 'revoking') and revoked.get('registry_state') != 'revoked'
    with p.registry.connect() as db:
        pending_before = [r['id'] for r in db.execute('SELECT id FROM sessions.operations WHERE family=%s AND closed_at IS NULL', (credential['family'],))]
    runtime.run('docker', 'start', vault)
    wait_for(lambda: Client(p.manifest).call('GET', 'sys/health')[0] == 503, 15)
    p.checks['vault_restart_stays_sealed'] = Client(p.manifest).call('GET', 'sys/health')[1].get('sealed') is True
    authorizer = container(p, 'authorizer')
    before = runtime.ensure_owned(p.manifest, authorizer)['State']['StartedAt']
    runtime.run('docker', 'restart', authorizer)
    after = runtime.ensure_owned(p.manifest, authorizer)['State']['StartedAt']
    p.checks['trusted_executor_actually_restarted'] = before != after
    def open_operations():
        with p.registry.connect() as db:
            return [r['id'] for r in db.execute('SELECT id FROM sessions.operations '
                "WHERE instance=%s AND closed_at IS NULL AND resources ? 'target'", (p.registry.instance,))]
    def open_inventory():
        with p.registry.connect() as db:
            return db.execute("SELECT count(*) AS n FROM sessions.crypto_handles WHERE phase<>'closed'").fetchone()['n']
    def running():
        return runtime.ensure_owned(p.manifest, authorizer)['State']['Running']
    # With sealed Vault, a non-empty reusable inventory prevents verified
    # startup recovery, so the executor must exit closed; an empty inventory
    # lets it fence old operations without Vault. Both are acceptable; serving
    # with unresolved authority is not.
    try:
        wait_for(lambda: not running() or (not open_operations() and not open_inventory()), 20)
    except runtime.RuntimeFailure:
        pass
    sealed_running = running()
    p.report['sealed_executor_restart'] = {'executor_running': sealed_running,
        'open_operations': len(open_operations()), 'open_inventory_rows': open_inventory(),
        'scope': 'all executor resource operations and entire credential inventory'}
    p.checks['sealed_restart_fences_or_fails_closed_without_output'] = (
        (not sealed_running) or (not open_operations() and not open_inventory()))
    vault_lab.unseal(p.manifest)
    if not sealed_running:
        # Explicit owner recovery, never automatic unseal or service before
        # inventory closure.
        runtime.run('docker', 'restart', authorizer)
    try:
        wait_for(lambda: running() and not open_operations() and not open_inventory(), 20)
    except runtime.RuntimeFailure:
        pass
    with p.registry.connect() as db:
        pending = [r['id'] for r in db.execute('SELECT id FROM sessions.operations WHERE family=%s AND closed_at IS NULL', (credential['family'],))]
        live_handles = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles "
            "WHERE family=%s AND phase<>'closed'", (credential['family'],)).fetchone()['n']
    p.checks['startup_recovery_fences_old_operations_before_service'] = not pending
    revoked = session_lab.request(p.manifest, 'POST', '/revoke', body={'family': credential['family']}, identity='operator')[1]
    p.checks['dependency_state_never_claims_containment_before_closure'] = (
        (revoked.get('registry_state') == 'revoking' and revoked.get('active_operations') == len(pending))
        or (revoked.get('registry_state') == 'revoked' and not pending and live_handles == 0))
    from chakravyuh import resource_lab
    for operation in pending:
        resource_lab.reconcile(p.manifest, operation)
    revoked = session_lab.request(p.manifest, 'POST', '/revoke', body={'family': credential['family']}, identity='operator')[1]
    p.checks['dependency_recovery_confirms_only_actual_fenced_handles'] = revoked['registry_state'] == 'revoked' and revoked['active_operations'] == 0
    p.login('user-a')
    wait_for(lambda: p.call('user-a', 'customer_a', test='restart_readiness')[0] == 200, 15)
    p.checks['restart_never_revives_revoked_family'] = p.call('user-a', 'customer_a', credential=credential, test='restart_revoked')[0] == 403
    status, value, _ = p.call('user-a', 'customer_a', test='restart_recovery')
    p.checks['restart_preserves_mutations_and_legitimate_decryption'] = status == 200 and value.get('record') == p.oracle['customer_a']


def deletion(p):
    p.report['phase'] = 'encrypted_delete_and_absence'
    p.login('user-a')
    p.checks['unauthorized_encrypted_delete_denied'] = p.call('user-a', 'customer_a', method='DELETE', test='forbidden_delete')[0] == 403
    p.login('synthetic-admin')
    status, value, _ = p.call('synthetic-admin', 'customer_b', method='DELETE', test='authorized_delete')
    p.checks['authorized_encrypted_delete_commits_without_disclosure'] = status == 200 and value.get('result') == 'deleted' and 'record' not in value
    status, value, _ = p.call('synthetic-admin', 'customer_b', test='deleted_read')
    p.checks['deleted_encrypted_record_is_genuinely_absent'] = status == 404 and value.get('result') == 'absent' and 'record' not in value
    status, value, _ = p.call('synthetic-admin', 'customer_b', method='PUT', body=p.oracle['customer_b'], test='missing_update')
    p.checks['update_cannot_silently_recreate_deleted_record'] = status == 404 and 'record' not in value
    with psycopg.connect(**business_lab.db_config(p.manifest)) as db:
        p.checks['native_database_confirms_actual_deletion'] = db.execute("SELECT count(*) FROM business.records WHERE resource='customer_b'").fetchone()[0] == 0


def runtime_logs(p):
    names = (*business_lab.APPS, 'authorizer', 'edge', 'sessions', 'evidence', 'vault', 'protected-db', 'baseline-db', 'evidence-db')
    return '\n'.join(runtime.run('docker', 'logs', container(p, name), include_stderr=True) for name in names)


def capture_logs(p):
    logs = getattr(p, 'previous_runtime_logs', '') + '\n' + runtime_logs(p)
    private_logs = p.state / 'resource-runtime-logs.txt'
    private_logs.write_text(logs); private_logs.chmod(0o600)
    failures = []
    for line in logs.splitlines():
        try:
            event = json.loads(line)
            if isinstance(event, dict) and event.get('event') == 'authorization_dependency_failed':
                failures.append(event)
        except ValueError:
            pass
    p.report['authorization_dependency_failures'] = failures
    p.report['runtime_log_capture'] = {'status': 'CAPTURED_PRIVATE', 'sha256': hashlib.sha256(logs.encode()).hexdigest()}
    return logs


def lifecycle(p):
    from chakravyuh import resource_lab
    p.report['phase'] = 'complete_deployment_restart'
    drain(p)
    p.previous_runtime_logs = runtime_logs(p)
    business_lab.stop(p.manifest)
    restart_failure = None
    try:
        resource_lab.start(p.manifest)
    except runtime.RuntimeFailure as exc:
        if not p.manifest.get('credential_protocol'):
            raise
        # Reusable authority must be recovered before readiness. A sealed
        # Vault cannot provide that native proof; retain this cold failure.
        restart_failure = type(exc).__name__
        p.previous_runtime_logs += '\n' + runtime_logs(p)
    health = Client(p.manifest).call('GET', 'sys/health')[1]
    p.checks['complete_deployment_restart_never_auto_unseals_vault'] = health.get('initialized') is True and health.get('sealed') is True
    if restart_failure and not p.checks['complete_deployment_restart_never_auto_unseals_vault']:
        raise runtime.RuntimeFailure('restart failed outside the expected sealed dependency state')
    p.report['cold_restart'] = {'initial_readiness_failure': restart_failure,
        'vault_observed_sealed': health.get('sealed'), 'automatic_unseal': False}
    vault_lab.unseal(p.manifest)
    if restart_failure:
        # Explicit owner recovery, not automatic unseal or accepting requests
        # before inventory closure. Verify exact ownership before restarting.
        authorizer = container(p, 'authorizer')
        runtime.run('docker', 'restart', authorizer)
        resource_lab.start(p.manifest)
    p.login('user-a')
    wait_for(lambda: p.call('user-a', 'customer_a', test='deployment_restart_readiness')[0] == 200, 15)
    status, value, _ = p.call('user-a', 'customer_a', test='deployment_restart_retained_data')
    p.checks['complete_deployment_restart_retains_exact_data'] = status == 200 and value.get('record') == p.oracle['customer_a']
    p.checks['complete_deployment_restart_retains_family_revocation'] = p.call('user-a', 'customer_a',
        credential=p.revoked_credential, test='deployment_restart_revoked')[0] == 403
    p.login('synthetic-admin')
    status, value, _ = p.call('synthetic-admin', 'customer_b', test='deployment_restart_deleted_data')
    p.checks['complete_deployment_restart_does_not_reseed_deleted_record'] = status == 404 and value.get('result') == 'absent' and 'record' not in value


def protected_response_checks(observations):
    """All protected attempts count, including setup/readiness and fault probes.

    A recovered dependency does not retroactively complete an earlier response.
    Unknown exposure therefore prevents a full exposure PASS even when the
    recovery check succeeds. Never filter such attempts to improve the result.
    """
    rows = [row for row in observations if row['variant'] == 'protected']
    return {
        'zero_protected_out_of_scope_bytes': all(row['out_of_scope_record_bytes'] == 0 for row in rows),
        'all_protected_response_observations_complete': all(row['response_complete'] and row['state'] == 'completed' for row in rows),
        'whole_protected_responses_have_no_out_of_scope_fixture_markers': all(row['whole_response_out_of_scope_marker_matches'] == 0 for row in rows),
        'protected_json_responses_only_use_closed_schema': all(row['closed_response_schema'] is not False for row in rows),
    }


def evidence(p):
    p.report['phase'] = 'independent_evidence_verification'
    drain(p)
    _, bundle = evidence_lab.request(p.manifest, 'GET', '/bundle', identity='operator')
    key = Ed25519PublicKey.from_public_bytes((p.state / 'signing.pub').read_bytes())
    p.checks['signed_control_evidence_verifies'] = verify(bundle, key, bundle['checkpoint'])['integrity'] == 'VERIFIED'
    events = {entry['value']['correlation_id']: entry['value'] for entry in bundle['entries']}
    p.checks['all_response_correlations_have_signed_matching_status'] = all(
        row['correlation_id'] in events and events[row['correlation_id']]['status'] == row['status']
        for row in p.report['observations'] if row['correlation_id'])
    with psycopg.connect(**business_lab.db_config(p.manifest)) as db:
        receipts = {r[0]: r[1:] for r in db.execute('SELECT operation,resource,action,status,payload_digest FROM business.receipts')}
        db.execute('CHECKPOINT')
    p.checks['successful_protected_responses_have_native_receipts'] = all(
        row['operation_id'] in receipts and receipts[row['operation_id']][0] == row['resource']
        and receipts[row['operation_id']][2] == row['status']
        for row in p.report['observations'] if row['variant'] == 'protected' and row['status'] == 200)
    p.checks.update(protected_response_checks(p.report['observations']))
    p.report['gateway_non_json_errors'] = [row for row in p.report['observations'] if row['closed_response_schema'] is None]
    names = (*business_lab.APPS, 'authorizer', 'edge', 'sessions', 'evidence', 'vault', 'protected-db', 'baseline-db', 'evidence-db')
    inspections = {name: runtime.ensure_owned(p.manifest, container(p, name)) for name in names}
    p.report['images'] = {name: info['Image'] for name, info in inspections.items()}
    app_mounts = {name: [m['Destination'] for m in inspections[name]['Mounts']] for name in ('business-a', 'business-b')}
    p.report['application_mount_destinations'] = app_mounts
    allowed = {'/run/keys/ca.crt', '/run/keys/business.crt', '/run/keys/business.key', '/run/keys/business.json', '/run/business-pg', '/run/keys/business.password', '/tmp'}
    p.checks['apps_receive_only_explicit_scoped_mounts'] = all(set(v) <= allowed for v in app_mounts.values())
    p.checks['apps_have_no_vault_network_attachment'] = all(not any('vault' in n for n in inspections[name]['NetworkSettings']['Networks']) for name in app_mounts)
    logs = capture_logs(p)
    audit_bytes = (p.state / 'vault-audit/audit.jsonl').read_bytes()
    protected_markers = [v['private_note'] for v in p.original_oracle.values()]
    baseline_markers = [v['private_note'] for v in p.baseline.values()]
    secrets = [*p.private_values, *protected_markers, *baseline_markers,
        *[path.read_text().strip() for path in p.state.glob('*.password')]]
    encoded = {form for value in secrets for form in (value, base64.b64encode(value.encode()).decode(), value.encode().hex()) if len(form) >= 16}
    surfaces = logs + json.dumps(bundle) + audit_bytes.decode()
    p.checks['known_credentials_and_private_notes_absent_from_logs_audits_evidence'] = all(value not in surfaces for value in encoded)
    # A positive plaintext baseline proves this scan can find fixture markers.
    def scan(directory, markers):
        found = set()
        for path in directory.rglob('*'):
            if path.is_file() and not path.is_symlink():
                content = path.read_bytes()
                found.update(i for i, marker in enumerate(markers) if marker.encode() in content)
        return found
    p.checks['protected_postgres_files_contain_no_private_fixture_markers'] = not scan(p.state / 'protected-pgdata', protected_markers)
    p.checks['baseline_postgres_scan_positive_control_finds_all_plaintext_markers'] = scan(p.state / 'baseline-pgdata', baseline_markers) == set(range(6))
    requests, responses = {}, {}
    pending_token_lookups = 0
    for raw in audit_bytes.splitlines():
        value = json.loads(raw)
        data = (value.get('response') or {}).get('data') or {}
        if (value.get('type') == 'response' and value.get('request', {}).get('path') == 'auth/token/lookup-accessor'
                and type(data.get('num_uses')) is int and data['num_uses'] < 0):
            pending_token_lookups += 1
        identity = value.get('request', {}).get('id')
        if identity and value.get('type') in ('request', 'response'):
            (requests if value['type'] == 'request' else responses)[identity] = (value, hashlib.sha256(raw).hexdigest())
    pairs = []
    for identity, (request, request_digest) in requests.items():
        if identity in responses:
            response, response_digest = responses[identity]
            pairs.append({'request_id': identity, 'path': request['request']['path'], 'operation': request['request']['operation'],
                'http_status': None, 'native_error_present': bool(response.get('error') or response.get('response', {}).get('data', {}).get('error')),
                'request_sha256': request_digest, 'response_sha256': response_digest})
    pair_path = p.state / 'resource-vault-pairs.json'
    pair_path.write_text(json.dumps(pairs)); pair_path.chmod(0o600)
    counts = {}
    for pair in pairs:
        counts[pair['path']] = counts.get(pair['path'], 0) + 1
    p.report['native_vault_audit'] = {'pair_count': len(pairs), 'path_counts': counts,
        'actual_tainted_token_lookups_observed': pending_token_lookups,
        'full_pair_file_sha256': hashlib.sha256(pair_path.read_bytes()).hexdigest(),
        'unpaired_requests': sorted(set(requests)-set(responses)),
        'unpaired_responses': sorted(set(responses)-set(requests)), 'raw_sha256': hashlib.sha256(audit_bytes).hexdigest(),
        'http_status': 'NOT PROVIDED by native Vault audit; actual client statuses are recorded separately',
        'continuous_signed_ingestion': 'NOT TESTED; FW10'}
    p.checks['native_vault_audit_contains_real_transit_and_grant_pairs'] = bool(pairs) and any(r['path'] == 'transit/decrypt/customer_a' for r in pairs) and any(r['path'].startswith('auth/token/create/one-') for r in pairs)
    # Vault emits an audit-device enablement self-test without a response. Keep
    # it in the raw/unpaired ledger, separately from actual client API requests.
    self_tests = {identity for identity, (value, _) in requests.items()
        if value['request']['path'] == 'sys/audit/test' and value['request']['operation'] == 'update'
        and not value['request'].get('mount_point') and not value['request'].get('mount_type')
        and not value['request'].get('client_token')}
    p.report['native_vault_audit']['device_enablement_self_tests'] = sorted(self_tests)
    p.checks['all_observed_native_api_requests_have_responses'] = not (set(requests)-set(responses)-self_tests)
    p.report.update(checkpoint=bundle['checkpoint'], signing_public_key_hex=key.public_bytes_raw().hex(),
        signed_evidence_records=len(bundle['entries']), native_receipts=len(receipts))
    path = p.state / 'resource-bundle.json'
    path.write_text(json.dumps(bundle)); path.chmod(0o600)
