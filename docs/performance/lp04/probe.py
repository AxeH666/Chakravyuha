"""Real Vault/PG/OPA component experiment; no product credential mode switch."""
import argparse
import base64
import concurrent.futures
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time
import traceback
import uuid

sys.path.insert(0, str(Path.cwd()))
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_lab, business_lab, resource_lab, resource_vault, runtime, session_lab, vault_lab
from chakravyuh.authorization import Policy, tls_context
from chakravyuh.evidence import canonical
from chakravyuh.sessions import Denied
from chakravyuh.vault import Client
from lifecycle import Lifecycle, CapacityExceeded, DrainPending, SCHEMA, configure

CHECKS = ('native_durability', 'positive_transit', 'one_use_encrypt_replay_denied',
    'one_use_decrypt_replay_denied', 'reusable_replay_observed',
    'encrypt_cross_resource_denied', 'encrypt_cross_action_denied',
    'decrypt_cross_resource_denied', 'decrypt_cross_action_denied',
    'leaf_mint_export_admin_denied', 'issuer_cross_scope_denied', 'application_login_denied',
    'stolen_bearer_with_app_certificate', 'stolen_bearer_with_decoy_certificate',
    'fresh_policy_cross_scope_denied', 'family_revoke_closes_native_token',
    'revoked_session_denied', 'other_family_survives', 'local_single_executor',
    'restart_reconciles_inventory', 'ambiguous_issuance_parent_recovery',
    'accessor_commit_crash_recovery', 'closure_commit_crash_recovery',
    'controller_loss_fails_closed', 'vault_outage_fails_closed', 'expiry_denied_natively',
    'expiry_after_observed_lock_wait', 'revoke_waits_for_issuance_guard',
    'revoke_waits_for_transit_guard', 'revoke_waits_for_output_guard',
    'bounded_family_inventory', 'two_legitimate_families', 'registered_operation_drain_required', 'renewal_closes_old_epoch',
    'controller_refresh_preserves_scoped_leaf', 'ciphertext_tamper_denied', 'final_inventory_closed')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--samples', type=int, default=30)
    parser.add_argument('--lifetimes', type=int, default=6)
    args = parser.parse_args()
    if not 1 <= args.samples <= 100 or not 1 <= args.lifetimes <= 6:
        parser.error('finite samples/lifetimes required')
    os.umask(0o077)
    shared = Path(runtime.run('git', 'rev-parse', '--path-format=absolute', '--git-common-dir')).parent / '.local'
    lease = open(shared / 'native-suite.lock', 'a+b')
    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    marker = shared / 'native-suite-active.json'
    if marker.exists():
        raise RuntimeError('unreconciled native marker')
    if runtime.run('git', 'status', '--porcelain'):
        raise RuntimeError('source must be committed and frozen')
    revision = runtime.run('git', 'rev-parse', 'HEAD')
    output = shared / 'latency-program-20261026' / ('lp04-' + uuid.uuid4().hex)
    output.mkdir(mode=0o700)
    def save(name, value):
        (output / name).write_bytes(value if isinstance(value, bytes) else canonical(value))
    def event(phase, **fields):
        print(json.dumps(dict(phase=phase, directory=str(output), **fields)), flush=True)
    marker.write_bytes(canonical({'run_id': output.name, 'pid': os.getpid(), 'directory': str(output), 'kind': 'lp04'}))
    key = Ed25519PrivateKey.generate()
    save('signing.pub', key.public_key().public_bytes_raw())
    schedule = []
    for block in range(3):
        for action in ('encrypt', 'decrypt'):
            for mode in (('one', 'reuse') if block % 2 == 0 else ('reuse', 'one')):
                for index in range(args.samples):
                    schedule.append(dict(block=block, action=action, mode=mode, index=index, cohort='paired', state='not_started'))
    for index in range(args.lifetimes):
        for action in ('encrypt', 'decrypt'):
            schedule.append(dict(action=action, mode='reuse', index=index, cohort='low_rate', state='not_started'))
    for index in range(10):
        schedule.append(dict(action='encrypt', mode='reuse', index=index, cohort='new_family', state='not_started'))
    plan = {'schema': 'lp04-credential-experiment-v1', 'revision': revision, 'arguments': vars(args),
            'schedule': schedule, 'checks': CHECKS, 'scope': 'component only; no HTTP/business-effect integration',
            'external_provider_calls': 0, 'full_lifetime_cohort': args.lifetimes >= 6}
    save('plan.json', {'value': plan, 'signature': key.sign(b'CHAKRA-LP04-PLAN-v1\0' + canonical(plan)).hex()})
    report = {'schema': plan['schema'], 'revision': revision, 'checks': {k: 'NOT TESTED' for k in CHECKS},
              'rows': schedule, 'result': 'INCOMPLETE', 'cleanup_verified': False,
              'product_acceptance': 'INCOMPLETE', 'product_adoption': 'NOT AUTHORIZED',
              'end_to_end_latency': 'NOT TESTED', 'network_isolation': 'NOT TESTED',
              'external_provider_calls': 0}
    fixture = manager = issuers = policy = None
    private_bearers = []
    owned = {}
    def check(name, condition):
        report['checks'][name] = 'PASS' if condition else 'FAIL'
        event('check', check=name, result=report['checks'][name])
        if not condition:
            raise AssertionError(name)
    def denied(fn):
        try:
            fn()
        except Denied:
            return True
        return False
    try:
        event('bootstrap')
        fixture = resource_lab.bootstrap('chakravyuh-lp04-' + uuid.uuid4().hex[:8])
        backup_lab.choose_desktop_ports(fixture)
        state = Path(fixture['state_dir'])
        report['fixture'] = {k: fixture[k] for k in ('project', 'instance', 'state_dir')}
        resource_lab.prepare(fixture, configure_extra=configure)
        # Only pinned native dependencies: no shared product image builds.
        business_lab.compose(fixture, 'up', '-d', '--no-build', '--no-deps', 'evidence-db', 'policy')
        # This component deliberately has no session HTTP server. Readiness
        # means the real registry schema is queryable through its scoped role.
        deadline = time.monotonic() + 30
        while True:
            try:
                with session_lab.registry(fixture).connect() as db:
                    if db.execute('SELECT count(*) AS n FROM sessions.principals').fetchone()['n'] == 5:
                        break
            except (psycopg.Error, OSError):
                if time.monotonic() >= deadline:
                    raise
            if time.monotonic() >= deadline:
                raise RuntimeError('native registry readiness failed')
            time.sleep(.1)
        for name in ('vault', 'evidence-db', 'policy'):
            cid = business_lab.compose(fixture, 'ps', '-q', name)
            info = runtime.ensure_owned(fixture, cid)
            owned[name] = cid
            report.setdefault('runtime', {})[name] = {'image': info['Image'], 'cpu': info['HostConfig']['NanoCpus'],
                                                     'memory': info['HostConfig']['Memory']}
        registry = session_lab.registry(fixture)
        admin = dict(registry.connection, user='postgres', password=(state / 'admin.password').read_text())
        with psycopg.connect(**admin) as db:
            db.execute(SCHEMA)
            durability = dict(db.execute("SELECT name,setting FROM pg_settings WHERE name IN ('fsync','synchronous_commit','full_page_writes')").fetchall())
        check('native_durability', all(v == 'on' for v in durability.values()) and len(durability) == 3)
        report['postgres_durability'] = durability
        report['vault_config_sha256'] = hashlib.sha256((state / 'vault.hcl').read_bytes()).hexdigest()
        boots = json.loads((state / 'bootstrap-credentials.json').read_bytes())
        def login(subject='service-a'):
            return registry.login(boots[subject])
        issuers = resource_vault.Issuers({s: tls_context(state / 'pki', 'crypto-issuer-' + s) for s in ('a', 'b')},
                                       'localhost', fixture['vault_port'], reuse_transport=True)
        policy = Policy(tls_context(state / 'pki', 'authorizer'),
                        json.loads((state / 'authorization.json').read_bytes())['policy_revision'],
                        host='localhost', port=fixture['ports']['policy'])
        deadline = time.monotonic() + 10
        while True:
            try:
                if policy.decide('service-a', 'service-a', 'config_a', 'update'):
                    break
            except Exception:
                if time.monotonic() >= deadline:
                    raise
            if time.monotonic() >= deadline:
                raise RuntimeError('policy readiness failed')
            time.sleep(.1)
        lease_path = state / 'lp04-executor.lock'
        manager = Lifecycle(registry, issuers, policy, lease_path)
        plain = base64.b64encode(b'isolated synthetic LP04 payload').decode()
        payloads = {'encrypt': {'plaintext': plain}}
        cred = login()
        def use(credential, action='encrypt', resource='config_a'):
            with manager.operation(credential['token'], resource, action, payloads[action]) as (value, timing):
                return value, timing
        value, _ = use(cred)
        payloads['decrypt'] = {'ciphertext': value['ciphertext']}
        check('positive_transit', use(cred, 'decrypt')[0]['plaintext'] == plain)
        # Test-only memory inspection is the selective theft model. Never publish bearer values.
        def leaf(credential, action='encrypt', resource='config_a'):
            value = manager.cache[(credential['family'], credential['epoch'], resource, action)]
            private_bearers.append(value['token'])
            return value
        stolen = leaf(cred)
        client = issuers.client(stolen['token'])
        check('reusable_replay_observed', all(client.call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 200 for _ in range(3)))
        one = issuers.issue('config_a', 'encrypt', uuid.uuid4().hex)
        private_bearers.append(one['client_token'])
        single = issuers.client(one['client_token'])
        check('one_use_encrypt_replay_denied', single.call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 200
              and single.call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403)
        issuers.revoke(one['accessor'])
        check('encrypt_cross_resource_denied', client.call('POST', 'transit/encrypt/config_b', payloads['encrypt'])[0] == 403)
        check('encrypt_cross_action_denied', client.call('POST', 'transit/decrypt/config_a', payloads['decrypt'])[0] == 403)
        one = issuers.issue('config_a', 'decrypt', uuid.uuid4().hex)
        private_bearers.append(one['client_token'])
        single = issuers.client(one['client_token'])
        first_status, first_value, _ = single.call('POST', 'transit/decrypt/config_a', payloads['decrypt'])
        check('one_use_decrypt_replay_denied', first_status == 200 and first_value.get('data', {}).get('plaintext') == plain
              and single.call('POST', 'transit/decrypt/config_a', payloads['decrypt'])[0] == 403)
        issuers.revoke(one['accessor'])
        decrypt_client = issuers.client(leaf(cred, 'decrypt')['token'])
        seeded = json.loads((state / 'records.json').read_bytes())
        oracle = json.loads((state / 'plaintext-oracle.json').read_bytes())
        cross_proofs = []
        for target in ('customer_a', 'config_b'):
            # Same-issuer and cross-issuer resources, with valid ciphertext
            # and a positive exact-resource grant, distinguish ACL denial
            # from an invalid ciphertext or unavailable endpoint.
            body = {'ciphertext': seeded[target]['ciphertext']}
            control = issuers.issue(target, 'decrypt', uuid.uuid4().hex)
            private_bearers.append(control['client_token'])
            try:
                status, value, _ = issuers.client(control['client_token']).call('POST', 'transit/decrypt/' + target, body)
                positive = status == 200 and json.loads(base64.b64decode(value['data']['plaintext'], validate=True)) == oracle[target]
            finally:
                issuers.revoke(control['accessor'])
            negative = decrypt_client.call('POST', 'transit/decrypt/' + target, body)[0]
            cross_proofs.append({'resource': target, 'positive_exact': positive, 'stolen_decrypt_status': negative})
        report['decrypt_scope_proofs'] = cross_proofs
        check('decrypt_cross_resource_denied', all(p['positive_exact'] and p['stolen_decrypt_status'] == 403 for p in cross_proofs)
              and decrypt_client.call('POST', 'transit/decrypt/config_a', payloads['decrypt'])[1]['data']['plaintext'] == plain)
        encrypt_control = issuers.issue('config_a', 'encrypt', uuid.uuid4().hex)
        private_bearers.append(encrypt_control['client_token'])
        try:
            positive = issuers.client(encrypt_control['client_token']).call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 200
        finally:
            issuers.revoke(encrypt_control['accessor'])
        check('decrypt_cross_action_denied', positive and decrypt_client.call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403)
        forbidden = [('POST', 'auth/token/create', {}), ('GET', 'transit/export/encryption-key/config_a', None),
                     ('POST', 'transit/keys/config_a/config', {'exportable': True}), ('POST', 'auth/token/renew-self', {})]
        check('leaf_mint_export_admin_denied', all(client.call(m, p, b)[0] == 403 for m, p, b in forbidden))
        check('issuer_cross_scope_denied', issuers.scopes['a'].controller().call('POST', 'auth/token/create/lp04-v1-encrypt-config_b',
                                                                               {'policies': ['lp04-v1-encrypt-config_b']})[0] == 403)
        app = Client(fixture, context=tls_context(state / 'pki', 'service-a'), token=stolen['token'])
        decoy = Client(fixture, context=tls_context(state / 'pki', 'decoy'), token=stolen['token'])
        check('application_login_denied', app.call('POST', 'auth/cert/login', {'name': 'service-a'})[0] in (400, 403))
        for actor, label in ((app, 'app'), (decoy, 'decoy')):
            encrypt_allowed = actor.call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 200
            actor.token = leaf(cred, 'decrypt')['token']
            repeated = [actor.call('POST', 'transit/decrypt/config_a', payloads['decrypt']) for _ in range(3)]
            check('stolen_bearer_with_' + label + '_certificate', encrypt_allowed
                  and all(status == 200 and value.get('data', {}).get('plaintext') == plain for status, value, _ in repeated))
        check('fresh_policy_cross_scope_denied', denied(lambda: use(cred, resource='config_b')))
        other = login('service-b')
        use(other, resource='config_b')
        outcome = manager.revoke(cred['family'])
        check('family_revoke_closes_native_token', outcome['inventory_closed'] and client.call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403)
        if any(actor.call('POST', 'transit/decrypt/config_a', payloads['decrypt'])[0] != 403 for actor in (app, decoy)):
            check('family_revoke_closes_native_token', False)
        check('revoked_session_denied', denied(lambda: use(cred)))
        check('other_family_survives', bool(use(other, resource='config_b')[0]['ciphertext']))
        c = login(); use(c)
        pending_token = leaf(c)['token']
        operation = registry.begin_operation(c['token'])
        try:
            try:
                manager.revoke(c['family'])
                drain_refused = False
            except DrainPending:
                with registry.connect() as db:
                    open_operations = db.execute('SELECT count(*) AS n FROM sessions.operations WHERE family=%s AND closed_at IS NULL', (c['family'],)).fetchone()['n']
                drain_refused = open_operations == 1 and bool(manager.rows(c['family']))
                # The registry fence is not yet complete crypto containment.
                drain_refused &= issuers.client(pending_token).call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 200
        finally:
            # This test registered no business capability/effect. The owner
            # explicitly closes that marker; product effect draining remains
            # an integration requirement, not an assertion from this marker.
            registry.finish_operation(operation)
        outcome = manager.revoke(c['family'])
        check('registered_operation_drain_required', drain_refused and outcome['inventory_closed']
              and issuers.client(pending_token).call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403)
        c = login(); use(c)
        old_token = leaf(c)['token']
        renewed = manager.renew(c['token'], c['csrf'])
        check('renewal_closes_old_epoch', renewed['epoch'] == c['epoch'] + 1
              and issuers.client(old_token).call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403
              and denied(lambda: use(c)) and bool(use(renewed)[0]['ciphertext']))
        before_refresh = leaf(renewed)['token']
        issuers.scopes['a'].controller(refresh=True)
        check('controller_refresh_preserves_scoped_leaf', use(renewed)[1]['temperature'] == 'warm'
              and leaf(renewed)['token'] == before_refresh)
        use(renewed, 'decrypt')
        decrypt_client = issuers.client(leaf(renewed, 'decrypt')['token'])
        raw = bytearray(base64.b64decode(payloads['decrypt']['ciphertext'].split(':')[2])); raw[-1] ^= 1
        corrupt = 'vault:v1:' + base64.b64encode(raw).decode()
        check('ciphertext_tamper_denied', decrypt_client.call('POST', 'transit/decrypt/config_a', {'ciphertext': corrupt})[0] == 400
              and decrypt_client.call('POST', 'transit/decrypt/config_a', payloads['decrypt'])[0] == 200)
        try:
            duplicate = Lifecycle(registry, issuers, policy, lease_path)
        except BlockingIOError:
            duplicate = None
        check('local_single_executor', duplicate is None)

        # Startup never trusts lost process memory. All native handles are closed.
        old = leaf(other, resource='config_b')['token']
        manager.close()
        manager = Lifecycle(registry, issuers, policy, lease_path)
        check('restart_reconciles_inventory', not manager.rows() and issuers.client(old).call('POST', 'transit/encrypt/config_b', payloads['encrypt'])[0] == 403)

        for phase, name in (('after_create', 'ambiguous_issuance_parent_recovery'),
                            ('after_inventory', 'accessor_commit_crash_recovery')):
            c = login()
            observed = {}
            def fault(at, details):
                if at == phase:
                    observed.update(details)
                    raise ConnectionResetError('injected boundary loss')
            manager.hook = fault
            try:
                use(c)
                raise AssertionError('fault did not fire')
            except ConnectionResetError:
                pass
            if observed.get('client_token'):
                private_bearers.append(observed['client_token'])
            pending = manager.rows()
            manager.hook = lambda *_: None
            manager.close()
            manager = Lifecycle(registry, issuers, policy, lease_path)
            check(name, bool(pending) and not manager.rows() and
                  (not observed.get('client_token') or issuers.client(observed['client_token']).call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403))
        c = login(); use(c)
        def fail_close(at, details):
            if at == 'after_revoke':
                raise ConnectionResetError('injected terminal commit loss')
        manager.hook = fail_close
        try:
            manager.revoke(c['family'])
            raise AssertionError('fault did not fire')
        except ConnectionResetError:
            pass
        pending = manager.rows()
        manager.hook = lambda *_: None
        manager.recover()
        check('closure_commit_crash_recovery', any(r['phase'] == 'retiring' for r in pending) and not manager.rows())

        c = login(); use(c)
        parent = leaf(c)['row']['parent']
        issuers.scopes['a'].revoke(parent)
        try:
            use(c)
            lost = False
        except runtime.RuntimeFailure:
            lost = not manager.ready
        manager.recover()
        check('controller_loss_fails_closed', lost and not manager.rows())

        c = login(); use(c)
        runtime.ensure_owned(fixture, owned['vault'])
        runtime.run('docker', 'stop', '--time', '2', owned['vault'])
        try:
            use(c)
            unavailable = False
        except Exception:
            unavailable = not manager.ready and bool(manager.rows())
        runtime.ensure_owned(fixture, owned['vault'])
        runtime.run('docker', 'start', owned['vault'])
        vault_lab.start(fixture, vault_only=True)
        vault_lab.unseal(fixture)
        manager.recover()
        check('vault_outage_fails_closed', unavailable and not manager.rows())

        # Native pg_blocking_pids proves the wait, rather than assuming sleep
        # duration establishes lock ordering. Release well within lock_timeout.
        def wait_for_blocker(blocker):
            deadline = time.monotonic() + .35
            with psycopg.connect(**admin, autocommit=True) as db:
                while time.monotonic() < deadline:
                    rows = db.execute('SELECT pid,pg_blocking_pids(pid),EXTRACT(EPOCH FROM query_start)::double precision FROM pg_stat_activity WHERE %s=ANY(pg_blocking_pids(pid))', (blocker,)).fetchall()
                    if rows:
                        report.setdefault('native_waits', []).append({'blocker': blocker, 'blocked': rows, 'observed_ns': time.monotonic_ns()})
                        return rows
                    time.sleep(.005)
            return False
        c = login()
        with psycopg.connect(**admin) as holding, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            holding.execute('SELECT id FROM sessions.families WHERE id=%s FOR UPDATE', (c['family'],))
            with psycopg.connect(**admin) as expiry_db:
                expires = expiry_db.execute("UPDATE sessions.credentials SET expires_at=clock_timestamp()+interval '0.2 second' "
                    "WHERE family=%s RETURNING EXTRACT(EPOCH FROM expires_at)::double precision", (c['family'],)).fetchone()[0]
            future = pool.submit(lambda: denied(lambda: use(c)))
            observed = wait_for_blocker(holding.info.backend_pid)
            # Let real database time cross a future expiry while still blocked.
            # Both native timestamps are retained: a statement-start-time check
            # would incorrectly accept this credential after the lock wait.
            deadline = time.monotonic() + .3
            with psycopg.connect(**admin, autocommit=True) as observer:
                while True:
                    released_after = observer.execute('SELECT EXTRACT(EPOCH FROM clock_timestamp())::double precision').fetchone()[0]
                    if released_after >= expires or time.monotonic() >= deadline:
                        break
                    time.sleep(.005)
            report['expiry_wait'] = {'expires_epoch_s': expires, 'release_epoch_s': released_after,
                                    'blocked': observed}
            holding.commit()
            check('expiry_after_observed_lock_wait', bool(observed) and all(row[2] < expires for row in observed)
                  and released_after >= expires and future.result(timeout=2))

        for phase, name in (('after_intent', 'revoke_waits_for_issuance_guard'),
                            ('before_transit', 'revoke_waits_for_transit_guard'),
                            ('output', 'revoke_waits_for_output_guard')):
            c = login(); entered = threading.Event(); release = threading.Event()
            def hold(at, details):
                if at == phase:
                    entered.set()
                    if not release.wait(.4):
                        raise TimeoutError('bounded hold exceeded')
            manager.hook = hold
            def operation():
                with manager.operation(c['token'], 'config_a', 'encrypt', payloads['encrypt']):
                    hold('output', {})
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                operation_future = pool.submit(operation)
                if not entered.wait(2):
                    raise RuntimeError('guard phase never entered')
                revoke_future = pool.submit(manager.revoke, c['family'])
                # Identify actual blocked native UPDATE, with active blocker.
                deadline = time.monotonic() + .3; observed = False
                with psycopg.connect(**admin, autocommit=True) as db:
                    while time.monotonic() < deadline:
                        blocked = db.execute("SELECT r.pid,pg_blocking_pids(r.pid),r.query,b.query "
                            "FROM pg_stat_activity r JOIN pg_stat_activity b ON b.pid=ANY(pg_blocking_pids(r.pid)) "
                            "WHERE r.usename='session_service' AND r.query LIKE %s AND b.query LIKE %s",
                            ("UPDATE sessions.families SET state='revoking',epoch=epoch+1%", "SELECT * FROM sessions.lock_identity(%")).fetchall()
                        if blocked:
                            observed = True
                            report.setdefault('native_waits', []).append({'phase': phase, 'blocked': blocked})
                            break
                        time.sleep(.005)
                release.set()
                operation_future.result(timeout=2)
                outcome = revoke_future.result(timeout=2)
            manager.hook = lambda *_: None
            check(name, observed and outcome['registry']['families'] == [c['family']] and outcome['inventory_closed'])

        # Capacity rejects the ninth live family without evicting any handle.
        manager.recover()
        families = [login() for _ in range(9)]
        for c in families[:8]:
            use(c)
        def creation_count():
            entries = [json.loads(line) for line in (state / 'vault-audit/audit.jsonl').read_text().splitlines()]
            return sum(e['type'] == 'request' and e['request']['path'].startswith('auth/token/create/') for e in entries)
        creates_before = creation_count()
        with registry.connect() as db:
            rows_before = db.execute('SELECT count(*) AS n FROM lp04.handles').fetchone()['n']
            audit_before = db.execute('SELECT max(sequence) AS n FROM sessions.audit').fetchone()['n']
        try:
            use(families[-1]); bounded = False
        except CapacityExceeded:
            bounded = len(manager.rows()) == 8
        creates_after = creation_count()
        with registry.connect() as db:
            rows_after = db.execute('SELECT count(*) AS n FROM lp04.handles').fetchone()['n']
            audit = db.execute("SELECT outcome,status FROM sessions.audit WHERE sequence>%s AND action='lp04-capacity' "
                "AND context->>'family'=%s", (audit_before, families[-1]['family'])).fetchall()
        check('bounded_family_inventory', bounded and manager.ready
              and rows_before == rows_after and creates_before == creates_after
              and audit == [{'outcome': 'capacity-denied', 'status': 503}]
              and all(use(c)[1]['temperature'] == 'warm' for c in families[:8])
              and len(manager.rows()) == 8)
        report['capacity_proof'] = {'exception': 'CapacityExceeded', 'rows_before': rows_before, 'rows_after': rows_after,
            'vault_creates_before': creates_before, 'vault_creates_after': creates_after, 'audit': audit,
            'existing_families_still_warm': 8}
        manager.recover()
        a, b = login(), login('service-b')
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(use, a)
            fb = pool.submit(use, b, resource='config_b')
            check('two_legitimate_families', bool(fa.result()[0]['ciphertext']) and bool(fb.result()[0]['ciphertext']))
        manager.recover()

        event('measure', planned=len(schedule))
        manager.events.clear()
        cred = login()
        def measure(row, credential):
            row['state'] = 'attempted'
            start = time.monotonic_ns()
            row['wall_ns'] = time.time_ns()
            try:
                if row['mode'] == 'reuse':
                    result, timing = use(credential, row['action'])
                    row.update(timing)
                else:
                    with registry.guard(credential['token']) as identity:
                        allowed = policy.decide(identity['principal'], 'service-a', 'config_a', 'read' if row['action'] == 'decrypt' else 'update')
                        if not allowed:
                            raise Denied('measurement policy denied')
                        with registry.connect() as db:
                            registry.audit(db, identity['principal'], 'allowed', 200, 'lp04-policy', {'mode': 'one'})
                        vault_start = time.monotonic_ns()
                        auth = issuers.issue('config_a', row['action'], uuid.uuid4().hex)
                        private_bearers.append(auth['client_token'])
                        try:
                            result = issuers.client(auth['client_token']).require('POST', 'transit/' + row['action'] + '/config_a', payloads[row['action']])['data']
                        finally:
                            issuers.revoke(auth['accessor'])
                        row['vault_lifecycle_ms'] = (time.monotonic_ns() - vault_start) / 1e6
                        with registry.connect() as db:
                            registry.audit(db, identity['principal'], 'completed', 200, 'lp04-transit', {'mode': 'one'})
                row['latency_ms'] = (time.monotonic_ns() - start) / 1e6
                # An encryption prefix is not an exact result oracle. Verify
                # every ciphertext with real Transit after the timed operation;
                # retain this separate observer cost for both variants.
                verification_start = time.monotonic_ns()
                if row['action'] == 'encrypt':
                    verifier = issuers.issue('config_a', 'decrypt', uuid.uuid4().hex)
                    private_bearers.append(verifier['client_token'])
                    try:
                        decoded = issuers.client(verifier['client_token']).require('POST', 'transit/decrypt/config_a',
                            {'ciphertext': result['ciphertext']})['data']['plaintext']
                        exact = decoded == plain
                    finally:
                        issuers.revoke(verifier['accessor'])
                else:
                    exact = result.get('plaintext') == plain
                row['verification_ms'] = (time.monotonic_ns() - verification_start) / 1e6
                row['state'] = 'success' if exact else 'failed'
            except Exception as error:
                row.update(state='failed', error_type=type(error).__name__)
            finally:
                row.setdefault('latency_ms', (time.monotonic_ns() - start) / 1e6)
                with (output / 'measurements.jsonl').open('ab') as stream:
                    stream.write(canonical(row) + b'\n')
        for row in schedule:
            if row['cohort'] == 'paired':
                measure(row, cred)
        # Six time points (12 measurements) span five native 30-second lifetimes.
        retirement_start = time.monotonic_ns()
        manager.recover()
        report['paired_terminal_retirement_ms'] = (time.monotonic_ns() - retirement_start) / 1e6
        cred = login()
        lifetime_start = time.monotonic()
        expired_token = None
        for index in range(args.lifetimes):
            target = lifetime_start + 31 * index
            while time.monotonic() < target:
                time.sleep(min(1, target - time.monotonic()))
            if index == 1:
                check('expiry_denied_natively', issuers.client(expired_token).call('POST', 'transit/encrypt/config_a', payloads['encrypt'])[0] == 403)
            for row in schedule:
                if row['cohort'] == 'low_rate' and row['index'] == index:
                    measure(row, cred)
            if index == 0:
                expired_token = leaf(cred)['token']
            event('lifetime', index=index, elapsed_s=time.monotonic() - lifetime_start)
        report['lifetime_elapsed_s'] = time.monotonic() - lifetime_start
        for row in schedule:
            if row['cohort'] == 'new_family':
                login_start = time.monotonic_ns()
                c = login()
                login_ms = (time.monotonic_ns() - login_start) / 1e6
                measure(row, c)
                retirement_start = time.monotonic_ns()
                manager.revoke(c['family'])
                report.setdefault('new_family_lifecycle', []).append({'index': row['index'], 'login_ms': login_ms,
                    'retirement_ms': (time.monotonic_ns() - retirement_start) / 1e6})
        terminal_start = time.monotonic_ns()
        manager.recover()
        report['terminal_retirement_ms'] = (time.monotonic_ns() - terminal_start) / 1e6
        report['lifecycle_events'] = manager.events
        check('final_inventory_closed', not manager.rows())
        report['result'] = 'COMPONENT_PASS' if all(v == 'PASS' for v in report['checks'].values()) and all(r['state'] == 'success' for r in schedule) else 'COMPONENT_INCOMPLETE'
    except BaseException as error:
        report['error_type'] = type(error).__name__
        save('failure.private.txt', traceback.format_exc().encode())
    finally:
        event('cleanup', result=report['result'])
        if manager:
            try:
                manager.hook = lambda *_: None
                manager.recover()
                report['final_open_handles'] = len(manager.rows())
            except Exception as error:
                report['closure_error'] = type(error).__name__
            manager.close()
        if issuers:
            issuers.close()
        if policy:
            policy.close()
        # Private scanner input; no bearer appears in the public report.
        save('known-bearers.private.json', private_bearers)
        if fixture:
            try:
                for cid in runtime.run('docker', 'ps', '-aq', '--filter', 'label=io.chakravyuh.instance=' + fixture['instance']).split():
                    info = runtime.ensure_owned(fixture, cid)
                    name = info['Config']['Labels'].get('com.docker.compose.service', cid)
                    save(name + '-logs.private.txt', runtime.run('docker', 'logs', cid, include_stderr=True).encode())
                business_lab.stop(fixture)
                remaining = {kind: runtime.run('docker', kind, 'ls', '-aq' if kind == 'container' else '-q', '--filter',
                             'label=io.chakravyuh.instance=' + fixture['instance']).split() for kind in ('container', 'network')}
                report['cleanup_verified'] = not any(remaining.values())
                report['remaining'] = remaining
            except Exception as error:
                report['cleanup_error'] = type(error).__name__
        report['source_unchanged'] = runtime.run('git', 'rev-parse', 'HEAD') == revision and not runtime.run('git', 'status', '--porcelain')
        if report['result'] == 'COMPONENT_PASS' and (report.get('final_open_handles') != 0 or report.get('closure_error')):
            report['result'] = 'COMPONENT_INCOMPLETE'
        report['counts'] = {state: sum(r['state'] == state for r in schedule) for state in ('not_started', 'attempted', 'success', 'failed')}
        report['artifacts'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in output.iterdir() if p.is_file()}
        save('manifest.json', {'value': report, 'signature': key.sign(b'CHAKRA-LP04-RUN-v1\0' + canonical(report)).hex()})
        if report['cleanup_verified'] and json.loads(marker.read_bytes())['run_id'] == output.name:
            marker.unlink()
        lease.close()
        event('finished', result=report['result'], cleanup=report['cleanup_verified'], counts=report['counts'])
    return 0 if report['result'] == 'COMPONENT_PASS' and report['cleanup_verified'] and report['source_unchanged'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
