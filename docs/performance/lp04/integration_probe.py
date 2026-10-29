"""Actual executor replay/crash/expiry proof, with an explicit private observer.

This is a synthetic fault cohort, not a latency benchmark. Run from the clean
worktree with pinned Python. The shared native lease serializes its fixtures.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import uuid

sys.path.insert(0, str(Path.cwd()))
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import business_lab, resource_lab, runtime, session_lab
from chakravyuh.authorization import tls_context
from chakravyuh.business import SCOPES
from chakravyuh.credential_inventory import MAX_FAMILIES, MAX_HANDLES
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import Probe
from chakravyuh.resource_vault import Revoker
from chakravyuh.resource_validation import container, runtime_logs, wait_for
from chakravyuh.response_lab import RevocationVerifier
from chakravyuh.vault import Client, KEYS


class Integration(Probe):
    def __init__(self, lifetimes, trials):
        super().__init__(samples=2, trials=trials)
        self.lifetimes = lifetimes
        self.observer = self.state / 'lp04-observer'
        self.observer.mkdir(mode=0o700)
        script = self.observer / 'runtime_observer.py'
        script.write_bytes(Path(__file__).with_name('runtime_observer.py').read_bytes())
        script.chmod(0o600)
        self.original_compose = business_lab.COMPOSE
        config = json.loads(self.original_compose.read_text())
        if not {'business-a', 'business-b', 'protected-db', 'baseline-db'} <= set(config.get('services', {})):
            raise runtime.RuntimeFailure('unexpected business Compose base')
        if 'authorizer' in config['services']:
            # The executor normally comes from authorization-compose; this
            # overlay intentionally overrides only its command and mount.
            raise runtime.RuntimeFailure('unexpected executor definition in business Compose base')
        for service in config['services'].values():
            service['volumes'] = [str(runtime.ROOT / 'runtime' / v[2:])
                if isinstance(v, str) and v.startswith('./') else v
                for v in service.get('volumes', [])]
        config['services']['authorizer'] = {
            'command': ['python', '/run/lp04-observer/runtime_observer.py'],
            'volumes': [str(self.observer) + ':/run/lp04-observer']}
        self.compose = self.state / 'observer-compose.json'
        self.compose.write_text(json.dumps(config)); self.compose.chmod(0o600)
        business_lab.COMPOSE = self.compose
        self.report.update(component='integrated-family-credential-fault-proof',
            observer='explicit synthetic bearer capture and reply barriers; NOT a latency cohort',
            original_v1_stolen_leaf_outcome='DEMONSTRATED EXPOSURE under amendment v1.2',
            lifetimes_requested=lifetimes, post_closure_trials_requested=trials)

    def exact(self, credential, target='customer_a', method='GET', label='positive'):
        status, value, elapsed = self.call(credential['principal'], target, method=method,
            body=self.oracle[target] if method == 'PUT' else None,
            credential=credential, test=label)
        if status != 200 or value.get('record') != self.oracle[target]:
            raise runtime.RuntimeFailure('integrated positive control failed: ' + label)
        return value, elapsed

    def witness(self, family, resource='customer_a', action='decrypt'):
        directory = self.observer / 'witnesses'
        if not directory.is_dir():
            raise runtime.RuntimeFailure('private observer witnesses missing')
        rows = [json.loads(p.read_text()) for p in directory.glob('*.json')]
        matches = [r for r in rows if (r['family'],r['resource'],r['action']) == (family,resource,action)]
        with self.registry.connect() as db:
            row = db.execute("SELECT id FROM sessions.crypto_handles WHERE family=%s AND resource=%s "
                "AND action=%s AND phase='active' ORDER BY created_at DESC LIMIT 1", (family,resource,action)).fetchone()
        return next(r for r in matches if r['handle'] == row['id'])

    def decrypt(self, token, target='customer_a', actor='business-a'):
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            payload = db.execute('SELECT payload FROM business.records WHERE resource=%s', (target,)).fetchone()[0]
        status, value, _ = Client(self.manifest, actor, token=token).call('POST','transit/decrypt/'+target,payload)
        exact = (status == 200 and json.loads(base64.b64decode(value['data']['plaintext'])) == self.oracle[target])
        return status, exact, 'plaintext' in value.get('data', {})

    def arm(self, point, action='pause'):
        for name in ('control.json','claimed.json','event.json','release'):
            (self.observer/name).unlink(missing_ok=True)
        event_id = uuid.uuid4().hex
        (self.observer/'control.json').write_text(json.dumps(dict(id=event_id,point=point,action=action)))
        return event_id

    def event(self, event_id):
        def reached():
            path = self.observer/'event.json'
            return path.exists() and json.loads(path.read_text()).get('id') == event_id
        wait_for(reached, 5)
        return json.loads((self.observer/'event.json').read_text())

    def restart(self):
        authorizer = container(self, 'authorizer')
        runtime.run('docker','restart',authorizer)
        # Every unsuccessful readiness attempt remains an observation.
        credential = self.login('user-a')
        wait_for(lambda: self.call('user-a','customer_a',credential=credential,
            test='explicit_executor_restart_readiness')[0] == 200, 20)
        return credential

    def revoke(self, credential):
        started = time.monotonic_ns()
        status, result, _ = session_lab.request(self.manifest,'POST','/revoke',
            body={'family':credential['family']},identity='operator')
        verifier = RevocationVerifier(self.manifest,self.registry,{credential['family']:credential})
        try:
            native = verifier(credential['family'])
        finally:
            verifier.issuers.close()
        if status != 200 or result.get('registry_state') != 'revoked' or not all(
                native[k] for k in ('registry_revoked','protected_denied','resource_handles_fenced')):
            raise runtime.RuntimeFailure('independent family closure failed')
        return {'elapsed_ms':(time.monotonic_ns()-started)/1e6,'native':native}

    def scopes(self):
        # Native policy grants update per (subject, resource). Use one accepted
        # executor family per resource so all twelve real leaves can be minted
        # without inventing a broader grant.
        plan = {'user-a': ('customer_a',), 'user-b': ('customer_b',),
                'synthetic-admin': ('billing_a', 'billing_b'),
                'service-a': ('config_a',), 'service-b': ('config_b',)}
        credentials = {}
        copied = []
        for principal, targets in plan.items():
            credential = credentials[principal] = self.login(principal)
            for target in targets:
                self.exact(credential, target, label='native_scope_read_' + principal)
                self.exact(credential, target, 'PUT', 'native_scope_update_' + principal)
                for action in ('encrypt', 'decrypt'):
                    copied.append(self.witness(credential['family'], target, action))
        def admin_paths(resource):
            return [('POST', 'auth/token/renew-self', {'increment': '1h'}),
                    ('POST', 'auth/token/create', {}),
                    ('POST', 'auth/token/create-orphan', {}),
                    ('GET', 'transit/export/encryption-key/' + resource, None),
                    ('POST', 'transit/keys/' + resource + '/rotate', {})]
        rows = []; metadata = []
        issuers = resource_lab.issuer(self.manifest)
        try:
            for leaf in copied:
                client = Client(self.manifest, 'business-a', token=leaf['token'])
                ctl = issuers.for_resource(leaf['resource']).controller()
                with self.registry.connect() as db:
                    row = db.execute('SELECT accessor FROM sessions.crypto_handles WHERE id=%s', (leaf['handle'],)).fetchone()
                status, value, _ = ctl.call('POST', 'auth/token/lookup-accessor', {'accessor': row['accessor']})
                data = value.get('data', {}); name = 'family-v1-' + leaf['action'] + '-' + leaf['resource']
                bounded = (status == 200 and data.get('policies') == [name]
                    and data.get('num_uses') == 0 and data.get('renewable') is False
                    and data.get('explicit_max_ttl') == 30 and 0 < data.get('ttl', 0) <= 30)
                metadata.append(bounded)
                self.report.setdefault('token_metadata', []).append({'resource': leaf['resource'],
                    'action': leaf['action'], 'status': status, 'bounded': bounded,
                    'policies': data.get('policies'), 'num_uses': data.get('num_uses'),
                    'renewable': data.get('renewable'), 'explicit_max_ttl': data.get('explicit_max_ttl'),
                    'ttl': data.get('ttl')})
                for target in KEYS:
                    for action in ('encrypt', 'decrypt'):
                        if action == 'encrypt':
                            body = {'plaintext': base64.b64encode(b'synthetic-stolen-encrypt').decode()}
                        else:
                            with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
                                body = db.execute('SELECT payload FROM business.records WHERE resource=%s', (target,)).fetchone()[0]
                        status, value, _ = client.call('POST', 'transit/' + action + '/' + target, body)
                        allowed = (target, action) == (leaf['resource'], leaf['action'])
                        rows.append(dict(source=leaf['resource'], purpose=leaf['action'], target=target,
                            action=action, status=status, expected_allowed=allowed,
                            data_present=bool(value.get('data'))))
                for method, path, body in admin_paths(leaf['resource']):
                    status, value, _ = client.call(method, path, body)
                    rows.append(dict(source=leaf['resource'], purpose=leaf['action'], path=path,
                        status=status, expected_allowed=False, data_present=bool(value.get('data'))))
            expected = len(copied) * (len(KEYS) * 2 + len(admin_paths(KEYS[0])))
            self.checks['twelve_actual_executor_tokens_native_metadata_bounded'] = len(metadata) == 12 and all(metadata)
            self.checks['actual_executor_tokens_exact_resource_action_and_admin_denials'] = len(rows) == expected and all(
                row['status'] == (200 if row['expected_allowed'] else 403)
                and (row['expected_allowed'] or not row['data_present']) for row in rows)
            replay_leaf = next(r for r in copied if (r['family'], r['resource'], r['action'])
                == (credentials['user-a']['family'], 'customer_a', 'decrypt'))
            token = replay_leaf['token']
            replay = [self.decrypt(token) for _ in range(3)]
            self.report['accepted_stolen_leaf_replay'] = {'statuses': [r[0] for r in replay],
                'exact_reads': sum(r[1] for r in replay), 'classification': 'accepted exposure, not prevented',
                'reachable_endpoint': True, 'application_certificate': True}
            self.checks['accepted_repeated_decrypt_exposure_demonstrated'] = all(r[0] == 200 and r[1] for r in replay)
            self.report['scope_matrix'] = rows
            self.report['revoker_permission_negatives'] = self.revoker_negatives()
            self.report['family_closures'] = {principal: self.revoke(credential)
                for principal, credential in credentials.items()}
            denied = [self.decrypt(token) for _ in range(self.trials)]
            self.checks['all_copied_leaf_uses_denied_after_verified_closure'] = len(denied) == self.trials and all(r[0] == 403 and not r[2] for r in denied)
            self.report['post_closure_copied_leaf'] = {'planned': self.trials, 'executed': len(denied),
                'statuses': [r[0] for r in denied]}
            all_leaves = [self.decrypt(row['token']) for row in copied]
            self.checks['all_twelve_copied_leaves_denied_after_verified_closure'] = (
                len(all_leaves) == 12 and all(r[0] == 403 and not r[2] for r in all_leaves))
            self.report['post_closure_all_leaves'] = {'planned': len(copied), 'executed': len(all_leaves),
                'statuses': [r[0] for r in all_leaves],
                'exact_plaintext_reads': sum(1 for r in all_leaves if r[1])}
        finally:
            issuers.close()

    def revoker_negatives(self):
        """crypto-revoker may look up/revoke accessors but must not mint or decrypt."""
        revoker = Revoker(tls_context(self.state / 'pki', 'crypto-revoker'), 'localhost',
                          self.manifest['vault_port'], reuse_transport=False)
        try:
            controller = revoker.issuer.controller()
            control = controller.call('POST', 'auth/token/lookup-accessor', {'accessor': controller.accessor})
            attempts = []
            for method, path, body in (
                    ('POST', 'auth/token/create/family-v1-decrypt-customer_a', {'policies': ['family-v1-decrypt-customer_a'], 'ttl': '30s'}),
                    ('POST', 'auth/token/create/one-decrypt-customer_a', {'policies': ['one-decrypt-customer_a'], 'num_uses': 1, 'ttl': '30s'}),
                    ('POST', 'transit/decrypt/customer_a', {'ciphertext': 'vault:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}),
                    ('POST', 'transit/encrypt/customer_a', {'plaintext': 'c3ludGhldGlj'}),
                    ('PUT', 'sys/policies/acl/synthetic-escape', {'policy': '{}'}),
                    ('POST', 'transit/keys/customer_a/rotate', {})):
                status, value, _ = controller.call(method, path, body)
                attempts.append({'path': path, 'status': status, 'data_present': bool(value.get('data'))})
            self.report['revoker_native_metadata'] = {'positive_lookup_status': control[0]}
            self.checks['crypto_revoker_can_lookup_but_cannot_mint_decrypt_or_admin'] = (
                control[0] == 200 and len(attempts) == 6
                and all(r['status'] == 403 and not r['data_present'] for r in attempts))
            return attempts
        finally:
            revoker.close()

    def crashes(self):
        rows=[]
        for point in ('mint_reply','accessor_committed'):
            credential=self.login('user-a');event_id=self.arm(point)
            with ThreadPoolExecutor(max_workers=1) as worker:
                request=worker.submit(self.call,'user-a','customer_a',credential=credential,test='actual_sigkill_'+point)
                event=self.event(event_id)
                auth=json.loads((self.observer/'mint-witness.json').read_text())
                before=self.decrypt(auth['client_token'])
                with self.registry.connect() as db:
                    inventory=db.execute('SELECT phase,accessor FROM sessions.crypto_handles WHERE family=%s',
                        (credential['family'],)).fetchall()
                cid=container(self,'authorizer');runtime.run('docker','kill','--signal','KILL',cid)
                wait_for(lambda:not runtime.ensure_owned(self.manifest,cid)['State']['Running'])
                killed=runtime.ensure_owned(self.manifest,cid)['State']['ExitCode']==137
                response_status=None; response_error=None
                try:
                    response_status=request.result(timeout=6)[0]
                except Exception as exc:
                    # The killed executor can only fail or drop this in-flight request.
                    response_error=type(exc).__name__
            (self.observer/'control.json').unlink(missing_ok=True)
            self.restart()
            after=self.decrypt(auth['client_token'])
            with self.registry.connect() as db:
                closed=db.execute("SELECT bool_and(phase='closed' AND closed_at IS NOT NULL) AS ok "
                    'FROM sessions.crypto_handles WHERE family=%s',(credential['family'],)).fetchone()['ok']
                pending=db.execute('SELECT count(*) AS n FROM sessions.operations WHERE family=%s AND closed_at IS NULL',
                    (credential['family'],)).fetchone()['n']
            rows.append(dict(point=point,native_live_before=before[0]==200 and before[1],
                exit_137=killed,response_status=response_status,response_error=response_error,
                durable_phase=inventory[0]['phase'],
                accessor_present=bool(inventory[0]['accessor']),native_denied_after=after[0]==403 and not after[2],
                inventory_closed=closed,operations_pending=pending,event_id=event['id']))
        self.report['actual_process_crashes']=rows
        expected={'mint_reply':('intent',False),'accessor_committed':('active',True)}
        self.checks['actual_sigkill_at_mint_and_accessor_commit_recovers_authority']=all(
            r['native_live_before'] and r['exit_137'] and r['response_status']!=200
            and r['durable_phase']==expected[r['point']][0]
            and r['accessor_present']==expected[r['point']][1]
            and r['native_denied_after'] and r['inventory_closed'] and r['operations_pending']==0 for r in rows)

    def lost_reply(self):
        credential=self.login('user-a');event_id=self.arm('mint_reply','drop')
        status,_,_=self.call('user-a','customer_a',credential=credential,test='actual_mint_reply_dropped')
        self.event(event_id)
        auth=json.loads((self.observer/'mint-witness.json').read_text())
        before=self.decrypt(auth['client_token'])
        with self.registry.connect() as db:
            rows=db.execute('SELECT phase,accessor FROM sessions.crypto_handles WHERE family=%s',
                (credential['family'],)).fetchall()
        # Ambiguity must actually latch readiness: a second admitted family is
        # refused before restart and creates no new durable handle.
        latched=self.login('user-a')
        second_status,_,_=self.call('user-a','customer_a',credential=latched,test='lost_reply_readiness_latched')
        with self.registry.connect() as db:
            second_rows=db.execute('SELECT count(*) AS n FROM sessions.crypto_handles WHERE family=%s',
                (latched['family'],)).fetchone()['n']
        self.report['lost_reply_latch']={'second_family_status':second_status,'second_family_handles':second_rows}
        self.restart();after=self.decrypt(auth['client_token'])
        self.checks['native_mint_reply_loss_has_one_durable_intent_and_no_replay']=(status==503
            and len(rows)==1 and rows[0]['phase']=='intent' and rows[0]['accessor'] is None
            and before[0]==200 and before[1] and after[0]==403 and not after[2])
        self.checks['ambiguous_mint_reply_loss_latches_readiness_before_restart']=(
            second_status==503 and second_rows==0)

    def reconcile(self):
        """Operation completion does not replace native reusable-handle closure."""
        credential=self.login('user-a')
        event_id=self.arm('accessor_committed','drop')
        status,_,_=self.call('user-a','customer_a',credential=credential,test='reconcile_uncertain_live_handle')
        self.event(event_id)
        auth=json.loads((self.observer/'mint-witness.json').read_text())
        with self.registry.connect() as db:
            op=db.execute('SELECT id,closed_at FROM sessions.operations WHERE family=%s '
                'ORDER BY opened_at DESC LIMIT 1',(credential['family'],)).fetchone()
            row=db.execute('SELECT id,phase,accessor FROM sessions.crypto_handles WHERE family=%s '
                'ORDER BY created_at DESC LIMIT 1',(credential['family'],)).fetchone()
        before=self.decrypt(auth['client_token'])
        result=resource_lab.reconcile(self.manifest, op['id'])
        after=self.decrypt(auth['client_token'])
        with self.registry.connect() as db:
            final=db.execute('SELECT phase,closed_at FROM sessions.crypto_handles WHERE id=%s',
                (row['id'],)).fetchone()
            ctx=db.execute('SELECT resources FROM sessions.operations WHERE id=%s',
                (op['id'],)).fetchone()['resources']
        fresh=self.login('user-a')
        status2,value2,_=self.call('user-a','customer_a',credential=fresh,test='reconcile_service_recovered')
        self.report['operator_reconciliation']={'request_status':status,'handle_phase_before':row['phase'],
            'operation_complete_before_reconciliation':bool(op['closed_at']),
            'accessor_present':bool(row['accessor']),'resource_authority':result.get('resource_authority'),
            'receipt_present':result.get('receipt_present'),'handle_phase_after':final['phase'] if final else None,
            'credential_state':(ctx or {}).get('credential_state'),'copied_before_status':before[0],
            'copied_after_status':after[0],'recovered_status':status2}
        self.checks['operator_reconciliation_closes_live_reusable_handle']=(
            status==503 and bool(op['closed_at']) and row['phase']=='active' and bool(row['accessor'])
            and result.get('resource_authority')=='fenced'
            and final is not None and final['phase']=='closed' and final['closed_at'] is not None
            and (ctx or {}).get('credential_state')=='inventory_managed'
            and before[0]==200 and before[1] and after[0]==403 and not after[2]
            and status2==200 and value2.get('record')==self.oracle['customer_a'])

    def transit_loss(self):
        """A genuinely lost Transit reply yields no output; closure is verified."""
        credential=self.login('user-a');self.exact(credential,label='transit_loss_prior_read')
        witness=self.witness(credential['family'])
        event_id=self.arm('transit_reply','drop')
        status,value,_=self.call('user-a','customer_a',credential=credential,test='lost_transit_reply')
        self.event(event_id)
        with self.registry.connect() as db:
            rows=db.execute('SELECT phase,accessor FROM sessions.crypto_handles WHERE family=%s',
                (credential['family'],)).fetchall()
        closure=self.revoke(credential)
        after=self.decrypt(witness['token'])
        self.report['lost_transit_reply']={'status':status,'record_present':'record' in value,
            'live_phase':rows[0]['phase'] if rows else None,'rows':len(rows),
            'closure_state':closure['native'].get('registry_revoked'),
            'copied_after_status':after[0]}
        self.checks['lost_transit_reply_has_no_output_and_verified_closure']=(
            status==503 and 'record' not in value and len(rows)==1
            and rows[0]['phase']=='active' and after[0]==403 and not after[2])
        # Malformed reply: real native decryption occurred, but the executor must
        # reject the unusable plaintext and emit no record.
        credential2=self.login('user-a');self.exact(credential2,label='transit_malformed_prior_read')
        witness2=self.witness(credential2['family'])
        event2=self.arm('transit_reply','malform')
        status2,value2,_=self.call('user-a','customer_a',credential=credential2,test='malformed_transit_reply')
        self.event(event2)
        self.revoke(credential2)
        after2=self.decrypt(witness2['token'])
        self.report['malformed_transit_reply']={'status':status2,'record_present':'record' in value2,
            'copied_after_status':after2[0]}
        self.checks['malformed_transit_reply_is_rejected_without_output']=(
            status2==503 and 'record' not in value2 and after2[0]==403 and not after2[2])

    def controller_loss(self):
        """A definitive 403 from a revoked controller must refresh once and recover."""
        credential=self.login('user-a');self.exact(credential,label='controller_loss_prior_read')
        witness=self.witness(credential['family'])
        path=self.observer/'controller-crypto-issuer-a.json'
        wait_for(path.exists,5)
        old=json.loads(path.read_text())['accessor']
        # Close the executor's cached controller accessor through the separate
        # trusted revoker (positively controlled native closure). Its children,
        # including this family's live leaf, are invalidated: the documented
        # scope-wide parent-tree blast radius.
        revoker=Revoker(tls_context(self.state/'pki','crypto-revoker'),'localhost',
            self.manifest['vault_port'],reuse_transport=False)
        try:
            revoker.issuer.revoke(old)
        finally:
            revoker.close()
        other=self.login('user-b')
        status2,value2,_=self.call('user-b','customer_b',credential=other,test='controller_refresh_retry')
        third=self.login('user-a')
        status3,value3,_=self.call('user-a','customer_a',credential=third,test='controller_refresh_service')
        fresh=resource_lab.issuer(self.manifest)
        try:
            ctl=fresh.for_resource('customer_a').controller()
            closed=ctl.call('POST','auth/token/lookup-accessor',{'accessor':old})
            control=ctl.call('POST','auth/token/lookup-accessor',{'accessor':ctl.accessor})
        finally:
            fresh.close()
        collateral=self.decrypt(witness['token'])
        self.report['controller_loss']={'old_controller_lookup_status':closed[0],
            'positive_control_status':control[0],'after_refresh_status':status2,
            'second_family_status':status3,'collateral_live_leaf_status':collateral[0],
            'collateral_note':'parent-tree closure invalidates existing scope leaves; availability, not containment failure'}
        self.checks['definitive_controller_loss_refreshes_once_and_keeps_service']=(
            closed[0] in (400,403) and control[0]==200
            and status2==200 and value2.get('record')==self.oracle['customer_b']
            and status3==200 and value3.get('record')==self.oracle['customer_a'])

    def renewal(self):
        """Renewal and principal disable must close native handles before success."""
        credential=self.login('user-a');self.exact(credential,label='renewal_live_read')
        witness=self.witness(credential['family'])
        status,renewed,_=session_lab.request(self.manifest,'POST','/renew',body={},
            token=credential['token'],identity='client')
        with self.registry.connect() as db:
            rows=db.execute('SELECT phase,closed_at FROM sessions.crypto_handles WHERE family=%s',
                (credential['family'],)).fetchall()
        old=self.decrypt(witness['token'])
        newcred=dict(renewed) if isinstance(renewed,dict) else {}
        status2,value2,_=self.call('user-a','customer_a',credential=newcred,test='renewal_new_epoch')
        self.report['renewal']={'status':status,'epoch':newcred.get('epoch'),
            'old_family':credential['family'],'old_token_status':old[0],
            'rows':len(rows),'all_closed':bool(rows) and all(r['phase']=='closed' and r['closed_at'] for r in rows),
            'new_read_status':status2}
        self.checks['renewal_closes_old_epoch_native_handles_before_replacement']=(
            status==200 and newcred.get('epoch')==2 and newcred.get('family')==credential['family']
            and old[0]==403 and not old[2] and bool(rows)
            and all(r['phase']=='closed' and r['closed_at'] for r in rows)
            and status2==200 and value2.get('record')==self.oracle['customer_a'])
        victim=self.login('user-b');self.exact(victim,'customer_b',label='disable_live_read')
        token=self.witness(victim['family'],'customer_b')['token']
        disabled=session_lab.request(self.manifest,'POST','/disable',
            body={'principal':'user-b'},identity='operator')[1]
        after=self.decrypt(token,target='customer_b')
        with self.registry.connect() as db:
            rows2=db.execute('SELECT phase,closed_at FROM sessions.crypto_handles WHERE family=%s',
                (victim['family'],)).fetchall()
        self.report['principal_disable']={'state':disabled.get('registry_state'),
            'closed_handles':disabled.get('crypto_handles_closed'),'old_token_status':after[0],
            'rows':len(rows2),'all_closed':bool(rows2) and all(r['phase']=='closed' and r['closed_at'] for r in rows2)}
        self.checks['principal_disable_closes_live_reusable_handles']=(
            disabled.get('registry_state')=='revoked' and after[0]==403 and not after[2]
            and bool(rows2) and all(r['phase']=='closed' and r['closed_at'] for r in rows2))

    def transit_race(self):
        credential=self.login('user-a');self.exact(credential,label='transit_race_positive')
        witness=self.witness(credential['family']);event_id=self.arm('transit_reply')
        with ThreadPoolExecutor(max_workers=2) as worker:
            request=worker.submit(self.call,'user-a','customer_a',credential=credential,test='native_transit_reply_held')
            self.event(event_id)
            revoke=worker.submit(session_lab.request,self.manifest,'POST','/revoke',
                body={'family':credential['family']},identity='operator')
            with self.registry.connect() as db:
                def blocked():
                    db.execute('SELECT pg_stat_clear_snapshot()')
                    return db.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity "
                        "WHERE query LIKE %s AND cardinality(pg_blocking_pids(pid))>0) AS blocked",
                        ('UPDATE sessions.families SET state=%',)).fetchone()['blocked']
                wait_for(blocked,3)
            self.checks['native_transit_reply_guard_blocks_revocation']=not revoke.done()
            (self.observer/'release').touch(mode=0o600)
            response=request.result(timeout=5);closure=revoke.result(timeout=5)
        after=self.decrypt(witness['token'])
        self.checks['transit_reply_then_verified_revoke_has_no_late_copied_access']=(response[0]==200
            and response[1].get('record')==self.oracle['customer_a'] and closure[0]==200
            and closure[1].get('registry_state')=='revoked' and after[0]==403 and not after[2])

    def _wait_blocked(self, pattern, timeout=3):
        with self.registry.connect() as db:
            def blocked():
                db.execute('SELECT pg_stat_clear_snapshot()')
                return db.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity "
                    "WHERE query LIKE %s AND cardinality(pg_blocking_pids(pid))>0) AS b",
                    (pattern,)).fetchone()['b']
            wait_for(blocked, timeout)

    def renewal_race(self):
        """Renewal/disable during held output must wait, then close native handles."""
        credential=self.login('user-a');self.exact(credential,label='renewal_race_prior_read')
        witness=self.witness(credential['family'])
        event_id=self.arm('transit_reply')
        with ThreadPoolExecutor(max_workers=2) as worker:
            request=worker.submit(self.call,'user-a','customer_a',credential=credential,
                test='renewal_race_held_output')
            self.event(event_id)
            renew=worker.submit(session_lab.request,self.manifest,'POST','/renew',body={},
                token=credential['token'],identity='client')
            self._wait_blocked('%lock_identity%')
            blocked=not renew.done()
            (self.observer/'release').touch(mode=0o600)
            response=request.result(timeout=5);renewed=renew.result(timeout=5)
        old=self.decrypt(witness['token'])
        # Capture old-epoch rows before the replacement epoch mints its handle.
        with self.registry.connect() as db:
            rows=db.execute('SELECT phase,closed_at FROM sessions.crypto_handles '
                'WHERE family=%s AND epoch=%s',(credential['family'],credential['epoch'])).fetchall()
        newcred=dict(renewed[1]) if renewed[0]==200 else {}
        status2,value2,_=self.call('user-a','customer_a',credential=newcred,test='renewal_race_new_epoch')
        self.report['renewal_race']={'blocked':blocked,'held_output_status':response[0],
            'renew_status':renewed[0],'epoch':newcred.get('epoch'),'old_token_status':old[0],
            'all_closed':bool(rows) and all(r['phase']=='closed' and r['closed_at'] for r in rows),
            'new_read_status':status2}
        self.checks['renewal_waits_for_held_output_then_closes_old_epoch']=(
            blocked and response[0]==200 and renewed[0]==200 and newcred.get('epoch')==2
            and old[0]==403 and not old[2] and bool(rows)
            and all(r['phase']=='closed' and r['closed_at'] for r in rows)
            and status2==200 and value2.get('record')==self.oracle['customer_a'])
        # principal disable of user-b already ran in the renewal phase, so use
        # service-a here; later phases use user-a and synthetic-admin.
        victim=self.login('service-a');self.exact(victim,'customer_a',label='disable_race_prior_read')
        token=self.witness(victim['family'],'customer_a')['token']
        event2=self.arm('transit_reply')
        with ThreadPoolExecutor(max_workers=2) as worker:
            request=worker.submit(self.call,'service-a','customer_a',credential=victim,
                test='disable_race_service_a_held_output')
            self.event(event2)
            disable=worker.submit(session_lab.request,self.manifest,'POST','/disable',
                body={'principal':'service-a'},identity='operator')
            # Principal disable locks the principal row before the families.
            self._wait_blocked('%UPDATE sessions.principals SET enabled=%')
            blocked2=not disable.done()
            (self.observer/'release').touch(mode=0o600)
            response2=request.result(timeout=5);disabled=disable.result(timeout=5)
        after=self.decrypt(token,target='customer_a')
        with self.registry.connect() as db:
            rows2=db.execute('SELECT phase,closed_at FROM sessions.crypto_handles WHERE family=%s',
                (victim['family'],)).fetchall()
        self.report['disable_race']={'blocked':blocked2,'held_output_status':response2[0],
            'disable_status':disabled[0],'state':disabled[1].get('registry_state'),
            'old_token_status':after[0],
            'all_closed':bool(rows2) and all(r['phase']=='closed' and r['closed_at'] for r in rows2)}
        self.checks['disable_waits_for_held_output_then_closes_live_handles']=(
            blocked2 and response2[0]==200 and disabled[0]==200
            and disabled[1].get('registry_state')=='revoked' and after[0]==403 and not after[2]
            and bool(rows2) and all(r['phase']=='closed' and r['closed_at'] for r in rows2))

    def handle_capacity(self):
        """Reach the 128-handle bound; the 129th is refused without eviction."""
        ready=self.restart();self.revoke(ready)
        families=[self.login('synthetic-admin') for _ in range(16)]
        contexts=[(resource,method) for resource in
                  ('customer_a','customer_b','billing_a','billing_b') for method in ('GET','PUT')]
        for c in families:
            for resource,method in contexts:
                self.exact(c,resource,method,label='handle_capacity')
        query=("SELECT count(*) AS handles,count(DISTINCT family) AS families "
               "FROM sessions.crypto_handles WHERE phase<>'closed'")
        with self.registry.connect() as db:
            before=db.execute(query).fetchone()
        denied=self.login('synthetic-admin')
        status,_,_=self.call('synthetic-admin','customer_a',credential=denied,test='handle_limit_overflow')
        with self.registry.connect() as db:
            after=db.execute(query).fetchone()
        self.exact(families[0],'customer_a',label='handle_limit_existing_family')
        self.report['handle_capacity']={'handle_limit':MAX_HANDLES,'family_limit':MAX_FAMILIES,
            'live_before':before,'live_after':after,'overflow_status':status}
        self.checks['handle_limit_refuses_129th_without_evicting_live_families']=(
            status==503 and before['handles']==MAX_HANDLES and after['handles']==MAX_HANDLES
            and before['families']==after['families']==16)
        self.restart()

    def capacity(self):
        ready = self.restart()  # Native closure of previous inventory, no silent eviction.
        self.revoke(ready)
        families=[self.login('user-a') for _ in range(MAX_FAMILIES)]
        # Login creates no Vault handle. No credentials are prewarmed off the clock.
        for c in families:self.exact(c,label='capacity_family_first_use')
        denied=self.login('user-a')
        with self.registry.connect() as db:
            before=db.execute('SELECT count(*) AS n FROM sessions.crypto_handles').fetchone()['n']
            prior={row['id'] for row in db.execute("SELECT id FROM sessions.crypto_handles WHERE phase<>'closed'").fetchall()}
        status,_,_=self.call('user-a','customer_a',credential=denied,test='capacity_new_family_denied')
        with self.registry.connect() as db:
            after=db.execute('SELECT count(*) AS n FROM sessions.crypto_handles').fetchone()['n']
            live=db.execute("SELECT count(*) AS handles,count(DISTINCT family) AS families FROM sessions.crypto_handles WHERE phase<>'closed'").fetchone()
            closed={row['id'] for row in db.execute("SELECT id FROM sessions.crypto_handles WHERE phase='closed' AND id=ANY(%s)", (list(prior),)).fetchall()}
            admitted=db.execute("SELECT count(*) AS n FROM sessions.crypto_handles WHERE family=%s AND phase<>'closed'",
                (denied['family'],)).fetchone()['n']
        for c in families:self.exact(c,label='capacity_existing_family_survives')
        # R4 revised semantics: the 32-live-family bound is still hard (a new
        # family is admitted only by retiring at most four idle leaves from
        # other contexts; no active/needed eviction). The 128-handle proof in
        # handle_capacity is unchanged and separately asserted.
        self.checks['family_pressure_admits_after_bounded_idle_retirement']=(
            status==200 and 1<=len(closed)<=4 and live['families']<=MAX_FAMILIES and live['handles']<=MAX_HANDLES)
        # The previously refused family must now own native authority; the
        # 32 previously admitted families were re-proved by exact() above.
        self.checks['pressure_retirement_preserves_admitted_family_availability']=(admitted>0)
        self.report['capacity']={'family_limit':MAX_FAMILIES,'handle_limit':MAX_HANDLES,
            'native_live':live,'overflow_status':status,'inventory_rows_before':before,
            'inventory_rows_after':after,'prior_live_closed':len(closed),
            'admitted_family_live_handles':admitted,
            'semantics':'R4 bounded idle retirement; 128-handle proof unchanged'}
        self.restart()

    def expiry(self):
        credential=self.login('user-a');rows=[];previous=None;start=time.monotonic()
        for index in range(self.lifetimes):
            intended=start+31*index
            while time.monotonic()<intended:time.sleep(min(.25,intended-time.monotonic()))
            if previous:
                status,_,plain=self.decrypt(previous['token'])
                self.checks['expired_copied_tokens_denied_'+str(index)]=status==403 and not plain
            _,elapsed=self.exact(credential,label='low_rate_first_or_refresh')
            current=self.witness(credential['family']);_,warm=self.exact(credential,label='low_rate_warm')
            again=self.witness(credential['family'])
            rows.append({'index':index,'intended_offset_s':31*index,'actual_offset_s':time.monotonic()-start,
                'first_or_refresh_ms_with_observer':elapsed,'warm_ms_with_observer':warm,
                'handle_changed':previous is None or current['handle']!=previous['handle'],
                'warm_handle_reused':again['handle']==current['handle']})
            previous=current
        self.report['lifetimes']=rows
        self.checks['six_timepoints_span_five_lifetimes_with_native_expiry']=(len(rows)>=6
            and rows[-1]['actual_offset_s']>=155 and all(r['handle_changed'] and r['warm_handle_reused'] for r in rows))
        self.report['low_rate_terminal_closure']=self.revoke(credential)

    PHASES = ('scopes','crashes','lost_reply','reconcile','transit_loss','controller_loss',
              'transit_race','renewal','renewal_race','capacity','handle_capacity','expiry')

    def execute(self, phases=None):
        try:
            resource_lab.prepare(self.manifest);resource_lab.start(self.manifest)
            for name in (phases or self.PHASES):
                self.report['phase']=name
                print(json.dumps({'phase':name,'project':self.manifest['project']}),flush=True)
                getattr(self,name)()
            self.report['phase']='complete'
            self.report['component_result']='PASS' if all(self.checks.values()) else 'FAIL'
        except Exception as exc:
            self.report['failure_type']=type(exc).__name__
            import traceback
            (self.state/'integration-error.private').write_text(traceback.format_exc())
        finally:
            try:(self.state/'integration-runtime.private').write_text(runtime_logs(self))
            except Exception as exc:self.report['log_capture_error']=type(exc).__name__
            try:
                report = self.state/'integration-report.private.json'
                report.write_text(json.dumps(self.report));report.chmod(0o600)
            except Exception as exc:self.report['report_write_error']=type(exc).__name__
            try:business_lab.stop(self.manifest)
            finally:business_lab.COMPOSE=self.original_compose
        return self.report


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--lifetimes',type=int,default=6)
    parser.add_argument('--trials',type=int,default=100)
    parser.add_argument('--phases',default=','.join(Integration.PHASES),
        help='diagnostic subset; the acceptance cohort uses every phase')
    args=parser.parse_args()
    phases=tuple(name for name in args.phases.split(',') if name)
    if not 1<=args.lifetimes<=10 or not 1<=args.trials<=1000:parser.error('bounded cohort required')
    if not phases or any(name not in Integration.PHASES for name in phases):parser.error('unknown phase')
    os.umask(0o077)
    shared=Path(runtime.run('git','rev-parse','--path-format=absolute','--git-common-dir')).parent/'.local'
    lease=(shared/'native-suite.lock').open('a+b');fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
    marker=shared/'native-suite-active.json'
    if marker.exists() or runtime.run('git','status','--porcelain'):raise RuntimeError('clean source and reconciled native lease required')
    revision=runtime.run('git','rev-parse','HEAD');files=runtime.run('git','ls-files').splitlines()
    def inputs():return {f:hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in files}
    before=inputs();directory=shared/'latency-program-20261026'/('lp04-native-'+uuid.uuid4().hex);directory.mkdir(mode=0o700)
    marker.write_text(json.dumps(dict(run_id=directory.name,pid=os.getpid(),directory=str(directory),kind='lp04-native')))
    key=Ed25519PrivateKey.generate();(directory/'signing.pub').write_bytes(key.public_key().public_bytes_raw())
    probe=Integration.__new__(Integration);report={}
    try:
        probe.__init__(args.lifetimes,args.trials);report=probe.execute(phases)
    finally:
        if hasattr(probe,'manifest'):
            # Also covers an exception during observer construction/startup.
            # This helper checks exact fixture ownership before removal.
            try:business_lab.stop(probe.manifest)
            except Exception as exc:report['cleanup_error']=type(exc).__name__
            if hasattr(probe,'original_compose'):business_lab.COMPOSE=probe.original_compose
        remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q',
            '--filter','label=io.chakravyuh.instance='+probe.manifest['instance']).split()
            for kind in ('container','network')} if hasattr(probe,'manifest') else None
        report.update(revision=revision,source_inputs=before,source_unchanged=before==inputs(),
            fixture=probe.manifest['project'] if hasattr(probe,'manifest') else None,state_dir=str(probe.state) if hasattr(probe,'state') else None,
            cleanup_verified=remaining is not None and not any(remaining.values()),remaining_owned=remaining,
            external_provider_calls=0,product_acceptance='INCOMPLETE')
        (directory/'capture.json').write_bytes(canonical({'value':report,'signature':key.sign(b'CHAKRA-LP04-NATIVE-v1\0'+canonical(report)).hex()}))
        if report['cleanup_verified']:marker.unlink()
        fcntl.flock(lease,fcntl.LOCK_UN);lease.close()
        print(json.dumps({'directory':str(directory),'result':report.get('component_result'),
            'cleanup_verified':report['cleanup_verified'],'source_unchanged':report['source_unchanged']}),flush=True)
    return 0 if report.get('component_result')=='PASS' and report['source_unchanged'] and report['cleanup_verified'] else 1


if __name__=='__main__':raise SystemExit(main())
