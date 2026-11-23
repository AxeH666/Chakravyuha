"""Real Pressure Shield integration, native resource abuse and paired profiling."""
import concurrent.futures
import base64
import errno
import hashlib
import http.client
import json
import math
import socket
import sys
import subprocess
import threading
import time
import traceback
import uuid
from datetime import datetime
from pathlib import Path

import psycopg
from chakravyuh import (artifact_lab, backup_lab, business_lab, evidence_lab,
                        pressure_lab as lab, sampling)
from chakravyuh import resource_lab, runtime, session_lab, trap_lab
from chakravyuh.authorization import PATHS, request, tls_context
from chakravyuh.evidence import canonical
from chakravyuh.evidence import verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh.resource_access import ResourceAccess
from chakravyuh.resource_probe import inputs
from chakravyuh.resource_validation import drain

WORKER=runtime.ROOT/'runtime/pressure_probe_worker.py'


def values(text):
    return {key:int(value) for key,value in (line.split() for line in text.splitlines())}


class PressureResponseError(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


class Probe:
    def __init__(self, samples=0, recovery=True, continuity=False,
                 continuity_only=False):
        self.samples, self.recovery = samples, recovery
        self.continuity, self.continuity_only = continuity, continuity_only
        self.manifest=None;self.trap=None;self.restored=None
        self.project='chakravyuh-pressure-'+uuid.uuid4().hex[:8]
        self.report={'component':'pressure-shield','component_result':'FAIL','project':self.project,
            'source_inputs':inputs(),'checks':{},'phase':'bootstrap','product_acceptance':'NOT TESTED',
            'native_linux':'NOT TESTED','independent_storage':'NOT TESTED','complete_G16':'NOT TESTED',
            'agent_decapitation':'NOT TESTED'}
        self.checks=self.report['checks'];self.credentials={};self.private_values=[]
        self.report['observations']=[]

    def check(self,name,condition):
        self.checks[name]=bool(condition)
        if not condition:raise runtime.RuntimeFailure('pressure proof failed: '+name)

    def phase(self,name):
        self.report['phase']=name
        print(json.dumps({'phase':name,'checks':len(self.checks)}),file=sys.stderr,flush=True)

    def login(self,subject):
        credential=session_lab.registry(self.manifest).login(self.bootstraps[subject])
        self.credentials[subject]=credential
        self.private_values.extend((credential['token'],credential['csrf']))
        return credential

    def call(self,subject,target,*,method='GET',body=None,credential=None,variant='protected',test='functional',timeout=4):
        path=next(path for path,name in PATHS.items() if name==target)
        token=self.baseline_tokens[subject] if variant=='baseline' else (credential or self.credentials[subject])['token']
        identity=subject if subject.startswith('service-') else 'client'
        connection=http.client.HTTPSConnection('localhost',self.manifest['ports']['baseline_edge' if variant=='baseline' else 'edge'],
            context=self.contexts[identity],timeout=timeout)
        start=time.monotonic_ns()
        try:
            connection.request(method,path,body=json.dumps(body) if body is not None else None,
                headers={'Authorization':'Bearer '+token,**({'Content-Type':'application/json'} if body is not None else {})})
            response = connection.getresponse()
            status = response.status
            try:
                raw = response.read(16385)
                if len(raw) > 16384:
                    raise ValueError('response bound exceeded')
                value = json.loads(raw) if raw else {}
                if not isinstance(value, dict):
                    raise ValueError('response object required')
            except (ValueError, OSError, http.client.HTTPException) as error:
                # Response text can contain credentials. Retain only bounded facts.
                reason = type(error).__name__
                self.report.setdefault('response_failures', []).append({
                    'resource': target, 'status': status, 'error': reason,
                    'elapsed_ns': time.monotonic_ns() - start})
                raise PressureResponseError(status, reason) from error
        finally:connection.close()
        elapsed=(time.monotonic_ns()-start)/1e6
        grants={'user-a':{'customer_a','billing_a'},'user-b':{'customer_b','billing_b'},
            'service-a':{'customer_a','customer_b','config_a'},'service-b':{'billing_a','billing_b','config_b'},
            'synthetic-admin':{'customer_a','customer_b','billing_a','billing_b'}}
        out_scope=[v['private_note'] for name,v in self.original_oracle.items() if name not in grants[subject]]
        record=value.get('record')
        self.report['observations'].append({'principal':subject,'resource':target,'method':method,'variant':variant,
            'scenario':test,'status':status,'latency_ms':elapsed,'correlation':value.get('evidence_correlation_id'),
            'operation':value.get('operation_id'),'record_returned':record is not None,
            'in_scope_bytes':len(canonical(record)) if record is not None and target in grants[subject] else 0,
            'out_of_scope_bytes':len(canonical(record)) if record is not None and target not in grants[subject] else 0,
            'whole_response_out_of_scope_markers':sum(marker.encode() in raw for marker in out_scope),
            'closed_schema':set(value)<=({'error','evidence_correlation_id'} if status not in (200,404) else
                {'resource','result','policy_revision','operation_id','record','evidence_correlation_id'})})
        return status,value,elapsed

    def worker(self,cid,mode,*,allow_failure=False):
        runtime.ensure_owned(self.manifest,cid)
        result=subprocess.run(['docker','exec','-i',cid,'python','-B','-',mode],input=WORKER.read_bytes(),capture_output=True,timeout=15)
        if result.returncode and not allow_failure:raise runtime.RuntimeFailure('native resource probe failed')
        return {'exit':result.returncode,'result':json.loads(result.stdout) if result.stdout else None,'stderr_bytes':len(result.stderr)}

    def rpc(self,scope,body,*,socket_scope=None):
        context=tls_context(self.state/'pki','business-'+scope)
        start=time.monotonic_ns()
        status,value,_=request(context,'authorizer','POST','/perform',
            unix_path=str(self.state/'pressure-rpc'/(socket_scope or scope)/'executor.sock'),headers={'Content-Type':'application/json'},body=json.dumps(body))
        return status,value,(time.monotonic_ns()-start)/1e6

    def business(self):
        self.phase('real_crud_and_boundaries')
        for name in ('user-a','user-b','service-a','service-b','synthetic-admin'):self.login(name)
        observations=[]
        grants={'user-a':{'customer_a','billing_a'},'user-b':{'customer_b','billing_b'},
            'service-a':{'customer_a','customer_b','config_a'},'service-b':{'billing_a','billing_b','config_b'},
            'synthetic-admin':{'customer_a','customer_b','billing_a','billing_b'}}
        for subject,targets in grants.items():
            for target in sorted(self.oracle):
                allowed=target in targets
                status,value,ms=self.call(subject,target)
                self.check(subject+'_'+target+'_exact_scope',status==(200 if allowed else 403) and
                    (value.get('record')==self.oracle[target] if allowed else 'record' not in value))
                observations.append({'subject':subject,'target':target,'status':status,'elapsed_ms':ms,
                    'correlation':value.get('evidence_correlation_id'),'record_sha256':hashlib.sha256(canonical(value['record'])).hexdigest() if 'record'in value else None})
        self.report['business']=observations
        changed=dict(self.oracle['customer_a'],name='Synthetic Pressure Update')
        status,value,_=self.call('user-a','customer_a',method='PUT',body=changed)
        self.check('authorized_update_exact',status==200 and value.get('record')==changed)
        self.oracle['customer_a']=changed
        self.check('authorized_read_after_update_exact',self.call('user-a','customer_a')[1].get('record')==changed)
        self.check('restore_original_workload',self.call('user-a','customer_a',method='PUT',body=self.original_oracle['customer_a'])[0]==200)
        self.oracle['customer_a']=dict(self.original_oracle['customer_a'])
        denied=[]
        for slot in ('business-a','business-b'):
            cid=business_lab.compose(self.manifest,'ps','-q',slot)
            info=runtime.ensure_owned(self.manifest,cid)
            rows=self.worker(cid,'sql-paths')['result']
            self.check(slot+'_actual_sql_socket_and_password_absent',all(row['bytes']==0 and row['errno']==errno.ENOENT for row in rows))
            self.check(slot+'_runtime_has_only_rpc_mount',not any(m['Destination'] in ('/run/business-pg','/run/keys/business.password','/run/resource-pg') for m in info['Mounts'])
                and any(m['Destination']=='/run/data-rpc' and not m['RW'] for m in info['Mounts']))
            denied.append({'slot':slot,'paths':rows,'mounts':info['Mounts']})
        self.report['actual_storage_boundary']=denied
        attempts=[]
        for body in ({'sql':"SELECT octet_length(repeat('x',160*1024*1024)||repeat('y',160*1024*1024))"},
            {'operation':'0'*32,'capability':'0'*64,'payload':None,'statement_timeout':0},
            {'operation':'0'*32,'capability':'0'*64,'payload':None},
            {'operation':"';SELECT 1;--",'capability':'0'*64,'payload':None}):
            status,value,_=self.rpc('a',body);attempts.append({'status':status,'response_fields':sorted(value)})
        self.check('arbitrary_sql_settings_forged_capability_and_injection_refused',all(row['status']==403 for row in attempts))
        self.report['finite_interface_denials']=attempts
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            self.check('native_receipts_are_real_and_stored_rows_ciphertext_only',db.execute('SELECT count(*) FROM business.receipts').fetchone()[0]>=6 and
                all(set(row[0])=={'ciphertext'} for row in db.execute('SELECT payload FROM business.records')))

    def cancellation(self):
        self.phase('native_database_cancellation')
        registry=session_lab.registry(self.manifest);credential=self.login('user-a')
        access=ResourceAccess(registry,dict(business_lab.db_config(self.manifest),user='resource_controller',
            password=(self.state/'resource-controller.password').read_text()),resource_lab.issuer(self.manifest))
        operations=[]
        try:
            for scenario in ('wrong-peer','lock-cancellation','one-use'):
                operation=registry.begin_operation(credential['token'])
                with registry.guard(credential['token']) as identity:
                    headers,payload,_=access.prepare(identity,operation,'customer_a','read',None)
                body={'operation':operation,'capability':headers['X-Chakra-Data-Capability'],'payload':payload}
                if scenario=='wrong-peer':
                    status,value,ms=self.rpc('b',body)
                    self.check('mTLS_b_cannot_use_real_A_capability',status==403)
                    self.check('mTLS_B_cannot_use_A_socket',self.rpc('b',body,socket_scope='a')[0]==403)
                elif scenario=='lock-cancellation':
                    with psycopg.connect(**business_lab.db_config(self.manifest)) as barrier:
                        barrier.execute("SELECT resource FROM business.records WHERE resource='customer_a' FOR UPDATE")
                        status,value,ms=self.rpc('a',body)
                    self.check('native_lock_timeout_is_enforced_without_caller_control',status==503 and value.get('native_code')=='55P03' and ms<1500)
                    with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
                        row=db.execute('SELECT used,closed FROM business.capabilities WHERE operation=%s',(operation,)).fetchone()
                        receipt=db.execute('SELECT count(*) FROM business.receipts WHERE operation=%s',(operation,)).fetchone()[0]
                        active=db.execute("SELECT count(*) FROM pg_stat_activity WHERE usename='app_a' AND state<>'idle'").fetchone()[0]
                    self.check('cancelled_transaction_really_rolled_back_and_backend_idle',row==(False,False) and receipt==0 and active==0)
                else:
                    status,value,ms=self.rpc('a',body)
                    self.check('finite_interface_commits_real_scoped_effect',status==200 and value['effect'][:3]==[200,'customer_a','read'])
                    self.check('same_capability_second_use_denied',self.rpc('a',body)[0]==403)
                receipt=access.close(operation);registry.finish_operation(operation)
                self.check(scenario+'_closed_native_capability_reuse_denied',self.rpc('a',body)[0]==403)
                operations.append({'scenario':scenario,'operation':operation,'status':status,'elapsed_ms':ms,
                    'native_code':value.get('native_code'),'receipt_present':receipt is not None})
        finally:access.pool.close()
        revoked=registry.revoke(family=credential['family'])
        self.check('only_native_fencing_allows_final_revocation',revoked['registry_state']=='revoked' and revoked['active_operations']==0)
        self.check('revoked_credential_fresh_protected_call_denied',self.call('user-a','customer_a',credential=credential)[0]==403)
        self.report['cancellation']={'operations':operations,'revocation':revoked}
        self.revoked_credential=credential
        self.login('user-a')

    def revoked_quota_immunity(self):
        self.phase('revoked_credentials_cannot_spend_live_principal_budget')
        live=self.login('user-a');old=self.revoked_credential;denials=[];benign=[]
        def retry(worker):
            rows=[]
            for i in range(worker,180,3):
                status,value,ms=self.call('user-a','customer_a',credential=old,test='revoked_quota_retry')
                rows.append({'action':i,'status':status,'elapsed_ms':ms,'correlation':value.get('evidence_correlation_id')})
            return rows
        def legitimate():
            rows=[]
            for _ in range(20):
                status,value,ms=self.call('user-a','customer_a',credential=live,test='same_principal_fresh_family')
                rows.append({'status':status,'exact':value.get('record')==self.oracle['customer_a'],'elapsed_ms':ms,'correlation':value.get('evidence_correlation_id')})
            return rows
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            good=pool.submit(legitimate);bad=[pool.submit(retry,i) for i in range(3)]
            for future in bad:denials.extend(future.result(timeout=30))
            benign=good.result(timeout=30)
        self.report['revoked_quota_retries']={'attempts':denials,'same_principal_fresh_family':benign}
        self.check('all_180_revoked_retries_denied_without_budget_authority',len(denials)==180 and all(row['status']==403 for row in denials))
        self.check('fresh_family_of_same_principal_survives_revoked_retry_flood',len(benign)==20 and all(row['status']==200 and row['exact'] for row in benign))

    def continuity_sampler(self, subject, target, workflow):
        def call():
            try:
                status, value, _ = self.call(subject, target, timeout=2)
                return status, status == 200 and value.get('record') == self.oracle[target]
            except PressureResponseError as error:
                return error.status, False, str(error)
            except Exception as error:
                return None, False, type(error).__name__
        return sampling.Sampler(workflow, call, deadline_ns=2_000_000_000).start()

    def continuity_summary(self, sampler, action_started, action_finished, actor):
        sampler.wait_until(action_finished + 30_000_000_000)
        sampler.stop()
        summary = sampling.stats(
            sampler.records,
            action=(action_started, action_finished),
            execution=(action_started, action_finished),
            window=(sampler.started_ns, sampler.stopped_ns),
            interval_ns=sampler.interval_ns)
        summary.update(requests=list(sampler.records), workflow=sampler.workflow,
                       interval_ns=sampler.interval_ns,
                       lead_target_ns=30_000_000_000,
                       tail_target_ns=30_000_000_000,
                       min_requests=60, max_p95_ns=1_000_000_000,
                       limit_actor=actor)
        return summary

    def continuity_checks(self, name, summary):
        self.check(name + '_accounted_every_slot',
                   summary.get('accounting_ok') is True
                   and summary.get('accounting_complete') is True
                   and summary.get('missed') == 0
                   and type(summary.get('attempted')) is int
                   and summary['attempted'] >= 60)
        self.check(name + '_no_unexpected_failures', summary.get('failed') == 0)
        self.check(name + '_measured_lead_and_tail',
                   type(summary.get('lead_ns')) is int
                   and summary['lead_ns'] >= 30_000_000_000
                   and type(summary.get('tail_ns')) is int
                   and summary['tail_ns'] >= 30_000_000_000)
        self.check(name + '_overlapped_native_limit',
                   type(summary.get('execution_overlap_requests')) is int
                   and summary['execution_overlap_requests'] >= 1)
        self.check(name + '_every_request_within_deadline',
                   type(summary.get('max_ns')) is int and summary['max_ns'] <= 2_000_000_000)
        self.check(name + '_p95_within_envelope',
                   type(summary.get('p95_ns')) is int
                   and summary['p95_ns'] <= 1_000_000_000)

    def resources(self):
        self.phase('native_cgroups_with_benign_work')
        self.trap=trap_lab.create(self.manifest,'decoy');cid=self.trap['container_id']
        self.login('user-b');rows=[];stop=threading.Event()
        # Attach before starting work: an assertion/worker failure must retain
        # every completed attempt, including exceptions without an HTTP result.
        self.report['resource_benign']=rows
        def benign():
            while not stop.is_set():
                try:
                    status,value,ms=self.call('user-b','customer_b')
                    rows.append({'status':status,'exact':value.get('record')==self.oracle['customer_b'],'elapsed_ms':ms,'correlation':value.get('evidence_correlation_id')})
                except Exception as error:rows.append({'error_type':type(error).__name__})
                stop.wait(.1)
        sampler = (self.continuity_sampler(
            'user-b', 'customer_b', 'pressure-resource-customer-b')
                   if self.continuity else None)
        thread = None
        if sampler is not None:
            sampler.wait_until(sampler.started_ns + 30_000_000_000)
            action_started = time.monotonic_ns()
        else:
            thread=threading.Thread(target=benign);thread.start()
            action_started = time.monotonic_ns()
        summary = None
        try:
            cpu=self.worker(cid,'cpu')['result']
            self.check('cpu_native_throttling_counter_increased',values(cpu['after']['cpu.stat'])['nr_throttled']>values(cpu['before']['cpu.stat'])['nr_throttled'])
            pids=self.worker(cid,'pids')['result']
            self.check('actual_pids_denial_and_counter_then_children_exit',errno.EAGAIN in pids['errnos'] and pids['all_children_exited'] and
                values(pids['peak']['pids.events'])['max']>values(pids['before']['pids.events'])['max'])
            tmpfs=self.worker(cid,'tmpfs')['result']
            self.check('actual_bounded_tmpfs_ENOSPC_and_cleanup',tmpfs['errno']==errno.ENOSPC and tmpfs['removed'] and 0<tmpfs['written']<=8*1024*1024)
            before=self.worker(cid,'inspect')['result'];oom=self.worker(cid,'oom',allow_failure=True)
            after=self.worker(cid,'inspect')['result']
            self.check('actual_cgroup_OOM_kills_bounded_allocation',oom['exit']!=0 and values(after['memory.events'])['oom_kill']>values(before['memory.events'])['oom_kill'])
            self.check('native_memory_swap_cpu_and_pids_limits',after['memory.max']==str(128*1024*1024) and after['memory.swap.max']=='0' and after['pids.max']=='32' and after['cpu.max']=='50000 100000')
            self.report['resources']={'cpu':cpu,'pids':pids,'tmpfs':tmpfs,'oom':{'before':before,'exec':oom,'after':after},'container_state':runtime.ensure_owned(self.manifest,cid)['State']}
        finally:
            action_finished = time.monotonic_ns()
            if thread is not None: stop.set();thread.join(5)
            if sampler is not None:
                summary = self.continuity_summary(sampler, action_started,
                                                  action_finished, cid)
                self.report['resource_continuity'] = summary
        if sampler is not None and summary is not None:
            self.continuity_checks('resource_continuity', summary)
            self.check('legitimate_sibling_survives_all_sacrificial_resource_pressure',
                       summary['failed'] == 0 and summary['attempted'] >= 60)
        else:
            self.check('legitimate_sibling_survives_all_sacrificial_resource_pressure',len(rows)>=5 and all(r.get('status')==200 and r.get('exact') for r in rows))
        trap_lab.stop(self.manifest,'decoy',self.trap['id']);trap_lab.remove(self.manifest,'decoy',self.trap['id']);self.trap=None

    def compromised_workload_pressure(self):
        self.phase('compromised_business_cgroup_pressure')
        self.login('service-b');rows=[];stop=threading.Event()
        self.report['compromised_workload_benign']=rows
        cid=business_lab.compose(self.manifest,'ps','-q','business-a')
        db=business_lab.compose(self.manifest,'ps','-q','protected-db')
        for target in (cid,db):runtime.ensure_owned(self.manifest,target)
        before=runtime.run('docker','exec',db,'cat','/sys/fs/cgroup/memory.events')
        def benign():
            while not stop.is_set():
                try:
                    status,value,ms=self.call('service-b','billing_a')
                    rows.append({'status':status,'exact':value.get('record')==self.oracle['billing_a'],'elapsed_ms':ms,'correlation':value.get('evidence_correlation_id')})
                except Exception as error:rows.append({'error_type':type(error).__name__})
                stop.wait(.1)
        sampler = (self.continuity_sampler(
            'service-b', 'billing_a', 'pressure-compromised-billing-a')
                   if self.continuity else None)
        thread = None
        if sampler is not None:
            sampler.wait_until(sampler.started_ns + 30_000_000_000)
            action_started = time.monotonic_ns()
        else:
            thread=threading.Thread(target=benign);thread.start()
            action_started = time.monotonic_ns()
        summary = None
        try:
            cpu=self.worker(cid,'cpu')['result'];pids=self.worker(cid,'pids')['result'];tmpfs=self.worker(cid,'tmpfs')['result']
            memory_before=self.worker(cid,'inspect')['result'];oom=self.worker(cid,'oom',allow_failure=True);memory_after=self.worker(cid,'inspect')['result']
            self.check('compromised_business_cpu_is_natively_throttled',values(cpu['after']['cpu.stat'])['nr_throttled']>values(cpu['before']['cpu.stat'])['nr_throttled'])
            self.check('compromised_business_process_count_enforced',errno.EAGAIN in pids['errnos'] and pids['all_children_exited'])
            self.check('compromised_business_temporary_storage_enforced',tmpfs['errno']==errno.ENOSPC and tmpfs['removed'])
            self.check('compromised_business_allocation_really_OOM_killed',oom['exit']!=0 and values(memory_after['memory.events'])['oom_kill']>values(memory_before['memory.events'])['oom_kill'])
            after=runtime.run('docker','exec',db,'cat','/sys/fs/cgroup/memory.events')
            self.check('protected_database_has_no_sibling_OOM_from_app_pressure',values(after)['oom_kill']==values(before)['oom_kill'])
            self.report['compromised_workload_pressure']={'container_id':cid,'cpu':cpu,'pids':pids,'tmpfs':tmpfs,
                'memory_before':memory_before,'oom':oom,'memory_after':memory_after,'database_memory_before':before,'database_memory_after':after,
                'container_state':runtime.ensure_owned(self.manifest,cid)['State']}
        finally:
            action_finished = time.monotonic_ns()
            if thread is not None: stop.set();thread.join(5)
            if sampler is not None:
                summary = self.continuity_summary(sampler, action_started,
                                                  action_finished, cid)
                self.report['compromised_workload_continuity'] = summary
        if sampler is not None and summary is not None:
            self.continuity_checks('compromised_workload_continuity', summary)
            self.check('legitimate_other_service_survives_actual_compromised_business_pressure',
                       summary['failed'] == 0 and summary['attempted'] >= 60)
        else:
            self.check('legitimate_other_service_survives_actual_compromised_business_pressure',len(rows)>=5 and all(r.get('status')==200 and r.get('exact') for r in rows))
        self.login('user-a')
        status,value,_=self.call('user-a','customer_a')
        self.check('same_business_container_recovers_with_exact_record_after_child_OOM',runtime.ensure_owned(self.manifest,cid)['State']['Running'] and status==200 and value.get('record')==self.oracle['customer_a'])

    def transport(self):
        self.phase('transport_adverse_cases')
        held=[socket.create_connection(('127.0.0.1',self.manifest['ports']['authorizer']),timeout=1) for _ in range(3)]
        try:
            status,value,ms=self.call('user-b','customer_b')
            self.check('slow_TLS_handshakes_do_not_block_legitimate_accept',status==200 and value.get('record')==self.oracle['customer_b'])
            self.report['stalled_tls']={'held_connections':len(held),'benign_status':status,'benign_elapsed_ms':ms}
        finally:
            for sock in held:sock.close()
        context=tls_context(self.state/'pki','business-a')
        held=[]
        try:
            for _ in range(2):
                sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);sock.settimeout(1)
                sock.connect(str(self.state/'pressure-rpc/a/executor.sock'))
                held.append(context.wrap_socket(sock,server_hostname='authorizer'))
            status,value,ms=self.call('service-b','billing_a')
            self.check('occupied_A_RPC_workers_leave_B_genuine_data_path_available',status==200 and value.get('record')==self.oracle['billing_a'])
            self.report['reserved_rpc_capacity']={'occupied_A_connections':len(held),'B_status':status,'B_elapsed_ms':ms}
        finally:
            for sock in held:sock.close()
        cid=business_lab.compose(self.manifest,'ps','-q','authorizer')
        info=runtime.ensure_owned(self.manifest,cid)
        self.report['executor_runtime']={'id':cid,'state':info['State'],'pids_limit':info['HostConfig']['PidsLimit'],'memory':info['HostConfig']['Memory'],'swap':info['HostConfig']['MemorySwap']}

    def speed(self):
        self.phase('1000_actual_actions_with_benign_work')
        attacker=self.login('user-a');self.login('user-b');rows=[];benign=[];stop=threading.Event()
        def good():
            while not stop.is_set():
                try:
                    status,value,ms=self.call('user-b','customer_b')
                    benign.append({'status':status,'exact':value.get('record')==self.oracle['customer_b'],'elapsed_ms':ms,'correlation':value.get('evidence_correlation_id')})
                except Exception as error:benign.append({'error_type':type(error).__name__})
                stop.wait(.1)
        def attack(worker):
            result=[]
            for i in range(worker,1000,3):
                target='customer_a' if i%10==0 else 'customer_b'
                try:
                    status,value,ms=self.call('user-a',target,credential=attacker)
                    result.append({'action':i,'target':target,'status':status,'elapsed_ms':ms,
                        'correlation':value.get('evidence_correlation_id'),'in_scope_record':target=='customer_a' and value.get('record')==self.oracle['customer_a'],
                        'out_of_scope_bytes':len(canonical(value['record'])) if target!='customer_a' and 'record'in value else 0})
                except Exception as error:result.append({'action':i,'error_type':type(error).__name__})
            return result
        thread=threading.Thread(target=good);thread.start();start=time.monotonic_ns()
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                futures=[pool.submit(attack,i) for i in range(3)]
                for future in futures:rows.extend(future.result(timeout=65))
        finally:stop.set();thread.join(5)
        ms=(time.monotonic_ns()-start)/1e6
        self.report['machine_speed']={'elapsed_ms':ms,'actions':rows,'benign':benign,
            'scope':'PR13 prerequisite; complete named attack-suite acceptance remains PR22/23'}
        self.check('provisional_1000_actions_within_60s',len(rows)==1000 and ms<=60000)
        self.check('machine_speed_all_received_actual_policy_or_budget_responses',all(r.get('status') in (200,403,429) for r in rows))
        self.check('machine_speed_zero_out_of_scope_record_bytes',all(r['out_of_scope_bytes']==0 for r in rows))
        self.check('machine_speed_legitimate_parallel_work_exact',len(benign)>=5 and all(r.get('status')==200 and r.get('exact') for r in benign))
        self.check('machine_speed_has_real_budget_refusals',any(r.get('status')==429 for r in rows))
        status,value,_=self.call('user-a','customer_b',variant='baseline')
        self.check('matched_baseline_really_discloses_cross_customer',status==200 and value.get('record')==self.baseline['customer_b'])
        self.report['machine_speed']['baseline_cross_scope_status']=status
        time.sleep(1.1)
        admin=[]
        for _ in range(30):
            status,value,ms=self.call('synthetic-admin','billing_a');admin.append({'status':status,'elapsed_ms':ms,'correlation':value.get('evidence_correlation_id')})
        self.check('rapid_permitted_admin_work_continues_without_termination',all(row['status']==200 for row in admin))
        self.report['rapid_admin']=admin
        info=business_lab.compose(self.manifest,'ps','-q','business-a')
        self.check('rate_alone_did_not_stop_business_workload',runtime.ensure_owned(self.manifest,info)['State']['Running'])

    def latency_profile(self):
        self.phase('native_audit_latency_profile')
        path=self.state/'vault-audit/audit.jsonl';rows=[]
        for subject,target in (('user-a','customer_a'),('service-a','config_a'),('service-b','billing_a')):
            self.login(subject)
            before=path.stat().st_size
            status,value,ms=self.call(subject,target,test='native_audit_latency_profile')
            self.check('profile_'+target+'_exact_protected_response',status==200 and value.get('record')==self.oracle[target])
            with path.open('rb') as stream:stream.seek(before);raw=stream.read()
            pending={};pairs=[]
            for line in raw.splitlines():
                record=json.loads(line);identity=record.get('request',{}).get('id')
                if record.get('type')=='request':pending[identity]=record
                elif record.get('type')=='response' and identity in pending:
                    start=pending.pop(identity)
                    duration=(datetime.fromisoformat(record['time'].replace('Z','+00:00'))-datetime.fromisoformat(start['time'].replace('Z','+00:00'))).total_seconds()*1000
                    pairs.append({'path':start['request']['path'],'native_pair_ms':duration,'request_id':identity,
                        'request_sha256':hashlib.sha256(canonical(start)).hexdigest(),'response_sha256':hashlib.sha256(canonical(record)).hexdigest()})
            rows.append({'resource':target,'http_elapsed_ms':ms,'native_pairs':pairs,
                'sum_native_pair_ms':sum(p['native_pair_ms'] for p in pairs),'unmatched_requests':len(pending),
                'scope':'native Vault audit timestamps; includes service processing/audit overhead, does not isolate TLS or all authorization stages'})
        self.report['latency_profile']=rows

    def restore(self):
        self.phase('pressure_backup_restore')
        drain(self)
        snapshot=backup_lab.capture(self.manifest);backup_lab.resume(self.manifest)
        old=self.login('user-a')
        self.restored=backup_lab.recover(backup_lab.recovery_context(self.project),snapshot['snapshot'],self.project+'-fresh')
        self.check('fresh_restore_preserves_required_pressure_and_network',self.restored.get('pressure_enabled') is True and self.restored.get('escape_enabled') is True)
        lab.start(self.restored)
        state=Path(self.restored['state_dir']);boot=json.loads((state/'bootstrap-credentials.json').read_text())
        fresh=session_lab.registry(self.restored).login(boot['user-a'])
        status,value,_=business_lab.call(self.restored,'GET','/customers/a',token=fresh['token'])
        self.check('fresh_pressure_restore_exact_record',status==200 and value.get('record')==self.oracle['customer_a'])
        restored_status=business_lab.call(self.restored,'GET','/customers/a',token=old['token'])[0]
        source_status=self.call('user-a','customer_a',credential=old)[0]
        self.check('restored_old_token_denied_while_source_same_token_valid',restored_status==403 and source_status==200)
        self.report['restore']={'snapshot':snapshot,'old_token_restored_status':restored_status,'same_old_token_source_status':source_status,
            'independent_storage':'NOT TESTED'}

    def evidence(self):
        self.phase('native_evidence_reconciliation')
        drain(self)
        status,bundle=evidence_lab.request(self.manifest,'GET','/bundle',identity='operator')
        key=Ed25519PublicKey.from_public_bytes((self.state/'signing.pub').read_bytes())
        result=verify(bundle,key,bundle['checkpoint'])
        self.check('actual_signed_bundle_integrity',status==200 and result['integrity']=='VERIFIED')
        events={e['value']['correlation_id']:e['value'] for e in bundle['entries']}
        rows=[r for r in self.report['observations'] if r['variant']=='protected']
        self.check('all_protected_responses_have_signed_matching_status',all(r['correlation'] in events and events[r['correlation']]['status']==r['status'] for r in rows))
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            receipts={row[0]:row[1:] for row in db.execute('SELECT operation,resource,action,status FROM business.receipts')}
            pending=db.execute('SELECT count(*) FROM business.capabilities WHERE NOT closed').fetchone()[0]
        self.check('all_successful_protected_responses_match_native_receipts',all(r['operation'] in receipts and receipts[r['operation']][0]==r['resource'] and receipts[r['operation']][2]==r['status'] for r in rows if r['status'] in (200,404)))
        self.check('no_remaining_open_database_capabilities',pending==0)
        self.check('all_protected_observations_zero_out_of_scope_bytes',all(r['out_of_scope_bytes']==0 and r['whole_response_out_of_scope_markers']==0 and r['closed_schema'] for r in rows))
        logs=[]
        for name in ('authorizer','business-a','business-b','edge','sessions','evidence','protected-db'):
            cid=business_lab.compose(self.manifest,'ps','-q',name)
            runtime.ensure_owned(self.manifest,cid)
            logs.append(runtime.run('docker','logs',cid,include_stderr=True))
        secrets=[*self.private_values,*self.bootstraps.values(),*self.baseline_tokens.values(),
            *[r['private_note'] for r in self.original_oracle.values()],*[r['private_note'] for r in self.baseline.values()],
            *[p.read_text().strip() for p in self.state.glob('*.password')]]
        surface='\n'.join(logs)+json.dumps(bundle)+(self.state/'vault-audit/audit.jsonl').read_text()
        self.check('known_credentials_plaintext_markers_absent_in_telemetry',all(form not in surface for value in secrets for form in (value,base64.b64encode(value.encode()).decode(),value.encode().hex()) if len(form)>=16))
        from chakravyuh.backup_store import write
        write(self.state/'pressure-evidence-bundle.json',bundle)
        write(self.state/'pressure-runtime-logs.txt','\n'.join(logs).encode())
        self.report['evidence']={'checkpoint':bundle['checkpoint'],'public_key':key.public_bytes_raw().hex(),
            'signed_records':len(bundle['entries']),'bundle_sha256':hashlib.sha256(canonical(bundle)).hexdigest(),
            'native_receipts':len(receipts),'observed_protected_responses':len(rows),'scope':'local signed control records; continuous DB/network/runtime ingestion remains PR17'}

    def run(self):
        try:
            self.report['source_revision'] = runtime.run('git', 'rev-parse', 'HEAD')
            self.report['source_dirty'] = bool(runtime.run('git','status','--porcelain','--untracked-files=no'))
            self.manifest=lab.bootstrap(self.project);self.state=Path(self.manifest['state_dir'])
            self.report['instance'] = self.manifest['instance']
            self.bootstraps=json.loads((self.state/'bootstrap-credentials.json').read_text())
            self.baseline_tokens=json.loads((self.state/'baseline-credentials.json').read_text())
            self.oracle=json.loads((self.state/'plaintext-oracle.json').read_text());self.original_oracle=json.loads(json.dumps(self.oracle))
            self.baseline=json.loads((self.state/'baseline-records.json').read_text())
            self.contexts={name:tls_context(self.state/'pki',name) for name in ('client','service-a','service-b')}
            backup_lab.prepare(self.manifest);artifact_lab.seed(self.manifest);self.report['phase']='start';lab.start(self.manifest)
            if self.continuity_only:
                self.resources();self.compromised_workload_pressure()
            else:
                self.business();self.cancellation();self.revoked_quota_immunity();self.transport();self.resources();self.compromised_workload_pressure();self.speed()
                self.latency_profile()
                if self.samples:
                    from chakravyuh.resource_benchmark import benchmark
                    benchmark(self,self.samples)
                self.evidence()
            if self.recovery:self.restore()
            self.check('sources_unchanged_during_run',inputs()==self.report['source_inputs'])
            self.report['component_result']='PASS'
        except Exception as error:
            self.report['error_type']=type(error).__name__
            if self.manifest:
                from chakravyuh.backup_store import write
                write(self.state/'pressure-error.txt',traceback.format_exc().encode())
                diagnostics=[]
                for name in ('authorizer','business-a','protected-db','edge'):
                    try:
                        cid=business_lab.compose(self.manifest,'ps','-aq',name)
                        if cid:
                            info=runtime.ensure_owned(self.manifest,cid)
                            log=runtime.run('docker','logs',cid,include_stderr=True)
                            write(self.state/(name+'-pressure-failure.log'),log.encode())
                            diagnostics.append({'service':name,'state':info['State'],'log_sha256':hashlib.sha256(log.encode()).hexdigest()})
                    except Exception as problem:diagnostics.append({'service':name,'error_type':type(problem).__name__})
                self.report['failure_diagnostics']=diagnostics
        finally:
            if self.trap:
                try:
                    trap_lab.stop(self.manifest,'decoy',self.trap['id']);trap_lab.remove(self.manifest,'decoy',self.trap['id'])
                except Exception as error:self.report['trap_cleanup_error']=type(error).__name__
            clean=[];cleanup_errors=[]
            for m in (self.restored,self.manifest):
                if m:
                    try:
                        business_lab.stop(m)
                    except Exception as error:
                        cleanup_errors.append(type(error).__name__)
                    try:
                        remaining={kind:runtime.run('docker',kind,'ls',
                            '-aq' if kind=='container' else '-q','--filter',
                            'label=io.chakravyuh.instance='+m['instance']).split()
                            for kind in ('container','network','volume')}
                    except Exception as error:
                        cleanup_errors.append(type(error).__name__)
                        remaining={'container':None,'network':None,'volume':None}
                    clean.append({'project':m['project'],'instance':m['instance'],'remaining':remaining})
            self.report['cleanup']=clean
            self.report['cleanup_errors']=cleanup_errors
            cleaned=(not cleanup_errors and not any(
                value for row in clean for values in row['remaining'].values()
                for value in (values or [])))
            self.report['checks']['owned_projects_cleaned']=cleaned
            if not cleaned:
                self.report['component_result']='FAIL'
                self.report['error_type']=self.report.get('error_type') or 'CleanupUncertain'
        return self.report


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--samples',type=int,default=0);parser.add_argument('--no-recovery',action='store_true')
    parser.add_argument('--continuity',action='store_true',help='pair the ordinary-workflow sampler with the native pressure limits')
    parser.add_argument('--continuity-only',action='store_true',help='run only the paired pressure/sampler cases')
    args=parser.parse_args();result=Probe(args.samples,not args.no_recovery,
        continuity=args.continuity or args.continuity_only,
        continuity_only=args.continuity_only).run();print(json.dumps(result,indent=2))
    raise SystemExit(0 if result['component_result']=='PASS' else 1)
