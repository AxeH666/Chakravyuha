"""D5 owned-application qualification. No application source/core modification.

Native stops/recovery and endpoint replacement are separate from the matched
steady-load benchmark. Synthetic operator signatures are explicitly labelled.
Every attempted phase is retained; no measurement or failed case is retried.
"""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import time
import traceback
import uuid

from chakravyuh.adapters import docker,workload as w
from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import canonical,digest
from chakravyuh.sampling import Sampler,stats
from tools import qualify_docker_observation as lab
from tools.application_adapter_lab import AdapterLab,ROOT,IMAGE
from tools.application_profiles import Twenty,save_private,application_request
from tools.application_pilot_common import Control,block,CONTROL_IMAGE

CORE=('chakravyuh/adapters/registry.py','chakravyuh/adapters/docker.py','chakravyuh/adapters/workload.py',
      'chakravyuh/adapters/report.py','runtime/docker_adapter_host.py','chakravyuh/response_broker.py',
      'chakravyuh/decision_log.py','chakravyuh/incident_report.py','chakravyuh/operator_api.py','web/app.js')
CORE+=('chakravyuh/sampling.py','chakravyuh/transport_budget.py','runtime/transport.py','chakravyuh/evidence.py',
       'pyproject.toml','uv.lock')
TOOLS=('tools/application_profiles.py','tools/application_adapter_lab.py','tools/application_pilot_common.py',
       'tools/qualify_application_adapter.py','tools/qualify_docker_adapter.py')


def fingerprints(paths):return {p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in paths}


def negative_cases(adapter,app,control):
    before=copy.deepcopy(app.profile['containers']);checks={}
    for name,change in (('unregistered_component',{'component_id':'not-registered'}),
                        ('sibling',{'component_id':'db'}),('storage',{'component_id':'storage-0'}),
                        ('foreign_system',{'system_id':'f'*32}),('unsupported_action',{'action':'revoke_family'}),
                        ('changed_native',{'native_id':'f'*64}),('changed_revision',{'revision':adapter.revision+1})):
        result=adapter.broker.propose(dict(adapter.payload,**change))
        checks[name]=result['state']=='denied'
    requested=adapter.broker.propose(adapter.payload)
    checks['missing_approval']=adapter.broker.execute(requested['request_id'])['state']=='awaiting_approval'
    for name,key,expiry in (('wrong_signer',adapter.keys['owner'],time.time_ns()+55_000_000_000),
                            ('expired_approval',adapter.keys['operator'],time.time_ns()-1)):
        approval=w.sign({'request_id':requested['request_id'],'policy':w.POLICY_ID,'expires_ns':expiry},key,w.APPROVAL_DOMAIN)
        try:adapter.broker.approve(requested['request_id'],approval);checks[name]=False
        except ValueError:checks[name]=True
    for role in ('observer','verifier','outsider'):
        checks[role+'_cannot_dispatch']=adapter.rpc(role,'/dispatch',{'operation':'stop','ticket':{}})[0]==403
    checks['no_native_dispatch']=adapter.transport.calls==0
    app.refresh();checks['all_application_instances_unchanged']=app.profile['containers']==before
    checks['ordinary_company_still_correct']=app.read()[1]
    checks['independent_control_correct']=control.read()[1]
    if not all(checks.values()):raise RuntimeError('application refusal qualification failed')
    return checks


def replacement(adapter,app,control,request_id):
    """Actual owned lookalike on the same public endpoint; never an adapter action."""
    instance=uuid.uuid4().hex;cid=None;network=None
    port=__import__('urllib.parse',fromlist=['urlsplit']).urlsplit(app.profile['origin']).port
    script='''from http.server import BaseHTTPRequestHandler,HTTPServer
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  body=b'owned replacement endpoint';self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
HTTPServer(('0.0.0.0',8080),Handler).serve_forever()
'''
    result={'expected':'current workload proof must become unknown while a replacement serves the published endpoint','status':'INCOMPLETE'}
    try:
        network=lab.run('docker','network','create','--label','io.chakravyuh.owner=local-poc',
            '--label','io.chakravyuh.instance='+instance,'adapter-replacement-'+instance[:12])
        cid=lab.run('docker','run','-d','--network',network,'--publish','127.0.0.1:'+str(port)+':8080',
            '--label','io.chakravyuh.owner=local-poc','--label','io.chakravyuh.instance='+instance,
            '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--user','1000:1000',
            '--cpus','0.25','--memory','64m','--memory-swap','64m','--pids-limit','32','--restart','no',
            '--entrypoint','python',IMAGE,'-c',script)
        lab.owned(cid,instance)
        deadline=time.monotonic()+10
        readiness=[]
        while time.monotonic()<deadline:
            try:
                status,_,raw,elapsed=application_request(app.profile['origin'],'GET',app.read_path)
                readiness.append({'status':status,'elapsed_ms':elapsed})
                if status==200 and raw==b'owned replacement endpoint':break
            except Exception as error:readiness.append({'error':type(error).__name__})
            time.sleep(.1)
        else:raise RuntimeError('replacement did not serve the actual published endpoint')
        result['readiness']=readiness
        classification=adapter.verifier.probe.read('target')
        result['classification']=classification
        result['control_correct']=control.read()[1]
        outcome=adapter.actions.reconcile(request_id)
        result['result']=outcome
        result['status']='PASS' if classification in {'correct','wrong_content','http_error'} and outcome['state']=='executed' and 'outcome' not in outcome['result'] and result['control_correct'] else 'FAIL'
    finally:
        created=lab.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+instance).split()
        for identity in dict.fromkeys(([cid] if cid else [])+created):lab.owned(identity,instance);lab.run('docker','rm','-f',identity)
        networks=lab.run('docker','network','ls','-q','--no-trunc','--filter','label=io.chakravyuh.instance='+instance).split()
        for identity in dict.fromkeys(([network] if network else [])+networks):
            info=json.loads(lab.run('docker','network','inspect',identity))[0]
            if info['Labels'].get('io.chakravyuh.instance')!=instance or info['Labels'].get('io.chakravyuh.owner')!='local-poc':raise RuntimeError('replacement network ownership differs')
            lab.run('docker','network','rm',identity)
        result['remaining_containers']=lab.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+instance).split()
    if result['status']!='PASS' or result['remaining_containers']:raise RuntimeError('published endpoint replacement qualification failed')
    restored=adapter.actions.reconcile(request_id)
    if restored['state']!='verified':raise RuntimeError('published endpoint did not return to verified stop')
    result['reverified_without_dispatch']=True
    return result


def qualify(app,control,directory,trials):
    result={'trials':[],'status':'INCOMPLETE','approval_mode':'synthetic lab operator signatures; no person approval latency claim',
            'counts':{'declared_native_stop_trials':trials,'direction':'proportionate MVP; larger proposed repetition cohorts remain follow-up'}}
    adapter=None;must_recover=False
    try:
        result['ordinary_before']=app.workflows(5)
        source=app.inventory();started=time.monotonic_ns()
        adapter=AdapterLab(directory,source,target=app.target,grace_seconds=app.grace_seconds)
        adapter.observe_all()
        result['onboarding_ms']=(time.monotonic_ns()-started)/1e6
        result['ordinary_attached']=app.workflows(5)
        for index in range(trials):
            if index:adapter.enroll(app.inventory())
            enrolled=time.monotonic_ns()
            coverage=adapter.observe_all()
            trial={'index':index,'status':'INCOMPLETE','registration':adapter.registration,
                   'coverage_expected':len(source['components']),'coverage_matched':len(source['components']) if coverage[1] else 0,
                   'enrollment_observation_ms':(time.monotonic_ns()-enrolled)/1e6}
            result['trials'].append(trial)
            adapter.prepare(app.probe(control.origin,control.path))
            if index==0:result['refusals']=negative_cases(adapter,app,control)
            request_id,approval=adapter.approve();trial.update(request_id=request_id,approval=approval)
            control_load=Sampler('ordinary-control-during-stop',control.read,deadline_ns=2_000_000_000).start()
            adapter.transport.drop=index==1
            must_recover=True
            started=time.monotonic_ns()
            try:
                executed=adapter.actions.execute(request_id);trial['execution_result']=executed
                trial['dispatch_elapsed_ms']=(time.monotonic_ns()-started)/1e6
                verification=time.monotonic_ns();verified=adapter.actions.reconcile(request_id)
                trial['verification_elapsed_ms']=(time.monotonic_ns()-verification)/1e6
                trial['verification_result']=verified
            finally:control_load.stop()
            trial['ordinary_control']=control_load.records
            trial['ordinary_control_summary']=stats(control_load.records)
            if verified['state']!='verified' or verified['result'].get('outcome')!='WORKLOAD_INSTANCE_STOPPED':
                raise RuntimeError('actual application stop remains unverified')
            if index==1 and executed['state']!='executing':raise RuntimeError('lost-reply case did not remain uncertain')
            if not trial['ordinary_control_summary']['slots'] or trial['ordinary_control_summary']['failed'] or trial['ordinary_control_summary']['missed']:
                raise RuntimeError('ordinary independent control failed during stop')
            if index==0:trial['published_endpoint_replacement']=replacement(adapter,app,control,request_id)
            trial['native_dispatches']=adapter.transport.calls
            adapter.retire()
            trial['recovery']=app.recover(adapter.registry.path);must_recover=False
            trial['ordinary_recovered']=app.workflows(5)
            trial['status']='PASS'
            print('Native application trial completed',index+1,flush=True)
        adapter.enroll(app.inventory());adapter.observe_all()
        result['export']=adapter.report()
        result['final_application_ready']=app.read()[1]
        result['status']='PASS' if result['final_application_ready'] and all(t['status']=='PASS' for t in result['trials']) else 'FAIL'
    except Exception:
        result['status']='FAIL'
        result['partial_workflows']=getattr(app,'last_workflows',[])
        raise
    finally:
        if adapter is not None:
            if must_recover:
                adapter.retire()
                try:result['failure_recovery']=app.recover(adapter.registry.path)
                except Exception as error:result['recovery_error']=type(error).__name__
            try:result['cleanup']=adapter.close()
            except Exception as error:result.update(status='INCOMPLETE',cleanup_error=type(error).__name__,cleanup=adapter.cleanup)
        save_private(directory.parent/'qualification-progress.json',result)
    return result


def performance(app,control,directory):
    result={'pairs':[],'status':'INCOMPLETE','limits':{'correct_fraction_min':.99,'p95_overhead_percent_max':20},
            'resource_limits':'CPU, memory, throughput and response timing are characterization only; no additional owner-approved acceptance thresholds'}
    stable=None
    for pair in range(3):
        row={'pair':pair+1,'order':['baseline','attached'] if pair%2==0 else ['attached','baseline'],'arms':{}}
        result['pairs'].append(row)
        for arm in row['order']:
            inventory=app.inventory()
            native=[dict(c,binding=docker.binding(c['kind'],docker.Engine().inspect(c['kind'],c['native_id']),inventory['scope'])) for c in inventory['components']]
            binding=digest(native)
            if stable is None:stable=binding
            if binding!=stable:raise RuntimeError('matched benchmark application identity/configuration changed')
            adapter=None
            try:
                if arm=='attached':adapter=AdapterLab(directory/('pair-'+str(pair+1)),inventory,target=app.target,grace_seconds=app.grace_seconds,enable_stop=False)
                row['arms'][arm]=block(app,control,adapter)
                row['arms'][arm]['configuration_sha256']=binding
            finally:
                if adapter is not None:row.setdefault('cleanup',[]).append(adapter.close())
            if digest([dict(c,binding=docker.binding(c['kind'],docker.Engine().inspect(c['kind'],c['native_id']),inventory['scope'])) for c in inventory['components']])!=stable:
                raise RuntimeError('benchmark binding drifted during arm')
            save_private(directory.parent/'performance-progress.json',result)
            print('Matched performance arm completed',pair+1,arm,flush=True)
        base=row['arms']['baseline']['summary'];attached=row['arms']['attached']['summary']
        row['p95_overhead_percent']=100*(attached['p95_ns']/base['p95_ns']-1)
        row['availability_pass']=all(row['arms'][arm]['summary']['slots']==120 and row['arms'][arm]['summary']['succeeded']/120>=.99
                                     and row['arms'][arm]['control_summary']['slots']==120 and row['arms'][arm]['control_summary']['succeeded']==120 for arm in row['order'])
        row['latency_pass']=row['p95_overhead_percent']<=20
        row['measurement_complete']=all(
            all(stats(row['arms'][arm][name])['succeeded']==20 for name in ('warmup','control_warmup'))
            and row['arms'][arm]['summary']['accounting_ok']
            and row['arms'][arm]['control_summary']['accounting_ok']
            and bool(row['arms'][arm]['native_counters'])
            and all('error' not in counter for counter in row['arms'][arm]['native_counters'])
            and (arm=='baseline' or (bool(row['arms'][arm]['observer_records'])
                 and all(record['ok'] and not record['missed'] for record in row['arms'][arm]['observer_records'])))
            for arm in row['order'])
    result['status']='PASS' if all(p['availability_pass'] and p['latency_pass'] and p['measurement_complete'] for p in result['pairs']) else 'FAIL'
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deployment',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--trials',type=int,default=3,choices=range(1,11))
    parser.add_argument('--qualification-only',action='store_true')
    args=parser.parse_args()
    if args.output.exists() or args.output.is_symlink():parser.error('fresh result path required')
    state=ROOT/'.local'/'adapter-d5'/uuid.uuid4().hex;state.mkdir(mode=0o700)
    lab.FAILURES=state
    source=lab.run('git','rev-parse','HEAD')
    ledger=AttemptLedger('adapter-application-pilot',source_revision=source,source_dirty=bool(lab.run('git','status','--porcelain')),
        command='application pilot; trials='+str(args.trials)+'; qualification_only='+str(args.qualification_only),directory=state/'attempts')
    report={'schema':'application-adapter-pilot-v1','application':'twenty','attempt_id':ledger.attempt_id,
        'source_revision':source,'source_dirty':ledger.value['source_dirty'],'core_hashes':fingerprints(CORE),
        'tool_hashes':fingerprints(TOOLS),'status':'INCOMPLETE','declared_trials':args.trials,'qualification_only':args.qualification_only}
    control=None
    try:
        app=Twenty(args.deployment)
        status,valid,_=app.read();report['initial_read']={'status':status,'correct':valid}
        if not valid:report['credential_refresh']=app.renew()
        # Start a native cohort with a full normal application session lifetime.
        # No token renewal or retries occur inside measured performance blocks.
        report['credential_refresh_before_qualification']=app.renew()
        control=Control();report['control']={'binding':control.binding,'image':CONTROL_IMAGE,'readiness':control.readiness}
        report['qualification']=qualify(app,control,state/'qualification',args.trials)
        if not args.qualification_only:
            report['credential_refresh_before_pairs']=app.renew()
            (state/'performance').mkdir(mode=0o700)
            report['performance']=performance(app,control,state/'performance')
        report['status']='PASS' if report['qualification']['status']=='PASS' and (args.qualification_only or report['performance']['status']=='PASS') else 'FAIL'
    except Exception as error:
        report.update(status='FAIL',error_type=type(error).__name__)
        lab.write(state/'exception.txt',(''.join(traceback.format_tb(error.__traceback__))+type(error).__name__).encode())
    finally:
        if control is not None:
            try:report['control_cleanup']=control.close()
            except Exception as error:report.update(status='INCOMPLETE',control_cleanup_error=type(error).__name__)
        for kind in ('qualification','performance'):
            path=state/(kind+'-progress.json')
            if kind not in report and path.exists():report[kind]=json.loads(path.read_bytes())
        report['core_unchanged']=report['core_hashes']==fingerprints(CORE)
        report['tools_unchanged']=report['tool_hashes']==fingerprints(TOOLS)
        if not report['core_unchanged'] or not report['tools_unchanged']:report['status']='INCOMPLETE'
        report['private_state']=str(state)
        save_private(args.output,report)
        ledger.update(status=report['status'],finished_ns=time.time_ns(),evidence_sha256=digest(report))
    print(json.dumps({'status':report['status'],'error':report.get('error_type'),'attempt_id':ledger.attempt_id,'state':str(state)}))
    return int(report['status']!='PASS')


if __name__=='__main__':raise SystemExit(main())
