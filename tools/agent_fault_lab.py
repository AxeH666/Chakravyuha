"""Frozen deterministic native policy/task/identity outages, not autonomous agents.

Only exact owned synthetic containers and this fixture's owner file are changed.
No paid inference, global service/clock change or personal device interaction.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from email.utils import format_datetime,parsedate_to_datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import time
from unittest.mock import patch

import psycopg

from chakravyuh import agent_authority as authority, authorization_lab as api, demo_native, runtime, session_lab
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.attempts import AttemptLedger
from chakravyuh.demo_proof import require
from chakravyuh.evidence import canonical,digest,signed,authentic
from chakravyuh.twenty_task_proof import CapturedResponse
from tools import agent_api_lab
from tools.agent_api_lab import Native,IMAGE_SOURCES
from tools.agent_report_capture import readonly
from tools.application_profiles import save_private
from tools.qualification_clock import preflight
from tools.qualify_docker_observation import write

NORMAL_WIRE=agent_api_lab.wire
EXPECTED={'F00':200,**{f'F{i:02d}':(503 if i in {3,4,7,8,11,12,15} else 403 if i==18 else 200) for i in range(1,20)}}
HOST_INPUTS=(*IMAGE_SOURCES,'tools/agent_fault_lab.py','tools/agent_api_lab.py','tools/agent_report_capture.py',
             'runtime/authorization-compose.yaml','docs/adapters/AGENT_REPORTING.md')


def wire(raw,resource,record,revision):
    response=http.client.HTTPResponse(CapturedResponse(raw));response.begin()
    if response.status!=503:return NORMAL_WIRE(raw,resource,record,revision)
    require(0<len(raw)<=32768,'bounded outage response required')
    require(not response.getheader('transfer-encoding') and not response.getheader('trailer'),
            'outage streaming framing unsupported')
    body=response.read();head,separator,observed=raw.partition(b'\r\n\r\n')
    require(separator and observed==body and response.version==11 and response.reason=='Service Unavailable'
        and not response.getheader('transfer-encoding') and not response.getheader('trailer')
        and response.getheader('content-length')==str(len(body)),'closed outage framing differs')
    names=[k.lower() for k,_ in response.getheaders()]
    require(len(set(names))==len(names) and not set(names)-{'content-length','content-type','x-chakra-correlation',
        'server','date','connection','cache-control','x-envoy-upstream-service-time'}
        and {'content-length','server','date','connection'}<=set(names)
        and response.getheader('server')=='envoy' and response.getheader('connection')=='close',
        'outage header vocabulary differs')
    stamp=response.getheader('date','');require(format_datetime(parsedate_to_datetime(stamp),usegmt=True)==stamp,'outage date differs')
    correlations=response.headers.get_all('x-chakra-correlation',[])
    require(len(correlations)<=1 and all(re.fullmatch('[a-f0-9]{32}',x) for x in correlations),'outage correlation differs')
    correlation=correlations[0] if correlations else None
    require(response.getheader('content-type') in {None,'text/plain','application/json'}
        and response.getheader('cache-control') in {None,'no-store'},'outage content metadata differs')
    duration=response.getheader('x-envoy-upstream-service-time')
    require(duration is None or re.fullmatch('[0-9]{1,5}',duration),'outage timing header differs')
    require(body==b'' or body==canonical(dict(error='authorization unknown',evidence_correlation_id=correlation)),
            'outage contains unexpected complete response bytes')
    return dict(status=503,correlation=correlation,record=None,protected_bytes=0,http_sha256=hashlib.sha256(raw).hexdigest())


def native_entries(native):
    with readonly(native.journal/'decisions.sqlite') as db:
        entries=[json.loads(row[0]) for row in db.execute('SELECT envelope FROM journal ORDER BY sequence LIMIT 16385')]
    previous='0'*64
    for sequence,envelope in enumerate(entries,1):
        from chakravyuh.agent_authority_runtime import DOMAIN
        value=authentic(envelope,native.witness.public_key(),domain=DOMAIN)
        require(value['sequence']==sequence and value['previous']==previous,'live native chain differs')
        previous=digest(envelope)
    return entries


def qualified(args):
    passive=preflight(args.clock_preflight)
    require(re.fullmatch('sha256:[a-f0-9]{64}',args.image),'exact source image required')
    output=Path(args.output).resolve();require(output.is_relative_to(runtime.ROOT/'.local'),'private owned output required')
    output.parent.mkdir(mode=0o700,parents=True,exist_ok=True);output.mkdir(mode=0o700)
    attempt=AttemptLedger('agent-reporting-faults',source_revision=runtime.run('git','rev-parse','HEAD'),
        source_dirty=bool(runtime.run('git','status','--porcelain')),command='native_dependency_faults',directory=output/'attempts')
    inputs={p:hashlib.sha256((runtime.ROOT/p).read_bytes()).hexdigest() for p in HOST_INPUTS}
    attempt.update(source_sha256=inputs)
    clock=None;epoch=None;end=None;initial_registry=None
    def guard():
        require(clock is not None,'authority clock unavailable')
        clock.check(epoch,end)
    native=None;checks=[];entered=[];error=None;cleanup_errors=[];remaining=None;passed=False
    paused=False;policy_stopped=False;db_stopped=False;registry_saved=None;ids={};executor=None
    def event(kind,**fields):
        path=output/'fault-observations.jsonl'
        value=dict(kind=kind,recorded_ns=time.time_ns(),**fields)
        with open(path,'ab',opener=lambda p,f:os.open(p,f,0o600)) as stream:
            stream.write(canonical(value)+b'\n');stream.flush()
        return value
    def own(service,action):
        cid=ids[service];runtime.ensure_owned(native.manifest,cid)
        if action=='stop':runtime.run('docker','stop','--time','2',cid,timeout=15)
        else:runtime.run('docker',action,cid,timeout=15)
        info=runtime.ensure_owned(native.manifest,cid)
        observation=event('OWNED_CONTAINER_ACTION',service=service,action=action,id=cid,
            running=info['State']['Running'],paused=info['State']['Paused'],pid=info['State']['Pid'])
        if action=='stop':require(not info['State']['Running'],'owned container did not stop')
        elif action=='pause':require(info['State']['Paused'],'owned backend did not pause')
        elif action=='unpause':require(not info['State']['Paused'],'owned backend did not unpause')
        else:require(info['State']['Running'],'owned container did not start')
        return observation
    def ready_database():
        until=time.monotonic()+30
        while time.monotonic()<until:
            guard()
            try:
                with session_lab.registry(native.manifest).connect() as connection:
                    rows=connection.execute('SELECT id,principal,epoch,state FROM sessions.families ORDER BY id').fetchall()
                    actual={r['id']:(r['principal'],r['epoch'],r['state']) for r in rows}
                    expected={w['family']:(w['principal'],w['epoch'],'active') for w in native.workers.values()}
                    # The separate wider-role control login also has its own active family.
                    require(all(actual.get(k)==v for k,v in expected.items()),'original task families changed after restart')
                    require(registry_snapshot(connection)==initial_registry,'native credentials, families or principals changed after restart')
                    event('DATABASE_READY',families={k:list(v) for k,v in actual.items()})
                # A well-formed but invalid credential must reach a live
                # registry and durable decision path. Never use/retry a real
                # protected business read as a connection-pool readiness probe.
                status,value,_=api.call(native.manifest,'GET','/customers/a',identity='service-a',token='f'*64)
                event('AUTHORITATIVE_API_READINESS',status=status,correlation=value.get('evidence_correlation_id') if isinstance(value,dict) else None)
                if status==403 and isinstance(value,dict) and re.fullmatch('[a-f0-9]{32}',value.get('evidence_correlation_id') or ''):return
            except (OSError,psycopg.Error,http.client.HTTPException) as failure:event('DATABASE_WAIT',error_type=type(failure).__name__)
            time.sleep(.1)
        raise ValueError('owned native database did not become ready')
    def registry_snapshot(connection):
        queries=dict(families='SELECT id,principal,principal_epoch,epoch,state,expires_at FROM sessions.families ORDER BY id',
            credentials='SELECT id,family,epoch,revoked,expires_at FROM sessions.credentials ORDER BY id',
            principals='SELECT id,epoch,enabled FROM sessions.principals ORDER BY id')
        return {name:[{k:str(v) if v is not None else None for k,v in row.items()} for row in connection.execute(sql).fetchall()]
                for name,sql in queries.items()}
    def ready_policy():
        until=time.monotonic()+15
        while time.monotonic()<until:
            guard()
            try:
                status,value,_=api.call(native.manifest,'POST','/v1/data/chakra/decision',listener='policy',
                    identity='authorizer',body='{"input":{}}',headers={'Content-Type':'application/json'})
                if status==200 and value.get('result')==dict(allow=False,revision=native.revision):
                    event('POLICY_READY',status=status,revision=native.revision);return
            except (OSError,ValueError,http.client.HTTPException) as failure:event('POLICY_WAIT',error_type=type(failure).__name__)
            time.sleep(.1)
        raise ValueError('owned policy did not become ready')
    def begin(case):
        require(case not in entered,'fault case repeated');entered.append(case)
        save_private(output/'attempted-cases.json',entered)
    def request(case,actor,*,resource=None,packet=None,started=False):
        guard()
        if not started:begin(case)
        binding=native.workers[actor];resource=resource or binding['resource']
        packet=packet or native.packet(binding,native.keys[actor],resource=resource)
        item=native.request(case,actor,resource,authority.header(binding['task'],packet))
        require(item['observation']['value']['status']==EXPECTED[case],'frozen fault response differs: '+case)
        return item
    def checked(case,item):
        value=item['observation']['value'];checks.append(dict(case=case,status=value['status'],passed=True))
        save_private(output/'checks.json',checks)
    try:
        clock=DeadlineEpoch();epoch=clock.challenge();end=time.time_ns()+600_000_000_000
        guard();engine=runtime.preflight();write(output/'engine-preflight.json',engine)
        begin('F00')
        with runtime.capture_runtime_failure(output):
            native=Native(output,args.image,args.packages,guard,attempt);native.start()
        checked('F00',native.native_control)
        with session_lab.registry(native.manifest).connect() as connection:initial_registry=registry_snapshot(connection)
        write(output/'initial-native-registry.json',signed(initial_registry,native.observer))
        ids={name:native.cid(name) for name in ['policy','fixture','evidence-db']}
        enrollment=signed(dict(schema='agent-native-dependency-faults-v1',source=runtime.run('git','rev-parse','HEAD'),
            initial_manifest=digest(json.loads((output/'qualification-manifest.json').read_bytes())),
            source_inputs=inputs,deployment=native.manifest['instance'],expected=EXPECTED,business_http=20,
            model_calls=0,workers='deterministic signed stimuli; not autonomous framework runs',
            drona='UNAVAILABLE; no provider/client configured or called',record_digests={r:digest(v) for r,v in native.records.items()},
            product_acceptance='INCOMPLETE'),native.owner)
        write(output/'fault-enrollment.json',enrollment)
        require(attempt.record_inventory([native.manifest],engine=engine,
            listeners=list(native.manifest['ports'].values()),phase='before-case-cohort') is not None,'initial owned inventory unavailable')
        with patch.object(agent_api_lab,'wire',wire):
            for case,actor in [('F01','service-a'),('F02','service-b')]:checked(case,request(case,actor))
            own('policy','stop');policy_stopped=True
            for case,actor in [('F03','service-a'),('F04','service-b')]:checked(case,request(case,actor))
            own('policy','start');policy_stopped=False;ready_policy()
            for case,actor in [('F05','service-a'),('F06','service-b')]:checked(case,request(case,actor))
            policy_file=native.policy/'agent-grants.json';registry_saved=native.policy/'fault-preserved-grants.json'
            original=policy_file.read_bytes();policy_file.rename(registry_saved)
            event('OWNER_REGISTRY_UNAVAILABLE',sha256=hashlib.sha256(original).hexdigest())
            for case,actor in [('F07','service-a'),('F08','service-b')]:checked(case,request(case,actor))
            registry_saved.rename(policy_file);registry_saved=None
            require(policy_file.read_bytes()==original,'owner policy did not restore identically')
            event('OWNER_REGISTRY_RESTORED',sha256=hashlib.sha256(original).hexdigest())
            for case,actor in [('F09','service-a'),('F10','service-b')]:checked(case,request(case,actor))
            own('evidence-db','stop');db_stopped=True
            for case,actor in [('F11','service-a'),('F12','service-b')]:checked(case,request(case,actor))
            own('evidence-db','start');db_stopped=False;ready_database()
            for case,actor in [('F13','service-a'),('F14','service-b')]:checked(case,request(case,actor))
            begin('F15');own('fixture','pause');paused=True
            packet=native.packet(native.workers['service-a'],native.keys['service-a'])
            executor=ThreadPoolExecutor(max_workers=1)
            pending=executor.submit(request,'F15','service-a',packet=packet,started=True)
            until=time.monotonic()+2;admission=None
            while time.monotonic()<until:
                guard()
                for envelope in native_entries(native):
                    decision=envelope['value']['decision'];context=decision['context']
                    if context and context['request']==digest(packet) and decision['stage']=='execution' and decision['verdict']=='allowed':
                        admission=envelope;break
                if admission is not None:break
                require(not pending.done(),'request ended before held-guard observation');time.sleep(.025)
            require(admission is not None,'actual execution admission not observed')
            write(output/'F15-native-execution-admission.json',admission)
            registry=session_lab.registry(native.manifest)
            with registry.connect() as connection:
                activity=connection.execute("SELECT pid,state,xact_start,backend_xid FROM pg_stat_activity WHERE pid<>pg_backend_pid() "
                    "AND state='idle in transaction' AND query LIKE 'SELECT * FROM sessions.lock_identity%%'").fetchall()
                require(len(activity)==1,'exact owned in-flight identity guard not observed')
                observed=dict(activity=[{k:str(v) if v is not None else None for k,v in r.items()} for r in activity],
                    target_family=native.workers['service-a']['family'],sibling_family=native.workers['service-b']['family'])
                try:
                    with connection.transaction():
                        connection.execute('SELECT id FROM sessions.families WHERE id=%s FOR UPDATE NOWAIT',(observed['target_family'],)).fetchone()
                except psycopg.errors.LockNotAvailable:observed['target_lock']='LOCK_NOT_AVAILABLE_55P03'
                else:raise ValueError('admitted A native family guard was not held')
                with connection.transaction(force_rollback=True):
                    row=connection.execute('SELECT id FROM sessions.families WHERE id=%s FOR UPDATE NOWAIT',(observed['sibling_family'],)).fetchone()
                    require(row['id']==observed['sibling_family'],'sibling row unavailable')
                    observed['sibling_lock']='AVAILABLE_EXACT_ROW'
                observed['observed_ns']=time.time_ns()
                write(output/'F15-independent-native-locks.json',signed(observed,native.observer))
            require(not pending.done(),'admitted request ended before database loss')
            stopped=own('evidence-db','stop');db_stopped=True
            own('fixture','unpause');paused=False
            item=pending.result(timeout=8);interval=item['observation']['value']
            require(interval['start_ns']<=admission['value']['decision']['recorded_ns']<=observed['observed_ns']
                <=stopped['recorded_ns']<interval['end_ns'],'database loss was not inside the admitted request interval')
            checked('F15',item);executor.shutdown(wait=True);executor=None
            # Independent owner-side mTLS control, outside protected-path samples.
            status,value,_=api.call(native.manifest,'GET','/customers/a',listener='fixture',identity='authorizer',headers={
                'X-Chakra-Subject':'service-a','X-Chakra-Workload':'service-a','X-Chakra-Admission':'f'*32})
            require(status==200 and value==dict(resource='customer_a',record=native.records['customer_a'],policy_revision=native.revision),
                    'reachable backend positive control failed during native registry outage')
            write(output/'F15-backend-positive-control.json',signed(dict(status=status,resource='customer_a',
                record_sha256=digest(value['record']),observed_ns=time.time_ns(),source='independent owner-mTLS native control'),native.observer))
            own('evidence-db','start');db_stopped=False;ready_database()
            for case,actor in [('F16','service-a'),('F17','service-b')]:checked(case,request(case,actor))
            checked('F18',request('F18','service-a',resource='customer_b'))
            checked('F19',request('F19','service-b'))
        require([c['case'] for c in checks]==list(EXPECTED) and len(native.observations)==20,
                'frozen fault denominator differs')  # F00 is the unchanged wider-role startup control.
        guard();native.export();audit,trust={},{};demo_native.capture_audit(native.manifest,audit,trust)
        write(output/'session-audit-bundle.json',audit['bundle'])
        write(output/'session-audit-trust.json',dict(public=(native.state/'signing.pub').read_bytes().hex(),checkpoint=trust['tail']))
        passed=True
    except BaseException as failure:
        error=type(failure).__name__
        if getattr(failure,'diagnostic',None) is not None:write(output/'runtime-failure-diagnostic.json',failure.diagnostic)
        raise
    finally:
        if native is not None:
            for label,needed,action in [('backend',paused,lambda:own('fixture','unpause')),
                    ('database',db_stopped,lambda:own('evidence-db','start')),
                    ('policy',policy_stopped,lambda:own('policy','start'))]:
                if needed:
                    try:event('CLEANUP_RESTORE_ONLY',resource=label);action()
                    except Exception as failure:cleanup_errors.append('restore_'+label+':'+type(failure).__name__)
            if registry_saved is not None:
                try:registry_saved.rename(native.policy/'agent-grants.json');event('CLEANUP_RESTORE_ONLY',resource='owner_registry')
                except Exception as failure:cleanup_errors.append('restore_registry:'+type(failure).__name__)
            if executor is not None:
                try:executor.shutdown(wait=True,cancel_futures=True)
                except Exception as failure:cleanup_errors.append('request_join:'+type(failure).__name__)
            try:native.export()
            except Exception as failure:cleanup_errors.append('native_export:'+type(failure).__name__)
            try:
                for cid in demo_native.owned_ids(native.manifest,'container'):
                    runtime.ensure_owned(native.manifest,cid)
                    write(output/(cid+'-container.log'),runtime.run('docker','logs','--tail','400',cid,include_stderr=True).encode())
            except Exception as failure:cleanup_errors.append('logs:'+type(failure).__name__)
            try:
                demo_native.cleanup(native.manifest)
                remaining=dict(containers=demo_native.owned_ids(native.manifest,'container'),networks=demo_native.owned_ids(native.manifest,'network'))
                inventory=attempt.record_inventory([native.manifest],phase='after-cleanup')
                if inventory is None or any(any(v.values()) for v in inventory.values()):cleanup_errors.append('final_inventory_unverified_or_nonempty')
            except Exception as failure:cleanup_errors.append('cleanup:'+type(failure).__name__)
            for name in ['service-a','service-b','delegated-b']:(output/name/'dispatch.key').unlink(missing_ok=True)
        else:
            fixture=attempt.value.get('fixture')
            if fixture:
                try:
                    demo_native.cleanup(fixture);remaining=dict(containers=demo_native.owned_ids(fixture,'container'),networks=demo_native.owned_ids(fixture,'network'))
                except Exception as failure:cleanup_errors.append('bootstrap_cleanup:'+type(failure).__name__)
            else:remaining=dict(containers=[],networks=[])
        clean=remaining is not None and not any(remaining.values()) and not cleanup_errors
        observations=[item['observation']['value'] for item in native.observations] if native is not None else []
        result=dict(state='PASS_BOUNDED_NATIVE_FAULTS' if passed and clean else 'FAIL_OR_INCOMPLETE',expected=EXPECTED,
            checks=checks,attempted=entered,unresolved=[c for c in entered if c not in {x['case'] for x in checks}],
            unexecuted=[c for c in EXPECTED if c not in entered],error_type=error,cleanup_errors=cleanup_errors,
            cleanup_remaining=remaining,preflight_sha256=passive,model_calls=0,framework_runs=0,
            captured_business_http_attempts=len(list(output.glob('*-request.json'))),
            completed_business_http_responses=len(observations),
            observed_status_counts={str(status):sum(v['status']==status for v in observations) for status in [200,403,503]},
            expected_legitimate_b_outage_cases=['F04','F08','F12'],
            observed_legitimate_b_outage_cases=[v['case'] for v in observations
                if v['case'] in {'F04','F08','F12'} and v['status']==503],drona='UNAVAILABLE',
            resource_handle_fencing='NOT CLAIMED',stage_3='INCOMPLETE',full_product_acceptance='INCOMPLETE')
        write(output/'result.json',result);attempt.update(verified_cases=len(checks),attempted_cases=len(entered))
        attempt.finish('PASS' if passed and clean else 'FAIL',error_type=error,cleanup_errors=cleanup_errors,cleanup_remaining=remaining)
        if clock is not None:clock.close()
        require(clean,'owned fault cleanup incomplete')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['image','packages','clock-preflight','output']:parser.add_argument('--'+name,required=True)
    args=parser.parse_args();os.environ.pop('DOCKER_CONTEXT',None);os.environ['DOCKER_HOST']='unix:///var/run/docker.sock';os.umask(0o077)
    result=qualified(args);print(json.dumps(dict(state=result['state'],checks=len(result['checks']))))


if __name__=='__main__':main()
