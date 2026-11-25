"""Native D3 authorization/fault proof on disposable owned HTTP containers.

No application grant, Twenty mutation, intrusion detection or v1 acceptance.
The deployment parent owns fixtures/keys. Read/dispatch/verifier clients each
run isolated without Docker or any other role's private key.
"""

import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
import uuid
import urllib.parse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker, registry, workload as w
from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import canonical, digest
from tools import qualify_docker_observation as lab

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'chakravyuh-evidence@sha256:265680bc684a1ad4d8607902f134dc734816652d15c077ee47ad9bfef32f7386'
SOURCES = ('chakravyuh/adapters/workload.py','chakravyuh/adapters/docker.py','chakravyuh/adapters/registry.py',
           'chakravyuh/response_broker.py','runtime/docker_adapter_host.py','tools/qualify_workload_stop.py',
           'tools/qualify_docker_observation.py')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--with-viewer', action='store_true', help='D4 incident export/native browser qualification')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('fresh result path required')
    instance = uuid.uuid4().hex
    state = ROOT/'.local'/'adapter-d3'/instance
    state.mkdir(mode=0o700)
    for name in ('config','journal','pki','broker'):
        (state/name).mkdir(mode=0o700)
    lab.FAILURES = state
    run, write = lab.run, lab.write
    ledger = AttemptLedger('adapter-D3-native-stop',source_revision=run('git','rev-parse','HEAD'),
        source_dirty=bool(run('git','status','--porcelain')),command='qualify_workload_stop',directory=state/'attempts')
    report = {'schema':'adapter-d3-qualification-v1','attempt_id':ledger.attempt_id,
              'source_revision':ledger.value['source_revision'],'source_dirty':ledger.value['source_dirty'],
              'status':'INCOMPLETE','checks':{},'image':IMAGE,'application_scope':'disposable synthetic HTTP fixture',
              'approval_authority':'synthetic lab operator key; no human timing', 'attempts':[]}
    report['source_hashes']={p:w.digest_bytes((ROOT/p).read_bytes()) for p in SOURCES}
    if args.with_viewer:
        report['source_hashes'].update({p:w.digest_bytes((ROOT/p).read_bytes()) for p in
            ('chakravyuh/adapters/report.py','tools/qualify_adapter_viewer.py','web/app.js')})
    containers, network, helper = [], None, None
    keys = {name:Ed25519PrivateKey.generate() for name in ('owner','observation','broker','operator','verifier','receipt')}
    common = ['--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--user','1000:1000',
              '--pids-limit','32','--memory','128m','--memory-swap','128m','--cpus','0.5',
              '--label','io.chakravyuh.owner=local-poc','--label','io.chakravyuh.instance='+instance,
              '--mount','type=bind,src='+str(ROOT/'chakravyuh')+',dst=/opt/chakra/chakravyuh,readonly',
              '--mount','type=bind,src='+str(ROOT/'runtime')+',dst=/opt/chakra/runtime,readonly']
    clients = {}
    system, adapter = uuid.uuid4().hex, uuid.uuid4().hex
    scope = {'owner':'local-poc','deployment_id':instance,'project':'adapter-d3-'+instance[:12]}
    revision = 0
    broker = control = windows = None
    enrollment = window = verifier = payload = None

    def create(service, *, slow=False, alias=None, malformed=False, ip=None):
        code = '''from http.server import BaseHTTPRequestHandler,HTTPServer
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  body=b'owned-native-workload-v1';self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
HTTPServer(('0.0.0.0',8080),Handler).serve_forever()
'''
        if slow:
            code = 'import signal;signal.signal(signal.SIGTERM,signal.SIG_IGN)\n'+code
        if malformed:
            code = code.replace('str(len(body))','str(len(body)+100)')
        address = ['--ip',ip] if ip else []
        cid = run('docker','run','-d',*common,'--network',network,'--network-alias',alias or service,*address,
            '--label','com.docker.compose.project='+scope['project'],'--label','com.docker.compose.service='+service,
            '--restart','no','--entrypoint','python',IMAGE,'-c',code)
        containers.append(cid)
        return cid

    def rpc(role, route, body):
        code = '''import json,sys,http.client
from pathlib import Path
from chakravyuh.adapters.docker import client_context
v=json.load(sys.stdin)
c=http.client.HTTPSConnection('adapter-host',8443,context=client_context(Path('/keys')),timeout=125)
c.request('POST',v['route'],json.dumps(v['body']),{'Content-Type':'application/json'})
r=c.getresponse();print(json.dumps([r.status,json.loads(r.read(65537))]));c.close()
'''
        return json.loads(run('docker','exec','-i',clients[role],'python','-c',code,
                             input=canonical({'route':route,'body':body}),timeout=135))

    def observe(component, role='verifier'):
        status, result = rpc(role,'/observe',{'operation':'observe','component':component})
        if status != 200:
            raise RuntimeError('native verifier unavailable')
        return result

    class Transport:
        drop = False
        calls = 0
        def dispatch(self, ticket):
            self.calls += 1
            self.ticket = ticket
            status, value = rpc('broker','/dispatch',{'operation':'stop','ticket':ticket})
            report['attempts'].append({'request_id':ticket['value']['request_id'],'status':status,'reply':value})
            if status != 200 or self.drop:
                raise OSError('native reply unavailable or deliberately dropped')
            return value
        def status(self, request_id):
            status,value=rpc('broker','/dispatch',{'operation':'status','request_id':request_id})
            if status != 200:
                raise OSError('native dispatch status unknown')
            return value

    class RemoteProbe:
        def __init__(self):
            expected = w.digest_bytes(b'owned-native-workload-v1')
            self.config = {name:{'url':'','headers':{},'expected_sha256':expected} for name in ('target','control')}
            self.refresh()
        def refresh(self):
            # Pin direct native endpoint addresses before the stop. A vanished
            # DNS alias alone must not become the application effect oracle.
            for name,cid in (('target',target),('control',independent)):
                info=lab.owned(cid,instance)
                ip=next(iter(info['NetworkSettings']['Networks'].values()))['IPAddress']
                if not ip:raise RuntimeError('direct owned probe endpoint missing')
                self.config[name]['url']='http://'+ip+':8080/'
            self.identity = digest(self.config)
        def read(self, which):
            code = ('import sys,json;from chakravyuh.adapters.workload import Probe;'
                    'v=json.load(sys.stdin);print(json.dumps(Probe(v["config"]).read(v["which"])))')
            return json.loads(run('docker','exec','-i',clients['verifier'],'python','-c',code,
                input=canonical({'config':self.config,'which':which}),timeout=10))

    def start_helper(enabled=True):
        command = ['--entrypoint','python',IMAGE,'-m','runtime.docker_adapter_host','--registry','/config/registry.sqlite',
            '--owner-public','/config/owner.pub','--system',system,'--keys','/keys','--state','/state']
        if enabled:
            command += ['--enable-stop','--broker-public','/config/broker.pub','--operator-public','/config/operator.pub',
                        '--verifier-public','/config/verifier.pub']
        cid = run('docker','run','-d',*common,'--network',network,'--network-alias','adapter-host',
            '--group-add',str(os.stat('/var/run/docker.sock').st_gid),
            '--mount','type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock',
            '--mount','type=bind,src='+str(state/'config')+',dst=/config,readonly',
            '--mount','type=bind,src='+str(state/'pki'/'server')+',dst=/keys,readonly',
            '--mount','type=bind,src='+str(state/'journal')+',dst=/state',*command)
        containers.append(cid)
        deadline = time.monotonic()+20
        while time.monotonic()<deadline:
            try:
                if rpc('observer','/observe',{'operation':'describe'})[0]==200:
                    return cid
            except Exception:
                time.sleep(.25)
        raise RuntimeError('helper readiness failed')

    def remove(cid):
        lab.owned(cid,instance)
        run('docker','rm','-f',cid)
        containers.remove(cid)

    def prepare():
        nonlocal revision, enrollment, window, verifier, payload
        revision += 1
        enrollment = docker.enroll(control,engine=docker.Engine(),owner_key=keys['owner'],system_id=system,
            adapter_id=adapter,revision=revision,scope=scope,
            components=[{'id':'target','kind':'workload','native_id':target},
                        {'id':'sibling','kind':'workload','native_id':sibling}],relationships=[])
        component=enrollment['value']['components'][0]
        probe.refresh()
        rule={'schema':'workload-window-v1','window_id':uuid.uuid4().hex,'system_id':system,'revision':revision,
            'registration_sha256':digest(enrollment),'component_id':'target','native_id':target,
            'binding_sha256':component['binding_sha256'],'starts_ns':time.time_ns()-1_000_000_000,
            'expires_ns':time.time_ns()+300_000_000_000,'grace_seconds':2,'probe_config_sha256':probe.identity,
            'exclusive_lifecycle':True,'policy':w.POLICY_ID}
        window=w.sign(rule,keys['owner'],w.WINDOW_DOMAIN)
        windows.enroll(window)
        verifier=w.WorkloadVerifier(key=keys['verifier'],observation_public=keys['observation'].public_key(),
            registration=enrollment,observer=observe,probe=probe)
        event=observe('target','observer')
        preflight=verifier.preflight(window,event)
        payload={k:rule[k] for k in ('system_id','revision','registration_sha256','component_id','native_id','binding_sha256','window_id')}
        payload.update(action='stop_registered_workload',evidence_id=broker.ingest(event),preflight_id=broker.ingest(preflight))
        report.setdefault('registrations',[]).append(enrollment)
        report.setdefault('windows',[]).append(window)
        report.setdefault('preconditions',[]).append({'observation':event,'preflight':preflight})

    def approved():
        request=broker.propose(payload)
        if request['state']!='awaiting_approval':
            raise RuntimeError('eligible native request refused')
        approval=w.sign({'request_id':request['request_id'],'policy':w.POLICY_ID,'expires_ns':time.time_ns()+55_000_000_000},keys['operator'],w.APPROVAL_DOMAIN)
        report.setdefault('approvals',[]).append(approval)
        return broker.approve(request['request_id'],approval)

    try:
        lab.pki(state/'pki',roles=('server','observer','verifier','broker','outsider'))
        for name in ('observation','receipt'):
            write(state/'pki'/'server'/(name+'.key'),keys[name].private_bytes_raw())
        for name in ('owner','broker','operator','verifier'):
            write(state/'config'/(name+'.pub'),keys[name].public_key().public_bytes_raw())
        control=registry.Registry(state/'config'/'registry.sqlite',keys['owner'].public_key())
        windows=w.Windows(control)
        network=run('docker','network','create','--internal','--label','io.chakravyuh.owner=local-poc',
            '--label','io.chakravyuh.instance='+instance,'adapter-d3-'+instance[:12])
        # Ask Engine to select an unused subnet on our empty owned network,
        # then explicitly reserve that same range for the endpoint-replacement
        # test. Docker requires explicit IPAM for a requested endpoint address.
        allocation=json.loads(run('docker','network','inspect',network))[0]
        if (allocation['Labels'].get('io.chakravyuh.instance')!=instance
                or allocation['Labels'].get('io.chakravyuh.owner')!='local-poc'):
            raise RuntimeError('network allocation ownership differs')
        subnet=allocation['IPAM']['Config'][0]['Subnet']
        run('docker','network','rm',network)
        network=None
        # If another concurrent deployment takes the range, Engine refuses.
        network=run('docker','network','create','--internal','--subnet',subnet,
            '--label','io.chakravyuh.owner=local-poc','--label','io.chakravyuh.instance='+instance,
            'adapter-d3-'+instance[:12])
        sibling=create('sibling')
        target=create('target')
        independent=create('control')
        for role in ('observer','verifier','broker','outsider'):
            cid=run('docker','run','-d',*common,'--network',network,
                '--mount','type=bind,src='+str(state/'pki'/role)+',dst=/keys,readonly',
                '--entrypoint','python',IMAGE,'-c','import time;time.sleep(900)')
            containers.append(cid);clients[role]=cid
        transport=Transport()
        broker=w.WorkloadBroker(state/'broker'/'broker.sqlite',key=keys['broker'],evidence_key=keys['observation'].public_key(),
            operator_key=keys['operator'].public_key(),registry=control,verifier_key=keys['verifier'].public_key(),
            transport=transport,receipt_key=keys['receipt'].public_key())
        probe=RemoteProbe()
        # The initial registry is needed by the observation-only helper.
        enrollment=docker.enroll(control,engine=docker.Engine(),owner_key=keys['owner'],system_id=system,
            adapter_id=adapter,revision=1,scope=scope,components=[{'id':'target','kind':'workload','native_id':target},
            {'id':'sibling','kind':'workload','native_id':sibling}],relationships=[])
        report['initial_registration']=enrollment
        revision=1
        helper=start_helper(False)
        report['checks']['default_observe_only']=rpc('observer','/observe',{'operation':'describe'})[1]['actions']==[]
        report['checks']['disabled_stop_refused']=rpc('broker','/dispatch',{'operation':'stop','ticket':{}})[0]==403
        remove(helper);helper=start_helper()
        report['checks']['explicit_policy']=rpc('observer','/observe',{'operation':'describe'})[1]['policy']==w.POLICY_ID
        for role in ('observer','verifier','outsider'):
            report['checks'][role+'_mutation_refused']=rpc(role,'/dispatch',{'operation':'status','request_id':'f'*64})[0]==403
        report['checks']['broker_cannot_observe']=rpc('broker','/observe',{'operation':'observe','component':'target'})[0]==403
        prepare()
        request=broker.propose(payload)
        report['checks']['mismatch_no_automatic_approval']=request['state']=='awaiting_approval' and broker.execute(request['request_id'])['state']=='awaiting_approval'
        for name,change in (('wrong_target',{'native_id':'f'*64}),('sibling',{'component_id':'sibling'}),
                            ('foreign_system',{'system_id':'f'*32}),('legacy_action',{'action':'stop_instance'})):
            report['checks'][name+'_refused']=broker.propose(dict(payload,**change))['state']=='denied'
        request=approved()
        # A real same-ID process generation change between approval/dispatch.
        lab.owned(target,instance);run('docker','restart','--timeout','2',target)
        result=broker.execute(request['request_id'])
        report['checks']['same_id_restart_refused']=result['state']=='executing' and docker.Engine().inspect('workload',target)['State']['Running'] is True
        remove(target);target=create('target')
        prepare();request=approved()
        replica=create('target',alias='extra-target')
        result=broker.execute(request['request_id'])
        report['checks']['replica_ambiguity_refused']=result['state']=='executing' and docker.Engine().inspect('workload',target)['State']['Running'] is True
        remove(replica)
        prepare();request=approved();windows.retire(window['value']['window_id'])
        before=transport.calls
        report['checks']['retired_window_no_dispatch']=broker.execute(request['request_id'])['state']=='stale' and transport.calls==before
        # Actual helper claim-store contention crosses a short approval expiry.
        # The consumed claim must remain, with the target still running.
        remove(target);target=create('target');prepare()
        request=broker.propose(payload)
        claim_lock=sqlite3.connect(state/'journal'/'claims.sqlite',timeout=2,isolation_level=None)
        claim_lock.execute('BEGIN IMMEDIATE')
        try:
            started=time.monotonic()
            expiry=time.time_ns()+2_000_000_000
            approval=w.sign({'request_id':request['request_id'],'policy':w.POLICY_ID,'expires_ns':expiry},keys['operator'],w.APPROVAL_DOMAIN)
            report.setdefault('approvals',[]).append(approval)
            broker.approve(request['request_id'],approval)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                delayed=pool.submit(broker.execute,request['request_id'])
                while time.monotonic()-started<2.1:time.sleep(.01)
                claim_lock.execute('COMMIT')
                result=delayed.result(timeout=15)
        finally:
            claim_lock.close()
        db=sqlite3.connect(state/'journal'/'claims.sqlite')
        consumed=db.execute('SELECT receipt FROM claims WHERE request=?',(request['request_id'],)).fetchone();db.close()
        report['checks']['expired_after_storage_delay_no_effect']=consumed is not None and consumed[0] is None and result['state']=='executing' and docker.Engine().inspect('workload',target)['State']['Running'] is True
        report['storage_expiry_trial']={'request_id':request['request_id'],'approval_expires_ns':expiry,
                                       'claim_consumed':consumed is not None,'result':result}
        # Reservations intentionally hold this native ID after uncertain sends.
        remove(target);target=create('target');prepare();request=approved()
        before=lab.owned(sibling,instance)
        control_before=lab.owned(independent,instance)
        transport.drop=True
        started=time.monotonic_ns();result=broker.execute(request['request_id']);elapsed=time.monotonic_ns()-started
        report['checks']['lost_reply_stays_unknown']=result['state']=='executing' and result['result']['effect']=='unknown'
        receipt=transport.status(request['request_id'])
        status,refused=rpc('broker','/dispatch',{'operation':'stop','ticket':transport.ticket})
        report['checks']['ticket_replay_no_second_effect']=status==403
        remove(helper);helper=start_helper()
        report['checks']['receipt_survives_helper_restart']=transport.status(request['request_id'])==receipt
        windows.retire(window['value']['window_id'])
        proof=verifier.verify(payload,request['request_id'],receipt)
        result=broker.reconcile(request['request_id'],proof)
        report['checks']['independent_verified_workload_stop']=result['state']=='verified' and result['result']['outcome']=='WORKLOAD_INSTANCE_STOPPED'
        report['checks']['no_intrusion_or_revocation_claim']=result['result']['intrusion_detection']=='not_established' and result['result']['credential_revocation']=='not_asserted'
        report['checks']['target_exited_pid_zero']=all(s['native']['value']['decision']['state']=='exited' and s['native']['value']['decision']['facts']['pid']==0 for s in proof['value']['samples'])
        report['checks']['application_failed_control_reachable']=all(s['target']=='unreachable' and s['control']=='correct' for s in proof['value']['samples'])
        report['checks']['sibling_unchanged']=lab.owned(sibling,instance)['State']['StartedAt']==before['State']['StartedAt']
        report['checks']['independent_control_unchanged']=lab.owned(independent,instance)['State']['StartedAt']==control_before['State']['StartedAt']
        report['verified_trial']={'payload':payload,'receipt':receipt,'proof':proof,'result':result,
                                 'execution_ms':elapsed/1e6,'label':'deliberately dropped reply after actual dispatch'}
        forged=json.loads(json.dumps(proof));forged['value']['samples'][0]['control']='unreachable'
        forged['signature']=keys['verifier'].sign(w.PROBE_DOMAIN+canonical(forged['value'])).hex()
        report['checks']['contradictory_control_downgrades']=broker.reconcile(request['request_id'],forged)['state']=='executed'
        report['checks']['fresh_reverification_restores']=broker.reconcile(request['request_id'],proof)['state']=='verified'
        if args.with_viewer:
            from tools.qualify_adapter_viewer import exercise
            report['viewer']=exercise(state,keys,report,broker,verifier)
            report['checks']['adapter_viewer_native']=report['viewer']['status']=='PASS' and all(report['viewer']['checks'].values())
        substitute=create('unregistered-substitute',alias='target',malformed=True,
                          ip=urllib.parse.urlsplit(probe.config['target']['url']).hostname)
        invalid=verifier.verify(payload,request['request_id'],receipt)
        report['checks']['reachable_truncated_200_is_invalid']=all(s['target']=='http_error' for s in invalid['value']['samples'])
        report['checks']['substitute_cannot_verify_stop']=broker.reconcile(request['request_id'],invalid)['state']=='executed'
        report['substitute_trial']={'proof':invalid,'result':broker.get(request['request_id'])}
        remove(substitute)
        # A new target and window exercise real loss during the native API call.
        remove(target);target=create('target',slow=True);prepare();request=approved();transport.drop=False
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(broker.execute,request['request_id'])
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                db=sqlite3.connect(state/'journal'/'claims.sqlite')
                claimed=db.execute('SELECT 1 FROM claims WHERE request=?',(request['request_id'],)).fetchone();db.close()
                if claimed:break
                time.sleep(.02)
            if not claimed:raise RuntimeError('interruption claim not observed')
            lab.owned(helper,instance);run('docker','kill',helper)
            interrupted=future.result(timeout=15)
        time.sleep(2.2)
        remove(helper);helper=start_helper()
        try:transport.status(request['request_id']);unknown=False
        except OSError:unknown=True
        report['checks']['interrupted_helper_claim_retained']=unknown and interrupted['state']=='executing'
        prior=transport.calls;broker.execute(request['request_id'])
        report['checks']['uncertain_dispatch_never_retried']=transport.calls==prior
        report['checks']['unreceipted_exit_not_promoted']=broker.reconcile(request['request_id'])['state']=='executing'
        report['interrupted_trial']={'request':request,'state':docker.Engine().inspect('workload',target)['State']['Status'],
                                     'broker':broker.get(request['request_id']),'helper_receipt':'unavailable'}
        report['journal']=broker.journal();report['checkpoint']=broker.journal_checkpoint()
        report['public_keys']={name:key.public_key().public_bytes_raw().hex() for name,key in keys.items()}
        report['checks']['source_unchanged_during_run']=all(sha==w.digest_bytes((ROOT/p).read_bytes()) for p,sha in report['source_hashes'].items())
        report['status']='PASS' if all(report['checks'].values()) else 'FAIL'
    except Exception as error:
        report.update(status='FAIL',error_type=type(error).__name__)
        import traceback
        write(state/'exception.txt',traceback.format_exc().encode())
    finally:
        if broker is not None:broker.db.close()
        errors=[]
        retirement={'active_windows':None,'active_registration':None}
        if control is not None and windows is not None:
            try:
                with control.connect() as db:
                    active=[row[0] for row in db.execute('SELECT id FROM workload_windows WHERE active=1')]
                for window_id in active:windows.retire(window_id)
                if revision:control.retire(system,revision)
                with control.connect() as db:
                    retirement={'active_windows':db.execute('SELECT count(*) FROM workload_windows WHERE active=1').fetchone()[0],
                                'active_registration':db.execute('SELECT count(*) FROM active').fetchone()[0]}
                if helper is not None:
                    report['checks']['retired_registration_denies_read']=rpc('observer','/observe',{'operation':'describe'})[0]==403
                if any(retirement.values()):raise RuntimeError('owner grant retirement incomplete')
            except Exception as error:errors.append(type(error).__name__)
        created=run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+instance).split()
        for cid in reversed(list(dict.fromkeys(containers+created))):
            try:lab.owned(cid,instance);run('docker','rm','-f',cid)
            except Exception as error:errors.append(type(error).__name__)
        if network:
            try:
                info=json.loads(run('docker','network','inspect',network))[0]
                if info['Labels'].get('io.chakravyuh.instance')!=instance or info['Labels'].get('io.chakravyuh.owner')!='local-poc':
                    raise RuntimeError('network ownership differs')
                run('docker','network','rm',network)
            except Exception as error:errors.append(type(error).__name__)
        report['cleanup']={'errors':errors,'retirement':retirement,
            'remaining_containers':run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+instance).split(),
            'remaining_networks':run('docker','network','ls','-q','--filter','label=io.chakravyuh.instance='+instance).split()}
        if errors or report['cleanup']['remaining_containers'] or report['cleanup']['remaining_networks']:
            report['status']='INCOMPLETE'
        elif report['status']=='PASS' and not all(report['checks'].values()):
            report['status']='FAIL'
        args.output.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        write(args.output,report)
        ledger.update(status=report['status'],finished_ns=time.time_ns(),cleanup=report['cleanup'])
    print(json.dumps({'status':report['status'],'checks':len(report['checks']),'error':report.get('error_type'),'attempt':ledger.attempt_id}))
    return int(report['status']!='PASS')


if __name__=='__main__':
    sys.exit(main())
