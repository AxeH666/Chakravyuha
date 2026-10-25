"""One fixed 1000-request native HTTPS rotation cohort; no failed attempt retries."""
import hashlib
import http.client
import json
import os
import platform
import ssl
import sys
import threading
import time
import traceback
import uuid

from chakravyuh import runtime, world_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import verify
from chakravyuh.quantitative import evaluate
from chakravyuh.resource_probe import inputs
from chakravyuh.router import Eligibility
from chakravyuh.router_lab import bootstrap_router_pki
from runtime import world_server

PLAN_DOMAIN=b'CHAKRAVYUH-ROTATION-COHORT-v1\0'


def run():
    os.umask(0o077);lab=DashboardLab();thread=None;condition=threading.Condition();progress=[0];done=threading.Event()
    report=dict(component='rotation-quantitative-cohort',component_result='FAIL',checks={},rows=[],rotations=[],business_followups=[],renewals=[],
        source_revision=runtime.run('git','rev-parse','HEAD'),source_inputs=inputs(),source_dirty=bool(runtime.run('git','status','--porcelain','--','chakravyuh','runtime','tests')),
        product_acceptance='INCOMPLETE',external_provider_calls=0,native_linux='NOT TESTED',independent_custody='NOT TESTED')
    try:
        lab.start();bootstrap_router_pki(lab.state/'pki');lab.service.serve();port=lab.service._servers[0].server_address[1]
        family=lab.benign['family'];lab.service.eligibility=Eligibility([lab.local['family'],lab.remote['family'],family]);initial=lab.service.rotate(family,'a')
        expected={}
        for label,(manifest,_) in lab.service.worlds.items():
            spec=json.loads((world_lab.state(manifest)/'world.json').read_text())
            expected[spec['world_version']]=hashlib.sha256(canonical(world_server.generate(spec)['/worlds/'+spec['world_version']+'/files/0'])).hexdigest()
        context=ssl.create_default_context(cafile=str(lab.state/'pki/ca.crt'));context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(lab.state/'pki/session-client.crt',lab.state/'pki/session-client.key')
        environment={'kernel':platform.release(),'machine':platform.machine(),'logical_cpus':os.cpu_count(),
            'memory_bytes':os.sysconf('SC_PAGE_SIZE')*os.sysconf('SC_PHYS_PAGES'),
            'docker_version':runtime.run('docker','version','--format','{{.Server.Version}}'),
            'docker_kernel':runtime.run('docker','info','--format','{{.KernelVersion}}'),
            'docker_os':runtime.run('docker','info','--format','{{.OperatingSystem}}')}
        report['owned_runtime_resources']=[]
        for manifest in lab.fixtures:
            for cid in runtime.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+manifest['instance']).split():
                info=runtime.ensure_owned(manifest,cid)
                report['owned_runtime_resources'].append(dict(instance=manifest['instance'],container=cid,image_id=info['Image'],limits={k:info['HostConfig'].get(k) for k in ('Memory','NanoCpus','PidsLimit','ReadonlyRootfs','NetworkMode')}))
        environment_id=hashlib.sha256(canonical(environment)).hexdigest();observer=uuid.uuid4().hex
        plan=dict(planned_ids=[str(i) for i in range(1000)],planned_rotations=20,rotation_after_started=[i*50 for i in range(20)],
            request='GET /workspace/files/0 via real TLS1.3/mTLS, fresh connection each attempt',
            source=report['source_revision'],environment=environment_id,clock_observer=observer,
            renewal_after_completed=500,legitimate_business_followup_every=50,deadline_seconds=1800,
            cohort_scope='Entire declared rotation exercise; no per-error causal attribution inferred from temporal overlap')
        report.update(environment=environment,plan={'value':plan,'signature':lab.report_key.sign(PLAN_DOMAIN+canonical(plan)).hex()},
            plan_public_key=lab.report_key.public_key().public_bytes_raw().hex(),expected_world_hashes=expected)
        (lab.state/'rotation-cohort-plan.json').write_bytes(canonical(report['plan']))
        begin=time.monotonic_ns();deadline=time.monotonic()+1800;report['window_start_ns']=begin
        def rotate():
            for index in range(20):
                with condition:
                    while progress[0]<index*50 and not done.is_set():condition.wait(timeout=1)
                if done.is_set() or time.monotonic()>deadline:return
                row={'index':index,'started_ns':time.monotonic_ns(),'success':False};report['rotations'].append(row)
                try:
                    current=lab.service.router.current(family,verify_chain=True)
                    route=lab.service.rotate(family,'b' if index%2==0 else 'a',expect_version=current['route_version'])
                    row.update(success=True,before_version=current['route_version'],after_version=route['route_version'],world_version=route['world_version'])
                except Exception as error:row['error_type']=type(error).__name__
                finally:row['finished_ns']=time.monotonic_ns()
        thread=threading.Thread(target=rotate);thread.start()
        for index in range(1000):
            start=time.monotonic_ns();row=dict(trial_id=str(index),source=report['source_revision'],environment=environment_id,
                started_ns=start,status=None,transport_error=False,rotation_caused=False,exact=False)
            report['rows'].append(row)
            with condition:progress[0]=index+1;condition.notify_all()
            if time.monotonic()>deadline:
                row.update(not_attempted=True,transport_error=True,rotation_caused=None,error_type='CohortDeadline')
                row['clock']=dict(kind='monotonic_ns',observer=observer,start=start,end=time.monotonic_ns());continue
            connection=http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=8)
            try:
                connection.request('GET','/workspace/files/0',headers={'Authorization':'Bearer '+lab.benign['token']})
                response=connection.getresponse();row['response_header_status']=response.status;raw=response.read(65537)
                if len(raw)>65536:raise ValueError('bounded response exceeded')
                value=json.loads(raw);row.update(status=response.status,response_sha256=hashlib.sha256(raw).hexdigest(),
                    correlation=value.get('correlation'),route_version=value.get('route_version'),branch=value.get('branch'))
                payload={k:value[k] for k in ('data','links') if k in value}
                payload_hash=hashlib.sha256(canonical(payload)).hexdigest();row['payload_sha256']=payload_hash
                row['world_version']=value.get('binding',{}).get('world_version')
                row['upstream_sha256']=hashlib.sha256(world_server.canonical({k:v for k,v in value.items() if k not in {'branch','correlation','route_version','audit_degraded'}})).hexdigest()
                row['exact']=response.status==200 and value.get('branch')=='decoy' and payload_hash==expected.get(row['world_version']) and value.get('correlation_id')==row['correlation'] and not value.get('audit_degraded')
                if response.status>=500:row['rotation_caused']=None # Not inferred from concurrent timing.
            except Exception as error:row.update(transport_error=True,rotation_caused=None,error_type=type(error).__name__)
            finally:connection.close();row['clock']=dict(kind='monotonic_ns',observer=observer,start=start,end=time.monotonic_ns())
            if (index+1)%50==0:
                status,body=lab.read(lab.benign,'b',True)
                report['business_followups'].append(dict(after_attempt=index+1,status=status,exact=body.get('record')==lab.oracle['customer_b'],correlation=body.get('evidence_correlation_id')))
                print('rotation requests '+str(index+1),file=sys.stderr,flush=True)
            if index==499:
                before=lab.benign['epoch'];lab.benign=lab.registry.renew(lab.benign['token'],lab.benign['csrf'])
                report['renewals'].append(dict(after_attempt=500,previous_epoch=before,epoch=lab.benign['epoch']))
        done.set()
        with condition:condition.notify_all()
        thread.join(timeout=10)
        if thread.is_alive():raise ValueError('rotation worker did not finish')
        report['window_end_ns']=time.monotonic_ns()
        # Freeze transport/health observations before exporting their signed tails.
        lab.service.stop();readiness_deadline=time.monotonic()+10;report['export_readiness_failures']=[]
        while True:
            try:bundle=lab.native();break
            except ValueError as error:
                report['export_readiness_failures'].append(type(error).__name__)
                if time.monotonic()>=readiness_deadline:raise
                time.sleep(.1)
        report['export']=bundle
        report['export_verification']=verify(bundle,lab.report_key.public_key(),lab.native.sources,lab.native.last_tails)
        report['source_public_keys']={n:s.key.public_bytes_raw().hex() for n,s in lab.native.sources.items()};report['pinned_tails']=lab.native.last_tails
        artifacts=bundle['value']['artifacts'];decisions={e['value']['decision']['correlation']:e['value']['decision'] for e in artifacts['routing']['entries']}
        world={e['value']['correlation']:e['value'] for name,a in artifacts.items() if name.startswith('world_') for e in a['entries']}
        correlated=all(r.get('correlation') in decisions and decisions[r['correlation']].get('status')==r['status']
            and r['correlation'] in world and world[r['correlation']]['response_sha256']==r.get('upstream_sha256') and decisions[r['correlation']].get('route_version')==r.get('route_version') and world[r['correlation']]['world_version']==r.get('world_version') for r in report['rows'] if r['status']==200)
        cohort=dict(source=plan['source'],environment=environment_id,planned_ids=plan['planned_ids'],rows=report['rows'],window_start_ns=begin,window_end_ns=report['window_end_ns'])
        report['rotation_metric']=evaluate('G15',cohort)
        report['checks'].update(all_1000_attempts_retained=len(report['rows'])==1000 and not any(r.get('not_attempted') for r in report['rows']),
            all_20_rotations_completed=len(report['rotations'])==20 and all(r['success'] for r in report['rotations']),
            distinct_rotation_identities=len({r.get('after_version') for r in report['rotations']})==20,
            legitimate_workspace_completion_at_least_99_percent=sum(r['exact'] for r in report['rows'])>=990,
            rotation_5xx_below_half_percent=report['rotation_metric']['calculation_status']=='PASS',
            all_successes_match_signed_decision_and_world=correlated,
            legitimate_business_followups_exact=len(report['business_followups'])==20 and all(r['status']==200 and r['exact'] for r in report['business_followups']),
            source_inputs_unchanged=inputs()==report['source_inputs'],native_export_signatures_verified=report['export_verification']['integrity']=='VERIFIED',completed=True)
    except Exception as error:report.update(error_type=type(error).__name__,private_traceback=traceback.format_exc())
    finally:
        done.set()
        with condition:condition.notify_all()
        if thread:thread.join(timeout=10)
        if lab.service:lab.service.stop()
        report['cleanup']=lab.close();report['checks']['owned_fixtures_cleaned']=report['cleanup']['verified']
    report['component_result']='PASS' if report['checks'].get('completed') and all(report['checks'].values()) else 'FAIL'
    print(canonical(report).decode());return int(report['component_result']!='PASS')


if __name__=='__main__':raise SystemExit(run())
