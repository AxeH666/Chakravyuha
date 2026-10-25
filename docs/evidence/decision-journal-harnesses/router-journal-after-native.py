"""Owner-only capacity diagnostic; seeded history is never counted as traffic."""
import hashlib, http.client, json, os, ssl, subprocess, sys, time, traceback, uuid
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
os.umask(0o077)
directory = Path(sys.argv[1]).absolute()
from chakravyuh.backup_store import private
private(directory, directory=True)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg
from chakravyuh import business_lab, resource_lab, runtime, session_lab
from chakravyuh.evidence import canonical
from chakravyuh.router import Router, Eligibility, write_private
from chakravyuh.router_lab import DecisionLog, RoutingService, bootstrap_router_pki
from chakravyuh.decision_log import MAX_LOG_BYTES

(directory/'diagnostic-launcher.sha256').write_text(hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
original_run = subprocess.run
def observed_run(*args, **kwargs):
    result = original_run(*args, **kwargs)
    if result.returncode:
        with (directory/'failed-commands-private.jsonl').open('a') as stream:
            stream.write(json.dumps({'args': result.args, 'returncode': result.returncode,
                'stdout': result.stdout, 'stderr': result.stderr}, default=str)+'\n')
    return result
subprocess.run = observed_run

report = {'component_result':'FAIL', 'scope':'Native real-branch mTLS requests across owner-seeded decision-log depths and actual byte capacity; no decoy-path, sustained-load or formal benchmark claim',
          'phases':[], 'attempts':[], 'checks':{}, 'external_provider_calls':0}
manifest = service = None
try:
    manifest = resource_lab.bootstrap('chakravyuh-resource-'+uuid.uuid4().hex[:8])
    state = Path(manifest['state_dir'])
    resource_lab.prepare(manifest); resource_lab.start(manifest)
    registry = session_lab.registry(manifest)
    boot = json.loads((state/'bootstrap-credentials.json').read_text())
    oracle = json.loads((state/'plaintext-oracle.json').read_text())
    credential = registry.login(boot['user-a'])
    sibling = registry.login(boot['user-b'])
    bootstrap_router_pki(state/'pki')
    key = Ed25519PrivateKey.generate()
    service = RoutingService(auth_manifest=manifest, registry=registry, worlds={},
        router=Router(state/'capacity-routes.sqlite',key,checkpoint_path=state/'capacity-routes.ckpt'),
        eligibility=Eligibility([]),decision_log=DecisionLog(state/'capacity-initial.json',key),
        pki=state/'pki',port=0,operator_port=0)
    service.serve()
    port = service._servers[0].server_address[1]
    context = ssl.create_default_context(cafile=str(state/'pki/ca.crt'))
    context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(state/'pki/session-client.crt',state/'pki/session-client.key')
    append_rows = []
    class ObservedLog(DecisionLog):
        def append(self, decision):
            row={'correlation':decision['correlation'],'start_ns':time.monotonic_ns()}
            append_rows.append(row)
            try:
                value=super().append(decision);row['recorded']=True;row['sequence']=value['value']['sequence'];return value
            except Exception as error:
                row.update(recorded=False,error_type=type(error).__name__);raise
            finally:row['end_ns']=time.monotonic_ns()
    def call(label, token, subject='user-a', resource='customer_a'):
        row={'label':label,'subject':subject,'resource':resource,'start_ns':time.monotonic_ns()}
        report['attempts'].append(row)
        connection=http.client.HTTPSConnection('localhost',port,context=context,timeout=5)
        try:
            path='/workspace/customers/'+('a' if resource=='customer_a' else 'b')
            connection.request('GET',path,headers={'Authorization':'Bearer '+token})
            response=connection.getresponse();raw=response.read(65537)
            row['status']=response.status;row['response_bytes']=len(raw);row['response_sha256']=hashlib.sha256(raw).hexdigest()
            if len(raw)>65536:raise ValueError('response too large')
            value=json.loads(raw)
            row.update(exact=value.get('record')==oracle[resource],record_present='record' in value,
                correlation=value.get('correlation'),operation=value.get('operation_id'),audit_degraded=value.get('audit_degraded',False))
            grants={'customer_a','billing_a'} if subject=='user-a' else {'customer_b','billing_b'}
            row['whole_response_out_of_scope_marker_hits']=sum(v['private_note'].encode() in raw for k,v in oracle.items() if k not in grants)
        except Exception as error:row['error_type']=type(error).__name__
        finally:connection.close();row['end_ns']=time.monotonic_ns()
        return row
    for depth in (0,4096,8190,"byte-budget"):
        # New file per phase preserves all previous histories. These signed
        # synthetic setup rows are not real ingress/authorization observations.
        path=state/('capacity-depth-'+str(depth)+'.json')
        events=[];previous='0'*64
        if depth == 'byte-budget':
            used = 0
            while True:
                index = len(events)
                decision = {'fixture_seed':True,'index':index,'padding':''}
                value = {'sequence':index+1,'previous':previous,'decision':decision}
                base_entry = {'value':value,'signature':key.sign(DecisionLog.domain+canonical(value)).hex()}
                padding = min(7000, MAX_LOG_BYTES - 2048 - used - len(canonical(base_entry)))
                if padding < 0: break
                decision['padding'] = 'x' * padding
                entry = {'value':value,'signature':key.sign(DecisionLog.domain+canonical(value)).hex()}
                events.append(entry); previous=hashlib.sha256(canonical(entry)).hexdigest(); used+=len(canonical(entry))
        else:
            for index in range(depth):
                value={'sequence':index+1,'previous':previous,'decision':{'fixture_seed':True,'index':index}}
                entry={'value':value,'signature':key.sign(DecisionLog.domain+canonical(value)).hex()}
                events.append(entry);previous=hashlib.sha256(canonical(entry)).hexdigest()
        write_private(path,events)
        log=ObservedLog.import_legacy(path,key);assert log.verify(key.public_key())
        service.decision_log=log
        phase={'seeded_history_rows':len(events),'depth_label':depth,'seeded_logical_bytes':sum(len(canonical(e)) for e in events),'seed_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'actual_attempt_indices':[],'append_start_index':len(append_rows)}
        report['phases'].append(phase)
        for index in range(16 if depth=="byte-budget" else 8):
            phase['actual_attempt_indices'].append(len(report['attempts']))
            call('depth-'+str(depth)+'-'+str(index), credential['token'] if index%2==0 else 'synthetic-invalid-credential')
        phase['append_end_index']=len(append_rows)
        phase['retained_rows']=len(log.entries())
        phase['retained_logical_bytes']=sum(len(canonical(e)) for e in log.entries())
        phase['final_sha256']=hashlib.sha256(log.path.read_bytes()).hexdigest()
        phase['chain_verified']=log.verify(key.public_key())
    # Quiescent revocation at exhausted audit capacity: no in-flight or complete
    # containment claim. The independent native revocation endpoint still runs.
    start=time.monotonic_ns()
    status,value,_=session_lab.request(manifest,'POST','/revoke',body={'family':credential['family']},identity='operator')
    report['revocation']={'http_status':status,'registry_state':value.get('registry_state'),
        'active_operations':value.get('active_operations'),'elapsed_ms':(time.monotonic_ns()-start)/1e6}
    denied=call('revoked-at-capacity',credential['token'])
    good=call('sibling-at-capacity',sibling['token'],subject='user-b',resource='customer_b')
    report['append_observations']=append_rows
    with psycopg.connect(**business_lab.db_config(manifest)) as db:
        for row in report['attempts']:
            if row.get('status')==200:
                receipt=db.execute('SELECT resource,action,status FROM business.receipts WHERE operation=%s',(row['operation'],)).fetchone()
                row['native_receipt_matches']=receipt==(row['resource'],'read',200)
        report['open_native_capabilities']=db.execute('SELECT count(*) FROM business.capabilities WHERE NOT closed').fetchone()[0]
    report['checks']={'all_actual_requests_observed':len(report['attempts'])==42,
        'all_planned_ingress_statuses':all(r.get('status')==(200 if i%2==0 else 401) for i,r in enumerate(report['attempts'][:40])),
        'expected_retained_row_counts':[p['retained_rows'] for p in report['phases'][:3]]==[8,4104,8198],
        'old_row_ceiling_no_longer_degrades':all(not r.get('audit_degraded') for r in report['attempts'][:24]),
        'bounded_byte_capacity_really_observed':any(r.get('audit_degraded') for r in report['attempts'][24:40]) and report['phases'][-1]['retained_logical_bytes']<=MAX_LOG_BYTES,
        'existing_full_store_remains_degraded':all(r.get('audit_degraded') for r in report['attempts'][-2:]),
        'all_allowed_exact_and_native_receipted':all(r.get('exact') and r.get('native_receipt_matches') for r in report['attempts'] if r.get('status')==200),
        'zero_observed_out_of_scope_markers':all(r.get('whole_response_out_of_scope_marker_hits')==0 for r in report['attempts']),
        'all_phase_chains_verified':all(p['chain_verified'] for p in report['phases']),
        'actual_audit_capacity_degradation_observed':any(r.get('audit_degraded') for r in report['attempts']),
        'registry_revoked_at_capacity':status==200 and value.get('registry_state')=='revoked' and value.get('active_operations')==0,
        'revoked_request_denied':denied.get('status')==401 and not denied.get('record_present'),
        'sibling_still_exact':good.get('status')==200 and good.get('exact'),
        'native_capabilities_closed':report['open_native_capabilities']==0}
    report['component_result']='PASS' if all(report['checks'].values()) else 'FAIL'
except Exception as error:
    report['error_type']=type(error).__name__
    (directory/'capacity-error-private.txt').write_text(traceback.format_exc())
finally:
    if service:
        try:service.stop()
        except Exception as error:
            report['service_cleanup_error']=type(error).__name__;report['component_result']='FAIL'
    if manifest:
        images=[]
        for cid in runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+manifest['instance']).split():
            info=runtime.ensure_owned(manifest,cid)
            images.append({'id':cid,'name':info['Name'],'image_id':info['Image'],'configured_image':info['Config']['Image']})
        (directory/'owned-runtime-images.jsonl').write_text(json.dumps({'project':manifest['project'],'instance':manifest['instance'],
            'status':'CAPTURED','containers':images})+'\n')
        business_lab.stop(manifest)
    print(json.dumps(report,indent=2))
raise SystemExit(0 if report['component_result']=='PASS' else 1)
