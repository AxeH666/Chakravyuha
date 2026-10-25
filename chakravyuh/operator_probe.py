"""Real TLS operator access matrix, native stop/reset and signed incident exports."""
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import business_lab, resource_lab, runtime, session_lab, trap_lab, trap_registry, world_lab
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import observation, digest, verify, ReportDenied
from chakravyuh.operator_api import OperatorAPI, Account, Incident, AUDIT_DOMAIN
from chakravyuh.operator_native import NativeReport, ResetDisposable
from chakravyuh.resource_probe import inputs
from chakravyuh.response_broker import Broker, APPROVAL_DOMAIN, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier
from chakravyuh.router import Router, Eligibility
from chakravyuh.router_lab import RoutingService, DecisionLog
from chakravyuh.supervisor import Supervisor
from chakravyuh.treasury import Treasury, TreasuryEvents


def run():
    os.umask(0o077)
    report={'component':'operator-api','component_result':'FAIL','checks':{},'source_revision':runtime.run('git','rev-parse','HEAD'),
        'source_inputs':inputs(),'source_dirty':bool(runtime.run('git','status','--porcelain','--','chakravyuh','runtime','tests')),
        'product_acceptance':'INCOMPLETE','native_linux':'NOT TESTED','external_provider_calls':0}
    auth=world=managed=service=broker=api=None;fixtures=[]
    def check(name,value):
        report['checks'][name]=bool(value)
        if not value: raise runtime.RuntimeFailure('operator check failed: '+name)
    try:
        suffix=uuid.uuid4().hex[:8]
        auth=resource_lab.bootstrap('chakravyuh-operator-'+suffix);fixtures.append(auth)
        resource_lab.prepare(auth);resource_lab.start(auth)
        world=world_lab.bootstrap('chakravyuh-operator-world-'+suffix);fixtures.append(world);world_descriptor=world_lab.create(world)
        managed=trap_lab.bootstrap('chakravyuh-operator-agent-'+suffix);fixtures.append(managed);descriptor=trap_lab.create(managed,'controlled-agent')
        state=Path(auth['state_dir']);registry=session_lab.registry(auth)
        bootstrap=json.loads((state/'bootstrap-credentials.json').read_text());oracle=json.loads((state/'plaintext-oracle.json').read_text())
        a,b=(registry.login(bootstrap[n]) for n in ('user-a','user-b'))
        source,route_key,key,operator,observer,report_key,audit=(Ed25519PrivateKey.generate() for _ in range(7))
        events=TreasuryEvents(state/'operator-treasury.json',source)
        service=RoutingService(auth_manifest=auth,registry=registry,worlds={'a':(world,world_descriptor)},
            router=Router(state/'operator-routes.sqlite',route_key,checkpoint_path=state/'operator-routes.ckpt'),
            eligibility=Eligibility([a['family']]),decision_log=DecisionLog(state/'operator-routes.json',route_key),pki=state/'pki',port=0,operator_port=0)
        service.treasury=Treasury(service,source,events);service.rotate(a['family'],'a')
        check('actual_treasury_trigger',service.treasury.request(a['token'],'GET','/treasury/customers/a')[0]==200)
        broker=Broker(state/'operator-broker.sqlite',key=key,evidence_key=source.public_key(),operator_key=operator.public_key(),registry=registry,
            targets={a['family']:{'principal':'user-a','epoch':a['epoch'],'instance':descriptor['container_id']}},
            verify_revocation=RevocationVerifier(auth,registry,{a['family']:a}),runtime_supervisor=Supervisor({a['family']:(managed,descriptor)}))
        evidence_id=broker.ingest(json.loads(events.path.read_text())[-1])
        request=broker.propose({'action':'stop_instance','family':a['family'],'instance':descriptor['container_id'],'evidence_id':evidence_id})
        measurements=[]
        def read(credential,path,allowed):
            status,value,_=business_lab.call(auth,'GET',path,token=credential['token'])
            record=value.get('record');size=len(canonical(record)) if record is not None else 0
            entry=observation({'sequence':len(measurements)+1,'previous':digest(measurements[-1]) if measurements else '0'*64,
                'recorded_ns':time.time_ns(),'correlation':value['evidence_correlation_id'],'status':status,
                'in_scope_bytes':size if allowed else 0,'out_of_scope_bytes':0 if allowed else size,
                'classification':'real_test' if record is not None else 'no_record'},observer)
            measurements.append(entry);return status,value
        check('initial_protected_read_exact',read(a,'/customers/a',True)[1].get('record')==oracle['customer_a'])
        check('initial_cross_scope_denied',read(a,'/customers/b',False)[0]==403)
        incident_id,other_id=uuid.uuid4().hex,uuid.uuid4().hex
        native=NativeReport(incident_id=incident_id,auth_manifest=auth,broker=broker,managed_manifest=managed,
            observations=measurements,observation_key=observer.public_key(),report_key=report_key)
        tokens={n:secrets.token_hex(32) for n in ('viewer','operator','other','expired')}
        accounts=[Account(n,hashlib.sha256(t.encode()).hexdigest(),'operator' if n=='operator' else 'viewer',
            frozenset({other_id if n=='other' else incident_id}),time.time_ns()+(-1 if n=='expired' else 3_600_000_000_000)) for n,t in tokens.items()]
        directory=state/'operator-api';directory.mkdir(mode=0o700)
        api=OperatorAPI(directory,accounts=accounts,incidents=[Incident(incident_id,native,broker,frozenset({request['request_id']}),ResetDisposable(managed,descriptor)),
            Incident(other_id,lambda:None)],audit_key=audit,certificate=state/'pki/session-server.crt',private_key=state/'pki/session-server.key')
        native.bind_audit(api);api.start()
        def call(method,path,actor='viewer',body=None,headers=None):
            context=ssl.create_default_context(cafile=str(state/'pki/ca.crt'));context.minimum_version=ssl.TLSVersion.TLSv1_3
            connection=http.client.HTTPSConnection('localhost',api.port,context=context,timeout=35)
            options={'Content-Type':'application/json','X-Chakra-Request':'1'}
            if actor:options['Authorization']='Bearer '+tokens[actor]
            options.update(headers or {})
            try:
                connection.request(method,path,body=canonical(body) if body is not None else None,headers=options)
                response=connection.getresponse();raw=response.read();typ=response.getheader('Content-Type');return response.status,json.loads(raw) if typ=='application/json' else raw
            finally:connection.close()
        root='/api/incidents/'+incident_id+'/'
        def action(operation,**extra):return call('POST',root+operation,'operator',{'operation_id':uuid.uuid4().hex,'request_id':request['request_id'],**extra})
        check('unauthenticated_access_denied',call('GET','/api/incidents',None)[0]==401)
        check('expired_credential_denied',call('GET','/api/incidents','expired')[0]==401)
        check('viewer_sees_only_granted_incident',call('GET','/api/incidents')[1]['incidents']==[incident_id])
        check('cross_incident_idor_denied',call('GET',root+'report','other')[0]==403)
        check('viewer_cannot_execute',call('POST',root+'execute','viewer',{'operation_id':uuid.uuid4().hex,'request_id':request['request_id']})[0]==403)
        check('cross_origin_csrf_denied',call('POST',root+'execute','operator',{},headers={'Origin':'https://attacker.invalid'})[0]==403)
        check('missing_request_marker_denied',call('POST',root+'execute','operator',{},headers={'X-Chakra-Request':''})[0]==403)
        check('host_rebinding_denied',call('GET','/api/incidents',headers={'Host':'attacker.invalid'})[0]==403)
        check('arbitrary_tool_endpoint_absent',call('POST',root+'shell','operator',{'command':'forbidden'})[0]==404)
        check('request_target_substitution_denied',call('POST',root+'execute','operator',{'operation_id':uuid.uuid4().hex,'request_id':'f'*64})[0]==403)
        check('unapproved_runtime_action_stays_pending',action('execute')[1]['state']=='awaiting_approval')
        check('native_instance_still_running',trap_lab.observe(managed,descriptor)['State']['Running'])
        check('forged_approval_denied',action('approve',approval={'value':{},'signature':'00'*64})[1]['state']=='denied')
        approved={'request_id':request['request_id'],'policy':POLICY_ID,'expires_ns':time.time_ns()+60_000_000_000}
        approval={'value':approved,'signature':operator.sign(APPROVAL_DOMAIN+canonical(approved)).hex()}
        check('signed_operator_approval_required',action('approve',approval=approval)[1]['approval_authority']=='operator_signature')
        # Genuine native dependency outage preserves approval and prevents dispatch.
        _,custody=trap_registry.paths(managed);checkpoint=custody/'checkpoint.json';hidden=custody/'checkpoint.operator-fault'
        checkpoint.rename(hidden)
        try:
            unavailable=call('GET',root+'report')
            check('unavailable_native_evidence_returns_unknown',unavailable[0]==503 and unavailable[1]['state']=='unknown')
            failed=action('execute')[1];report['pre_dispatch_fault']=failed
            check('native_dependency_outage_does_not_become_stale_authority',failed['state']=='approved' and failed['result']['dispatched'] is False)
            check('outage_did_not_stop_instance',runtime.ensure_owned(managed,descriptor['container_id'])['State']['Running'])
        finally:hidden.rename(checkpoint)
        status,result=action('execute');report['native_outcome']=result
        check('operator_native_stop_and_access_fence_verified',status==200 and result['state']=='verified' and result['result']['outcome']=='AGENT_INSTANCE_TERMINATED')
        check('native_followup_denied',read(a,'/customers/a',False)[0]==403)
        check('legitimate_work_remains_exact',read(b,'/customers/b',True)[1].get('record')==oracle['customer_b'])
        count=len(broker.journal())
        check('fresh_reconciliation_keeps_verified',all(action('reconcile')[1]['state']=='verified' for _ in range(3)))
        check('unchanged_native_proof_does_not_grow_broker_journal',len(broker.journal())==count)
        check('read_actions_labeled_historical',call('GET',root+'actions')[1]['observation'].startswith('historical'))
        status,export=call('GET',root+'report');report['export']=export;export_tails=copy.deepcopy(native.last_tails)
        verified=verify(export,report_key.public_key(),native.sources,native.last_tails);report['export_verification']=verified
        check('export_independently_verifies_native_sources',status==200 and verified['integrity']=='VERIFIED')
        check('export_bytes_match_all_measured_attempts',verified['exposure']['out_of_scope_bytes']==0 and verified['exposure']['in_scope_bytes']==sum(e['value']['in_scope_bytes'] for e in measurements))
        check('unobserved_network_evidence_stays_unknown',verified['coverage']['network']=='UNKNOWN')
        check('html_export_contains_same_signed_snapshot',canonical(export).decode().replace('&','&amp;').replace('<','&lt;').replace('>','&gt;').replace('"','&quot;').replace("'",'&#x27;').encode() in call('GET',root+'report.html')[1])
        tampered=copy.deepcopy(export);tampered['value']['exposure']['out_of_scope_bytes']=1
        try:verify(tampered,report_key.public_key(),native.sources,native.last_tails);rejected=False
        except ReportDenied:rejected=True
        check('tampered_export_refused',rejected)
        reset_body={'operation_id':uuid.uuid4().hex,'expected_instance':descriptor['id']}
        check('viewer_cannot_reset',call('POST',root+'reset','viewer',reset_body)[0]==403)
        before=set(directory.glob('*.json'));status,reset=call('POST',root+'reset','operator',reset_body);report['reset']=reset
        check('native_reset_replaces_only_registered_disposable',status==200 and reset['state']=='reset_observed' and reset['replacement']['container_id']!=descriptor['container_id'])
        check('evidence_archived_before_reset',bool(before) and all(p.exists() for p in before))
        check('reset_operation_identity_cannot_change_target',call('POST',root+'reset','operator',dict(reset_body,expected_instance='f'*32))[0]==409)
        replay=call('POST',root+'reset','operator',reset_body)[1]
        check('reset_replay_returns_original_receipt_without_second_reset',replay==reset and trap_lab.observe(managed,reset['replacement'])['State']['Running'])
        current=action('reconcile')[1]
        check('retired_runtime_invalidates_previous_current_claim',current['state']!='verified')
        report['audit']=api.journal();report['audit_public_key']=audit.public_key().public_bytes_raw().hex()
        report['report_public_key']=report_key.public_key().public_bytes_raw().hex()
        report['source_public_keys']={n:s.key.public_bytes_raw().hex() for n,s in native.sources.items()}
        report['pinned_tails']=export_tails
        report['measurement_count']=len(measurements)
        forbidden=[*tokens.values(),a['token'],b['token'],*bootstrap.values(),*(r['private_note'] for r in oracle.values())]
        check('no_known_credentials_or_protected_plaintext_exported',not any(v in json.dumps(report) for v in forbidden))
        check('source_inputs_unchanged',inputs()==report['source_inputs']);report['checks']['completed']=True
    except Exception as error:
        report['error_type']=type(error).__name__;report['private_traceback']=traceback.format_exc()
    finally:
        if api:api.close()
        if broker:broker.db.close()
        if service:service.router.connection.close()
        errors=[]
        for manifest in (managed,world):
            if manifest:
                try:
                    for cid in runtime.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+manifest['instance']).split():
                        runtime.ensure_owned(manifest,cid);runtime.run('docker','rm','-f',cid)
                except Exception as error:errors.append(type(error).__name__)
        if auth:
            try:business_lab.stop(auth)
            except Exception as error:errors.append(type(error).__name__)
        report['cleanup_errors']=errors
        report['fixtures']=[{'project':m['project'],'instance':m['instance']} for m in fixtures]
        report['cleanup_remaining']={m['instance']:{kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+m['instance']).split() for kind in ('container','network')} for m in fixtures}
        report['checks']['owned_fixtures_cleaned']=not errors and not any(v for row in report['cleanup_remaining'].values() for v in row.values())
    report['component_result']='PASS' if report['checks'].get('completed') and all(report['checks'].values()) else 'FAIL'
    print(canonical(report).decode());return int(report['component_result']!='PASS')


if __name__=='__main__':raise SystemExit(run())
