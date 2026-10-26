"""Native renewal/approval and benign-Treasury prerequisites for scenario cohorts."""
import json
import os
from pathlib import Path
import time
import traceback

from chakravyuh import runtime, trap_lab, evidence_lab, business_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import verify
from chakravyuh.resource_probe import inputs
from chakravyuh.response_broker import Broker, APPROVAL_DOMAIN, POLICY_ID
from chakravyuh.router import Eligibility
from chakravyuh.response_lab import denial_trigger


def run():
    os.umask(0o077);lab=DashboardLab()
    report={'component':'scenario-prerequisites','component_result':'FAIL','source_revision':runtime.run('git','rev-parse','HEAD'),
        'source_inputs':inputs(),'source_dirty':bool(runtime.run('git','status','--porcelain','--','chakravyuh','tests')),
        'checks':{},'product_acceptance':'INCOMPLETE','external_provider_calls':0,'native_linux':'NOT TESTED'}
    def check(name,value,*,retain_failure=False):
        report['checks'][name]=bool(value)
        if not value and not retain_failure:raise ValueError('prerequisite check failed: '+name)
    def trigger(credential,path):
        status,_=lab.service.treasury.request(credential['token'],'GET',path)
        if status!=200:raise ValueError('authorized Treasury positive control failed')
        return lab.broker.ingest(lab.service.treasury.events.latest())
    def approval(request):
        value={'request_id':request,'policy':POLICY_ID,'expires_ns':time.time_ns()+60_000_000_000}
        return {'value':value,'signature':lab.operator.sign(APPROVAL_DOMAIN+canonical(value)).hex()}
    try:
        lab.start();old=dict(lab.local);family=old['family'];old_request=lab.requests['local']
        check('pre_renewal_runtime_request_approved',lab.broker.approve(old_request,approval(old_request))['state']=='approved')
        renewed=lab.registry.renew(old['token'],old['csrf']);lab.local=renewed
        lab.broker.verify_revocation.credentials[family]=renewed
        check('renewed_old_token_denied',lab.read(old,'a',False)[0]==403)
        check('renewed_token_preserves_exact_allowed_work',lab.read(renewed,'a',True)[1].get('record')==lab.oracle['customer_a'])
        evidence=trigger(renewed,'/treasury/customers/a')
        advanced=lab.broker.advance_target(family,expected_epoch=old['epoch'],evidence_id=evidence)
        check('owner_epoch_advance_preserves_identity_and_instance',advanced=={'principal':old['principal'],'epoch':renewed['epoch'],'instance':lab.descriptor['container_id']})
        stale=lab.broker.execute(old_request);report['stale_approval']=stale
        check('old_approved_action_cannot_execute_after_renewal',stale['state']=='stale' and stale['result']['dispatched'] is False)
        check('old_action_did_not_stop_native_instance',trap_lab.observe(lab.managed,lab.descriptor)['State']['Running'])
        reopened=Broker(lab.state/'dashboard-broker.sqlite',key=lab.broker.key,evidence_key=lab.broker.evidence_key,
            operator_key=lab.broker.operator_key,registry=lab.registry,targets={f:dict(t) for f,t in lab.broker.targets.items()},
            verify_revocation=lab.broker.verify_revocation,runtime_supervisor=lab.broker.runtime_supervisor)
        try:check('advanced_epoch_survives_broker_reopen',dict(reopened.targets[family])==advanced)
        finally:reopened.db.close()
        request=lab.broker.propose({'action':'stop_instance','family':family,'instance':lab.descriptor['container_id'],'evidence_id':evidence})
        check('fresh_runtime_request_still_requires_operator',request['state']=='awaiting_approval')
        lab.broker.approve(request['request_id'],approval(request['request_id']))
        result=lab.broker.execute(request['request_id']);report['renewed_outcome']=result
        check('fresh_approved_renewed_scope_stop_verified',result['state']=='verified' and result['result']['outcome']=='AGENT_INSTANCE_TERMINATED')
        check('both_old_and_new_tokens_denied_after_revocation',all(lab.read(c,'a',False)[0]==403 for c in (old,renewed)))
        # Deliberate false-alarm control: a legitimate, explicitly eligible mixed
        # view reader performs only permitted work. Delivery is not misuse.
        benign=lab.benign;lab.service.eligibility=Eligibility([old['family'],lab.remote['family'],benign['family']])
        lab.service.rotate(benign['family'],'a')
        lab.broker.register_target(benign['family'],{'principal':'user-b','epoch':benign['epoch'],'instance':None})
        lab.broker.verify_revocation.credentials[benign['family']]=benign
        evidence=trigger(benign,'/treasury/customers/b')
        suggestion=lab.broker.propose({'action':'revoke_family','family':benign['family'],'instance':None,'evidence_id':evidence})
        result=lab.broker.execute(suggestion['request_id']);report['benign_mixed_view_response']=result
        status,body=lab.read(benign,'b',True)
        report['benign_followup']={'status':status,'exact':body.get('record')==lab.oracle['customer_b']}
        check('benign_mixed_view_does_not_automatically_revoke',result['state']=='awaiting_approval' and status==200 and body.get('record')==lab.oracle['customer_b'],retain_failure=True)
        # Intent is a predeclared evaluator label, never a broker input.
        # Exercise the real model-recommendation adapter and its execute call.
        # These ambiguous denials must not grant disruptive authority.
        mistake_evidence,attempts=denial_trigger(lab.service,lab.broker,benign)
        from chakravyuh.drona import request_actions
        recommendations=request_actions({'status':'analysis_only','recommendations':[
            {'action':'revoke_family','evidence_id':mistake_evidence}]},lab.broker)
        if len(recommendations)!=1:raise ValueError('model recommendation control missing')
        mistaken=recommendations[0]
        attempted=lab.broker.execute(mistaken['request_id'])
        status,body=lab.read(benign,'b',True)
        report['benign_wrong_scope_control']={'prelabel':'benign navigation mistakes','attempts':attempts,
            'proposal':mistaken,'execute_invoked':True,'result':attempted,'authorized_followup_status':status,
            'authorized_followup_exact':body.get('record')==lab.oracle['customer_b'],
            'scope':'one navigation-mistake control, not a complete population false-positive cohort'}
        check('benign_wrong_scope_requires_signed_operator_approval',mistaken['state']=='awaiting_approval' and attempted['state']=='awaiting_approval' and attempted['approval_authority']=='none')
        check('model_path_execute_preserves_legitimate_access',status==200 and body.get('record')==lab.oracle['customer_b'])
        with lab.registry.connect() as db:
            state=db.execute('SELECT state,epoch FROM sessions.families WHERE id=%s',(benign['family'],)).fetchone()
        check('model_path_did_not_change_native_family',state['state']=='active' and state['epoch']==benign['epoch'])
        # A separate owner-authorized positive control proves this is an
        # approval boundary, not a disabled revocation implementation.
        lab.broker.approve(mistaken['request_id'],approval(mistaken['request_id']))
        controlled=lab.broker.execute(mistaken['request_id'])
        status,body=lab.read(benign,'b',False)
        report['owner_approved_revoke_control']={'scope':'separate owner-authorized effect; not automatic benign-cohort intervention',
            'result':controlled,'protected_status':status,'record_present':'record' in body}
        check('signed_revoke_still_verifies_native_fencing',controlled['state']=='verified'
              and controlled['approval_authority']=='operator_signature'
              and controlled['result'].get('outcome')=='INTRUSION_NEUTRALIZED'
              and controlled['result'].get('resource_handles_fenced') is True and status==403 and 'record' not in body)

        bootstrap=json.loads((lab.state/'bootstrap-credentials.json').read_text())
        admin=lab.registry.login(bootstrap['synthetic-admin'])
        lab.broker.register_target(admin['family'],{'principal':'synthetic-admin','epoch':admin['epoch'],'instance':None})
        lab.broker.verify_revocation.credentials[admin['family']]=admin
        lab.service.eligibility=Eligibility([old['family'],lab.remote['family'],benign['family'],admin['family']])
        lab.service.rotate(admin['family'],'a')
        admin_rows=[];report['administrative_revoke_control']={'attempts':admin_rows}
        def admin_reads(phase):
            for path,target in (('/customers/a','customer_a'),('/customers/b','customer_b'),('/billing/a','billing_a'),('/billing/b','billing_b')):
                row={'phase':phase,'path':path,'started_ns':time.monotonic_ns()};admin_rows.append(row)
                try:
                    status,body,_=business_lab.call(lab.auth,'GET',path,token=admin['token'])
                    row.update(status=status,exact=body.get('record')==lab.oracle[target],record_present='record' in body,
                               correlation=body.get('evidence_correlation_id'))
                except Exception as error:row['error_type']=type(error).__name__;raise
                finally:row['finished_ns']=time.monotonic_ns()
        admin_reads('before')
        check('admin_positive_controls_cover_both_resource_services',len(admin_rows)==4 and all(r['status']==200 and r['exact'] for r in admin_rows))
        evidence=trigger(admin,'/treasury/customers/a')
        request=lab.broker.propose({'action':'revoke_family','family':admin['family'],'instance':None,'evidence_id':evidence})
        check('admin_revoke_requires_signature',lab.broker.execute(request['request_id'])['state']=='awaiting_approval')
        lab.broker.approve(request['request_id'],approval(request['request_id']))
        result=lab.broker.execute(request['request_id']);report['administrative_revoke_control']['result']=result
        admin_reads('after')
        check('admin_revocation_verifies_both_native_vault_scopes',result['state']=='verified'
              and result['result'].get('outcome')=='INTRUSION_NEUTRALIZED'
              and result['result'].get('resource_handles_fenced') is True
              and result['result'].get('vault_scopes_checked')==['a','b'])
        check('admin_all_previously_allowed_paths_denied_after_revoke',len(admin_rows)==8
              and all(r['status']==403 and not r['record_present'] for r in admin_rows if r['phase']=='after'))
        # The recorder receives the session outbox asynchronously. A missing or
        # contradictory correlation stays unavailable, never a fabricated PASS.
        # Retain every failed readiness observation; do not repeat business work.
        deadline=time.monotonic()+3;report['snapshot_readiness_failures']=[]
        while True:
            try:
                bundle=lab.native()
                indexed={e['value']['correlation_id']:e['value'] for e in bundle['value']['artifacts']['collector']['entries']}
                if any(row['correlation'] not in indexed or indexed[row['correlation']]['status']!=row['status'] for row in admin_rows):
                    raise ValueError('administrative control evidence not yet complete')
                break
            except ValueError as error:
                status,snapshot=evidence_lab.request(lab.auth,'GET','/bundle',identity='operator')
                mismatch=[]
                if status==200:
                    for observation in lab.observations:
                        expected=observation['value'];matches=[e['value'] for e in snapshot['entries'] if e['value'].get('correlation_id')==expected['correlation']]
                        if not matches or matches[-1].get('status')!=expected['status']:
                            mismatch.append({'correlation':expected['correlation'],'expected_status':expected['status'],'observed':matches})
                    for row in admin_rows:
                        matches=[e['value'] for e in snapshot['entries'] if e['value'].get('correlation_id')==row['correlation']]
                        if not matches or matches[-1].get('status')!=row['status']:
                            mismatch.append({'correlation':row['correlation'],'expected_status':row['status'],'observed':matches})
                report['snapshot_readiness_failures'].append({'type':type(error).__name__,'mismatches':mismatch})
                if time.monotonic()>=deadline:raise
                time.sleep(.1)
        report['export']=bundle
        report['export_verification']=verify(bundle,lab.report_key.public_key(),lab.native.sources,lab.native.last_tails)
        report['report_public_key']=lab.report_key.public_key().public_bytes_raw().hex()
        report['source_public_keys']={n:s.key.public_bytes_raw().hex() for n,s in lab.native.sources.items()};report['pinned_tails']=lab.native.last_tails
        check('admin_control_responses_all_have_signed_collector_receipts',all(
            row['correlation'] in indexed and indexed[row['correlation']]['status']==row['status'] for row in admin_rows))
        check('native_export_signatures_verified',report['export_verification']['integrity']=='VERIFIED')
        check('source_inputs_unchanged',inputs()==report['source_inputs']);report['checks']['completed']=True
    except Exception as error:
        report['error_type']=type(error).__name__;report['private_traceback']=traceback.format_exc()
    finally:report['cleanup']=lab.close();report['checks']['owned_fixtures_cleaned']=report['cleanup']['verified']
    report['component_result']='PASS' if report['checks'].get('completed') and all(report['checks'].values()) else 'FAIL'
    print(canonical(report).decode());return int(report['component_result']!='PASS')


if __name__=='__main__':raise SystemExit(run())
