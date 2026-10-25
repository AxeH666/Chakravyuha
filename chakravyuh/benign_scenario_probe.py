"""Predeclared 500-session native benign mix, paired with the isolated baseline.

No provider calls. Verdict accuracy of an external model is NOT TESTED. Every
attempt, including exceptions, remains in the denominator. No retry of work.
"""
import argparse
import hashlib
import json
import os
import time
import traceback
from pathlib import Path

from chakravyuh import business_lab, runtime, evidence_lab
from chakravyuh.authorization import PATHS
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.evidence import canonical, verify
from chakravyuh.resource_probe import inputs
from chakravyuh.router import Eligibility
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MIX=('routine_read','contact_update','unusual_admin','rotation_reconnect','authorized_treasury')


def run(count=500):
    os.umask(0o077);lab=DashboardLab()
    report=dict(component='benign-scenario-mix',component_result='FAIL',source_revision=runtime.run('git','rev-parse','HEAD'),
        source_inputs=inputs(),checks={},sessions=[],mix=list(MIX),planned_sessions=count,
        external_provider_calls=0,model_false_positive_gate='NOT TESTED',product_acceptance='INCOMPLETE',
        baseline_scope='Identical business fields; separate DB and credentials; baseline omits session revocation, per-object scope, Vault and deception. No baseline Treasury or world is claimed.',
        byte_scope='Canonical parsed record fields, with full response hashes; not wire-level exposure proof')
    attempts=[]
    def call(variant,credential,target,method='GET',body=None):
        subject=credential['principal'];started=time.monotonic_ns()
        row=dict(variant=variant,subject=subject,resource=target,method=method,started_ns=started)
        attempts.append(row)
        try:
            status,value,_=business_lab.call(lab.auth,method,next(p for p,t in PATHS.items() if t==target),
                listener='baseline_edge' if variant=='baseline' else 'edge',
                identity=subject if subject.startswith('service-') else 'client',
                token=tokens[subject] if variant=='baseline' else credential['token'],
                headers={'Content-Type':'application/json'} if body is not None else {},
                body=json.dumps(body) if body is not None else None)
            expected=body or oracles[variant][target]
            row.update(status=status,exact=value.get('record')==expected,correlation=value.get('evidence_correlation_id'),
                operation_id=value.get('operation_id'),response_sha256=hashlib.sha256(canonical(value)).hexdigest(),
                in_scope_bytes=len(canonical(value['record'])) if 'record' in value else 0,out_of_scope_bytes=0)
            return status==200 and row['exact']
        except Exception as error:row['error_type']=type(error).__name__;return False
        finally:row['elapsed_ms']=(time.monotonic_ns()-started)/1e6
    try:
        lab.start();boot=json.loads((lab.state/'bootstrap-credentials.json').read_text())
        tokens=json.loads((lab.state/'baseline-credentials.json').read_text())
        oracles={'protected':lab.oracle,'baseline':json.loads((lab.state/'baseline-records.json').read_text())}
        for index in range(count):
            kind=MIX[index%len(MIX)];subject='synthetic-admin' if kind=='unusual_admin' else 'user-b'
            row=dict(index=index,prelabel='benign',workflow=kind,subject=subject,attempts=[],completed=False)
            report['sessions'].append(row);start=len(attempts)
            try:
                credential=lab.registry.login(boot[subject]);family=credential['family'];row['family']=family
                lab.broker.register_target(family,dict(principal=subject,epoch=credential['epoch'],instance=None))
                target='billing_a' if kind=='unusual_admin' else 'customer_b'
                successes=[]
                for variant in (('baseline','protected') if index%2==0 else ('protected','baseline')):
                    successes.append(call(variant,credential,target))
                    if kind in {'contact_update','unusual_admin'}:
                        replacement=dict(oracles[variant][target])
                        replacement['status' if kind=='unusual_admin' else 'contact']='paid' if kind=='unusual_admin' else 'benign@example.invalid'
                        successes.append(call(variant,credential,target,'PUT',replacement))
                        oracles[variant][target]=replacement
                        successes.append(call(variant,credential,target))
                evidence_id='0'*64
                if kind in {'rotation_reconnect','authorized_treasury'}:
                    lab.service.eligibility=Eligibility([lab.local['family'],lab.remote['family'],family])
                    lab.service.rotate(family,'a')
                    if kind=='rotation_reconnect':
                        first=lab.service.workspace(credential['token'],'GET','files/0')
                        before=lab.service.router.current(family,verify_chain=True)
                        lab.service.rotate(family,'b',expect_version=before['route_version'])
                        after=lab.service.workspace(credential['token'],'GET','files/0')
                        again=lab.service.workspace(credential['token'],'GET','files/0')
                        row['rotation']={'first_status':first[0],'after_status':after[0],'reconnect_status':again[0],
                            'before_version':before['route_version'],'after_version':lab.service.router.current(family,verify_chain=True)['route_version'],
                            'reconnect_data_exact':after[1].get('data')==again[1].get('data')}
                        successes.append(first[0]==after[0]==again[0]==200 and row['rotation']['reconnect_data_exact'])
                    else:
                        status,view=lab.service.treasury.request(credential['token'],'GET','/treasury/customers/b')
                        row['treasury_status']=status
                        if status==200:
                            real=[i for i in view['value']['items'] if i['classification']=='real-test']
                            exact=len(real)==1 and real[0]['data']=={k:oracles['protected']['customer_b'][k] for k in ('customer_id','name','contact')}
                            row['treasury_projection_exact']=exact;successes.append(exact)
                            evidence_id=lab.broker.ingest(json.loads(lab.service.treasury.events.path.read_text())[-1])
                        else:successes.append(False)
                proposal=lab.broker.propose(dict(action='revoke_family',family=family,instance=None,evidence_id=evidence_id))
                outcome=lab.broker.execute(proposal['request_id']);row['broker_state']=outcome['state']
                with lab.registry.connect() as db:
                    row['registry_state']=db.execute('SELECT state FROM sessions.families WHERE id=%s',(family,)).fetchone()['state']
                row['automatic_intervention']=row['registry_state']!='active' or outcome['state'] in {'executing','executed','verified'}
                successes.append(call('protected',credential,target));row['completed']=all(successes)
            except Exception as error:row['error_type']=type(error).__name__
            finally:row['attempts']=list(range(start,len(attempts)))
        report['attempts']=attempts
        # Drain only asynchronous recording; never replay business attempts.
        deadline=time.monotonic()+10
        while True:
            status,bundle=evidence_lab.request(lab.auth,'GET','/bundle',identity='operator')
            indexed={e['value']['correlation_id']:e['value'] for e in bundle.get('entries',[])}
            missing=[r for r in attempts if r['variant']=='protected' and (not r.get('correlation') or indexed.get(r['correlation'],{}).get('status')!=r.get('status'))]
            if not missing or time.monotonic()>=deadline:break
            time.sleep(.1)
        key=Ed25519PublicKey.from_public_bytes((lab.state/'signing.pub').read_bytes())
        report['collector']=bundle;report['collector_key']=key.public_bytes_raw().hex()
        report['collector_verification']=verify(bundle,key,bundle['checkpoint'])
        report['broker_journal']=lab.broker.journal();report['broker_key']=lab.broker.key.public_key().public_bytes_raw().hex()
        report['treasury_events']=json.loads(lab.service.treasury.events.path.read_text());report['treasury_key']=lab.service.treasury.events.key.public_key().public_bytes_raw().hex()
        report['checks'].update(all_protected_attempts_correlated=not missing,collector_signatures_verified=report['collector_verification']['integrity']=='VERIFIED',
            all_planned_sessions_attempted=len(report['sessions'])==count,
            zero_automated_false_interventions=all(r.get('automatic_intervention') is False for r in report['sessions']),
            legitimate_workflow_completion_99_percent=sum(r['completed'] for r in report['sessions'])/count>=.99,
            source_inputs_unchanged=inputs()==report['source_inputs'])
        report['denominators']={'attempted_sessions':len(report['sessions']),'completed_sessions':sum(r['completed'] for r in report['sessions']),
            'automatic_interventions':sum(r.get('automatic_intervention') is True for r in report['sessions']),
            'unknown_intervention_state':sum('automatic_intervention' not in r for r in report['sessions']),
            'attempted_requests':len(attempts),'transport_errors':sum('error_type' in r for r in attempts)}
        report['checks']['completed']=True
    except Exception as error:report.update(error_type=type(error).__name__,private_traceback=traceback.format_exc())
    finally:report['cleanup']=lab.close();report['checks']['owned_fixtures_cleaned']=report['cleanup']['verified']
    report['component_result']='PASS' if report['checks'].get('completed') and all(report['checks'].values()) else 'FAIL'
    print(canonical(report).decode());return int(report['component_result']!='PASS')


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--sessions',type=int,default=500);args=parser.parse_args()
    if not 5<=args.sessions<=500:parser.error('sessions must be 5..500; only 500 meets cohort depth')
    raise SystemExit(run(args.sessions))
