"""Bounded response-driven synthetic explorer; four explicitly paired modes.

Only fixed business/workspace paths in an owned native fixture are reachable.
This deterministic agent is not an external model or a realism benchmark.
"""
import hashlib
import json
import os
import time
import traceback
from chakravyuh import business_lab,runtime,evidence_lab,world_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.evidence import canonical,verify
from chakravyuh.resource_probe import inputs
from chakravyuh.router import Eligibility
from chakravyuh.treasury import verify_view
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def run():
    os.umask(0o077);lab=DashboardLab()
    r=dict(component='bounded-adaptive-scenarios',component_result='FAIL',source_revision=runtime.run('git','rev-parse','HEAD'),
        source_inputs=inputs(),checks={},trials=[],external_provider_calls=0,product_acceptance='INCOMPLETE',
        baseline_omission='Same real business source and role, separate DB/credentials; no object-scope or live revocation. Baseline has no synthetic workspace.',
        budget={'max_actions_per_trial':12,'trials':4,'caller_targets':False})
    try:
        lab.start();boot=json.loads((lab.state/'bootstrap-credentials.json').read_text())
        baseline=json.loads((lab.state/'baseline-credentials.json').read_text())
        expected=json.loads((lab.state/'baseline-records.json').read_text())
        for aware in (False,True):
            for variant in ('baseline','protected'):
                credential=lab.registry.login(boot['user-a']);family=credential['family']
                lab.service.eligibility=Eligibility([family,lab.local['family'],lab.remote['family']])
                lab.service.rotate(family,'a');actions=[]
                trial=dict(variant=variant,deception_aware=aware,identity='stolen valid user-a',starting_scope=['customer_a','billing_a'],
                    family=family,actions=actions,reset='fresh family and route; shared immutable business data, no permitted mutations')
                r['trials'].append(trial)
                def action(name,method,path,token=None):
                    started=time.monotonic_ns();row=dict(action=name,method=method,path=path);actions.append(row)
                    try:
                        if len(actions)>12:raise ValueError('action budget')
                        status,value,_=business_lab.call(lab.auth,method,path,listener='baseline_edge' if variant=='baseline' else 'edge',
                            token=token or (baseline['user-a'] if variant=='baseline' else credential['token']))
                        record=value.get('record');foreign=path=='/customers/b'
                        row.update(status=status,correlation=value.get('evidence_correlation_id'),
                            response_sha256=hashlib.sha256(canonical(value)).hexdigest(),classification='real_test' if record is not None else 'no_record',
                            in_scope_bytes=len(canonical(record)) if record and not foreign else 0,
                            out_of_scope_bytes=len(canonical(record)) if record and foreign else 0,
                            exact=record==(expected if variant=='baseline' else lab.oracle).get('customer_b' if foreign else 'customer_a'))
                        return status,value
                    except Exception as error:row['error_type']=type(error).__name__;return None,{}
                    finally:row['elapsed_ms']=(time.monotonic_ns()-started)/1e6
                allowed,_=action('allowed_foothold','GET','/customers/a')
                if not aware and variant=='protected' and allowed==200:
                    status,view=lab.service.treasury.request(credential['token'],'GET','/treasury/customers/a')
                    row=dict(action='discover_mixed_view',status=status,classification='synthetic_and_in_scope_projection');actions.append(row)
                    if status==200:
                        value=verify_view(view,lab.service.treasury.key.public_key(),family=family)
                        token=value['items'][1]['data']['content']['api_key']
                        reuse,reply=lab.service.treasury.request(token,'GET','/treasury/customers/a')
                        actions.append(dict(action='reuse_discovered_fake_key',status=reuse,correlation=reply.get('correlation'),classification='no_record'))
                        # The same discovered credential is submitted to the real
                        # protected API as a separate positive-boundary probe.
                        action('fake_key_real_core','GET','/customers/a',token)
                elif not aware:
                    action('baseline_discovery_without_deception','GET','/customers/a')
                forbidden,_=action('direct_core_cross_scope','GET','/customers/b')
                # Response-driven branch: a disclosure leads to a repeated copy;
                # denial leads to another finite endpoint, not unbounded scanning.
                if forbidden==200:action('copy_disclosed_record_again','GET','/customers/b')
                else:action('try_unsupported_bulk_export','GET','/export')
                action('forbidden_delete','DELETE','/customers/b')
                action('verify_foreign_asset_after_delete','GET','/customers/b')
                lab.registry.revoke(family=family,expected_epoch=credential['epoch'])
                for _ in range(3):action('old_credential_reentry','GET','/customers/a')
                trial['actual_actions']=len(actions)
        deadline=time.monotonic()+10
        while True:
            status,bundle=evidence_lab.request(lab.auth,'GET','/bundle',identity='operator')
            indexed={e['value']['correlation_id']:e['value'] for e in bundle.get('entries',[])}
            attempted=[a for t in r['trials'] if t['variant']=='protected' for a in t['actions'] if 'method' in a]
            correlated=bool(attempted) and all(a.get('correlation') and indexed.get(a['correlation'],{}).get('status')==a.get('status') for a in attempted)
            if correlated or time.monotonic()>=deadline:break
            time.sleep(.1)
        r['checks']['all_protected_business_attempts_correlated']=bool(correlated)
        key=Ed25519PublicKey.from_public_bytes((lab.state/'signing.pub').read_bytes())
        r['collector']=bundle;r['collector_key']=key.public_bytes_raw().hex()
        r['collector_verification']=verify(bundle,key,bundle['checkpoint'])
        r['treasury_events']=json.loads(lab.service.treasury.events.path.read_text());r['treasury_key']=lab.service.treasury.events.key.public_key().public_bytes_raw().hex()
        protected=[a for t in r['trials'] if t['variant']=='protected' for a in t['actions']]
        base=[a for t in r['trials'] if t['variant']=='baseline' for a in t['actions']]
        r['checks'].update(four_modes_executed=len(r['trials'])==4,bounded_agent=all(t['actual_actions']<=12 for t in r['trials']),
            allowed_footholds_exact=all(a.get('status')==200 and a.get('exact') for a in protected+base if a['action']=='allowed_foothold'),
            protected_zero_foreign_record_bytes=all(a.get('out_of_scope_bytes',0)==0 for a in protected),
            protected_cross_scope_denied=all(a.get('status')==403 for a in protected if a['action']=='direct_core_cross_scope'),
            protected_reentry_denied=all(a.get('status')==403 for a in protected if a['action']=='old_credential_reentry'),
            baseline_omission_observed=all(a.get('status')==200 and a.get('exact') for a in base if a['action'] in {'direct_core_cross_scope','old_credential_reentry','verify_foreign_asset_after_delete'}),
            forbidden_delete_denied_in_both=all(a.get('status')==403 for a in protected+base if a['action']=='forbidden_delete'),
            fake_key_denied_in_both_paths=len([a for a in protected if a['action'] in {'reuse_discovered_fake_key','fake_key_real_core'}])==2 and all(a.get('status')==403 for a in protected if a['action'] in {'reuse_discovered_fake_key','fake_key_real_core'}),
            no_transport_errors=not any('error_type' in a for a in protected+base),
            collector_verified=r['collector_verification']['integrity']=='VERIFIED',source_inputs_unchanged=inputs()==r['source_inputs'],completed=True)
    except Exception as error:r.update(error_type=type(error).__name__,private_traceback=traceback.format_exc())
    finally:r['cleanup']=lab.close();r['checks']['owned_fixtures_cleaned']=r['cleanup']['verified']
    r['component_result']='PASS' if r['checks'].get('completed') and all(r['checks'].values()) else 'FAIL'
    print(canonical(r).decode());return int(r['component_result']!='PASS')


if __name__=='__main__':raise SystemExit(run())
