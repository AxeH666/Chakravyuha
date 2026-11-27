"""D4 native viewer exercise, called inside the owned D3 stop qualification."""

import base64
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.sync_api import sync_playwright, expect

from chakravyuh.adapters import docker, report as r, workload as w
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical, digest
from chakravyuh.operator_api import OperatorAPI, Account, Incident


def exercise(state, keys, native_report, broker, verifier):
    location=state/'viewer';location.mkdir(mode=0o700)
    capture=r.Capture(location/'capture.sqlite',Ed25519PrivateKey.generate())
    report_key=Ed25519PrivateKey.generate()
    public={name:key.public_key() for name,key in keys.items()}
    registrations=[native_report['initial_registration'],*native_report['registrations']]
    for envelope in registrations:capture.record('registration',envelope)
    for envelope in native_report['windows']:capture.record('window',envelope)
    for envelope in native_report['approvals']:capture.record('approval',envelope)
    for pair in native_report['preconditions']:capture.record('preflight',pair['preflight'])
    for row in broker.db.execute('SELECT payload FROM requests'):
        payload=json.loads(row[0])
        if w.finite_payload(payload):capture.record('intent',payload)
    trial=native_report['verified_trial']
    capture.record('receipt',trial['receipt'])
    capture.proof(trial['proof'])
    log=docker.ObservationLog(state/'journal'/'observations.sqlite',keys['observation'])
    report=r.AdapterReport(incident_id=uuid.uuid4().hex,keys=public,registrations=registrations,
        observation_loader=log.entries,broker_loader=broker.journal,broker_checkpoint=broker.journal_checkpoint,
        capture=capture,report_key=report_key)
    view=r.AdapterView(report)
    facade=r.WorkloadActions(broker,verifier,capture)
    request_id=trial['result']['request_id']
    tokens={role:secrets.token_hex(32) for role in ('viewer','operator')}
    accounts=[Account('d4-'+role,hashlib.sha256(token.encode()).hexdigest(),role,
              frozenset({report.id}),time.time_ns()+900_000_000_000) for role,token in tokens.items()]
    pki=browser_pki(location)
    api=OperatorAPI(location,accounts=accounts,incidents=[Incident(report.id,report,facade,frozenset({request_id}),view=view)],
        audit_key=Ed25519PrivateKey.generate(),certificate=str(pki/'server.crt'),private_key=str(pki/'server.key'),dashboard=True)
    report.bind_audit(api)
    result={'checks':{},'incident_id':report.id,'scope':'native owned workload incident; no intrusion detection',
            'approval_mode':'synthetic lab operator signature','status':'INCOMPLETE'}
    context=ssl.create_default_context(cafile=str(pki/'ca.crt'))
    context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
    def request(role,path,body=None):
        connection=http.client.HTTPSConnection('localhost',api.port,context=context,timeout=40)
        try:
            connection.request('GET' if body is None else 'POST',path,body=None if body is None else canonical(body),
                headers={'Authorization':'Bearer '+tokens[role],'Content-Type':'application/json','X-Chakra-Request':'1'})
            response=connection.getresponse()
            return response.status,json.loads(response.read())
        finally:connection.close()
    def check(name,value):
        result['checks'][name]=bool(value)
        if not value:raise RuntimeError('adapter viewer check failed: '+name)
    api.start()
    try:
        prefix='/api/incidents/'+report.id+'/'
        status,snapshot=request('viewer',prefix+'report')
        check('actual_incident_export',status==200)
        reader=r.AdapterVerifier(incident_id=report.id,keys=public,registrations=registrations,
            capture_public=capture.key.public_key(),report_public=report_key.public_key())
        reader.sources['operator']=report.sources['operator']
        check('public_key_only_offline_verification',reader.verify_download(snapshot,report.last_tails)['integrity']=='VERIFIED')
        check('unseen_vault_and_network_unknown',snapshot['value']['coverage']['vault']=='UNKNOWN' and snapshot['value']['coverage']['network']=='UNKNOWN')
        check('viewer_write_refused',request('viewer',prefix+'execute',{'operation_id':uuid.uuid4().hex,'request_id':request_id})[0]==403)
        check('cross_incident_read_refused',request('viewer','/api/incidents/'+'f'*32+'/view')[0]==403)
        status,fresh=request('operator',prefix+'reconcile',{'operation_id':uuid.uuid4().hex,'request_id':request_id})
        check('operator_fresh_native_reconciliation',status==200 and fresh['state']=='verified' and fresh['result']['outcome']=='WORKLOAD_INSTANCE_STOPPED')
        status,snapshot=request('viewer',prefix+'report')
        check('reconciled_export_verifies',status==200 and reader.verify_download(snapshot,report.last_tails)['integrity']=='VERIFIED')
        result['report']=snapshot
        result['pinned_tails']=copy.deepcopy(report.last_tails)
        result['public_trust']={'incident_id':report.id,'keys':{k:v.public_bytes_raw().hex() for k,v in public.items()},
            'capture_public':capture.key.public_key().public_bytes_raw().hex(),'report_public':report_key.public_key().public_bytes_raw().hex(),
            'operator_public':api.key.public_key().public_bytes_raw().hex(),'registrations':registrations}
        cert=x509.load_pem_x509_certificate((pki/'server.crt').read_bytes())
        spki=base64.b64encode(hashlib.sha256(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH',str(Path(__file__).resolve().parents[1]/'.local/playwright-browsers'))
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(args=['--ignore-certificate-errors-spki-list='+spki])
            try:
                context_browser=browser.new_context(viewport={'width':1440,'height':1100},reduced_motion='reduce')
                context_browser.route('**/*',lambda route:route.continue_() if route.request.url.startswith(api.origin+'/') or route.request.url.startswith('blob:') else route.abort())
                page=context_browser.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
                response=page.goto(api.origin)
                check('browser_tls13',response.security_details()['protocol']=='TLS 1.3')
                page.locator('#access-token').fill(tokens['viewer']);page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer',timeout=40000)
                expect(page.get_by_role('heading',name='System overview',exact=True)).to_be_visible()
                check('system_selection_matches_registration',page.locator('#system').input_value()==report.system_id)
                check('all_registered_components_visible',page.locator('main details.action').count()==len(view()['adapter']['components']))
                check('verified_historical_outcome_on_overview','WORKLOAD_INSTANCE_STOPPED' in page.locator('main').inner_text())
                page.get_by_role('link',name='Investigate incident',exact=True).click()
                expect(page.get_by_role('heading',name='Incident investigation',exact=True)).to_be_visible()
                page.locator('nav a[data-screen="drona"]').click()
                expect(page.locator('.outcome-label')).to_have_text('WORKLOAD_INSTANCE_STOPPED',timeout=10000)
                text=page.locator('main').inner_text()
                check('explicit_workload_contract_in_browser','does not establish an intrusion or credential revocation' in text)
                check('registered_component_identity_visible',trial['payload']['native_id'] in text and 'Registration revision' in text)
                check('viewer_has_no_mutation_button',page.get_by_role('button',name='Execute registered action').count()==0 and page.get_by_role('button',name='Reconcile native proof').count()==0)
                check('token_cleared_no_browser_storage',page.locator('#access-token').input_value()=='' and page.evaluate('localStorage.length+sessionStorage.length')==0)
                page.wait_for_timeout(6100)
                expect(page.locator('#main')).to_contain_text('stale',timeout=10000)
                check('stale_native_state_unknown','Current sampled state' in page.locator('main').inner_text() and 'unknown' in page.locator('main').inner_text())
                page.screenshot(path=str(location/'viewer.png'),full_page=True)
                page.locator('#disconnect').click()
                expect(page.locator('#connection')).to_have_text('Disconnected / evidence unknown')
                check('disconnect_clears_outcome',page.locator('.outcome-label').count()==0)
                check('no_browser_errors',not errors)
            finally:browser.close()
        # A genuine unavailable verifier downgrades fresh state without dispatch.
        original=verifier.verify
        verifier.verify=lambda *args:(_ for _ in ()).throw(OSError('qualification verifier disconnected'))
        try:
            status,unknown=request('operator',prefix+'reconcile',{'operation_id':uuid.uuid4().hex,'request_id':request_id})
            check('verifier_loss_downgrades_current_outcome',status==200 and unknown['state']=='executed' and 'outcome' not in unknown['result'])
        finally:verifier.verify=original
        status,restored=request('operator',prefix+'reconcile',{'operation_id':uuid.uuid4().hex,'request_id':request_id})
        check('read_only_recovery_verifies',status==200 and restored['state']=='verified')
        check('no_action_redispatch',len(broker.db.execute('SELECT * FROM reservations WHERE request=?',(request_id,)).fetchall())==1)
        status,final_snapshot=request('viewer',prefix+'report')
        check('final_export_retains_failure_and_recovery',status==200 and reader.verify_download(final_snapshot,report.last_tails)['integrity']=='VERIFIED')
        result['report']=final_snapshot
        result['pinned_tails']=copy.deepcopy(report.last_tails)
        result['status']='PASS'
        return result
    finally:
        api.close()
        result['operator_listener_closed']=not api.thread.is_alive()
        (location/'result.json').write_bytes(canonical(result))
        os.chmod(location/'result.json',0o600)
