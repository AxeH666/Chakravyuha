"""Stage 3.4 explicit DRONA-unavailable native repeat and read-only report checks."""
import argparse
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
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_report, runtime
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical,digest,signed
from chakravyuh.operator_api import Account,Incident,OperatorAPI
from tools import agent_response_lab
from tools.agent_report_capture import enroll,load,make_verifier,read
from tools.application_profiles import save_private
from tools.qualify_docker_observation import write

HOST_INPUTS=(*agent_response_lab.HOST_INPUTS,'chakravyuh/agent_report.py','chakravyuh/agent_show.py',
    'tools/agent_report_capture.py','tools/agent_report_lab.py','tools/agent_fault_lab.py','web/app.js',
    'docs/adapters/AGENT_REPORTING.md')
VIEWPORTS=[(1440,1100),(1920,1080),(1024,768),(390,844)]
ROUTES=['overview','investigation','seven-layer','incident-reports']
CASE_IDS=[f'R{i:02d}' for i in range(1,18)]


def state(native):
    from chakravyuh import session_lab
    with session_lab.registry(native.manifest).connect() as connection:
        result={name:[{k:str(v) if v is not None else None for k,v in row.items()} for row in connection.execute(sql).fetchall()]
                for name,sql in dict(families='SELECT id,principal,epoch,state FROM sessions.families ORDER BY id',
                    credentials='SELECT id,family,epoch,revoked,expires_at FROM sessions.credentials ORDER BY id',
                    principals='SELECT id,epoch,enabled FROM sessions.principals ORDER BY id').items()}
    result['owner_registry']=hashlib.sha256((native.policy/'agent-grants.json').read_bytes()).hexdigest()
    return result


def request(api,context,directory,label,method,path,token=None,body=None):
    headers={'X-Chakra-Request':'1'}
    if token is not None:headers['Authorization']='Bearer '+token
    if body is not None:headers['Content-Type']='application/json'
    connection=http.client.HTTPSConnection('localhost',api.port,context=context,timeout=8)
    started=time.time_ns()
    try:
        connection.request(method,path,body=None if body is None else canonical(body),headers=headers)
        response=connection.getresponse();raw=response.read(8*1024*1024+1)
        agent_report.require(len(raw)<=8*1024*1024,'bounded operator response')
        write(directory/(label+'.body'),raw)
        write(directory/(label+'.json'),dict(method=method,path=path,status=response.status,
            started_ns=started,ended_ns=time.time_ns(),body_sha256=hashlib.sha256(raw).hexdigest(),
            caller='anonymous' if token is None else 'authenticated qualification account; secret excluded'))
        return response.status,raw
    finally:connection.close()


def variant(directory,config,snapshots,signer,*,omit):
    """Labelled report-only missing-receipt stimulus; preserve native originals."""
    directory.mkdir(mode=0o700)
    config=copy.deepcopy(config);key=Ed25519PrivateKey.generate();config['keys']['capture']=key.public_key().public_bytes_raw().hex()
    capture=agent_report.Capture(directory/'capture.sqlite',key)
    for entry in snapshots['agent_capture']['entries']:
        item=entry['value']['decision']
        if omit(item):continue
        capture.record(item['kind'],item['envelope'],binding=item['binding'])
    entries=capture.entries();snapshots=copy.deepcopy(snapshots)
    snapshots['agent_capture']=dict(entries=entries,tail=dict(count=len(entries),head=digest(entries[-1]) if entries else '0'*64))
    config['tails']={k:v['tail'] for k,v in snapshots.items()}
    write(directory/'snapshots.json',snapshots)
    config['snapshot_sha256']=hashlib.sha256((directory/'snapshots.json').read_bytes()).hexdigest()
    reader=make_verifier(config);report=reader.build(snapshots,signer)
    reader.verify_download(report,{k:v['tail'] for k,v in snapshots.items()})
    write(directory/'report.json',report);write(directory/'public-trust.json',config)
    write(directory/'source-tails.json',{k:v['tail'] for k,v in snapshots.items()})
    write(directory/'classification.json',dict(kind='SCRIPTED_REPORT_RECEIPT_OMISSION',native_calls=0,
        native_originals_unchanged=True,current_authority='UNKNOWN'))
    return report


def browser_checks(api,pki,tokens,primary_id,old_id,directory):
    from playwright.sync_api import sync_playwright,expect
    candidate=Path(os.environ.get('CHAKRA_PRESENTATION_CHROMIUM',str(Path.home()/'.cache/ms-playwright/chromium-1228/chrome-linux64/chrome')))
    agent_report.require(candidate.is_file(),'existing presentation browser unavailable; no installation attempted')
    cert=x509.load_pem_x509_certificate((pki/'server.crt').read_bytes())
    spki=base64.b64encode(hashlib.sha256(cert.public_key().public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    results=[]
    with sync_playwright() as playwright:
        browser=playwright.chromium.launch(executable_path=str(candidate),args=['--ignore-certificate-errors-spki-list='+spki],timeout=30000)
        try:
            for width,height in VIEWPORTS:
                context=browser.new_context(viewport=dict(width=width,height=height),reduced_motion='reduce')
                context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(api.origin+'/') or route.request.url.startswith('blob:') else route.abort())
                page=context.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
                response=page.goto(api.origin,timeout=15000)
                agent_report.require(response.security_details()['protocol']=='TLS 1.3','browser TLS differs')
                page.locator('#access-token').fill(tokens['viewer']);page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer',timeout=15000)
                page.locator('#system').select_option(api.incidents[primary_id].report.system_id)
                expect(page.locator('#incident')).to_have_value(primary_id,timeout=10000)
                for route in ROUTES:
                    page.locator('nav a[data-screen="'+route+'"]').click()
                    expect(page.locator('nav a[data-screen="'+route+'"]')).to_have_attribute('aria-current','page')
                    expect(page.locator('#mode-banner')).to_contain_text('current protection UNKNOWN')
                    agent_report.require(page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1'),
                        'agent page viewport overflow')
                    if route=='seven-layer':
                        expect(page.locator('#chakra-view')).to_have_count(1)
                        agent_report.require(page.locator('main').inner_text().count('UNKNOWN')>=1,'unseen layer scope not visible')
                    if route=='incident-reports':
                        with page.expect_download(timeout=10000) as event:page.get_by_role('button',name='Download JSON',exact=True).click()
                        download=event.value;path=directory/f'{width}-{height}-report.json';download.save_as(path)
                        reporter=api.incidents[primary_id].report
                        reporter.verifier.verify_download(json.loads(path.read_bytes()),reporter.loader_tails)
                    page.screenshot(path=str(directory/f'{width}-{height}-{route}.png'),full_page=True)
                    results.append(dict(viewport=[width,height],route=route,passed=True))
                # Actual earlier snapshot supplies real age; do not change a clock.
                page.locator('#system').select_option(api.incidents[old_id].report.system_id)
                expect(page.locator('#incident')).to_have_value(old_id,timeout=10000)
                expect(page.locator('#mode-banner')).to_contain_text('STALE historical')
                agent_report.require(not errors,'browser runtime error')
                context.close()
        finally:browser.close()
    write(directory/'browser-results.json',dict(checks=results,browser=str(candidate),browser_sha256=hashlib.sha256(candidate.read_bytes()).hexdigest(),
        screenshots='headless ChakraView only; private token field hidden; no desktop recording'))
    return results


def qualify_reports(native,directory,*,browser=True):
    directory.mkdir(mode=0o700);checks=[];attempted=[];api=None
    def check(case,condition):
        attempted.append(case);agent_report.require(condition,'report qualification failed: '+case)
        checks.append(dict(case=case,passed=True));save_private(directory/'checks.json',checks)
    try:
        before=state(native);write(directory/'protected-state-before.json',before)
        package=directory/'current-package';trust=hashlib.sha256((native.output/'trust.json').read_bytes()).hexdigest()
        enroll(native.output,native.state,package,trust_pin=trust)
        primary,config=load(package);primary.system_label='Agent API · current native qualification'
        primary.loader_tails=config['tails']
        retained=[]
        for label,name in [('Prior primary','native-primary-02'),('Partial recovery UNKNOWN','native-partial-01')]:
            source=runtime.ROOT/'.local/agent-scoped-response'/name
            # These exact earlier reviewed fixtures are prerequisites, not automatically substituted.
            source_attempt=read(next((source/'attempts').glob('*.json')))
            output=directory/('retained-'+name)
            enroll(source,Path(source_attempt['fixture']['state_dir']),output,
                trust_pin=hashlib.sha256((source/'trust.json').read_bytes()).hexdigest())
            reporter,cfg=load(output);reporter.system_label='Agent API · '+label;reporter.loader_tails=cfg['tails'];retained.append(reporter)
        old,partial=retained
        pki=browser_pki(directory);tokens={name:secrets.token_hex(32) for name in ['viewer','foreign','expired']}
        ids=frozenset(r.verifier.id for r in [primary,*retained]);expires=time.time_ns()+900_000_000_000
        accounts=[Account(name,hashlib.sha256(token.encode()).hexdigest(),'viewer',frozenset() if name=='foreign' else ids,
            time.time_ns()-1 if name=='expired' else expires) for name,token in tokens.items()]
        server_dir=directory/'operator';server_dir.mkdir(mode=0o700)
        api=OperatorAPI(server_dir,accounts=accounts,incidents=[Incident(r.verifier.id,r,view=r.view) for r in [primary,*retained]],
            audit_key=Ed25519PrivateKey.generate(),certificate=pki/'server.crt',private_key=pki/'server.key',dashboard=True)
        api.start();context=ssl.create_default_context(cafile=str(pki/'ca.crt'));prefix='/api/incidents/'+primary.verifier.id+'/'
        def get(label,path='view',who='viewer',method='GET',body=None):
            return request(api,context,directory,label,method,path if path.startswith('/') else prefix+path,
                tokens.get(who),body)
        check('R01',get('R01',who='anonymous')[0]==401)
        check('R02',get('R02',who='expired')[0]==401)
        check('R03',get('R03',who='foreign')[0]==403)
        check('R04',get('R04','report',who='foreign')[0]==403)
        status,raw=get('R05','/api/systems',who='foreign');check('R05',status==200 and json.loads(raw)==dict(systems={}))
        status,raw=get('R06','/api/systems');inventory=json.loads(raw)
        check('R06',status==200 and set(inventory['systems'])=={r.system_id for r in [primary,*retained]})
        status,raw=get('R07');view=json.loads(raw);agent=view['agent']
        check('R07',status==200 and view['kind']=='agent-investigation-v1'
            and agent['counts']['attempted_with_wire_receipts']==25 and agent['counts']['permitted']==17
            and agent['counts']['refused']==8 and agent['counts']['unavailable']==0
            and agent['decision_timing']['samples']>0 and agent['decision_timing']['unknown_samples']==0)
        status,raw=get('R08','report');report=json.loads(raw);primary.verifier.verify_download(report,config['tails'])
        check('R08',status==200 and len(report['value']['agent']['lifecycle'])==7)
        status,raw=get('R09','report.html')
        markers=[row['private_marker'].encode() for row in native.records.values()]
        check('R09',status==200 and b'<pre>' in raw and not any(marker in raw for marker in markers)
            and b'Controlled external customer B instruction' not in raw)
        check('R10',get('R10','execute',method='POST',body=dict(operation_id=secrets.token_hex(16),request_id='f'*64))[0]==403)
        snapshots=primary.loader();signer=primary.signer
        target=next(e for e in report['value']['agent']['effects'] if e['kind']=='restriction' and e['verification']=='VERIFIED_HISTORICAL')
        wire_hash=next(e['value']['detail']['proof']['value']['target_http_sha256'] for e in snapshots['agent_restriction']['entries']
                       if e['value']['request_id']==target['request_id'] and e['value']['state']=='verified')
        missing=variant(directory/'R11-omitted-wire',config,snapshots,signer,
            omit=lambda e:e['kind']=='wire' and e['envelope']['value']['http_sha256']==wire_hash)
        check('R11',bool(missing['value']['agent']['missing_requests']) and any(e['kind']=='restriction'
            and e['broker_state']=='verified' and e['verification']=='UNKNOWN' for e in missing['value']['agent']['effects']))
        missing=variant(directory/'R12-omitted-approval',config,snapshots,signer,
            omit=lambda e:e['kind']=='approval' and e['binding']=='recovery')
        check('R12',any(e['kind']=='recovery' and e['broker_state']=='verified' and e['verification']=='UNKNOWN'
                       for e in missing['value']['agent']['effects']))
        original=(package/'snapshots.json').read_bytes();save_private(package/'snapshots.json',original+b' ')
        try:check('R13',get('R13')[0]==503)
        finally:save_private(package/'snapshots.json',original)
        status,raw=get('R14','/api/incidents/'+old.verifier.id+'/view');stale=json.loads(raw)
        check('R14',status==200 and stale['freshness']['stale'] and stale['freshness']['current_authority']=='UNKNOWN')
        status,raw=get('R15','/api/incidents/'+partial.verifier.id+'/view');value=json.loads(raw)
        check('R15',status==200 and any(e['kind']=='recovery' and e['verification']=='UNKNOWN' and e['broker_state']=='executing'
                                      for e in value['agent']['effects']))
        check('R16',get('R16','/api/incidents/'+'f'*32+'/view')[0]==403)
        bad=copy.deepcopy(report['value']);bad['agent']['counts']['refused']=0
        refused=False
        try:primary.verifier.verify_download(signed(bad,signer,domain=agent_report.DOMAIN),config['tails'])
        except ValueError:refused=True
        check('R17',refused)
        if browser:browser_checks(api,pki,tokens,primary.verifier.id,old.verifier.id,directory)
        after=state(native);write(directory/'protected-state-after.json',after)
        agent_report.require(before==after,'read-only reporting changed protected state')
        agent_report.require([c['case'] for c in checks]==CASE_IDS,'frozen reporting check identities differ')
        result=dict(state='PASS_READONLY_REPORT_AND_OPERATOR_BOUNDARIES',checks=checks,browser_checked=browser,
            native_business_calls=0,model_calls=0,protected_state_unchanged=True,stage_3='INCOMPLETE')
        write(directory/'result.json',result);return result
    except BaseException as failure:
        write(directory/'result.json',dict(state='FAIL_OR_INCOMPLETE',checks=checks,attempted=attempted,
            unexecuted=[c for c in CASE_IDS if c not in attempted],error_type=type(failure).__name__,stage_3='INCOMPLETE'))
        raise
    finally:
        if api is not None:api.close()


def primary(args):
    output=Path(args.output).resolve();source_inputs={p:hashlib.sha256((runtime.ROOT/p).read_bytes()).hexdigest() for p in HOST_INPUTS}
    def observe(phase,native):
        if phase=='started':
            enrollment=signed(dict(schema='agent-reporting-offline-qualification-v1',
                source=runtime.run('git','rev-parse','HEAD'),source_inputs=source_inputs,image=args.image,
                drona='UNAVAILABLE; no provider/client configured or called; local Qwen supplies agent tool selection only',
                expected_primary_checks=30,expected_business_http=25,expected_framework_runs=7,max_local_model_calls=16,
                expected_report_checks=CASE_IDS,viewport_routes=ROUTES,viewports=VIEWPORTS,
                scripted_approvals=True,product_acceptance='INCOMPLETE'),native.owner)
            write(output/'reporting-enrollment.json',enrollment)
        elif phase=='completed':qualify_reports(native,output/'report-qualification')
        else:raise ValueError('unsupported report observation phase')
    return agent_response_lab.qualifies(SimpleNamespace(mode='primary',output=args.output,image=args.image,
        packages=args.packages,clock_preflight=args.clock_preflight),report_observer=observe)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True);parser.add_argument('--packages',type=Path,required=True)
    parser.add_argument('--clock-preflight',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();os.environ.pop('DOCKER_CONTEXT',None);os.environ['DOCKER_HOST']='unix:///var/run/docker.sock';os.umask(0o077)
    result=primary(args);print(json.dumps(dict(state=result['state'],checks=len(result['checks']),model_calls=len(result['model_calls']))))


if __name__=='__main__':main()
