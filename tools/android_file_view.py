"""Import retained Android file evidence and view it through existing ChakraView.

No command contacts a phone, starts file authority or changes a grant. Paths are
owner-local CLI configuration, never operator-API request parameters.
"""
import argparse
import base64
from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import secrets
import sqlite3
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

from chakravyuh.adapters.android_file_registration import verify_registration
from chakravyuh.adapters.android_file_report import (
    REGISTRATION,FileCapture,FileReport,FileVerifier,NOTE_STATES,read_capture,MAX_RECORDS,
)
from chakravyuh.adapters.registry import read_current
from chakravyuh.adapters.workload import sign
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.decision_log import _decode,_private
from chakravyuh.evidence import canonical,digest
from chakravyuh.inventory import Inventory,historical_android_file
from chakravyuh.operator_api import Account,Incident,OperatorAPI
from tools.android_camera_setup import write_private
from tools.android_file_grant_lab import context


def load(path,limit=16384):
    path=_private(Path(path))
    if path.stat().st_size>limit:raise ValueError('file report input capacity')
    return _decode(path.read_bytes())


def key_at(directory,role):
    return Ed25519PrivateKey.from_private_bytes(_private(directory/role/'signing.key').read_bytes())


def trust(directory):
    directory=_private(Path(directory).absolute(),directory=True)
    owner=Ed25519PublicKey.from_public_bytes(_private(directory/'owner.pub').read_bytes())
    envelope=load(directory/'registration.json')
    verifier=FileVerifier(envelope,owner)
    return directory,envelope,owner,verifier


def initialize(args):
    fixture,keys,scope,binding,admitted=context(args.fixture)
    if not admitted(scope,time.time_ns()):raise ValueError('existing file registration required')
    enrollment=Path(_private(fixture/'enrollment-path').read_text())
    enrolled=read_current(enrollment/'registry.sqlite',keys['owner'],binding['system_id'],verify=verify_registration)
    config=dict(line.split('=',1) for line in _private(fixture/'material/demo.properties').read_text().splitlines())
    directory=args.directory.absolute();directory.mkdir(mode=0o700)
    signing={}
    for role in ('capture','report'):
        (directory/role).mkdir(mode=0o700)
        signing[role]=Ed25519PrivateKey.generate()
        write_private(directory/role/'signing.key',signing[role].private_bytes_raw())
    owner=Ed25519PrivateKey.from_private_bytes(_private(enrollment/'owner.key').read_bytes())
    if owner.public_key().public_bytes_raw()!=keys['owner'].public_bytes_raw():raise ValueError('file enrollment owner differs')
    value=dict(schema='android-file-report-v1',incident_id=secrets.token_hex(16),file_registration=enrolled,
        scope=scope,bootstrap=config['policy_revision'],mode=args.mode,
        keys={k:v.public_bytes_raw().hex() for k,v in keys.items()},
        capture_public=signing['capture'].public_key().public_bytes_raw().hex(),
        report_public=signing['report'].public_key().public_bytes_raw().hex())
    envelope=sign(value,owner,REGISTRATION)
    write_private(directory/'registration.json',canonical(envelope));write_private(directory/'owner.pub',keys['owner'].public_bytes_raw())
    write_private(directory/'broker-path',str(fixture/'broker.sqlite').encode())
    verifier=FileVerifier(envelope,keys['owner'])
    FileCapture(directory/'capture.sqlite',signing['capture'],verifier)
    print(canonical(dict(incident_id=verifier.id,system_id=verifier.system_id,mode=args.mode)).decode())


def import_record(args):
    directory,_envelope,_owner,verifier=trust(args.directory)
    capture=FileCapture(directory/'capture.sqlite',key_at(directory,'capture'),verifier)
    if args.kind=='qualification':
        if args.state is None or args.artifact is None:raise ValueError('finite state and source artifact required')
        artifact=_private(args.artifact)
        if artifact.stat().st_size>8*1024*1024:raise ValueError('source artifact capacity')
        payload=dict(state=args.state,source_sha256=sha256(artifact.read_bytes()).hexdigest())
    else:
        if args.file is None:raise ValueError('signed evidence file required')
        payload=load(args.file)
    print(digest(capture.record(args.kind,payload)))


def import_phase(args):
    directory,_envelope,_owner,verifier=trust(args.directory)
    capture=FileCapture(directory/'capture.sqlite',key_at(directory,'capture'),verifier)
    before,after,proof=(load(getattr(args,k)) for k in ('before','after','proof'))
    raw=_private(args.iphone).read_bytes()
    if len(raw)>16384:raise ValueError('client receipt capacity')
    rows=[_decode(line) for line in raw.splitlines()]
    if len(rows)!=3:raise ValueError('three-request phase receipt required')
    parts=[('ticket',load(args.ticket)),('receipt',load(args.receipt)),('native',before),('native',after),
        *(('iphone',row) for row in rows),('proof',proof),('joined_proof',dict(proof=digest(proof),
            before=digest(before),after=digest(after),iphone_paths=[r['path'] for r in rows]))]
    if args.revocation_ticket:parts.insert(0,('ticket',load(args.revocation_ticket)))
    if args.checkpoint:parts.append(('broker_checkpoint',load(args.checkpoint)))
    # Validate every finite source before appending. A partial interrupted import
    # remains incomplete; it cannot supply a verified broker effect by itself.
    for kind,value in parts:verifier.payload(kind,value)
    for kind,value in parts:capture.record(kind,value)
    print('Phase source records imported; report verification still checks the complete join.')


def import_cohort(args):
    from chakravyuh.adapters.android_file_cohort import verify_sealed_bundle
    directory,_envelope,_owner,verifier=trust(args.directory)
    bundle=load(args.file,1024*1024)
    verify_sealed_bundle(bundle,verifier)
    capture=FileCapture(directory/'capture.sqlite',key_at(directory,'capture'),verifier)
    parts=[('cohort_manifest',bundle['manifest']),('ticket',bundle['ticket']),('receipt',bundle['receipt']),
        ('native',bundle['baseline']),*(('native',row) for row in bundle['snapshots']),
        *(('iphone',row) for row in bundle['client_rows']),('cohort_join',dict(
            manifest=digest(bundle['manifest']),ticket=digest(bundle['ticket']),receipt=digest(bundle['receipt']),
            baseline=digest(bundle['baseline']),native=[digest(row) for row in bundle['snapshots']],
            iphone_paths=[row['path'] for row in bundle['client_rows']],seal=bundle['seal']))]
    for kind,value in parts:verifier.payload(kind,value)
    for kind,value in parts:capture.record(kind,value)
    print('Original matched cohort imported. Full physical protocol remains INCOMPLETE.')


def report_at(directory):
    directory,envelope,owner,verifier=trust(directory)
    path=Path(_private(directory/'broker-path').read_text())
    def broker():
        path_checked=_private(path.absolute());_private(path_checked.parent,directory=True)
        with closing(sqlite3.connect(path_checked.as_uri()+'?mode=ro',uri=True)) as db:
            rows=db.execute('SELECT envelope FROM journal ORDER BY sequence LIMIT ?', (MAX_RECORDS+1,)).fetchall()
        if len(rows)>MAX_RECORDS or any(len(row[0])>8192 for row in rows):raise ValueError('file broker capture capacity')
        return [_decode(row[0]) for row in rows]
    report=FileReport(envelope,owner,report_key=key_at(directory,'report'),
        capture_loader=lambda:read_capture(directory/'capture.sqlite',verifier.capture_public),broker_loader=broker)
    return report


def export(args):
    report=report_at(args.directory);document=report()
    tails={k:v['tail'] for k,v in document['value']['artifacts'].items()}
    report.verify_download(document,tails)
    write_private(args.pins,canonical(dict(registration_sha256=digest(report.envelope),tails=tails)))
    write_private(args.report,canonical(document));print(digest(document))


def verify_export(args):
    _directory,envelope,_owner,verifier=trust(args.directory)
    pins=load(args.pins)
    if set(pins)!={'registration_sha256','tails'} or pins['registration_sha256']!=digest(envelope):
        raise ValueError('file report trust pins differ')
    document=load(args.report,8*1024*1024)
    print(canonical(verifier.verify_download(document,pins['tails'])).decode())


def show(args):
    from playwright.sync_api import expect,sync_playwright
    directory,_envelope,_owner,verifier=trust(args.directory);report=report_at(directory)
    document=report()  # fail on altered/missing proof before opening a presentation window
    sources=[]
    if report.value['mode']=='HISTORICAL_REPLAY':
        tails={name:item['tail'] for name,item in document['value']['artifacts'].items()}
        sources.append(historical_android_file(verifier,document,
            dict(registration_sha256=digest(verifier.envelope),tails=tails)))
    session=directory/('view-'+secrets.token_hex(8));session.mkdir(mode=0o700)
    pki=browser_pki(session);token=secrets.token_hex(32)
    account=Account('android-file-viewer',sha256(token.encode()).hexdigest(),'viewer',frozenset({report.id}),
        time.time_ns()+3600*10**9,system_grants=frozenset(source.identity for source in sources))
    api=OperatorAPI(session,accounts=[account],incidents=[Incident(report.id,report,view=report.view)],
        audit_key=Ed25519PrivateKey.generate(),certificate=pki/'server.crt',private_key=pki/'server.key',dashboard=True,
        inventory=Inventory(sources) if sources else None)
    cert=x509.load_pem_x509_certificate((pki/'server.crt').read_bytes())
    spki=cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    pin=base64.b64encode(sha256(spki).digest()).decode()
    os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH',str(Path('.local/playwright-browsers').resolve()))
    api.start()
    try:
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=args.check,args=['--ignore-certificate-errors-spki-list='+pin])
            try:
                page=browser.new_page()
                page.route('**/*',lambda route:route.continue_() if route.request.url.startswith(api.origin+'/') else route.abort())
                page.goto(api.origin);page.locator('#access-token').fill(token);page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer')
                expect(page.locator('#android-file-evidence')).to_be_visible()
                if args.screenshot:
                    target=args.screenshot.absolute();_private(target.parent,directory=True)
                    write_private(target,page.screenshot(full_page=True,mask=[page.locator('#access-token')]))
                if args.check:
                    if sources:
                        owner_id,system_id=sources[0].identity
                        root=f'/api/inventory/{owner_id}/{system_id}'
                        inventory,relationships,feeds=page.evaluate('''async ({root, token}) => {
                            const headers = {Authorization: 'Bearer ' + token};
                            const inventory = await fetch('/api/inventory', {headers});
                            const relationships = await fetch(root + '/relationships', {headers});
                            const feeds = await fetch(root + '/feeds', {headers});
                            return [await inventory.json(), await relationships.json(), feeds.status];
                        }''',dict(root=root,token=token))
                        row,=inventory['systems']
                        if (row['enrollment']!='historical' or row['protection']!='unknown'
                                or relationships['observation']!='historical'
                                or relationships['current_authority']!='unknown' or feeds!=503):
                            raise ValueError('historical file inventory boundary differs')
                    for cohort in report.view()['adapter']['file']['matched_cohorts']:
                        expect(page.locator('#android-file-evidence')).to_contain_text('Matched source cohort · '+cohort['source_mode'])
                        expect(page.locator('#android-file-evidence')).to_contain_text('INCOMPLETE')
                    page.get_by_role('link',name='Investigate incident',exact=True).click()
                    expect(page.locator('#android-file-evidence')).to_be_visible()
                    page.get_by_role('link',name='Incident Reports',exact=True).click()
                    expect(page.get_by_role('heading',name='Incident Reports')).to_be_visible()
                    print('Authenticated file-evidence browser check passed; no phone calls.',flush=True)
                else:
                    print('Showing signed Android file evidence. Close the window to finish.',flush=True)
                    page.wait_for_event('close',timeout=0)
            finally:browser.close()
    finally:api.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory',type=Path,required=True)
    sub=parser.add_subparsers(dest='command',required=True)
    prepare=sub.add_parser('init');prepare.add_argument('--fixture',type=Path,required=True)
    prepare.add_argument('--mode',choices=('HISTORICAL_REPLAY','LIVE_DEVICE','OFF_DEVICE_FIXTURE'),default='HISTORICAL_REPLAY');prepare.set_defaults(run=initialize)
    item=sub.add_parser('import');item.add_argument('--kind',choices=('native','ticket','receipt','proof','broker_checkpoint','qualification'),required=True)
    item.add_argument('--file',type=Path);item.add_argument('--state',choices=sorted(NOTE_STATES));item.add_argument('--artifact',type=Path);item.set_defaults(run=import_record)
    phase=sub.add_parser('import-phase')
    for name in ('ticket','receipt','before','after','iphone','proof'):phase.add_argument('--'+name,type=Path,required=True)
    phase.add_argument('--revocation-ticket',type=Path);phase.add_argument('--checkpoint',type=Path);phase.set_defaults(run=import_phase)
    cohort=sub.add_parser('import-cohort');cohort.add_argument('--file',type=Path,required=True);cohort.set_defaults(run=import_cohort)
    viewer=sub.add_parser('show');viewer.add_argument('--check',action='store_true');viewer.add_argument('--screenshot',type=Path);viewer.set_defaults(run=show)
    for name,action in (('export',export),('verify-export',verify_export)):
        option=sub.add_parser(name);option.add_argument('--report',type=Path,required=True);option.add_argument('--pins',type=Path,required=True);option.set_defaults(run=action)
    args=parser.parse_args();args.run(args)


if __name__=='__main__':main()
