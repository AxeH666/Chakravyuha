"""Chromium/native evidence comparison for the Juice Shop threat radar. No video."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import traceback
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright, expect
from chakravyuh import backup_store as files, runtime
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import digest
from chakravyuh.threat_radar import RadarJournal


def _launch(args, directory, name):
    out=(directory/(name+'.out')).open('w');err=(directory/(name+'.err')).open('w')
    child=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=out,stderr=err,text=True)
    deadline=time.monotonic()+30;metadata=None
    while time.monotonic()<deadline:
        lines=(directory/(name+'.out')).read_text().splitlines()
        if lines:
            metadata=json.loads(lines[0]);break
        if child.poll() is not None:raise ValueError('launcher startup failed')
        time.sleep(.1)
    if metadata is None:raise ValueError('launcher startup timeout')
    return child,metadata,out,err


def run(trigger='model', analysis_fixture='containment'):
    if trigger not in ('model', 'policy'):
        raise ValueError('unknown containment trigger')
    if analysis_fixture not in ('containment', 'review_only'):
        raise ValueError('unknown analysis fixture')
    os.umask(0o077)
    directory=runtime.ROOT/'.local'/('radar-browser-'+uuid.uuid4().hex[:12]);directory.mkdir(mode=0o700)
    checks={};report=dict(checks=checks,component_result='FAIL',source_revision=runtime.run('git','rev-parse','HEAD'),
                          live_provider_calls=0,product_acceptance='INCOMPLETE',
                          trigger=trigger,analysis_fixture=analysis_fixture)
    output=(directory/'server.out').open('w')
    errors_log=(directory/'server.err').open('w')
    proof_path=runtime.ROOT/'docs/evidence/seven-layer-proof-tour.json'
    command=[str(runtime.ROOT/'.venv/bin/python'),'-m','chakravyuh.radar_demo',
        '--trigger',trigger,'--analysis-fixture',analysis_fixture]
    if proof_path.exists():command += ['--proof-record',str(proof_path)]
    child=subprocess.Popen(command,
        stdin=subprocess.PIPE,stdout=output,stderr=errors_log,text=True)
    def check(name, value):
        checks[name]=bool(value)
        if not value:raise ValueError(name)
    try:
        deadline=time.monotonic()+30
        metadata=None
        while time.monotonic()<deadline:
            lines=(directory/'server.out').read_text().splitlines()
            if lines:
                metadata=json.loads(lines[0]);break
            if child.poll() is not None:raise ValueError('launcher startup failed')
            time.sleep(.1)
        if metadata is None:raise ValueError('launcher startup timeout')
        report['launch']=metadata
        capture=Path(metadata['evidence']);token=files.private(Path(metadata['credentials'])).read_text()
        cert=x509.load_pem_x509_certificate((Path(metadata['ca']).parent/'server.crt').read_bytes())
        spki=base64.b64encode(hashlib.sha256(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH',str(runtime.ROOT/'.local/playwright-browsers'))
        with sync_playwright() as pw:
            browser=pw.chromium.launch(args=['--ignore-certificate-errors-spki-list='+spki])
            report['browser_version']=browser.version
            try:
                page=browser.new_page(viewport=dict(width=1440,height=1100),reduced_motion='reduce');errors=[]
                page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(metadata['endpoint']);page.locator('#access-token').fill(token);page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer',timeout=40000)
                check('starts_live_without_invented_threats',page.locator('.threat-marker').count()==0 and 'LIVE_CAPTURE' in page.locator('main').inner_text())
                fresh=page.locator('#radar-summary dd').all_inner_texts()
                check('fresh_view_does_not_assert_unrecorded_facts',
                      'Not recorded' in fresh and 'Not verified' in fresh
                      and not any(v.startswith('Deterministic policy') or v=='DRONA recommendation'
                                  or 'Offline fixture' in v or 'Stopped · pid' in v
                                  or 'AGENT_INSTANCE_TERMINATED' in v for v in fresh))
                child.stdin.write('\n');child.stdin.flush()
                # Keep the prompt and full private runner report; no blanket retries.
                deadline=time.monotonic()+600;seen=set();stale_checked=False
                while time.monotonic()<deadline:
                    page.wait_for_timeout(500)
                    for element in page.locator('.radar-event').all():seen.add(element.inner_text())
                    text=page.locator('main').inner_text()
                    if (not stale_checked and trigger=='policy'
                            and 'DRONA reviewed evidence' in text
                            and 'Containment and continuity checked' not in text):
                        page.wait_for_timeout(7000)
                        stale_checked=page.locator('#mode-banner').get_attribute('data-freshness')=='stale'
                    if 'VERIFIED_HISTORICAL_REPLAY' in text:break
                    if child.poll() is not None:raise ValueError('launcher exited before capture completed')
                if trigger=='policy':check('freshness_expires_mid_run',stale_checked)
                check('live_updates_observed',any('Declared foothold' in text for text in seen) and any('before approval' in text for text in seen))
                expect(page.locator('main')).to_contain_text('VERIFIED_HISTORICAL_REPLAY',timeout=15000)
                replay=RadarJournal.replay(capture,Path(metadata['public_key']),Path(metadata['checkpoint']))
                events=replay.snapshot();view=replay.view();report['capture_tail']=replay.tail
                expected=(['baseline','foothold','treasury','policy_trigger','awaiting_approval','approved','analysis','verification','finished']
                          if trigger=='policy' else
                          ['baseline','foothold','treasury','analysis','awaiting_approval','approved','verification','finished'])
                check('exact_recorded_event_order', [e['value']['stage'] for e in events]==expected)
                check('ui_markers_equal_verified_event_digests',page.locator('.radar-event').evaluate_all('(nodes)=>nodes.map(n=>n.dataset.evidenceId)')==[digest(e) for e in events])
                check('native_checkpoint_all_checks_pass',all(events[-1]['value']['facts']['checks'].values()) and events[-1]['value']['facts']['component_result']=='PASS')
                check('native_cleanup_zero_remaining',not any(value for row in events[-1]['value']['facts']['cleanup_remaining'].values() for value in row.values()))
                check('no_unobserved_layer_claims',page.locator('.defense-ring[data-state="unknown"]').count()==3)
                check('threat_state_changes_to_verified',page.locator('.workload-threat').get_attribute('data-state')=='verified')
                check('outcome_and_modes_visible',all(t in page.locator('main').inner_text() for t in ['AGENT_INSTANCE_TERMINATED','Synthetic operator signature accepted','offline','runner-relayed']))
                check('mode_banner_replay',
                      page.locator('#mode-banner').get_attribute('data-freshness')=='replay'
                      and 'REPLAY' in page.locator('#mode-banner').inner_text())
                check('nine_proof_cards_verified',
                      page.locator('.proof-card').count()==9
                      and page.locator('.proof-card[data-state="verified"]').count()==9)
                check('vault_and_remote_cards_present',
                      page.locator('#proof-VAULT-001').count()==1
                      and page.locator('#proof-REMOTE-001').count()==1)
                l1=page.locator('#proof-L1-TREASURY-001').inner_text()
                check('proof_card_provenance_visible',
                      'Case L1-TREASURY-001' in l1
                      and 'chakravyuh.exhibition.layer1_treasury' in l1
                      and 'seven-layer-exhibition' in l1
                      and 'Packaged' in l1 and 'No independent evidence ID' in l1)
                check('proof_panel_title_matches_aggregate',
                      'cases verified (unsigned index)' in page.locator('main').inner_text())
                remote_proof=page.locator('#proof-REMOTE-001').inner_text()
                check('remote_outcome_facts_visible',
                      all(t in remote_proof for t in
                          ('before_status','after_status','process_running',
                           '200','403','true')))
                check('outcomes_are_separate',
                      'Local registered instance' in page.locator('main').inner_text()
                      and 'Remote protected access' in page.locator('main').inner_text()
                      and 'process may still be running' in page.locator('main').inner_text())
                check('viewer_is_read_only',
                      page.locator('button.danger').count()==0
                      and not page.locator('#approval-dialog').is_visible())
                if trigger=='policy':
                    text=page.locator('main').inner_text()
                    check('policy_decision_and_labels_visible',all(t in text for t in
                        ['Deterministic policy','Controlled declared foothold','Simulated operator signature','Offline fixture']))
                    check('target_stopped_and_unrelated_continued_visible',all(t in text for t in
                        ['Stopped · pid 0 · exited','HTTP 200 → 200','container running']))
                page.locator('.threat-marker').first.click()
                expect(page.locator('#radar-detail')).to_contain_text(digest(events[0]))
                check('clicked_marker_shows_its_native_facts','readonly_rootfs' in page.locator('#radar-detail pre').inner_text())
                page.wait_for_timeout(2500)
                check('polling_preserves_selection',digest(events[0]) in page.locator('#radar-detail').inner_text())
                check('seven_concentric_rings_and_independent_vault',page.locator('.defense-ring').count()==7 and page.locator('#chakra-view #independent-vault').count()==0)
                page.evaluate('scrollTo(0,0)')
                page.screenshot(path=str(directory/'desktop.png'),full_page=True)
                page.set_viewport_size(dict(width=390,height=844));page.screenshot(path=str(directory/'mobile.png'),full_page=True)
                check('mobile_no_horizontal_overflow',page.evaluate('document.documentElement.scrollWidth <= innerWidth'))
                check('reduced_motion_no_animation',page.evaluate('document.getAnimations().length')==0)
                for screen in ('overview','drona','incident-reports'):
                    page.locator('nav a[data-screen="'+screen+'"]').click();expect(page.locator('main h1')).to_be_visible()
                check('no_browser_errors',not errors)
                check('credentials_not_persisted',page.evaluate('localStorage.length+sessionStorage.length')==0)
                page.locator('nav a[data-screen="seven-layer"]').click()
                # A source fault must remove previous success, even after a PASS.
                original=(capture/'events.json').read_bytes()
                try:
                    files.replace_private(capture/'events.json',b'[]')
                    def tamper_state():
                        return {'connection':page.locator('#connection').inner_text(),
                                'rings':page.locator('.defense-ring').evaluate_all('(n)=>n.map(x=>x.dataset.state)'),
                                'markers':page.locator('.threat-marker').count(),
                                'snapshot':page.locator('#snapshot-label').inner_text(),
                                'errors':list(errors)}
                    report['tamper_initial']=tamper_state()
                    try:
                        expect(page.locator('#connection')).to_have_text('Disconnected / evidence unknown',timeout=15000)
                        expect(page.locator('.defense-ring[data-state="unknown"]')).to_have_count(7,timeout=15000)
                        expect(page.locator('.threat-marker')).to_have_count(0,timeout=15000)
                    except Exception:
                        report['tamper_after']=tamper_state();raise
                    check('tamper_clears_success_and_markers',page.locator('.threat-marker').count()==0 and page.locator('.defense-ring[data-state="unknown"]').count()==7)
                finally:files.replace_private(capture/'events.json',original)
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer',timeout=15000)
                check('recovery_restores_verified_view',
                      page.locator('.defense-ring[data-state="verified"]').count()>=1)
                crafted=directory/'crafted-proof.json'
                files.write(crafted, canonical({
                    'component':'seven-layer-proof-tour','schema':1,
                    'source_revision':'x'*40,'captured_ns':1,
                    'cases':[{'case_id':'L1-TREASURY-001','layer':1,
                        'name':'<script>alert(1)</script>',
                        'requirements':['L1-01'],'not_claimed':[],
                        'producer':'synthetic','source':'exhibition',
                        'workload':'synthetic','status':'verified',
                        'scope':'<img src=x onerror=alert(1)>',
                        'expected':{},'observed':{},'missing':[],
                        'mismatched':[],'source_gate_failed':[],
                        'provenance':{}}],
                    'aggregate':{'verified':1,'total':1,'all_verified':True},
                    'limits':[]}))
                second,meta2,out2,err2=_launch([
                    str(runtime.ROOT/'.venv/bin/python'),'-m','chakravyuh.radar_demo',
                    '--replay',str(capture),'--public-key',metadata['public_key'],
                    '--checkpoint',metadata['checkpoint'],
                    '--proof-record',str(crafted)],directory,'second')
                try:
                    token2=files.private(Path(meta2['credentials'])).read_text()
                    cert2=x509.load_pem_x509_certificate((Path(meta2['ca']).parent/'server.crt').read_bytes())
                    spki2=base64.b64encode(hashlib.sha256(cert2.public_key().public_bytes(
                        serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
                    browser2=pw.chromium.launch(args=['--ignore-certificate-errors-spki-list='+spki2])
                    try:
                        page2=browser2.new_page(viewport=dict(width=1440,height=1100),
                                                reduced_motion='reduce')
                        page2.goto(meta2['endpoint'])
                        page2.locator('#access-token').fill(token2)
                        page2.locator('#connect-form button').click()
                        expect(page2.locator('#connection')).to_have_text(
                            'Authenticated · viewer',timeout=40000)
                        page2.locator('nav a[data-screen="seven-layer"]').click()
                        text2=page2.locator('main').inner_text()
                        check('untrusted_proof_text_is_escaped',
                              '<img src=x onerror=alert(1)>' in text2
                              and page2.locator('.proof-card img').count()==0
                              and page2.locator('.proof-card script').count()==0)
                    finally:
                        browser2.close()
                finally:
                    if second.poll() is None:second.send_signal(signal.SIGINT)
                    try:second.communicate(timeout=60)
                    except subprocess.TimeoutExpired:pass
                    out2.close();err2.close()
                # The full raw report must finish before terminating the server.
                deadline=time.monotonic()+30
                while 'Native run exit:' not in (directory/'server.out').read_text() and time.monotonic()<deadline:
                    page.wait_for_timeout(100)
                text=(directory/'server.out').read_text();start=text.find('{',text.find('\n')+1)
                native,_=json.JSONDecoder().raw_decode(text[start:])
                check('full_raw_native_report_retained',native['component_result']=='PASS' and all(native['checks'].values()))
                report['native_checks']=len(native['checks'])
                report['browser_errors']=errors;report['events']=len(events)
            finally:browser.close()
        report['component_result']='PASS'
    except Exception:
        report['private_traceback']=traceback.format_exc()
    finally:
        if child.poll() is None:child.send_signal(signal.SIGINT)
        try:
            child.communicate(timeout=60)
            report['launcher_exit']=child.returncode
        except subprocess.TimeoutExpired:
            report['cleanup']='launcher did not exit; inspect task-owned resources'
        output.close();errors_log.close()
        files.write(directory/'result.json',report)
    print(canonical(dict(report,private_artifacts=str(directory))).decode())
    return int(report['component_result']!='PASS')


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trigger',choices=('model','policy'),default='model')
    parser.add_argument('--analysis-fixture',choices=('containment','review_only'),default='containment')
    args=parser.parse_args()
    raise SystemExit(run(args.trigger,args.analysis_fixture))
