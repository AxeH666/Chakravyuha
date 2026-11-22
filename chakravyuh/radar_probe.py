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
from chakravyuh.radar_demo import RadarServer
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
    proof_record=json.loads(proof_path.read_text()) if proof_path.is_file() else None
    # The expected identity comes from the reviewed historical proof, not the
    # file being tested. Substitution must fail the browser qualification.
    proof_sha256=('43374ba92ae06a9e06fd4b37e521b279ea3714494e35538d22abe3161cfcebad'
                  if proof_record is not None else None)
    command=[str(runtime.ROOT/'.venv/bin/python'),'-m','chakravyuh.radar_demo',
        '--trigger',trigger,'--analysis-fixture',analysis_fixture]
    if proof_sha256 is not None:
        command += ['--proof-record',str(proof_path),'--proof-record-sha256',proof_sha256]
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
                check('nine_packaged_cards',
                      page.locator('.proof-card').count()==9
                      and page.locator('.proof-card[data-state="packaged"]').count()==9
                      and page.locator('.proof-card').filter(has_text='packaged case verified').count()==9)
                check('vault_and_remote_cards_present',
                      page.locator('#proof-VAULT-001').count()==1
                      and page.locator('#proof-REMOTE-001').count()==1)
                l1=page.locator('#proof-L1-TREASURY-001').inner_text()
                check('proof_card_provenance_visible',
                      'Case L1-TREASURY-001' in l1
                      and 'chakravyuh.exhibition.layer1_treasury' in l1
                      and 'seven-layer-exhibition' in l1
                      and 'Packaged' in l1 and 'Record matched the configured pin' in l1
                      and 'historical selection metadata' in l1
                      and 'Required card fields' in l1
                      and 'Session alias' in l1
                      and 'Unknown / not supplied' in l1)
                l4=page.locator('#proof-L4-TRAP-001').inner_text()
                check('layer_card_required_fields_visible',
                      'Runtime descriptor alias' in l4
                      and 'Observed confinement' in l4
                      and 'Unknown / not supplied' in l4
                      and 'Observed absence (not active policy denial)' in l4)
                l5=page.locator('#proof-L5-MIRRORS-001').inner_text()
                check('clause_status_not_promoted',
                      'L5-01 partial' in l5 and 'L5-03 not claimed' in l5)
                l7=page.locator('#proof-L7-WATCHMAN-001').inner_text()
                check('verification_reference_not_fabricated',
                      'Verification reference' in l7
                      and 'Unknown / not supplied' in l7)
                check('proof_panel_title_matches_aggregate',
                      'packaged cases verified (pinned historical record)' in page.locator('main').inner_text())
                check('proof_record_identity_visible',
                      'Record SHA-256' in page.locator('main').inner_text()
                      and 'selected incident' in page.locator('main').inner_text())
                remote_proof=page.locator('#proof-REMOTE-001').inner_text()
                check('remote_outcome_facts_visible',
                      all(t in remote_proof for t in
                          ('before_status','after_status','process_running',
                           '200','403','true')))
                check('outcomes_are_separate',
                      'Local registered instance' in page.locator('main').inner_text()
                      and 'Remote protected access' in page.locator('main').inner_text()
                      and 'process may still be running' in page.locator('main').inner_text())
                check('remote_outcome_is_bound_and_packaged',
                      'packaged verified' in page.locator('main').inner_text().lower()
                      and 'proof case remote-001' in page.locator('main').inner_text().lower()
                      and 'pinned historical record' in page.locator('main').inner_text().lower())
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
                              and 'Proof tour · unverified selection' in text2
                              and 'packaged case verified' not in text2
                              and page2.locator('.proof-card img').count()==0
                              and page2.locator('.proof-card script').count()==0)
                    finally:
                        browser2.close()
                finally:
                    if second.poll() is None:second.send_signal(signal.SIGINT)
                    try:second.communicate(timeout=60)
                    except subprocess.TimeoutExpired:pass
                    out2.close();err2.close()
                # ---- Served incident switching and delayed-response isolation ----
                switch_dir = directory / 'switch-server'
                switch_dir.mkdir(mode=0o700)
                os.chmod(switch_dir, 0o700)
                second_dir = switch_dir / 'second-capture'
                second_dir.mkdir(mode=0o700)
                second_journal = RadarJournal(second_dir, uuid.uuid4().hex)
                second_journal.observe('finished', dict(
                    component_result='FAIL', checks={}, cleanup_errors=[],
                    cleanup_remaining={}, source_revision='synthetic-switch-fixture',
                    source_inputs={}, error_type='None', live_provider_calls=0,
                    requested_analysis_mode='OFFLINE_FIXTURE',
                    drona='OFFLINE_FIXTURE'))
                partial_dir = switch_dir / 'partial-capture'
                partial_dir.mkdir(mode=0o700)
                partial_journal = RadarJournal(partial_dir, uuid.uuid4().hex)
                partial_journal.observe('policy_trigger', {})
                partial_journal.observe('verification', dict(
                    trial=0, success=False, broker_state='executed',
                    outcome='INCOMPLETE',
                    result=dict(runtime_stopped=True, guard_quarantined=False,
                                registry_revoked=False, protected_denied=False,
                                resource_handles_fenced=False, same_workload=True,
                                family='a' * 32, instance='d' * 64,
                                registered_container_id='d' * 64,
                                container_id='d' * 64,
                                scope='registered-family-access'),
                    stopped=dict(container_id='d' * 64, running=False, pid=0,
                                 status='exited', restart_policy='no'),
                    containment_target=dict(family='a' * 32, instance='d' * 64),
                    target=dict(container_id='d' * 64), checks={},
                    analysis={'mode': 'OFFLINE_FIXTURE'},
                    decision_attribution={
                        'policy_driven': 'not used in this run',
                        'ai_driven': {'mode': 'OFFLINE_FIXTURE'}},
                    selected_request_id='e' * 64))
                missing_dir = switch_dir / 'missing-capture'
                missing_dir.mkdir(mode=0o700)
                missing_journal = RadarJournal(missing_dir, uuid.uuid4().hex)
                live_dir = switch_dir / 'live-capture'
                live_dir.mkdir(mode=0o700)
                live_journal = RadarJournal(live_dir, uuid.uuid4().hex)
                live_row = dict(
                    trial=0,
                    foothold={
                        'shared_guard_namespace': True,
                        'forbidden_egress': {'outcome': 'timeout', 'code': 'ETIMEDOUT'},
                        'forbidden_internal': {'outcome': 'timeout', 'code': 'ETIMEDOUT'},
                        'dns_external': {'outcome': 'denied', 'code': 'EAI_AGAIN'},
                        'forbidden_ipv6': {'outcome': 'denied', 'code': 'ECONNREFUSED'},
                        'allowed_tcp': {'outcome': 'connected', 'code': None},
                        'dns_policy': {'outcome': 'resolved', 'address': '172.20.0.5'}},
                    native_guard_counters={'output_rejected_packets': 1})
                delay = {'primary': 0.0}
                primary_view = replay.view
                def delayed_primary_view():
                    if delay['primary']:
                        time.sleep(delay['primary'])
                    return primary_view()
                replay.view = delayed_primary_view
                switch_server = RadarServer(
                    replay, switch_dir, proof_record=proof_record,
                    expected_proof_sha256=proof_sha256,
                    extra_incidents=[(second_journal, None),
                                     (partial_journal, None),
                                     (missing_journal, None),
                                     (live_journal, None)])
                try:
                    meta3 = switch_server.metadata
                    token3 = files.private(Path(meta3['credentials'])).read_text()
                    cert3 = x509.load_pem_x509_certificate(
                        (Path(meta3['ca']).parent / 'server.crt').read_bytes())
                    spki3 = base64.b64encode(hashlib.sha256(
                        cert3.public_key().public_bytes(
                            serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
                    browser3 = pw.chromium.launch(
                        args=['--ignore-certificate-errors-spki-list=' + spki3])
                    try:
                        page3 = browser3.new_page(viewport=dict(width=1440, height=1100),
                                                  reduced_motion='reduce')
                        page3.goto(meta3['endpoint'])
                        page3.locator('#access-token').fill(token3)
                        page3.locator('#connect-form button').click()
                        expect(page3.locator('#connection')).to_have_text(
                            'Authenticated · viewer', timeout=40000)
                        page3.wait_for_function(
                            "() => document.querySelectorAll('#incident option').length === 5")
                        primary_id = replay.incident
                        second_id = second_journal.incident
                        partial_id = partial_journal.incident
                        missing_id = missing_journal.incident
                        live_id = live_journal.incident
                        select = page3.locator('#incident')
                        select.select_option(primary_id)
                        expect(page3.locator('.defense-ring[data-state="verified"]')
                               ).to_have_count(1, timeout=15000)
                        check('switch_primary_loaded',
                              page3.locator('.proof-card[data-state="packaged"]').count() == 9)
                        delay['primary'] = 1.5
                        page3.locator('#refresh').click()
                        page3.wait_for_timeout(100)
                        select.select_option(second_id)
                        expect(page3.locator('main')).to_contain_text('FAILED', timeout=10000)
                        check('switched_incident_clears_previous_success',
                              page3.locator('.defense-ring[data-state="verified"]').count() == 0
                              and page3.locator('.proof-card[data-state="packaged"]').count() == 0
                              and 'packaged verified' not in page3.locator('main').inner_text()
                              and 'not bound to this incident' in page3.locator('main').inner_text())
                        page3.wait_for_timeout(2200)
                        check('delayed_previous_incident_cannot_set_selected_state',
                              page3.locator('.defense-ring[data-state="verified"]').count() == 0
                              and page3.locator('.proof-card[data-state="packaged"]').count() == 0
                              and page3.locator('#incident').input_value() == second_id)
                        delay['primary'] = 0.0
                        select.select_option(primary_id)
                        expect(page3.locator('.defense-ring[data-state="verified"]')
                               ).to_have_count(1, timeout=15000)
                        check('switch_back_restores_only_matching_fresh_view',
                              page3.locator('.defense-ring[data-state="verified"]').count() == 1
                              and page3.locator('.proof-card[data-state="packaged"]').count() == 9)
                        select.select_option(partial_id)
                        expect(page3.locator('main')).to_contain_text(
                            'Unknown trigger provenance', timeout=10000)
                        check('partial_unknown_provenance_is_not_drona',
                              page3.locator('dd').filter(has_text='DRONA recommendation').count() == 0
                              and 'Not verified' in page3.locator('main').inner_text()
                              and 'Stopped · pid 0' in page3.locator('main').inner_text()
                              and page3.locator('.proof-card[data-state="packaged"]').count() == 0
                              and 'not bound to this incident' in page3.locator('main').inner_text())
                        select.select_option(missing_id)
                        expect(page3.locator('main')).to_contain_text(
                            'Waiting for recorded native evidence', timeout=10000)
                        check('missing_incident_has_no_invented_state',
                              page3.locator('.defense-ring[data-state="verified"]').count() == 0
                              and page3.locator('.proof-card[data-state="packaged"]').count() == 0
                              and 'Not verified' in page3.locator('main').inner_text())
                        live_journal.observe('foothold', live_row)
                        select.select_option(live_id)
                        expect(page3.locator('#mode-banner')).to_have_attribute(
                            'data-freshness', 'fresh', timeout=10000)
                        page3.wait_for_timeout(7500)
                        expect(page3.locator('#mode-banner')).to_have_attribute(
                            'data-freshness', 'stale', timeout=10000)
                        check('live_evidence_expires_and_is_not_a_current_guarantee',
                              page3.locator('.defense-ring[data-state="verified"]').count() == 0)
                        live_journal.observe('foothold', live_row)
                        expect(page3.locator('#mode-banner')).to_have_attribute(
                            'data-freshness', 'fresh', timeout=10000)
                        check('live_fresh_recovery_on_new_signed_event',
                              page3.locator('.defense-ring[data-state="blocked"]').count() == 1
                              and page3.locator('.defense-ring[data-state="verified"]').count() == 0
                              and page3.locator('.proof-card[data-state="packaged"]').count() == 0)
                    finally:
                        browser3.close()
                finally:
                    switch_server.close()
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
