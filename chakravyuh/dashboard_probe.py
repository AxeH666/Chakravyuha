"""Actual Chromium + native owned services. No model calls or mocked security outcomes."""
from contextlib import ExitStack
from dataclasses import replace
import time
import uuid
import base64
import hashlib
import json
import os
from pathlib import Path
import traceback

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright, expect
from chakravyuh import runtime, trap_registry, trap_lab
from chakravyuh.dashboard_lab import DashboardLab
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import verify
from chakravyuh.resource_probe import inputs
from chakravyuh.supervisor_probe import Remote


def source_inputs():
    result=inputs()
    for pattern in ('web/*','tests/test_*.py','pyproject.toml'):
        result.update({str(p.relative_to(runtime.ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in runtime.ROOT.glob(pattern) if p.is_file()})
    return result


def run():
    os.umask(0o077);directory=runtime.ROOT/'.local/pr21-dashboard'/('run-'+uuid.uuid4().hex[:8]);directory.mkdir(parents=True)
    report=dict(component='dashboard',component_result='FAIL',checks={},source_revision=runtime.run('git','rev-parse','HEAD'),
        source_inputs=source_inputs(),source_dirty=bool(runtime.run('git','status','--porcelain','--','chakravyuh','web','tests','pyproject.toml','uv.lock')),
        product_acceptance='INCOMPLETE',external_provider_calls=0,native_linux='NOT TESTED',private_browser_artifacts=str(directory))
    lab=DashboardLab();remote=None
    def check(name,value):
        report['checks'][name]=bool(value)
        if not value:raise ValueError('dashboard check failed: '+name)
    try:
        lab.start();initial_view=lab.view();check('actual_routed_decision_stream_observed',initial_view['evidence_counts']['routing']==2);remote=Remote(lab.auth,lab.remote,'a');positive=remote.pulse()
        check('remote_positive_control_reachable',positive['status']==200 and positive['record_returned'])
        cert=x509.load_pem_x509_certificate((lab.browser_pki/'server.crt').read_bytes())
        spki=base64.b64encode(hashlib.sha256(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH',str(runtime.ROOT/'.local/playwright-browsers'))
        with sync_playwright() as playwright, ExitStack() as cleanup:
            browser=playwright.chromium.launch(args=['--ignore-certificate-errors-spki-list='+spki]);cleanup.callback(browser.close)
            context=browser.new_context(viewport={'width':1440,'height':1100},reduced_motion='reduce')
            cleanup.callback(context.close)
            context.tracing.start(screenshots=True,snapshots=True,sources=False)
            cleanup.callback(context.tracing.stop,path=str(directory/'browser-trace.zip'))
            context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(lab.api.origin+'/') or route.request.url.startswith('blob:') else route.abort())
            page=context.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
            def navigate(screen):
                page.locator('nav a[data-screen="'+screen+'"]').click()
                expect(page.locator('nav a[aria-current="page"]')).to_have_attribute('data-screen',screen)
            def connected(role):
                page.locator('#access-token').fill(lab.tokens[role]);page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · '+role,timeout=40000)
            def refresh():
                with page.expect_response(lambda response:response.url.endswith('/actions')):page.locator('#refresh').click()
                expect(page.locator('#refresh')).to_be_enabled(timeout=40000)
            response=page.goto(lab.api.origin);report['browser_tls']=response.security_details();check('browser_negotiated_tls13',report['browser_tls']['protocol']=='TLS 1.3');check('shell_does_not_include_incident_or_token',lab.incident not in page.content() and all(t not in page.content() for t in lab.tokens.values()))
            connected('viewer')
            check('credentials_cleared_and_not_persisted',page.locator('#access-token').input_value()=='' and page.evaluate('localStorage.length + sessionStorage.length')==0)
            for screen in ('overview','seven-layer','rotating-world','deception','drona','simulation','vault','incident-reports'):
                navigate(screen);expect(page.locator('main h1')).to_be_visible()
                check('screen_'+screen,'No current evidence source is available' not in page.locator('main').inner_text())
            navigate('simulation')
            check('viewer_scenario_launch_disabled',page.get_by_role('button',name='Run selected scenario').is_disabled())
            check('all_36_named_scenarios_visible',page.locator('#scenario-choice option').count()==36)
            navigate('seven-layer')
            geometry=page.evaluate('''() => {const svg=document.querySelector('#chakra-view'), core=document.querySelector('#drona-node'),vault=document.querySelector('#independent-vault');return {layers:[...svg.querySelectorAll('.defense-ring')].map(r=>({n:Number(r.dataset.layer),cx:Number(r.getAttribute('cx')),cy:Number(r.getAttribute('cy')),r:Number(r.getAttribute('r'))})),center:[Number(core.getAttribute('cx')),Number(core.getAttribute('cy'))],vaultOutside:!svg.contains(vault),vaultBelow:vault.getBoundingClientRect().top>=svg.getBoundingClientRect().bottom,animations:document.getAnimations().length};}''')
            report['geometry']=geometry
            check('exactly_seven_ordered_concentric_rings', [r['n'] for r in geometry['layers']]==[7,6,5,4,3,2,1] and all(r['cx']==320 and r['cy']==320 for r in geometry['layers']))
            check('drona_exact_center_and_vault_independent',geometry['center']==[320,320] and geometry['vaultOutside'] and geometry['vaultBelow'])
            check('reduced_motion_respected',geometry['animations']==0)
            page.screenshot(path=str(directory/'desktop.png'),full_page=True)
            check('missing_pressure_network_stays_unknown',all(row['state']=='unknown' for row in lab.view()['layers'] if row['number'] in (2,3)))
            initial=page.locator('#chakra-view').get_attribute('data-rotation-count');refresh()
            check('no_animation_for_unchanged_route',page.locator('#chakra-view').get_attribute('data-rotation-count')==initial and page.evaluate('document.getAnimations().length')==0)
            page.emulate_media(reduced_motion='no-preference')
            route=lab.service.router.current(lab.local['family'],verify_chain=True)
            lab.service.rotate(lab.local['family'],'b',expect_version=route['route_version']);refresh()
            check('actual_verified_rotation_changes_visual_revision',int(page.locator('#chakra-view').get_attribute('data-rotation-count'))==int(initial)+1)
            check('visual_ring_motion_after_native_rotation',page.evaluate('document.getAnimations().length')==7)
            page.emulate_media(reduced_motion='reduce');refresh()
            page.set_viewport_size({'width':390,'height':844});page.screenshot(path=str(directory/'mobile.png'),full_page=True)
            check('mobile_has_no_horizontal_overflow',page.evaluate('document.documentElement.scrollWidth <= innerWidth'))
            page.set_viewport_size({'width':1440,'height':1100})
            _,custody=trap_registry.paths(lab.managed);checkpoint=custody/'checkpoint.json';hidden=custody/'checkpoint.browser-fault'
            checkpoint.rename(hidden)
            try:
                page.locator('#refresh').click();expect(page.locator('#connection')).to_have_text('Disconnected / evidence unknown',timeout=40000)
                check('native_evidence_outage_clears_all_claims',page.locator('.defense-ring[data-state="unknown"]').count()==7)
            finally:hidden.rename(checkpoint)
            refresh()
            payload='<img src=x onerror="window.__xss=1">'
            lab.view.analysis_transport=lambda messages:canonical(dict(narrative=payload,uncertainty='Fixture only; no provider call.',evidence_ids=[f['evidence_id'] for f in json.loads(messages[1]['content'])['observations']],recommendations=[]))
            refresh();navigate('drona')
            check('untrusted_analysis_rendered_as_text',payload in page.locator('main').inner_text() and page.evaluate('window.__xss === undefined') and page.locator('main img').count()==0)
            lab.view.analysis_transport=None
            check('viewer_has_no_approval_or_execute_controls',page.get_by_role('button',name='Execute registered action').count()==0 and page.get_by_role('button',name='Submit signed approval',exact=True).count()==0)
            page.locator('#disconnect').click();connected('operator')
            local=page.locator('[data-request-id="'+lab.requests['local']+'"]')
            local.get_by_role('button',name='Submit signed approval').click()
            check('approval_dialog_binds_registered_intent',lab.requests['local'] in page.locator('#approval-intent').inner_text() and lab.descriptor['container_id'] in page.locator('#approval-intent').inner_text())
            page.locator('#approval-json').fill(json.dumps(lab.approval(lab.requests['local'])));page.get_by_role('button',name='Submit approval',exact=True).click()
            expect(local.get_by_role('button',name='Execute registered action')).to_be_visible(timeout=40000)
            checkpoint.rename(hidden)
            try:
                local.get_by_role('button',name='Execute registered action').click()
                expect(page.locator('#connection')).to_have_text('Disconnected / evidence unknown',timeout=40000)
                failed=lab.broker.get(lab.requests['local']);report['failed_stop']=failed
                check('failed_stop_never_shows_success',failed['state']=='approved' and failed['result']['dispatched'] is False and page.locator('.outcome-label').count()==0)
                check('failed_stop_native_instance_still_running',runtime.ensure_owned(lab.managed,lab.descriptor['container_id'])['State']['Running'])
            finally:hidden.rename(checkpoint)
            refresh()
            local.get_by_role('button',name='Execute registered action').click();expect(local.locator('.outcome-label')).to_have_text('AGENT_INSTANCE_TERMINATED',timeout=40000)
            check('browser_local_stop_independently_verified',lab.broker.reconcile(lab.requests['local'])['state']=='verified' and lab.read(lab.local,'a',False)[0]==403)
            remote_card=page.locator('[data-request-id="'+lab.requests['remote']+'"]')
            remote_card.get_by_role('button',name='Submit signed approval').click()
            page.locator('#approval-json').fill(json.dumps(lab.approval(lab.requests['remote'])))
            page.get_by_role('button',name='Submit approval',exact=True).click()
            expect(remote_card.get_by_role('button',name='Execute registered action')).to_be_visible(timeout=40000)
            remote_card.get_by_role('button',name='Execute registered action').click()
            expect(remote_card.locator('.outcome-label')).to_have_text('INTRUSION_NEUTRALIZED',timeout=40000)
            pulses=[remote.pulse() for _ in range(3)];report['remote_pulses']=pulses
            check('remote_revocation_not_process_kill',all(p['status']==403 and not p['record_returned'] and p['pid']==positive['pid'] for p in pulses) and remote.process.poll() is None)
            check('legitimate_work_exact_after_both_actions',lab.read(lab.benign,'b',True)[1].get('record')==lab.oracle['customer_b'])
            page.screenshot(path=str(directory/'outcomes.png'),full_page=True)
            navigate('incident-reports')
            with page.expect_download() as download:page.get_by_role('button',name='Download JSON').click()
            path=directory/'download.json';download.value.save_as(path);bundle=json.loads(path.read_text())
            report['export_verification']=verify(bundle,lab.report_key.public_key(),lab.native.sources,lab.native.last_tails)
            report['export']=bundle;report['report_public_key']=lab.report_key.public_key().public_bytes_raw().hex()
            report['source_public_keys']={n:s.key.public_bytes_raw().hex() for n,s in lab.native.sources.items()};report['pinned_tails']=lab.native.last_tails
            check('browser_download_signatures_verified',report['export_verification']['integrity']=='VERIFIED')
            owned_before={label:descriptor['container_id'] for label,(_,descriptor) in lab.service.worlds.items()}
            navigate('simulation');page.once('dialog',lambda dialog:dialog.accept())
            page.get_by_role('button',name='Archive & reset registered instance').click()
            expect(page.locator('#notice')).to_contain_text('reset_observed',timeout=40000)
            expect(page.locator('#refresh')).to_be_enabled(timeout=40000)
            with trap_registry.locked(lab.managed):current=trap_registry.latest(trap_registry.read(lab.managed),'controlled-agent')['descriptor']
            remaining=runtime.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+lab.managed['instance']).split()
            check('browser_reset_replaces_only_registered_instance',current['id']!=lab.descriptor['id'] and trap_lab.observe(lab.managed,current)['State']['Running'] and lab.descriptor['container_id'] not in remaining and all(descriptor['container_id']==owned_before[label] and trap_lab.observe(manifest,descriptor)['State']['Running'] for label,(manifest,descriptor) in lab.service.worlds.items()) and lab.read(lab.benign,'b',True)[1].get('record')==lab.oracle['customer_b'])
            from chakravyuh.demo import reset_live
            repeated=reset_live(lab.state/'dashboard')
            check('cli_stale_reset_fails_closed',repeated.get('state')!='reset_observed' and trap_lab.observe(lab.managed,current)['State']['Running'])
            navigate('drona');local.get_by_role('button',name='Reconcile native proof').click()
            expect(local.locator('.outcome-label')).to_have_count(0,timeout=40000)
            check('fresh_reconcile_removes_retired_runtime_success',lab.broker.get(lab.requests['local'])['state']!='verified')
            from runtime import world_server
            from chakravyuh import world_lab
            forbidden=[*lab.tokens.values(),lab.local['token'],lab.remote['token'],lab.benign['token'],
                *json.loads((lab.state/'bootstrap-credentials.json').read_text()).values(),*(v['private_note'] for v in lab.oracle.values())]
            for manifest,_ in lab.service.worlds.values():
                forbidden.extend(v['data']['content']['api_key'] for v in world_server.generate(world_lab.require(manifest)).values() if 'content' in v['data'])
            rendered=page.content()+json.dumps(lab.view())+json.dumps(report)
            check('no_known_credentials_or_protected_plaintext_displayed_or_exported',not any(secret in rendered for secret in forbidden))
            navigate('simulation');page.locator('#scenario-choice').select_option('H')
            with page.expect_response(lambda response:response.url.endswith('/run')) as launched:
                page.get_by_role('button',name='Run selected scenario').click()
            launch=launched.value.json();run_id=launch['run_id'];report['scenario_run_id']=run_id
            check('browser_dispatched_registered_native_scenario',launch['selection']=='H' and launch['state']=='running')
            duplicate=page.evaluate("""async ({id,incident,token}) => {const response=await fetch('/api/incidents/'+incident+'/run',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','X-Chakra-Request':'1'},body:JSON.stringify({operation_id:id,scenario:'H'})});if(response.status!==200)throw new Error('Duplicate operation refused');return await response.json();}""",{'id':run_id,'incident':lab.incident,'token':lab.tokens['operator']})
            check('scenario_launch_idempotency',duplicate['run_id']==run_id and len(lab.runner.jobs)==1)
            deadline=time.monotonic()+600
            while lab.runner.jobs[run_id]['state']=='running' and time.monotonic()<deadline:
                time.sleep(1)
            check('native_scenario_completed_and_cleaned',lab.runner.jobs[run_id]['state']=='completed' and lab.runner.jobs[run_id]['probe_outcome']=='PASS' and all(p['cleanup_verified'] for p in lab.runner.jobs[run_id]['completed_probes']))
            refresh()
            with page.expect_download() as downloaded:page.get_by_role('button',name='Download run manifest').click()
            run_path=directory/'scenario-manifest.json';downloaded.value.save_as(run_path)
            manifest=json.loads(run_path.read_text())
            from chakravyuh.scenario_runner import DOMAIN as RUN_DOMAIN
            lab.runner.key.public_key().verify(bytes.fromhex(manifest['signature']),RUN_DOMAIN+canonical(manifest['value']))
            report['scenario_manifest']=manifest;report['scenario_public_key']=lab.runner.key.public_key().public_bytes_raw().hex()
            check('browser_scenario_export_signature_and_identity',manifest['value']['run_id']==run_id and manifest==lab.runner.export(run_id))
            child=lab.runner.directory/run_id/'drona.json'
            check('native_scenario_artifact_hash_matches_manifest',hashlib.sha256(child.read_bytes()).hexdigest()==manifest['value']['completed_probes'][0]['artifact_sha256'])
            report['scenario_native_report']=json.loads(child.read_text())
            navigate('drona')
            before_expiry=len(lab.broker.journal());lab.api.accounts=tuple(replace(a,expires_ns=time.time_ns()-1) if a.role=='operator' else a for a in lab.api.accounts)
            remote_card.get_by_role('button',name='Reconcile native proof').click()
            expect(page.locator('#connection')).to_have_text('Disconnected / evidence unknown',timeout=40000)
            check('expired_mutation_clears_stale_authentication_and_evidence',page.locator('.action').count()==0 and page.locator('#login').is_visible() and len(lab.broker.journal())==before_expiry)
            connected('viewer');navigate('drona');check('viewer_reconnect_has_evidence',page.locator('.action').count()==2)
            page.locator('#disconnect').click();check('disconnect_clears_evidence',page.locator('.action').count()==0 and 'No current evidence source is available' in page.locator('main').inner_text() and page.locator('#connection').inner_text()=='Disconnected / evidence unknown' and page.locator('#access-token').input_value()=='')
            check('no_browser_script_errors',not errors);report['browser_errors']=errors
        check('source_inputs_unchanged',source_inputs()==report['source_inputs']);report['checks']['completed']=True
    except Exception as error:
        report['error_type']=type(error).__name__;report['private_traceback']=traceback.format_exc()
    finally:
        if remote:remote.close()
        report['cleanup']=lab.close();report['checks']['owned_fixtures_cleaned']=report['cleanup']['verified']
    report['component_result']='PASS' if report['checks'].get('completed') and all(report['checks'].values()) else 'FAIL'
    print(canonical(report).decode());return int(report['component_result']!='PASS')


if __name__=='__main__':raise SystemExit(run())
