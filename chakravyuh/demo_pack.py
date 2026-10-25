"""Bounded, signed demonstration packs. Integrity is not product acceptance."""
import hashlib
import html
import json
from pathlib import Path
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.evidence import canonical

DOMAIN=b'CHAKRAVYUH-DEMO-PACK-v1\0'
BASE_FILES={'walkthrough.json','pqc.json','scorecard.json','RUNBOOK.md','index.html','collection.json'}
PQC_REQUIRED={'valid_signature','changed_message_rejected','changed_signature_rejected','wrong_signing_key_rejected',
 'kem_shared_key_confirmed','corrupted_ciphertext_not_authenticated','wrong_recipient_not_authenticated',
 'signature_positive_after_negatives','kem_positive_after_negatives','signer_native_isolation','recipient_native_isolation','owned_cleanup'}
OPTIONAL_FILES={'incident.json','trust.json','desktop.png','outcomes.png'}
REQUIRED_CHECKS={'completed','owned_fixtures_cleaned','source_inputs_unchanged','exactly_seven_ordered_concentric_rings',
 'drona_exact_center_and_vault_independent','missing_pressure_network_stays_unknown','native_evidence_outage_clears_all_claims',
 'failed_stop_never_shows_success','failed_stop_native_instance_still_running','browser_local_stop_independently_verified',
 'remote_revocation_not_process_kill','legitimate_work_exact_after_both_actions','browser_download_signatures_verified',
 'browser_reset_replaces_only_registered_instance','native_scenario_completed_and_cleaned','disconnect_clears_evidence',
 'no_known_credentials_or_protected_plaintext_displayed_or_exported',
 *('screen_'+s for s in ('overview','seven-layer','rotating-world','deception','drona','simulation','vault','incident-reports'))}


def require(value,message):
    if not value:raise ValueError(message)


def identity(value):
    require(isinstance(value,str) and re.fullmatch('[a-f0-9]{32}',value),'invalid run identity')
    return value


def sha(raw):return hashlib.sha256(raw).hexdigest()


def native_receipts(report,trust):
    from chakravyuh import evidence, incident_report, operator_api, router_lab, treasury, world_lab, trap_registry, response_broker
    domains={'collector':evidence.DOMAIN,'broker':response_broker.DOMAIN,'runtime':trap_registry.DOMAIN,
             'exposure':incident_report.OBSERVATION_DOMAIN,'operator':operator_api.AUDIT_DOMAIN,
             'routing':router_lab.DOMAIN,'treasury':treasury.EVENT_DOMAIN,'world_a':world_lab.DOMAIN,'world_b':world_lab.DOMAIN}
    require(set(trust)=={'report_public_key','source_public_keys','pinned_tails'},'trust schema')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust['report_public_key'])).verify(bytes.fromhex(report['signature']),incident_report.DOMAIN+canonical(report['value']))
    artifacts=report['value']['artifacts']
    require(set(artifacts)==set(domains)==set(trust['source_public_keys'])==set(trust['pinned_tails']),'source set')
    for name,artifact in artifacts.items():
        require(artifact['tail']==trust['pinned_tails'][name],'source tail mismatch')
        incident_report.verify_stream(artifact['entries'],Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust['source_public_keys'][name])),domains[name],artifact['tail'])
    require(report['value']['product_acceptance']=='INCOMPLETE','incident acceptance scope')
    return {'source_streams':len(artifacts),'signed_records':sum(len(a['entries']) for a in artifacts.values()),
            'scope':'Snapshot report/producer signatures and chain tails; runtime truth was observed by the native probe, not re-executed by this verifier. Local owner custody.'}


def walkthrough(report):
    checks=report.get('checks',{})
    require(isinstance(checks,dict) and all(isinstance(k,str) and type(v) is bool for k,v in checks.items()),'invalid native checks')
    passed=report.get('component_result')=='PASS' and REQUIRED_CHECKS<=set(checks) and all(checks.values())
    return dict(result='PASS' if passed else 'FAIL_OR_UNKNOWN',checks=checks,source_revision=report.get('source_revision'),
        source_inputs=report.get('source_inputs',{}),source_dirty=report.get('source_dirty'),cleanup=report.get('cleanup'),
        native_report_sha256=sha(canonical(report)),error_type=report.get('error_type'),
        external_provider_calls=report.get('external_provider_calls'),product_acceptance='INCOMPLETE',
        observation='Fresh scripted Chromium/native walkthrough; assertions include owner observations. Not a full scenario or acceptance cohort.')


def render(walk,score,pqc):
    rows=''.join('<tr><td>'+html.escape(g['id'])+'</td><td>'+html.escape(g['status'])+'</td></tr>' for g in score['gates'])
    checks=''.join('<li>'+html.escape(name)+': '+str(value)+'</li>' for name,value in walk['checks'].items())
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><title>CHAKRAVYUH demonstration record</title>'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font:16px system-ui;max-width:1000px;margin:3rem auto;padding:1rem;line-height:1.5}img{max-width:100%}td{padding:.3rem 1rem}a{color:#145c9e}</style>'
        '<h1>CHAKRAVYUH demonstration record</h1><p>Full product acceptance: INCOMPLETE. Release ready: false.</p>'
        '<p>Fresh walkthrough: '+html.escape(walk['result'])+'. Fresh supported-endpoint PQC: '+html.escape(str(pqc.get('component_result','UNKNOWN')))+'.</p>'
        '<p>Live DRONA is NOT TESTED. Pressure/network dashboard sources and complete Vault telemetry remain UNKNOWN. Standard Linux and independent custody remain NOT TESTED.</p>'
        '<p><a href="RUNBOOK.md">Reproduction runbook</a> · <a href="manifest.json">Signed manifest</a> · <a href="walkthrough.json">Fresh checks</a> · <a href="scorecard.json">Historical scorecard</a> · <a href="pqc.json">PQC proof</a></p>'
        '<h2>Historical scorecard — separate cohorts</h2><table>'+rows+'</table><h2>Fresh walkthrough checks</h2><ul>'+checks+'</ul></html>').encode()


def publish(directory,run_id,native,pqc,score,*,key,runbook,collection,images=None):
    identity(run_id);directory=Path(directory);files.private(directory,directory=True)
    require(not (directory/'manifest.json').exists(),'pack already exists')
    walk=walkthrough(native)
    require(score.get('product_acceptance')=='INCOMPLETE' and score.get('release_ready') is False,'scorecard scope')
    artifacts={'walkthrough.json':canonical(walk),'pqc.json':canonical(pqc),'scorecard.json':canonical(score),'RUNBOOK.md':runbook,'index.html':render(walk,score,pqc),'collection.json':canonical(collection)}
    receipts=None
    if 'export' in native:
        trust={name:native[name] for name in ('report_public_key','source_public_keys','pinned_tails')}
        receipts=native_receipts(native['export'],trust)
        artifacts.update({'incident.json':canonical(native['export']),'trust.json':canonical(trust)})
    if walk['result']=='PASS':
        require(receipts is not None,'passing walkthrough lacks signed receipts')
        require(native.get('source_dirty') is False and pqc.get('source_dirty') is False and native.get('source_revision')==pqc.get('source_revision'),'fresh source mismatch')
    for name,raw in (images or {}).items():
        require(name in {'desktop.png','outcomes.png'} and walk['result']=='PASS' and len(raw)<=16*1024*1024 and raw.startswith(b'\x89PNG\r\n\x1a\n'),'invalid screenshot')
        artifacts[name]=raw
    if 'incident.json' in artifacts:
        artifacts['index.html']=artifacts['index.html'].replace(b'</html>',b'<p><a href="incident.json">Signed incident snapshot</a></p></html>')
    for name in ('desktop.png','outcomes.png'):
        if name in artifacts:artifacts['index.html']=artifacts['index.html'].replace(b'</html>',('<figure><img src="'+name+'" alt="Actual native walkthrough screenshot"><figcaption>'+name+'</figcaption></figure></html>').encode())
    pqc_pass=pqc.get('component_result')=='PASS' and PQC_REQUIRED<=set(pqc.get('checks',{})) and all(v is True for v in pqc['checks'].values())
    value=dict(schema='demo-pack-v1',run_id=run_id,source_revision=native.get('source_revision'),
        walkthrough_result=walk['result'],pqc_result='PASS' if pqc_pass else 'FAIL_OR_UNKNOWN',
        product_acceptance='INCOMPLETE',release_ready=False,receipt_verification=receipts,
        scorecard_scope='Historical reviewed cohorts, not re-run by this walkthrough; retained failures remain.',
        signing_key_sha256=sha(key.public_key().public_bytes_raw()),files={name:sha(raw) for name,raw in artifacts.items()})
    for name,raw in artifacts.items():files.write(directory/name,raw)
    files.write(directory/'manifest.json',canonical({'value':value,'signature':key.sign(DOMAIN+canonical(value)).hex()}))
    return value


def verify(directory,public,expected_run_id):
    directory=Path(directory);identity(expected_run_id)
    # No archive extraction, caller-selected manifest filenames or path traversal.
    require(directory.is_dir() and not directory.is_symlink(),'pack directory required')
    def read(name):
        p=directory/name;require(p.is_file() and not p.is_symlink() and p.stat().st_size<=32*1024*1024,'bounded regular artifact required')
        return p.read_bytes()
    envelope=json.loads(read('manifest.json'));value=envelope['value']
    Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(envelope['signature']),DOMAIN+canonical(value))
    require(value.get('schema')=='demo-pack-v1' and value.get('run_id')==expected_run_id,'pack identity mismatch')
    require(value.get('product_acceptance')=='INCOMPLETE' and value.get('release_ready') is False,'acceptance overclaim')
    require(value.get('signing_key_sha256')==sha(public),'pinned key mismatch')
    names=set(value['files']);require(BASE_FILES<=names<=BASE_FILES|OPTIONAL_FILES,'artifact allowlist')
    require(set(p.name for p in directory.iterdir())==names|{'manifest.json'},'unexpected or missing artifact')
    require(('incident.json' in names)==('trust.json' in names),'incomplete receipt pair')
    for name,digest in value['files'].items():require(sha(read(name))==digest,'artifact hash mismatch')
    walk=json.loads(read('walkthrough.json'));pqc=json.loads(read('pqc.json'));score=json.loads(read('scorecard.json'))
    require(walk['result']==value['walkthrough_result'] and walk.get('source_revision')==value.get('source_revision'),'walkthrough mismatch')
    require(value['walkthrough_result'] in {'PASS','FAIL_OR_UNKNOWN'} and value['pqc_result'] in {'PASS','FAIL_OR_UNKNOWN'},'result vocabulary')
    if walk['result']=='PASS':
        require(walk.get('source_dirty') is False and pqc.get('source_dirty') is False and walk.get('source_revision')==pqc.get('source_revision'),'fresh source mismatch')
        require(REQUIRED_CHECKS<=set(walk['checks']) and all(v is True for v in walk['checks'].values()) and 'incident.json' in names,'incomplete passing walkthrough')
    collection=json.loads(read('collection.json'))
    if walk['result']=='PASS' or value['pqc_result']=='PASS':
        require(set(collection)=={'browser','pqc'},'collection shape')
        for name,result in (('browser',walk['result']),('pqc',value['pqc_result'])):
            if result=='PASS':
                row=collection[name];require(row['exit_code']==0 and row['cleanup_verified'] is True and bool(row['native_cleanup']) and all(set(item['remaining'])=={'container','network'} and all(ids==[] for ids in item['remaining'].values()) for item in row['native_cleanup']),'collection outcome mismatch')
    if value['pqc_result']=='PASS':require(pqc.get('component_result')=='PASS' and PQC_REQUIRED<=set(pqc.get('checks',{})) and all(v is True for v in pqc['checks'].values()),'PQC contradiction')
    require(score.get('product_acceptance')=='INCOMPLETE' and score.get('release_ready') is False,'scorecard contradiction')
    if 'incident.json' in names:require(native_receipts(json.loads(read('incident.json')),json.loads(read('trust.json')))==value['receipt_verification'],'receipt verification mismatch')
    return dict(integrity='VERIFIED',run_id=expected_run_id,walkthrough_result=value['walkthrough_result'],pqc_result=value['pqc_result'],
                product_acceptance='INCOMPLETE',release_ready=False,files=len(names),scope='Pack integrity and embedded signature chains; not independent custody or a fresh security test')
