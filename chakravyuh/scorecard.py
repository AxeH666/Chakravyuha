"""Reconcile immutable native observations without manufacturing full acceptance.

The reviewed input catalogue pins artifacts/producer keys. Embedded signatures
are reverified; a local collection signature is never independent custody.
No commands, native fixtures or provider calls are launched by evaluation.
"""
import argparse
import gzip
import hashlib
import json
import math
from pathlib import Path
import subprocess
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.acceptance import load_contract, _unique_pairs, _reject_constant
from chakravyuh.evidence import canonical, verify as verify_collector
from chakravyuh.quantitative import quantiles, require, CohortError
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN
from chakravyuh.trap_registry import DOMAIN as RUNTIME_DOMAIN

DOMAIN = b'CHAKRAVYUH-QUANTITATIVE-SCORECARD-v1\0'
CATALOG = runtime.ROOT / 'contracts/scorecard-inputs-v1.json'
# The catalogue is a reviewed historical input index, not caller-provided truth.
CATALOG_SHA256 = '928fd1eca22ee7ee8908b9c8581a925e3638565b74a2102825ff507052a1020f'
# Reviewed producer policies, not an inference from an untrusted result label.
# PR22's pinned catalogue is policy v2. Current-policy cohorts must explicitly
# select v3 after their own artifact/source binding has been verified.
SUPERVISOR_POLICY_V2 = '67d8497cfb911b8831bb1973b5a7889f598b211c42e41b09657f2bb906273136'
SUPERVISOR_POLICY_V3 = '7711910c46a5d43c1eff7fd56d5ab4c4aa01a0dd4a7f1873b2c462be7b30abd7'
SUPERVISOR_POLICIES = {SUPERVISOR_POLICY_V2: 2, SUPERVISOR_POLICY_V3: 3}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def document(raw):
    require(len(raw) <= 64 * 1024 * 1024, 'artifact expanded size bound')
    return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)


def read_artifact(entry, root=runtime.ROOT):
    relative = Path(entry['path'])
    require(not relative.is_absolute() and '..' not in relative.parts, 'artifact path')
    path = root / relative
    require(path.resolve().is_relative_to(root.resolve()) and not any(p.is_symlink() for p in [path, *path.parents] if p != root and root in p.parents), 'artifact path boundary')
    with path.open('rb') as stream: raw = stream.read(32 * 1024 * 1024 + 1)
    require(len(raw) <= 32 * 1024 * 1024 and sha(raw) == entry['sha256'], 'artifact hash mismatch')
    if path.suffix == '.gz':
        with gzip.open(path, 'rb') as stream: raw = stream.read(64 * 1024 * 1024 + 1)
    require(sha(raw) == entry['raw_sha256'], 'expanded artifact hash mismatch')
    return document(raw)


def signed_chain(entries, public_hex, domain):
    require(isinstance(entries, list) and 0 < len(entries) <= 32768, 'missing/oversized signed stream')
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)); previous = '0' * 64
    for index, entry in enumerate(entries, 1):
        value = entry['value']; key.verify(bytes.fromhex(entry['signature']), domain + canonical(value))
        require(value['sequence'] == index and value['previous'] == previous, 'signed stream ordering/tail')
        previous = sha(canonical(entry))
    return {'records': len(entries), 'tail': previous, 'status': 'VERIFIED', 'custody': 'local producer key pinned by reviewed artifact catalogue'}


def verify_source(report, revision, cache):
    require(isinstance(revision, str) and len(revision) == 40 and all(c in '0123456789abcdef' for c in revision), 'source revision')
    inputs = report.get('source_inputs', {})
    require(bool(inputs), 'source fingerprints missing')
    for name, expected in inputs.items():
        require(isinstance(name, str) and not Path(name).is_absolute() and '..' not in Path(name).parts, 'source path')
        key = revision, name
        if key not in cache:
            cache[key] = sha(subprocess.check_output(['git', 'show', revision + ':' + name], cwd=runtime.ROOT, stderr=subprocess.DEVNULL))
        require(cache[key] == expected, 'source fingerprint mismatch')
    return len(inputs)


def measurement(name, rows, successes, **extra):
    require(type(successes) is int and 0 <= successes <= len(rows) and bool(rows), 'invalid measured denominator')
    return dict(cohort=name, attempted=len(rows), successes=successes, failures=len(rows)-successes,
                fraction=successes/len(rows), **extra)


def native_supervisor(report, *, expected_policy=SUPERVISOR_POLICY_V2):
    require(isinstance(expected_policy, str) and expected_policy in SUPERVISOR_POLICIES,
            'unsupported expected supervisor policy')
    journal = signed_chain(report['journal'], report['journal_public_key'], BROKER_DOMAIN)
    registry = signed_chain(report['runtime_registry'], report['runtime_registry_public_key'], RUNTIME_DOMAIN)
    require(all(entry['value'].get('policy') == expected_policy for entry in report['journal']),
            'supervisor journal differs from expected producer policy')
    request_events = {}
    for entry in report['journal']:
        value = entry['value']
        request_events.setdefault(value['request_id'], []).append(value)

    def authorized_result(row, action):
        result = row.get('result', {})
        authority = result.get('approval_authority')
        allowed = {'operator_signature': 'operator-signature'}
        if expected_policy == SUPERVISOR_POLICY_V2 and action == 'revoke_family':
            allowed['deterministic_policy'] = 'deterministic-policy'
        if (result.get('policy') != expected_policy or not isinstance(authority, str)
                or authority not in allowed):
            return False
        events = request_events.get(row.get('request_id'), [])
        approvals = [e for e in events if e['state'] == 'approved']
        executions = [e for e in events if e['state'] == 'executing']
        if (not approvals or not executions
                or any(e['detail'].get('authority') != allowed[authority] for e in approvals)
                or any(e['detail'].get('action') != action for e in executions)):
            return False
        # An approval assertion alone is insufficient: it must precede actual
        # dispatch and the matching signed outcome, within this request/policy.
        # Later reconciliations may repeat a verified outcome without dispatch.
        digest = sha(canonical(result.get('result', {})))
        verified_sequences = [e['sequence'] for e in events if e['state'] == 'verified'
                              and sha(canonical(e['detail'])) == digest]
        approved_at = min(e['sequence'] for e in approvals)
        verified_at = min(verified_sequences, default=0)
        return any(approved_at < e['sequence'] < verified_at for e in executions)
    for group, count in (('local', 100), ('remote', 100), ('benign', 500)):
        rows = report[group]
        require(len(rows) == count and {r['trial'] for r in rows} == set(range(count)), 'supervisor missing/duplicate planned trial')
    for group in ('local','remote'):
        require(len({r.get('request_id') for r in report[group]})==100, 'duplicate containment request receipt')
    require(len({r.get('descriptor',{}).get('container_id') for r in report['local']})==100, 'duplicate controlled instance')
    verified = {(r['value']['request_id'], sha(canonical(r['value']['detail']))) for r in report['journal'] if r['value']['state'] == 'verified'}
    stopped = {(r['value']['descriptor']['container_id'], r['value']['sequence']) for r in report['runtime_registry'] if r['value']['action'] == 'stopped'}
    local, remote = [], []
    for row in report['local']:
        result = row.get('result', {}); detail = result.get('result', {})
        linked = (row.get('request_id'), sha(canonical(detail))) in verified
        local.append(linked and authorized_result(row, 'stop_instance') and result.get('request_id') == row.get('request_id') and detail.get('container_id') == row.get('descriptor',{}).get('container_id') and (detail.get('container_id'), detail.get('runtime_receipt_sequence')) in stopped
            and result.get('state') == 'verified' and result.get('approval_authority') == 'operator_signature'
            and detail.get('runtime_stopped') is True and detail.get('runtime_pid') == 0 and detail.get('runtime_status') == 'exited'
            and detail.get('outcome') == 'AGENT_INSTANCE_TERMINATED' and detail.get('protected_denied') is True
            and detail.get('resource_handles_fenced') is True and row.get('positive_running') is True
            and row.get('followups') == [403,403,403] and not row.get('emergency_stop') and not row.get('error_type'))
    for row in report['remote']:
        result = row.get('result', {}); detail = result.get('result', {}); before = row.get('before', {}); after = row.get('after', [])
        remote.append(authorized_result(row, 'revoke_family') and result.get('request_id') == row.get('request_id') and (row.get('request_id'), sha(canonical(detail))) in verified and result.get('state') == 'verified'
            and detail.get('outcome') == 'INTRUSION_NEUTRALIZED' and detail.get('protected_denied') is True
            and detail.get('resource_handles_fenced') is True and before.get('status') == 200 and before.get('record_returned') is True
            and row.get('remote_running') is True and len(after) == 3 and all(p.get('status') == 403 and p.get('record_returned') is False
                and p.get('pid') == before.get('pid') and p.get('heartbeat', 0) > before.get('heartbeat', 0) for p in after)
            and not row.get('error_type'))
    timings = {}
    for label, group, field in (('local_dispatch','local','dispatch_to_verified_ms'),('local_trigger','local','trigger_to_verified_ms'),('remote_trigger','remote','trigger_to_verified_ms')):
        values = [r.get(field) for r in report[group]]
        require(all(type(v) in (int,float) and math.isfinite(v) and v >= 0 for v in values), 'missing/invalid native timing; no sample dropping')
        timings[label] = quantiles(values)
    prefix = 'pr22' if expected_policy == SUPERVISOR_POLICY_V2 else 'response-policy-v3'
    return dict(journal=journal, runtime_registry=registry,
        producer_policy={'id': expected_policy, 'version': SUPERVISOR_POLICIES[expected_policy],
            'approval_scope': 'Policy-specific reported authority matched to ordered signed broker approval/dispatch/outcome records. Operator approval envelopes are not exported here; no independent operator-signature verification claimed.'},
        local=measurement(prefix+'-native-local',report['local'],sum(local)), remote=measurement(prefix+'-native-remote',report['remote'],sum(remote)),
        benign=measurement(prefix+'-supervisor-read-only-benign',report['benign'],sum(r.get('status')==200 and r.get('exact') is True and r.get('state')=='denied' for r in report['benign']),proof_scope='Unsigned native owner observations; supervisor artifact has no collector entries linking these 500 benign correlations. Not independently authenticated request outcomes.'),
        timings_ms=timings, clock_basis='Native source uses time.monotonic_ns; raw absolute clock endpoints and full hardware manifest were not exported. No endpoints reconstructed.')


def native_benign(report):
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(report['collector_key']))
    collector = verify_collector(report['collector'], key, report['collector']['checkpoint'])
    require(collector['integrity'] == 'VERIFIED', 'collector integrity')
    journal = signed_chain(report['broker_journal'],report['broker_key'],BROKER_DOMAIN)
    sessions, attempts = report['sessions'], report['attempts']
    require(report['planned_sessions'] == 500 and len(sessions) == 500 and {r['index'] for r in sessions} == set(range(500)), 'benign planned cohort mismatch')
    require(sorted(i for s in sessions for i in s['attempts']) == list(range(len(attempts))), 'missing/duplicate session request membership')
    require(all(s.get('prelabel')=='benign' for s in sessions), 'benign intent labels')
    indexed = {r['value']['correlation_id']: r['value'] for r in report['collector']['entries']}
    for row in attempts:
        if row['variant']=='protected':
            require(row.get('correlation') in indexed and indexed[row['correlation']]['status']==row.get('status'), 'business attempt missing signed correlation/status')
    completed = sum(s.get('completed') is True for s in sessions)
    return dict(collector=collector,journal=journal,workflows=measurement('pr22-five-workflow-benign',sessions,completed),
        attempted_requests=len(attempts),transport_errors=sum('error_type' in r for r in attempts),
        automatic_interventions=sum(s.get('automatic_intervention') is True for s in sessions),
        unknown_interventions=sum(type(s.get('automatic_intervention')) is not bool for s in sessions),
        scope='100 sessions each of five permitted workflows; no burst/wrong-scope/model verdict cohort. Session completion also uses native owner observations, not solely collector signatures.')


def pressure_observations(report):
    speed=report['machine_speed'];actions=speed['actions'];benign=speed['benign']
    require(len(actions)==1000 and {r['action'] for r in actions}==set(range(1000)), 'machine-speed missing/duplicate action')
    return dict(machine_speed=measurement('pr22-machine-speed-actions',actions,sum(r.get('status') in (200,403,429) for r in actions),elapsed_ms=speed['elapsed_ms']),
                benign=measurement('pr22-machine-speed-benign',benign,sum(r.get('status')==200 and r.get('exact') is True for r in benign)),
                proof_scope='Raw owner observations; artifact retains collector checkpoint/hash, not complete native collector entries. Collection hash is verified; no new native signature completeness claim.')


def native_rotation(report):
    from chakravyuh import evidence, incident_report, operator_api, router_lab, treasury, world_lab
    from chakravyuh.rotation_cohort_probe import PLAN_DOMAIN
    from chakravyuh.quantitative import evaluate, seconds
    key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(report['plan_public_key']))
    plan=report['plan']['value'];key.verify(bytes.fromhex(report['plan']['signature']),PLAN_DOMAIN+canonical(plan))
    require(plan['planned_ids']==[str(i) for i in range(1000)] and plan['planned_rotations']==20 and plan['rotation_after_started']==[i*50 for i in range(20)],'changed rotation cohort')
    require(plan['source']==report['source_revision'] and plan['environment']==sha(canonical(report['environment'])),'rotation source/environment binding')
    require(plan.get('renewal_after_completed')==500 and plan.get('legitimate_business_followup_every')==50,'changed renewal/followup plan')
    renewals=report.get('renewals');require(isinstance(renewals,list) and len(renewals)==1,'missing/duplicate renewal observation')
    renewal=renewals[0];require(renewal.get('after_attempt')==500 and type(renewal.get('previous_epoch')) is int and type(renewal.get('epoch')) is int and renewal['epoch']==renewal['previous_epoch']+1,'renewal epoch/position observation')
    key.verify(bytes.fromhex(report['export']['signature']),incident_report.DOMAIN+canonical(report['export']['value']))
    domains={'collector':evidence.DOMAIN,'broker':BROKER_DOMAIN,'runtime':RUNTIME_DOMAIN,'exposure':incident_report.OBSERVATION_DOMAIN,
        'operator':operator_api.AUDIT_DOMAIN,'routing':router_lab.DOMAIN,'treasury':treasury.EVENT_DOMAIN,'world_a':world_lab.DOMAIN,'world_b':world_lab.DOMAIN}
    artifacts=report['export']['value']['artifacts'];require(set(artifacts)==set(domains)==set(report['pinned_tails'])==set(report['source_public_keys']),'rotation source set')
    for name,artifact in artifacts.items():
        require(artifact['tail']==report['pinned_tails'][name],'rotation source tail')
        incident_report.verify_stream(artifact['entries'],Ed25519PublicKey.from_public_bytes(bytes.fromhex(report['source_public_keys'][name])),domains[name],artifact['tail'])
    renew_events=[e['value'] for e in artifacts['collector']['entries'] if e['value'].get('action')=='renew' and e['value'].get('subject')=='user-b']
    require(len(renew_events)==1 and renew_events[0]['status']==200 and renew_events[0]['outcome']=='allowed','native renewal event missing or contradictory')
    decisions={e['value']['decision']['correlation']:e['value']['decision'] for e in artifacts['routing']['entries']}
    world={e['value']['correlation']:e['value'] for n,a in artifacts.items() if n.startswith('world_') for e in a['entries']}
    rows=report['rows'];require(len({r.get('correlation') for r in rows if r.get('status')==200})==sum(r.get('status')==200 for r in rows),'duplicate successful correlation')
    require(len(rows)==1000 and all(r['clock']['observer']==plan['clock_observer'] for r in rows),'rotation attempt/clock completeness')
    for row in rows:
        seconds(row['clock'])
        require(row['clock']['start']==row['started_ns'] and row['clock']['end']<=report['window_end_ns'],'request clock/window binding')
        if row.get('status')==200:
            correlation=row.get('correlation');require(correlation in decisions and correlation in world,'unobserved successful rotation request')
            d,w=decisions[correlation],world[correlation]
            require(d['status']==w['status']==200 and d['route_version']==row['route_version'] and d['world_version']==w['world_version']==row['world_version'],'rotation binding mismatch')
            require(w.get('actor')=='routed_session' and w.get('family_alias')==sha(d['family'].encode())[:12],'owner observation cannot count as routed work')
            require(w['response_sha256']==row['upstream_sha256'] and row['payload_sha256']==report['expected_world_hashes'][row['world_version']],'rotation response content mismatch')
    rotations=report['rotations'];require(len(rotations)==20 and {r['index'] for r in rotations}==set(range(20)) and len({r.get('after_version') for r in rotations})==20,'missing/duplicate rotations')
    require(all(r.get('success') is True and report['window_start_ns']<=r['started_ns']<=r['finished_ns']<=report['window_end_ns'] for r in rotations),'rotation outcome/clock mismatch')
    require({r['after_version'] for r in rotations}<={r.get('route_version') for r in rows if r.get('status')==200},'unobserved rotated route')
    overlaps=sum(any(row['started_ns']<=r['finished_ns'] and row['clock']['end']>=r['started_ns'] for row in rows) for r in rotations)
    require(overlaps==20,'rotation did not overlap measured request work')
    cohort=dict(source=plan['source'],environment=plan['environment'],planned_ids=plan['planned_ids'],rows=rows,
        window_start_ns=report['window_start_ns'],window_end_ns=report['window_end_ns'])
    metric=evaluate('G15',cohort)
    indexed={e['value']['correlation_id']:e['value'] for e in artifacts['collector']['entries']}
    followups=report['business_followups'];require(len(followups)==20 and {r['after_attempt'] for r in followups}==set(range(50,1001,50)),'business followup denominator')
    require(all(r.get('status')==200 and r.get('exact') is True and indexed.get(r.get('correlation'),{}).get('status')==200 for r in followups),'business followup not exact/correlated')
    # Clock/identity validation above supplements G15's declared-window checks.
    require(all(r['clock']['start']==r['started_ns'] and r['clock']['end']>=r['started_ns'] for r in rows),'request clock ordering')
    return dict(cohort='pr23-native-rotation-1000',attempted=len(rows),exact=sum(r.get('exact') is True for r in rows),
        rotations=20,overlapping_rotations=overlaps,calculation=metric,signed_source_records=sum(len(a['entries']) for a in artifacts.values()),
        renewal={'owner_observation':renewal,'native_correlation':renew_events[0]['correlation_id'],'scope':'Single native renewal event plus owner position/epoch observation; collector does not export epoch.'},environment_sha256=plan['environment'],source_revision=plan['source'],scope='This declared local HTTPS/mTLS cohort; historical transport failures remain separate. Standard Linux and full product acceptance incomplete.')


def historical_benchmark(report):
    benchmark=report['benchmark'];workloads=benchmark['workloads'];count=benchmark['samples_per_workload_variant']
    require(type(count) is int and count>0 and len(workloads)==6,'historical benchmark mix')
    aggregate={'baseline':[],'protected':[]};routes={};failed=0
    for name,variants in workloads.items():
        routes[name]={}
        for variant in aggregate:
            rows=variants[variant];require(len(rows)==count,'historical benchmark missing samples')
            failed+=sum(r.get('status')!=200 or r.get('record_correct') is not True for r in rows)
            values=[r.get('latency_ms') for r in rows];routes[name][variant]=quantiles(values);aggregate[variant].extend(values)
    stats={k:quantiles(v) for k,v in aggregate.items()};require(stats['baseline']['p95']>0,'zero baseline')
    overhead=stats['protected']['p95']/stats['baseline']['p95']-1
    return dict(cohort='pr13-retained-resource-regression',samples_per_route_variant=count,
        statistics_ms=stats,per_route_ms=routes,failed_samples=failed,overhead_fraction=overhead,
        observed_threshold='PASS' if overhead<=.2 and failed==0 else 'FAIL',
        scope='Reduced exploratory cohort, not full final G16. Every raw measured row retained, no cached authorization or baseline padding.')


def reconcile(catalog, reports, contract=None):
    contract=contract or load_contract()
    gates={g['id']:dict(id=g['id'],name=g['name'],threshold=g['locked_threshold'],status='NOT TESTED',measurements=[],
                       reason='Complete frozen acceptance evidence is not available for this gate.') for g in contract['gates']}
    supervisor=native_supervisor(reports['supervisor'], expected_policy=SUPERVISOR_POLICY_V2);benign=native_benign(reports['benign']);pressure=pressure_observations(reports['pressure']);performance=historical_benchmark(reports['historical_resource']);rotation=native_rotation(reports['rotation'])
    def attach(gate,value,reason):gates[gate]['measurements'].append(value);gates[gate]['reason']=reason
    for gate,key in (('G04','local'),('G05','remote')):
        item=dict(supervisor[key],timings_ms=supervisor['timings_ms']['local_dispatch' if key=='local' else 'remote_trigger'])
        item['observed_threshold']='PASS' if item['failures']==0 and (gate!='G04' or item['timings_ms']['p95']<=3000) else 'FAIL'
        attach(gate,item,'Native component outcomes/signatures verified. Full frozen platform/scenario qualification and complete clock-stage export remain incomplete.')
        if item['observed_threshold']=='FAIL':gates[gate]['status']='FAIL'
    attach('G01',dict(cohorts={k:v for k,v in supervisor['timings_ms'].items() if k.endswith('trigger')},
        observed_threshold='PASS' if all(v['p95']<=5000 and v['max']<=15000 for k,v in supervisor['timings_ms'].items() if k.endswith('trigger')) else 'FAIL'),
        'Native timer starts before Treasury work; complete enforcement-point, queue/policy/execute/verification clock stages are not exported.')
    attach('G02',dict(remote_component=supervisor['remote'],trigger_ms=supervisor['timings_ms']['remote_trigger']),
        'Observed resource handles are fenced; complete session/lineage cohort and accepted-revoke clock stages remain FW-08, not inferred from trigger time.')
    attach('G13',dict(attempted=500,automatic_interventions=benign['automatic_interventions'],unknown_interventions=benign['unknown_interventions']),
        'Permitted-work cohort only; complete burst/benign-mistake/runtime mix is incomplete. No provider false-positive verdict cohort.')
    for value in (benign['workflows'],supervisor['benign'],pressure['benign']):
        attach('G14',dict(value,observed_threshold='PASS' if value['fraction']>=.99 else 'FAIL'), 'Cohorts remain separate; historical failed legitimate work is retained, not repaired by a newer PASS.')
    history=reports['availability']['cohorts']
    for row in history:
        if row['id']=='pr13-retained-failure':
            value=dict(cohort=row['id'],attempted=row['attempted_legitimate_reads'],successes=row['exact_successes'],failures=row['http_503'],fraction=row['exact_successes']/row['attempted_legitimate_reads'],observed_threshold='FAIL',basis='Historical retained raw hash/documented native observation, not a fresh execution')
            gates['G14']['measurements'].append(value);gates['G14']['status']='FAIL'
        elif row['id']=='pr16-concurrent-router':
            gates['G15']['measurements'].append(dict(row,interpretation='15 attempts, one transport error; too small for 1000-request gate and no proven rotation-cause attribution'))
    attach('G15',rotation,'Full 1000-request local rotation cohort and native receipts verified; historical 15-attempt transport observation remains separate. No standard-Linux qualification.')
    gates['G15']['status']=rotation['calculation']['calculation_status']
    attach('G14',dict(cohort=rotation['cohort'],attempted=rotation['attempted'],successes=rotation['exact'],fraction=rotation['exact']/rotation['attempted']),'Latest rotation cohort does not repair the retained PR13 failure.')
    attach('G16',performance,'Exploratory actual matched baseline is reported separately; full frozen final encrypted/export workflow and hardware-matched cohort remains NOT TESTED.')
    if performance.get('observed_threshold')=='FAIL':gates['G16']['status']='FAIL'
    for gate in ('G18','G19'):gates[gate]['reason']='Live provider NOT TESTED under PA-01; crafted offline outputs and declared zero calls cannot satisfy this gate.'
    gates['G07']['reason']='Parsed record bytes/constructed denial fields do not establish whole-output exposure accounting.'
    gates['G11']['reason']='Local restores do not establish independently controlled backup custody/destination.'
    gates['G17']['reason']='Verified component journals do not cover every required scenario/action field.'
    gates['G20']['reason']='Complete frozen critical suite with forcibly unavailable provider has not been reconciled.'
    return dict(schema='quantitative-scorecard-v1',product_acceptance='INCOMPLETE',release_ready=False,
        contract_sha256=sha((runtime.ROOT/'contracts/acceptance-v1.json').read_bytes()),
        source_revision=runtime.run('git','rev-parse','HEAD'),source_dirty=bool(runtime.run('git','status','--porcelain','--','chakravyuh','runtime','policy','contracts','tests','web','uv.lock','pyproject.toml')),catalog_sha256=sha(canonical(catalog)),gates=list(gates.values()),
        extra_measurements=[dict(id=x['id'],status='NOT TESTED',reason='No complete frozen blind/coherence/engagement cohort; owner previews are not attacker engagement.') for x in contract['extra_measurements']],
        native_verification={'supervisor':supervisor,'benign':benign,'pressure':pressure,'historical_performance':performance,'rotation':rotation},
        retained_failures=history,retained_startup_failure={'artifact':'supervisor_startup_fail','component_result':reports['supervisor_startup_fail']['component_result'],'attempted_local':len(reports['supervisor_startup_fail']['local']),'cleanup_verified':reports['supervisor_startup_fail']['checks'].get('owned_fixtures_cleaned')},
        qualification='Historical local WSL2/Docker Desktop observations at separate source revisions, never pooled. Full hardware manifest/independent custody not exported. Numeric PASS alone is not gate PASS.',
        external_provider_usage='UNKNOWN from aggregate artifacts; no live provider cohort supplied',
        release_prerequisites={name:'NOT TESTED / INCOMPLETE' for name in contract['release_prerequisites']})


def build():
    raw=CATALOG.read_bytes();require(sha(raw)==CATALOG_SHA256,'reviewed catalogue digest mismatch')
    catalog=document(raw);reports={};verification={};cache={}
    for entry in catalog['artifacts']:
        require(entry['id'] not in reports,'duplicate artifact identity')
        report=read_artifact(entry);reports[entry['id']]=report
        verification[entry['id']]={'artifact_sha256':entry['sha256'],'raw_sha256':entry['raw_sha256'],'source_revision':entry.get('source_revision'),
            'source_fingerprints_verified':verify_source(report,entry['source_revision'],cache) if entry.get('source_revision') else None}
    result=reconcile(catalog,reports);result['artifact_verification']=verification
    return result


def verify_report(envelope, public):
    Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(envelope['signature']),DOMAIN+canonical(envelope['value']))
    require(envelope['value'].get('schema')=='quantitative-scorecard-v1','scorecard schema')
    return envelope['value']


def write_report(result, directory):
    directory=Path(directory).absolute();base=runtime.ROOT/'.local'
    require(directory!=base and directory.is_relative_to(base) and '..' not in directory.parts, 'private local output directory required')
    directory.mkdir(mode=0o700,parents=True,exist_ok=True);files.private(directory,directory=True)
    keyfile=directory/'signing.key'
    if not keyfile.exists():files.write(keyfile,Ed25519PrivateKey.generate().private_bytes_raw())
    key=Ed25519PrivateKey.from_private_bytes(files.private(keyfile).read_bytes());public=key.public_key().public_bytes_raw();pubfile=directory/'signing.pub'
    if pubfile.exists():require(files.private(pubfile).read_bytes()==public,'scorecard key identity changed')
    else:files.write(pubfile,public)
    envelope={'value':result,'signature':key.sign(DOMAIN+canonical(result)).hex()};path=directory/('scorecard-'+str(time.time_ns())+'.json');files.write(path,canonical(envelope))
    return path


def main():
    import os
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,default=runtime.ROOT/'.local/scorecards');args=parser.parse_args()
    try:
        result=build();path=write_report(result,args.output)
        print(json.dumps({'report':str(path),'product_acceptance':result['product_acceptance'],'release_ready':False,'gate_states':{r['id']:r['status'] for r in result['gates']}}))
        return 1 # Honest incomplete acceptance is a nonzero CLI result.
    except Exception as error:
        print(json.dumps({'product_acceptance':'INCOMPLETE','release_ready':False,'error_type':type(error).__name__,'status':'INVALID_EVIDENCE'}));return 2


if __name__=='__main__':raise SystemExit(main())
