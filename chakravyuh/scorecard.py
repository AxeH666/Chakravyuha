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
CATALOG_SHA256 = '31668800e342f114f22d4a69e2ebfbf905814839be75b61c6d9d6f944ee638d1'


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
    raw = path.read_bytes(); require(len(raw) <= 32 * 1024 * 1024 and sha(raw) == entry['sha256'], 'artifact hash mismatch')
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


def native_supervisor(report):
    journal = signed_chain(report['journal'], report['journal_public_key'], BROKER_DOMAIN)
    registry = signed_chain(report['runtime_registry'], report['runtime_registry_public_key'], RUNTIME_DOMAIN)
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
        local.append(linked and result.get('request_id') == row.get('request_id') and detail.get('container_id') == row.get('descriptor',{}).get('container_id') and (detail.get('container_id'), detail.get('runtime_receipt_sequence')) in stopped
            and result.get('state') == 'verified' and result.get('approval_authority') == 'operator_signature'
            and detail.get('runtime_stopped') is True and detail.get('runtime_pid') == 0 and detail.get('runtime_status') == 'exited'
            and detail.get('outcome') == 'AGENT_INSTANCE_TERMINATED' and detail.get('protected_denied') is True
            and detail.get('resource_handles_fenced') is True and row.get('positive_running') is True
            and row.get('followups') == [403,403,403] and not row.get('emergency_stop') and not row.get('error_type'))
    for row in report['remote']:
        result = row.get('result', {}); detail = result.get('result', {}); before = row.get('before', {}); after = row.get('after', [])
        remote.append(result.get('request_id') == row.get('request_id') and (row.get('request_id'), sha(canonical(detail))) in verified and result.get('state') == 'verified'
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
    return dict(journal=journal, runtime_registry=registry,
        local=measurement('pr22-native-local',report['local'],sum(local)), remote=measurement('pr22-native-remote',report['remote'],sum(remote)),
        benign=measurement('pr22-supervisor-read-only-benign',report['benign'],sum(r.get('status')==200 and r.get('exact') is True and r.get('state')=='denied' for r in report['benign'])),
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
    supervisor=native_supervisor(reports['supervisor']);benign=native_benign(reports['benign']);pressure=pressure_observations(reports['pressure']);performance=historical_benchmark(reports['historical_resource'])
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
    attach('G16',performance,'Exploratory actual matched baseline is reported separately; full frozen final encrypted/export workflow and hardware-matched cohort remains NOT TESTED.')
    if performance.get('observed_threshold')=='FAIL':gates['G16']['status']='FAIL'
    for gate in ('G18','G19'):gates[gate]['reason']='Live provider NOT TESTED under PA-01; crafted offline outputs and declared zero calls cannot satisfy this gate.'
    gates['G07']['reason']='Parsed record bytes/constructed denial fields do not establish whole-output exposure accounting.'
    gates['G11']['reason']='Local restores do not establish independently controlled backup custody/destination.'
    gates['G17']['reason']='Verified component journals do not cover every required scenario/action field.'
    gates['G20']['reason']='Complete frozen critical suite with forcibly unavailable provider has not been reconciled.'
    return dict(schema='quantitative-scorecard-v1',product_acceptance='INCOMPLETE',release_ready=False,
        contract_sha256=sha((runtime.ROOT/'contracts/acceptance-v1.json').read_bytes()),
        source_revision=runtime.run('git','rev-parse','HEAD'),catalog_sha256=sha(canonical(catalog)),gates=list(gates.values()),
        extra_measurements=[dict(id=x['id'],status='NOT TESTED',reason='No complete frozen blind/coherence/engagement cohort; owner previews are not attacker engagement.') for x in contract['extra_measurements']],
        native_verification={'supervisor':supervisor,'benign':benign,'pressure':pressure,'historical_performance':performance},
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


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,default=runtime.ROOT/'.local/scorecards');args=parser.parse_args()
    try:
        result=build();directory=args.output.absolute();directory.mkdir(mode=0o700,parents=True,exist_ok=True);files.private(directory,directory=True)
        keyfile=directory/'signing.key'
        if not keyfile.exists():files.write(keyfile,Ed25519PrivateKey.generate().private_bytes_raw())
        key=Ed25519PrivateKey.from_private_bytes(files.private(keyfile).read_bytes());files.replace_private(directory/'signing.pub',key.public_key().public_bytes_raw())
        envelope={'value':result,'signature':key.sign(DOMAIN+canonical(result)).hex()};name='scorecard-'+str(time.time_ns())+'.json';files.write(directory/name,canonical(envelope))
        print(json.dumps({'report':str(directory/name),'product_acceptance':result['product_acceptance'],'release_ready':False,'gate_states':{r['id']:r['status'] for r in result['gates']}}))
        return 1 # Honest incomplete acceptance is a nonzero CLI result.
    except Exception as error:
        print(json.dumps({'product_acceptance':'INCOMPLETE','release_ready':False,'error_type':type(error).__name__,'status':'INVALID_EVIDENCE'}));return 2


if __name__=='__main__':raise SystemExit(main())
