"""Owner enrollment of a reviewed native capture into the existing report interface.

Local synthetic evidence only. No Docker/model/API/phone calls or authorization
mutation. Native and broker tail pins are authenticated before copying public
artifacts; report metadata never supplies its own download-verification trust.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_report as reports, agent_response, agent_recovery, runtime
from chakravyuh.agent_authority_runtime import DOMAIN as NATIVE_DOMAIN, read_private
from chakravyuh.decision_log import STATE_DOMAIN, _private, _decode
from chakravyuh.demo_proof import public
from chakravyuh.evidence import authentic, canonical, digest
from chakravyuh.incident_report import verify_stream
from tools.application_profiles import save_private


def read(path,limit=8*1024*1024):return _decode(read_private(path,limit))


@contextmanager
def readonly(path):
    _private(path);_private(path.parent,directory=True)
    db=sqlite3.connect(path.absolute().as_uri()+'?mode=ro',uri=True,timeout=1)
    db.execute('PRAGMA query_only=ON');db.execute('PRAGMA trusted_schema=OFF')
    try:yield db
    finally:db.close()


def enroll(source,state,directory,*,trust_pin):
    source,state,directory=map(lambda p:Path(p).resolve(),(source,state,directory))
    reports.require(source.is_relative_to(runtime.ROOT/'.local') and state.is_relative_to(runtime.ROOT/'.local')
        and directory.is_relative_to(runtime.ROOT/'.local'),'owned private enrollment required')
    _private(source,directory=True);_private(state,directory=True)
    trust_raw=read_private(source/'trust.json',16384)
    reports.require(hashlib.sha256(trust_raw).hexdigest()==trust_pin,'separately selected source trust differs')
    trust=_decode(trust_raw);owner=public(trust['owner'])
    manifest=read(source/'qualification-manifest.json');m=authentic(manifest,owner)
    fault_profile=(source/'fault-enrollment.json').exists()
    enrollment=authentic(read(source/('fault-enrollment.json' if fault_profile else 'response-enrollment.json')),owner)
    reports.require(enrollment['initial_manifest']==digest(manifest)
        and ((fault_profile and enrollment['schema']=='agent-native-dependency-faults-v1')
             or (not fault_profile and enrollment['mode'] in {'primary','partial'}))
        and m['deployment']==read(state/'manifest.json')['instance'],'source enrollment differs')
    keys=dict(owner=trust['owner'],native=trust['native_witness'],observer=trust['observer'],
              **({} if fault_profile else enrollment['keys']))
    directory.parent.mkdir(parents=True,exist_ok=True,mode=0o700);directory.mkdir(mode=0o700)
    capture_key=Ed25519PrivateKey.generate();report_key=Ed25519PrivateKey.generate()
    keys.update(capture=capture_key.public_key().public_bytes_raw().hex(),report=report_key.public_key().public_bytes_raw().hex())
    roots=read(source/'task-roots.json');delegation=read(source/'delegation.json')
    reports.require(digest(roots)==m['task_roots'] and digest(delegation)==m['delegation'],'owner source configuration differs')
    registrations=[roots]
    preparation=read(source/'recovery-preparation.json') if (source/'recovery-preparation.json').exists() else None
    if preparation is not None:registrations.append(preparation['value']['replacement'])
    scopes=[]
    if not fault_profile:
        with readonly(source/'agent-broker.sqlite') as db:
            scopes=[_decode(r[0]) for r in db.execute('SELECT scope FROM agent_incident_scopes LIMIT 33')]
    native=read(source/'native-agent-decisions.json')
    with readonly(state/'agent-journal'/'decisions.sqlite') as db:
        tip=authentic(_decode(db.execute('SELECT envelope FROM tip WHERE id=1').fetchone()[0]),public(keys['native']),domain=STATE_DOMAIN)
        stored=[_decode(row[0]) for row in db.execute('SELECT envelope FROM journal ORDER BY sequence LIMIT 16385')]
    reports.require(tip['schema']=='decision-journal-v1' and tip['domain']==NATIVE_DOMAIN.hex()
        and tip['public_key']==keys['native'] and native==stored and len(native)==tip['sequence']
        and sum(len(canonical(e)) for e in stored)==tip['bytes'],'native signed checkpoint differs')
    tails={'agent_native':dict(count=tip['sequence'],head=tip['tail'])}
    snapshots={'agent_native':dict(entries=native,tail=tails['agent_native'])}
    capture=reports.Capture(directory/'capture.sqlite',capture_key)
    try:
        for item in read(source/'observations.json'):capture.record('wire',item['observation'])
        for run in read(source/'framework-runs.json') if (source/'framework-runs.json').exists() else []:
            if run['completion'] is not None:capture.record('completion',run['completion'],binding=digest(run['binding']))
        for name in ['restriction','recovery']:
            path=source/(name+'-approval.json')
            if path.exists():capture.record('approval',read(path),binding=name)
        if preparation is not None:capture.record('preparation',preparation)
        path=source/'recovery-owner-grant.json'
        if path.exists():capture.record('owner-grant',read(path))
        entries=capture.entries();tails['agent_capture']=dict(count=len(entries),head=digest(entries[-1]) if entries else '0'*64)
        snapshots['agent_capture']=dict(entries=entries,tail=tails['agent_capture'])
    finally:pass  # DecisionLog opens and closes bounded connections per operation.
    for name,module in ([] if fault_profile else [('restriction',agent_response),('recovery',agent_recovery)]):
        entries=read(source/(name+'-broker-journal.json'))
        checkpoint=authentic(read(source/(name+'-broker-checkpoint.json')),public(keys[name]),domain=module.CHECKPOINT_DOMAIN)
        reports.require(checkpoint['policy']==module.POLICY_ID,'broker checkpoint policy differs')
        tails['agent_'+name]=dict(count=checkpoint['count'],head=checkpoint['head'])
        snapshots['agent_'+name]=dict(entries=entries,tail=tails['agent_'+name])
    expected=frozenset(item['observation']['value']['case'] for item in read(source/'observations.json'))
    reports.require(len(expected)==enrollment['business_http' if fault_profile else 'expected_business_http'],
                    'complete source request catalogue differs')
    config=dict(incident_id=secrets.token_hex(16),deployment=m['deployment'],keys=keys,
        registrations=registrations,delegations=[delegation],scopes=scopes,
        record_digests=m['records'],expected_cases=sorted(expected),tails=tails,policy_revision=m['policy_revision'],
        source_trust_sha256=trust_pin,source_revision=enrollment['source'],mode='HISTORICAL_REPLAY',
        current_authority='UNKNOWN')
    # Validate originals before persisting a selectable report package.
    verifier=make_verifier(config)
    report=verifier.build(snapshots,report_key);verifier.verify_download(report,tails)
    save_private(directory/'snapshots.json',snapshots);save_private(directory/'report.key',report_key.private_bytes_raw())
    save_private(directory/'report.json',report)
    config['snapshot_sha256']=hashlib.sha256((directory/'snapshots.json').read_bytes()).hexdigest()
    save_private(directory/'config.json',config)
    return config,report


def make_verifier(config):
    return reports.AgentVerifier(incident_id=config['incident_id'],deployment=config['deployment'],
        keys={k:public(v) for k,v in config['keys'].items()},registrations=config['registrations'],
        delegations=config['delegations'],scopes=config['scopes'],record_digests=config['record_digests'],
        expected_cases=frozenset(config['expected_cases']),policy_revision=config['policy_revision'])


def load(directory):
    directory=Path(directory).absolute();_private(directory,directory=True)
    config=read(directory/'config.json');verifier=make_verifier(config)
    signer=Ed25519PrivateKey.from_private_bytes(read_private(directory/'report.key',32))
    def loader():
        raw=read_private(directory/'snapshots.json',8*1024*1024)
        reports.require(hashlib.sha256(raw).hexdigest()==config['snapshot_sha256'],'owner snapshot changed')
        snapshots=_decode(raw)
        reports.require(set(snapshots)==set(config['tails']) and all(
            snapshots[name]['tail']==pin for name,pin in config['tails'].items()),'pinned source rollback')
        return snapshots
    return reports.Reporter(verifier,loader,signer),config


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--native-state',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--trust-sha256',required=True)
    args=parser.parse_args();config,report=enroll(args.source,args.native_state,args.output,trust_pin=args.trust_sha256)
    print(json.dumps(dict(incident=config['incident_id'],counts=report['value']['agent']['counts'],mode=config['mode'])))


if __name__=='__main__':main()
