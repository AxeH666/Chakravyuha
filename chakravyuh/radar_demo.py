"""Launch existing ChakraView with a read-only native Juice Shop evidence feed."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import digest
from chakravyuh.operator_api import Account, Incident, OperatorAPI
from chakravyuh.threat_radar import RadarJournal


def _hex_id(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(character in '0123456789abcdef' for character in value))


def _bind_proof(proof, incident, expected_sha256):
    if not isinstance(proof, dict):
        return None
    bound = copy.deepcopy(proof)
    record_sha256 = digest(bound)
    bound.update(incident=incident, record_sha256=record_sha256,
                 record_pin_verified=record_sha256 == expected_sha256)
    return bound


def _outcomes(view, proof):
    """Two separate outcomes: local termination and remote access loss.

    The remote outcome comes from the pinned historical proof selected for
    this view. An unpinned attachment is display-only selection metadata.
    """
    local = None
    for event in view.get('radar', {}).get('events', []):
        if event.get('stage') == 'verification':
            local = {'state': event.get('outcome'),
                     'label': 'Local registered instance termination',
                     'evidence_id': event.get('evidence_id')}
    remote = None
    bound = (isinstance(proof, dict)
             and proof.get('incident') == view.get('incident_id')
             and proof.get('record_pin_verified') is True
             and _hex_id(proof.get('record_sha256'), 64))
    if bound and isinstance(proof.get('cases'), list):
        remote_cases = [row for row in proof['cases']
                        if isinstance(row, dict) and row.get('case_id') == 'REMOTE-001']
        if len(remote_cases) == 1:
            case = remote_cases[0]
            remote = {'state': case.get('status'),
                      'label': 'Remote access neutralization',
                      'case_id': case.get('case_id'),
                      'observed': case.get('observed')}
    return {'local': local, 'remote': remote, 'separate': True}


class RadarServer:
    def __init__(self, journal, directory, port=0, proof_record=None,
                 extra_incidents=None, *, expected_proof_sha256=None, attempt_index=None,
                 attempt_index_sha256=None):
        self.journal=journal; self.token=secrets.token_hex(32)
        pki=browser_pki(directory)
        incidents=[(journal,proof_record)]+list(extra_incidents or [])
        account=Account('radar-viewer',hashlib.sha256(self.token.encode()).hexdigest(),'viewer',
                        frozenset(j.incident for j,_ in incidents),time.time_ns()+3_600_000_000_000)
        candidate = runtime.run('git', 'rev-parse', 'HEAD') if attempt_index else None
        def view_for(source, proof):
            bound = _bind_proof(proof, source.incident, expected_proof_sha256)

            def view():
                result=source.view()
                if attempt_index:
                    from chakravyuh.attempt_proof import read_cases
                    try:
                        result['attempt_cases'] = read_cases(attempt_index, attempt_index_sha256,
                                                             candidate, source.incident)
                    except (OSError, ValueError, KeyError, TypeError):
                        result['attempt_cases'] = {}
                        result['attempt_evidence_unavailable'] = True
                if bound is not None:
                    result['proof']=bound
                result['outcomes']=_outcomes(result,bound)
                return result
            return view
        registered=[Incident(source.incident,source.report,view=view_for(source,proof))
                    for source,proof in incidents]
        self.api=OperatorAPI(directory,accounts=[account],incidents=registered,
                             audit_key=Ed25519PrivateKey.generate(),certificate=pki/'server.crt',
                             private_key=pki/'server.key',port=port,dashboard=True)
        files.write(directory/'viewer-token.txt',self.token.encode())
        files.write(directory/'report.pub',journal.key.public_key().public_bytes_raw())
        self.metadata=dict(endpoint=self.api.origin+'/#seven-layer',credentials=str(directory/'viewer-token.txt'),
                           ca=str(pki/'ca.crt'),report_key=str(directory/'report.pub'),evidence=str(journal.directory),incident=journal.incident,
                           incidents=[source.incident for source,_ in incidents],
                           public_key=str(journal.directory/'observer.pub'),checkpoint=str(journal.directory/'checkpoint.json'),
                           access_lifetime_seconds=3600)
        files.write(directory/'launch.json',self.metadata)
        self.api.start()

    def close(self):
        self.api.close()


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port',type=int,default=0)
    parser.add_argument('--live-root',type=Path,help='explicit approved live-provider ledger; one attempt, no retries')
    parser.add_argument('--start',action='store_true',help='Start immediately (default: press Enter after connecting)')
    parser.add_argument('--replay',type=Path,help='Read an existing capture; no Docker or model calls')
    parser.add_argument('--public-key',type=Path)
    parser.add_argument('--checkpoint',type=Path,help='Owner-pinned signed tail; retain separately for rollback detection')
    parser.add_argument('--attempt-index',type=Path,help='reviewed fresh case selection and adjacent hash-named reports')
    parser.add_argument('--attempt-index-sha256',help='separately checked digest of the attempt selection')
    parser.add_argument('--proof-record',type=Path,
                        help='operator-selected seven-layer proof record; read-only evidence, never an action input')
    parser.add_argument('--proof-record-sha256',
                        help='independently obtained SHA-256 of the proof record in canonical JSON')
    parser.add_argument('--trigger',choices=('model','policy'),default='model',
                        help='model: DRONA recommendation drives the request; '
                             'policy: deterministic contain-first trigger proposes, '
                             'DRONA investigates after containment')
    parser.add_argument('--analysis-fixture',choices=('containment','review_only'),
                        default='containment',
                        help='labelled offline fixture; review_only reproduces a '
                             'review-only recommendation without a provider call')
    args=parser.parse_args()
    if args.replay and args.live_root:parser.error('Replay cannot make a live call')
    if args.replay and (args.trigger!='model' or args.analysis_fixture!='containment'):
        parser.error('Replay uses the recorded capture; trigger/fixture flags apply to a new run')
    if bool(args.replay) != bool(args.public_key and args.checkpoint):
        parser.error('Replay requires --replay, --public-key and --checkpoint together')
    if args.proof_record_sha256 is not None and (
            args.proof_record is None or not _hex_id(args.proof_record_sha256, 64)):
        parser.error('A proof pin requires a proof record and a 64-character lowercase SHA-256')
    if bool(args.attempt_index) != bool(args.attempt_index_sha256):
        parser.error('Fresh case evidence requires both its selection and its independent digest')
    proof_record=None
    if args.proof_record is not None:
        try:
            raw=args.proof_record.read_text()
            if len(raw)>1_000_000:parser.error('proof record exceeds bound')
            proof_record=json.loads(raw)
        except (OSError,ValueError):
            parser.error('proof record is not readable JSON')
        if (not isinstance(proof_record,dict)
                or proof_record.get('component')!='seven-layer-proof-tour'):
            parser.error('proof record is not a seven-layer proof tour')
        try:
            digest(proof_record)
        except (TypeError, ValueError, RecursionError):
            parser.error('proof record is not valid canonical JSON')
    directory=runtime.ROOT/'.local'/('radar-'+uuid.uuid4().hex[:12]);directory.mkdir(mode=0o700)
    if args.replay:
        journal=RadarJournal.replay(args.replay,args.public_key,args.checkpoint)
    else:
        capture=directory/'capture';capture.mkdir(mode=0o700)
        incident = os.environ.get('CHAKRA_FROZEN_INCIDENT') if 'CHAKRA_FROZEN_INPUTS' in os.environ else None
        if incident is not None and not _hex_id(incident, 32):
            parser.error('invalid frozen incident')
        journal=RadarJournal(capture,incident or uuid.uuid4().hex)
    server=RadarServer(journal,directory,args.port,proof_record,
                       expected_proof_sha256=args.proof_record_sha256, attempt_index=args.attempt_index,
                       attempt_index_sha256=args.attempt_index_sha256)
    # SIGTERM takes the same cleanup path as Ctrl-C, including runner finally.
    def stop(*_): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try:
        print(json.dumps(server.metadata),flush=True)
        if not args.replay:
            if not args.start: input('Connect to ChakraView, then press Enter here to run Juice Shop: ')
            from chakravyuh.exhibition_thirdparty import run
            code=run(1,observer=journal.observe,live_root=args.live_root,
                     trigger=args.trigger,analysis_fixture=args.analysis_fixture)
            print('Native run exit: '+str(code)+'; evidence is now historical. Ctrl-C closes ChakraView.',flush=True)
        while True: time.sleep(1)
    except (KeyboardInterrupt,EOFError):
        pass
    finally:
        journal.live=False
        server.close()


if __name__=='__main__': main()
