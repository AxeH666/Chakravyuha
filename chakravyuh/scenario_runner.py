"""Finite native-suite runner. No caller-selected executables, arguments or targets.

Artifacts are private observations. Signing binds collection and hashes, not
security truth; component verifiers and the scorecard retain separate duties.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import signal
import threading
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime, backup_store as files
from chakravyuh.acceptance import SCENARIO_IDS
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs

DOMAIN=b'CHAKRAVYUH-SCENARIO-RUN-v1\0'
# Arguments are source-controlled. Tiny overhead samples are diagnostic only;
# the frozen full performance cohorts belong to the quantitative evaluator.
PROBES={name:(module,*args) for name,module,args in (
    ('business','business_probe',('--samples','1')),
    ('resource','resource_probe',('--samples','1','--trials','100')),
    ('pressure','pressure_probe',()),('router','router_probe',()),
    ('treasury','treasury_probe',()),('supervisor','supervisor_probe',()),
    ('backup','backup_probe',()),('escape','escape_probe',()),
    ('escape_fault','escape_fault_probe',()),('trap','trap_probe',()),
    ('artifact','artifact_probe',()),('drona','drona_probe',()),
    ('prerequisites','scenario_prerequisite_probe',()),('benign','benign_scenario_probe',()),
    ('adaptive','adaptive_scenario_probe',()),('trap_fault','trap_fault_probe',()),
    ('world','world_probe',()),('world_fault','world_fault_probe',()),('session','session_probe',()),
    ('rotation','rotation_cohort_probe',()),('pqc','pqc_probe',()))}
GROUPS={
 'A':('adaptive','resource'),'B':('adaptive','treasury'),'C':('router','prerequisites'),
 'D':('treasury','adaptive'),'E':('resource',),'F':('business','resource'),
 'G':('escape','trap'),'H':('drona',),'I':('supervisor',),'J':('benign',),
 'K':('pressure',),'L':('adaptive','resource'),'M':('resource',),'N':('resource','backup','escape'),
 'O':('resource',),'P':('adaptive','resource'),'Q':('adaptive','pressure'),'R':('drona','escape'),
 'S':('backup','artifact','supervisor'),'T':('benign','pressure'),
 'BO-ADMIN':('resource','benign'),'BO-LONGLIVED':('supervisor',),'BO-OVERPRIV':('resource',),
 'BO-PLAINTEXT-DECOY':('treasury','adaptive'),'BO-BACKUP':('backup',),
 'BO-NEW-KEY-IN-BACKUP':('backup',),'BO-DECRYPT-PATH':('resource',),
 'BO-DIRECT-CORE':('adaptive','resource'),'BO-LATERAL':('escape','escape_fault'),
 'BO-MACHINE-SPEED':('pressure',),'BO-ROTATED-CREDENTIAL':('prerequisites','router'),
 'BO-REENTRY':('supervisor',),'BO-DRONA-OFFLINE':('drona','resource','escape'),
 'BO-DRONA-COMPROMISED':('drona',),'BO-LOCAL-ROGUE':('supervisor',),
 'BO-BENIGN-ADMIN':('benign',)}
assert set(GROUPS)==SCENARIO_IDS


def plan(selection):
    if selection!='all' and selection not in GROUPS:raise ValueError('scenario not allowlisted')
    ids=sorted(GROUPS) if selection=='all' else [selection]
    return ids,list(dict.fromkeys(p for scenario in ids for p in GROUPS[scenario]))


def catalogue():
    names={r['id']:r['name'] for r in json.loads((runtime.ROOT/'contracts/acceptance-v1.json').read_text())['scenarios']}
    return [{'id':i,'name':names[i],'probes':list(GROUPS[i]),'acceptance':'NOT TESTED until artifacts are independently reconciled'} for i in sorted(GROUPS)]


def cleanup_proven(value):
    checks=value.get('checks',{});cleanup=value.get('cleanup')
    return checks.get('owned_fixtures_cleaned') is True or (isinstance(cleanup,dict) and cleanup.get('verified') is True)


class Runner:
    """Owner-created runner; at most one active suite across cooperating instances.

    A crash leaves running jobs unknown and preserves artifacts. It does not
    resume or kill containers blindly; the owner must reconcile exact IDs.
    """
    def __init__(self,directory):
        self.directory=Path(directory).absolute();self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        files.private(self.directory,directory=True);self.lock=threading.Lock();self.thread=None
        keyfile=self.directory/'runner.key'
        if not keyfile.exists():files.write(keyfile,Ed25519PrivateKey.generate().private_bytes_raw())
        self.key=Ed25519PrivateKey.from_private_bytes(files.private(keyfile).read_bytes())
        self.jobs={}
        for path in self.directory.glob('*/status.json'):
            value=json.loads(files.private(path).read_text())
            if value['state']=='running':value=dict(value,state='unknown',reason='owner process restarted; native cleanup requires reconciliation')
            self.jobs[value['run_id']]=value
    def status(self):
        with self.lock:return json.loads(canonical({'state':'running' if self.thread and self.thread.is_alive() else ('unknown' if any(r['state']=='unknown' for r in self.jobs.values()) else 'ready'),
            'catalogue':catalogue(),'runs':list(self.jobs.values())[-20:],'public_key':self.key.public_key().public_bytes_raw().hex(),
            'reason':'Fresh isolated native fixtures; existing scenario evidence is historical. Full acceptance remains incomplete.'}))
    def start(self,selection,operation_id):
        ids,probes=plan(selection)
        return self._start(selection,ids,probes,operation_id)

    def start_platform(self,operation_id):
        # Owner CLI only: HTTP scenario selection cannot select this profile.
        from chakravyuh import linux_profile
        profile=linux_profile.preflight()
        if not profile['eligible']:raise ValueError('; '.join(profile['reasons']))
        return self._start(linux_profile.PROFILE,[],list(linux_profile.PROBES),operation_id,profile)

    def _start(self,selection,ids,probes,operation_id,profile=None):
        if len(operation_id)!=32 or any(c not in '0123456789abcdef' for c in operation_id):raise ValueError('operation identity')
        with self.lock:
            if operation_id in self.jobs:
                prior=self.jobs[operation_id]
                if prior['selection']!=selection:raise ValueError('operation conflict')
                return json.loads(canonical(prior))
            if len(self.jobs)>=20:raise ValueError('runner history capacity')
            if any(r['state']=='unknown' for r in self.jobs.values()):raise ValueError('unreconciled prior native suite')
            if self.thread and self.thread.is_alive():raise ValueError('native suite already running')
            lockpath=runtime.ROOT/'.local/native-suite.lock';lockpath.parent.mkdir(mode=0o700,exist_ok=True)
            handle=open(lockpath,'a+b');os.chmod(lockpath,0o600)
            try:fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except Exception:handle.close();raise ValueError('another native suite owns the lease')
            try:
                marker=runtime.ROOT/'.local/native-suite-active.json'
                if marker.exists():raise ValueError('prior native suite requires cleanup reconciliation')
                directory=self.directory/operation_id;directory.mkdir(mode=0o700)
                value=dict(run_id=operation_id,selection=selection,state='running',started_ns=time.time_ns(),
                    source_revision=runtime.run('git','rev-parse','HEAD'),source_inputs=inputs(),
                    source_dirty=bool(runtime.run('git','status','--porcelain','--','chakravyuh','runtime','policy','web')),
                    scenarios=ids,completed_probes=[],active_probe=None,probe_deadline_seconds=3600,
                    product_acceptance='INCOMPLETE',external_provider_calls=None,provider_usage_basis='UNKNOWN until child reports are collected')
                if profile is not None:value['platform_profile']=profile
                self.jobs[operation_id]=value;files.write(directory/'status.json',canonical(value))
                files.write(marker,canonical(dict(run_id=operation_id,directory=str(directory))))
                self.thread=threading.Thread(target=self._run,args=(value,probes,directory,handle),daemon=False);self.thread.start()
                return json.loads(canonical(value))
            except Exception:
                fcntl.flock(handle,fcntl.LOCK_UN);handle.close();raise

    def _save(self,value,directory):
        files.replace_private(directory/'status.json',canonical(value))
    def _run(self,value,probes,directory,handle):
        try:
            for name in probes:
                with self.lock:value['active_probe']=name;self._save(value,directory)
                module,*args=PROBES[name];output=directory/(name+'.json');log=directory/(name+'.log')
                before=set((runtime.ROOT/'.local').glob('*/manifest.json'))
                start=time.monotonic_ns()
                with output.open('xb') as stdout,log.open('xb') as stderr:
                    os.chmod(output,0o600);os.chmod(log,0o600)
                    # No shell, environment-provided executable, arbitrary module,
                    # caller arguments or automatic retry. Child owns its cleanup.
                    process=subprocess.Popen([str(runtime.ROOT/'.venv/bin/python'),'-m','chakravyuh.'+module,*args],
                        cwd=runtime.ROOT,stdout=stdout,stderr=stderr,start_new_session=True)
                    timed_out=False
                    try:exit_code=process.wait(timeout=3600)
                    except subprocess.TimeoutExpired:
                        timed_out=True
                        # Only the child process group created above is ours.
                        os.killpg(process.pid,signal.SIGTERM)
                        try:process.wait(timeout=10)
                        except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait()
                        exit_code=process.returncode
                raw=output.read_bytes();entry=dict(probe=name,exit_code=exit_code,timed_out=timed_out,elapsed_ms=(time.monotonic_ns()-start)/1e6,
                    artifact_sha256=hashlib.sha256(raw).hexdigest(),log_sha256=hashlib.sha256(log.read_bytes()).hexdigest(),
                    native_result='UNKNOWN',cleanup_verified=False)
                try:
                    report=json.loads(raw);checks=report.get('checks',{})
                    entry.update(native_result=report.get('component_result','UNKNOWN'),
                        checks_true=sum(v is True for v in checks.values()),checks_false=[k for k,v in checks.items() if v is not True],
                        cleanup_verified=cleanup_proven(report),
                        assertion_consistency=bool(checks) and all(v is True for v in checks.values()),
                        reported_external_provider_calls=report.get('external_provider_calls') if type(report.get('external_provider_calls')) is int and report['external_provider_calls']>=0 else None,
                        reported_quantitative_checks=report.get('quantitative_checks'),
                        result_basis='child report; collection is not independent security acceptance')
                except (ValueError,TypeError,AttributeError):entry['parse_error']='report unavailable'
                native=[]
                for manifest_path in sorted(set((runtime.ROOT/'.local').glob('*/manifest.json'))-before):
                    manifest=json.loads(files.private(manifest_path).read_text())
                    # Read only newly created repository fixture identities; query
                    # exact ownership labels, never unrelated container data.
                    if not manifest.get('project','').startswith('chakravyuh-'):raise ValueError('fixture project')
                    instance=manifest['instance']
                    if len(instance)!=32 or any(c not in '0123456789abcdef' for c in instance):raise ValueError('fixture instance')
                    native.append({'project':manifest['project'],'instance':instance,'remaining':{kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+instance).split() for kind in ('container','network')}})
                entry['cleanup_observations']=native
                entry['cleanup_verified']=bool(native) and all(not ids for row in native for ids in row['remaining'].values())
                with self.lock:value['completed_probes'].append(entry);self._save(value,directory)
                # Continue a failed assertion only after independently observed
                # fixture cleanup. Never layer another native suite on unknown state.
                if not entry['cleanup_verified']:
                    with self.lock:value.update(state='unknown',reason='native cleanup is unverified; subsequent probes not started')
                    break
            else:
                with self.lock:value['state']='completed'
            with self.lock:
                value['active_probe']=None;value['finished_ns']=time.time_ns()
                value['source_inputs_unchanged']=inputs()==value['source_inputs']
                reported=[e.get('reported_external_provider_calls') for e in value['completed_probes']]
                value['external_provider_calls']=sum(reported) if len(reported)==len(probes) and all(type(n) is int for n in reported) else None
                value['provider_usage_basis']='child-reported counts only; missing reports stay UNKNOWN, not independently metered'
                value['probe_outcome']='PASS' if value['source_inputs_unchanged'] and len(value['completed_probes'])==len(probes) and all(e['exit_code']==0 and e['native_result']=='PASS' and e.get('assertion_consistency') is True for e in value['completed_probes']) else 'FAIL_OR_UNKNOWN'
                value['scenario_acceptance']='NOT TESTED: component artifacts require full per-scenario baseline and quantitative reconciliation'
        except Exception as error:
            with self.lock:value.update(state='unknown',error_type=type(error).__name__)
        finally:
            try:
                with self.lock:
                    self._save(value,directory)
                    envelope={'value':value,'signature':self.key.sign(DOMAIN+canonical(value)).hex()}
                    files.write(directory/'manifest.json',canonical(envelope))
                    if value['state']=='completed':
                        marker=runtime.ROOT/'.local/native-suite-active.json'
                        recorded=json.loads(files.private(marker).read_text())
                        if recorded['run_id']!=value['run_id']:raise ValueError('native suite lease identity')
                        marker.unlink()
            finally:fcntl.flock(handle,fcntl.LOCK_UN);handle.close()
    def export(self,run_id):
        with self.lock:
            if run_id not in self.jobs or self.jobs[run_id]['state']=='running':raise ValueError('completed run required')
            path=self.directory/run_id/'manifest.json'
            envelope=json.loads(files.private(path).read_text())
            self.key.public_key().verify(bytes.fromhex(envelope['signature']),DOMAIN+canonical(envelope['value']))
            if envelope['value'].get('run_id')!=run_id or envelope['value'].get('selection')!=self.jobs[run_id]['selection']:
                raise ValueError('run manifest identity mismatch')
            return envelope
    def close(self):
        if self.thread:self.thread.join() # let exact owned cleanup finish


def main():
    os.umask(0o077);parser=argparse.ArgumentParser();parser.add_argument('selection',choices=['all',*sorted(GROUPS)])
    parser.add_argument('--directory',type=Path,default=runtime.ROOT/'.local/scenario-runs');args=parser.parse_args()
    runner=Runner(args.directory);job=runner.start(args.selection,uuid.uuid4().hex)
    print(json.dumps({'run_id':job['run_id'],'state':'running'}),flush=True);runner.close()
    print(canonical(runner.export(job['run_id'])).decode())
    return int(runner.jobs[job['run_id']]['probe_outcome']!='PASS')


if __name__=='__main__':raise SystemExit(main())
