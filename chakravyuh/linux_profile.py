"""Read-only platform qualification preflight and fixed, serialized native profile.

A compatible host is permission to measure, never a portable-security PASS.
"""
import argparse
import json
import hashlib
import importlib.metadata
import tomllib
import os
from pathlib import Path
import platform
import sys
import uuid
from chakravyuh import runtime
from chakravyuh.evidence import canonical

PROFILE = 'standard-linux-v1'
# Reuse the same component probes and counts; no reduced portable cohort.
PROBES = ('resource','pressure','escape','escape_fault','trap','trap_fault',
          'world','world_fault','session','router','treasury','supervisor',
          'backup','artifact','drona','benign','adaptive','rotation','pqc')
UNRESOLVED = {
    'independent_custody':'NOT TESTED: requires an independently controlled destination and recovery/tamper proof',
    'daemon_restart':'NOT TESTED: requires a separately approved dedicated daemon; never restart a shared daemon',
    'pid1_signal':'NOT TESTED: repeat the retained PR14 bare-container signal diagnostic on the selected host',
    'socket_destruction':'NOT TESTED until retained socket positive controls and native readback are reviewed; exit code alone is insufficient',
    'live_provider':'NOT TESTED: PA-01 provider/data/budget approval remains required',
    'full_scorecard':'INCOMPLETE: new platform cohorts require their own reviewed input catalogue; never pool WSL/Linux results',
}


def assess(facts):
    reasons = []
    for name in ('host_system','host_kernel','docker_kernel','docker_os','endpoint_kind','source_revision'):
        if not isinstance(facts.get(name),str) or not facts[name].strip(): reasons.append(name+' unavailable')
    if facts.get('host_system') != 'Linux': reasons.append('Linux host required')
    combined = ' '.join(str(facts.get(k,'')) for k in ('host_kernel','docker_kernel','docker_os')).lower()
    if any(word in combined for word in ('microsoft','wsl','docker desktop')): reasons.append('WSL/Desktop is not standard-Linux qualification')
    if facts.get('host_kernel') != facts.get('docker_kernel'): reasons.append('host/daemon kernel mismatch; local native daemon required')
    if facts.get('endpoint_kind') != 'unix': reasons.append('local Unix Docker endpoint required')
    if facts.get('cgroup_version') != '2': reasons.append('cgroup v2 required')
    options = facts.get('security_options',[])
    if not isinstance(options,list) or not any(isinstance(x,str) and 'seccomp' in x for x in options): reasons.append('seccomp capability unavailable')
    if facts.get('source_dirty') is not False: reasons.append('clean committed source required')
    if facts.get('tooling_pinned') is not True: reasons.append('pinned repository tooling unavailable')
    if facts.get('suite_active') is not False: reasons.append('native suite active or unreconciled')
    return dict(profile=PROFILE,eligible=not reasons,preflight='READY_TO_MEASURE' if not reasons else 'BLOCKED',
                reasons=reasons,facts=facts,platform_qualification='NOT TESTED',product_acceptance='INCOMPLETE',
                external_requirements=UNRESOLVED.copy())


def tooling():
    try:
        raw=(runtime.ROOT/'uv.lock').read_bytes();lock=tomllib.loads(raw.decode())
        expected={p['name']:p['version'] for p in lock['package'] if 'version' in p}
        installed={name:importlib.metadata.version(name) for name in ('cryptography','psycopg','psycopg-binary','psycopg-pool')}
        return dict(verified=all(expected.get(k)==v for k,v in installed.items()) and (runtime.ROOT/'.venv/bin/python').is_file(),
                    installed=installed,lock_sha256=hashlib.sha256(raw).hexdigest(),python=platform.python_version())
    except (OSError,ValueError,KeyError,importlib.metadata.PackageNotFoundError):return {'verified':False}


def preflight():
    versions=tooling()
    facts = dict(host_system=platform.system(),host_kernel=platform.release(),source_revision=runtime.run('git','rev-parse','HEAD'),
                 source_dirty=bool(runtime.run('git','status','--porcelain')),
                 tooling_pinned=versions['verified'],tooling=versions,
                 suite_active=(runtime.ROOT/'.local/native-suite-active.json').exists())
    try:
        engine = runtime.preflight()
        context_endpoint=lambda:json.loads(runtime.run('docker','context','inspect','--format','{{json .Endpoints.docker.Host}}'))
        endpoint = context_endpoint() if os.environ.get('DOCKER_CONTEXT') else (os.environ.get('DOCKER_HOST') or context_endpoint())
        facts.update(docker_kernel=engine['kernel'],docker_os=engine['os'],docker_version=engine['engine'],
                     cgroup_version=engine['cgroup_version'],security_options=engine['security_options'],
                     endpoint_kind='unix' if endpoint.startswith('unix://') else 'nonlocal')
    except (runtime.RuntimeFailure,ValueError,TypeError,AttributeError) as error:
        facts['runtime_error_type']=type(error).__name__
    try: facts['host_lsm'] = Path('/sys/kernel/security/lsm').read_text().strip()
    except OSError: facts['host_lsm'] = 'UNKNOWN (not readable)'
    facts['firewall_scope']='Only owned container namespace rules are observed by escape probes; no host/global rules read or changed'
    return assess(facts)


def plan():
    from chakravyuh.scenario_runner import PROBES as commands
    return dict(profile=PROFILE,probes=[{'name':name,'command':['.venv/bin/python','-m','chakravyuh.'+commands[name][0],*commands[name][1:]]} for name in PROBES],
        execution='Sequential shared native lease, fixed 3600-second child deadlines, no retries, exact new-fixture cleanup verification',
        platform_qualification='NOT TESTED',external_requirements=UNRESOLVED.copy())


def main():
    os.umask(0o077);parser=argparse.ArgumentParser();parser.add_argument('command',choices=('preflight','plan','run'))
    args=parser.parse_args()
    if args.command=='plan': print(canonical(plan()).decode());return 0
    if args.command=='preflight':
        result=preflight();print(canonical(result).decode());return 0 if result['eligible'] else 2
    # Runner performs a fresh preflight before acquiring its native lease.
    from chakravyuh.scenario_runner import Runner
    runner=Runner(runtime.ROOT/'.local/linux-validation')
    try: job=runner.start_platform(uuid.uuid4().hex)
    except ValueError as error:
        print(canonical(dict(profile=PROFILE,state='BLOCKED',reason=str(error),platform_qualification='NOT TESTED')).decode());return 2
    print(canonical({'run_id':job['run_id'],'state':'running'}).decode(),flush=True);runner.close()
    result=runner.export(job['run_id']);print(canonical(result).decode())
    # Collection may pass; external qualification prerequisites remain incomplete.
    return 1


if __name__=='__main__':sys.exit(main())
