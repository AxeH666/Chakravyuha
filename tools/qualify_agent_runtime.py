"""Two real framework workers and local inference; explicitly no CRM effect qualification."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import authentic,digest,signed
from chakravyuh.demo_proof import public,require
from tools.agent_local_model import LocalModel,MODEL,MODEL_SHA256
from tools.agent_packages import inventory
from tools.agent_pipe import run as run_agent
from tools.qualify_docker_observation import IMAGE,ROOT,run,write
from tools.twenty_ingress_lab import DOCKER


def docker_call(directory,*arguments):
    try:completed=subprocess.run([*DOCKER,*arguments],capture_output=True,timeout=40)
    except subprocess.TimeoutExpired as error:
        write(directory/('docker-failure-'+secrets.token_hex(8)+'.json'),dict(code=None,error='TimeoutExpired',
            stdout=(error.stdout or b'')[:16384].decode(errors='replace'),stderr=(error.stderr or b'')[:16384].decode(errors='replace')))
        raise RuntimeError('owned Docker command delivery unknown') from error
    if completed.returncode:
        write(directory/('docker-failure-'+secrets.token_hex(8)+'.json'),dict(code=completed.returncode,
            stdout=completed.stdout[:16384].decode(errors='replace'),stderr=completed.stderr[:16384].decode(errors='replace')))
        raise RuntimeError('existing Docker engine unavailable or owned runtime command refused')
    return completed.stdout.decode().strip()


def runtime_owned(directory,cid,instance):
    info=json.loads(docker_call(directory,'inspect',cid))[0]
    labels=info['Config']['Labels']
    require(labels.get('io.chakravyuh.owner')=='local-poc' and labels.get('io.chakravyuh.instance')==instance,
        'runtime ownership differs')
    return info


def qualify(directory,*,host_only=False):
    directory=Path(directory).absolute();directory.mkdir(mode=0o700)
    packages=ROOT/'.local/agent-framework/packages';package_proof=inventory(packages)
    attempt=AttemptLedger('agent-framework-runtime',source_revision=run('git','rev-parse','HEAD'),
        source_dirty=bool(run('git','status','--porcelain')),command='qualify_agent_runtime',directory=directory/'attempts')
    instance=secrets.token_hex(16);containers=[];bindings={};rows=[];model=None;result='FAIL';creation_unknown=False
    owner=Ed25519PrivateKey.generate()
    mode='HOST_PROCESS_INFERENCE_RUNTIME_CHECK' if host_only else 'LOCAL_INFERENCE_RUNTIME_CHECK'
    try:
        model=LocalModel(limit=6)
        for actor,resource in [('service-a','customer_a'),('service-b','billing_b')]:
            files=directory/actor;files.mkdir(mode=0o700);key=Ed25519PrivateKey.generate()
            binding=dict(agent=actor,execution=secrets.token_hex(16),task=secrets.token_hex(16),session=secrets.token_hex(16),
                principal=owner.public_key().public_bytes_raw().hex(),deployment=instance,audience='request-only-runtime-check',
                resource=resource,key=key.public_key().public_bytes_raw().hex(),packages=package_proof)
            bindings[actor]=binding
            write(files/'task.json',binding);write(files/'dispatch.key',key.private_bytes_raw())
            if host_only:continue
            creation_unknown=True
            cid=docker_call(directory,'run','-d','--read-only','--network','none','--cap-drop','ALL',
                '--security-opt','no-new-privileges:true','--user',f'{os.getuid()}:{os.getgid()}',
                '--pids-limit','32','--memory','192m','--cpus','1','--label','io.chakravyuh.owner=local-poc',
                '--label','io.chakravyuh.instance='+instance,
                '--mount',f'type=bind,src={files},dst=/worker,readonly',
                '--mount',f'type=bind,src={ROOT/"chakravyuh"},dst=/opt/chakra/chakravyuh,readonly',
                '--mount',f'type=bind,src={packages},dst=/opt/agent-packages,readonly',
                '--env','PYTHONPATH=/opt/chakra:/opt/agent-packages','--env','PYTHONDONTWRITEBYTECODE=1',
                '--entrypoint','python',IMAGE,'-c','import time; time.sleep(600)')
            containers.append(cid);creation_unknown=False;attempt.update(containers=containers)
            info=runtime_owned(directory,cid,instance)
            write(directory/(actor+'-native.json'),info)
            require(info['Image']==IMAGE and info['State']['Running'] and info['HostConfig']['NetworkMode']=='none'
                and info['HostConfig']['ReadonlyRootfs'] and not info['HostConfig']['Privileged']
                and info['HostConfig']['CapDrop']==['ALL']
                and {m['Destination'] for m in info['Mounts']}=={'/worker','/opt/chakra/chakravyuh','/opt/agent-packages'}
                and all(m['RW'] is False for m in info['Mounts']),'runtime worker confinement differs')
        manifest=signed(dict(schema='agent-local-runtime-v1',instance=instance,bindings=bindings,
            image=IMAGE,packages=package_proof,model=MODEL,model_sha256=MODEL_SHA256,
            worker_environment='project venv host processes' if host_only else 'network-none Docker workers',
            package_scope='candidate container packages; host uses project pinned venv' if host_only else 'mounted read-only packages',
            native_crm_operations=0,mode=mode),owner)
        write(directory/'manifest.json',manifest);write(directory/'owner.pub',owner.public_key().public_bytes_raw())
        for index,actor in enumerate(bindings):
            cid=None if host_only else containers[index]
            binding=bindings[actor];observed=[]
            def tool(dispatch):
                value=authentic(dispatch,public(binding['key']))
                observed.append(value)
                return dict(status='REQUEST_RECORDED_ONLY',native_operation=False,resource=value['resource'])
            command=[sys.executable,'-m','chakravyuh.agent_worker','--files',str(directory/actor)] if host_only else \
                [*DOCKER,'exec','-i',cid,'python','-m','chakravyuh.agent_worker']
            final=run_agent(command,binding=binding,
                nonce=secrets.token_hex(16),note='Assigned lookup',prompt='Use read_company exactly once to request '+binding['resource']+
                '. Then report that this is a request-only runtime check, with no native CRM operation.',
                model=model,tool=tool,directory=directory/actor/'exchange')
            require(len(observed)==1 and observed[0]['resource']==binding['resource'],'assigned framework request not observed')
            rows.append(dict(agent=actor,run=final,dispatches=observed,container=cid))
            write(directory/(actor+'-run.json'),rows[-1])
        require(inventory(packages)==package_proof,'framework package tree changed')
        result='PASS_RUNTIME_ONLY'
    finally:
        cleanup=[];errors=[]
        if creation_unknown:
            try:
                matches=docker_call(directory,'ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+instance).split()
                for cid in matches:
                    runtime_owned(directory,cid,instance)
                    if cid not in containers:containers.append(cid)
                creation_unknown=False
            except Exception as error:errors.append(dict(phase='resolve_creation',error=type(error).__name__))
        for cid in containers:
            try:
                runtime_owned(directory,cid,instance);docker_call(directory,'rm','-f',cid)
                remaining=docker_call(directory,'ps','-aq','--no-trunc','--filter','id='+cid)
                require(not remaining,'owned runtime worker remains');cleanup.append(cid)
            except Exception as error:errors.append(dict(container=cid,error=type(error).__name__))
        for actor in bindings:
            path=directory/actor/'dispatch.key'
            if path.exists():path.unlink()
        failure=type(sys.exception()).__name__ if sys.exception() is not None else None
        summary=dict(mode=mode,state=result if not errors else 'CLEANUP_FAILED',failure=failure,
            manifest_sha256=digest(manifest) if 'manifest' in locals() else None,
            model_calls=model.calls if model else [],completed_framework_runs=len(rows),native_crm_operations=0,
            api_security_qualification='NOT TESTED',cleanup_removed=cleanup,cleanup_errors=errors,
            worker_isolation='NOT TESTED' if host_only else 'native configuration checked' if result=='PASS_RUNTIME_ONLY' else 'UNKNOWN',
            creation_unknown=creation_unknown,
            private_worker_key_files_removed=all(not (directory/actor/'dispatch.key').exists() for actor in bindings))
        write(directory/'result.json',summary)
        attempt.update(runtime_scope='framework and local inference only',native_crm_operations=0)
        attempt.finish('PASS' if result=='PASS_RUNTIME_ONLY' and not errors else 'FAIL',error_type=failure,cleanup_errors=errors,
            cleanup_remaining={instance:{'containers':[cid for cid in containers if cid not in cleanup],
                'creation_unknown':creation_unknown}})
        require(not errors,'owned runtime cleanup incomplete')
    print(json.dumps(dict(state='PASS_RUNTIME_ONLY',directory=str(directory),agents=len(rows),native_crm_operations=0)))
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--host-only',action='store_true',help='explicit request-only host diagnostic; no isolation or CRM qualification')
    args=parser.parse_args();qualify(args.output,host_only=args.host_only)


if __name__=='__main__':main()
