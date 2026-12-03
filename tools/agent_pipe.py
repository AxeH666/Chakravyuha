"""Authenticate a disconnected framework worker and dispatch through trusted tools."""
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time
from uuid import UUID

from chakravyuh.agent_worker import FRAMEWORK_VERSION,LIMIT
from chakravyuh.demo_proof import public,require
from chakravyuh.evidence import authentic,canonical,digest


def run(command,*,binding,nonce,note,prompt,model,tool,directory,guard=lambda:None,forward_packet=False,
        resource_profile='twenty-company-v1'):
    if resource_profile not in {'twenty-company-v1','protected-api-v1'}:
        raise ValueError('unknown trusted resource profile')
    allowed_resources={'customer_a','billing_b'} | ({'customer_b'} if resource_profile=='protected-api-v1' else set())
    directory=Path(directory);directory.mkdir(mode=0o700)
    log_path=directory/'pipe.jsonl'
    def log(value):
        with open(log_path,'ab',opener=lambda p,f:os.open(p,f,0o600)) as stream:stream.write(canonical(value)+b'\n')
    packets=[];dispatches=[];model_calls=0;until=time.monotonic()+85
    with open(directory/'stderr.log','xb') as errors:
        os.chmod(directory/'stderr.log',0o600)
        process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors,bufsize=0)
        try:
            def send(value):
                raw=canonical(value)+b'\n'
                require(len(raw)<=LIMIT,'bounded parent reply required')
                process.stdin.write(raw);process.stdin.flush()
            send(dict(nonce=nonce,note=note,prompt=prompt))
            sequence=0
            while True:
                guard();remaining=until-time.monotonic();require(remaining>0,'framework execution deadline')
                # Do not block readline after the first byte. Read to a complete,
                # bounded line under the same deadline, including a partial writer.
                raw=bytearray()
                while not raw.endswith(b'\n'):
                    remaining=until-time.monotonic();require(remaining>0,'framework pipe deadline')
                    require(select.select([process.stdout],[],[],remaining)[0],'framework pipe timeout')
                    value=os.read(process.stdout.fileno(),1);require(value,'framework pipe closed early')
                    raw.extend(value);require(len(raw)<=LIMIT,'framework pipe capacity')
                message=json.loads(raw);log(message);guard()
                require(time.monotonic()<until,'framework execution deadline')
                if message.get('kind')=='complete':
                    require(set(message)=={'kind','packet'},'finite framework completion envelope required')
                    final=authentic(message['packet'],public(binding['key']))
                    require(set(final)=={'schema','framework','version','binding','execution','task','nonce','state','model_calls','framework_run_id',
                        'tool_dispatches','pipe_records','output_sha256'},'finite framework completion required')
                    require(final['schema']=='agent-framework-run-v1' and final['framework']=='pydantic-ai-slim'
                        and final['version']==FRAMEWORK_VERSION and final['state']=='completed'
                        and final['binding']==digest(binding) and str(UUID(final['framework_run_id']))==final['framework_run_id']
                        and final['execution']==binding['execution'] and final['task']==binding['task']
                        and final['nonce']==nonce and type(final['model_calls']) is int and final['model_calls']==model_calls
                        and 1<=model_calls<=3 and final['tool_dispatches']==dispatches and len(dispatches)==1
                        and final['pipe_records']==packets and isinstance(final['output_sha256'],str)
                        and re.fullmatch('[a-f0-9]{64}',final['output_sha256']),'framework completion/source join differs')
                    require(process.wait(timeout=5)==0,'framework worker exit failed')
                    return message['packet']
                require(message.get('kind')=='request' and set(message)=={'kind','packet'},'framework execution failed')
                value=authentic(message['packet'],public(binding['key']));sequence+=1
                require(set(value)=={'schema','binding','execution','task','nonce','sequence','kind','payload'}
                    and value['schema']=='agent-pipe-v1' and value['execution']==binding['execution']
                    and value['binding']==digest(binding)
                    and value['task']==binding['task'] and value['nonce']==nonce
                    and type(value['sequence']) is int and value['sequence']==sequence and sequence<=5,
                    'framework caller/session/sequence differs')
                packets.append(digest(message['packet']))
                if sequence==1:
                    require(value['kind']=='lifecycle' and value['payload']==dict(state='started',framework='pydantic-ai-slim',version=FRAMEWORK_VERSION),
                        'framework start provenance required')
                    answer=dict(state='recorded')
                elif value['kind']=='model':
                    model_calls+=1;require(model_calls<=3,'framework model budget exceeded')
                    answer=model(value['payload'])
                elif value['kind']=='tool':
                    require(not dispatches,'one tool operation per frozen task execution')
                    dispatch=authentic(value['payload'],public(binding['key']))
                    require(set(dispatch)=={'execution','task','nonce','note','resource','action'}
                        and dispatch['execution']==binding['execution'] and dispatch['task']==binding['task']
                        and dispatch['nonce']==nonce and dispatch['note']==note and dispatch['action']=='read'
                        and dispatch['resource'] in allowed_resources,'framework tool dispatch differs')
                    guard();require(time.monotonic()<until,'framework tool expired')
                    dispatches.append(digest(value['payload']))
                    answer=(tool(value['payload'],request_packet=message['packet'])
                            if forward_packet else tool(value['payload']))
                else:raise ValueError('unsupported framework capability')
                guard();require(time.monotonic()<until,'framework reply expired');send(answer)
        except BaseException as error:
            log(dict(kind='parent_failed',error=type(error).__name__,model_calls=model_calls,tool_attempts=len(dispatches)))
            raise
        finally:
            # This closes the local transport process. For docker exec this alone
            # does not establish child termination; the owned fixture cleanup is
            # separately responsible for removing the isolated worker container.
            if process.poll() is None:process.kill()
            process.wait();process.stdin.close();process.stdout.close()
