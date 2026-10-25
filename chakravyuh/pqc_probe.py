"""Real two-container supported-endpoint PQC proof, with exact owned cleanup."""
import hashlib
import json
import os
import subprocess
import sys
import uuid
from chakravyuh import runtime
from chakravyuh.pqc_endpoint import encode, decode
from chakravyuh.resource_probe import inputs


def run():
    os.umask(0o077)
    report = dict(component='supported-endpoint-pqc',component_result='FAIL',checks={},endpoints={},
                  source_revision=runtime.run('git','rev-parse','HEAD'),source_inputs=inputs(),
                  source_dirty=bool(runtime.run('git','status','--porcelain','--','chakravyuh','runtime','tests','.dockerignore')),
                  product_acceptance='INCOMPLETE',external_provider_calls=0)
    manifest = runtime.bootstrap('chakravyuh-pqc-'+uuid.uuid4().hex[:8])
    report['project'] = manifest['project']; checks = report['checks']
    def check(name, result):
        checks[name] = bool(result)
        if not result: raise AssertionError(name)
    def call(cid, operation, data, reject=False):
        runtime.ensure_owned(manifest,cid)
        p = subprocess.run(['docker','exec','-i',cid,'python','pqc_endpoint.py',operation],
                           input=json.dumps(data),capture_output=True,text=True,timeout=15)
        value = json.loads(p.stdout)
        if reject: return p.returncode == 1 and value == {'error':'endpoint request rejected'}
        if p.returncode: raise RuntimeError('endpoint failed')
        return value
    def mutate(value):
        data = bytearray(decode(value,4096)); data[0] ^= 1; return encode(data)
    try:
        report['environment'] = runtime.preflight()
        image = runtime.run('docker','image','inspect','chakravyuh-pqc:pr24','--format','{{.Id}}')
        report['image_id'] = image; ids = {}
        for role in ('signer','recipient'):
            cid = runtime.run('docker','run','-d','--name',manifest['project']+'-'+role,
                '--label','io.chakravyuh.owner='+runtime.OWNER,'--label','io.chakravyuh.instance='+manifest['instance'],
                '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                '--user',f"{manifest['uid']}:{manifest['gid']}",'--memory','128m','--memory-swap','128m',
                '--cpus','0.5','--pids-limit','32','--restart','no','--log-driver','none','--ulimit','core=0',
                '--tmpfs',f"/work:rw,noexec,nosuid,nodev,size=8m,mode=700,uid={manifest['uid']},gid={manifest['gid']}",
                '--tmpfs',f"/tmp:rw,noexec,nosuid,nodev,size=8m,mode=700,uid={manifest['uid']},gid={manifest['gid']}",
                '--env','PQC_ROLE='+role,image)
            ids[role] = cid; info = runtime.ensure_owned(manifest,cid); host = info['HostConfig']
            check(role+'_native_isolation',info['State']['Running'] and host['NetworkMode']=='none'
                and host['ReadonlyRootfs'] and host['CapDrop']==['ALL'] and 'no-new-privileges:true' in host['SecurityOpt']
                and host['Memory']==134217728 and host['MemorySwap']==134217728 and host['PidsLimit']==32
                and host['NanoCpus']==500000000 and not host['Privileged'] and not host['Binds']
                and host['RestartPolicy']['Name']=='no' and host['LogConfig']['Type']=='none'
                and not info['NetworkSettings']['Ports'] and info['Image']==image)
            report['endpoints'][role] = {'container_id':cid,'limits':{k:host[k] for k in ('NetworkMode','Memory','MemorySwap','NanoCpus','PidsLimit','ReadonlyRootfs','Tmpfs')}}
        a,b = ids['signer'],ids['recipient']; pa,pb = call(a,'init',{}),call(b,'init',{})
        check('peer_keys_pinned',call(a,'bind',pb)['bound'] and call(b,'bind',pa)['bound'])
        for role,cid in ids.items():
            info = call(cid,'info',{}); report['endpoints'][role]['toolkit'] = info
            check(role+'_toolkit_and_private_seed',info['cryptography']=='50.0.2' and info['openssl'].startswith('OpenSSL 4.0.3 ')
                  and info['seed_mode']=='0o600' and info['uid']==manifest['uid'] and info['peer_bound'])
            check(role+'_no_private_export',call(cid,'export',{},True))
            check(role+'_no_key_overwrite',call(cid,'init',{},True))
        check('peer_cannot_rebind',call(a,'bind',pb,True) and call(b,'bind',pa,True))
        message, context = encode(b'CHAKRAVYUH synthetic artifact v1'), encode(b'supported-endpoint-demo')
        signature = call(a,'sign',dict(message=message,context=context,wrong_key=False))['signature']
        def verify(m=message,c=context,s=signature):return call(b,'verify',dict(message=m,context=c,signature=s))['verified']
        check('valid_signature',verify())
        check('changed_message_rejected',not verify(m=mutate(message)))
        check('changed_signature_rejected',not verify(s=mutate(signature)))
        check('changed_context_rejected',not verify(c=mutate(context)))
        wrong = call(a,'sign',dict(message=message,context=context,wrong_key=True))['signature']
        check('wrong_signing_key_rejected',not verify(s=wrong))
        check('signature_positive_after_negatives',verify())
        kem = call(a,'encapsulate',dict(message=message))
        def confirm(ciphertext=kem['ciphertext'],tag=kem['tag'],m=message,wrong=False):
            return call(b,'confirm',dict(message=m,ciphertext=ciphertext,tag=tag,wrong_key=wrong))['confirmed']
        check('kem_shared_key_confirmed',confirm())
        check('corrupted_ciphertext_not_authenticated',not confirm(ciphertext=mutate(kem['ciphertext'])))
        check('wrong_recipient_not_authenticated',not confirm(wrong=True))
        check('changed_confirmation_message_rejected',not confirm(m=mutate(message)))
        check('changed_confirmation_tag_rejected',not confirm(tag=mutate(kem['tag'])))
        check('kem_positive_after_negatives',confirm())
        check('role_separation',call(b,'sign',dict(message=message,context=context,wrong_key=False),True))
        report['public_artifact_hashes'] = {k:hashlib.sha256(decode(v,4096)).hexdigest() for k,v in
            dict(signer_public=pa['public_key'],recipient_public=pb['public_key'],signature=signature,**kem).items()}
        report['proof_scope'] = 'Owner-mediated public artifacts between network-disabled containers; ML-DSA signature and ML-KEM HMAC key confirmation only. No private key/shared secret export, PQC TLS, Vault replacement, FIPS validation or platform-wide PQC claim.'
    except Exception as exc:
        report['error_type'] = type(exc).__name__
    finally:
        try:
            owned = runtime.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+manifest['instance']).split()
            for cid in owned:
                runtime.ensure_owned(manifest,cid); runtime.run('docker','rm','-f',cid)
            checks['owned_cleanup'] = not runtime.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+manifest['instance'])
        except Exception as exc:
            checks['owned_cleanup'] = False; report['cleanup_error_type'] = type(exc).__name__
    if checks and all(checks.values()) and 'error_type' not in report: report['component_result']='PASS'
    print(json.dumps(report,indent=2)); return report['component_result']=='PASS'


if __name__ == '__main__': sys.exit(0 if run() else 1)
