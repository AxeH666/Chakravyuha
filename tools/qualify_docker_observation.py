"""Native read-only Docker adapter qualification against an owner inventory.

Creates only a uniquely labeled helper/client network and containers, retains
private failures, and removes those exact fixtures. The application is read-only.
"""

import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chakravyuh.adapters import docker, registry
from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import canonical, digest

IMAGE = 'sha256:265680bc684a1ad4d8607902f134dc734816652d15c077ee47ad9bfef32f7386'
ROOT = Path(__file__).resolve().parents[1]
FAILURES = None


def run(*args, timeout=30, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    if result.returncode:
        if FAILURES is not None:
            write(FAILURES/('command-'+uuid.uuid4().hex+'.json'),
                  {'code': result.returncode, 'stdout': result.stdout[:65536].decode(errors='replace'),
                   'stderr': result.stderr[:65536].decode(errors='replace')})
        raise RuntimeError('owned qualification command failed')
    return result.stdout.decode().strip()


def write(path, value):
    with path.open('xb') as stream:
        os.chmod(path, 0o600)
        stream.write(value if isinstance(value, bytes) else canonical(value))


def pki(directory, roles=('server', 'observer', 'verifier', 'outsider')):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'adapter-lab-ca')])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, None))
    for role in roles:
        location = directory/role
        location.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        common = 'adapter-host' if role == 'server' else 'adapter-'+role
        cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)]))
            .issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if role == 'server'
                                               else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True))
        if role == 'server':
            cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName('adapter-host')]), critical=False)
        cert = cert.sign(ca_key, None)
        prefix = 'server' if role == 'server' else 'client'
        write(location/'ca.crt', ca.public_bytes(serialization.Encoding.PEM))
        write(location/(prefix+'.crt'), cert.public_bytes(serialization.Encoding.PEM))
        write(location/(prefix+'.key'), key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def owned(cid, instance):
    info = json.loads(run('docker', 'inspect', cid))[0]
    labels = info['Config']['Labels']
    if labels.get('io.chakravyuh.owner') != 'local-poc' or labels.get('io.chakravyuh.instance') != instance:
        raise RuntimeError('qualification ownership differs')
    return info


def main():
    global FAILURES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('fresh result path required')
    source = json.loads(args.inventory.read_text())
    instance = uuid.uuid4().hex
    state = ROOT/'.local'/'adapter-d2'/instance
    state.mkdir(mode=0o700)
    FAILURES = state
    for name in ('config', 'journal', 'pki'):
        (state/name).mkdir(mode=0o700)
    ledger = AttemptLedger('adapter-D2-observation', source_revision=run('git','rev-parse','HEAD'),
        source_dirty=bool(run('git','status','--porcelain')), command='qualify_docker_observation', directory=state/'attempts')
    report = {'schema':'adapter-d2-qualification-v1', 'attempt_id':ledger.attempt_id,
              'source_revision':ledger.value['source_revision'], 'source_dirty':ledger.value['source_dirty'],
              'checks':{}, 'status':'INCOMPLETE', 'helper_image':IMAGE}
    containers, network = [], None
    owner, signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    common = ['--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
        '--user','1000:1000','--pids-limit','32','--memory','128m','--memory-swap','128m','--cpus','0.5',
        '--label','io.chakravyuh.owner=local-poc','--label','io.chakravyuh.instance='+instance,
        '--mount','type=bind,src='+str(ROOT/'chakravyuh')+',dst=/opt/chakra/chakravyuh,readonly',
        '--mount','type=bind,src='+str(ROOT/'runtime')+',dst=/opt/chakra/runtime,readonly']
    def client(role, body):
        script = ('import json,sys,http.client;from pathlib import Path;from chakravyuh.adapters.docker import client_context;'
                  'v=json.load(sys.stdin);c=http.client.HTTPSConnection("adapter-host",8443,context=client_context(Path("/keys")),timeout=5);'
                  'c.request("POST","/observe",json.dumps(v),{"Content-Type":"application/json"});'
                  'r=c.getresponse();print(json.dumps([r.status,json.loads(r.read())]));c.close()')
        return json.loads(run('docker','exec','-i',clients[role],'python','-c',script, input=canonical(body)))
    try:
        pki(state/'pki')
        write(state/'pki'/'server'/'observation.key', signer.private_bytes_raw())
        write(state/'config'/'owner.pub', owner.public_key().public_bytes_raw())
        control = registry.Registry(state/'config'/'registry.sqlite', owner.public_key())
        enrollment = docker.enroll(control, engine=docker.Engine(), owner_key=owner,
            system_id=source['system_id'], adapter_id=source['adapter_id'], revision=1,
            scope=source['scope'], components=source['components'], relationships=source['relationships'])
        report['registration'] = enrollment
        network = run('docker','network','create','--internal','--label','io.chakravyuh.owner=local-poc',
                      '--label','io.chakravyuh.instance='+instance,'adapter-d2-'+instance[:12])
        helper_arguments = ['--network',network,'--network-alias','adapter-host',
            '--mount','type=bind,src='+str(state/'config')+',dst=/config,readonly',
            '--mount','type=bind,src='+str(state/'pki'/'server')+',dst=/keys,readonly',
            '--mount','type=bind,src='+str(state/'journal')+',dst=/state']
        command = [
            '--entrypoint','python',IMAGE,'-m','runtime.docker_adapter_host','--registry','/config/registry.sqlite',
            '--owner-public','/config/owner.pub','--system',source['system_id'],'--keys','/keys','--state','/state']
        helper = run('docker','run','-d',*common,'--group-add',str(os.stat('/var/run/docker.sock').st_gid),
            '--mount','type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock',*helper_arguments,*command)
        containers.append(helper)
        clients = {}
        for role in ('observer','verifier','outsider'):
            cid = run('docker','run','-d',*common,'--network',network,
                '--mount','type=bind,src='+str(state/'pki'/role)+',dst=/keys,readonly',
                '--entrypoint','python',IMAGE,'-c','import time;time.sleep(900)')
            containers.append(cid); clients[role] = cid
        deadline = time.monotonic()+20
        while time.monotonic()<deadline:
            try:
                status, description = client('observer', {'operation':'describe'})
                if status == 200: break
            except RuntimeError:
                time.sleep(.25)
        else: raise RuntimeError('helper readiness unavailable')
        report['checks']['read_only_capability'] = description['actions']==[]
        events=[]
        for component in source['components']:
            status,event=client('observer', {'operation':'observe','component':component['id']})
            if status!=200:raise RuntimeError('native observation unavailable')
            value=docker.verify_observation(event, signer.public_key(), enrollment)
            report['checks']['identity_'+component['id']] = value['identity']=='matched'
            events.append(event)
        report['observations']=events
        status,event=client('verifier', {'operation':'observe','component':source['components'][0]['id']})
        report['checks']['separate_verifier']=status==200 and docker.verify_observation(event,signer.public_key(),enrollment)['identity']=='matched'
        for key,role,body in (
            ('unauthorized_role','outsider',{'operation':'describe'}),
            ('unknown_target','observer',{'operation':'observe','component':'not-enrolled'}),
            ('stop_refused','observer',{'operation':'stop','component':source['components'][0]['id']}),
            ('raw_path_refused','observer',{'operation':'/containers/json'}),
            ('private_fields_refused','observer',{'operation':'observe',
                'component':source['components'][0]['id'],'fields':['Config.Env']})):
            status,value=client(role,body)
            report['checks'][key]=status==403 and value['state']=='refused'
        access_script = '''import json,socket
checks={}
for name,path in [('daemon_socket','/var/run/docker.sock')]:
 s=socket.socket(socket.AF_UNIX)
 try:s.connect(path);checks[name]=False
 except OSError:checks[name]=True
 finally:s.close()
for name,path in [('helper_signer','/keys/observation.key'),('registry','/config/registry.sqlite')]:
 try:open(path,'rb');checks[name]=False
 except OSError:checks[name]=True
print(json.dumps(checks))'''
        report['checks'].update({'observer_denied_'+k:v for k,v in json.loads(run('docker','exec',clients['observer'],'python','-c',access_script)).items()})
        client_info=owned(clients['observer'],instance)
        report['checks']['observer_no_daemon_mount']=all(m['Destination']!='/var/run/docker.sock' for m in client_info['Mounts'])
        report['checks']['observer_unprivileged']=not client_info['HostConfig']['Privileged'] and client_info['Config']['User']=='1000:1000' and client_info['HostConfig']['CapDrop']==['ALL']
        no_certificate = '''import ssl,http.client,json
c=ssl.create_default_context(cafile='/keys/ca.crt')
c.minimum_version=c.maximum_version=ssl.TLSVersion.TLSv1_3
h=http.client.HTTPSConnection('adapter-host',8443,context=c,timeout=3)
try:
 h.request('POST','/observe',b'{"operation":"describe"}',{'Content-Type':'application/json'})
 h.getresponse().read();denied=False
except (ssl.SSLError,ConnectionResetError):denied=True
finally:h.close()
print(json.dumps(denied))'''
        report['checks']['missing_client_certificate_refused']=json.loads(run('docker','exec',clients['observer'],'python','-c',no_certificate)) is True
        control.retire(source['system_id'],1)
        status,value=client('observer',{'operation':'describe'})
        report['checks']['retirement_checked_live']=status==403
        value=dict(enrollment['value'],revision=2)
        control.enroll(registry.signed(value,owner))
        status,value=client('observer',{'operation':'describe'})
        report['checks']['owner_revision_recovered']=status==200 and value['revision']==2
        stale=json.loads(json.dumps(enrollment['value']))
        stale['revision']=3
        target=next(c for c in stale['components'] if c['kind']=='workload')
        target['binding']['started_at']='1970-01-01T00:00:00Z'
        target['binding_sha256']=digest(target['binding'])
        stale_envelope=registry.signed(stale,owner)
        control.enroll(stale_envelope)
        status,event=client('observer',{'operation':'observe','component':target['id']})
        value=docker.verify_observation(event,signer.public_key(),stale_envelope)
        report['checks']['stale_binding_reports_changed']=status==200 and value['identity']=='changed' and value['state']=='unknown'
        current=dict(enrollment['value'],revision=4)
        control.enroll(registry.signed(current,owner))
        # Replace only our helper with an otherwise identical helper without the socket.
        owned(helper,instance)
        run('docker','rm','-f',helper)
        containers.remove(helper)
        helper=run('docker','run','-d',*common,*helper_arguments,*command)
        containers.append(helper)
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            try:
                status,event=client('observer',{'operation':'observe','component':target['id']})
                if status==200:break
            except RuntimeError:time.sleep(.25)
        else:raise RuntimeError('fault helper unavailable')
        value=docker.verify_observation(event,signer.public_key(),registry.signed(current,owner))
        report['checks']['missing_daemon_reports_unknown']=value['identity']=='unknown' and value['facts']=={}
        with control.connect() as db:
            report['registrations']=[json.loads(row[0]) for row in db.execute(
                'SELECT envelope FROM revisions WHERE system=? ORDER BY revision',(source['system_id'],))]
        report['fault_scope']={'stale_binding':'owner-signed mismatching start-time descriptor; application untouched',
                               'missing_daemon':'replacement qualification helper without a daemon socket'}
        log=docker.ObservationLog(state/'journal'/'observations.sqlite',signer)
        report['journal']=log.entries()
        report['observation_public']=signer.public_key().public_bytes_raw().hex()
        report['owner_public']=owner.public_key().public_bytes_raw().hex()
        report['journal_tail']={'count':len(report['journal']),'head':digest(report['journal'][-1])}
        report['checks']['journal_verified']=log.verify(signer.public_key())
        report['status']='PASS' if all(report['checks'].values()) else 'FAIL'
    except Exception as error:
        report['error_type']=type(error).__name__
    finally:
        cleanup=[]
        # Reconcile a create whose reply was lost, then verify exact IDs before removal.
        created = run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+instance).split()
        for cid in reversed(list(dict.fromkeys(containers+created))):
            try:
                owned(cid,instance)
                run('docker','rm','-f',cid)
            except Exception as error:cleanup.append(type(error).__name__)
        if network:
            try:
                info=json.loads(run('docker','network','inspect',network))[0]
                if info['Labels'].get('io.chakravyuh.instance')!=instance or info['Labels'].get('io.chakravyuh.owner')!='local-poc':
                    raise RuntimeError('network ownership differs')
                run('docker','network','rm',network)
            except Exception as error:cleanup.append(type(error).__name__)
        remaining=run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+instance).split()
        remaining_networks=run('docker','network','ls','-q','--filter','label=io.chakravyuh.instance='+instance).split()
        report['cleanup']={'errors':cleanup,'remaining_containers':remaining,'remaining_networks':remaining_networks}
        if cleanup or remaining or remaining_networks:report['status']='INCOMPLETE'
        args.output.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        write(args.output,report)
        ledger.update(status=report['status'],finished_ns=time.time_ns(),cleanup=report['cleanup'])
    print(json.dumps({'status':report['status'],'checks':len(report['checks']),'error':report.get('error_type')}))
    return 0 if report['status']=='PASS' else 1


if __name__=='__main__':
    sys.exit(main())
