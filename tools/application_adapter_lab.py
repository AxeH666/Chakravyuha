"""Reusable owner fixture for independently deployed Docker application pilots.

Only helper/client resources are created here. Application deployment and
recovery remain owner operations outside the adapter and its action surface.
"""

import json
import os
from pathlib import Path
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker,registry,workload as w,report as r
from chakravyuh.evidence import canonical,digest
from tools import qualify_docker_observation as lab

ROOT=Path(__file__).resolve().parents[1]
IMAGE='chakravyuh-evidence@sha256:265680bc684a1ad4d8607902f134dc734816652d15c077ee47ad9bfef32f7386'


class AdapterLab:
    def __init__(self,directory,inventory,*,target,grace_seconds,enable_stop=True):
        self.directory=Path(directory).absolute();self.directory.mkdir(mode=0o700)
        for name in ('config','journal','pki','broker','authority'):(self.directory/name).mkdir(mode=0o700)
        self.instance,self.system,self.adapter=uuid.uuid4().hex,uuid.uuid4().hex,uuid.uuid4().hex
        self.target,self.grace,self.enable_stop=target,grace_seconds,enable_stop
        self.keys={name:Ed25519PrivateKey.generate() for name in ('owner','observation','broker','operator','verifier','receipt')}
        self.registrations,self.windows,self.revision=[],[],0
        self.containers,self.clients,self.network=[],{},None
        self.broker=None;self.transport=self.Transport(self)
        self.capture=r.Capture(self.directory/'broker'/'capture.sqlite',Ed25519PrivateKey.generate())
        self.report_key=Ed25519PrivateKey.generate()
        self.registration=None
        self.scope=inventory['scope']
        self.cleanup=None
        lab.FAILURES=self.directory
        for name,key in self.keys.items():
            lab.write(self.directory/'authority'/(name+'.key'),key.private_bytes_raw())
        self.registry=registry.Registry(self.directory/'config'/'registry.sqlite',self.keys['owner'].public_key())
        self.rules=w.Windows(self.registry)
        self.common=['--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
            '--user','1000:1000','--pids-limit','32','--memory','128m','--memory-swap','128m','--cpus','0.5',
            '--label','io.chakravyuh.owner=local-poc','--label','io.chakravyuh.instance='+self.instance,
            '--mount','type=bind,src='+str(ROOT/'chakravyuh')+',dst=/opt/chakra/chakravyuh,readonly',
            '--mount','type=bind,src='+str(ROOT/'runtime')+',dst=/opt/chakra/runtime,readonly']
        try:self.start(inventory)
        except Exception:
            self.close()
            raise

    class Transport:
        def __init__(self,owner):self.owner,self.calls,self.drop=owner,0,False
        def dispatch(self,ticket):
            self.calls+=1
            self.last_ticket=ticket
            status,value=self.owner.rpc('broker','/dispatch',{'operation':'stop','ticket':ticket})
            if status!=200 or self.drop:raise OSError('helper reply refused or deliberately dropped')
            return value
        def status(self,request_id):
            status,value=self.owner.rpc('broker','/dispatch',{'operation':'status','request_id':request_id})
            if status!=200:raise OSError('helper result unavailable')
            return value

    def start(self,inventory):
        lab.pki(self.directory/'pki',roles=('server','observer','verifier','broker','outsider'))
        for name in ('observation','receipt'):
            lab.write(self.directory/'pki'/'server'/(name+'.key'),self.keys[name].private_bytes_raw())
        for name in ('owner','broker','operator','verifier'):
            lab.write(self.directory/'config'/(name+'.pub'),self.keys[name].public_key().public_bytes_raw())
        self.enroll(inventory)
        self.network=lab.run('docker','network','create','--internal','--label','io.chakravyuh.owner=local-poc',
            '--label','io.chakravyuh.instance='+self.instance,'adapter-app-'+self.instance[:12])
        command=['--entrypoint','python',IMAGE,'-m','runtime.docker_adapter_host','--registry','/config/registry.sqlite',
            '--owner-public','/config/owner.pub','--system',self.system,'--keys','/keys','--state','/state']
        if self.enable_stop:
            command+=['--enable-stop','--broker-public','/config/broker.pub','--operator-public','/config/operator.pub',
                      '--verifier-public','/config/verifier.pub']
        helper=lab.run('docker','run','-d',*self.common,'--network',self.network,'--network-alias','adapter-host',
            '--group-add',str(os.stat('/var/run/docker.sock').st_gid),
            '--mount','type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock',
            '--mount','type=bind,src='+str(self.directory/'config')+',dst=/config,readonly',
            '--mount','type=bind,src='+str(self.directory/'pki'/'server')+',dst=/keys,readonly',
            '--mount','type=bind,src='+str(self.directory/'journal')+',dst=/state',*command)
        self.containers.append(helper);self.helper=helper
        for role in ('observer','verifier','broker','outsider'):
            cid=lab.run('docker','run','-d',*self.common,'--network',self.network,
                '--mount','type=bind,src='+str(self.directory/'pki'/role)+',dst=/keys,readonly',
                '--entrypoint','python',IMAGE,'-c','import time;time.sleep(7200)')
            self.containers.append(cid);self.clients[role]=cid
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            try:
                status,_=self.rpc('observer','/observe',{'operation':'describe'})
                if status==200:break
            except Exception:time.sleep(.25)
        else:raise RuntimeError('application adapter helper unavailable')
        self.broker=w.WorkloadBroker(self.directory/'broker'/'broker.sqlite',key=self.keys['broker'],
            evidence_key=self.keys['observation'].public_key(),operator_key=self.keys['operator'].public_key(),
            registry=self.registry,verifier_key=self.keys['verifier'].public_key(),transport=self.transport,
            receipt_key=self.keys['receipt'].public_key())
        self.observations=docker.ObservationLog(self.directory/'journal'/'observations.sqlite',self.keys['observation'])

    def rpc(self,role,route,body):
        script='''import json,sys,http.client
from pathlib import Path
from chakravyuh.adapters.docker import client_context
v=json.load(sys.stdin)
c=http.client.HTTPSConnection('adapter-host',8443,context=client_context(Path('/keys')),timeout=140)
c.request('POST',v['route'],json.dumps(v['body']),{'Content-Type':'application/json'})
r=c.getresponse();print(json.dumps([r.status,json.loads(r.read(65537))]));c.close()
'''
        return json.loads(lab.run('docker','exec','-i',self.clients[role],'python','-c',script,
            input=canonical({'route':route,'body':body}),timeout=145))

    def observe(self,component,role='verifier'):
        status,value=self.rpc(role,'/observe',{'operation':'observe','component':component})
        if status!=200:raise RuntimeError('application native read unavailable')
        docker.verify_observation(value,self.keys['observation'].public_key(),self.registration)
        return value

    def observe_all(self):
        components=[c['id'] for c in self.registration['value']['components']]
        script='''import json,sys,http.client
from pathlib import Path
from chakravyuh.adapters.docker import client_context
context=client_context(Path('/keys'));result=[]
for component in json.load(sys.stdin):
 c=http.client.HTTPSConnection('adapter-host',8443,context=context,timeout=5)
 c.request('POST','/observe',json.dumps({'operation':'observe','component':component}),{'Content-Type':'application/json'})
 r=c.getresponse();value=json.loads(r.read(16385));status=r.status;c.close()
 if status!=200:raise RuntimeError('registered native sample unavailable')
 result.append(value)
print(json.dumps(result))
'''
        events=json.loads(lab.run('docker','exec','-i',self.clients['observer'],'python','-c',script,
            input=canonical(components),timeout=15))
        if len(events)!=len(components):raise RuntimeError('native coverage incomplete')
        values=[docker.verify_observation(e,self.keys['observation'].public_key(),self.registration) for e in events]
        for envelope in events:self.broker.ingest(envelope)
        return 200,all(v['identity']=='matched' for v in values),None

    def counters(self):
        roles={self.helper:'adapter/helper',**{cid:'adapter/'+role for role,cid in self.clients.items()}}
        result=[]
        for cid,role in roles.items():
            info=lab.owned(cid,self.instance)
            result.append({'id':cid,'service':role,'image':info['Image'],'started_at':info['State']['StartedAt']})
        return result

    def enroll(self,inventory):
        self.revision+=1
        self.registration=docker.enroll(self.registry,engine=docker.Engine(),owner_key=self.keys['owner'],
            system_id=self.system,adapter_id=self.adapter,revision=self.revision,scope=inventory['scope'],
            components=inventory['components'],relationships=inventory['relationships'])
        self.registrations.append(self.registration)
        self.capture.record('registration',self.registration)
        return self.registration

    def prepare(self,probe_config):
        probe=w.Probe(probe_config)
        component=next(c for c in self.registration['value']['components'] if c['id']==self.target)
        now=time.time_ns()
        rule={'schema':'workload-window-v1','window_id':uuid.uuid4().hex,'system_id':self.system,'revision':self.revision,
            'registration_sha256':digest(self.registration),'component_id':self.target,'native_id':component['native_id'],
            'binding_sha256':component['binding_sha256'],'starts_ns':now,'expires_ns':now+600_000_000_000,
            'grace_seconds':self.grace,'probe_config_sha256':probe.identity,'exclusive_lifecycle':True,'policy':w.POLICY_ID}
        window=w.sign(rule,self.keys['owner'],w.WINDOW_DOMAIN);self.rules.enroll(window)
        self.windows.append(window);self.capture.record('window',window)
        self.verifier=w.WorkloadVerifier(key=self.keys['verifier'],observation_public=self.keys['observation'].public_key(),
            registration=self.registration,observer=self.observe,probe=probe)
        observed=self.observe(self.target,'observer')
        preflight=self.verifier.preflight(window,observed)
        self.capture.record('preflight',preflight)
        payload={k:rule[k] for k in ('system_id','revision','registration_sha256','component_id','native_id','binding_sha256','window_id')}
        payload.update(action='stop_registered_workload',evidence_id=self.broker.ingest(observed),preflight_id=self.broker.ingest(preflight))
        self.actions=r.WorkloadActions(self.broker,self.verifier,self.capture)
        self.payload=payload
        return payload

    def approve(self,payload=None):
        payload=payload or self.payload
        result=self.broker.propose(payload)
        if result['state']!='awaiting_approval':raise RuntimeError('application request not eligible')
        approval=w.sign({'request_id':result['request_id'],'policy':w.POLICY_ID,
            'expires_ns':time.time_ns()+55_000_000_000},self.keys['operator'],w.APPROVAL_DOMAIN)
        self.actions.approve(result['request_id'],approval)
        return result['request_id'],approval

    def retire(self):
        with self.registry.connect() as db:
            windows=[row[0] for row in db.execute('SELECT id FROM workload_windows WHERE active=1')]
            active=db.execute('SELECT revision FROM active WHERE system=?',(self.system,)).fetchone()
        for identity in windows:self.rules.retire(identity)
        if active:self.registry.retire(self.system,active[0])

    def report(self):
        owner=r.AdapterReport(incident_id=self.system,keys={name:key.public_key() for name,key in self.keys.items()},
            registrations=self.registrations,observation_loader=self.observations.entries,
            broker_loader=self.broker.journal,broker_checkpoint=self.broker.journal_checkpoint,
            capture=self.capture,report_key=self.report_key)
        artifact=owner()
        return {'report':artifact,'pinned_tails':owner.last_tails,'public_trust':{
            'incident_id':self.system,'keys':{k:v.public_key().public_bytes_raw().hex() for k,v in self.keys.items()},
            'capture_public':self.capture.key.public_key().public_bytes_raw().hex(),
            'report_public':self.report_key.public_key().public_bytes_raw().hex(),'registrations':self.registrations}}

    def close(self):
        errors=[]
        retirement=None
        try:self.retire()
        except Exception as error:errors.append(type(error).__name__)
        else:
            with self.registry.connect() as db:
                retirement={'active_windows':db.execute('SELECT count(*) FROM workload_windows WHERE active=1').fetchone()[0],
                            'active_registrations':db.execute('SELECT count(*) FROM active').fetchone()[0]}
        if self.broker is not None:self.broker.db.close()
        try:
            created=lab.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+self.instance).split()
        except Exception as error:created=[];errors.append(type(error).__name__)
        for cid in reversed(list(dict.fromkeys(self.containers+created))):
            try:lab.owned(cid,self.instance);lab.run('docker','rm','-f',cid)
            except Exception as error:errors.append(type(error).__name__)
        owned_networks=lab.run('docker','network','ls','-q','--no-trunc','--filter','label=io.chakravyuh.instance='+self.instance).split()
        for network in dict.fromkeys(([self.network] if self.network else [])+owned_networks):
            try:
                info=json.loads(lab.run('docker','network','inspect',network))[0]
                if info['Labels'].get('io.chakravyuh.instance')!=self.instance or info['Labels'].get('io.chakravyuh.owner')!='local-poc':raise RuntimeError('helper network ownership differs')
                lab.run('docker','network','rm',network)
            except Exception as error:errors.append(type(error).__name__)
        remaining=lab.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+self.instance).split()
        networks=lab.run('docker','network','ls','-q','--filter','label=io.chakravyuh.instance='+self.instance).split()
        self.cleanup={'errors':errors,'retirement':retirement,'remaining_containers':remaining,'remaining_networks':networks}
        if errors or remaining or networks:raise RuntimeError('application adapter fixture cleanup incomplete')
        return self.cleanup
