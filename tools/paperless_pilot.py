"""Owner-only stock Paperless deployment/workflow recipe; not an adapter."""

import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import socket
import time
import urllib.parse
import urllib.request
import uuid

from chakravyuh.adapters import docker
from chakravyuh.adapters.registry import lifecycle
from chakravyuh.evidence import digest
from tools import qualify_docker_observation as lab
from tools.application_profiles import application_request,private_json,save_private

SOURCE='35b0439195bbdb87a6d519152e6782abe0720c3b'
SERVICES=('webserver','db','broker')


def synthetic_pdf(marker):
    """One-page text PDF, standard Helvetica, no external generator or image."""
    if not re.fullmatch('[a-f0-9]{32}',marker):raise ValueError('synthetic marker required')
    lines=('Chakravyuh synthetic invoice','AdapterSynthetic '+marker,
           'Customer: Synthetic Lab Account','Description: Local adapter qualification only',
           'Amount: 10.00. No payment or real customer data.')
    text=('BT /F1 12 Tf 72 720 Td '+' 0 -20 Td '.join('('+line+') Tj' for line in lines)+' ET').encode()
    objects=[b'<< /Type /Catalog /Pages 2 0 R >>',b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        b'<< /Length '+str(len(text)).encode()+b' >>\nstream\n'+text+b'\nendstream']
    result=b'%PDF-1.4\n';offsets=[0]
    for index,value in enumerate(objects,1):
        offsets.append(len(result));result+=str(index).encode()+b' 0 obj\n'+value+b'\nendobj\n'
    start=len(result);result+=b'xref\n0 6\n0000000000 65535 f \n'
    result+=b''.join(('%010d 00000 n \n'%value).encode() for value in offsets[1:])
    return result+b'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+str(start).encode()+b'\n%%EOF\n'


class Paperless:
    application='paperless'
    target='webserver'
    grace_seconds=30

    def __init__(self,directory):
        self.directory=Path(directory);self.profile_path=self.directory/'private'/'baseline-profile.json'
        self.profile=private_json(self.profile_path)
        self.deployment=private_json(self.directory/'private'/'deployment.json')
        self.scope={'owner':'adapter-d6','project':self.profile['project'],'deployment_id':self.profile['deployment_id']}
        self.expected_images=self.deployment['image_ids']
        if set(self.expected_images)!=set(SERVICES):raise ValueError('expected Paperless service set required')
        url=urllib.parse.urlsplit(self.profile['origin'])
        if url.scheme!='http' or url.hostname!='127.0.0.1' or url.port is None or url.username or url.password or url.path or url.query or url.fragment:
            raise ValueError('owned loopback origin required')

    @property
    def headers(self):return {'Content-Type':'application/json','Accept':'application/json; version=10','Authorization':'Token '+self.profile['token']}

    @property
    def read_path(self):
        identity=self.profile['document_id']
        if type(identity) is not int or identity<=0:raise ValueError('seed document required')
        return '/api/documents/'+str(identity)+'/'

    def read(self):
        status,body,_,_=application_request(self.profile['origin'],'GET',self.read_path,headers=self.headers)
        correct=status==200 and (body or {}).get('id')==self.profile['document_id'] and body.get('title')==self.profile['document_title']
        return status,correct,None if correct else 'expected_document_mismatch'

    def renew(self):
        account=private_json(self.directory/'private'/'account.json')
        status,body,_,_=application_request(self.profile['origin'],'POST','/api/token/',account,{'Content-Type':'application/json'})
        if status!=200 or not isinstance((body or {}).get('token'),str):raise RuntimeError('normal Paperless token login failed')
        self.profile['token']=body['token'];save_private(self.profile_path,self.profile)
        return {'method':'normal native token login','expiry':'native token has no configured expiry'}

    def upload(self,title,pdf):
        boundary='adapter-'+uuid.uuid4().hex
        payload=('--'+boundary+'\r\nContent-Disposition: form-data; name="title"\r\n\r\n'+title+'\r\n--'+boundary+'\r\nContent-Disposition: form-data; name="document"; filename="synthetic.pdf"\r\nContent-Type: application/pdf\r\n\r\n').encode()+pdf+('\r\n--'+boundary+'--\r\n').encode()
        url=urllib.parse.urlsplit(self.profile['origin']);connection=http.client.HTTPConnection(url.hostname,url.port,timeout=5)
        started=time.monotonic_ns()
        try:
            connection.request('POST','/api/documents/post_document/',payload,dict(self.headers,**{'Content-Type':'multipart/form-data; boundary='+boundary}))
            response=connection.getresponse();raw=response.read(1048577)
            if len(raw)>1048576:raise RuntimeError('bounded upload reply required')
            return response.status,json.loads(raw),(time.monotonic_ns()-started)/1e6
        finally:connection.close()

    def workflows(self,count=5):
        rows=[];self.last_workflows=rows
        for index in range(count):
            marker=uuid.uuid4().hex;title='Adapter qualification '+marker;pdf=synthetic_pdf(marker)
            row={'index':index,'status':'INCOMPLETE','steps':[],'original_sha256':hashlib.sha256(pdf).hexdigest()};rows.append(row)
            started=time.monotonic_ns();status,task,elapsed=self.upload(title,pdf)
            row['steps'].append({'operation':'upload','status':status,'elapsed_ms':elapsed})
            if status!=200 or not isinstance(task,str) or not re.fullmatch('[a-f0-9-]{36}',task):raise RuntimeError('ingestion task not acknowledged')
            row['task_id']=task;row['task_polls']=[];deadline=time.monotonic()+120
            while time.monotonic()<deadline:
                status,body,_,elapsed=application_request(self.profile['origin'],'GET','/api/tasks/?task_id='+task,headers=self.headers)
                tasks=(body or {}).get('results',[]) if isinstance(body,dict) else []
                matches=[t for t in tasks if t.get('task_id')==task]
                state=matches[0].get('status') if len(matches)==1 else 'not_observed'
                row['task_polls'].append({'status':status,'state':state,'elapsed_ms':elapsed})
                if status!=200:raise RuntimeError('ingestion task query failed')
                if state in ('failure','revoked'):raise RuntimeError('native ingestion failed')
                if state=='success':
                    ids=matches[0].get('related_document_ids',[])
                    if len(ids)!=1 or type(ids[0]) is not int:raise RuntimeError('completed task has no unique document')
                    identity=ids[0];break
                time.sleep(.25)
            else:raise RuntimeError('native document processing deadline exceeded')
            row['document_id']=identity;row['ingestion_ms']=(time.monotonic_ns()-started)/1e6
            path='/api/documents/'+str(identity)+'/'
            status,body,_,elapsed=application_request(self.profile['origin'],'GET',path,headers=self.headers)
            correct=status==200 and body.get('id')==identity and body.get('title')==title and marker in ''.join(body.get('content','').split())
            row['steps'].append({'operation':'metadata_and_extracted_text','status':status,'correct':correct,'elapsed_ms':elapsed})
            if not correct:raise RuntimeError('document/text readback failed')
            row['search_polls']=[];deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                status,body,_,elapsed=application_request(self.profile['origin'],'GET','/api/documents/?query='+marker,headers=self.headers)
                correct=status==200 and identity in [r.get('id') for r in (body or {}).get('results',[])]
                row['search_polls'].append({'status':status,'correct':correct,'elapsed_ms':elapsed})
                if correct:break
                if status!=200:raise RuntimeError('document search failed')
                time.sleep(.25)
            else:raise RuntimeError('document never became searchable')
            status,_,raw,elapsed=application_request(self.profile['origin'],'GET',path+'download/?original=true',headers=self.headers)
            correct=status==200 and hashlib.sha256(raw).hexdigest()==row['original_sha256']
            row['steps'].append({'operation':'original_download_digest','status':status,'correct':correct,'elapsed_ms':elapsed})
            if not correct:raise RuntimeError('original PDF digest differs')
            status,_,_,elapsed=application_request(self.profile['origin'],'PATCH',path,{'title':title+' Updated'},self.headers)
            row['steps'].append({'operation':'update_title','status':status,'elapsed_ms':elapsed})
            if status!=200:raise RuntimeError('document metadata update failed')
            status,body,_,elapsed=application_request(self.profile['origin'],'GET',path,headers=self.headers)
            correct=status==200 and body.get('id')==identity and body.get('title')==title+' Updated'
            row['steps'].append({'operation':'title_readback','status':status,'correct':correct,'elapsed_ms':elapsed})
            if not correct:raise RuntimeError('updated document readback failed')
            status,_,_,elapsed=application_request(self.profile['origin'],'GET',path)
            row['steps'].append({'operation':'unauthenticated_read','status':status,'denied':status in (401,403),'elapsed_ms':elapsed})
            if status not in (401,403):raise RuntimeError('native document denial missing')
            row['document_title']=title+' Updated';row['status']='PASS';row['completion_ms']=(time.monotonic_ns()-started)/1e6
        return rows

    def refresh(self):
        engine=docker.Engine();rows=[]
        for service in SERVICES:
            ids=engine.instances(self.scope,service)
            if len(ids)!=1:raise RuntimeError('owned Paperless service cardinality changed')
            info=engine.inspect('workload',ids[0]);docker.binding('workload',info,self.scope)
            if info['Image']!=self.expected_images[service] or not info['State']['Running']:raise RuntimeError('Paperless native binding differs')
            rows.append({'id':info['Id'],'image':info['Image'],'started_at':info['State']['StartedAt'],'service':service})
        self.profile['containers']=rows;save_private(self.profile_path,self.profile);return rows

    def inventory(self):
        self.refresh();engine=docker.Engine();components=[];networks=set();volumes=set()
        for row in self.profile['containers']:
            components.append({'id':row['service'],'kind':'workload','native_id':row['id']});info=engine.inspect('workload',row['id'])
            networks.update(n['NetworkID'] for n in info['NetworkSettings']['Networks'].values())
            volumes.update(m['Name'] for m in info['Mounts'] if m['Type']=='volume')
        for kind,identities,prefix in (('network',networks,'network-'),('storage',volumes,'storage-')):
            for index,identity in enumerate(sorted(identities)):
                docker.binding(kind,engine.inspect(kind,identity),self.scope)
                components.append({'id':prefix+str(index),'kind':kind,'native_id':identity})
        return {'scope':self.scope,'components':components,'relationships':[{'subject':'webserver','relation':'depends_on','object':o,'provenance':'configured'} for o in ('db','broker')]}

    def probe(self,control_origin,control_path):
        path=self.read_path+'download/?original=true'
        status,_,raw,_=application_request(self.profile['origin'],'GET',path,headers=self.headers)
        if status!=200 or hashlib.sha256(raw).hexdigest()!=self.profile['original_sha256'] or not self.read()[1]:raise RuntimeError('expected document unavailable')
        status,_,control,_=application_request(control_origin,'GET',control_path)
        if status!=200:raise RuntimeError('independent control unavailable')
        return {'target':{'url':self.profile['origin']+path,'headers':self.headers,'expected_sha256':hashlib.sha256(raw).hexdigest()},
                'control':{'url':control_origin+control_path,'headers':{},'expected_sha256':hashlib.sha256(control).hexdigest()}}

    def recover(self,registry_path):
        old={r['service']:dict(r) for r in self.profile['containers']};target=old[self.target]
        docker.binding('workload',docker.Engine().inspect('workload',target['id']),self.scope)
        started=time.monotonic_ns()
        with lifecycle(registry_path):lab.run(*self.deployment['compose_command'],'up','-d','--no-deps','--force-recreate','--wait','--wait-timeout','300',self.target,timeout=330)
        current=self.refresh()
        if any(r!=old[r['service']] for r in current if r['service']!=self.target):raise RuntimeError('Paperless recovery changed a sibling')
        identity=next(r['id'] for r in current if r['service']==self.target)
        if identity==target['id']:raise RuntimeError('Paperless recovery did not create a new native identity')
        status,correct,_=self.read()
        if status!=200 or not correct:raise RuntimeError('seed document did not recover')
        status,_,raw,_=application_request(self.profile['origin'],'GET',self.read_path+'download/?original=true',headers=self.headers)
        if status!=200 or hashlib.sha256(raw).hexdigest()!=self.profile['original_sha256']:raise RuntimeError('seed original did not survive recovery')
        return {'elapsed_ms':(time.monotonic_ns()-started)/1e6,'before_native_id':target['id'],'after_native_id':identity,
                'same_record_correct':correct,'original_digest_correct':True,'siblings_unchanged':True}


def deploy(directory,pins):
    """One independent owner deployment, no CHAKRAVYUH runtime mounted."""
    from chakravyuh.attempts import AttemptLedger
    from chakravyuh import runtime
    directory=Path(directory).absolute()
    if directory.exists() or directory.is_symlink() or directory.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError('fresh external owner directory required')
    port=23020
    if any(lo<=port<=hi for lo,hi in runtime.excluded_port_ranges()):raise RuntimeError('Paperless port excluded by Windows')
    with socket.socket() as check:check.bind(('127.0.0.1',port))
    refs={'paperless':'ghcr.io/paperless-ngx/paperless-ngx','postgres':'docker.io/library/postgres','valkey':'docker.io/valkey/valkey'}
    if set(pins)!=set(refs) or any(not re.fullmatch(re.escape(refs[k])+r'@sha256:[a-f0-9]{64}',v['reference']) or v['platform']!='linux/amd64' for k,v in pins.items()):
        raise ValueError('pinned stock images required')
    directory.mkdir(mode=0o700)
    for name in ('private','upstream'):(directory/name).mkdir(mode=0o700)
    lab.FAILURES=directory/'private'
    project=directory.name;instance=uuid.uuid4().hex
    scope={'io.chakravyuh.owner':'adapter-d6','io.chakravyuh.instance':instance}
    record={'status':'INCOMPLETE','project':project,'deployment_id':instance,'release':'v3.5.1','source':SOURCE,'port':port,'pins':pins,'upstream_sha256':{}}
    ledger=AttemptLedger('adapter-D6-owner-deployment',source_revision=lab.run('git','rev-parse','HEAD'),
        source_dirty=bool(lab.run('git','status','--porcelain')),command='stock Paperless deployment',
        directory=Path(__file__).resolve().parents[1]/'.local'/'adapter-d6'/'deployment-attempts')
    record['attempt_id']=ledger.attempt_id;record['tool_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    try:
        for remote,local in (('docker-compose.postgres.yml','compose.yml'),('docker-compose.env','docker-compose.env'),('.env','upstream.env')):
            with urllib.request.urlopen('https://raw.githubusercontent.com/paperless-ngx/paperless-ngx/'+SOURCE+'/docker/compose/'+remote,timeout=30) as response:raw=response.read(1048577)
            if len(raw)>1048576:raise ValueError('bounded upstream recipe required')
            lab.write(directory/'upstream'/local,raw);record['upstream_sha256'][local]=hashlib.sha256(raw).hexdigest()
        account={'username':'adapter-owner','password':secrets.token_urlsafe(32)};save_private(directory/'private'/'account.json',account)
        env={'PAPERLESS_D6_DB_PASSWORD':secrets.token_urlsafe(32),'PAPERLESS_D6_SECRET_KEY':secrets.token_urlsafe(48),'PAPERLESS_D6_ADMIN_PASSWORD':account['password']}
        lab.write(directory/'private'/'deployment.env',''.join(k+'='+v+'\n' for k,v in env.items()).encode())
        origin='http://127.0.0.1:'+str(port)
        override={'services':{},'networks':{'default':{'labels':scope}},'volumes':{k:{'labels':scope} for k in ('data','media','pgdata','redisdata','consume','export')}}
        for service in SERVICES:
            key={'webserver':'paperless','db':'postgres','broker':'valkey'}[service]
            override['services'][service]={'image':pins[key]['reference'],'restart':'no','labels':scope,'cpus':2 if service=='webserver' else 1 if service=='db' else .5,
                'mem_limit':'2g' if service=='webserver' else '512m' if service=='db' else '128m','pids_limit':256}
        override['services']['db']['environment']={'POSTGRES_PASSWORD':'${PAPERLESS_D6_DB_PASSWORD}'}
        override['services']['webserver'].update(stop_grace_period='30s',healthcheck={'start_period':'180s'},
            volumes=['consume:/usr/src/paperless/consume','export:/usr/src/paperless/export'],environment={
            'PAPERLESS_DBPASS':'${PAPERLESS_D6_DB_PASSWORD}','PAPERLESS_SECRET_KEY':'${PAPERLESS_D6_SECRET_KEY}',
            'PAPERLESS_ADMIN_USER':account['username'],'PAPERLESS_ADMIN_PASSWORD':'${PAPERLESS_D6_ADMIN_PASSWORD}',
            'PAPERLESS_ADMIN_MAIL':'adapter-owner@example.invalid','PAPERLESS_URL':origin,'PAPERLESS_TIME_ZONE':'UTC',
            'PAPERLESS_OCR_LANGUAGE':'eng','PAPERLESS_OCR_MODE':'auto','PAPERLESS_TASK_WORKERS':'1','PAPERLESS_THREADS_PER_WORKER':'1',
            'PAPERLESS_ENABLE_UPDATE_CHECK':'false','PAPERLESS_ENABLE_HTTP_REMOTE_USER':'false','PAPERLESS_ENABLE_HTTP_REMOTE_USER_API':'false'})
        lab.write(directory/'override.json',override)
        lab.write(directory/'ports.yml',b'services:\n  webserver:\n    ports: !override\n      - "127.0.0.1:23020:8000"\n')
        command=['docker','compose','--project-name',project,'--env-file',str(directory/'private'/'deployment.env'),'-f',str(directory/'upstream'/'compose.yml'),'-f',str(directory/'override.json'),'-f',str(directory/'ports.yml')]
        images={s:lab.run('docker','image','inspect',override['services'][s]['image'],'--format','{{.Id}}') for s in SERVICES}
        deployment={**record,'compose_command':command,'image_ids':images}
        save_private(directory/'private'/'deployment.json',deployment)
        # Validate merged public surfaces without recording expanded credentials.
        config=json.loads(lab.run(*command,'config','--format','json'))
        ports=config['services']['webserver']['ports']
        if len(ports)!=1 or ports[0].get('host_ip')!='127.0.0.1' or str(ports[0]['published'])!=str(port):raise RuntimeError('Paperless port merge differs')
        for service in SERVICES:
            if config['services'][service].get('restart')!='no':raise RuntimeError('Paperless restart configuration differs')
        if any(m['type']!='volume' for m in config['services']['webserver']['volumes']):raise RuntimeError('unexpected Paperless host bind')
        started=time.monotonic_ns();lab.run(*command,'up','-d','--wait','--wait-timeout','300',timeout=330)
        record['compose_startup_ms']=(time.monotonic_ns()-started)/1e6
        profile={'origin':origin,'project':project,'deployment_id':instance,'containers':[],'token':'','document_id':None}
        save_private(directory/'private'/'baseline-profile.json',profile)
        app=Paperless(directory);record['credential_setup']=app.renew();record['seed_workflow']=app.workflows(1)
        seed=record['seed_workflow'][0];app.profile.update(document_id=seed['document_id'],document_title=seed['document_title'],original_sha256=seed['original_sha256'])
        save_private(app.profile_path,app.profile);record['inventory']=app.inventory();record['seed_read_correct']=app.read()[1]
        record['status']='PASS' if record['seed_read_correct'] else 'FAIL'
    except Exception as error:
        record.update(status='FAIL',error_type=type(error).__name__)
        import traceback
        lab.write(directory/'private'/'deployment-exception.txt',(''.join(traceback.format_tb(error.__traceback__))+type(error).__name__).encode())
        if 'app' in locals():record['partial_workflows']=getattr(app,'last_workflows',[])
    finally:
        if 'deployment' in locals():
            deployment['status']=record['status']
            save_private(directory/'private'/'deployment.json',deployment)
        save_private(directory/'private'/'deployment-result.json',record)
        ledger.update(status=record['status'],finished_ns=time.time_ns(),evidence_sha256=digest(record),retained_application=True)
    return record
