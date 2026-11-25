"""Owner-only application recipes/oracles for adapter qualification.

This is test tooling. Runtime adapters have no application-name branches and
never receive application credentials. Profiles/secrets stay in private files.
"""

import http.client
import json
import os
from pathlib import Path
import time
import urllib.parse
import uuid

from chakravyuh.adapters import docker
from chakravyuh.evidence import canonical,digest
from tools import qualify_docker_adapter as baseline
from tools import qualify_docker_observation as lab


def private_json(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_uid!=os.getuid() or path.stat().st_mode&0o077:
        raise ValueError('private owner input required')
    return json.loads(path.read_bytes())


def save_private(path,value):
    path=Path(path)
    temporary=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    lab.write(temporary,value)
    os.replace(temporary,path)


def application_request(origin,method,path,payload=None,headers=None,timeout=2):
    url=urllib.parse.urlsplit(origin)
    if (url.scheme!='http' or url.hostname!='127.0.0.1' or url.username or url.password
            or url.path or url.query or url.fragment or url.port is None):
        raise ValueError('owned loopback origin required')
    connection=http.client.HTTPConnection(url.hostname,url.port,timeout=timeout)
    started=time.monotonic_ns()
    try:
        connection.request(method,path,None if payload is None else canonical(payload),headers or {})
        response=connection.getresponse()
        raw=response.read(1048577)
        if len(raw)>1048576:raise ValueError('bounded application response')
        try:body=json.loads(raw)
        except (ValueError,UnicodeError):body=None
        return response.status,body,raw,(time.monotonic_ns()-started)/1e6
    finally:connection.close()


class Twenty:
    application='twenty'
    target='server'
    grace_seconds=120

    def __init__(self, directory):
        self.directory=Path(directory)
        self.profile_path=self.directory/'private'/'baseline-profile.json'
        self.profile=baseline.load_profile(self.profile_path)
        self.deployment=private_json(self.directory/'private'/'deployment.json')
        self.scope={'owner':'adapter-d1','deployment_id':self.profile['deployment_id'],'project':self.profile['project']}
        self.expected_images={row['service']:row['image'] for row in self.profile['containers']}
        self.notes=[]

    @property
    def headers(self):return {'Content-Type':'application/json','Authorization':'Bearer '+self.profile['token']}

    @property
    def read_path(self):return '/rest/companies/'+self.profile['company_id']

    def read(self):return baseline.read_company(self.profile)

    def renew(self):
        account=private_json(self.directory/'private'/'account.json')
        def mutation(query,variables):
            status,body,_,_=application_request(self.profile['origin'],'POST','/metadata',{'query':query,'variables':variables},
                               {'Content-Type':'application/json'})
            if status!=200 or not body or body.get('errors'):raise RuntimeError('normal application login failed')
            return body['data']
        login=mutation('mutation($email:String!,$password:String!,$origin:String!){getLoginTokenFromCredentials(email:$email,password:$password,origin:$origin){loginToken{token expiresAt}}}',
            {'email':account['email'],'password':account['password'],'origin':self.profile['origin']})
        tokens=mutation('mutation($login:String!,$origin:String!){getAuthTokensFromLoginToken(loginToken:$login,origin:$origin){tokens{accessOrWorkspaceAgnosticToken{token expiresAt} refreshToken{token expiresAt}}}}',
            {'login':login['getLoginTokenFromCredentials']['loginToken']['token'],'origin':self.profile['origin']})
        session=tokens['getAuthTokensFromLoginToken']['tokens']
        self.profile['token']=session['accessOrWorkspaceAgnosticToken']['token']
        save_private(self.directory/'private'/'session-d5.json',session)
        save_private(self.profile_path,self.profile)
        return {'method':'normal credential login','access_expiry':session['accessOrWorkspaceAgnosticToken']['expiresAt']}

    def workflows(self,count=5):
        records=[]
        self.last_workflows=records
        for index in range(count):
            name='Adapter qualification '+uuid.uuid4().hex[:12]
            row={'index':index,'steps':[],'status':'INCOMPLETE'};records.append(row)
            status,body,_,elapsed=application_request(self.profile['origin'],'POST','/rest/companies',{'name':name},self.headers)
            row['steps'].append({'operation':'create_company','status':status,'elapsed_ms':elapsed})
            candidates=[v for v in (body or {}).get('data',{}).values() if isinstance(v,dict) and v.get('name')==name and v.get('id')]
            if status not in (200,201) or len(candidates)!=1:raise RuntimeError('company create response unverified')
            identity=candidates[0]['id'];row['company_id']=identity
            for operation,method,path,data,expected in (
                ('read','GET','/rest/companies/'+identity,None,name),
                ('update','PATCH','/rest/companies/'+identity,{'name':name+' Updated'},None),
                ('readback','GET','/rest/companies/'+identity,None,name+' Updated')):
                status,body,_,elapsed=application_request(self.profile['origin'],method,path,data,self.headers)
                correct=status==200
                if expected is not None:
                    company=(body or {}).get('data',{}).get('company',{})
                    correct=correct and company.get('id')==identity and company.get('name')==expected
                row['steps'].append({'operation':operation,'status':status,'elapsed_ms':elapsed,'correct':correct})
                if not correct:raise RuntimeError('business workflow mismatch')
            denied,_,_,elapsed=application_request(self.profile['origin'],'GET','/rest/companies/'+identity)
            row['steps'].append({'operation':'unauthenticated_read','status':denied,'elapsed_ms':elapsed,'denied':denied in (401,403)})
            if denied not in (401,403):raise RuntimeError('native application denial missing')
            row['status']='PASS'
        return records

    def refresh(self):
        engine=docker.Engine();rows=[]
        for service in ('server','worker','db','redis'):
            ids=engine.instances(self.scope,service)
            if len(ids)!=1:raise RuntimeError('owned application service cardinality changed')
            info=engine.inspect('workload',ids[0])
            docker.binding('workload',info,self.scope)
            if info['Image']!=self.expected_images[service] or not info['State']['Running']:
                raise RuntimeError('application image/state differs')
            rows.append({'id':info['Id'],'image':info['Image'],'started_at':info['State']['StartedAt'],'service':service})
        self.profile['containers']=rows
        save_private(self.profile_path,self.profile)
        return rows

    def inventory(self):
        self.refresh()
        engine=docker.Engine();components=[];networks=set();volumes=set()
        for row in self.profile['containers']:
            components.append({'id':row['service'],'kind':'workload','native_id':row['id']})
            info=engine.inspect('workload',row['id'])
            networks.update(n['NetworkID'] for n in info['NetworkSettings']['Networks'].values())
            volumes.update(m['Name'] for m in info['Mounts'] if m['Type']=='volume')
        for index,identity in enumerate(sorted(networks)):
            docker.binding('network',engine.inspect('network',identity),self.scope)
            components.append({'id':'network-'+str(index),'kind':'network','native_id':identity})
        for index,identity in enumerate(sorted(volumes)):
            docker.binding('storage',engine.inspect('storage',identity),self.scope)
            components.append({'id':'storage-'+str(index),'kind':'storage','native_id':identity})
        relationships=[{'subject':subject,'relation':'depends_on','object':obj,'provenance':'configured'}
            for subject,obj in (('server','db'),('server','redis'),('worker','server'),('worker','db'),('worker','redis'))]
        return {'scope':self.scope,'components':components,'relationships':relationships}

    def probe(self,control_origin,control_path):
        status,body,raw,_=application_request(self.profile['origin'],'GET',self.read_path,headers=self.headers)
        if status!=200 or not self.read()[1]:raise RuntimeError('expected company read unavailable')
        status,_,control,_=application_request(control_origin,'GET',control_path)
        if status!=200:raise RuntimeError('independent application control unavailable')
        import hashlib
        return {'target':{'url':self.profile['origin']+self.read_path,'headers':self.headers,'expected_sha256':hashlib.sha256(raw).hexdigest()},
                'control':{'url':control_origin+control_path,'headers':{},'expected_sha256':hashlib.sha256(control).hexdigest()}}

    def recover(self,registry_path):
        from chakravyuh.adapters.registry import lifecycle
        old={row['service']:dict(row) for row in self.profile['containers']}
        target=old[self.target]
        info=docker.Engine().inspect('workload',target['id'])
        docker.binding('workload',info,self.scope)
        started=time.monotonic_ns()
        with lifecycle(registry_path):
            lab.run(*self.deployment['compose_command'],'up','-d','--no-deps','--force-recreate','--wait','--wait-timeout','300',self.target,timeout=330)
        current=self.refresh()
        for row in current:
            if row['service']!=self.target and row!=old[row['service']]:raise RuntimeError('recovery changed a sibling')
        if next(row for row in current if row['service']==self.target)['id']==target['id']:
            raise RuntimeError('owner recovery did not create a new native identity')
        status,ok,_=self.read()
        initial_status=status
        credential_refresh=None
        if status==401:
            credential_refresh=self.renew()
            status,ok,_=self.read()
        if status!=200 or not ok:raise RuntimeError('seeded record did not recover')
        return {'elapsed_ms':(time.monotonic_ns()-started)/1e6,'before_native_id':target['id'],
                'after_native_id':next(row['id'] for row in current if row['service']==self.target),
                'same_record_correct':ok,'siblings_unchanged':True,
                'initial_record_status':initial_status,'credential_refresh':credential_refresh}
