"""Owned native dashboard demo. Credentials and approval keys stay in private files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, business_lab, resource_lab, runtime, session_lab, trap_lab, world_lab
from chakravyuh.dashboard import DashboardView, dashboard_streams
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import observation, digest
from chakravyuh.operator_api import OperatorAPI, Account, Incident
from chakravyuh.operator_native import NativeReport, ResetDisposable
from chakravyuh.response_broker import Broker, APPROVAL_DOMAIN, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier, denial_trigger
from chakravyuh.router import Router, Eligibility
from chakravyuh.router_lab import RoutingService, DecisionLog
from chakravyuh.supervisor import Supervisor
from chakravyuh.scenario_runner import Runner
from chakravyuh.treasury import Treasury, TreasuryEvents


def browser_pki(directory):
    """Browser-compatible local ECDSA CA/leaf; internal mTLS is unchanged."""
    pki=directory/'browser-pki';pki.mkdir(mode=0o700)
    runtime.run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-sha256',
        '-subj','/CN=CHAKRAVYUH local dashboard CA','-days','2','-addext','basicConstraints=critical,CA:TRUE',
        '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',str(pki/'ca.key'),'-out',str(pki/'ca.crt'))
    runtime.run('openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-sha256',
        '-subj','/CN=localhost','-keyout',str(pki/'server.key'),'-out',str(pki/'server.csr'))
    files.write(pki/'server.ext',b'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
    runtime.run('openssl','x509','-req','-in',str(pki/'server.csr'),'-CA',str(pki/'ca.crt'),'-CAkey',str(pki/'ca.key'),
        '-CAcreateserial','-sha256','-days','2','-extfile',str(pki/'server.ext'),'-out',str(pki/'server.crt'))
    return pki


def prepare_dashboard_ports(manifest):
    ports = [manifest['port'], manifest['session_port'], manifest['vault_port'],
             *manifest['ports'].values()]
    excluded = runtime.excluded_port_ranges()
    if len(set(ports)) != len(ports) or any(low <= port <= high
            for port in ports for low, high in excluded):
        from chakravyuh.backup_lab import choose_desktop_ports
        choose_desktop_ports(manifest)


class DashboardLab:
    def __init__(self):
        self.fixtures=[];self.auth=self.managed=self.service=self.broker=self.api=None
        self.observations=[];self.cleanup={};self.runner=None

    def start(self,port=0):
        os.umask(0o077);suffix=uuid.uuid4().hex[:8]
        self.auth=resource_lab.bootstrap('chakravyuh-dash-'+suffix);self.fixtures.append(self.auth)
        prepare_dashboard_ports(self.auth)
        resource_lab.prepare(self.auth);resource_lab.start(self.auth)
        worlds={}
        for label in ('a','b'):
            manifest=world_lab.bootstrap('chakravyuh-dash-world-'+label+'-'+suffix);self.fixtures.append(manifest)
            worlds[label]=(manifest,world_lab.create(manifest))
        self.managed=trap_lab.bootstrap('chakravyuh-dash-agent-'+suffix);self.fixtures.append(self.managed)
        self.descriptor=trap_lab.create(self.managed,'controlled-agent')
        self.state=Path(self.auth['state_dir']);self.registry=session_lab.registry(self.auth)
        bootstrap=json.loads((self.state/'bootstrap-credentials.json').read_text())
        self.oracle=json.loads((self.state/'plaintext-oracle.json').read_text())
        self.local=self.registry.login(bootstrap['user-a']);self.remote=self.registry.login(bootstrap['user-a'])
        self.benign=self.registry.login(bootstrap['user-b'])
        source,route,key,self.operator,self.observer,self.report_key,audit=(Ed25519PrivateKey.generate() for _ in range(7))
        events=TreasuryEvents(self.state/'dashboard-treasury.json',source)
        families=[self.local['family'],self.remote['family']]
        self.service=RoutingService(auth_manifest=self.auth,registry=self.registry,worlds=worlds,
            router=Router(self.state/'dashboard-routes.sqlite',route,checkpoint_path=self.state/'dashboard-routes.ckpt'),
            eligibility=Eligibility(families),decision_log=DecisionLog(self.state/'dashboard-routes.json',route),
            pki=self.state/'pki',port=0,operator_port=0)
        self.service.treasury=Treasury(self.service,source,events)
        credentials={c['family']:c for c in (self.local,self.remote)}
        targets={c['family']:{'principal':c['principal'],'epoch':c['epoch'],
            'instance':self.descriptor['container_id'] if c is self.local else None} for c in credentials.values()}
        self.broker=Broker(self.state/'dashboard-broker.sqlite',key=key,evidence_key=source.public_key(),operator_key=self.operator.public_key(),
            registry=self.registry,targets=targets,verify_revocation=RevocationVerifier(self.auth,self.registry,credentials),
            runtime_supervisor=Supervisor({self.local['family']:(self.managed,self.descriptor)}))
        self.requests={}
        for name,c,action in (('local',self.local,'stop_instance'),('remote',self.remote,'revoke_family')):
            self.service.rotate(c['family'],'a')
            status,routed=self.service.workspace(c['token'],'GET','files/0')
            if status!=200 or routed.get('branch')!='decoy':raise ValueError('native routed request failed')
            if self.service.treasury.request(c['token'],'GET','/treasury/customers/a')[0]!=200:raise ValueError('native treasury trigger failed')
            evidence_id=self.broker.ingest(events.latest())
            if action=="revoke_family":evidence_id,_=denial_trigger(self.service,self.broker,c)
            self.requests[name]=self.broker.propose(dict(action=action,family=c['family'],instance=targets[c['family']]['instance'],evidence_id=evidence_id))['request_id']
        self.read(self.local,'a',True);self.read(self.local,'b',False);self.read(self.benign,'b',True)
        self.incident=uuid.uuid4().hex
        self.native=NativeReport(incident_id=self.incident,auth_manifest=self.auth,broker=self.broker,managed_manifest=self.managed,
            observations=self.observations,observation_key=self.observer.public_key(),report_key=self.report_key,additional_streams=dashboard_streams(self.service))
        self.view=DashboardView(self.native,routing_service=self.service,families=families)
        self.tokens={role:secrets.token_hex(32) for role in ('viewer','operator')}
        accounts=[Account(role,hashlib.sha256(token.encode()).hexdigest(),role,frozenset({self.incident}),time.time_ns()+3_600_000_000_000) for role,token in self.tokens.items()]
        directory=self.state/'dashboard';directory.mkdir(mode=0o700)
        files.private(directory,directory=True)
        self.browser_pki=browser_pki(directory)
        self.runner=Runner(directory/'scenario-runs')
        self.api=OperatorAPI(directory,accounts=accounts,incidents=[Incident(self.incident,self.native,self.broker,frozenset(self.requests.values()),
            ResetDisposable(self.managed,self.descriptor),self.view,self.runner)],audit_key=audit,certificate=self.browser_pki/'server.crt',
            private_key=self.browser_pki/'server.key',port=port,dashboard=True)
        self.native.bind_audit(self.api);self.api.start()
        files.write(directory/'credentials.json',canonical(self.tokens))
        files.write(directory/'operator-approval.key',self.operator.private_bytes_raw())
        self.metadata={'endpoint':self.api.origin,'incident':self.incident,'requests':self.requests,
            'ca':str(self.browser_pki/'ca.crt'),'credentials':str(directory/'credentials.json'),
            'credential_lifetime_seconds':300,'operator_access_lifetime_seconds':3600,'state':str(directory)}
        files.write(directory/'demo.json',canonical(self.metadata));return self.metadata

    def read(self,credential,scope,allowed):
        status,value,_=business_lab.call(self.auth,'GET','/customers/'+scope,token=credential['token'])
        record=value.get('record');size=len(canonical(record)) if record is not None else 0
        self.observations.append(observation(dict(sequence=len(self.observations)+1,previous=digest(self.observations[-1]) if self.observations else '0'*64,
            recorded_ns=time.time_ns(),correlation=value['evidence_correlation_id'],status=status,in_scope_bytes=size if allowed else 0,
            out_of_scope_bytes=0 if allowed else size,classification='real_test' if record is not None else 'no_record'),self.observer))
        return status,value

    def approval(self,request):
        if request not in self.requests.values():raise ValueError('request not registered')
        value=dict(request_id=request,policy=POLICY_ID,expires_ns=time.time_ns()+60_000_000_000)
        return dict(value=value,signature=self.operator.sign(APPROVAL_DOMAIN+canonical(value)).hex())

    def close(self):
        errors=[]
        if self.runner:self.runner.close()
        for close in ([self.api.close] if self.api else [])+([self.broker.db.close] if self.broker else [])+([self.service.router.connection.close] if self.service else []):
            try:close()
            except Exception as error:errors.append(type(error).__name__)
        for manifest in reversed(self.fixtures):
            try:
                if manifest is self.auth:business_lab.stop(manifest)
                else:
                    for cid in runtime.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+manifest['instance']).split():
                        runtime.ensure_owned(manifest,cid);runtime.run('docker','rm','-f',cid)
            except Exception as error:errors.append(type(error).__name__)
        remaining={m['instance']:{kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+m['instance']).split() for kind in ('container','network')} for m in self.fixtures}
        self.cleanup=dict(errors=errors,remaining=remaining,verified=not errors and not any(v for row in remaining.values() for v in row.values()))
        return self.cleanup


def main():
    os.umask(0o077);parser=argparse.ArgumentParser();commands=parser.add_subparsers(dest='command',required=True)
    serve=commands.add_parser('serve');serve.add_argument('--port',type=int,default=0)
    approve=commands.add_parser('approve');approve.add_argument('--state',type=Path,required=True);approve.add_argument('--request',required=True);approve.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='approve':
        metadata=json.loads(files.private(args.state/'demo.json').read_text())
        if args.request not in metadata['requests'].values():raise ValueError('request not registered')
        key=Ed25519PrivateKey.from_private_bytes(files.private(args.state/'operator-approval.key').read_bytes())
        value=dict(request_id=args.request,policy=POLICY_ID,expires_ns=time.time_ns()+60_000_000_000)
        files.write(args.output.absolute(),canonical(dict(value=value,signature=key.sign(APPROVAL_DOMAIN+canonical(value)).hex())))
        print(str(args.output));return
    lab=DashboardLab()
    try:
        print(json.dumps(lab.start(args.port)),flush=True)
        while True:time.sleep(1)
    except KeyboardInterrupt:pass
    finally:print(json.dumps({'cleanup':lab.close()}),flush=True)


if __name__=='__main__':main()
