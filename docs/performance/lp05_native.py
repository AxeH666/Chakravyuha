"""LP-05 native transport controls added to the unchanged Pressure probe suite.

Run only through the serialized private native-suite wrapper. Output includes
private fixture evidence and must not be published without redaction/scanning.
"""
import http.client
import json
import os
from pathlib import Path
import select
import socket
import ssl
import sys
import time

sys.path.insert(0, str(Path.cwd()))
import psycopg
from chakravyuh import business_lab, pressure_lab, runtime, session_lab
from chakravyuh.authorization import tls_context
from chakravyuh.pressure_probe import Probe as PressureProbe


class Probe(PressureProbe):
    def call(self, subject, target, **kwargs):
        started = time.time_ns()
        try:
            return super().call(subject, target, **kwargs)
        except Exception as error:
            # Keep the original failure and assertion; retain a bounded time
            # window for correlation with the native gateway's error metadata.
            self.report.setdefault('lp05_call_failures', []).append({
                'principal': subject, 'resource': target, 'started_ns': started,
                'finished_ns': time.time_ns(), 'error_type': type(error).__name__})
            raise

    def container(self, service):
        cid = business_lab.compose(self.manifest, 'ps', '-q', service)
        runtime.ensure_owned(self.manifest, cid)
        return cid

    def passive_opens(self, service):
        program = ("import json; rows=[r.split() for r in open('/proc/net/snmp') if r.startswith('Tcp:')]; "
                   "print(json.dumps(dict(zip(rows[0][1:],map(int,rows[1][1:])))))")
        return json.loads(runtime.run('docker', 'exec', self.container(service), 'python', '-c', program))['PassiveOpens']

    def decisions(self):
        raw = runtime.run('docker', 'logs', self.container('policy'), include_stderr=True)
        rows = []
        for line in raw.splitlines():
            try: value = json.loads(line)
            except ValueError: continue
            if value.get('path') == 'chakra/decision' and value.get('decision_id'):
                rows.append(value)
        return rows

    def transport(self):
        super().transport()
        self.phase('lp05_persistent_native_controls')
        # Let the earlier controls' <=1s idle leases retire before reserving
        # sockets for this specific connection-identity test. Not timed work.
        time.sleep(1.2)
        credential = self.login('service-a')
        other = self.login('service-b')
        context = tls_context(self.state/'pki', 'edge')
        connection = http.client.HTTPSConnection('localhost', self.manifest['ports']['authorizer'],
                                                context=context, timeout=4)
        def direct(token, workload):
            connection.request('GET', '/config/service-a', headers={
                'Authorization': 'Bearer '+token,
                'X-Forwarded-Client-Cert': 'Subject="CN='+workload+'"'})
            response = connection.getresponse(); payload = response.read(16385)
            return response.status, json.loads(payload), connection.sock.getsockname() if connection.sock else None
        try:
            first = direct(credential['token'], 'service-a')
            wrong = direct(other['token'], 'service-b')
            again = direct(credential['token'], 'service-a')
            self.check('lp05_distinct_live_credentials_on_same_native_connection',
                first[0] == again[0] == 200 and first[1].get('record') == again[1].get('record') == self.oracle['config_a']
                and wrong[0] == 403 and 'record' not in wrong[1] and first[2] == wrong[2] == again[2] and first[2] is not None)
            revocation = session_lab.registry(self.manifest).revoke(family=credential['family'])
            denied = direct(credential['token'], 'service-a')
            self.check('lp05_native_revocation_on_same_connection', revocation['registry_state']=='revoked'
                       and denied[0]==403 and 'record' not in denied[1] and denied[2]==first[2])
        finally: connection.close()
        self.login('service-a')

        # Valid stolen credentials and a reachable positive control accompany
        # framing negatives; actual effect receipts must remain unchanged.
        token = self.credentials['service-a']['token']
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            before = db.execute('SELECT count(*) FROM business.receipts').fetchone()[0]
        statuses = []
        framing = [b'Content-Length: 0\r\nContent-Length: 1\r\n',
                   b'Transfer-Encoding: chunked\r\nContent-Length: 0\r\n',
                   b'Content-Length : 0\r\n', b'X-Fold: x\r\n folded\r\n']
        for extra in framing:
            raw = socket.create_connection(('localhost', self.manifest['ports']['authorizer']), timeout=4)
            with context.wrap_socket(raw, server_hostname='authorizer') as sock:
                sock.sendall(b'GET /config/service-a HTTP/1.1\r\nHost: authorizer\r\nAuthorization: Bearer '+token.encode()
                    + b'\r\nX-Forwarded-Client-Cert: Subject="CN=service-a"\r\n'+extra+b'\r\n')
                response = http.client.HTTPResponse(sock); response.begin(); payload = response.read(16385)
                statuses.append(response.status)
                self.check('lp05_frame_'+str(len(statuses))+'_no_protected_output',
                           response.status==400 and self.oracle['config_a']['private_note'].encode() not in payload)
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            after = db.execute('SELECT count(*) FROM business.receipts').fetchone()[0]
        self.check('lp05_framing_denials_have_no_native_effect', before==after)
        self.check('lp05_framing_positive_control_remains_reachable',self.call('service-a','config_a')[0]==200)
        self.report['lp05_framing']={'statuses':statuses,'receipt_count_before':before,'receipt_count_after':after}

        held=[]
        try:
            # Two completed idle slots are the entire declared idle budget.
            # Retire the previous positive control's RPC socket first.
            time.sleep(1.2)
            for _ in range(2):
                raw=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);raw.settimeout(2)
                raw.connect(str(self.state/'pressure-rpc/a/executor.sock'))
                sock=tls_context(self.state/'pki','business-a').wrap_socket(raw,server_hostname='authorizer')
                held.append(sock)
                body=b'{"operation":"invalid","capability":"invalid","payload":null}'
                sock.sendall(b'POST /perform HTTP/1.1\r\nHost: authorizer\r\nContent-Type: application/json\r\nContent-Length: '
                             +str(len(body)).encode()+b'\r\n\r\n'+body)
                response=http.client.HTTPResponse(sock);response.begin();response.read()
                self.check('lp05_idle_rpc_'+str(len(held))+'_framed_denial',response.status==403 and not response.will_close)
            self.check('lp05_two_rpc_connections_still_idle', all(not select.select([s],[],[],0)[0] for s in held))
            status,value,elapsed=self.call('service-a','config_a')
            self.check('lp05_two_idle_A_connections_leave_A_native_workers_available',
                       status==200 and value.get('record')==self.oracle['config_a'])
            self.report['lp05_idle_rpc']={'held_connections':2,'same_scope_status':status,'elapsed_ms':elapsed}
        finally:
            for sock in held:sock.close()

        services=('authorizer','business-a','business-b')
        opened={s:self.passive_opens(s) for s in services}
        before_decisions=self.decisions()
        for i in range(30):
            scope='a' if i%2==0 else 'b';target='config_'+scope
            status,value,_=self.call('service-'+scope,target,method='PUT' if i%4>=2 else 'GET',
                                    body=self.oracle[target] if i%4>=2 else None)
            self.check('lp05_connection_observation_'+str(i),status==200 and value.get('record')==self.oracle[target])
        deltas={s:self.passive_opens(s)-opened[s] for s in services}
        decisions=self.decisions()[len(before_decisions):]
        calls={'authorizer':60,'business-a':15,'business-b':15}
        self.check('lp05_native_tcp_connections_reused', all(0<=deltas[s]<calls[s] for s in services))
        self.check('lp05_three_fresh_native_opa_decisions_per_request',len(decisions)==90
                   and len({r['decision_id'] for r in decisions})==90
                   and all(r.get('result',{}).get('allow') is True for r in decisions))
        self.report['lp05_connection_observation']={'requests':30,'endpoint_http_calls':calls,'passive_opens_delta':deltas,
            'native_policy_decisions':len(decisions),'policy_decision_ids':[r['decision_id'] for r in decisions],
            'scope':'Pressure topology, kernel accepted TCP counts and native OPA decision logs; diagnostic, not latency qualification'}


if __name__ == '__main__':
    os.umask(0o077)
    old_bootstrap, old_run = pressure_lab.bootstrap, runtime.run
    overrides = {}
    def run(*args, **kwargs):
        if (args[:2] == ('docker','compose') and '-p' in args
                and str(business_lab.COMPOSE) in args):
            index=args.index('-p');override=overrides.get(args[index+1])
            if override:args=(*args[:index],'-f',str(override),*args[index:])
        return old_run(*args,**kwargs)
    def bootstrap(project):
        manifest=old_bootstrap(project)
        envoy_path=Path(manifest['state_dir'])/'envoy.json'
        envoy=json.loads(envoy_path.read_text())
        for listener in envoy['static_resources']['listeners']:
            manager=listener['filter_chains'][0]['filters'][0]['typed_config']
            log=manager['access_log'][0]['typed_config']['log_format']['json_format']
            log.update(start='%START_TIME(%s.%9f)%',path='%REQ(:PATH)%',
                       response_flags='%RESPONSE_FLAGS%',response_details='%RESPONSE_CODE_DETAILS%',
                       upstream_failure='%UPSTREAM_TRANSPORT_FAILURE_REASON%')
        envoy_path.write_text(json.dumps(envoy)+'\n')
        config=json.loads(business_lab.compose(manifest,'config','--format','json'))
        path=Path(manifest['state_dir'])/'lp05-observer.json'
        path.write_text(json.dumps({'services':{'policy':{'command':config['services']['policy']['command']+
            ['--set','decision_logs.console=true','--log-level=info']}}})+'\n')
        overrides[manifest['project']]=path
        return manifest
    runtime.run=run;pressure_lab.bootstrap=bootstrap
    result=Probe().run()
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result['component_result']=='PASS' else 1)
