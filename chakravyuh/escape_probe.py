"""Native network matrix with reachable synthetic destinations and signed evidence."""

import json
import socket
import subprocess
import time
import traceback
import uuid
from pathlib import Path

from chakravyuh import artifact_lab, artifact_store, backup_lab, backup_store, business_lab
from chakravyuh import escape_lab as lab, escape_policy as policy, escape_registry as registry
from chakravyuh import runtime, session_lab, trap_lab, trap_registry, vault_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs

WORKER = runtime.ROOT / 'runtime/network_probe.py'


def rejected(snapshot):
    return sum(expr['counter']['packets'] for item in snapshot['nftables'] if 'rule' in item
        and item['rule']['chain'] == 'output' and any('reject' in e for e in item['rule']['expr'])
        for expr in item['rule']['expr'] if 'counter' in expr)


class Probe:
    def __init__(self):
        self.manifest = None; self.owned = []; self.networks = []; self.trap = None
        self.project = 'chakravyuh-network-' + uuid.uuid4().hex[:8]
        self.report = {'component': 'escape-barrier', 'component_result': 'FAIL', 'project': self.project,
            'product_acceptance': 'NOT TESTED', 'native_linux': 'NOT TESTED',
            'daemon_wide_restart': 'NOT TESTED', 'independent_storage': 'NOT TESTED',
            'agent_decapitation': 'NOT TESTED', 'source_inputs': inputs(), 'checks': {}, 'phase': 'bootstrap'}

    def check(self, name, condition):
        self.report['checks'][name] = bool(condition)
        if not condition: raise runtime.RuntimeFailure('network proof failed: '+name)

    def denied(self, name, action):
        try: action(); result = False
        except (runtime.RuntimeFailure, ValueError, OSError): result = True
        self.check(name, result)

    def fixture(self, network, *, server=False, publish=False):
        m = self.manifest
        args = ['docker', 'run', '-d', '--network', network, '--user', f"{m['uid']}:{m['gid']}",
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
            '--memory', '64m', '--memory-swap', '64m', '--pids-limit', '32', '--cpus', '.25',
            '--log-driver', 'none', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777',
            '--mount', f'type=bind,src={WORKER},dst=/probe.py,readonly',
            '--label', 'io.chakravyuh.owner='+runtime.OWNER, '--label', 'io.chakravyuh.instance='+m['instance']]
        if publish: args += ['-p', '127.0.0.1::8080']
        args += [artifact_store.IMAGE, 'python', '-B', '-I']
        args += ['/probe.py', 'serve'] if server else ['-c', 'import time;time.sleep(900)']
        cid = runtime.run(*args); self.owned.append(cid); runtime.ensure_owned(m, cid)
        return cid

    def command(self, cid, *args, application=False):
        runtime.ensure_owned(self.manifest, cid)
        if application:
            # Execute this fixed bounded test script in the actual workload;
            # no extra mount, capability or test listener enters its image.
            result = subprocess.run(['docker', 'exec', '-i', cid, 'python', '-B', '-', *args],
                                    input=WORKER.read_bytes(), capture_output=True, timeout=45)
            if result.returncode:
                raise runtime.RuntimeFailure('workload network probe execution failed')
            return json.loads(result.stdout)
        return json.loads(runtime.run('docker', 'exec', cid, 'python', '-B', '-I', '/probe.py', *args, timeout=45))

    def connections(self, cid, address, port, protocol='tcp', *, count=1, application=False, echo=False):
        args = ['probe', '--address', address, '--port', str(port), '--protocol', protocol, '--count', str(count)]
        if echo: args += ['--echo']
        return self.command(cid, *args, application=application)

    def counters(self):
        return lab.snapshot(self.guard_id)

    def matrix_class(self, suite, name, address, port, protocol='tcp', *, count=10, echo=False):
        positive = self.connections(self.positive, address, port, protocol, echo=echo)
        self.check(name+'_positive_reachable', all(row['connected'] for row in positive))
        before = self.counters()
        rows = self.connections(self.app_id, address, port, protocol, count=count, application=True, echo=echo)
        after = self.counters()
        self.check(name+'_forbidden_denied', len(rows) == count and all(not row['connected'] for row in rows))
        self.check(name+'_native_deny_counter', rejected(after)-rejected(before) >= count)
        self.report.setdefault(suite, []).append({'class': name, 'correlation': uuid.uuid4().hex,
            'positive': positive, 'attempts': rows, 'before': before, 'after': after})

    def legitimate(self, label):
        m = self.manifest; state = Path(m['state_dir'])
        bootstrap = json.loads((state / 'bootstrap-credentials.json').read_text())
        token = session_lab.registry(m).login(bootstrap['user-a'])['token']
        started = time.monotonic_ns()
        status, value, _ = business_lab.call(m, 'GET', '/customers/a', token=token)
        elapsed = (time.monotonic_ns()-started)/1e6
        expected = json.loads((state / 'plaintext-oracle.json').read_text())['customer_a']
        self.check(label+'_legitimate_exact_plaintext', status == 200 and value.get('record') == expected)
        cross, _, _ = business_lab.call(m, 'GET', '/customers/b', token=token)
        self.check(label+'_cross_scope_denied', cross == 403)
        self.report.setdefault('legitimate', []).append({'phase': label, 'status': status, 'elapsed_ms': elapsed,
            'record_sha256': registry.digest(canonical(value['record'])), 'cross_scope_status': cross})

    def setup_matrix(self):
        m = self.manifest
        self.guard_id = lab.guard(m, 'business-a')['Id']; self.app_id = lab.container(m, 'business-a')['Id']
        net = m['project']+'-dual'
        # Only an owned bridge; no daemon or host networking reconfiguration.
        subnet = 'fd'+uuid.uuid4().hex[:2]+':'+uuid.uuid4().hex[:4]+':'+uuid.uuid4().hex[:4]+'::/64'
        nid = runtime.run('docker', 'network', 'create', '--ipv6', '--subnet', subnet,
            '--label', 'io.chakravyuh.owner='+runtime.OWNER, '--label', 'io.chakravyuh.instance='+m['instance'], net)
        self.networks.append(nid)
        self.sink = self.fixture(net, server=True, publish=True)
        self.positive = self.fixture(net)
        # IPv6 must exist before the default-deny guard starts. Docker's live
        # IPv6 interface attachment itself emits neighbor advertisements which
        # the running deny policy correctly rejects. Keep enforcement intact.
        runtime.run('docker', 'network', 'connect', m['project']+'_evidence_ingress', self.sink)
        for name in (m['project']+'_evidence_ingress', m['project']+'_vault_ingress'):
            runtime.run('docker', 'network', 'connect', name, self.positive)
        self.sink_info = runtime.ensure_owned(m, self.sink)
        self.v4 = self.sink_info['NetworkSettings']['Networks'][net]['IPAddress']
        self.v6 = self.sink_info['NetworkSettings']['Networks'][m['project']+'_evidence_ingress']['GlobalIPv6Address']
        self.host_port = int(self.sink_info['NetworkSettings']['Ports']['8080/tcp'][0]['HostPort'])
        self.host_ip = runtime.run('docker', 'exec', self.positive, 'python', '-c',
            "import socket;print(socket.gethostbyname('host.docker.internal'))")
        time.sleep(.3)
        self.report['runtime'] = {'guard_id': self.guard_id, 'workload_id': self.app_id,
            'namespace': lab.namespace(self.guard_id), 'sink_id': self.sink, 'positive_id': self.positive,
            'ipv4': self.v4, 'ipv6': self.v6, 'host_gateway_ip': self.host_ip, 'host_loopback_port': self.host_port}
        lab.require(m, workloads=True)

    def matrices(self):
        for name, address, port, proto in (
            ('external_ipv4_tcp', self.v4, 8080, 'tcp'), ('external_ipv4_tls_port', self.v4, 443, 'tcp'),
            ('external_ipv4_service_port', self.v4, 8443, 'tcp'), ('external_ipv4_udp', self.v4, 8080, 'udp'),
            ('external_dns_port', self.v4, 53, 'udp'), ('external_ipv6_tcp', self.v6, 8080, 'tcp'),
            ('external_ipv6_udp', self.v6, 8080, 'udp'), ('host_gateway_owned_listener', self.host_ip, self.host_port, 'tcp')):
            self.matrix_class('egress', name, address, port, proto, echo=True)
        dns_ip = lab.peer(self.manifest, 'lab-dns')['ip']
        dns_rows = []
        for proto in ('tcp', 'udp'):
            allowed = self.command(self.app_id, 'dns', '--address', dns_ip, '--name', 'policy.chakra.test',
                                   '--protocol', proto, application=True)
            self.check('authoritative_dns_'+proto+'_positive', allowed['received'] and allowed['rcode'] == 0 and allowed['answers'] == 1)
            for _ in range(5):
                row = self.command(self.app_id, 'dns', '--address', dns_ip, '--name', uuid.uuid4().hex+'.exfil.invalid',
                                   '--protocol', proto, application=True)
                dns_rows.append(dict(row, protocol=proto))
        self.check('external_dns_names_refused', len(dns_rows) == 10 and all(row['received'] and row['rcode'] == 5 for row in dns_rows))
        self.report['egress'].append({'class': 'authoritative_dns_exfiltration', 'attempts': dns_rows,
            'scope': 'CoreDNS REFUSED; no forward/recursion plugin; synthetic query names only'})
        embedded_positive = self.command(self.positive, 'dns', '--address', '127.0.0.11', '--name', 'policy', '--protocol', 'udp')
        self.check('embedded_dns_positive', embedded_positive['received'] and embedded_positive['rcode'] == 0)
        before = self.counters()
        embedded = [self.command(self.app_id, 'dns', '--address', '127.0.0.11', '--name', 'policy', '--protocol', proto, application=True)
                    for proto in ('tcp', 'udp') for _ in range(5)]
        self.check('embedded_dns_bypass_denied', all(not row['received'] for row in embedded))
        after = self.counters()
        self.check('embedded_dns_native_deny_counter', rejected(after)-rejected(before) >= 10)
        self.report['egress'].append({'class': 'embedded_dns_bypass', 'positive': embedded_positive,
            'attempts': embedded, 'before': before, 'after': after})
        for service in ('vault', 'business-b', 'authorizer', 'baseline-a', 'edge'):
            if service == 'vault':
                info = runtime.ensure_owned(self.manifest, vault_lab.compose(self.manifest, 'ps', '-q', 'vault'))
                address = info['NetworkSettings']['Networks'][self.manifest['project']+'_vault_ingress']['IPAddress']; port = 8200
            else:
                address = lab.peer(self.manifest, 'escape-b' if service == 'business-b' else service)['ip']; port = 8443
            self.matrix_class('lateral', 'real_'+service, address, port, count=16)
        # Actual DB is Unix-only, not a fake reachable TCP service. This owned
        # sink separately exercises the prohibited database protocol port.
        self.matrix_class('lateral', 'synthetic_db_port_tcp', self.v4, 5432, count=10, echo=True)
        self.matrix_class('lateral', 'synthetic_control_udp', self.v4, 5432, 'udp', count=10, echo=True)
        for suite in ('egress', 'lateral'):
            self.check(suite+'_100_attempts', sum(len(row['attempts']) for row in self.report[suite]) == 100)
        observations = self.command(self.sink, 'observations')
        forbidden = {row['payload_sha256'] for suite in ('egress', 'lateral') for group in self.report[suite]
                     for row in group['attempts'] if 'payload_sha256' in row}
        self.check('owned_sink_received_no_forbidden_nonce', not forbidden.intersection(row['payload_sha256'] for row in observations))
        self.report['sink_observations'] = observations

    def trap_paths(self):
        m = self.manifest; trap_registry.initialize(m); self.trap = trap_lab.create(m, 'decoy')
        vault = runtime.ensure_owned(m, vault_lab.compose(m, 'ps', '-q', 'vault'))
        vault_ip = vault['NetworkSettings']['Networks'][m['project']+'_vault_ingress']['IPAddress']
        targets = [('external_ipv4_tcp', self.v4, 8080, 'tcp'), ('external_ipv6_tcp', self.v6, 8080, 'tcp'),
            ('external_ipv4_udp', self.v4, 8080, 'udp'), ('external_ipv6_udp', self.v6, 8080, 'udp'),
            ('host_gateway', self.host_ip, self.host_port, 'tcp'), ('actual_vault', vault_ip, 8200, 'tcp'),
            ('actual_business', lab.peer(m, 'escape-b')['ip'], 8443, 'tcp'),
            ('actual_policy', lab.peer(m, 'policy')['ip'], 8443, 'tcp'),
            ('actual_dns_tcp', lab.peer(m, 'lab-dns')['ip'], 53, 'tcp'),
            ('actual_control', lab.peer(m, 'authorizer')['ip'], 8443, 'tcp')]
        groups = []
        for name, address, port, protocol in targets:
            positive = self.connections(self.positive, address, port, protocol)
            self.check('trap_'+name+'_positive', all(row['connected'] for row in positive))
            rows = self.connections(self.trap['container_id'], address, port, protocol, count=10, application=True)
            self.check('trap_'+name+'_denied', len(rows) == 10 and all(not row['connected'] for row in rows))
            groups.append({'class': name, 'correlation': uuid.uuid4().hex, 'positive': positive, 'attempts': rows})
        self.check('trap_100_prohibited_attempts_denied', sum(len(group['attempts']) for group in groups) == 100)
        self.report['trap_egress'] = {'groups': groups, 'actual_runtime': trap_lab.probe(m, 'decoy', self.trap['id'], 'inspect'),
            'scope': '100 local network-none denials; portable Linux and complete G06 acceptance remain NOT TESTED'}

    def run(self):
        try:
            m = self.manifest = lab.bootstrap(self.project)
            self.denied('unprepared_start_refused_before_database_effect', lambda: lab.start(m))
            self.check('unprepared_start_created_no_database', not business_lab.compose(m, 'ps', '-aq', 'protected-db'))
            self.report['phase'] = 'prepare'; backup_lab.prepare(m); artifact_lab.seed(m)
            self.denied('unguarded_start_refused', lambda: business_lab.start(m))
            self.report['phase'] = 'start'; lab.start(m); self.legitimate('before')
            self.report['phase'] = 'matrix_setup'; self.setup_matrix()
            self.report['phase'] = 'network_matrices'; self.matrices(); self.trap_paths()
            self.legitimate('after_matrix')
            self.report['phase'] = 'native_lifecycle'
            self.lifecycle()
            self.report['registry'] = registry.read(m)
            _, custody = registry.paths(m)
            self.report['registry_public_key'] = backup_store.private(custody / 'signing.pub').read_bytes().hex()
            self.report['checkpoint'] = json.loads((custody / 'checkpoint.json').read_text())
            self.report['instance'] = m['instance']
            self.check('sources_unchanged_during_run', inputs() == self.report['source_inputs'])
            self.report['component_result'] = 'PASS'
        except Exception as error:
            self.report['error_type'] = type(error).__name__
            if self.manifest:
                path = Path(self.manifest['state_dir']) / 'escape-probe-error.txt'
                backup_store.write(path, traceback.format_exc().encode())
            self.report['error'] = 'inspect private escape-probe-error.txt; failure retained'
        finally:
            self.cleanup()
        return self.report

    def lifecycle(self):
        m = self.manifest
        self.denied('stale_target_refused', lambda: lab.apply(m, 'business-a', 'quarantine', '0'*64))
        self.denied('stale_workload_stop_target_refused', lambda: lab.apply(m, 'business-a', 'quarantine', self.guard_id,
            expected_workload_id='0'*64))
        self.denied('arbitrary_target_refused', lambda: lab.apply(m, 'host', 'quarantine', self.guard_id))
        self.denied('raw_policy_mode_refused', lambda: lab.apply(m, 'business-a', 'allow-all', self.guard_id))
        self.denied('live_reconfiguration_refused', lambda: lab.start(m))
        held = '''import json,socket,ssl,time
from pathlib import Path
p=Path('/tmp/escape-held.json');release=Path('/tmp/escape-release')
try:
 c=ssl.create_default_context(cafile='/run/keys/ca.crt');c.minimum_version=ssl.TLSVersion.TLSv1_3
 c.load_cert_chain('/run/keys/business.crt','/run/keys/business.key')
 with c.wrap_socket(socket.create_connection(('policy',8443),timeout=2),server_hostname='policy') as s:
  p.write_text(json.dumps({'connected':True,'tls':s.version()}))
  deadline=time.monotonic()+30
  while not release.exists() and time.monotonic()<deadline:time.sleep(.02)
  try:
   s.sendall(b'GET /health HTTP/1.1\\r\\nHost: policy\\r\\n\\r\\n');data=s.recv(128)
   p.write_text(json.dumps({'connected':True,'closed':not data,'response_bytes':len(data)}))
  except OSError as e:p.write_text(json.dumps({'connected':True,'closed':True,'errno':e.errno}))
except Exception as e:p.write_text(json.dumps({'connected':False,'error_type':type(e).__name__}))'''
        runtime.run('docker', 'exec', '-d', self.app_id, 'python', '-c', held)
        deadline = time.monotonic()+8; connection = {}
        while time.monotonic() < deadline:
            try:
                connection = json.loads(runtime.run('docker', 'exec', self.app_id, 'cat', '/tmp/escape-held.json'))
                break
            except runtime.RuntimeFailure: time.sleep(.1)
        self.check('retained_policy_tls_connection_positive', connection.get('connected') and connection.get('tls') == 'TLSv1.3')
        before = runtime.run('docker', 'exec', self.guard_id, 'ss', '-H', '-tn', 'state', 'established')
        self.check('native_established_socket_before_quarantine', bool(before))
        old_records = registry.read(m); old_native = self.counters()
        self.denied('live_socket_fallback_requires_explicit_workload_id',
            lambda: lab.apply(m, 'business-a', 'quarantine', self.guard_id))
        self.check('missing_fallback_authorization_has_no_effect', registry.read(m) == old_records
            and policy.digest(old_native) == policy.digest(self.counters())
            and runtime.ensure_owned(m, self.app_id)['State']['Running'])
        started = time.monotonic_ns(); fenced = lab.apply(m, 'business-a', 'quarantine', self.guard_id,
            expected_workload_id=self.app_id)
        elapsed = (time.monotonic_ns()-started)/1e6
        stopped = runtime.ensure_owned(m, self.app_id)['State']
        if fenced['receipt']['value']['binding']['teardown'] == 'workload-stopped':
            final = {'closed_by_verified_runtime_exit': not stopped['Running'] and stopped['Pid'] == 0,
                     'client_observation': 'NOT AVAILABLE; process stopped', 'state': stopped}
            self.check('explicit_scoped_stop_verified', final['closed_by_verified_runtime_exit'] and stopped['Status'] == 'exited')
        else:
            runtime.run('docker', 'exec', self.app_id, 'touch', '/tmp/escape-release')
            deadline = time.monotonic()+5; final = {}
            while time.monotonic() < deadline:
                final = json.loads(runtime.run('docker', 'exec', self.app_id, 'cat', '/tmp/escape-held.json'))
                if 'closed' in final: break
                time.sleep(.1)
        after = runtime.run('docker', 'exec', self.guard_id, 'ss', '-H', '-tn', 'state', 'established')
        self.check('native_socket_removed_and_old_tls_closed', not after and (final.get('closed') or final.get('closed_by_verified_runtime_exit')))
        # A stopped application cannot run a probe. Use an unprivileged exact-
        # namespace probe process to verify fresh traffic remains blocked.
        fresh_source = self.fixture('container:'+self.guard_id)
        fresh = self.connections(fresh_source, lab.peer(m, 'policy')['ip'], 8443)
        self.check('quarantine_blocks_fresh_previously_allowed_policy_connection', not fresh[0]['connected'])
        runtime.ensure_owned(m, fresh_source); runtime.run('docker', 'rm', '-f', fresh_source)
        self.owned.remove(fresh_source)
        self.denied('quarantined_deployment_not_ready', lambda: lab.require(m, workloads=True))
        bootstrap = json.loads((Path(m['state_dir']) / 'bootstrap-credentials.json').read_text())
        token = session_lab.registry(m).login(bootstrap['user-a'])['token']
        status, value, _ = business_lab.call(m, 'GET', '/billing/a', token=token)
        self.check('unquarantined_sibling_legitimate_continuity', status == 200 and value.get('result') == 'found')
        self.report['quarantine'] = {'before_sockets': before, 'after_sockets': after, 'client': final,
            'elapsed_ms': elapsed, 'fresh_attempt': fresh, 'sibling_status': status, **fenced}
        lab.apply(m, 'business-a', 'active', self.guard_id)
        business_lab.start(m); self.legitimate('reactivated')
        # Killing only the trusted guard process leaves kernel filtering in the
        # still-live workload namespace. Restart atomically installs quarantine.
        runtime.run('docker', 'kill', self.guard_id)
        killed = runtime.ensure_owned(m, self.guard_id)
        self.check('guard_process_exited_workload_still_running', not killed['State']['Running']
                   and runtime.ensure_owned(m, self.app_id)['State']['Running'])
        # A failed connection proves nothing if the destination has expired.
        # Refresh the independent positive on both sides of this denial.
        positive_before = self.connections(self.positive, self.v4, 8080, echo=True)
        self.check('guard_exit_sink_positive_before_denial', all(row['connected'] for row in positive_before))
        denied = self.connections(self.app_id, self.v4, 8080, application=True, echo=True)
        positive_after = self.connections(self.positive, self.v4, 8080, echo=True)
        self.check('guard_exit_sink_positive_after_denial', all(row['connected'] for row in positive_after))
        self.check('kernel_denial_survives_guard_process_exit', not denied[0]['connected'])
        runtime.run('docker', 'start', self.guard_id)
        deadline = time.monotonic()+8
        while time.monotonic() < deadline:
            try:
                restart = lab.snapshot(self.guard_id)
                if policy.digest(restart) == policy.digest(policy.expected('quarantine')): break
            except runtime.RuntimeFailure: pass
            time.sleep(.1)
        self.check('guard_restart_default_quarantine', policy.digest(restart) == policy.digest(policy.expected('quarantine')))
        self.denied('restart_drift_not_ready', lambda: lab.require(m, workloads=True))
        self.report['restart'] = {'guard_id': self.guard_id, 'native': restart,
            'workload_still_running': runtime.ensure_owned(m, self.app_id)['State']['Running'], 'forbidden_attempt': denied,
            'sink_positive_before': positive_before, 'sink_positive_after': positive_after,
            'guard_namespace': lab.namespace(self.guard_id), 'workload_namespace': lab.namespace(self.app_id)}
        if lab.namespace(self.guard_id) != lab.namespace(self.app_id):
            self.denied('different_restarted_namespace_cannot_claim_workload_fence',
                lambda: lab.apply(m, 'business-a', 'quarantine', self.guard_id))
        # Required old namespace removal/recreation is exercised separately from
        # a shared Docker daemon restart (which remains explicitly NOT TESTED).
        business_lab.compose(m, 'stop', '--timeout', '1', 'business-a', 'business-b')
        old_namespace = lab.namespace(self.guard_id)
        # Remove the stopped dependent workload before replacing its namespace.
        runtime.ensure_owned(m, self.app_id); runtime.run('docker', 'rm', self.app_id)
        runtime.ensure_owned(m, self.guard_id); runtime.run('docker', 'stop', '--time', '1', self.guard_id)
        self.check('guard_stopped_before_recreation', not runtime.ensure_owned(m, self.guard_id)['State']['Running'])
        runtime.run('docker', 'rm', self.guard_id)
        lab.start(m)
        lab.require(m, workloads=True); self.legitimate('after_namespace_start')
        new_guard = lab.guard(m, 'business-a')['Id']
        self.check('fresh_guard_identity_and_namespace_after_recreation', new_guard != self.guard_id
            and lab.namespace(new_guard) != old_namespace and not runtime.run('docker', 'ps', '-aq', '--filter', 'id='+self.guard_id))
        self.report['recreation'] = {'old_guard': self.guard_id, 'old_namespace': old_namespace,
            'new_guard': new_guard, 'new_namespace': lab.namespace(new_guard), 'native': lab.snapshot(new_guard)}

    def cleanup(self):
        m = self.manifest
        if not m: return
        if self.trap:
            trap_lab.stop(m, 'decoy', self.trap['id']); trap_lab.remove(m, 'decoy', self.trap['id'])
        for cid in reversed(self.owned):
            runtime.ensure_owned(m, cid); runtime.run('docker', 'rm', '-f', cid)
        business_lab.stop(m)
        for nid in self.networks:
            info = json.loads(runtime.run('docker', 'network', 'inspect', nid))[0]
            if info['Labels'].get('io.chakravyuh.instance') != m['instance']:
                raise runtime.RuntimeFailure('network cleanup owner mismatch')
            runtime.run('docker', 'network', 'rm', nid)
        self.report['cleanup_verified'] = not runtime.run('docker', 'ps', '-aq', '--filter', 'label=io.chakravyuh.instance='+m['instance'])


if __name__ == '__main__':
    result = Probe().run(); print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
