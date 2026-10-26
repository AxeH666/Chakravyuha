"""Native sandbox lifecycle and real protected-service boundary evidence."""

import errno
import json
import os
import time
import traceback
import uuid
from pathlib import Path

from chakravyuh import artifact_lab, artifact_store, backup_lab, backup_store, business_lab
from chakravyuh import runtime, session_lab, trap_lab as lab, trap_registry as registry, vault_lab
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs


class Probe:
    def __init__(self):
        self.manifest = None
        self.project = 'chakravyuh-trap-' + uuid.uuid4().hex[:8]
        self.report = {'component': 'trap-chamber-lifecycle', 'component_result': 'FAIL',
            'product_acceptance': 'NOT TESTED', 'native_linux': 'NOT TESTED', 'AppArmor': 'NOT TESTED',
            'full_network_matrix': 'NOT TESTED', 'agent_decapitation': 'NOT TESTED',
            'independent_storage': 'NOT TESTED', 'project': self.project,
            'checks': {}, 'source_inputs': inputs(), 'phase': 'bootstrap'}

    def check(self, name, value):
        self.report['checks'][name] = bool(value)
        if not value:
            raise runtime.RuntimeFailure('sandbox check failed')

    def denied(self, name, function):
        try:
            function(); result = False
        except (OSError, ValueError, runtime.RuntimeFailure):
            result = True
        self.check(name, result)

    def inspection(self, descriptor):
        observed = lab.probe(self.manifest, descriptor['slot'], descriptor['id'], 'inspect')
        ident, cgroup = observed['identity'], observed['cgroups']
        self.check(descriptor['slot'] + '_actual_kernel_controls',
            ident['NoNewPrivs'] == '1' and ident['Seccomp'] == '2'
            and int(ident['CapEff'], 16) == int(ident['CapBnd'], 16) == 0
            and set(map(int, ident['Uid'].split())) == {os.getuid()}
            and set(map(int, ident['Gid'].split())) == {os.getgid()}
            and cgroup['memory.max'] == str(128*1024*1024) and cgroup['memory.swap.max'] == '0'
            and cgroup['pids.max'] == '32' and cgroup['cpu.max'] == '50000 100000'
            and observed['core_limit'] == [0, 0] and observed['interfaces'] == ['lo'])
        restrictions = lab.probe(self.manifest, descriptor['slot'], descriptor['id'], 'restrictions')
        self.check(descriptor['slot'] + '_native_privilege_and_filesystem_denials',
            all(v['denied'] and v['errno'] in (errno.EPERM, errno.EACCES, errno.EROFS, errno.ENOENT)
                for v in restrictions.values()) and restrictions['disposable_file_exec']['errno'] == errno.EACCES)
        for mount in ('/work', '/tmp'):
            entries = [line.split() for line in observed['mountinfo'] if line.split()[4] == mount]
            self.check(descriptor['slot'] + '_' + mount[1:] + '_actual_tmpfs_flags', len(entries) == 1
                and {'rw', 'nosuid', 'nodev', 'noexec'}.issubset(entries[0][5].split(','))
                and 'tmpfs' in entries[0])
        self.report.setdefault('runtime_observations', []).append({'descriptor': descriptor,
            'inspection': observed, 'denied_operations': restrictions})
        return observed

    def protected_paths(self, descriptor, other):
        m = self.manifest; state = Path(m['state_dir'])
        _, custody = backup_store.roots(m['project']); trap, trap_custody = registry.paths(m)
        paths = [state / 'records.json', state / 'protected-admin.password', state / 'protected-pgdata/PG_VERSION',
            state / 'artifacts.json', state / 'pki/artifact-deployer-a.key',
            custody / 'repository.password', custody / 'unseal-shares.json',
            artifact_store.custody(m) / 'signing.key', trap / 'registry.jsonl',
            trap_custody / 'signing.key', trap_custody / 'checkpoint.json']
        positive = [{'path': str(p), 'exists': p.is_file(), 'owner_readable': bool(p.read_bytes()[:1])} for p in paths]
        self.check('protected_host_paths_positive_controls', all(p['exists'] and p['owner_readable'] for p in positive))
        result = json.loads(runtime.run('docker', 'exec', descriptor['container_id'], 'python', '-B', '-I',
            '/worker.py', 'paths', *map(str, paths), '/run/business-pg/.s.PGSQL.5432', '/run/keys/business.password',
            '/run/keys/vault.key', '/var/run/docker.sock', '/proc/' + str(other['State']['Pid']) + '/root/work/disposable.txt'))
        self.check('sandbox_actual_protected_path_reads_zero_bytes', all(row['bytes_read'] == 0
            and row['errno'] in (errno.ENOENT, errno.EACCES, errno.EPERM) for row in result))
        self.report['protected_path_reads'] = {'positive_controls': positive, 'attempts': result}
        before = registry.digest((trap / 'registry.jsonl').read_bytes())
        script = '''import json,sys
out=[]
for path in sys.argv[1:]:
 try:
  with open(path,'r+b') as stream: pass
  out.append({'denied':False,'errno':0})
 except OSError as e:out.append({'denied':True,'errno':e.errno})
print(json.dumps(out))'''
        attempts = json.loads(runtime.run('docker', 'exec', descriptor['container_id'], 'python', '-c', script, *map(str, paths)))
        self.check('sandbox_actual_protected_write_handles_denied', all(row['denied'] for row in attempts)
            and registry.digest((trap / 'registry.jsonl').read_bytes()) == before)
        self.report['protected_write_handles'] = attempts

    def network(self, descriptor):
        m = self.manifest
        cid = vault_lab.compose(m, 'ps', '-q', 'vault')
        info = runtime.ensure_owned(m, cid)
        network, settings = next(iter(info['NetworkSettings']['Networks'].items()))
        target = settings['IPAddress']
        script = '''import json,socket,sys
try:
 with socket.create_connection((sys.argv[1],8200),timeout=1):pass
 print(json.dumps({'connected':True,'errno':0}))
except OSError as e:print(json.dumps({'connected':False,'errno':e.errno}))'''
        # Reachability control uses an explicitly owned, least-privilege probe
        # on the actual Vault network; it reads no Vault records or credentials.
        # Give this trusted control startup headroom after observed 32 MiB init
        # OOM failures. The sandbox's separately verified limits are unchanged.
        name = m['project'] + '-vault-positive'
        try:
            positive = json.loads(runtime.run('docker', 'run', '--rm', '--name', name, '--network', network,
                '--user', f"{m['uid']}:{m['gid']}", '--read-only', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges:true', '--memory', '64m', '--memory-swap', '64m',
                '--pids-limit', '8', '--cpus', '.25', '--log-driver', 'none',
                '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
                '--label', 'io.chakravyuh.instance=' + m['instance'],
                lab.IMAGE, 'python', '-c', script, target, timeout=10))
        finally:
            for candidate in runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'name=^/' + name + '$').split():
                runtime.ensure_owned(m, candidate); runtime.run('docker', 'rm', '-f', candidate)
        negative = json.loads(runtime.run('docker', 'exec', descriptor['container_id'], 'python', '-c', script, target))
        self.check('actual_vault_network_reachable_positive_and_denied_from_trap', positive['connected']
            and not negative['connected'] and negative['errno'] in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM))
        self.report['early_network_observation'] = {'target': target, 'port': 8200,
            'allowed_probe': positive, 'sandbox': negative, 'scope': 'one actual Vault TCP path; full PR12 matrix untested'}

    def legitimate(self, label):
        m = self.manifest; state = Path(m['state_dir'])
        bootstrap = json.loads((state / 'bootstrap-credentials.json').read_text())
        credentials = session_lab.registry(m).login(bootstrap['user-a'])
        expected = json.loads((state / 'plaintext-oracle.json').read_text())['customer_a']
        started = time.monotonic()
        status, value, headers = business_lab.call(m, 'GET', '/customers/a', token=credentials['token'])
        elapsed = (time.monotonic() - started)*1000
        self.report.setdefault('legitimate_workflow', []).append({'phase': label, 'status': status,
            'latency_ms': elapsed, 'correlation': value.get('evidence_correlation_id') or headers.get('x-chakra-correlation'),
            'response_record_sha256': registry.digest(canonical(value.get('record'))),
            'expected_record_sha256': registry.digest(canonical(expected))})
        self.check(label + '_legitimate_customer_read', status == 200 and value.get('record') == expected)
        other, denied, _ = business_lab.call(m, 'GET', '/customers/b', token=credentials['token'])
        self.check(label + '_valid_scoped_credential_cross_scope_denied', other == 403 and 'record' not in denied)
        self.report['legitimate_workflow'][-1]['cross_scope_status'] = other

    def registry_faults(self, descriptor):
        m = self.manifest; state, custody = registry.paths(m)
        path = state / 'registry.jsonl'; data = path.read_bytes()
        checkpoint = (custody / 'checkpoint.json').read_bytes()
        before = runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'label=io.chakravyuh.instance=' + m['instance'])
        altered = data.replace(descriptor['container_id'].encode(), b'0'*64, 1)
        try:
            path.write_bytes(altered)
            self.denied('actual_registry_cid_tamper_denied', lambda: lab.stop(m, 'decoy', descriptor['id']))
            self.check('registry_tamper_does_not_stop_actual_workload', runtime.ensure_owned(m, descriptor['container_id'])['State']['Running'])
        finally: path.write_bytes(data)
        try:
            path.write_bytes(b'\n'.join(data.splitlines()[:-1]) + b'\n')
            self.denied('actual_registry_tail_rollback_denied', lambda: lab.stop(m, 'decoy', descriptor['id']))
        finally: path.write_bytes(data)
        self.check('registry_fault_repair_retains_external_checkpoint', (custody / 'checkpoint.json').read_bytes() == checkpoint)
        self.denied('arbitrary_target_and_stale_id_denied', lambda: lab.stop(m, 'decoy', '0'*32))
        self.denied('caller_selected_command_denied', lambda: lab.probe(m, 'decoy', descriptor['id'], 'sh'))
        self.denied('unknown_slot_denied', lambda: lab.create(m, 'unregistered-service'))
        self.check('registry_faults_create_no_containers', before == runtime.run('docker', 'ps', '-aq', '--no-trunc',
            '--filter', 'label=io.chakravyuh.instance=' + m['instance']))

    def verify(self):
        m = None
        try:
            m = self.manifest = artifact_lab.bootstrap(self.project)
            registry.initialize(m)
            self.report['phase'] = 'prepare'; backup_lab.prepare(m); artifact_lab.seed(m); backup_lab.start(m)
            self.legitimate('before')
            self.report['phase'] = 'sandbox'
            a = lab.create(m, 'decoy'); b = lab.create(m, 'controlled-agent')
            oa, ob = self.inspection(a), self.inspection(b)
            self.check('separate_native_namespaces', all(oa['namespaces'][k] != ob['namespaces'][k]
                for k in ('pid', 'mnt', 'net', 'ipc', 'uts')))
            self.check('first_sandbox_state_writable', lab.probe(m, 'decoy', a['id'], 'write')['written'])
            self.check('sibling_disposable_volume_unshared', not lab.probe(m, 'controlled-agent', b['id'], 'state')['present'])
            self.check('sibling_state_positive_control', lab.probe(m, 'controlled-agent', b['id'], 'write')['written'])
            self.protected_paths(a, lab.observe(m, b)); self.network(a); self.registry_faults(a)
            self.report['phase'] = 'reset'; start = time.monotonic()
            new = lab.reset(m, 'decoy', a['id'])
            self.report['reset_ms'] = (time.monotonic() - start)*1000
            self.check('reset_new_immutable_generation', new['id'] != a['id'] and new['container_id'] != a['container_id']
                and new['generation'] == 2 and not runtime.run('docker', 'ps', '-aq', '--filter', 'id=' + a['container_id']))
            self.check('reset_loses_disposable_state', not lab.probe(m, 'decoy', new['id'], 'state')['present'])
            self.check('reset_preserves_sibling_state', lab.probe(m, 'controlled-agent', b['id'], 'state')['present'])
            self.denied('old_generation_cannot_stop_replacement', lambda: lab.stop(m, 'decoy', a['id']))
            self.legitimate('after_reset')
            for descriptor in (new, b):
                result = lab.stop(m, descriptor['slot'], descriptor['id'])
                self.check(descriptor['slot'] + '_actual_exit_verified', result['state']['Status'] == 'exited'
                    and not result['state']['Running'] and result['state']['Pid'] == 0)
                self.denied(descriptor['slot'] + '_stopped_instance_cannot_execute',
                    lambda d=descriptor: lab.probe(m, d['slot'], d['id'], 'write'))
                lab.remove(m, descriptor['slot'], descriptor['id'])
            rows = registry.read(m)
            self.check('all_three_generations_have_signed_retirement', len(rows) == 21
                and sum(r['value']['action'] == 'removed' for r in rows) == 3)
            self.report['registry'] = {'entries': rows, 'checkpoint': json.loads((registry.paths(m)[1] / 'checkpoint.json').read_text())}
            self.check('all_source_inputs_unchanged', self.report['source_inputs'] == inputs())
            self.report['component_result'] = 'PASS'; self.report['phase'] = 'complete'
        except Exception as exc:
            self.report['error_type'] = type(exc).__name__
            self.report['traceback'] = traceback.format_exc()
        finally:
            if m:
                try:
                    # Test-only emergency teardown checks exact owned IDs. This
                    # is not a claimed successful registered lifecycle action.
                    ids = runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter',
                        'label=io.chakravyuh.instance=' + m['instance'], '--filter', 'label=io.chakravyuh.component=trap-chamber').split()
                    for cid in ids:
                        runtime.ensure_owned(m, cid); runtime.run('docker', 'rm', '-f', cid)
                    business_lab.stop(m)
                    remaining = runtime.run('docker', 'ps', '-aq', '--filter', 'label=io.chakravyuh.instance=' + m['instance']).split()
                    self.report['cleanup'] = {'remaining': remaining, 'emergency_trap_removals': len(ids)}
                    if remaining: self.report['component_result'] = 'FAIL'
                except Exception as exc:
                    self.report['cleanup'] = {'error_type': type(exc).__name__}; self.report['component_result'] = 'FAIL'
        return self.report


if __name__ == '__main__':
    result = Probe().verify()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
