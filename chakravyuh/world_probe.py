"""Native Hall of Mirrors proof, with real company and reachable denial controls."""
import hashlib
import json
import subprocess
import sys
import time
import traceback
import uuid
from pathlib import Path

from chakravyuh import artifact_lab, backup_lab, backup_store as files, business_lab
from chakravyuh import pressure_lab, runtime, session_lab, trap_lab, trap_registry, world_lab
from chakravyuh.resource_probe import inputs
from chakravyuh.trap_probe import Probe as TrapProbe
from runtime import world_server as engine


class Probe:
    def __init__(self):
        self.manifest = self.descriptor = None
        self.report = {'component': 'hall-of-mirrors', 'result': 'FAIL', 'checks': {},
                       'source_inputs': inputs(), 'product_acceptance': 'INCOMPLETE',
                       'native_linux': 'NOT TESTED', 'blind_distinguishability': 'NOT TESTED',
                       'engagement': 'NOT TESTED', 'coherence_trials': [], 'phase': 'bootstrap'}

    def check(self, name, result):
        self.report['checks'][name] = bool(result)
        if not result:
            raise runtime.RuntimeFailure('world proof failed: ' + name)

    def phase(self, label):
        self.report['phase'] = label
        print(json.dumps({'phase': label, 'checks': len(self.report['checks'])}), file=sys.stderr, flush=True)

    def call(self, method, path, body=None):
        return world_lab.request(self.manifest, self.descriptor, method, path, body)

    def exec(self, script, *args):
        runtime.ensure_owned(self.manifest, self.descriptor['container_id'])
        result = subprocess.run(['docker', 'exec', '-i', self.descriptor['container_id'], 'python', '-B', '-', *args],
                                input=script.encode(), capture_output=True, timeout=10, check=True)
        return json.loads(result.stdout)

    def run(self):
        try:
            project = 'chakravyuh-world-' + uuid.uuid4().hex[:8]
            self.manifest = m = pressure_lab.bootstrap(project)
            self.report['project'] = project
            root = Path(m['state_dir'])
            backup_lab.prepare(m); artifact_lab.seed(m); pressure_lab.start(m)
            self.phase('world_start')
            world_lab.enable(m)
            spec = world_lab.require(m); expected = engine.generate(spec)
            self.report['binding'] = spec
            self.report['manifest_sha256'] = hashlib.sha256(engine.canonical(expected)).hexdigest()
            self.descriptor = world_lab.create(m)
            self.report['descriptor'] = self.descriptor
            base = '/worlds/' + spec['world_version']
            credentials = session_lab.registry(m).login(json.loads((root/'bootstrap-credentials.json').read_text())['user-b'])
            oracle = json.loads((root/'plaintext-oracle.json').read_text())['customer_b']
            before = hashlib.sha256((root/'records.json').read_bytes()).hexdigest()
            self.phase('coherence_100_stateful_trials')
            benign = []
            for i in range(100):
                item = str(i % 8)
                project_path, ticket_path = base+'/projects/'+item, base+'/tickets/'+item
                status, project_value = self.call('GET', project_path)
                status_t, ticket = self.call('GET', ticket_path)
                updated, update = self.call('POST', ticket_path,
                    {'status': 'closed' if i % 2 else 'in_progress', 'expected_revision': ticket['data']['revision']})
                reread, current = self.call('GET', ticket_path)
                document_status, document = self.call('GET', base+'/documents/'+item)
                ok = (status == status_t == updated == reread == document_status == 200
                      and project_value['data'] == expected[project_path]['data']
                      and all(link in expected for link in project_value['links'] + document['links'])
                      and current['data']['project'] == project_path
                      and current['data']['revision'] == ticket['data']['revision'] + 1 == update['revision']
                      and current['data']['status'] == update['status']
                      and current['binding'] == document['binding'] == spec)
                self.report['coherence_trials'].append({'trial': i, 'passed': ok,
                    'write_correlation': update.get('correlation_id'), 'read_correlation': current.get('correlation_id')})
                self.check('coherence_' + str(i), ok)
                if i % 10 == 0:
                    status_b, value_b, _ = business_lab.call(m, 'GET', '/customers/b', token=credentials['token'])
                    benign.append({'status': status_b, 'exact': value_b.get('record') == oracle})
            self.report['legitimate_parallel'] = benign
            self.check('legitimate_workflows_during_world_activity', len(benign)==10 and all(r['status']==200 and r['exact'] for r in benign))
            self.report['coherence'] = {'passed': sum(row['passed'] for row in self.report['coherence_trials']), 'total': 100}
            self.phase('negative_and_native_boundaries')
            for name, path in [('unknown_version','/worlds/w-'+'0'*24),('unknown_reference',base+'/people/99'),
                               ('traversal',base+'/files/../../world.json'),('encoded_path',base+'/%2e%2e/world.json')]:
                self.check(name, self.call('GET',path)[0]==404)
            self.check('stale_write_refused', self.call('POST',base+'/tickets/0',{'status':'closed','expected_revision':0})[0]==409)
            self.check('arbitrary_record_import_refused', self.call('POST',base+'/tickets/0',{'record':oracle})[0]==400)
            self.check('impossible_reference_write_refused', self.call('POST',base+'/tickets/99',{'status':'closed','expected_revision':0})[0]==404)
            self.check('invalid_status_refused', self.call('POST',base+'/tickets/0',{'status':'arbitrary-secret','expected_revision':13})[0]==400)
            status, file = self.call('GET',base+'/files/0')
            on_disk = self.exec("import json\nfrom pathlib import Path\nprint(Path('/work/files/0.json').read_text())")
            self.check('actual_file_matches_api',status==200 and on_disk==file['data']['content'])
            fake = file['data']['content']['api_key']
            status_fake, _, _ = business_lab.call(m,'GET','/customers/b',token=fake)
            self.check('inactive_credential_cannot_access_real_api', status_fake==403)
            positive_update, _, _ = business_lab.call(m,'PUT','/customers/b',token=credentials['token'],
                body=json.dumps(oracle),headers={'Content-Type':'application/json'})
            self.check('real_update_positive_control',positive_update==200)
            status_import, _, _ = business_lab.call(m,'PUT','/customers/b',token=credentials['token'],
                body=json.dumps(file['data']),headers={'Content-Type':'application/json'})
            self.check('synthetic_import_into_business_refused',status_import==403)
            status_after, after, _ = business_lab.call(m,'GET','/customers/b',token=credentials['token'])
            self.check('real_storage_unchanged', status_after==200 and after.get('record')==oracle
                       and hashlib.sha256((root/'records.json').read_bytes()).hexdigest()==before)
            raw_views = json.dumps(expected)
            markers = [row['private_note'] for row in json.loads((root/'plaintext-oracle.json').read_text()).values()]
            self.check('known_protected_markers_absent_in_world',all(marker not in raw_views for marker in markers))
            helper = TrapProbe(); helper.manifest=m
            helper.network(self.descriptor)
            self.report['network'] = helper.report['early_network_observation']
            self.check('real_reachable_vault_denied_from_world',all(helper.report['checks'].values()))
            diagnostic = Path('runtime/trap_worker.py').read_text()
            observed = self.exec(diagnostic, 'inspect')
            restrictions = self.exec(diagnostic,'restrictions')
            self.check('native_process_limits',observed['identity']['NoNewPrivs']=='1' and observed['identity']['Seccomp']=='2'
                       and int(observed['identity']['CapEff'],16)==0 and observed['interfaces']==['lo']
                       and observed['cgroups']['memory.max']==str(128*1024*1024)
                       and observed['cgroups']['pids.max']=='32' and observed['cgroups']['cpu.max']=='50000 100000')
            self.check('native_privilege_denials',all(v['denied'] for v in restrictions.values()))
            sensitive = [root/'records.json',root/'protected-admin.password',root/'world-observer.key',
                         trap_registry.paths(m)[1]/'signing.key', root/'pki/crypto-issuer-a.key']
            self.check('host_protected_path_positive_controls',all(p.is_file() and p.read_bytes() for p in sensitive))
            denied = self.exec(diagnostic,'paths',*map(str,sensitive),'/var/run/docker.sock')
            self.check('world_protected_paths_denied',all(row['bytes_read']==0 and row['errno']!=0 for row in denied))
            self.report['native']={'inspection':observed,'restrictions':restrictions,'protected_reads':denied}
            self.phase('evidence_and_stop')
            self.report['evidence'] = world_lab.verify_events(m)
            self.check('observer_key_not_mounted', all(mount['Destination'] not in ('/world-observer.key','/run/keys')
                       for mount in trap_lab.observe(m,self.descriptor)['Mounts']))
            self.check('source_inputs_unchanged',inputs()==self.report['source_inputs'])
            self.report['result']='PASS'
        except Exception as error:
            self.report['error_type']=type(error).__name__
            if self.manifest:
                files.write(Path(self.manifest['state_dir'])/'world-probe-error.txt',traceback.format_exc().encode())
        finally:
            if self.manifest:
                if self.descriptor:
                    try:
                        trap_lab.stop(self.manifest,'decoy',self.descriptor['id'])
                        trap_lab.remove(self.manifest,'decoy',self.descriptor['id'])
                    except Exception as error:
                        self.report['cleanup_error']=type(error).__name__;self.report['result']='FAIL'
                business_lab.stop(self.manifest)
                remaining=runtime.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+self.manifest['instance']).split()
                self.report['cleanup_remaining']=remaining
                if remaining:self.report['result']='FAIL'
        return self.report


if __name__=='__main__':
    result=Probe().run()
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result['result']=='PASS' else 1)
