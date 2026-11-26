"""Qualify project-scoped Twenty network boundaries and worker pressure."""

import argparse
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.parse import urlsplit
from uuid import uuid4

from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import canonical
from tools import qualify_twenty_worker as worker
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab, data_record, identifier
from tools.twenty_principal_lab import compose, compose_environment, inventory, run

DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')
SERVER = 'server'
WORKER = 'worker'
NETWORK_FILE = 'network.yml'


def checked(condition, reason):
    if not condition:
        raise NativeRefusal(reason)


def command(*args, timeout=30):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def retain_failure(lab, label, result):
    folder = ROOT / '.local' / 'twenty-network' / 'failures'
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / (label + '-' + uuid4().hex + '.json')
    payload = canonical({'label': label, 'returncode': result.returncode,
                         'stdout': result.stdout, 'stderr': result.stderr,
                         'command': list(result.args) if isinstance(result.args, (list, tuple)) else [result.args]})
    write(path, payload)
    lab.attempt.update(failure_output={'label': label, 'path': path.name,
                                       'stdout_sha256': sha256(result.stdout.encode()).hexdigest(),
                                       'stderr_sha256': sha256(result.stderr.encode()).hexdigest()})


def tcp(container_id, host, port):
    script = ("const net=require('net');const s=net.connect({host:process.argv[1],"
              "port:+process.argv[2]},()=>{s.end();process.exit(0)});"
              "s.setTimeout(3000,()=>{s.destroy();process.exit(2)});"
              "s.on('error',()=>process.exit(1));")
    return command(*DOCKER, 'exec', container_id, 'node', '-e', script, host,
                   str(port), timeout=10).returncode == 0


def dns(container_id, name):
    script = ("require('dns').lookup(process.argv[1],(e,a)=>{"
              "process.stdout.write(e?'FAIL':'OK');process.exit(e?1:0)});")
    result = command(*DOCKER, 'exec', container_id, 'node', '-e', script, name,
                     timeout=10)
    return result.stdout.strip() == 'OK'


def health(origin):
    url = urlsplit(origin)
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
    try:
        connection.request('GET', '/healthz')
        response = connection.getresponse()
        response.read(65537)
        return response.status == 200
    finally:
        connection.close()


def service_ids(rows):
    return {row['service']: row['id'] for row in rows}


def network_checks(ids):
    return {
        'server_db': tcp(ids[SERVER], 'db', 5432),
        'worker_db': tcp(ids[WORKER], 'db', 5432),
        'server_redis': tcp(ids[SERVER], 'redis', 6379),
        'worker_redis': tcp(ids[WORKER], 'redis', 6379),
        'worker_server': tcp(ids[WORKER], SERVER, 3000),
        'internal_dns': dns(ids[SERVER], 'db'),
        'server_external': tcp(ids[SERVER], '1.1.1.1', 443),
        'worker_external': tcp(ids[WORKER], '1.1.1.1', 443),
        'external_dns': dns(ids[SERVER], 'example.com'),
    }


def topology(directory, fixture):
    (directory / NETWORK_FILE).unlink(missing_ok=True)
    labels = {'io.chakravyuh.owner': fixture['owner'],
              'io.chakravyuh.instance': fixture['deployment_id']}
    write(directory / NETWORK_FILE, f'''services:
  server:
    networks: [server-net, edge]
  worker:
    networks: [worker-net]
  db:
    networks: [server-net, worker-net]
  redis:
    networks: [server-net, worker-net]
networks:
  server-net:
    driver: bridge
    internal: true
    labels: {json.dumps(labels)}
  worker-net:
    driver: bridge
    internal: true
    labels: {json.dumps(labels)}
  edge:
    driver: bridge
    internal: false
    driver_opts:
      com.docker.network.bridge.enable_ip_masquerade: "false"
      com.docker.network.bridge.enable_icc: "false"
    labels: {json.dumps(labels)}
'''.encode())


def apply_topology(directory, fixture, lab):
    env = compose_environment((directory / 'compose.yml').read_bytes())
    command_line = [*compose(directory, fixture), '-f', str(directory / NETWORK_FILE)]
    result = subprocess.run([*command_line, 'up', '-d', '--force-recreate', '--wait',
                             '--wait-timeout', '300', SERVER, WORKER, 'db', 'redis'],
                            env=env, capture_output=True, text=True, timeout=360)
    if result.returncode != 0:
        retain_failure(lab, 'topology', result)
    checked(result.returncode == 0, 'project-scoped topology failed')
    default = fixture['project'] + '_default'
    present = command(*DOCKER, 'network', 'inspect', default)
    if present.returncode == 0:
        info = json.loads(present.stdout)[0]
        if not info.get('Containers'):
            command(*DOCKER, 'network', 'rm', default)
    return inventory(fixture)


def cpu_state(worker_id):
    nano = json.loads(command(*DOCKER, 'inspect', '--format',
                              '{{json .HostConfig.NanoCpus}}', worker_id).stdout)
    max_line = command(*DOCKER, 'exec', worker_id, 'cat', '/sys/fs/cgroup/cpu.max')
    return {'nano_cpus': nano, 'cpu_max': max_line.stdout.strip()}


def set_cpu(lab, worker_id, cpus):
    result = command(*DOCKER, 'update', '--cpus', str(cpus), worker_id)
    if result.returncode != 0:
        retain_failure(lab, 'cpu-update', result)
    checked(result.returncode == 0, 'worker CPU limit update failed')
    state = cpu_state(worker_id)
    expected = int(cpus * 1_000_000_000)
    checked(state['nano_cpus'] == expected, 'worker CPU limit differs')
    checked(state['cpu_max'].split()[0] == str(expected // 10_000),
            'effective worker cgroup CPU quota differs')
    return state


def pressure_cycle(lab, worker_id, action):
    pressure = None
    restored = None
    try:
        pressure = set_cpu(lab, worker_id, 0.25)
        result = action()
    finally:
        restored = set_cpu(lab, worker_id, 1)
        lab.attempt.update(worker_cpu_restored=restored)
    return pressure, result, restored


def counts(values):
    return {value: values.count(value) for value in sorted(set(values))}


def exact_company(lab, token, company):
    status, body = lab.rest('GET', '/rest/companies/' + company['id'], token)
    row = data_record(body, 'company')
    checked(status == 200 and isinstance(row, dict) and row.get('id') == company['id']
            and row.get('name') == company['name'], 'retained company differs')
    return row


def exact_effect(lab, token, effect, workflow):
    status, body = lab.rest('GET', '/rest/companies/' + effect['id'], token)
    row = data_record(body, 'company')
    created = (row or {}).get('createdBy') or {}
    checked(status == 200 and isinstance(row, dict) and row.get('id') == effect['id']
            and row.get('name') == effect['name']
            and created.get('source') == 'MANUAL'
            and (created.get('context') or {}).get('workflowId') == workflow['id'],
            'workflow effect readback differs')
    return row


def wait_run(lab, owner, workflow, step, name, run_id):
    row, observations = worker.wait_terminal(lab, owner, run_id)
    checked(row.get('status') == 'COMPLETED', 'workflow run did not complete')
    effect = worker.effect(row, workflow, step, name)
    exact_effect(lab, owner, effect, workflow)
    return {'status': row['status'], **worker.timings(observations)}


def qualify(lab):
    accounts = private_json(lab.directory / 'accounts.json')
    enrollment = private_json(lab.directory / 'enrollment.json')
    checked(enrollment['deployment'] == lab.fixture, 'owned enrollment differs')
    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    enrolled = enrollment['principals']['business']
    original, = enrolled['roles']
    worker.check_member(lab, member, enrolled, original['id'])
    retained = lab.company_workflow(owner)

    before_ids = service_ids(inventory(lab.fixture))
    before = network_checks(before_ids)
    before_health = health(lab.origin)
    lab.step(operation='network_baseline', check=before_health,
             **before, host_health=before_health)

    topology(lab.directory, lab.fixture)
    bindings_after = apply_topology(lab.directory, lab.fixture, lab)
    after_ids = service_ids(bindings_after)
    after = network_checks(after_ids)
    after_health = health(lab.origin)
    lab.step(operation='network_restricted', check=after_health,
             **after, host_health=after_health)
    checked(after_health, 'published origin unavailable after topology')
    checked(after['server_db'] and after['worker_db']
            and after['server_redis'] and after['worker_redis']
            and after['internal_dns'], 'allowed dependency unavailable after topology')
    checked(not after['worker_server'], 'worker still reached the server peer')
    checked(not after['worker_external'], 'worker external egress remained available')
    checked(before['worker_server'] and before['worker_external'],
            'baseline allowed controls were not reachable')
    lab.step(operation='server_egress_characterization', check=True,
             server_external=after['server_external'],
             worker_external=after['worker_external'])

    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    worker.check_member(lab, member, enrolled, original['id'])
    exact_company(lab, owner, retained)
    exact_company(lab, member, retained)

    workflow = worker.create_workflow(lab, owner, 'network-pressure')
    workflow['version'] = identifier(worker.current_version(lab, owner, workflow)
                                     ['currentVersion']['id'])
    business_name = 'net-pressure-' + uuid4().hex[:10]
    step = worker.add_record_step(lab, owner, workflow, business_name)
    worker.set_manual_trigger(lab, owner, workflow, step)
    worker.activate(lab, owner, workflow)
    job = wait_run(lab, owner, workflow, step, business_name,
                   worker.start_run(lab, owner, workflow))
    lab.step(operation='worker_job_on_restricted_network', check=True,
             terminal_status=job['status'])

    worker_id = after_ids[WORKER]
    original_cpu = cpu_state(worker_id)

    def pressure_action():
        runs = [worker.start_run(lab, owner, workflow) for _ in range(6)]
        time.sleep(1)
        mid = [worker.run_state(lab, owner, run_id)['status'] for run_id in runs]
        completed = [wait_run(lab, owner, workflow, step, business_name, run_id)
                     for run_id in runs]
        return runs, mid, completed

    pressure_cpu, (runs, mid, completed), restored_cpu = pressure_cycle(
        lab, worker_id, pressure_action)
    mid_counts = counts(mid)
    checked(mid_counts.get('ENQUEUED', 0) + mid_counts.get('RUNNING', 0) > 0,
            'pressure sample did not observe queued work')
    checked(all(row['status'] == 'COMPLETED' for row in completed),
            'pressure cohort did not complete')
    lab.step(operation='worker_pressure', check=True, mid_statuses=mid_counts,
             completed=len(completed), during_pressure=completed[0],
             cpu_pressure=pressure_cpu, cpu_restored=restored_cpu)
    after_recovery = wait_run(lab, owner, workflow, step, business_name,
                              worker.start_run(lab, owner, workflow))
    lab.step(operation='worker_after_pressure_recovery', check=True,
             terminal_status=after_recovery['status'])
    checked(inventory(lab.fixture) == bindings_after, 'network deployment identity changed')
    lab.attempt.update(network_pressure={
        'before': before,
        'after': after,
        'before_health': before_health,
        'after_health': after_health,
        'worker_cpu_original': original_cpu,
        'worker_cpu_pressure': pressure_cpu,
        'worker_cpu_restored': restored_cpu,
        'mid_statuses': mid_counts,
        'pressure_runs': completed,
        'during_pressure': completed[0],
        'after_recovery': after_recovery,
        'restricted_network': True,
    })
    worker.check_member(lab, member, enrolled, original['id'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('twenty-network-pressure',
        source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')),
        command='qualify_twenty_network_pressure',
        directory=ROOT / '.local' / 'twenty-network' / 'attempts')
    files = ('tools/qualify_twenty_network_pressure.py', 'tests/test_twenty_network_pressure.py',
             'tools/qualify_twenty_worker.py',
             'tools/qualify_twenty_principals.py', 'tools/qualify_twenty_business_permissions.py',
             'tools/qualify_docker_observation.py', 'tools/twenty_principal_lab.py',
             'tools/application_profiles.py', 'chakravyuh/attempts.py', 'chakravyuh/evidence.py',
             'chakravyuh/backup_store.py', 'chakravyuh/runtime.py',
             'chakravyuh/adapters/docker.py', 'chakravyuh/adapters/registry.py',
             'docs/evidence/adapter-d1-twenty-baseline.json', 'uv.lock')
    attempt.update(source_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest()
                                  for name in files})
    try:
        directory = args.directory.absolute()
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(lock, LOCK_EX | LOCK_NB)
            qualify(TwentyPrincipalLab(directory, attempt))
        finally:
            os.close(lock)
        attempt.finish('SCOPED_PASS')
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()