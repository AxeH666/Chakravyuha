"""Run three matched Twenty performance pairs and a separate direct native baseline."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import threading
import time
import uuid

from chakravyuh.adapters import docker
from tools import application_pilot_common, qualify_docker_adapter as baseline
from tools.application_profiles import private_json, save_private
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_ingress import check
from tools.twenty_ingress_lab import DOCKER, bind_mount, verify_origin
from tools.twenty_performance_client import window
from tools.twenty_principal_lab import attempt_for
from tools.twenty_response_lab import ResponseLab, WriterTransport
from tools.qualify_twenty_response import wait_for


class PerformanceLab(ResponseLab):
    def start_container(self, role, network, arguments):
        if role == 'edge':
            path = self.state / 'envoy.json'
            config = private_json(path)
            edge = config['static_resources']['listeners'][0]
            chain = edge['filter_chains'][0]
            validation = chain['transport_socket']['typed_config']['common_tls_context']['validation_context']
            validation['match_typed_subject_alt_names'] = [
                {'san_type': 'DNS', 'matcher': {'exact': 'client-a'}},
            ]
            unprotected = deepcopy(edge)
            unprotected['name'] = 'owner_benchmark_baseline'
            unprotected['address']['socket_address']['port_value'] = 8444
            manager = unprotected['filter_chains'][0]['filters'][0]['typed_config']
            manager['stat_prefix'] = 'twenty_benchmark_baseline'
            virtual_host = manager['route_config']['virtual_hosts'][0]
            virtual_host['domains'] = ['edge', 'edge:8444']
            manager['http_filters'] = [f for f in manager['http_filters']
                                       if f['name'] == 'envoy.filters.http.router']
            config['static_resources']['listeners'].append(unprotected)
            save_private(path, config)
        if role in ('client-a', 'verifier'):
            self.run_input = (self.state / 'performance/current')
            self.run_input.mkdir(mode=0o700, parents=True, exist_ok=True)
            arguments = [*bind_mount(ROOT / 'tools/twenty_performance_client.py',
                                     '/opt/chakra/performance_client.py'),
                         *bind_mount(self.run_input, '/run/performance', writable=True),
                         *arguments]
        return super().start_container(role, network, arguments)


def sample_bindings(lab, control):
    engine = docker.Engine()
    containers = [dict(row, service='app/' + row['service']) for row in lab.origin['bindings']]
    containers.append(control.inspect())
    for role, cid in lab.containers.items():
        lab.check_owner('workload', cid)
        inspected = engine.inspect('workload', cid)
        check(inspected['Id'] == cid and inspected['State']['Running'], 'measurement role changed')
        containers.append({'id': cid, 'service': 'ingress/' + role,
                           'image': inspected['Image'], 'started_at': inspected['State']['StartedAt']})
    return containers


def read_rows(path):
    if not path.exists():
        return []
    return [json.loads(row) for row in path.read_bytes().splitlines()]


def run_arm(lab, control, role, mode, arm_directory, bindings):
    start = time.time_ns() + 4_000_000_000
    counters, stop = [], threading.Event()
    worker = threading.Thread(target=baseline.native_counters,
                              args=({'containers': bindings}, stop, counters))
    worker.start()
    try:
        with ThreadPoolExecutor(max_workers=1) as concurrent:
            control_work = concurrent.submit(window, arm_directory, 'control', control.read, start)
            with (arm_directory / 'client.log').open('xb') as log:
                result = subprocess.run(
                    [*DOCKER, 'exec', lab.containers[role], 'python', '-m', 'performance_client',
                     mode, str(start)], stdout=log, stderr=subprocess.STDOUT,
                    timeout=155, check=False,
                )
            control_work.result()
            if result.returncode:
                raise RuntimeError('owned performance client failed')
    finally:
        stop.set()
        worker.join(timeout=15)
        app = {}
        for phase in ('warmup', 'measured'):
            source = lab.run_input / f'{mode}-{phase}.jsonl'
            if source.exists():
                source.rename(arm_directory / ('application-' + phase + '.jsonl'))
            app[phase] = read_rows(arm_directory / ('application-' + phase + '.jsonl'))
        ctl = {phase: read_rows(arm_directory / f'control-{phase}.jsonl')
               for phase in ('warmup', 'measured')}
        record = {
            'mode': mode, 'start_wall_ns': start, 'resource_identities': bindings,
            'native_counters': counters, 'application': app, 'control': ctl,
            'summary': application_pilot_common.summarize(app['measured'], 120),
            'control_summary': application_pilot_common.summarize(ctl['measured'], 120),
        }
        write(arm_directory / 'result.json', record)
    check(not worker.is_alive(), 'native counter sampler alive')
    return record


def gate(records):
    summary, control = records['summary'], records['control_summary']
    counts = Counter(row['service'] for row in records['native_counters'])
    return (summary['slots'] == 120 and summary['succeeded'] >= 119
            and control['slots'] == control['succeeded'] == 120
            and all(len(records[lane]['warmup']) == 20
                    and all(row['ok'] for row in records[lane]['warmup'])
                    for lane in ('application', 'control'))
            and set(counts) == {row['service'] for row in records['resource_identities']}
            and min(counts.values(), default=0) >= 120
            and all('error' not in row for row in records['native_counters']))


def run(lab, setup, control, attempt):
    public = lab.setup_response(setup, setup['keys']['excluded'])
    from chakravyuh.adapters import credential_response as response
    from chakravyuh.adapters.workload import sign
    disabled = sign(lab.grant['value'] | {'expires_ns': lab.grant['value']['starts_ns']},
                    lab.owner, response.GRANT_DOMAIN)
    save_private(lab.inputs / 'active-grant.json', disabled)
    save_private(lab.role_files['writer'] / 'active-grant.json', disabled)
    broker = response.CredentialBroker(
        lab.state / 'idle-broker.sqlite', active_grant=lambda: disabled,
        key=lab.response_keys['broker'],
        keys={name: public[name] for name in ('owner', 'witness', 'operator', 'verifier', 'receipt')},
        transport=WriterTransport(lab),
    )
    try:
        bindings = sample_bindings(lab, control)
        attempt.update(configuration_sha256={
            name: sha256((lab.state / name).read_bytes()).hexdigest()
            for name in ('envoy.json', 'opa-data.json')
        })
        path = '/rest/companies/' + lab.binding['company']
        startup = []

        def ready():
            result = lab.probe('client-a', 'edge', path, '--credential', 'target')
            startup.append(result)
            attempt.update(startup_checks=startup)
            return result['status'] == 200 and result['exact_company']

        wait_for(ready, 20)
        check(broker.journal() == [], 'performance cohort must be observe-only')
        results = {}
        for name, mode in [('direct', 'direct'), ('1a', 'baseline'), ('1b', 'protected'),
                           ('2a', 'protected'), ('2b', 'baseline'),
                           ('3a', 'baseline'), ('3b', 'protected')]:
            check(sample_bindings(lab, control) == bindings, 'immutable run bindings changed')
            directory = lab.state / 'performance' / name
            directory.mkdir(mode=0o700)
            print(f'Beginning {name} {mode} 20 warmup plus 120 measured slots', flush=True)
            result = run_arm(lab, control, 'verifier' if mode == 'direct' else 'client-a',
                             mode, directory, bindings)
            results[name] = {key: result['summary'][key] for key in ('slots', 'succeeded', 'p95_ns')}
            results[name].update(
                mode=mode, control_correct=result['control_summary']['succeeded'],
                gate=gate(result), result_sha256=sha256((directory / 'result.json').read_bytes()).hexdigest(),
            )
            attempt.update(arms=results)
            print(f'Completed {name}: {results[name]["succeeded"]}/120 at p95 '
                  f'{results[name]["p95_ns"] / 1e6:.3f} ms', flush=True)
        pairs = []
        for index in range(1, 4):
            arms = {row['mode']: row for row in (results[f'{index}a'], results[f'{index}b'])}
            base, protected = arms['baseline'], arms['protected']
            change = 100 * (protected['p95_ns'] / base['p95_ns'] - 1)
            pairs.append({'pair': index, 'p95_overhead_percent': change,
                          'gate': base['gate'] and protected['gate'] and change <= 20})
        attempt.update(pairs=pairs, final_bindings=sample_bindings(lab, control),
                       idle_broker_entries=len(broker.journal()))
        check(broker.journal() == [] and results['direct']['gate'] and all(p['gate'] for p in pairs),
              'one or more performance gates failed')
    finally:
        broker.db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    parser.add_argument('--native-run', type=Path, required=True)
    args = parser.parse_args()
    fixture = args.fixture.absolute()
    enrollment = private_json(fixture / 'enrollment.json')
    retained_origin = private_json(fixture / 'origin-private.json')
    origin = verify_origin(enrollment, retained_origin['network'])
    check(origin == retained_origin, 'private origin changed')
    setup = private_json(args.native_run / 'provision' / 'provision' / 'setup-result.json')
    directory = ROOT / '.local' / 'twenty-response' / ('performance-' + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    attempt = attempt_for('twenty_performance', directory / 'attempts')
    files = ('tools/qualify_twenty_performance.py', 'tools/twenty_performance_client.py',
             'chakravyuh/adapters/credential_response.py', 'runtime/twenty_credential_writer.py',
             'runtime/twenty_ingress.py', 'policy/twenty/ingress.rego',
             'tools/twenty_response_lab.py', 'tools/twenty_ingress_config.py',
             'chakravyuh/sampling.py', 'chakravyuh/decision_log.py')
    attempt.update(authority='benchmark-only', state=directory.name, origin=origin,
                   performance_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest()
                                       for name in files})
    print(f'Performance owner state {directory.name}', flush=True)
    lab, control = PerformanceLab(directory, enrollment, origin, attempt), None
    ok, error_type = False, None
    try:
        control = application_pilot_common.Control()
        run(lab, setup, control, attempt)
        ok = True
    except Exception as error:
        error_type = type(error).__name__
        raise
    finally:
        errors, remaining = lab.close()
        if control is not None:
            try:
                attempt.update(independent_control_cleanup=control.close())
            except Exception as error:
                errors.append({'control_error': type(error).__name__})
        cleaned = remaining is not None and not errors and not any(
            value for row in remaining.values() for value in row.values())
        attempt.finish('PASS' if ok and cleaned else 'FAIL', cleanup_errors=errors,
                       cleanup_remaining=remaining, error_type=error_type)
        if ok and not cleaned:
            raise RuntimeError('benchmark owned cleanup incomplete')


if __name__ == '__main__':
    main()
