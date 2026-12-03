"""One synthetic Twenty workspace and an independently enforced two-worker read exercise."""

import json
import secrets
import subprocess
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import application_ingress as ingress, docker
from chakravyuh.demo_proof import public, require
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.twenty_task_proof import ACTORS, RESOURCES, SCENARIO, inspect_response, project
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, IMAGE, write
from tools.qualify_twenty_segmented_origin import retire
from tools.qualify_twenty_principals import TwentyPrincipalLab, data_record, identifier, qualify
from tools.twenty_ingress_lab import DOCKER, IngressLab, bind_mount, call
from tools.twenty_principal_lab import attempt_for, create_fixture, inventory


def prepare(directory, recipe, port):
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    fixture = directory / 'fixture'
    attempt = attempt_for('prepare_twenty_worker_show', directory / 'attempts')
    try:
        create_fixture(fixture, recipe, port, attempt)
        qualify(TwentyPrincipalLab(fixture, attempt))
        prepare_companies(directory, attempt)
        attempt.finish('PASS')
    except BaseException as error:
        # A failed bootstrap can already own a project. Retain receipts and remove only its exact labels/IDs.
        try:
            if (fixture / 'deployment.json').is_file():
                attempt.update(bootstrap_cleanup=retire(private_json(fixture / 'deployment.json')))
        finally:
            attempt.finish('FAIL', error_type=type(error).__name__)
        raise


def prepare_companies(directory, attempt):
    fixture = directory / 'fixture'
    enrollment = private_json(fixture / 'enrollment.json')
    lab = TwentyPrincipalLab(fixture, attempt)
    require(lab.bindings == enrollment['native_bindings'], 'different CRM fixture')
    member = enrollment['principals']['business']['session']['token']
    companies = {}
    for label, name in zip(RESOURCES, ('Northwind Customer Account', 'Contoso Billing Account')):
        status, body = lab.rest('POST', '/rest/companies', member, {'name': name})
        row = data_record(body, 'createCompany')
        require(
            status in (200, 201) and row and row['name'] == name, 'demonstration Company creation failed'
        )
        companies[label] = dict(id=identifier(row['id']), name=name)
    write(
        directory / 'prepared.json',
        dict(
            deployment=lab.fixture['deployment_id'],
            workspace=enrollment['workspace_id'],
            companies=companies,
        ),
    )


class TaskLab(IngressLab):
    direct_verifier = False
    include_member_probe = False
    worker_mounts = frozenset({'/worker','/opt/chakra/chakravyuh'})

    def client_company(self, role):
        r = self.records['customer_a' if role == 'client-a' else 'billing_b']
        return {'id': r['id'], 'name': r['name']}

    def client_keys(self):
        return {'client-a': ('target',), 'client-b': ('sibling',)}

    def worker_configuration(self,actor,worker):
        return {k:worker[k] for k in ('execution','task','resource')}

    def configure_binding(self):
        self.binding.update(schema='twenty-task-binding-v1', incident=self.presentation_id, tasks={})
        deadline = time.time_ns() + 900_000_000_000
        self.workers = {}
        for actor, label, (role, keys) in zip(ACTORS, RESOURCES, self.client_keys().items()):
            key = self.enrollment['keys'][keys[0]]
            task = dict(
                id=secrets.token_hex(16),
                company=self.records[label]['id'],
                expires_ns=min(deadline, ingress.expiry_ns(key['expiresAt'])),
            )
            self.binding['tasks'][key['id']] = task
            signing_key = Ed25519PrivateKey.generate()
            worker = dict(
                key=signing_key.public_key().public_bytes_raw().hex(),
                execution=secrets.token_hex(16),
                task=task['id'],
                task_name='Customer account lookup' if label == RESOURCES[0] else 'Billing account lookup',
                resource=label,
                workload=self.roles[role],
                credential=key['id'],
                expires_ns=task['expires_ns'],
            )
            self.workers[actor] = worker
            files = self.state / actor
            files.mkdir(mode=0o700)
            write(files / 'dispatch.key', signing_key.private_bytes_raw())
            write(files / 'task.json', self.worker_configuration(actor,worker))

    def start_workers(self):
        for actor in ACTORS:
            cid = call(
                'run',
                '-d',
                *self.common,
                '--network',
                'none',
                *bind_mount(self.state / actor, '/worker'),
                *bind_mount(ROOT / 'chakravyuh', '/opt/chakra/chakravyuh'),
                '--env',
                'PYTHONPATH=/opt/chakra',
                '--entrypoint',
                'python',
                IMAGE,
                '-c',
                'import time; time.sleep(1800)',
            )
            self.containers[actor] = cid
            self.check_owner('workload', cid)
            self.attempt.update(ingress_containers=self.containers)

    def operation(self, manifest, observer, slot):
        a, _, note, _ = SCENARIO[slot]
        actor = ACTORS[a]
        nonce = secrets.token_hex(16)
        dispatch = self.dispatch(actor,nonce,note)
        return self.observe_dispatch(manifest,observer,slot,dispatch,nonce)

    def dispatch(self,actor,nonce,note):
        cid = self.containers[actor]
        self.check_owner('workload', cid)
        proc = subprocess.run(
            [*DOCKER, 'exec', '-i', cid, 'python', '-m', 'chakravyuh.demo_worker'],
            input=canonical(dict(nonce=nonce, note=note)),
            capture_output=True,
            check=True,
            timeout=8,
        )
        return json.loads(proc.stdout)

    def observe_dispatch(self,manifest,observer,slot,dispatch,nonce):
        a, _, note, _ = SCENARIO[slot]
        actor = ACTORS[a]
        worker = self.workers[actor]
        request = authentic(dispatch, public(worker['key']))
        resource = request['resource']
        require(
            request
            == dict(
                execution=worker['execution'],
                task=worker['task'],
                nonce=nonce,
                note=note,
                resource=resource,
                action='read',
            )
            and resource in self.records,
            'worker dispatch refused',
        )
        record = self.records[resource]
        transport = self.containers[('client-a', 'client-b')[a]]
        self.check_owner('workload', transport)
        start = time.time_ns()
        require(start < worker['expires_ns'], 'worker task expired')
        result = json.loads(
            call('exec', transport, 'python', '-m', 'chakravyuh.twenty_task_wire', record['id'])
        )
        end = time.time_ns()
        # Retain actual response privately, including unexpected failures.
        write(self.state / f'wire-{slot}.json', result)
        wire = inspect_response(result, record['id'], record['digest'])
        obs = dict(
            manifest=digest(manifest),
            dispatch=digest(dispatch),
            **wire,
            start=start,
            end=end,
            protected_bytes_in_denial=0 if wire['status'] == 403 else None,
        )
        item = dict(dispatch=dispatch, wire=signed(obs, observer))
        if wire['status'] == 403:
            item['denial_response'] = result
        return item


def inspected_origin(enrollment):
    fixture = enrollment['deployment']
    require(inventory(fixture) == enrollment['native_bindings'], 'different Twenty installation')
    engine = docker.Engine()
    server = next(r for r in enrollment['native_bindings'] if r['service'] == 'server')
    info = engine.inspect('workload', server['id'])
    (net,) = info['NetworkSettings']['Networks'].values()
    network = engine.inspect('network', net['NetworkID'])
    docker.binding('network', network, fixture)
    require(
        set(network['Containers']) == {r['id'] for r in enrollment['native_bindings']},
        'unexpected CRM peer',
    )
    return dict(network=net['NetworkID'], server_ip=net['IPAddress'])


def check_isolation(lab):
    engine = docker.Engine()
    port = urlsplit(lab.enrollment['deployment']['origin']).port
    segment = engine.inspect('network', lab.networks['clients'])
    require(segment['Internal'], 'client bridge must be internal')
    gateway = segment['IPAM']['Config'][0]['Gateway']
    destinations = [
        (lab.origin['server_ip'], 3000),
        ('server', 3000),
        ('host.docker.internal', port),
        (gateway, port),
        ('127.0.0.1', port),
    ]
    results = {}
    expected_networks = dict(
        policy={lab.networks['policy']},
        authorizer={lab.networks['decisions'], lab.networks['policy']},
        edge={lab.networks['decisions'], lab.networks['clients'], lab.origin['network']},
    )
    for role, cid in lab.containers.items():
        lab.check_owner('workload', cid)
        info = engine.inspect('workload', cid)
        networks = info['NetworkSettings']['Networks']
        require(
            not any(info['NetworkSettings']['Ports'].values())
            and info['HostConfig']['CapDrop'] == ['ALL']
            and info['HostConfig']['ReadonlyRootfs']
            and not info['HostConfig']['Privileged']
            and info['State']['Running'],
            'excess runtime authority',
        )
        if role in ACTORS:
            require(
                set(networks) == {'none'}
                and {m['Destination'] for m in info['Mounts']} == lab.worker_mounts
                and all(m['RW'] is False for m in info['Mounts']),
                'worker isolation',
            )
        elif role.startswith('client-'):
            require(
                {v['NetworkID'] for v in networks.values()} == {lab.networks['clients']},
                'transport isolation',
            )
            require(
                set(private_json(lab.state / (role + '.json'))['tokens']) == set(lab.client_keys()[role]),
                'transport credential scope',
            )
        else:
            require(
                {v['NetworkID'] for v in networks.values()} == expected_networks[role], 'ingress isolation'
            )
            continue
        # Use the same namespace as the worker or transport. No network attachments are added.
        checks = []
        for host, number in destinations:
            observation = json.loads(
                call(
                    'exec', cid, 'python', '-m', 'chakravyuh.twenty_task_wire', '--route', host, str(number)
                )
            )
            checks.append(observation)
            lab.attempt.update(direct_routes=results | {role: checks})
            require(observation['result'] == 'blocked', 'unguarded route reachable by ' + role)
        results[role] = checks
    return results, gateway


def exercise(directory, state, activity, before_note, progress, *, lab_class=TaskLab):
    state.mkdir(mode=0o700)
    attempt = attempt_for('twenty_task_exercise', state / 'attempts')
    lab, passed, error_type = None, False, None
    try:
        fixture = directory / 'fixture'
        enrollment = private_json(fixture / 'enrollment.json')
        prepared = private_json(directory / 'prepared.json')
        require(
            prepared['deployment'] == enrollment['deployment']['deployment_id']
            and prepared['workspace'] == enrollment['workspace_id'],
            'prepared installation identity',
        )
        origin = inspected_origin(enrollment)
        principal = TwentyPrincipalLab(fixture, attempt)
        records = {k: dict(v) for k, v in prepared['companies'].items()}
        for label, key_name in zip(RESOURCES, ('target', 'sibling')):
            r = records[label]
            status, body = principal.rest(
                'GET', '/rest/companies/' + r['id'], enrollment['keys'][key_name]['token']
            )
            row = data_record(body, 'company')
            require(
                status == 200 and row['id'] == r['id'] and row['name'] == r['name'], 'native record control'
            )
            r['digest'] = digest(row)
        other = records['billing_b']
        status, body = principal.rest(
            'GET', '/rest/companies/' + other['id'], enrollment['keys']['target']['token']
        )
        require(
            status == 200 and digest(data_record(body, 'company')) == other['digest'],
            'narrower-than-native control',
        )
        # The existing gateway mounts only this fixture's scoped profiles. Each worker transport receives its own key.
        lab = lab_class(state, enrollment | {'company': prepared['companies']['customer_a']}, origin, attempt)
        lab.presentation_id = activity
        lab.records = records
        lab.start()
        lab.start_workers()
        isolation, gateway = check_isolation(lab)
        alternate_routes = {}
        for role, keys in lab.client_keys().items():
            alternate = lab.probe(role, 'edge', '/graphql', '--method', 'POST', '--credential', keys[0])
            alternate_routes[role] = dict(status=alternate.get('status'), bytes=alternate['body_bytes'])
            attempt.update(**{role + '_alternate': alternate})
            require(
                alternate['status'] == 403 and alternate['body_bytes'] == 0,
                'unexpected alternate CRM route',
            )
        observer = Ed25519PrivateKey.generate()
        manifest = dict(
            schema='twenty-worker-show-v2',
            deployment=prepared['deployment'],
            workspace=prepared['workspace'],
            incident=lab.binding['incident'],
            presentation=activity,
            policy=ingress.revision(lab.binding),
            records=records,
            workers=lab.workers,
            observer=observer.public_key().public_bytes_raw().hex(),
            witness=lab.witness.public_key().public_bytes_raw().hex(),
            controls=dict(
                native_cross_read=other['digest'],
                native_status=status,
                native_credential=enrollment['keys']['target']['id'],
                direct_routes=isolation,
                alternate_routes=alternate_routes,
                origin_ip=origin['server_ip'],
                client_gateway=gateway,
                browser_port=urlsplit(enrollment['deployment']['origin']).port,
            ),
            source=attempt.value['source_revision'],
        )
        trust = dict(manifest=digest(manifest), owner=lab.owner.public_key().public_bytes_raw().hex())
        report = dict(manifest=signed(manifest, lab.owner), decisions=[], operations=[])
        pin_dir = directory / 'trust' / activity
        pin_dir.mkdir(mode=0o700, parents=True)
        for slot in range(len(SCENARIO)):
            if slot == 2:
                before_note()
            report['operations'].append(lab.operation(manifest, observer, slot))
            report['decisions'] = lab.ingress_entries()
            require(report['decisions'], 'missing signed ingress evidence')
            trust['tail'] = digest(report['decisions'][-1])
            write(state / f'report-{slot}.json', report)
            write(pin_dir / f'trust-{slot}.json', trust)
            graph = project(report, trust, count=slot + 1)
            attempt.update(verified_slots=slot + 1)
            progress(graph, report)
        require(
            inventory(enrollment['deployment']) == enrollment['native_bindings'],
            'native installation changed',
        )
        passed = True
        return graph, report
    except BaseException as error:
        error_type = type(error).__name__
        raise
    finally:
        errors, remaining = lab.close() if lab else ([], {})
        clean = (
            remaining is not None
            and not errors
            and not any(v for obj in remaining.values() for v in obj.values())
        )
        attempt.finish(
            'PASS' if passed and clean else 'FAIL',
            error_type=error_type,
            cleanup_errors=errors,
            cleanup_remaining=remaining,
        )
        require(clean, 'ingress cleanup incomplete')
