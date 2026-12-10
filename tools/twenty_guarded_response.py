"""Owner-operated response on the same workspace that completed guarded enrollment."""
from contextlib import nullcontext
import json

from chakravyuh.adapters import docker, registry
from chakravyuh.evidence import digest
from tools import twenty_origin_guard as guard
from tools.application_profiles import private_json, save_private
from tools.qualify_docker_observation import IMAGE, write
from tools.qualify_twenty_response import native_trial
from tools.twenty_guarded_enrollment import GuardedPrincipals, infrastructure
from tools.twenty_ingress_lab import ENVOY, call
from tools.twenty_principal_lab import run
from tools.twenty_response_lab import ResponseLab
from tools.twenty_response_probe import provision_material
from tools.verify_twenty_response import verify

# A bounded startup barrier lets the owner bind the writer's actual namespace before
# allowing the process to open its control listener. The original entrypoint owns the PID after exec.
WAIT_WRITER = """import os, sys, time
from pathlib import Path
end = time.monotonic() + 320
while not Path('/run/keys/runtime-ready').is_file():
    if time.monotonic() >= end:
        sys.exit(1)
    time.sleep(0.1)
os.execv(sys.executable, [sys.executable, '-m', 'runtime.twenty_credential_writer'])
"""


def registered_revision(envelope, public, fixture, revision, pin):
    value = registry.verified(envelope, public)
    scope = {k: fixture[k] for k in ('owner', 'project', 'deployment_id')}
    if (digest(envelope) != pin or value['revision'] != revision
            or value['scope'] != scope or value['system_id'] != fixture['deployment_id']):
        raise RuntimeError('registration differs from the enrolled revision')
    return value


def verify_successor(previous, current):
    before = {row['id']: row['binding'] for row in previous}
    after = {row['id']: row['binding'] for row in current}
    if set(before) != set(after) | {'provisioner'} or 'provisioner' in after:
        raise RuntimeError('runtime component set differs')
    for role, binding in after.items():
        expected = before[role].copy()
        if role == 'server':
            if expected['id'] == binding['id']:
                raise RuntimeError('bootstrap server still active')
            expected.update(id=binding['id'], started_at=binding['started_at'])
        if expected != binding:
            raise RuntimeError('registered workload, network or storage binding changed')


class GuardedResponse(ResponseLab):
    # The scoped readback role performs all direct verification for this profile.
    direct_verifier = False

    def __init__(self, state, enrollment, application, attempt, up, owner, registration):
        super().__init__(state, enrollment, {'network': application['networks']['origin'],
                                            'server_ip': application['addresses']['server']['origin']}, attempt, owner=owner)
        self.application = application
        self.fixture = enrollment['deployment']
        self.up = up
        self.registry_owner = owner
        self.registry = registration
        self.registration = None

    def start_container(self, role, network, arguments):
        if role == 'writer':
            if arguments[-3:] != [IMAGE, '-m', 'runtime.twenty_credential_writer']:
                raise RuntimeError('unexpected writer entrypoint')
            arguments = [*arguments[:-2], '-c', WAIT_WRITER]
        return super().start_container(role, network, arguments)

    def runtime_peers(self):
        origin = self.application['networks']['origin']
        engine = docker.Engine()
        extras = {'edge': [self.networks['clients'], self.networks['decisions']],
                  'writer': [self.networks['response']]}
        roles = {}
        for role in guard.RESPONSE_ROLES:
            cid = self.containers[role]
            self.check_owner('workload', cid)
            info = engine.inspect('workload', cid)
            host = info['HostConfig']
            nets = {v['NetworkID']: v for v in info['NetworkSettings']['Networks'].values()}
            if (info['Id'] != cid or not info['State']['Running']
                    or set(nets) != {origin, *extras.get(role, [])}
                    or info['Config']['Image'] != (ENVOY if role == 'edge' else IMAGE)
                    or any(info['NetworkSettings']['Ports'].values()) or host['Privileged']
                    or host['CapAdd'] or host['CapDrop'] != ['ALL'] or not host['ReadonlyRootfs']
                    or host['SecurityOpt'] != ['no-new-privileges:true']):
                raise RuntimeError('response role runtime differs')
            roles[role] = {'id': cid, 'started_at': info['State']['StartedAt'], 'image': info['Image'],
                           'networks': sorted(nets), 'address': nets[origin]['IPAddress'],
                           'endpoint': nets[origin]['EndpointID']}
        if len({v['address'] for v in roles.values()}) != len(roles):
            raise RuntimeError('response roles must have distinct private addresses')
        return roles

    def current_origin(self):
        from tools.qualify_twenty_segmented_origin import inspect_layout
        roles = self.runtime_peers()
        app = inspect_layout(self.fixture, peer=None, response_peers=[r['id'] for r in roles.values()])
        if app != self.application:
            raise RuntimeError('qualified application changed')
        registration = self.registry.current(self.fixture['deployment_id'])
        if registration != self.registration:
            raise RuntimeError('runtime registration changed')
        return {'schema': 'twenty-guarded-response-origin-v1', 'network': app['networks']['origin'],
                'server_ip': app['addresses']['server']['origin'], 'application': app,
                'roles': roles, 'guard_sha256': digest(self.guard), 'registration_sha256': digest(registration)}

    def check_unenrolled_peer(self, probe):
        # A disposable credential-free peer exercises drift before live authority exists.
        cid = self.start_container('boundary-control', self.origin['network'], [
            '--entrypoint', 'python', IMAGE, '-I', '-c', 'import time;time.sleep(120)'])
        try:
            self.check_owner('workload', cid)
            health = [['crm', self.origin['server_ip'], 3000, 'health']]
            observed = json.loads(call('exec', cid, 'python', '-I', '-c', probe, json.dumps(health)))['crm']
            if observed['connected'] or self.grant is not None:
                raise RuntimeError('unenrolled peer reached the guarded application or found live authority')
            try:
                self.current_origin()
            except RuntimeError as error:
                if str(error) != 'unexpected endpoint on private network':
                    raise
            else:
                raise RuntimeError('changed native peer set accepted')
            self.attempt.update(unenrolled_peer={'id': cid, 'transport': observed, 'origin_refused': True})
        finally:
            self.check_owner('workload', cid)
            call('rm', '-f', cid)
            del self.containers['boundary-control']
        if self.current_origin() != self.origin:
            raise RuntimeError('native state did not recover after removing the control peer')

    def issue_elapsed_grant(self, clock, transport):
        if self.current_origin() != self.origin:
            raise RuntimeError('native origin changed before grant')
        super().issue_elapsed_grant(clock, transport)

    def setup_response(self, setup, native_key, *, changed_origin=False, elapsed=False):
        from tools.qualify_twenty_segmented_origin import inspect_layout, qualify, PROBE
        if not elapsed or changed_origin:
            raise ValueError('guarded response requires the elapsed grant profile')
        public = super().setup_response(setup, native_key, elapsed=True)
        roles = self.runtime_peers()
        ids = [v['id'] for v in roles.values()]
        if inspect_layout(self.fixture, peer=None, response_peers=ids) != self.application:
            raise RuntimeError('application changed before guard installation')
        self.guard = guard.verify_and_install(self.fixture, self.application, peer=None, response_roles=roles)
        cid = self.application['services']['server']['id']
        if (self.runtime_peers() != roles or inspect_layout(self.fixture, peer=None, response_peers=ids) != self.application
                or run(*guard.ENGINE, 'exec', cid, 'readlink', '/proc/self/ns/net') != self.guard['namespace']):
            raise RuntimeError('native guard bindings changed')
        run(*guard.ENGINE, 'exec', cid, 'sh', '-ec', f'echo start > {guard.GATE}', timeout=5)
        self.up('--no-deps', '--wait', '--wait-timeout', '300', 'server')
        if qualify(self.fixture, self.attempt, self.application, peer=None, response_peers=ids) != self.application:
            raise RuntimeError('operational application paths failed qualification')
        checks = {}
        for role, row in roles.items():
            check = [['crm', self.origin['server_ip'], 3000, 'health']]
            # Namespace-sharing probes never receive the role's mounts or credentials.
            raw = run(*guard.ENGINE, 'run', '--rm', '--pull=never', '--network', 'container:' + row['id'],
                      *self.common, '--entrypoint', 'python', IMAGE, '-I', '-c', PROBE, json.dumps(check))
            checks[role] = json.loads(raw)['crm']
            self.attempt.update(response_paths=checks)
            if checks[role].get('status') != 200:
                raise RuntimeError('approved response path unavailable')
        components, dependencies = infrastructure(self.fixture, self.application, docker.Engine())
        scope = {k: self.fixture[k] for k in ('owner', 'deployment_id', 'project')}
        self.registration = docker.enroll(self.registry, engine=docker.Engine(), owner_key=self.registry_owner,
            system_id=self.fixture['deployment_id'], adapter_id=self.bootstrap['adapter_id'], revision=2,
            scope=scope, components=components, relationships=dependencies)
        verify_successor(self.bootstrap['components'], self.registration['value']['components'])
        self.origin = self.current_origin()
        if self.origin['roles'] != roles:
            raise RuntimeError('response peer changed since guard qualification')
        self.check_unenrolled_peer(PROBE)
        write(self.state / 'origin.json', self.origin)
        write(self.state / 'registration.json', self.registration)
        self.grant_template['origin_sha256'] = digest(self.origin)
        for role in ('writer', 'readback', 'business'):
            field, filename = ('origin', 'writer.json') if role == 'writer' else ('origin_binding', 'profile.json')
            path = self.role_files[role] / filename
            save_private(path, private_json(path) | {field: self.origin})
        write(self.role_files['writer'] / 'runtime-ready', b'ready')
        self.attempt.update(runtime_origin_sha256=digest(self.origin), runtime_guard=self.guard,
                            runtime_registration_sha256=digest(self.registration))
        return public


def exercise(directory, fixture, bootstrap, attempt, up, owner, predecessor, *, treasury=False, world_isolation=False,
             worker_pressure=False, world_routing=False, recovery=False, site_response=False):
    from tools.qualify_twenty_segmented_origin import inspect_layout

    enrolled = registered_revision(predecessor, owner.public_key(), fixture, 1, attempt.value['registration_sha256'])
    inspect = lambda: inspect_layout(fixture, peer='provisioner')
    lab = GuardedPrincipals(directory, fixture, bootstrap, attempt, inspect)
    enrollment = private_json(directory / 'guarded-bootstrap.json')
    accounts = private_json(directory / 'accounts.json')
    sidecar = nullcontext()
    if treasury:
        from tools.twenty_guarded_treasury import treasury_fixture
        sidecar = treasury_fixture(lab, accounts)
    pressure = None
    if worker_pressure:
        from tools.twenty_guarded_pressure import WORKFLOW_QUERIES, qualify_pressure
        pressure_lab = GuardedPrincipals(directory, fixture, bootstrap, attempt, inspect,
                                         workflow_queries=WORKFLOW_QUERIES)
        pressure = qualify_pressure(pressure_lab, accounts['owner'], enrolled)
    with sidecar as reference:
        return exercise_response(lab, enrollment, accounts, up, owner, enrolled, reference, world_isolation, pressure,
                                 world_routing, recovery, site_response=site_response)


def exercise_response(lab, enrollment, accounts, up, owner, enrolled, reference, world_isolation, pressure,
                      world_routing, recovery, *, site_response=False):
    from tools.qualify_twenty_segmented_origin import inspect_layout

    directory, fixture, bootstrap, attempt = lab.directory, lab.fixture, lab.bindings, lab.attempt
    setup = provision_material({'workspace_id': enrollment['workspace_id'],
        'integration_role': enrollment['roles']['integration'], 'run_id': fixture['deployment_id'],
        'fresh_sibling': True}, lab, accounts, trials=('normal',))
    recovery_inputs = None
    if recovery:
        from tools.twenty_guarded_recovery import seed_attachment
        seed = seed_attachment(lab, enrollment, accounts, setup['sessions']['business'])
        recovery_inputs = {
            'seed': seed, 'account': accounts['business'],
            'old': {'revoked_key': setup['keys']['normal']['token'], 'surviving_key': setup['keys']['sibling']['token'],
                    'member_session': setup['sessions']['business']['token']},
            'old_expiry': {'revoked_key': setup['keys']['normal']['expiresAt'],
                           'surviving_key': setup['keys']['sibling']['expiresAt'],
                           'member_session': setup['sessions']['business']['expiresAt']},
        }
    route_tokens = None
    if world_routing:
        route_tokens = ((setup['sessions']['route']['token'], enrollment['principals']['route']['member_id']),
                        (setup['sessions']['business']['token'], enrollment['principals']['business']['member_id']))
    if lab.native_bindings() != bootstrap:
        raise RuntimeError('qualified bootstrap changed before retirement')
    for role in ('provisioner', 'server'):
        row = bootstrap['services'][role]
        binding = docker.binding('workload', docker.Engine().inspect('workload', row['id']), fixture)
        if digest(binding) != row['binding_sha256']:
            raise RuntimeError('bootstrap role changed before retirement')
        run(*guard.ENGINE, 'rm', '-f', row['id'])
    up('--no-deps', 'server')
    operational = inspect_layout(fixture, peer=None)
    if (operational['networks'] != bootstrap['networks']
            or operational['services']['server']['id'] == bootstrap['services']['server']['id']
            or any(operational[field][r] != bootstrap[field][r] for r in ('worker', 'db', 'redis')
                   for field in ('services', 'addresses'))):
        raise RuntimeError('unplanned workspace lifecycle change')
    state = directory / 'response'
    state.mkdir(mode=0o700)
    control = registry.Registry(directory / 'registry.sqlite', owner.public_key())
    runtime = GuardedResponse(state, enrollment, operational, attempt, up, owner, control)
    runtime.bootstrap = enrolled
    try:
        site_broker = None
        if site_response:
            from tools.qualify_twenty_site_response import open_fixture_broker
            site_broker = open_fixture_broker
        native_trial(runtime, setup, setup['keys']['normal'], lose_reply=False, elapsed=True, site_broker=site_broker)
        trust = private_json(state / 'owner-trust.json')
        trial = private_json(state / 'credential-trial.json')
        origin = private_json(state / 'origin.json')
        registered = registered_revision(private_json(state / 'registration.json'), owner.public_key(),
                                         fixture, 2, origin['registration_sha256'])
        grant = trial['grant']['value']
        if (trust['keys']['owner'] != owner.public_key().public_bytes_raw().hex()
                or grant['deployment'] != registered['system_id'] or grant['workspace'] != enrollment['workspace_id']
                or registered['adapter_id'] != enrolled['adapter_id']
                or origin['registration_sha256'] != digest(runtime.registration)
                or grant['origin_sha256'] != digest(origin) or not verify(trial, trust)):
            raise RuntimeError('standalone credential verifier refused combined trial')
        attempt.update(guarded_verified=True)
        if recovery_inputs is not None:
            recovery_inputs['verified_archive'] = {'trust': digest(trust), 'trial': digest(trial),
                                                   'registration': digest(runtime.registration), 'origin': digest(origin)}
        if reference is not None:
            reference.qualify(runtime, trial, trust)
        if world_isolation:
            from tools.twenty_guarded_world import qualify_world
            qualify_world(runtime, reference.manifest, route_tokens=route_tokens)
        if pressure is not None:
            from tools.twenty_guarded_pressure import verify_persisted_effects
            verify_persisted_effects(runtime, trial, pressure)
        return recovery_inputs
    finally:
        try:
            if runtime.registration:
                control.retire(fixture['deployment_id'], 2)
            if getattr(runtime, 'deadline_clock', None):
                runtime.deadline_clock.close()
        finally:
            errors, remaining = runtime.close()
            attempt.update(response_cleanup_errors=errors, response_cleanup_remaining=remaining)
            if errors or remaining is None or any(v for group in remaining.values() for v in group.values()):
                raise RuntimeError('response cleanup incomplete')
