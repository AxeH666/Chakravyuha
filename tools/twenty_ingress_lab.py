"""Owner-only fixture management for the isolated Twenty ingress pilot."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chakravyuh.adapters import docker
from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.decision_log import _sync_directory
from chakravyuh.evidence import canonical
from tools.application_profiles import private_json
from tools.qualify_docker_observation import IMAGE, ROOT, write
from tools.twenty_ingress_config import envoy_config
from tools.twenty_principal_lab import SERVICES, compose, compose_environment, inventory

OWNER = 'twenty-ingress-lab'
OPA = 'openpolicyagent/opa:1.21.4@sha256:12420358d3f22a0cd2424ddc44a16e292ecb42825d3dfbca779986006822a3f6'
ENVOY = 'envoyproxy/envoy:v1.40.1@sha256:713bb146f1a7c97ebc70e13d259f77ff36f2c5d00f3145677816af5af9bd1530'
DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')


def call(*arguments, timeout=30):
    result = subprocess.run([*DOCKER, *arguments], capture_output=True, timeout=timeout,
                            check=False)
    if result.returncode:
        raise RuntimeError(f'owned Docker {arguments[0]} operation failed')
    return result.stdout.decode().strip()


def certificate(key, name, issuer, issuer_key, *, usages=()):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer or subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(hours=8)))
    if not usages:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    else:
        builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=True)
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name.removeprefix('chakra-'))]),
            critical=False)
    return builder.sign(issuer_key, None)


def issue_tls(root):
    key = Ed25519PrivateKey.generate()
    ca = certificate(key, 'twenty-ingress-ca', None, key)
    both = (ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH)
    roles = {
        'edge': ('chakra-edge', both),
        'authorizer': ('chakra-authorizer', both),
        'policy': ('policy', (ExtendedKeyUsageOID.SERVER_AUTH,)),
        'client-a': ('client-a', (ExtendedKeyUsageOID.CLIENT_AUTH,)),
        'client-b': ('client-b', (ExtendedKeyUsageOID.CLIENT_AUTH,)),
    }
    names = {'client-a': 'client', 'client-b': 'client'}
    fingerprints = {}
    for role, (name, usages) in roles.items():
        directory = root / role
        directory.mkdir(mode=0o700)
        leaf_key = Ed25519PrivateKey.generate()
        leaf = certificate(leaf_key, name, ca.subject, key, usages=usages)
        file = names.get(role, role)
        write(directory / 'ca.crt', ca.public_bytes(serialization.Encoding.PEM))
        write(directory / f'{file}.crt', leaf.public_bytes(serialization.Encoding.PEM))
        write(directory / f'{file}.key', leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        fingerprints[role] = leaf.fingerprint(hashes.SHA256()).hex()
    return fingerprints


def private_origin(directory, enrollment, state):
    """Owner recreation of the exact enrolled server with publication removed."""
    fixture = enrollment['deployment']
    before = inventory(fixture)
    if before != enrollment['native_bindings']:
        raise RuntimeError('enrolled origin identity changed')
    server = next(row for row in before if row['service'] == 'server')
    info = docker.Engine().inspect('workload', server['id'])
    network_ids = docker.binding('workload', info, fixture)['networks']
    if len(network_ids) != 1:
        raise RuntimeError('unexpected application network topology')
    network = network_ids[0]
    network_info = docker.Engine().inspect('network', network)
    docker.binding('network', network_info, fixture)
    if set(network_info['Containers']) != {row['id'] for row in before}:
        raise RuntimeError('origin network has unexpected peers')
    overlay = directory / 'private-ports.yml'
    write(overlay, b'services:\n  server:\n    ports: !override []\n')
    command = [*compose(directory, fixture), '-f', str(overlay)]
    env = compose_environment((directory / 'compose.yml').read_bytes())
    config = json.loads(subprocess.check_output(
        [*command, 'config', '--format', 'json'], env=env, stderr=subprocess.DEVNULL, timeout=20))
    if config['name'] != fixture['project'] or set(config['services']) != set(SERVICES) or any(
        service.get('ports') for service in config['services'].values()
    ):
        raise RuntimeError('private origin Compose guard failed')
    write(state / 'origin-recreate.log', b'')
    with (state / 'origin-recreate.log').open('ab') as stream:
        subprocess.run([*command, 'up', '-d', '--no-deps', '--force-recreate', '--wait',
                        '--wait-timeout', '300', 'server'], env=env, stdout=stream,
                       stderr=subprocess.STDOUT, timeout=330, check=True)
    return verify_origin(enrollment, network)


def verify_origin(enrollment, network, *, expected_ids=None):
    fixture, engine = enrollment['deployment'], docker.Engine()
    before = {row['service']: row for row in enrollment['native_bindings']}
    after = {}
    for service in SERVICES:
        ids = engine.instances(fixture, service)
        if len(ids) != 1:
            raise RuntimeError('unexpected origin service cardinality')
        if expected_ids is not None and ids[0] != expected_ids[service]:
            raise RuntimeError('origin service differs from its pinned native identity')
        info = engine.inspect('workload', ids[0])
        native = docker.binding('workload', info, fixture)
        if (not info['State']['Running'] or native['image_id'] != before[service]['image']
                or native['networks'] != [network]
                or any(info['NetworkSettings']['Ports'].values())):
            raise RuntimeError('private origin verification failed')
        row = {'id': native['id'], 'image': native['image_id'], 'started_at': native['started_at'],
               'service': service}
        if service != 'server' and row != before[service]:
            raise RuntimeError('origin sibling changed')
        after[service] = row
    if after['server']['id'] == before['server']['id']:
        raise RuntimeError('owner recreation did not change the server ID')
    info = engine.inspect('workload', after['server']['id'])
    return {'network': network, 'bindings': list(after.values()),
            'server_ip': next(iter(info['NetworkSettings']['Networks'].values()))['IPAddress']}


def bind_mount(src, dst, *, writable=False):
    return ['--mount', f'type=bind,src={src},dst={dst}' + ('' if writable else ',readonly')]


class IngressLab:
    direct_verifier = True
    include_member_probe = True

    def __init__(self, state, enrollment, origin, attempt, *, owner=None):
        self.owner = owner or Ed25519PrivateKey.generate()
        self.state, self.enrollment, self.origin, self.attempt = state, enrollment, origin, attempt
        self.instance = uuid.uuid4().hex
        self.containers = {}
        self.networks = {}
        self.witness_volume = None
        self.common = [
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
            '--user', f'{os.getuid()}:{os.getgid()}', '--pids-limit', '32', '--memory', '192m',
            '--cpus', '1', '--label', 'io.chakravyuh.owner=' + OWNER,
            '--label', 'io.chakravyuh.instance=' + self.instance, '--log-opt', 'max-size=1m',
        ]
        self.secrets = state / 'keys'
        self.secrets.mkdir(mode=0o700)
        self.journal = state / 'witness'
        self.journal.mkdir(mode=0o700)

    def build_binding(self):
        self.fingerprints = issue_tls(self.secrets)
        self.roles = {role: uuid.uuid4().hex for role in ('client-a', 'client-b')}
        self.witness = Ed25519PrivateKey.generate()
        pepper = os.urandom(32)
        self.binding = {
            'schema': 'application-ingress-binding-v1',
            'deployment': self.enrollment['deployment']['deployment_id'],
            'workspace': self.enrollment['workspace_id'],
            'company': self.enrollment['company']['id'],
            'incident': uuid.uuid4().hex,
            'enabled': True,
            'peer_certificates': {self.fingerprints[role]: reference
                                  for role, reference in self.roles.items()},
            'credentials': {
                ingress.fingerprint(pepper, key['token']): {
                    'native_id': key['id'], 'workload': self.roles[role],
                    'expires_at': key['expiresAt'],
                } for key, role in ((self.enrollment['keys']['target'], 'client-a'),
                                    (self.enrollment['keys']['sibling'], 'client-b'))
            },
        }
        self.configure_binding()
        self.authorizer = self.secrets / 'authorizer'
        write(self.authorizer / 'pepper', pepper)
        write(self.authorizer / 'owner.pub', self.owner.public_key().public_bytes_raw())
        write(self.authorizer / 'witness.key', self.witness.private_bytes_raw())
        self.install_binding(self.binding)

    def configure_binding(self):
        pass

    def client_company(self, role):
        return self.enrollment['company']

    def client_keys(self):
        clients_and_keys = {'client-a': ('target',), 'client-b': ('target', 'sibling')}
        if self.direct_verifier:
            clients_and_keys['verifier'] = ('target', 'sibling')
        return clients_and_keys

    def install_binding(self, binding):
        signature = self.owner.sign(ingress.BINDING_DOMAIN + canonical(binding))
        from tools.application_profiles import save_private
        save_private(self.authorizer / 'binding.json', {'value': binding, 'signature': signature.hex()})

    def network(self, role):
        identity = call('network', 'create', '--internal', '--label', 'io.chakravyuh.owner=' + OWNER,
                        '--label', 'io.chakravyuh.instance=' + self.instance,
                        f'twenty-{role}-{self.instance[:12]}')
        self.networks[role] = identity
        self.attempt.update(ingress_networks=self.networks)
        return identity

    def start_container(self, role, network, arguments):
        identity = call('run', '-d', *self.common, '--network', network, '--network-alias', role,
                        *arguments)
        self.containers[role] = identity
        self.attempt.update(ingress_containers=self.containers)
        self.check_owner('workload', identity)
        return identity

    def check_owner(self, kind, identity):
        info = docker.Engine().inspect(kind, identity)
        labels = info['Config']['Labels'] if kind == 'workload' else info['Labels']
        if (info['Id'] != identity or labels.get('io.chakravyuh.owner') != OWNER
                or labels.get('io.chakravyuh.instance') != self.instance):
            raise RuntimeError('ingress fixture ownership differs')

    def native_witness_mount(self):
        volume = f'twenty-witness-{self.instance[:12]}'
        created = call('volume', 'create', '--driver', 'local',
                       '--label', 'io.chakravyuh.owner=' + OWNER,
                       '--label', 'io.chakravyuh.instance=' + self.instance, volume)
        if created != volume:
            raise RuntimeError('unexpected witness volume name')
        self.witness_volume = volume
        self.check_witness_volume()
        self.attempt.update(ingress_witness_volume=volume)
        mount = ['--mount', f'type=volume,src={volume},dst=/run/journal,volume-nocopy']
        # A short networkless init owns only this fresh evidence volume.
        call('run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
             '--cap-add', 'CHOWN', '--security-opt', 'no-new-privileges:true', '--user', '0:0',
             '--label', 'io.chakravyuh.owner=' + OWNER,
             '--label', 'io.chakravyuh.instance=' + self.instance,
             *mount, '--entrypoint', 'python', IMAGE, '-c',
             f'import os; os.chmod("/run/journal",0o700); '
             f'os.chown("/run/journal",{os.getuid()},{os.getgid()})')
        return mount

    def check_witness_volume(self):
        info = docker.Engine().inspect('storage', self.witness_volume)
        if (info['Name'] != self.witness_volume or info['Driver'] != 'local'
                or info.get('Options') or info.get('Labels') != {
                    'io.chakravyuh.owner': OWNER, 'io.chakravyuh.instance': self.instance,
                }):
            raise RuntimeError('witness volume ownership differs')

    def ingress_entries(self):
        self.check_owner('workload', self.containers['authorizer'])
        raw = call('exec', self.containers['authorizer'], 'python', '-m', 'twenty_ingress',
                   '--export-signed-decisions', timeout=20)
        return json.loads(raw)

    def preserve_witness(self):
        if self.witness_volume is None:
            return
        self.check_witness_volume()
        if 'authorizer' in self.containers:
            # Keep the complete transaction and recovery files, even when the
            # deployment failed before it could export signed decisions.
            cid = self.containers['authorizer']
            self.check_owner('workload', cid)
            status = docker.Engine().inspect('workload', cid)['State']
            if status['Running']:
                call('stop', '--timeout', '3', cid, timeout=8)
            script = ("import sys,tarfile; "
                      "with_archive = tarfile.open(fileobj=sys.stdout.buffer,mode='w|'); "
                      "with_archive.add('/run/journal',arcname='journal'); with_archive.close()")
            archive = subprocess.run(
                [*DOCKER, 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges:true', '--user', f'{os.getuid()}:{os.getgid()}',
                 '--label', 'io.chakravyuh.owner=' + OWNER,
                 '--label', 'io.chakravyuh.instance=' + self.instance,
                 '--mount', f'type=volume,src={self.witness_volume},dst=/run/journal,readonly',
                 '--entrypoint', 'python', IMAGE, '-c', script],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30,
            )
            if not archive.stdout or len(archive.stdout) > 65 * 1024 * 1024:
                raise RuntimeError('witness archive bound exceeded')
            path = self.journal / 'native-export.tar'
            write(path, archive.stdout)
            with path.open('rb') as stream:
                os.fsync(stream.fileno())
            _sync_directory(self.journal)
            self.attempt.update(witness_archive_sha256=sha256(archive.stdout).hexdigest())
        self.check_witness_volume()

    def start(self):
        self.build_binding()
        witness_mount = self.native_witness_mount()
        clients = self.network('clients')
        control = self.network('decisions')
        policy = self.network('policy')
        keys = self.secrets
        clients_and_keys = self.client_keys()
        for role, allowed_keys in clients_and_keys.items():
            tokens = {name: self.enrollment['keys'][name]['token'] for name in allowed_keys}
            if self.include_member_probe and role in ('client-a', 'verifier'):
                tokens['unrelated'] = self.enrollment['principals']['business']['session']['token']
            write(self.state / (role + '.json'), {
                'tokens': tokens,
                'company': self.client_company(role),
                'origin_host': urlsplit(self.enrollment['deployment']['origin']).netloc,
            })
        write(self.state / 'opa-data.json', ingress.policy_data(self.binding))
        task_mode = 'tasks' in self.binding
        second = next((t['company'] for t in self.binding.get('tasks', {}).values()
                       if t['company'] != self.binding['company']), None)
        write(self.state / 'envoy.json', envoy_config(
            self.binding['company'], urlsplit(self.enrollment['deployment']['origin']).netloc, second_company=second))
        self.start_container('policy', policy, [
            *bind_mount(keys / 'policy', '/run/keys'), *bind_mount(ROOT / 'policy/twenty', '/policy'),
            *bind_mount(self.state / 'opa-data.json', '/run/data.json'),
            OPA, 'run', '--server', '--addr=https://0.0.0.0:8443',
            '--tls-cert-file=/run/keys/policy.crt', '--tls-private-key-file=/run/keys/policy.key',
            '--tls-ca-cert-file=/run/keys/ca.crt', '--min-tls-version=1.3', '--authentication=tls',
            '--authorization=basic', '--log-level=error', '--skip-version-check',
            '/policy/tasks.rego' if task_mode else '/policy/ingress.rego', '/policy/api.rego', '/run/data.json',
        ])
        source = [*bind_mount(ROOT / 'chakravyuh', '/opt/chakra/chakravyuh'),
                  '--env', 'PYTHONPATH=/opt/chakra', '--entrypoint', 'python']
        authorizer = self.start_container('authorizer', control, [
            *bind_mount(keys / 'authorizer', '/run/keys'),
            *witness_mount,
            *bind_mount(ROOT / 'runtime/twenty_ingress.py', '/opt/chakra/twenty_ingress.py'),
            *source, IMAGE, '-m', 'twenty_ingress',
        ])
        call('network', 'connect', policy, authorizer)
        edge = self.start_container('edge', clients, [
            *bind_mount(keys / 'edge', '/run/keys'),
            *bind_mount(self.state / 'envoy.json', '/run/envoy.json'),
            '--entrypoint', '/usr/local/bin/envoy', ENVOY, '-c', '/run/envoy.json',
            '--disable-hot-restart', '--concurrency', '1', '--log-level', 'warning',
        ])
        call('network', 'connect', control, edge)
        call('network', 'connect', self.origin['network'], edge)
        for role in clients_and_keys:
            mounts = bind_mount(keys / role, '/run/keys') if role.startswith('client') else []
            self.start_container(role, self.origin['network'] if role == 'verifier' else clients, [
                *mounts, *bind_mount(self.state / f'{role}.json', '/run/client.json'),
                *bind_mount(ROOT / 'tools/twenty_ingress_probe.py', '/opt/chakra/ingress_probe.py'),
                *source, IMAGE, '-c', 'import time;time.sleep(7200)',
            ])

    def probe(self, role, *arguments):
        self.check_owner('workload', self.containers[role])
        return json.loads(call('exec', self.containers[role], 'python', '-m', 'ingress_probe',
                               *arguments, timeout=8))

    def close(self):
        errors = []
        try:
            self.preserve_witness()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            errors.append({'kind': 'witness-preservation', 'error': type(error).__name__})
        for kind, values, command in (
            ('workload', reversed(list(self.containers.values())), ('rm', '-f')),
            ('network', self.networks.values(), ('network', 'rm')),
        ):
            for identity in values:
                try:
                    self.check_owner(kind, identity)
                    call(*command, identity)
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                    errors.append({'kind': kind, 'id': identity, 'error': type(error).__name__})
        if self.witness_volume and not errors:
            try:
                self.check_witness_volume()
                call('volume', 'rm', self.witness_volume)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append({'kind': 'witness-cleanup', 'error': type(error).__name__})
        selector = ('--filter', 'label=io.chakravyuh.instance=' + self.instance)
        try:
            remaining = {'containers': call('ps', '-aq', *selector).split(),
                         'networks': call('network', 'ls', '-q', *selector).split(),
                         'volumes': call('volume', 'ls', '-q', *selector).split()}
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            errors.append({'kind': 'inventory', 'error': type(error).__name__})
            return errors, None
        return errors, {self.instance: remaining}
