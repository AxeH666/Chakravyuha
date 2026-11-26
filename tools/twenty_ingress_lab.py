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


def verify_origin(enrollment, network):
    fixture, engine = enrollment['deployment'], docker.Engine()
    before = {row['service']: row for row in enrollment['native_bindings']}
    after = {}
    for service in SERVICES:
        ids = engine.instances(fixture, service)
        if len(ids) != 1:
            raise RuntimeError('unexpected origin service cardinality')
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
    def __init__(self, state, enrollment, origin, attempt):
        self.state, self.enrollment, self.origin, self.attempt = state, enrollment, origin, attempt
        self.instance = uuid.uuid4().hex
        self.containers = {}
        self.networks = {}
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
        self.owner = Ed25519PrivateKey.generate()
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
        self.authorizer = self.secrets / 'authorizer'
        write(self.authorizer / 'pepper', pepper)
        write(self.authorizer / 'owner.pub', self.owner.public_key().public_bytes_raw())
        write(self.authorizer / 'witness.key', self.witness.private_bytes_raw())
        self.install_binding(self.binding)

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

    def start(self):
        self.build_binding()
        clients = self.network('clients')
        control = self.network('decisions')
        policy = self.network('policy')
        keys = self.secrets
        for role, allowed_keys in {
            'client-a': ('target',), 'client-b': ('target', 'sibling'),
            'verifier': ('target', 'sibling'),
        }.items():
            tokens = {name: self.enrollment['keys'][name]['token'] for name in allowed_keys}
            if role in ('client-a', 'verifier'):
                tokens['unrelated'] = self.enrollment['principals']['business']['session']['token']
            write(self.state / (role + '.json'), {
                'tokens': tokens,
                'company': self.enrollment['company'],
                'origin_host': urlsplit(self.enrollment['deployment']['origin']).netloc,
            })
        write(self.state / 'opa-data.json', ingress.policy_data(self.binding))
        write(self.state / 'envoy.json', envoy_config(
            self.binding['company'], urlsplit(self.enrollment['deployment']['origin']).netloc))
        self.start_container('policy', policy, [
            *bind_mount(keys / 'policy', '/run/keys'), *bind_mount(ROOT / 'policy/twenty', '/policy'),
            *bind_mount(self.state / 'opa-data.json', '/run/data.json'),
            OPA, 'run', '--server', '--addr=https://0.0.0.0:8443',
            '--tls-cert-file=/run/keys/policy.crt', '--tls-private-key-file=/run/keys/policy.key',
            '--tls-ca-cert-file=/run/keys/ca.crt', '--min-tls-version=1.3', '--authentication=tls',
            '--authorization=basic', '--log-level=error', '--skip-version-check',
            '/policy/ingress.rego', '/policy/api.rego', '/run/data.json',
        ])
        source = [*bind_mount(ROOT / 'chakravyuh', '/opt/chakra/chakravyuh'),
                  '--env', 'PYTHONPATH=/opt/chakra', '--entrypoint', 'python']
        authorizer = self.start_container('authorizer', control, [
            *bind_mount(keys / 'authorizer', '/run/keys'),
            *bind_mount(self.journal, '/run/journal', writable=True),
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
        for role in ('client-a', 'client-b', 'verifier'):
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
        selector = ('--filter', 'label=io.chakravyuh.instance=' + self.instance)
        try:
            remaining = {'containers': call('ps', '-aq', *selector).split(),
                         'networks': call('network', 'ls', '-q', *selector).split()}
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            errors.append({'kind': 'inventory', 'error': type(error).__name__})
            return errors, None
        return errors, {self.instance: remaining}
