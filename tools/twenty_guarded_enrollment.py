"""Native principal enrollment through the dedicated owner-only provisioning peer."""
import base64
import json
import subprocess
import time
import uuid
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import docker, registry
from chakravyuh.evidence import canonical, digest
from tools.qualify_docker_observation import write
from tools.qualify_twenty_principals import JSON_HEADERS, TwentyPrincipalLab, qualify
from tools.twenty_origin_guard import ENGINE

# Only the pipe carries request authority. Docker arguments, logs and the readback role receive none.
REQUEST = r"""
import base64, http.client, ipaddress, json, re, sys
address, method, path, headers, payload = json.load(sys.stdin)
workflow_queries = json.loads(sys.argv[1])
file_transfer = sys.argv[2:] == ['file-transfer']
ip = ipaddress.IPv4Address(address)
if not ip.is_private or ip.is_loopback or ip.is_link_local:
    raise ValueError('expected a private CRM address')
standard = method in ('GET', 'PATCH', 'POST') and (path == '/metadata' or path.startswith('/rest/'))
fixture_workflow = (method == 'POST' and path == '/graphql' and isinstance(payload, dict)
                    and set(payload) == {'query', 'variables'} and isinstance(payload['variables'], dict)
                    and payload['query'] in workflow_queries)
uuid = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
query = r'(?:\?token=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?'
download = (method == 'GET' and payload is None and re.fullmatch('/file/files-field/' + uuid + query, path))
upload = (method == 'PUT' and isinstance(payload, str) and len(payload) <= 8192
          and re.fullmatch('/file-upload/' + uuid + query, path))
if not (standard or fixture_workflow or file_transfer and (download or upload)):
    raise ValueError('unsupported provisioning request')
connection = http.client.HTTPConnection(str(ip), 3000, timeout=30)
try:
    body = None if payload is None else json.dumps(payload).encode()
    if upload:
        body = base64.b64decode(payload, validate=True)
        headers['Content-Type'] = 'application/octet-stream'
    connection.request(method, path, body, headers)
    response = connection.getresponse()
    raw = response.read(1048577)
    if len(raw) > 1048576 or response.length not in (0, None):
        raise ValueError('bounded complete native response required')
    print(json.dumps([response.status, base64.b64encode(raw).decode()]))
finally:
    connection.close()
"""


class GuardedPrincipals(TwentyPrincipalLab):
    enrollment_filename = 'guarded-bootstrap.json'
    enrollment_schema = 'twenty-guarded-bootstrap-v1'

    def __init__(self, directory, fixture, state, attempt, inspect, *, workflow_queries=(), file_transfer=False):
        self.directory = directory
        self.fixture = fixture
        self.origin = fixture['origin']
        self.attempt = attempt
        self.checks = []
        self.inspect = inspect
        self.bindings = state
        self.target = state['services']['provisioner']['id']
        self.address = state['addresses']['server']['origin']
        self.workflow_queries = workflow_queries
        self.file_transfer = file_transfer

    def native_bindings(self):
        return self.inspect()

    def request(self, method, path, payload=None, token=None):
        if self.native_bindings() != self.bindings:
            raise RuntimeError('enrollment role or native endpoint changed')
        headers = JSON_HEADERS | {'Host': urlsplit(self.origin).netloc}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        data = canonical([self.address, method, path, headers, payload])
        started = time.monotonic_ns()
        result = subprocess.run([*ENGINE, 'exec', '-i', self.target, 'python', '-I', '-B', '-c', REQUEST,
                                 json.dumps(self.workflow_queries), *(['file-transfer'] if self.file_transfer else [])],
                                input=data, capture_output=True, timeout=35)
        if result.returncode:
            raise RuntimeError('private native provisioning request failed')
        status, encoded = json.loads(result.stdout)
        raw = base64.b64decode(encoded, validate=True)
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            body = None
        return status, body, raw, (time.monotonic_ns() - started) / 1e6


def infrastructure(fixture, state, engine):
    components = [{'id': role, 'kind': 'workload', 'native_id': row['id']}
                  for role, row in state['services'].items()]
    components.extend({'id': name, 'kind': 'network', 'native_id': native}
                      for name, native in state['networks'].items())
    edges = [(r, 'depends_on', d) for r in ('server', 'worker') for d in ('db', 'redis')]
    edges.append(('worker', 'depends_on', 'server'))
    if 'provisioner' in state['services']:
        edges.append(('provisioner', 'depends_on', 'server'))
    volumes = {}
    for role, item in state['services'].items():
        info = engine.inspect('workload', item['id'])
        binding = docker.binding('workload', info, fixture)
        if digest(binding) != item['binding_sha256']:
            raise RuntimeError('workload changed during inventory')
        for net in state['addresses'][role]:
            edges.append((role, 'attached_to', net))
        for kind, name, _, _ in binding['mounts']:
            if kind != 'volume':
                raise RuntimeError('unexpected mount in the guarded deployment')
            if name not in volumes:
                volume = engine.inspect('storage', name)
                docker.binding('storage', volume, fixture)
                volumes[name] = volume['Labels']['com.docker.compose.volume']
            edges.append((role, 'attached_to', volumes[name]))
    if set(volumes.values()) != {'db-data', 'redis-data', 'server-local-data'} or len(volumes) != 3:
        raise RuntimeError('owned application storage differs')
    components.extend({'id': alias, 'kind': 'storage', 'native_id': native}
                      for native, alias in volumes.items())
    return components, [{'subject': subject, 'relation': relation, 'object': obj, 'provenance': 'configured'}
                        for subject, relation, obj in edges]


def enroll(directory, fixture, state, attempt, inspect, *, owner=None, routing_member=False):
    lab = GuardedPrincipals(directory, fixture, state, attempt, inspect)
    if inspect() != state:
        raise RuntimeError('private enrollment identity changed')
    started = time.monotonic()
    owner = owner or Ed25519PrivateKey.generate()
    signer = Ed25519PrivateKey.generate()
    engine = docker.Engine()
    components, relationships = infrastructure(fixture, state, engine)
    scope = {k: fixture[k] for k in ('owner', 'deployment_id', 'project')}
    control = registry.Registry(directory / 'registry.sqlite', owner.public_key())
    system = fixture['deployment_id']
    registration = docker.enroll(control, engine=engine, owner_key=owner, system_id=system,
                                 adapter_id=uuid.uuid4().hex, revision=1, scope=scope,
                                 components=components, relationships=relationships)
    try:
        write(directory / 'owner.pub', owner.public_key().public_bytes_raw())
        write(directory / 'observer.pub', signer.public_key().public_bytes_raw())
        log = docker.ObservationLog(directory / 'observations.sqlite', signer)
        observer = docker.DockerObserver(control.current(system), owner.public_key(), engine, log)
        observations = []
        for phase in ('before', 'after'):
            for item in components:
                envelope = observer.observe(item['id'])
                value = docker.verify_observation(envelope, signer.public_key(), registration)
                expected_state = 'running' if item['kind'] == 'workload' else 'present'
                if value['identity'] != 'matched' or value['state'] != expected_state:
                    raise RuntimeError('registered infrastructure changed or is unavailable')
                observations.append(envelope)
            if phase == 'before':
                attempt.update(registered_components=len(components), relationships=len(relationships),
                               registration_sha256=digest(registration))
                begin_principals = time.monotonic()
                qualify(lab, routing_member=routing_member)
                attempt.update(principal_enrollment_seconds=time.monotonic() - begin_principals)
        write(directory / 'infrastructure.json', {'registration': registration, 'observations': observations})
        attempt.update(signed_observations=len(observations), enrollment_and_observation_seconds=time.monotonic() - started)
    finally:
        control.retire(system, 1)
        try:
            control.current(system)
        except registry.RegistrationDenied as error:
            if str(error) != 'system inactive':
                raise
            attempt.update(registration_retired=True)
        else:
            raise RuntimeError('system registration still active')
    return registration
