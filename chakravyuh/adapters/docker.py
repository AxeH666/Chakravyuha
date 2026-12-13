"""Docker v1.51 enrollment and signed native observation of exact owned IDs."""

import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

from cryptography.exceptions import InvalidSignature

from chakravyuh.adapters.registry import RegistrationDenied, validate, verified, signed
from chakravyuh.decision_log import DecisionLog
from chakravyuh.evidence import canonical, digest

OBSERVATION_DOMAIN = b'CHAKRAVYUH-ADAPTER-OBSERVATION-v1\0'


class ObservationLog(DecisionLog):
    domain = OBSERVATION_DOMAIN


class EngineConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


class Engine:
    """Fixed local endpoint. No caller-selected method, route or daemon."""
    def _get(self, path):
        connection = EngineConnection('localhost', timeout=2)
        try:
            connection.request('GET', '/v1.51' + path)
            response = connection.getresponse()
            raw = response.read(1024 * 1024 + 1)
            if response.status != 200 or len(raw) > 1024 * 1024:
                raise OSError('native observation unavailable')
            return json.loads(raw)
        finally:
            connection.close()

    def identity(self):
        info, version = self._get('/info'), self._get('/version')
        if info['OSType'] != 'linux' or info['CgroupVersion'] != '2':
            raise RegistrationDenied('unsupported runtime')
        return {'id': info['ID'], 'version': version['Version'], 'api': version['ApiVersion']}

    def inspect(self, kind, native_id):
        if not isinstance(native_id, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}', native_id):
            raise RegistrationDenied('native identity')
        routes = {'workload': '/containers/' + native_id + '/json',
                  'network': '/networks/' + native_id, 'storage': '/volumes/' + native_id}
        if kind not in routes:
            raise RegistrationDenied('unsupported native kind')
        return self._get(routes[kind])

    def instances(self, scope, service):
        filters = {'label': ['io.chakravyuh.owner=' + scope['owner'],
                            'io.chakravyuh.instance=' + scope['deployment_id'],
                            'com.docker.compose.project=' + scope['project'],
                            'com.docker.compose.service=' + service]}
        query = urllib.parse.urlencode({'all': '1', 'filters': json.dumps(filters)})
        return sorted(row['Id'] for row in self._get('/containers/json?' + query))

    def project_resources(self, scope, kind):
        """Return IDs for networks or named volumes of one explicitly selected project."""
        routes = {'network': '/networks', 'storage': '/volumes'}
        labels = ['io.chakravyuh.owner=' + scope['owner'], 'io.chakravyuh.instance=' + scope['deployment_id'],
                  'com.docker.compose.project=' + scope['project']]
        query = urllib.parse.urlencode({'filters': json.dumps({'label': labels})})
        result = self._get(routes[kind] + '?' + query)
        if kind == 'network':
            return {row['Id'] for row in result}
        return {row['Name'] for row in result['Volumes'] or []}

    def stop(self, native_id, grace_seconds):
        """Restricted helper call. No name lookup, signal selection or retry."""
        if (not re.fullmatch('[a-f0-9]{64}', native_id)
                or type(grace_seconds) is not int or not 1 <= grace_seconds <= 120):
            raise RegistrationDenied('fixed native stop required')
        connection = EngineConnection('localhost', timeout=grace_seconds+5)
        try:
            connection.request('POST', '/v1.51/containers/'+native_id+'/stop?t='+str(grace_seconds), body=b'')
            response = connection.getresponse()
            response.read(1024)
            if response.status != 204:
                raise OSError('native stop not completed')
        finally:
            connection.close()


def binding(kind, info, scope):
    """Allowlisted immutable/current-instance data only. No env, args or logs."""
    labels = info['Config']['Labels'] if kind == 'workload' else info['Labels']
    if (labels.get('io.chakravyuh.owner') != scope['owner']
            or labels.get('io.chakravyuh.instance') != scope['deployment_id']
            or labels.get('com.docker.compose.project') != scope['project']):
        raise RegistrationDenied('native scope differs')
    if kind == 'workload':
        host = info['HostConfig']
        if not re.fullmatch(r'[a-f0-9]{64}', info['Id']):
            raise RegistrationDenied('full native ID required')
        return {'id': info['Id'], 'image_id': info['Image'], 'image_reference': info['Config']['Image'],
            'service': labels['com.docker.compose.service'], 'started_at': info['State']['StartedAt'],
            'user': info['Config']['User'], 'restart': host['RestartPolicy'],
            'network_mode': host['NetworkMode'], 'privileged': host['Privileged'],
            'cap_add': host['CapAdd'], 'cap_drop': host['CapDrop'],
            'security_opt': host['SecurityOpt'], 'read_only': host['ReadonlyRootfs'],
            'cpu': host['NanoCpus'], 'memory': host['Memory'], 'pids': host['PidsLimit'],
            'networks': sorted(row['NetworkID'] for row in info['NetworkSettings']['Networks'].values()),
            'mounts': sorted([row['Type'], row.get('Name', ''), row['Destination'], row['RW']]
                             for row in info['Mounts'])}
    if kind == 'network':
        return {'id': info['Id'], 'created_at': info['Created'], 'driver': info['Driver'],
                'internal': info['Internal'], 'ipv6': info['EnableIPv6']}
    if kind == 'storage':
        return {'id': info['Name'], 'created_at': info['CreatedAt'], 'driver': info['Driver'],
                'scope': info['Scope']}
    raise RegistrationDenied('unsupported binding')


def prepare_registration(*, engine, system_id, adapter_id, revision, scope, components, relationships):
    """Read and validate exact native bindings before the owner publishes a revision."""
    rows = []
    for component in components:
        if set(component) != {'id', 'kind', 'native_id'}:
            raise RegistrationDenied('owner inventory fields')
        observed = binding(component['kind'], engine.inspect(component['kind'], component['native_id']), scope)
        if observed['id'] != component['native_id']:
            raise RegistrationDenied('native ID differs')
        if component['kind'] == 'workload' and '@sha256:' not in observed['image_reference']:
            raise RegistrationDenied('pinned workload image required')
        rows.append(dict(component, binding=observed, binding_sha256=digest(observed)))
    value = {'schema': 'adapter-system-v1', 'technology': 'docker', 'system_id': system_id,
             'adapter_id': adapter_id, 'revision': revision, 'engine': engine.identity(),
             'scope': scope, 'components': rows, 'relationships': relationships}
    for row in rows:
        if row['kind'] == 'workload':
            expected = sorted(c['native_id'] for c in rows if c['kind'] == 'workload'
                              and c['binding']['service'] == row['binding']['service'])
            if engine.instances(scope, row['binding']['service']) != expected:
                raise RegistrationDenied('ambiguous service instances')
    return validate(value)


def enroll(registry, *, owner_key, **inventory):
    """Publish a locally observed owner registration for exact deployer inventory."""
    value = prepare_registration(**inventory)
    envelope = signed(value, owner_key)
    registry.enroll(envelope)
    return envelope


class DockerObserver:
    def __init__(self, envelope, owner_public, engine, log):
        self.envelope = envelope
        self.registration = verified(envelope, owner_public)
        self.engine, self.log = engine, log
        self.components = {row['id']: row for row in self.registration['components']}

    def describe(self):
        return {'schema': 'adapter-capabilities-v1', 'technology': 'docker',
                'system_id': self.registration['system_id'], 'adapter_id': self.registration['adapter_id'],
                'revision': self.registration['revision'], 'registration_sha256': digest(self.envelope),
                'components': [{'id': c['id'], 'kind': c['kind']} for c in self.components.values()],
                'capabilities': {'observe': 'supported', 'stop_registered_workload': 'unavailable'},
                'actions': [], 'versions': self.registration['engine'],
                'coverage': 'native snapshots; intervening activity unknown',
                'relationships': self.registration['relationships'],
                'relationship_validity': 'configured for active revision; current reachability unknown',
                'qualification': 'read-only registration; action qualification separate'}

    def observe(self, component_id):
        if not isinstance(component_id, str) or component_id not in self.components:
            raise RegistrationDenied('component not enrolled')
        component = self.components[component_id]
        value = {'schema': 'adapter-observation-v1', 'system_id': self.registration['system_id'],
                 'adapter_id': self.registration['adapter_id'], 'revision': self.registration['revision'],
                 'registration_sha256': digest(self.envelope), 'component_id': component_id,
                 'native_id': component['native_id'], 'kind': component['kind'],
                 'recorded_ns': time.time_ns(), 'provenance': 'native_readback',
                 'identity': 'unknown', 'state': 'unknown', 'facts': {}, 'reason': 'native_unavailable'}
        try:
            if self.engine.identity() != self.registration['engine']:
                raise RegistrationDenied('engine changed')
            info = self.engine.inspect(component['kind'], component['native_id'])
            current = binding(component['kind'], info, self.registration['scope'])
            if digest(current) != component['binding_sha256']:
                raise RegistrationDenied('binding changed')
            if component['kind'] == 'workload':
                expected = sorted(c['native_id'] for c in self.components.values()
                    if c['kind'] == 'workload' and c['binding']['service'] == current['service'])
                if self.engine.instances(self.registration['scope'], current['service']) != expected:
                    raise RegistrationDenied('service instances changed')
            value.update(identity='matched', reason='native_matched', state='present')
            if component['kind'] == 'workload':
                state = info['State']
                value.update(state=state['Status'] if state['Status'] in
                    {'created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead'} else 'unknown',
                    facts={'running': state['Running'], 'pid': state['Pid'],
                           'health': state.get('Health', {}).get('Status', 'unknown'),
                           'started_at': state['StartedAt'], 'finished_at': state['FinishedAt'],
                           'image_id': info['Image'],
                           'attachments': [c['id'] for c in self.components.values()
                               if (c['kind'] == 'network' and c['native_id'] in current['networks'])
                               or (c['kind'] == 'storage' and any(m[1] == c['native_id'] for m in current['mounts']))]})
        except RegistrationDenied:
            value.update(identity='changed', state='unknown', facts={}, reason='native_binding_changed')
        except (OSError, ValueError, KeyError, TypeError):
            value.update(identity='unknown', state='unknown', facts={}, reason='native_unavailable')
        value['received_ns'] = time.time_ns()
        return self.log.append(value)


def verify_observation(envelope, public, registration, *, now_ns=None, max_age_seconds=120):
    """Verify producer, shape, current registration, scope and observation age."""
    try:
        if set(envelope) != {'value', 'signature'} or len(canonical(envelope)) > 8192:
            raise ValueError('observation envelope')
        record = envelope['value']
        public.verify(bytes.fromhex(envelope['signature']), OBSERVATION_DOMAIN + canonical(record))
        return observation_value(record, registration, now_ns=now_ns, max_age_seconds=max_age_seconds)
    except (InvalidSignature, KeyError, TypeError, ValueError, StopIteration, RecursionError) as error:
        raise RegistrationDenied('observation unverified') from error


def observation_value(record, registration, *, now_ns=None, max_age_seconds=120):
    """Schema/context gate for an already authenticated incident stream value.

    This function confers no source authenticity. Live consumers must call
    verify_observation; incident_report authenticates the whole stream first.
    """
    try:
        if (set(record) != {'sequence', 'previous', 'decision'}
                or type(record['sequence']) is not int or record['sequence'] < 1
                or not re.fullmatch('[a-f0-9]{64}', record['previous'])):
            raise ValueError('observation record')
        value = record['decision']
        fields = {'schema', 'system_id', 'adapter_id', 'revision', 'registration_sha256',
                  'component_id', 'native_id', 'kind', 'recorded_ns', 'received_ns',
                  'provenance', 'identity', 'state', 'facts', 'reason'}
        config = validate(registration['value'])
        component = next(c for c in config['components'] if c['id'] == value['component_id'])
        now = time.time_ns() if now_ns is None else now_ns
        if (set(value) != fields or value['schema'] != 'adapter-observation-v1'
                or value['system_id'] != config['system_id'] or value['adapter_id'] != config['adapter_id']
                or value['revision'] != config['revision'] or value['registration_sha256'] != digest(registration)
                or value['native_id'] != component['native_id'] or value['kind'] != component['kind']
                or value['provenance'] != 'native_readback'
                or value['identity'] not in {'matched', 'changed', 'unknown'}
                or type(value['recorded_ns']) is not int or type(value['received_ns']) is not int
                or not 0 <= now - value['recorded_ns'] <= max_age_seconds * 1_000_000_000
                or not value['recorded_ns'] <= value['received_ns'] <= now):
            raise ValueError('observation context')
        if value['identity'] != 'matched':
            if (value['facts'] != {} or value['state'] != 'unknown'
                    or value['reason'] != {'unknown': 'native_unavailable', 'changed': 'native_binding_changed'}[value['identity']]):
                raise ValueError('contradictory unknown')
        elif value['reason'] != 'native_matched':
            raise ValueError('matched reason')
        elif value['kind'] == 'workload':
            facts = value['facts']
            if (set(facts) != {'running', 'pid', 'health', 'started_at', 'finished_at', 'image_id', 'attachments'}
                    or type(facts['running']) is not bool or type(facts['pid']) is not int or facts['pid'] < 0
                    or facts['health'] not in {'unknown', 'starting', 'healthy', 'unhealthy', 'none'}
                    or facts['started_at'] != component['binding']['started_at']
                    or facts['image_id'] != component['binding']['image_id']
                    or not isinstance(facts['attachments'], list)
                    or len(set(facts['attachments'])) != len(facts['attachments'])
                    or any(not any(c['id'] == alias and c['kind'] in {'network','storage'} for c in config['components'])
                           for alias in facts['attachments'])
                    or not isinstance(facts['finished_at'], str) or len(facts['finished_at']) > 64
                    or value['state'] not in {'created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead', 'unknown'}):
                raise ValueError('workload facts')
            if value['state'] in {'running', 'paused'} and (not facts['running'] or facts['pid'] == 0):
                raise ValueError('contradictory running state')
            if value['state'] in {'created', 'exited', 'dead'} and (facts['running'] or facts['pid'] != 0):
                raise ValueError('contradictory stopped state')
        elif value['facts'] != {} or value['state'] != 'present':
            raise ValueError('asset facts')
        return value
    except (InvalidSignature, KeyError, TypeError, ValueError, StopIteration, RecursionError) as error:
        raise RegistrationDenied('observation unverified') from error


def client_context(directory):
    context = ssl.create_default_context(cafile=str(directory / 'ca.crt'))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(directory / 'client.crt'), str(directory / 'client.key'))
    return context


def request(host, port, context, operation, component=None):
    """Only the fixed helper contract is exposed to an observation client."""
    body = {'operation': operation}
    if component is not None:
        body['component'] = component
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    try:
        connection.request('POST', '/observe', canonical(body), {'Content-Type': 'application/json'})
        response = connection.getresponse()
        raw = response.read(16385)
        if len(raw) > 16384:
            raise ValueError('helper response bounds')
        return response.status, json.loads(raw)
    finally:
        connection.close()
