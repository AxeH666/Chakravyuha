"""Exact containment target for an already guarded, compromised owned workload.

The registered Trap Chamber supervisor accepts only a ``controlled-agent``
sandbox: ``--network none``, the Trap worker image and the closed
``trap_lab.confinement`` profile. A guarded business workload deliberately keeps
the Escape Barrier namespace
(``network_mode: service:escape-a``), so reusing that descriptor would require
weakening the confinement it exists to prove.

This adapter binds the *guarded workload itself* as the containment target:

* a record is produced only from a fresh native observation of the guard, the
  workload container and its shared namespace;
* the broker never receives a caller-chosen container, image, command, host PID
  or Docker argument; every field is revalidated against live state;
* the effect reuses the existing Escape Barrier quarantine: one deny
  transaction, then the exact pre-bound workload stop, with native readback;
* verification requires the native stopped state of that exact container and
  the signed quarantine record, never a caller assertion or a return code.

``register()`` observes any service the Escape Barrier supports; the supervisor
accepts only the services the owner lists at construction
(``allowed_services``), so a sibling can be observed for a negative control
without becoming a permitted stop target. Decoys, sibling services,
control-plane containers and unregistered identities are refused.
"""

import re
import time
from copy import deepcopy

from chakravyuh import escape_lab, escape_policy, escape_registry, runtime, trap_lab

SCHEMA = 'guarded-workload-v1'
FIELDS = {'schema', 'family', 'project', 'instance', 'service', 'generation',
          'container_id', 'image_id', 'runtime_sha256', 'guard_id',
          'guard_image_id', 'guard_runtime_sha256', 'namespace', 'restart_policy',
          'registered_ns'}
# Both registered actions stop the exact guarded instance, matching the
# existing Trap Chamber supervisor's stop/quarantine behaviour. A quarantine
# that only fences the namespace would not satisfy the termination outcome.
ACTIONS = ('stop_instance', 'quarantine_instance')
HEX32 = re.compile(r'[a-f0-9]{32}\Z')
HEX64 = re.compile(r'[a-f0-9]{64}\Z')
IMAGE = re.compile(r'sha256:[a-f0-9]{64}\Z')
NAMESPACE = re.compile(r'net:\[[0-9]{1,20}\]\Z')


class GuardedTargetRefused(ValueError):
    """The requested containment target is not the registered guarded workload."""


def _manifest(manifest):
    if runtime.load_manifest(manifest['project']) != manifest:
        raise runtime.RuntimeFailure('guarded target manifest changed')
    return manifest


def validate_record(record, allowed_services):
    """Refuse any field that is not an exact, immutable guarded identity."""
    if not isinstance(record, dict) or set(record) != FIELDS or record['schema'] != SCHEMA:
        raise GuardedTargetRefused('guarded target schema')
    if (record['service'] not in allowed_services
            or record['restart_policy'] != 'no'
            or type(record['generation']) is not int or not 1 <= record['generation'] <= 512
            or type(record['registered_ns']) is not int or record['registered_ns'] <= 0):
        raise GuardedTargetRefused('guarded target is not an allowed service')
    for field, expression in (('family', HEX32), ('container_id', HEX64), ('guard_id', HEX64),
                              ('runtime_sha256', HEX64), ('guard_runtime_sha256', HEX64),
                              ('image_id', IMAGE), ('guard_image_id', IMAGE),
                              ('namespace', NAMESPACE)):
        if not isinstance(record[field], str) or not expression.fullmatch(record[field]):
            raise GuardedTargetRefused('invalid guarded target identity')
    for field in ('project', 'instance'):
        if not isinstance(record[field], str) or not record[field]:
            raise GuardedTargetRefused('invalid guarded target scope')


def register(manifest, family, service='business-a', generation=1):
    """Observe the live guarded workload and return its immutable target record.

    This is trusted operator code. It is the only way to create a record; no
    network, model or request input reaches it.
    """
    _manifest(manifest)
    if not isinstance(family, str) or not HEX32.fullmatch(family):
        raise GuardedTargetRefused('family must be 32 hex characters')
    if type(generation) is not int or not 1 <= generation <= 512:
        raise GuardedTargetRefused('generation out of range')
    if not manifest.get('escape_enabled'):
        raise GuardedTargetRefused('guarded deployment required')
    escape_lab.require(manifest, workloads=True)
    guard = escape_lab.guard(manifest, service)
    binding = escape_lab.workload_binding(manifest, service, guard)
    if binding is None or not binding['running']:
        raise GuardedTargetRefused('guarded workload is not running')
    info = runtime.ensure_owned(manifest, binding['container_id'])
    config, host = info['Config'], info['HostConfig']
    labels = config['Labels']
    if (labels.get('com.docker.compose.service') != service
            or labels.get('com.docker.compose.project') != manifest['project']
            or host['NetworkMode'] != 'container:' + guard['Id']
            or host['RestartPolicy']['Name'] != 'no'
            or host['CapAdd'] or host['CapDrop'] != ['ALL']
            or config['User'] != f"{manifest['uid']}:{manifest['gid']}"
            or escape_lab.namespace(info['Id']) != escape_lab.namespace(guard['Id'])):
        raise GuardedTargetRefused('workload is not the guarded application')
    record = {
        'schema': SCHEMA, 'family': family, 'project': manifest['project'],
        'instance': manifest['instance'], 'service': service, 'generation': generation,
        'container_id': info['Id'], 'image_id': info['Image'],
        'runtime_sha256': escape_lab.workload_digest(info),
        'guard_id': guard['Id'], 'guard_image_id': guard['Image'],
        'guard_runtime_sha256': trap_lab.runtime_digest(guard),
        'namespace': escape_lab.namespace(guard['Id']),
        'restart_policy': host['RestartPolicy']['Name'],
        'registered_ns': time.time_ns(),
    }
    validate_record(record, (service,))
    return record


def _observe(manifest, record):
    """Fresh native observation of the guard and the exact workload."""
    guard = escape_lab.guard(manifest, record['service'])
    info = runtime.ensure_owned(manifest, record['container_id'])
    labels = info['Config']['Labels']
    if (guard['Id'] != record['guard_id'] or guard['Image'] != record['guard_image_id']
            or trap_lab.runtime_digest(guard) != record['guard_runtime_sha256']
            or escape_lab.namespace(guard['Id']) != record['namespace']
            or info['Id'] != record['container_id'] or info['Image'] != record['image_id']
            or labels.get('io.chakravyuh.owner') != runtime.OWNER
            or labels.get('io.chakravyuh.instance') != manifest['instance']
            or labels.get('com.docker.compose.project') != manifest['project']
            or labels.get('com.docker.compose.service') != record['service']
            or info['HostConfig']['NetworkMode'] != 'container:' + record['guard_id']
            or info['HostConfig']['RestartPolicy']['Name'] != 'no'
            or info['HostConfig']['CapAdd'] or info['HostConfig']['CapDrop'] != ['ALL']
            or info['Config']['User'] != f"{manifest['uid']}:{manifest['gid']}"):
        raise GuardedTargetRefused('guarded workload identity changed')
    running = bool(info['State']['Running'])
    if running and escape_lab.namespace(info['Id']) != record['namespace']:
        raise GuardedTargetRefused('workload no longer shares the guarded namespace')
    return guard, info


def _quarantine_record(manifest, record):
    """The signed escape-registry entry proving this exact workload stop."""
    row = escape_registry.latest(manifest, record['service'])
    if not row or row['action'] != 'verified':
        return None
    binding = row['binding']
    workload = binding['workload']
    if (binding['mode'] != 'quarantine' or binding['container_id'] != record['guard_id']
            or binding['stop_authorized'] is not True
            or binding['teardown'] not in ('workload-stopped', 'kernel-destroy',
                                           'no-established-sockets')
            or not workload or workload['container_id'] != record['container_id']
            or workload['image_id'] != record['image_id']):
        return None
    return {'sequence': row['sequence'], 'native_sha256': binding['native_sha256'],
            'teardown': binding['teardown'], 'stop_authorized': binding['stop_authorized']}


class GuardedWorkloadSupervisor:
    """Supervisor-compatible adapter bound to the guarded compromised workload."""

    def __init__(self, manifest, targets, allowed_services=('business-a',)):
        self._manifest = _manifest(manifest)
        self._allowed = tuple(allowed_services)
        if not self._allowed:
            raise GuardedTargetRefused('no guarded service is allowed')
        self._targets = deepcopy(targets)
        for family, record in self._targets.items():
            validate_record(record, self._allowed)
            if record['family'] != family or record['project'] != manifest['project'] \
                    or record['instance'] != manifest['instance']:
                raise GuardedTargetRefused('guarded target scope mismatch')

    def _target(self, payload):
        try:
            record = self._targets[payload['family']]
            if (payload['action'] not in ACTIONS or payload['instance'] != record['container_id']
                    or record['service'] not in self._allowed):
                raise GuardedTargetRefused('unregistered guarded containment target')
            validate_record(record, self._allowed)
            return record
        except (KeyError, TypeError):
            raise GuardedTargetRefused('unregistered guarded containment target') from None

    def validate(self, payload):
        record = self._target(payload)
        escape_lab.require(self._manifest)
        _, info = _observe(self._manifest, record)
        if not info['State']['Running'] or info['State']['Pid'] <= 0:
            raise GuardedTargetRefused('guarded workload is not active')
        if escape_lab.workload_digest(info) != record['runtime_sha256']:
            raise GuardedTargetRefused('guarded workload runtime changed')

    def execute(self, payload):
        record = self._target(payload)
        result = escape_lab.apply(self._manifest, record['service'], 'quarantine',
                                  record['guard_id'],
                                  expected_workload_id=record['container_id'])
        teardown = result['receipt']['value']['binding']['teardown']
        # The signed quarantine may have torn down sockets without stopping the
        # process. The registered action is a stop, so stop this exact workload
        # now; identity was revalidated by the quarantine binding.
        info = runtime.ensure_owned(self._manifest, record['container_id'])
        if info['State']['Running']:
            runtime.run('docker', 'stop', '--time', '1', record['container_id'], timeout=10)
            info = runtime.ensure_owned(self._manifest, record['container_id'])
            if info['State']['Running'] or info['State']['Pid'] != 0:
                raise runtime.RuntimeFailure('registered workload stop unverified')
        return {'network': result['outcome'], 'teardown': teardown,
                'correlation': result['receipt']['value']['correlation'],
                'stopped_container': info['Id']}

    def verify(self, payload):
        record = self._target(payload)
        _, info = _observe(self._manifest, record)
        state = info['State']
        same = info['Id'] == record['container_id'] == payload['instance']
        stopped = same and (not state['Running'] and state['Pid'] == 0
                            and state['Status'] == 'exited')
        quarantined = _quarantine_record(self._manifest, record)
        native = None
        if quarantined is not None:
            native = escape_policy.digest(escape_lab.snapshot(record['guard_id']))
            quarantined = quarantined if native == quarantined['native_sha256'] else None
        return {'runtime_stopped': stopped, 'same_workload': same,
                'container_id': info['Id'], 'registered_container_id': record['container_id'],
                'image_id': info['Image'], 'service': record['service'],
                'runtime_status': state['Status'], 'runtime_pid': state['Pid'],
                'restart_policy': info['HostConfig']['RestartPolicy']['Name'],
                'guard_container_id': record['guard_id'],
                'guard_quarantined': quarantined is not None,
                'quarantine_sequence': quarantined['sequence'] if quarantined else None,
                'runtime_scope': 'registered guarded workload only'}
