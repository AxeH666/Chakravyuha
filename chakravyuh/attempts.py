"""Owner-local durable attempt ledger; no enforcement or approval authority.

The ledger is intentionally independent of the fixture inventory. It is created
before preflight and written again in the runner's cleanup path, so a startup
failure, interruption or unavailable Docker inventory still leaves a bounded
attempt record.
"""
import os
import time
import uuid
from pathlib import Path

from chakravyuh import backup_store as files, runtime
from chakravyuh.evidence import canonical


class AttemptLedger:
    def __init__(self, component, *, source_revision, source_dirty, command,
                 trigger=None, analysis_fixture=None, lease=None, directory=None):
        self.attempt_id = uuid.uuid4().hex
        base = (Path(directory).absolute() if directory is not None
                else (runtime.ROOT / '.local' / 'attempts'))
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(base, 0o700)
        self.path = base / (self.attempt_id + '.json')
        self.value = {
            'schema': 'chakravyuh-attempt-v1',
            'attempt_id': self.attempt_id,
            'component': component,
            'created_ns': time.time_ns(),
            'updated_ns': time.time_ns(),
            'status': 'started',
            'source_revision': source_revision,
            'source_dirty': source_dirty,
            'command': command,
            'trigger': trigger,
            'analysis_fixture': analysis_fixture,
            'lease': lease,
            'engine': None,
            'listeners': [],
            'inventory_status': 'pending',
            'cleanup_status': 'pending',
            'error_type': None,
        }
        self._write()

    def _write(self):
        payload = canonical(self.value)
        if self.path.exists():
            files.replace_private(self.path, payload)
        else:
            files.write(self.path, payload)

    def update(self, **fields):
        self.value.update(fields)
        self.value['updated_ns'] = time.time_ns()
        self._write()
        return self.value

    def record_inventory(self, fixtures, *, engine=None, listeners=None,
                         phase='observed'):
        """Record exact owned containers/networks; never fail the attempt."""
        try:
            inventory = {}
            for fixture in fixtures:
                instance = fixture['instance']
                project = fixture.get('project')
                labels = ['label=io.chakravyuh.instance=' + instance]
                if project:
                    labels.append('label=com.docker.compose.project=' + project)
                containers, networks = set(), set()
                for label in labels:
                    containers.update(runtime.run(
                        'docker', 'ps', '-a', '--no-trunc',
                        '--format', '{{.ID}} {{.Names}} {{.Ports}}',
                        '--filter', label, timeout=20).splitlines())
                    networks.update(runtime.run(
                        'docker', 'network', 'ls', '-q', '--filter', label,
                        timeout=20).split())
                inventory[instance] = {
                    'containers': sorted(containers),
                    'networks': sorted(networks)}
            observation = {
                'phase': phase,
                'observed_ns': time.time_ns(),
                'engine': engine,
                'listeners': list(listeners or []),
                'inventory': inventory,
            }
            observations = list(self.value.get('inventory_observations') or [])
            observations.append(observation)
            self.update(engine=engine, listeners=list(listeners or []),
                        inventory=inventory, inventory_status='observed',
                        inventory_observations=observations,
                        inventory_checked_ns=time.time_ns())
            return inventory
        except Exception as error:
            observations = list(self.value.get('inventory_observations') or [])
            observations.append({
                'phase': phase, 'observed_ns': time.time_ns(),
                'engine': engine, 'listeners': list(listeners or []),
                'status': 'unavailable', 'error': type(error).__name__})
            self.update(engine=engine, listeners=list(listeners or []),
                        inventory_status='unavailable',
                        inventory_observations=observations,
                        inventory_error=type(error).__name__)
            return None

    def finish(self, status, *, error_type=None, cleanup_errors=None,
               cleanup_remaining=None, inventory=None):
        if not isinstance(cleanup_remaining, dict):
            remaining = {}
            cleanup_status = 'unavailable'
        else:
            remaining = cleanup_remaining
            uncertain = bool(cleanup_errors) or any(
                value for row in remaining.values()
                if isinstance(row, dict) for value in row.values())
            cleanup_status = 'uncertain' if uncertain else 'complete'
        fields = dict(
            status=status,
            finished_ns=time.time_ns(),
            error_type=error_type,
            cleanup_errors=list(cleanup_errors or []),
            cleanup_remaining=remaining,
            cleanup_status=cleanup_status,
            inventory_after_status=('observed' if inventory is not None
                                    else 'unavailable'))
        if inventory is not None:
            fields['inventory_after'] = inventory
        self.update(**fields)
        return self.value
