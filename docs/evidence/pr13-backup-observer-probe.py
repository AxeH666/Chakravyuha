"""Real Pressure Shield regression plus corrected legacy backup timing observer."""
import hashlib
import json
from pathlib import Path

from chakravyuh.pressure_probe import Probe as PressureProbe
from chakravyuh.backup_probe import Probe as BackupProbe


class ObserverProbe(PressureProbe):
    def business(self):
        super().business()
        observer = object.__new__(BackupProbe)
        observer.report = {'observations': []}
        for subject, target in (('user-a', 'customer_a'), ('user-a', 'billing_a'),
                                ('service-a', 'config_a')):
            status, value = observer.call(self.manifest, subject, target, self.credentials)
            elapsed = observer.report['observations'][-1]['latency_ms']
            self.check('backup_observer_actual_elapsed_' + target,
                       status == 200 and value.get('record') == self.oracle[target]
                       and type(elapsed) is float and 0 < elapsed < 3000)
        self.report['corrected_backup_observations'] = observer.report['observations']


if __name__ == '__main__':
    probe = ObserverProbe()
    result = probe.run()
    result['additional_observer_probe_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    if result['component_result'] == 'PASS':
        bundle = json.loads((probe.state / 'pressure-evidence-bundle.json').read_text())
        events = {item['value']['correlation_id']: item['value'] for item in bundle['entries']}
        result['corrected_backup_observer_signed_correlations_verified'] = all(
            row['correlation_id'] in events and events[row['correlation_id']]['status'] == row['status']
            for row in result['corrected_backup_observations'])
        if not result['corrected_backup_observer_signed_correlations_verified']:
            result['component_result'] = 'FAIL'
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['component_result'] == 'PASS' else 1)
