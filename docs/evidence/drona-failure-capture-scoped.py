"""Controlled diagnostic-path failure, not a security or live-model cohort."""
import hashlib
import json
import os
from pathlib import Path
import sys
sys.path.insert(0, str(Path.cwd()))
from chakravyuh import drona_evaluation as evaluation, runtime
from chakravyuh.drona_native import NativeControls
os.umask(0o077)
original = NativeControls.prepare_case

def controlled_failure(self):
    original(self)  # real reachable positive/negative native preconditions
    raise runtime.RuntimeFailure('synthetic diagnostic-path fault after native preconditions')

NativeControls.prepare_case = controlled_failure
result = evaluation.run_native(offline=True)
path = Path(result['report'])
report = json.loads(path.read_bytes())['value']
integrity = evaluation.verify_report(path)
rows = report.get('failure_evidence', {}).get('containers', [])
checks = {
    'injected_failure_retained_as_incomplete': result['component_result']=='INCOMPLETE' and report.get('error_type')=='RuntimeFailure',
    'failure_location_is_controlled_harness': report.get('failure_location',{}).get('source')==Path(__file__).name,
    'real_native_preconditions_reached': report.get('failure_observation',{}).get('phase')=='preconditions_checked',
    'all_loggable_owned_containers_captured': bool(rows) and all(('private_log' in row and not row.get('capture_error_type')) if row['log_driver']!='none' else row.get('log_capture')=='NOT_AVAILABLE_DRIVER_NONE' for row in rows),
    'retained_logs_private_bounded_and_hash_match': bool(rows) and all(
        not Path(row['private_log']).stat().st_mode & 0o077 and row['retained_bytes']<=1024*1024
        and hashlib.sha256(Path(row['private_log']).read_bytes()).hexdigest()==row['sha256']
        for row in rows if 'private_log' in row),
    'cleanup_verified': result['cleanup_verified'],
    'signature_source_case_integrity_verified': integrity['integrity']=='VERIFIED',
    'zero_provider_attempts': report['denominators']['provider_attempts']==0,
}
print(json.dumps({'scope':__doc__, 'source_revision':report['source_revision'],
    'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    'signed_private_report':str(path),'signed_private_report_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
    'checks':checks,'observed_containers':len(rows),'captured_containers':sum('private_log' in row for row in rows),
    'all_container_logs_available':all('private_log' in row for row in rows),
    'unavailable_driver_none':sum(row.get('log_capture')=='NOT_AVAILABLE_DRIVER_NONE' for row in rows),
    'native_case_result':result['component_result'],
    'diagnostic_capture_result':'SCOPED_PASS' if all(checks.values()) else 'FAIL','paid_drona_attempts':0}))
raise SystemExit(0 if all(checks.values()) else 1)
