"""Resolve a reviewed case selection against the original, content-addressed reports."""
import hashlib
import json
import os
import re
from pathlib import Path

CASES = ('L1-TREASURY-001', 'L2-ESCAPE-001', 'L3-PRESSURE-001', 'L4-TRAP-001',
         'L5-MIRRORS-001', 'L6-GATES-001', 'L7-WATCHMAN-001', 'VAULT-001', 'REMOTE-001')


def record_setup(manifest):
    from chakravyuh import runtime
    from chakravyuh.backup_store import write
    case = os.environ.get('CHAKRA_FROZEN_CASE')
    incident = os.environ.get('CHAKRA_FROZEN_INCIDENT')
    if case is None and incident is None:
        return
    if (case not in CASES and not re.fullmatch(r'LOCAL-00[1-5]', case or '')) or not re.fullmatch('[0-9a-f]{32}', incident or ''):
        raise ValueError('invalid frozen case or incident')
    if runtime.run('git', 'status', '--porcelain', '--untracked-files=no'):
        raise ValueError('case evidence requires a clean source')
    write(Path(manifest['state_dir']) / 'case-setup.json',
          dict(case_id=case, incident=incident, instance=manifest['instance'], project=manifest['project'],
               source_revision=runtime.run('git', 'rev-parse', 'HEAD'), source_dirty=False))


def artifact(index, checksum):
    if not re.fullmatch('[0-9a-f]{64}', checksum):
        raise ValueError('invalid artifact identity')
    path = Path(index).parent / (checksum + '.json')
    if path.is_symlink() or path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError('invalid attempt source')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError('attempt source pin mismatch')
    return json.loads(data)


def read_cases(index, pin, source, incident):
    """The independent index pin attests selection. Reports remain reviewed derivatives."""
    raw = Path(index).read_bytes()
    if len(raw) > 1_000_000 or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError('attempt selection pin mismatch')
    selection = json.loads(raw)
    if (selection['source_revision'] != source or selection['incident'] != incident
            or not re.fullmatch('[0-9a-f]{40}', source)):
        raise ValueError('attempt selection identity mismatch')
    results = {}
    seen = set()
    for item in selection['cases']:
        case, attempt, checksum = item['case_id'], item['attempt_id'], item['sha256']
        if (case not in CASES or not isinstance(attempt, str) or not attempt
                or not re.fullmatch('[0-9a-f]{64}', checksum)
                or (case, attempt) in seen):
            raise ValueError('invalid or duplicate attempt selection')
        seen.add((case, attempt))
        setup = artifact(index, item['setup_sha256'])
        if (setup['case_id'] != case or setup['incident'] != incident or setup['instance'] != attempt
                or setup['source_dirty'] is not False or setup['source_revision'] != source):
            raise ValueError('fixture setup identity mismatch')
        report = artifact(index, checksum)
        fixtures = [report, *report.get('fixtures', [])]
        if isinstance(report.get('cleanup'), list):
            fixtures.extend(report['cleanup'])
        if (not any(isinstance(f, dict) and f.get('instance') == attempt
                    and f.get('project') == setup['project'] for f in fixtures)
                or report.get('source_revision') != source or report.get('source_dirty') is True
                or ('case_id' in report and report['case_id'] != case)
                or any(k in report and report[k] != incident for k in ('incident', 'incident_id'))):
            raise ValueError('attempt source identity mismatch')
        # Only named boolean observations may enter the browser. Never publish raw
        # response fields, operator-supplied text from reports or synthetic records.
        names = item['checks']
        if not isinstance(names, list) or not names or not all(
                isinstance(n, str) and re.fullmatch('[a-zA-Z0-9_]{1,160}', n) for n in names):
            raise ValueError('invalid check selection')
        observations = report.get('checks', {})
        results.setdefault(case, []).append(dict(attempt_id=attempt, sha256=checksum,
            source_revision=source, checks={n: observations.get(n) if type(observations.get(n))
                                          is bool else None for n in names}))
    return results
