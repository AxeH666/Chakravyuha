"""Resolve a reviewed case selection against the original, content-addressed reports."""
import hashlib
import json
import re
from pathlib import Path

CASES = ('L1-TREASURY-001', 'L2-ESCAPE-001', 'L3-PRESSURE-001', 'L4-TRAP-001',
         'L5-MIRRORS-001', 'L6-GATES-001', 'L7-WATCHMAN-001', 'VAULT-001', 'REMOTE-001')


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
        path = Path(index).parent / (checksum + '.json')
        if path.is_symlink() or path.stat().st_size > 64 * 1024 * 1024:
            raise ValueError('invalid attempt source')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != checksum:
            raise ValueError('attempt source pin mismatch')
        report = json.loads(data)
        identity = item['identity_field']
        if (identity not in ('instance', 'attempt_id', 'project') or report.get(identity) != attempt
                or report.get('source_revision') != source or report.get('source_dirty') is True
                or report.get('case_id', case) != case or report.get('incident', incident) != incident
                or report.get('incident_id', incident) != incident):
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
