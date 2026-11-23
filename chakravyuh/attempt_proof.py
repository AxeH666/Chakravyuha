"""Resolve a reviewed case selection against the original, content-addressed reports."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

CASES = ('L1-TREASURY-001', 'L2-ESCAPE-001', 'L3-PRESSURE-001', 'L4-TRAP-001',
         'L5-MIRRORS-001', 'L6-GATES-001', 'L7-WATCHMAN-001', 'VAULT-001', 'REMOTE-001')


def case_identity():
    case = os.environ.get('CHAKRA_FROZEN_CASE')
    incident = os.environ.get('CHAKRA_FROZEN_INCIDENT')
    if case is None and incident is None:
        return
    if (case not in CASES and not re.fullmatch(r'LOCAL-00[1-5]', case or '')) or not re.fullmatch('[0-9a-f]{32}', incident or ''):
        raise ValueError('invalid frozen case or incident')
    return case, incident


def record_setup(manifest, preflight_pin):
    from chakravyuh import runtime
    from chakravyuh.backup_store import write
    identity = case_identity()
    if identity is None:
        return
    case, incident = identity
    if not preflight_pin:
        raise ValueError('case requires prospective preflight')
    if runtime.run('git', 'status', '--porcelain', '--untracked-files=no'):
        raise ValueError('case evidence requires a clean source')
    write(Path(manifest['state_dir']) / 'case-setup.json',
          dict(case_id=case, incident=incident, preflight_sha256=preflight_pin, instance=manifest['instance'], project=manifest['project'],
               source_revision=runtime.run('git', 'rev-parse', 'HEAD'),
               tree=runtime.run('git', 'rev-parse', 'HEAD^{tree}'), source_dirty=False))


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


def report_matches(report, setup):
    fixtures = [report, *report.get('fixtures', [])]
    if isinstance(report.get('cleanup'), list):
        fixtures.extend(report['cleanup'])
    checks = report.get('checks', {})
    return (any(isinstance(f, dict) and f.get('instance') == setup['instance']
                and f.get('project') == setup['project'] for f in fixtures)
            and report.get('source_revision') == setup['source_revision']
            and ('source_dirty' not in report or report['source_dirty'] is False)
            and all(k not in checks or checks[k] is True for k in
                    ('stable_source', 'sources_unchanged_during_run', 'all_source_inputs_unchanged', 'source_clean'))
            and ('case_id' not in report or report['case_id'] == setup['case_id'])
            and all(k not in report or report[k] == setup['incident'] for k in ('incident','incident_id')))


def finish(project, report_path):
    from chakravyuh import runtime
    from chakravyuh.backup_store import write
    manifest = runtime.load_manifest(project)
    directory = Path(manifest['state_dir'])
    setup_bytes = (directory/'case-setup.json').read_bytes()
    setup = json.loads(setup_bytes)
    raw = Path(report_path).read_bytes()
    source, tree = runtime.run('git','rev-parse','HEAD','HEAD^{tree}').split()
    if (runtime.run('git','status','--porcelain','--untracked-files=no')
            or setup['source_dirty'] is not False or setup['source_revision'] != source or setup['tree'] != tree
            or setup['instance'] != manifest['instance'] or setup['project'] != project
            or not report_matches(json.loads(raw), setup)):
        raise ValueError('cannot bind report to clean finished fixture')
    write(directory/'case-finish.json', dict(source_revision=source, tree=tree, source_dirty=False,
          sha256=hashlib.sha256(raw).hexdigest(), setup_sha256=hashlib.sha256(setup_bytes).hexdigest()))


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
        finish_receipt = artifact(index, item['finish_sha256'])
        if (finish_receipt != dict(source_revision=source, source_dirty=False, tree=setup['tree'],
                                   sha256=checksum, setup_sha256=item['setup_sha256'])
                or not report_matches(report, setup)):
            raise ValueError('attempt source identity mismatch')
        # Only named boolean observations may enter the browser. Never publish raw
        # response fields, operator-supplied text from reports or synthetic records.
        names = item['checks']
        if not isinstance(names, list) or not names or not all(
                isinstance(n, str) and re.fullmatch('[a-zA-Z0-9_]{1,160}', n) for n in names):
            raise ValueError('invalid check selection')
        observations = report.get('checks', {})
        terminal = report.get('component_result')
        if terminal not in ('PASS', 'FAIL'):
            terminal = 'UNKNOWN'
        results.setdefault(case, []).append(dict(attempt_id=attempt, sha256=checksum, producer_result=terminal,
            source_revision=source, checks={n: observations.get(n) if type(observations.get(n))
                                          is bool else None for n in names}))
    return results

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Bind a completed native report to its clean fixture setup')
    parser.add_argument('project')
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    finish(args.project, args.report)
