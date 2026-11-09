"""A fresh signed cohort on the original, continuously accounted ledger."""
import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, drona_evaluation as ev
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import load_configuration
from chakravyuh.evidence import canonical


def digest(value):
    return hashlib.sha256(value).hexdigest()


def ledger(root, config):
    path = files.private(root / 'usage.sqlite')
    with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
        binding, attempts = db.execute('SELECT configuration,attempts FROM budget WHERE id=1').fetchone()
        reserved, halt = db.execute('SELECT reserved,halt_reason FROM currency WHERE id=1').fetchone()
        rows = db.execute('SELECT attempt,state,request,result FROM receipts ORDER BY attempt').fetchall()
    policy = config['cost_policy']
    if (binding != digest(canonical(config)) or attempts != len(rows)
            or [row[0] for row in rows] != list(range(1, attempts + 1))
            or reserved != attempts * policy['reservation_nano_usd']
            or any(row[1] != 'finished' or not row[3] for row in rows) or halt):
        raise DronaError('ledger is incomplete or inconsistent')
    return {'attempts':attempts, 'reserved':reserved, 'prefix_sha256':digest(canonical(rows))}, rows


def historical_files(directory):
    # Capture all original signed run and case artifacts, never private keys or lock.
    paths = [directory / 'plan.json', directory / 'pilot.json', directory / 'pilot.started.json', directory / 'signing.pub']
    paths += sorted(directory.glob('run-*.json')) + sorted((directory / 'cases').glob('*.json'))
    return {str(p.relative_to(directory)): digest(files.private(p).read_bytes()) for p in paths}


def verify_failure_logs(report):
    """Verify captured private logs; unavailable logs remain unknown."""
    for row in report.get('failure_evidence', {}).get('containers', []):
        if 'private_log' not in row:
            continue
        data = files.private(Path(row['private_log'])).read_bytes()
        if len(data) != row.get('retained_bytes') or digest(data) != row.get('sha256'):
            raise DronaError('retained private failure log changed')
    observation = report.get('failure_observation', {})
    commands = [observation.get('command_failure') or {}]
    for preflight in (observation.get('host_port_preflight', {}),
                      report.get('startup_evidence', {}).get('host_port_preflight', {})):
        commands.extend(row.get('command_failure') or {} for row in preflight.get('observations', []))
    for command in commands:
        if command.get('private_stderr'):
            data = files.private(Path(command['private_stderr'])).read_bytes()
            if len(data) != command.get('stderr_bytes') or digest(data) != command.get('stderr_sha256'):
                raise DronaError('retained private command failure changed')


def pre_case_failure(directory, target, public, snapshot, config):
    """Validate one completed pre-case failure, never adopt its artifacts."""
    target = files.private(target, directory=True)
    if not re.fullmatch(r'[0-9a-f]{32}', target.name):
        raise DronaError('invalid prior cohort identity')
    allowed = {'activation.json', 'plan.json', 'pilot.json', 'signing.pub', 'cases'}
    runs = list(target.glob('run-*.json'))
    if len(runs) != 1 or {p.name for p in target.iterdir()} != allowed | {runs[0].name}:
        raise DronaError('prior cohort artifacts incomplete or unexpected')
    if any(files.private(target/'cases', directory=True).iterdir()):
        raise DronaError('prior cohort started a case')
    activation = ev.signed_read(target/'activation.json', public)
    plan = ev.signed_read(target/'plan.json', public)
    pilot = ev.signed_read(target/'pilot.json', public)
    original_plan = ev.signed_read(directory/'plan.json', public)
    original_pilot = ev.signed_read(directory/'pilot.json', public)
    report = ev.signed_read(runs[0], public)
    verify_failure_logs(report)
    if ev.verify_report(runs[0])['component_result'] != 'INCOMPLETE':
        raise DronaError('prior cohort is not a verified incomplete report')
    remaining = report.get('cleanup', {}).get('remaining')
    if (activation.get('schema') != 'drona-new-cohort-v1' or activation.get('cohort_id') != target.name
            or activation.get('ledger') != snapshot or activation.get('historical_files') != historical_files(directory)
            or activation.get('configuration_sha256') != digest(canonical(config))
            or activation.get('plan_sha256') != digest(files.private(target/'plan.json').read_bytes())
            or activation.get('pilot_sha256') != digest(files.private(target/'pilot.json').read_bytes())
            or files.private(target/'signing.pub').read_bytes() != public.public_bytes_raw()
            or plan.get('cohort_id') != target.name or pilot != original_pilot or not pilot.get('pass')
            or plan.get('configuration_sha256') != original_plan.get('configuration_sha256')
            or plan.get('configuration_sha256') != digest(canonical(config))
            or plan.get('corpus_sha256') != original_plan.get('corpus_sha256')
            or plan.get('cases') != original_plan.get('cases')
            or report.get('cohort_id') != target.name or report.get('rows') != []
            or not isinstance(report.get('error_type'), str) or report.get('completed')
            or report.get('source_revision') != plan.get('source_revision')
            or report.get('source_inputs') != plan.get('source_inputs')
            or report.get('corpus_sha256') != plan.get('corpus_sha256')
            or report.get('denominators', {}).get('recorded_rows') != 0
            or report.get('denominators', {}).get('provider_attempts') != 0
            or report.get('budget', {}).get('attempts') != snapshot['attempts']
            or report.get('budget', {}).get('reserved_nano_usd') != snapshot['reserved']
            or report.get('cleanup', {}).get('verified') is not True
            or not isinstance(remaining, dict) or not remaining
            or any(not isinstance(v, dict) or set(v) != {'container','network'}
                   or v['container'] or v['network'] for v in remaining.values())):
        raise DronaError('prior pre-case failure cannot authorize transition')
    return {'id':target.name, 'files':{p.name:digest(files.private(p).read_bytes())
             for p in sorted(target.iterdir()) if p.is_file()}}


def prior_links(directory, ident, public):
    """Read one prior activation's signed ancestry links."""
    target = files.private(directory / 'cohorts' / ident, directory=True)
    activation = ev.signed_read(target / 'activation.json', public)
    single = activation.get('prior_pre_case_failure')
    many = activation.get('prior_pre_case_failures')
    if single and many:
        raise DronaError('ambiguous prior cohort binding')
    return single, many


def validate_priors(directory, priors, public):
    """Require one complete, internally consistent prior ancestry chain.

    A single retained prior that itself claims a parent is rejected unless that
    parent is also retained and bound; deleting one link cannot silently turn a
    child into a new root.
    """
    if not isinstance(priors, list) or not priors:
        raise DronaError('prior cohort ancestry required')
    by_id = {item.get('id'): item for item in priors if isinstance(item, dict)}
    if None in by_id or len(by_id) != len(priors):
        raise DronaError('invalid prior cohort identity')
    roots = 0
    for item in priors:
        single, many = prior_links(directory, item['id'], public)
        if single:
            parent = by_id.get(single.get('id'))
            if parent is None or single != parent:
                raise DronaError('prior cohort ancestry missing or changed')
        elif many:
            if not isinstance(many, list) or not many:
                raise DronaError('invalid prior cohort chain')
            for link in many:
                parent = by_id.get(link.get('id'))
                if parent is None or link != parent:
                    raise DronaError('prior cohort ancestry missing or changed')
        else:
            roots += 1
    if roots != 1:
        raise DronaError('prior cohort ancestry incomplete')


def create(root, report_path):
    ev.clean_source()
    fd = ev.lease(root)
    try:
        directory = files.private(root / 'evaluation', directory=True)
        if (directory / 'auth-recovery-active.json').exists() or (directory / 'json-recovery-active.json').exists():
            raise DronaError('this cohort transition requires the original OpenRouter plan')
        key = Ed25519PrivateKey.from_private_bytes(files.private(directory / 'signing.key').read_bytes())
        public = key.public_key()
        if files.private(directory / 'signing.pub').read_bytes() != public.public_bytes_raw():
            raise DronaError('signing key mismatch')
        report_path = Path(report_path).absolute()
        if report_path.parent != directory.absolute() or not re.fullmatch(r'run-[0-9]+\.json', report_path.name):
            raise DronaError('original signed run report required')
        if ev.verify_report(report_path)['component_result'] != 'INCOMPLETE':
            raise DronaError('an incomplete historical cohort is required')
        report = ev.signed_read(report_path, public)
        verify_failure_logs(report)
        old_plan = ev.signed_read(directory / 'plan.json', public)
        pilot = ev.signed_read(directory / 'pilot.json', public)
        config = load_configuration(root / 'live-config.json')
        # The approved configuration (including provider) is already bound by
        # exact equality and the signed plan hash; no provider-specific gate.
        if (config != ev.approved_configuration(root)
                or old_plan['configuration_sha256'] != digest(canonical(config))
                or old_plan['corpus_sha256'] != ev.drona_corpus.corpus_hash()
                or old_plan['cases'] != ev.drona_corpus.corpus() or not pilot.get('pass')):
            raise DronaError('original approved configuration, corpus and successful pilot required')
        snapshot, rows = ledger(root, config)
        if (report.get('budget', {}).get('attempts') != snapshot['attempts']
                or report.get('budget', {}).get('reserved_nano_usd') != snapshot['reserved']):
            raise DronaError('historical report and ledger do not match')
        receipts = [pilot.get('receipt')] + [row.get('receipt') for row in report['rows'] if row.get('receipt')]
        if len(receipts) != len(rows):
            raise DronaError('historical report does not cover every ledger attempt')
        for receipt, row in zip(receipts, rows):
            expected = {'attempt':row[0], 'state':row[1],
                        'request_sha256':digest(row[2].encode()), 'result':json.loads(row[3])}
            if receipt != expected:
                raise DronaError('historical signed receipt and ledger disagree')
        policy = config['cost_policy']
        if (snapshot['attempts'] + 211 > config['max_calls']
                or snapshot['reserved'] + 211 * policy['reservation_nano_usd'] > policy['limit_nano_usd']):
            raise DronaError('insufficient remaining capacity for cohort and exhibition verification')
        base = directory / 'cohorts'
        base.mkdir(mode=0o700, exist_ok=True); files.private(base, directory=True)
        previous = list(base.iterdir())
        if len(previous) > 2:
            raise DronaError('unexpected additional cohort retained')
        priors = [pre_case_failure(directory, item, public, snapshot, config) for item in previous]
        # A retained failure must carry its signed parent, and exactly one root
        # is allowed. Deleting a parent cannot turn a child into a new root.
        if priors:
            validate_priors(directory, priors, public)
        ident = uuid.uuid4().hex
        target = base / ident; target.mkdir(mode=0o700); (target / 'cases').mkdir(mode=0o700)
        files.write(target / 'signing.pub', public.public_bytes_raw())
        plan = dict(old_plan, created_utc_ns=time.time_ns(), source_revision=ev.runtime.run('git','rev-parse','HEAD'),
                    source_inputs=ev.inputs(), cohort_id=ident,
                    scope='fresh independent cohort, same corpus and shared ledger; historical failures retained')
        ev.signed_write(target / 'plan.json', plan, key)
        ev.signed_write(target / 'pilot.json', pilot, key)
        anchor = {'schema':'drona-new-cohort-v1', 'cohort_id':ident, 'historical_report':report_path.name,
                  'historical_files':historical_files(directory), 'ledger':snapshot,
                  'plan_sha256':digest(files.private(target / 'plan.json').read_bytes()),
                  'pilot_sha256':digest(files.private(target / 'pilot.json').read_bytes()),
                  'configuration_sha256':digest(canonical(config))}
        if len(priors) == 1: anchor['prior_pre_case_failure'] = priors[0]
        elif priors: anchor['prior_pre_case_failures'] = sorted(priors, key=lambda item:item['id'])
        ev.signed_write(target / 'activation.json', anchor, key)
        files.sync_directory(target); files.sync_directory(base)
        return {'cohort_id':ident, 'carried_attempts':snapshot['attempts'], 'carried_reserved_nano_usd':snapshot['reserved']}
    finally:
        os.close(fd)


def load(root, ident):
    if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{32}', ident):
        raise DronaError('explicit cohort id required')
    directory = files.private(root / 'evaluation', directory=True)
    key = Ed25519PrivateKey.from_private_bytes(files.private(directory / 'signing.key').read_bytes())
    public = key.public_key()
    target = files.private(directory / 'cohorts' / ident, directory=True)
    anchor = ev.signed_read(target / 'activation.json', public)
    config = load_configuration(root / 'live-config.json')
    snapshot, rows = ledger(root, config)
    previous = anchor['ledger']
    prior = anchor.get('prior_pre_case_failure')
    priors = anchor.get('prior_pre_case_failures')
    historical_report = anchor.get('historical_report')
    if not isinstance(historical_report, str) or not re.fullmatch(r'run-[0-9]+\.json', historical_report):
        raise DronaError('invalid original report identity')
    verify_failure_logs(ev.signed_read(directory/historical_report, public))
    if (anchor.get('schema') != 'drona-new-cohort-v1' or anchor.get('cohort_id') != ident
            or files.private(directory / 'signing.pub').read_bytes() != public.public_bytes_raw()
            or files.private(target / 'signing.pub').read_bytes() != public.public_bytes_raw()
            or config != ev.approved_configuration(root) or anchor['configuration_sha256'] != digest(canonical(config))
            or historical_files(directory) != anchor['historical_files']
            or snapshot['attempts'] != previous['attempts']
            or snapshot['reserved'] != previous['reserved']
            or previous['reserved'] != previous['attempts'] * config['cost_policy']['reservation_nano_usd']
            or digest(canonical(rows[:previous['attempts']])) != previous['prefix_sha256']
            or digest(files.private(target / 'plan.json').read_bytes()) != anchor['plan_sha256']
            or digest(files.private(target / 'pilot.json').read_bytes()) != anchor['pilot_sha256']):
        raise DronaError('cohort history or shared ledger integrity failure')
    cohort_names = {p.name for p in (directory/'cohorts').iterdir()}
    if prior and priors:
        raise DronaError('ambiguous prior cohort binding')
    if priors:
        if not isinstance(priors, list) or len(priors) != 2:
            raise DronaError('invalid prior cohort chain')
        checked = [pre_case_failure(directory, directory/'cohorts'/item['id'], public, previous, config) for item in priors]
        if checked != priors or cohort_names != {ident, *(item['id'] for item in priors)}:
            raise DronaError('prior cohort evidence changed')
        validate_priors(directory, priors, public)
    elif prior:
        expected_prior = pre_case_failure(directory, directory/'cohorts'/prior['id'], public, previous, config)
        if expected_prior != prior or cohort_names != {ident, prior['id']}:
            raise DronaError('prior cohort evidence changed')
        validate_priors(directory, [prior], public)
    elif cohort_names != {ident}:
        raise DronaError('unexpected cohort evidence')
    # This is a one-shot cohort. A started case or run report permanently blocks
    # re-entry, including when an attacker restores an older ledger snapshot.
    if any(files.private(target / 'cases', directory=True).iterdir()) or any(target.glob('run-*.json')):
        raise DronaError('cohort already started; no replay or resume')
    plan = ev.signed_read(target / 'plan.json', public)
    if (plan.get('cohort_id') != ident or plan['source_inputs'] != ev.inputs()
            or plan['source_revision'] != ev.runtime.run('git','rev-parse','HEAD')
            or plan['configuration_sha256'] != digest(canonical(config))
            or plan['corpus_sha256'] != ev.drona_corpus.corpus_hash()
            or plan['cases'] != ev.drona_corpus.corpus()):
        raise DronaError('cohort source, corpus or configuration changed')
    return target, key, plan, config
