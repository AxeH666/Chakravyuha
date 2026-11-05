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
        old_plan = ev.signed_read(directory / 'plan.json', public)
        pilot = ev.signed_read(directory / 'pilot.json', public)
        config = load_configuration(root / 'live-config.json')
        if (config != ev.approved_configuration(root) or config['provider'] != 'openrouter'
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
        # One transition only: even an interrupted preparation is evidence.
        # This prevents an old ledger snapshot from authorizing another cohort.
        if any(base.iterdir()):
            raise DronaError('existing cohort retained; no automatic replacement')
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
