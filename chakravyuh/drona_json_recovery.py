"""One bounded JSON-mode correction after the recovered compatibility pilot.

The original two attempts and their reservations remain in the same ledger.
No parser repair, corpus change, retry loop or native-case adoption is permitted.
"""
import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, drona_evaluation as ev
from chakravyuh.drona import DronaError
from chakravyuh.drona_auth_recovery import active_directory as auth_directory, digest
from chakravyuh.drona_transport import Budget, load_configuration
from chakravyuh.evidence import canonical


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def ledger(root):
    path = files.private(root/'usage.sqlite')
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as db:
        config, attempts = db.execute('SELECT configuration,attempts FROM budget WHERE id=1').fetchone()
        reserved, halt = db.execute('SELECT reserved,halt_reason FROM currency WHERE id=1').fetchone()
        rows = db.execute('SELECT attempt,state,request,result FROM receipts ORDER BY attempt').fetchall()
    return {'configuration':config,'attempts':attempts,'reserved':reserved,'halt':halt}, rows


def receipt(row):
    return {'attempt':row[0], 'state':row[1],
            'request_sha256':hashlib.sha256(row[2].encode()).hexdigest(),
            'result':json.loads(row[3]) if row[3] else None}


def anchors(root, directory, public):
    """Revalidate the two signed pilots against the immutable ledger prefix."""
    original = directory.parent
    if auth_directory(original, public) != directory:
        raise DronaError('authentication recovery anchor mismatch')
    old = load_configuration(root/'live-config.json')
    if old != ev.approved_configuration(root):
        raise DronaError('original approved configuration changed')
    state, rows = ledger(root)
    if (len(rows) < 2 or state['attempts'] != len(rows)
            or [r[0] for r in rows] != list(range(1,len(rows)+1))
            or state['reserved'] != len(rows)*old['cost_policy']['reservation_nano_usd']):
        raise DronaError('original aggregate ledger correspondence required')
    for path, row in ((original,rows[0]),(directory,rows[1])):
        pilot = ev.signed_read(path/'pilot.json',public)
        started = ev.signed_read(path/'pilot.started.json',public)
        request = json.loads(row[2])
        if (row[1] != 'finished' or pilot.get('pass') is not False
                or pilot.get('receipt') != receipt(row)
                or started.get('request_messages_sha256') != fingerprint(request['messages'])):
            raise DronaError('signed failed pilot does not match carried receipt')
    pilot = ev.signed_read(directory/'pilot.json',public)
    result = receipt(rows[1])['result']
    if (receipt(rows[0])['result'].get('http_status') != 401
            or pilot.get('schema_accepted') is not False or pilot.get('error_type') is not None
            or result.get('http_status') != 200 or not result.get('provider_response_received')
            or not result.get('worker_cleanup_verified') or result.get('response_truncated')
            or result.get('usage',{}).get('status') != 'PROVIDER_REPORTED'
            or result.get('cost',{}).get('halt_reason')):
        raise DronaError('only the recovered HTTP200 schema failure can enable JSON mode')
    value = {'original_configuration_sha256':fingerprint(old),
             'original_plan_sha256':digest(original/'plan.json'),
             'failed_plan_sha256':digest(directory/'plan.json'),
             'failed_pilot_sha256':digest(directory/'pilot.json'),
             'failed_started_sha256':digest(directory/'pilot.started.json'),
             'carried_receipts_sha256':fingerprint(rows[:2]),
             'credential_sha256':digest(root/'fireworks-api-key')}
    return value, state, rows


def active_directory(root, directory, public):
    activation = ev.signed_read(directory/'json-recovery-active.json',public)
    expected, state, _ = anchors(root,directory,public)
    target = files.private(directory/'json-recovery',directory=True)
    config = load_configuration(target/'live-config.json')
    if (activation.get('schema') != 'drona-json-recovery-v1'
            or activation.get('anchors') != expected
            or activation.get('plan_sha256') != digest(target/'plan.json')
            or activation.get('configuration_sha256') != fingerprint(config)
            or config != ev.approved_configuration(root,json_output=True)
            or state['configuration'] != fingerprint(config)
            or files.private(target/'signing.pub').read_bytes() != public.public_bytes_raw()):
        raise DronaError('JSON recovery provenance/configuration mismatch')
    return target


def recover(root):
    ev.clean_source()
    fd = ev.lease(root)
    try:
        original = files.private(root/'evaluation',directory=True)
        key = Ed25519PrivateKey.from_private_bytes(files.private(original/'signing.key').read_bytes())
        public = key.public_key()
        if files.private(original/'signing.pub').read_bytes() != public.public_bytes_raw():
            raise DronaError('evaluation signing key mismatch')
        directory = auth_directory(original,public)
        if (directory/'json-recovery-active.json').exists() or (directory/'json-recovery').exists():
            raise DronaError('single JSON recovery already prepared or interrupted')
        anchor, state, rows = anchors(root,directory,public)
        old = ev.approved_configuration(root)
        plan = ev.signed_read(directory/'plan.json',public)
        if (state['configuration'] != fingerprint(old) or len(rows) != 2 or state['halt']
                or plan['configuration_sha256'] != fingerprint(old)
                or plan['corpus_sha256'] != ev.drona_corpus.corpus_hash()
                or plan['cases'] != ev.drona_corpus.corpus()
                or any((directory/'cases').iterdir()) or any(directory.glob('run-*.json'))):
            raise DronaError('unchanged corpus and exactly two completed pilots required')
        budget = Budget(root/'usage.sqlite',old)
        try: snapshot = ev.budget_snapshot(budget)
        finally: budget.close()
        target = directory/'json-recovery'; target.mkdir(mode=0o700)
        (target/'cases').mkdir(mode=0o700)
        config = ev.approved_configuration(root,json_output=True)
        files.write(target/'live-config.json',config)
        files.write(target/'signing.pub',public.public_bytes_raw())
        plan = dict(plan, created_utc_ns=time.time_ns(),
                    source_revision=ev.runtime.run('git','rev-parse','HEAD'),source_inputs=ev.inputs(),
                    configuration_sha256=fingerprint(config),
                    recovery='one JSON-mode correction after recovered HTTP200 schema failure; same corpus and aggregate ledger')
        ev.signed_write(target/'plan.json',plan,key)
        activation = {'schema':'drona-json-recovery-v1','created_utc_ns':time.time_ns(),
                      'anchors':anchor,'plan_sha256':digest(target/'plan.json'),
                      'configuration_sha256':fingerprint(config),'carried_budget':snapshot,
                      'scope':'one new compatibility pilot; no refunds, resets, case adoption or parser relaxation'}
        pending = directory/'json-recovery-active.pending.json'
        ev.signed_write(pending,activation,key)
        files.sync_directory(target/'cases');files.sync_directory(target);files.sync_directory(directory)
        # A crash after this transaction but before activation fails closed:
        # old configuration no longer opens the ledger; no automatic repair.
        with closing(sqlite3.connect((root/'usage.sqlite').as_uri()+'?mode=rw',uri=True)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            current = db.execute('SELECT attempt,state,request,result FROM receipts ORDER BY attempt').fetchall()
            currency = db.execute('SELECT reserved,halt_reason FROM currency WHERE id=1').fetchone()
            if current != rows or currency != (state['reserved'],None):
                raise DronaError('ledger changed during JSON recovery')
            changed = db.execute('UPDATE budget SET configuration=? WHERE id=1 AND configuration=? AND attempts=2',
                                 (fingerprint(config),fingerprint(old))).rowcount
            if changed != 1: raise DronaError('configuration transition refused')
            db.commit()
        os.rename(pending,directory/'json-recovery-active.json');files.sync_directory(directory)
        active_directory(root,directory,public)
        return {'status':'json_recovery_prepared_no_calls','carried_budget':snapshot}
    finally:
        os.close(fd)
