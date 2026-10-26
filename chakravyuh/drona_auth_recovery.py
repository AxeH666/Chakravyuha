"""One explicit first-pilot HTTP401 recovery; no budget reset or case adoption."""
import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import closing

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import backup_store as files, drona_evaluation as ev, drona_setup
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import Budget, load_configuration
from chakravyuh.evidence import canonical


def digest(path):
    return hashlib.sha256(files.private(path).read_bytes()).hexdigest()


def initial_failure(root):
    """Caller holds the original evaluation lease. Never creates a missing ledger."""
    files.private(root/'usage.sqlite')
    directory = files.private(root/'evaluation', directory=True)
    if (directory/'auth-recovery-active.json').exists():
        raise DronaError('single authentication recovery already activated')
    key = Ed25519PrivateKey.from_private_bytes(files.private(directory/'signing.key').read_bytes())
    if key.public_key().public_bytes_raw() != files.private(directory/'signing.pub').read_bytes():
        raise DronaError('signing key mismatch')
    public = key.public_key()
    plan = ev.signed_read(directory/'plan.json', public)
    pilot = ev.signed_read(directory/'pilot.json', public)
    started = ev.signed_read(directory/'pilot.started.json', public)
    config = load_configuration(root/'live-config.json')
    if (config != ev.approved_configuration(root)
            or plan['configuration_sha256'] != hashlib.sha256(canonical(config)).hexdigest()
            or plan['corpus_sha256'] != ev.drona_corpus.corpus_hash()
            or plan['cases'] != ev.drona_corpus.corpus()
            or any(files.private(directory/'cases', directory=True).iterdir())
            or any(directory.glob('run-*.json'))):
        raise DronaError('only an unchanged corpus/configuration before native evaluation can recover')
    budget = Budget(root/'usage.sqlite', config)
    try:
        snapshot = ev.budget_snapshot(budget)
        rows = budget.db.execute('SELECT attempt,state,request,result FROM receipts ORDER BY attempt').fetchall()
    finally:
        budget.close()
    if (snapshot['attempts'] != 1 or snapshot['reserved_nano_usd'] != config['cost_policy']['reservation_nano_usd']
            or snapshot['pending_attempts'] or snapshot['halt_reason'] or len(rows) != 1):
        raise DronaError('first finished attempt and unchanged reservation required')
    attempt, state, request, result = rows[0]
    result = json.loads(result) if result else {}
    receipt = {'attempt':attempt, 'state':state, 'request_sha256':hashlib.sha256(request.encode()).hexdigest(), 'result':result}
    if (attempt != 1 or state != 'finished' or pilot.get('pass') is not False
            or pilot.get('receipt') != receipt or pilot.get('budget') != snapshot
            or result.get('http_status') != 401 or not result.get('provider_response_received')
            or not result.get('worker_cleanup_verified') or result.get('response_truncated')
            or started.get('request_messages_sha256') != hashlib.sha256(canonical(json.loads(request)['messages'])).hexdigest()):
        raise DronaError('signed pilot/ledger HTTP401 correspondence required')
    return directory, key, plan, snapshot


def replace_key(root, read_secret=None):
    ev.clean_source()
    fd = ev.lease(root)
    try:
        directory, key, _, _ = initial_failure(root)
        if any(directory.glob('key-removal-*.json')):
            raise DronaError('signed deletion requires store-key followed by recovery')
        path = files.private(root/'fireworks-api-key')
        previous = digest(path)
        value = drona_setup.read_key() if read_secret is None else drona_setup.read_key(read_secret)
        current = hashlib.sha256(value).hexdigest()
        if current == previous:
            raise DronaError('replacement must differ from rejected credential')
        # Signed intent is durable before replacement. A crash before replacement
        # leaves the old credential and cannot activate recovery for the new hash.
        ev.signed_write(directory/('key-replacement-'+uuid.uuid4().hex+'.json'),
            {'schema':'drona-key-replacement-v1', 'old_sha256':previous, 'new_sha256':current,
             'failed_pilot_sha256':digest(directory/'pilot.json'), 'created_utc_ns':time.time_ns()}, key)
        files.replace_private(path, value)
        return path
    finally:
        os.close(fd)


def remove_rejected_key(root):
    """Remove the first rejected local key, retaining only signed provenance."""
    ev.clean_source()
    fd = ev.lease(root)
    try:
        directory, key, _, snapshot = initial_failure(root)
        if any(directory.glob('key-removal-*.json')) or any(directory.glob('key-replacement-*.json')):
            raise DronaError('credential transition already recorded')
        path = files.private(root/'fireworks-api-key')
        receipt = directory/('key-removal-'+uuid.uuid4().hex+'.json')
        ev.signed_write(receipt, {'schema':'drona-rejected-key-removal-v1',
            'old_sha256':digest(path), 'failed_pilot_sha256':digest(directory/'pilot.json'),
            'created_utc_ns':time.time_ns(), 'budget':snapshot,
            'scope':'Local rejected credential removed; original pilot and ledger retained; no provider call'}, key)
        # Durable evidence precedes deletion. If unlink fails, recovery still
        # rejects the unchanged key; a receipt alone never enables a paid call.
        path.unlink()
        files.sync_directory(root)
        return receipt
    finally:
        os.close(fd)


def removal_evidence(path, public, snapshot, current):
    if not re.fullmatch(r'key-removal-[0-9a-f]{32}\.json', path.name):
        raise DronaError('invalid credential removal identity')
    record = ev.signed_read(path, public)
    old = record.get('old_sha256')
    if (record.get('schema') != 'drona-rejected-key-removal-v1'
            or not isinstance(old, str) or not re.fullmatch(r'[0-9a-f]{64}', old)
            or old == current or record.get('budget') != snapshot
            or record.get('failed_pilot_sha256') != digest(path.parent/'pilot.json')
            or type(record.get('created_utc_ns')) is not int or record['created_utc_ns'] <= 0):
        raise DronaError('credential removal does not bind the rejected pilot and carried budget')
    return {'name':path.name, 'sha256':digest(path), 'new_sha256':current}


def active_directory(directory, public):
    activation = ev.signed_read(directory/'auth-recovery-active.json', public)
    target = files.private(directory/'auth-recovery', directory=True)
    if (activation.get('schema') != 'drona-auth-recovery-v1'
            or activation.get('plan_sha256') != digest(target/'plan.json')
            or activation.get('old_plan_sha256') != digest(directory/'plan.json')
            or activation.get('failed_pilot_sha256') != digest(directory/'pilot.json')
            or activation.get('failed_started_sha256') != digest(directory/'pilot.started.json')
            or files.private(target/'signing.pub').read_bytes() != public.public_bytes_raw()):
        raise DronaError('authentication recovery provenance mismatch')
    # Retained first receipt is an anchor, not permission to recreate a ledger.
    # Check it on every load, including after later successful calls.
    pilot = ev.signed_read(directory/'pilot.json', public)
    ledger = files.private(directory.parent/'usage.sqlite')
    with closing(sqlite3.connect(ledger.as_uri()+'?mode=ro', uri=True)) as db:
        first = db.execute('SELECT attempt,state,request,result FROM receipts WHERE attempt=1').fetchone()
        count = db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0]
        attempts = db.execute('SELECT attempts FROM budget WHERE id=1').fetchone()[0]
        reserved = db.execute('SELECT reserved FROM currency WHERE id=1').fetchone()[0]
    carried = activation['carried_budget']
    if 'key_removal_receipt' in activation:
        receipt = activation['key_removal_receipt']
        name = receipt.get('name')
        if not isinstance(name, str) or not re.fullmatch(r'key-removal-[0-9a-f]{32}\.json', name):
            raise DronaError('invalid activated removal receipt')
        if removal_evidence(directory/name, public, carried, digest(directory.parent/'fireworks-api-key')) != receipt:
            raise DronaError('activated replacement credential or removal evidence changed')
    if (not first or attempts != count or attempts < carried['attempts']
            or reserved != attempts * carried['reserved_nano_usd']
            or pilot['receipt'] != {'attempt':first[0], 'state':first[1],
                'request_sha256':hashlib.sha256(first[2].encode()).hexdigest(),
                'result':json.loads(first[3]) if first[3] else None}):
        raise DronaError('carried ledger evidence missing or altered')
    return target


def recover(root):
    ev.clean_source()
    fd = ev.lease(root)
    try:
        directory, key, old_plan, snapshot = initial_failure(root)
        current = digest(root/'fireworks-api-key')
        replacements = []
        for path in directory.glob('key-replacement-*.json'):
            record = ev.signed_read(path, key.public_key())
            if (record.get('schema') == 'drona-key-replacement-v1'
                    and record.get('new_sha256') == current and record.get('old_sha256') != current
                    and record.get('failed_pilot_sha256') == digest(directory/'pilot.json')):
                replacements.append(digest(path))
        removal = None
        removals = list(directory.glob('key-removal-*.json'))
        if removals:
            if len(removals) != 1:
                raise DronaError('single signed key removal required')
            # Even a pre-existing replacement receipt must not bypass deletion
            # provenance or its persistent binding to the replacement credential.
            removal = removal_evidence(removals[0], key.public_key(), snapshot, current)
        elif not replacements:
            raise DronaError('recorded local replacement or signed key removal required')
        target = directory/'auth-recovery'
        # Exclusive directory: failed preparation is preserved, never reset.
        # Before activation load() still sees the old failed pilot. A crash here
        # requires explicit diagnosis; it cannot authorize a provider call.
        target.mkdir(mode=0o700)
        (target/'cases').mkdir(mode=0o700)
        files.write(target/'signing.pub', key.public_key().public_bytes_raw())
        plan = dict(old_plan, created_utc_ns=time.time_ns(), source_revision=ev.runtime.run('git','rev-parse','HEAD'),
                    source_inputs=ev.inputs(), recovery='first HTTP401 pilot; same corpus/configuration/ledger')
        ev.signed_write(target/'plan.json', plan, key)
        activation = {'schema':'drona-auth-recovery-v1', 'created_utc_ns':time.time_ns(),
            'old_plan_sha256':digest(directory/'plan.json'), 'failed_pilot_sha256':digest(directory/'pilot.json'),
            'failed_started_sha256':digest(directory/'pilot.started.json'), 'plan_sha256':digest(target/'plan.json'),
            'replacement_records_sha256':sorted(replacements), 'carried_budget':snapshot,
            'scope':'one new pilot permitted; no case adoption, no refund/reset, original evidence untouched'}
        if removal is not None:
            activation['key_removal_receipt'] = removal
        # Publish activation only after the complete generation is durable.
        files.sync_directory(target/'cases'); files.sync_directory(target); files.sync_directory(directory)
        temporary = directory/'auth-recovery-active.pending.json'
        ev.signed_write(temporary, activation, key)
        os.rename(temporary, directory/'auth-recovery-active.json')
        files.sync_directory(directory)
        return {'status':'auth_recovery_prepared_no_calls', 'budget':snapshot}
    finally:
        os.close(fd)
