"""R2 direct native archive lifecycle: real session PG + real Vault mint/closure.

This is a focused component proof of the closed-history archive, not the full
HTTP seven-layer path and not full acceptance. It uses the same shared lease,
signed capture, source binding and exact owned cleanup as the R1 harness.
"""
import base64
import fcntl
import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path.cwd()))
from chakravyuh import business_lab, evidence, resource_lab, runtime, session_lab
from chakravyuh.credential_archive import Archive
from chakravyuh.credential_inventory import CredentialManager, Inventory, MAX_HISTORY, PROTOCOL
from chakravyuh.resource_vault import Revoker
from chakravyuh.authorization import tls_context


def inputs():
    files = runtime.run('git', 'ls-files').splitlines()
    return {f: hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in files}


def wait(lambda_, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if lambda_():
                return
        except (psycopg.Error, OSError):
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure('native component barrier not observed')


def context():
    return {'target': 'customer_a', 'action': 'read', 'phase': 'preparing', 'credential_protocol': PROTOCOL}


def main():
    os.umask(0o077)
    shared = Path(runtime.run('git', 'rev-parse', '--path-format=absolute', '--git-common-dir')).parent / '.local'
    lease = (shared / 'native-suite.lock').open('a+b')
    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    marker = shared / 'native-suite-active.json'
    if marker.exists() or runtime.run('git', 'status', '--porcelain'):
        raise RuntimeError('clean source and reconciled native lease required')
    revision = runtime.run('git', 'rev-parse', 'HEAD')
    before = inputs()
    directory = shared / 'latency-program-20261026' / ('lp04-r2-component-' + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    marker.write_text(json.dumps(dict(run_id=directory.name, pid=os.getpid(), directory=str(directory), kind='r2-component')))
    key = Ed25519PrivateKey.generate()
    (directory / 'signing.pub').write_bytes(key.public_key().public_bytes_raw())
    report = {'component': 'r2-direct-archive-lifecycle', 'component_result': 'FAIL', 'checks': {},
              'source_inputs': before, 'revision': revision, 'product_acceptance': 'INCOMPLETE',
              'qualification': 'Direct component-native archive proof; full HTTP path and G11 custody NOT TESTED',
              'scope': 'real session PG and Vault mint/closure for the archive lifecycle'}
    m = None; manager = None; issuers = None; device = None
    try:
        m = resource_lab.bootstrap('chakravyuh-r2-component-' + uuid.uuid4().hex[:8])
        resource_lab.prepare(m)
        state = Path(m['state_dir'])
        business_lab.compose(m, 'up', '-d', '--no-build', '--no-deps', 'evidence-db')
        wait(lambda: session_lab.registry(m).connect().execute('SELECT count(*) AS n FROM sessions.principals').fetchone()['n'] == 5)
        registry = session_lab.registry(m)
        issuers = resource_lab.issuer(m)
        vault = Revoker(tls_context(state / 'pki', 'crypto-revoker'), 'localhost', m['vault_port'], reuse_transport=False)
        registry.crypto_inventory = Inventory(registry, vault)
        # The session DB init may still restart after the temporary readiness
        # count; retry the manager construction exactly as the executor does.
        deadline = time.monotonic() + 30
        while True:
            try:
                manager = CredentialManager(registry, issuers, state / 'credential-runtime' / 'executor.lock')
                break
            except psycopg.OperationalError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.25)
        archive = manager.archive

        def counts():
            with registry.connect() as db:
                row = db.execute("SELECT count(*) AS total,count(*) FILTER(WHERE phase<>'closed') AS live "
                                 "FROM sessions.crypto_handles").fetchone()
                archived = db.execute('SELECT count(*) AS n FROM sessions.crypto_archive').fetchone()['n']
            return dict(total=row['total'], live=row['live'], archived=archived)

        # Real mint/accessor/closure cycles through the real manager and Vault.
        credential = registry.login(json.loads((state / 'bootstrap-credentials.json').read_text())['user-a'])
        real = 12
        for index in range(real):
            with registry.guard(credential['token']) as identity:
                operation = registry.begin_operation(credential['token'], context())
                manager.acquire(identity, operation, 'customer_a', 'decrypt')
                manager.release(operation)
            with registry.connect() as db:
                row = db.execute("SELECT * FROM sessions.crypto_handles WHERE family=%s ORDER BY created_at DESC LIMIT 1",
                                 (credential['family'],)).fetchone()
            manager.retire(row)
            registry.renew(credential['token'], credential['csrf'])
            credential = registry.login(json.loads((state / 'bootstrap-credentials.json').read_text())['user-a'])
        before_counts = counts()
        archived = len(archive.reclaim())
        after_counts = counts()
        chain = archive.verify()
        report['real_churn'] = dict(real_cycles=real, before=before_counts, after=after_counts,
                                    archived=archived, chain=chain, real_mints=real)
        report['checks']['real_mint_closure_rows_archived'] = (
            before_counts['total'] >= real and archived >= real and after_counts['archived'] >= real
            and after_counts['total'] == before_counts['total'] - archived)
        report['checks']['archive_chain_and_signed_head_verify'] = (
            (state / 'credential-runtime' / 'archive-head.json').is_file() and chain['rows'] == chain['sequence'])

        # B1: the external reclamation left the manager cache entries behind.
        # Expire them and acquire a different key; a missing retired row must
        # not latch readiness.
        for entry in manager.entries.values():
            entry['eligible_until'] = 0
        with registry.guard(credential['token']) as identity:
            operation = registry.begin_operation(credential['token'], context())
            manager.acquire(identity, operation, 'customer_a', 'decrypt')
            manager.release(operation)
        report['checks']['stale_archived_cache_does_not_latch_manager'] = bool(manager.ready)
        report['stale_cache'] = dict(ready=bool(manager.ready), entries=len(manager.entries))

        # Use an actual archived closed record as the exact preload template.
        # It is real authority metadata, not a fabricated credential.
        with registry.connect() as db:
            row = db.execute('SELECT id FROM sessions.crypto_archive ORDER BY sequence LIMIT 1').fetchone()
        if row is None:
            raise runtime.RuntimeFailure('an archived closed record is required for the preload')
        record = archive.lookup(row['id'])
        chain = archive.verify()
        # Simulate a lost delete reply: reinsert the exact archived closed row
        # and prove the next reclaim removes it without a new chain row.
        with registry.connect() as db:
            db.execute("INSERT INTO sessions.crypto_handles(id,family,epoch,resource,action,parent,accessor,phase,created_at,closed_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,'closed',%s,%s) ON CONFLICT (id) DO NOTHING",
                (record['id'], record['family'], record['epoch'], record['resource'], record['action'],
                 record['parent'], record['accessor'], record['created_at'], record['closed_at']))
        orphan = len(archive.reclaim())
        report['checks']['orphaned_archived_hot_row_is_deleted_without_new_chain_row'] = (
            orphan == 1 and archive.verify()['rows'] == chain['rows'])

        # Preloaded boundary: synthetic closed rows are labeled; a real issuance
        # must cross the former MAX_HISTORY ceiling after archival.
        with registry.connect() as db:
            current = db.execute('SELECT count(*) AS n FROM sessions.crypto_handles').fetchone()['n']
        template = record
        added = 0
        with registry.connect() as db:
            for index in range(max(0, MAX_HISTORY - current)):
                identifier = hashlib.sha256(('r2-component-preload-' + str(index) + template['id']).encode()).hexdigest()[:32]
                db.execute("INSERT INTO sessions.crypto_handles(id,family,epoch,resource,action,parent,accessor,phase,created_at,closed_at) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,'closed',clock_timestamp(),clock_timestamp()) ON CONFLICT (id) DO NOTHING",
                    (identifier, template['family'], template['epoch'], template['resource'], template['action'],
                     template['parent'], template['accessor']))
                added += 1
        at_boundary = counts()
        before_issue = at_boundary['total']
        # Use a fresh family: the stale-cache check left an active handle for
        # the previous key, and reusing it would bypass the ceiling/reclaim
        # branch under test.
        credential = registry.login(json.loads((state / 'bootstrap-credentials.json').read_text())['user-a'])
        with registry.guard(credential['token']) as identity:
            operation = registry.begin_operation(credential['token'], context())
            manager.acquire(identity, operation, 'customer_a', 'decrypt')
            manager.release(operation)
        after_issue = counts()
        report['boundary'] = dict(synthetic_rows=added, before_issue=before_issue, after=after_issue,
                                  evidence_class='synthetic closed preload; not 4,096 real mints')
        report['checks']['preloaded_boundary_reached'] = before_issue == MAX_HISTORY
        report['checks']['archival_restores_real_issuance_beyond_ceiling'] = (
            after_issue['total'] < MAX_HISTORY and after_issue['archived'] > at_boundary['archived'])
        report['checks']['boundary_chain_still_valid'] = archive.verify()['rows'] == after_issue['archived']

        # Crash window: commit archive/state, fail before the signed head write,
        # then a fresh manager recovery must advance the head and reclaim.
        with registry.guard(credential['token']) as identity:
            operation = registry.begin_operation(credential['token'], context())
            manager.acquire(identity, operation, 'customer_a', 'decrypt'); manager.release(operation)
        with registry.connect() as db:
            newest = db.execute("SELECT * FROM sessions.crypto_handles WHERE family=%s ORDER BY created_at DESC LIMIT 1",
                                (credential['family'],)).fetchone()
        manager.retire(newest)
        with registry.connect() as db:
            closed = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles WHERE phase='closed'").fetchone()['n']
        original = archive._write_head
        def fail(_):
            raise runtime.RuntimeFailure('synthetic interrupted head write')
        archive._write_head = fail
        try:
            archive.reclaim()
            failed = False
        except runtime.RuntimeFailure:
            failed = True
        finally:
            archive._write_head = original
        state_after = archive._state()
        with registry.connect() as db:
            hot_after = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles WHERE phase='closed'").fetchone()['n']
        report['crash_window'] = dict(closed_before=closed, archive_state=state_after, hot_after=hot_after,
                                      head_write_failed=failed)
        report['checks']['archive_commit_without_head_leaves_hot_rows'] = failed and state_after['rows'] > 0 and hot_after > 0
        manager.close()
        manager = CredentialManager(registry, issuers, state / 'credential-runtime' / 'executor.lock')
        recovered_chain = manager.archive.verify()
        # Recovery may reclaim further eligible batches beyond the crashed
        # one; the invariant is that no chain row is lost and the archive
        # count reconciles exactly.
        report['checks']['interrupted_head_recovers_without_losing_authority'] = (
            recovered_chain['rows'] >= state_after['rows'] and counts()['archived'] == recovered_chain['rows'])
        report['crash_recovery'] = dict(chain=recovered_chain, counts=counts())

        # Corrupt archive row: a fresh recovery must fail closed, then a repair
        # restored from the exact retained record must allow startup.
        with registry.connect() as db:
            row = db.execute('SELECT id,record FROM sessions.crypto_archive ORDER BY sequence LIMIT 1').fetchone()
        original_record = row['record']
        with psycopg.connect(host=str(state / 'pgsocket'), dbname='chakra', user='postgres',
                password=(state / 'admin.password').read_text().strip(), connect_timeout=2,
                options='-c statement_timeout=2000 -c lock_timeout=500') as db:
            db.execute('ALTER TABLE sessions.crypto_archive DISABLE TRIGGER crypto_archive_append_only')
            db.execute("UPDATE sessions.crypto_archive SET record=jsonb_set(record,'{family}',%s::jsonb) WHERE id=%s",
                       (json.dumps('e' * 32), row['id']))
            db.execute('ALTER TABLE sessions.crypto_archive ENABLE TRIGGER crypto_archive_append_only')
        manager.close()
        rejected = False
        try:
            manager = CredentialManager(registry, issuers, state / 'credential-runtime' / 'executor.lock')
        except Exception:
            rejected = True
        report['corrupt_archive'] = dict(row=row['id'], recovery_refused=rejected)
        report['checks']['corrupt_archive_blocks_manager_recovery'] = rejected
        with psycopg.connect(host=str(state / 'pgsocket'), dbname='chakra', user='postgres',
                password=(state / 'admin.password').read_text().strip(), connect_timeout=2,
                options='-c statement_timeout=2000 -c lock_timeout=500') as db:
            db.execute('ALTER TABLE sessions.crypto_archive DISABLE TRIGGER crypto_archive_append_only')
            db.execute('UPDATE sessions.crypto_archive SET record=%s::jsonb WHERE id=%s',
                       (json.dumps(original_record, sort_keys=True), row['id']))
            db.execute('ALTER TABLE sessions.crypto_archive ENABLE TRIGGER crypto_archive_append_only')
        manager = CredentialManager(registry, issuers, state / 'credential-runtime' / 'executor.lock')
        report['checks']['repaired_archive_recovers'] = manager.archive.verify()['rows'] == counts()['archived']
        report['component_result'] = 'PASS' if all(report['checks'].values()) else 'FAIL'
    except Exception as exc:
        report['failure_type'] = type(exc).__name__
        import traceback
        (directory / 'error.private').write_text(traceback.format_exc())
    finally:
        try:
            if manager is not None: manager.close()
        except Exception: pass
        try:
            if issuers is not None: issuers.close()
        except Exception: pass
        try:
            if m is not None: business_lab.stop(m)
        except Exception as exc: report['cleanup_error'] = type(exc).__name__
        remaining = {kind: runtime.run('docker', kind, 'ls', '-aq' if kind == 'container' else '-q',
            '--filter', 'label=io.chakravyuh.instance=' + m['instance']).split()
            for kind in ('container', 'network')} if m else None
        report.update(cleanup_verified=remaining is not None and not any(remaining.values()),
                      remaining_owned=remaining, source_unchanged=before == inputs(),
                      cleanup_observations=[dict(fixture={'project': m['project'], 'instance': m['instance'],
                          'state_dir': m['state_dir']}, remaining=remaining)] if m else [],
                      data_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in directory.iterdir() if p.is_file()})
        report['artifacts'] = report['data_sha256']
        marker.unlink(missing_ok=True)
        (directory / 'capture.json').write_text(json.dumps(dict(value=report,
            signature=key.sign(b'CHAKRA-LP04-INTEGRATION-v1\0' + evidence.canonical(report)).hex()), indent=2) + '\n')
        fcntl.flock(lease, fcntl.LOCK_UN); lease.close()
        print(json.dumps(dict(directory=str(directory), result=report['component_result'],
            cleanup_verified=report['cleanup_verified'], source_unchanged=report['source_unchanged'])), flush=True)
    raise SystemExit(0 if report['component_result'] == 'PASS' and report['cleanup_verified'] and report['source_unchanged'] else 1)


if __name__ == '__main__':
    main()
