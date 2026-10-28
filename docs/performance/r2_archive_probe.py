"""R2 native closed-history archive proof on the existing signed LP04 harness.

Real mint/accessor/closure cycles plus an explicitly labeled synthetic boundary
preload. It is a focused component proof, not lifetime soak or G11 custody.
"""
import hashlib
import json
from pathlib import Path
import sys

import psycopg

sys.path.insert(0, str(Path.cwd()))
sys.path.insert(0, str(Path(__file__).resolve().parent / 'lp04'))
import integration_probe as existing
from chakravyuh import business_lab, resource_lab, session_lab
from chakravyuh.credential_archive import Archive
from chakravyuh.credential_inventory import MAX_HISTORY
from chakravyuh.resource_validation import runtime_logs, wait_for
from chakravyuh.runtime import RuntimeFailure


class History(existing.Integration):
    PHASES = ('real_churn', 'boundary', 'crash', 'restart', 'corrupt')

    def __init__(self, lifetimes, trials):
        super().__init__(lifetimes, trials)
        self._archive = None
        self.report.update(component='r2-closed-history-lifecycle',
            planned_phases=list(self.PHASES),
            qualification='Focused native archive/lifecycle proof; synthetic boundary preload is labeled',
            data_sha256_before_workload={name: hashlib.sha256((self.state / name).read_bytes()).hexdigest()
                for name in ('plaintext-oracle.json', 'baseline-records.json')},
            r2_tool_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in
                (Path(__file__), Path(existing.__file__))})

    def arch(self):
        if getattr(self, '_archive', None) is None:
            self._archive = Archive(self.registry, self.state / 'credential-runtime')
        return self._archive

    def counts(self):
        with self.registry.connect() as db:
            row = db.execute("SELECT count(*) AS total,count(*) FILTER(WHERE phase<>'closed') AS live,"
                "count(DISTINCT family) FILTER(WHERE phase<>'closed') AS families FROM sessions.crypto_handles").fetchone()
            archived = db.execute("SELECT count(*) AS n FROM sessions.crypto_archive").fetchone()['n']
        return dict(total=row['total'], live=row['live'], families=row['families'], archived=archived)

    def template(self):
        with self.registry.connect() as db:
            row = db.execute("SELECT to_jsonb(h) AS record FROM sessions.crypto_handles h "
                             "WHERE h.phase='closed' ORDER BY h.closed_at DESC LIMIT 1").fetchone()
        if row is None:
            raise RuntimeError('a real closed handle is required before preload')
        return row['record']

    def preload(self, target):
        template = self.template()
        current = self.counts()['total']
        added = 0
        with self.registry.connect() as db:
            for index in range(max(0, target - current)):
                identifier = hashlib.sha256(('r2-preload-' + str(index) + template['id']).encode()).hexdigest()[:32]
                db.execute("INSERT INTO sessions.crypto_handles "
                    "(id,family,epoch,resource,action,parent,accessor,phase,created_at,closed_at) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,'closed',clock_timestamp(),clock_timestamp()) "
                    "ON CONFLICT (id) DO NOTHING",
                    (identifier, template['family'], template['epoch'], template['resource'],
                     template['action'], template['parent'], template['accessor']))
                added += 1
        return dict(synthetic_rows=added, target=target, template_resource=template['resource'],
            evidence_class='synthetic closed boundary preload; not 4,096 real mints')

    def ready(self, credential):
        # The fixture start does not wait for the executor listener; failed
        # readiness attempts remain observations, never a positive control.
        wait_for(lambda: self.call(credential['principal'], 'customer_a',
            credential=credential, test='r2_executor_readiness')[0] == 200, 20)

    def real_churn(self):
        legitimate = self.login('user-b')
        self.ready(legitimate)
        self.exact(legitimate, 'customer_b', label='r2_legitimate_before')
        credential = self.login('user-a')
        rows = []
        for index in range(12):
            credential = self.registry.renew(credential['token'], credential['csrf'])
            self.private_values.extend([credential['token'], credential['csrf']])
            self.exact(credential, 'customer_a', label='r2_real_churn_' + str(index))
            rows.append(credential['epoch'])
        before = self.counts()
        archived = len(self.arch().reclaim())
        after = self.counts()
        chain = self.arch().verify()
        self.checks['r2_real_mint_closure_rows_are_archived'] = (
            before['total'] >= 12 and archived >= 12 and after['archived'] >= 12
            and after['total'] == before['total'] - archived and chain['rows'] == after['archived'])
        self.checks['r2_archive_chain_and_head_verify'] = bool(
            (self.state / 'credential-runtime' / 'archive-head.json').is_file()) and chain['sequence'] == chain['rows']
        self.report['real_churn'] = dict(epochs=rows, before=before, after=after, archived=archived, chain=chain)
        # This direct reclamation is an operator-style external action, not the
        # executor's request path. Restart so the manager's in-memory entries
        # are reconciled with the rows that left the hot table.
        self.restart()
        self.exact(legitimate, 'customer_b', label='r2_legitimate_after')
        self.report['legitimate_terminal_closure'] = self.revoke(legitimate)

    def boundary(self):
        credential = self.login('user-a')
        self.exact(credential, 'customer_a', label='r2_boundary_real_template')
        preload = self.preload(MAX_HISTORY)
        before = self.counts()
        status, value, _ = self.call('user-a', 'customer_a', credential=credential, test='r2_boundary_real_request')
        after = self.counts()
        chain = self.arch().verify()
        self.checks['r2_boundary_reached_without_issuing'] = before['total'] == MAX_HISTORY
        self.checks['r2_archival_restores_real_issuance'] = (
            status == 200 and value.get('record') == self.oracle['customer_a']
            and after['total'] < MAX_HISTORY and after['archived'] > before['archived'])
        self.checks['r2_boundary_chain_remains_valid'] = chain['rows'] == after['archived'] and chain['sequence'] == chain['rows']
        self.report['boundary'] = dict(preload=preload, before=before, after=after, status=status, chain=chain)
        self.report['boundary_closure'] = self.revoke(credential)

    def crash(self):
        # Commit archive rows/state, then fail before the signed head write.
        credential = self.login('user-a')
        self.exact(credential, 'customer_a', label='r2_crash_real_row')
        archive = self.arch()
        original = archive._write_head
        def fail(value):
            raise RuntimeFailure('synthetic interrupted head write')
        with self.registry.connect() as db:
            pending = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles WHERE phase='closed'").fetchone()['n']
        archive._write_head = fail
        try:
            archive.reclaim()
        except RuntimeFailure:
            failed = True
        else:
            failed = False
        finally:
            archive._write_head = original
        state = archive._state()
        with self.registry.connect() as db:
            hot = db.execute("SELECT count(*) AS n FROM sessions.crypto_handles WHERE phase='closed'").fetchone()['n']
        self.checks['r2_archive_commit_without_head_leaves_hot_rows'] = failed and state['rows'] > 0 and hot > 0
        self.report['crash_window'] = dict(pending_before=pending, state=state, hot_after=hot,
            head_file_before=(self.state / 'credential-runtime' / 'archive-head.json').is_file())
        # Restart runs verify(); a database-ahead valid chain is advanced, then
        # the exact archived hot rows are reclaimed.
        recovered = self.restart()
        self.exact(recovered, 'customer_a', label='r2_crash_recovered')
        after = self.arch().verify()
        final_hot = self.counts()
        self.checks['r2_interrupted_head_recovers_without_losing_authority'] = (
            after['rows'] == state['rows'] and final_hot['archived'] >= state['rows'])
        self.report['crash_recovery'] = dict(chain=after, counts=final_hot)
        self.report['crash_closure'] = self.revoke(recovered)

    def restart(self):
        credential = super().restart()
        self.exact(credential, 'customer_a', label='r2_restart_positive')
        return credential

    def corrupt(self):
        # A DB-level tamper of an archived record must stop startup, not serve.
        archive = self.arch()
        with self.registry.connect() as db:
            row = db.execute("SELECT id,record FROM sessions.crypto_archive ORDER BY sequence LIMIT 1").fetchone()
        if row is None:
            raise RuntimeError('archive row required for tamper test')
        original = row['record']
        with psycopg.connect(host=str(self.state / 'pgsocket'), dbname='chakra',
                user='postgres', password=(self.state / 'admin.password').read_text().strip(),
                connect_timeout=2, options='-c statement_timeout=2000 -c lock_timeout=500') as db:
            db.execute("ALTER TABLE sessions.crypto_archive DISABLE TRIGGER crypto_archive_append_only")
            db.execute("UPDATE sessions.crypto_archive SET record=jsonb_set(record,'{family}',%s::jsonb) WHERE id=%s",
                       (json.dumps('e' * 32), row['id']))
            db.execute("ALTER TABLE sessions.crypto_archive ENABLE TRIGGER crypto_archive_append_only")
        rejected = False
        try:
            self.restart()
        except Exception:
            rejected = True
        self.checks['r2_corrupt_archive_blocks_executor_startup'] = rejected
        self.report['corrupt_archive'] = dict(row=row['id'], executor_refused=rejected)
        with psycopg.connect(host=str(self.state / 'pgsocket'), dbname='chakra',
                user='postgres', password=(self.state / 'admin.password').read_text().strip(),
                connect_timeout=2, options='-c statement_timeout=2000 -c lock_timeout=500') as db:
            db.execute("ALTER TABLE sessions.crypto_archive DISABLE TRIGGER crypto_archive_append_only")
            db.execute("UPDATE sessions.crypto_archive SET record=%s::jsonb WHERE id=%s",
                       (json.dumps(original, sort_keys=True), row['id']))
            db.execute("ALTER TABLE sessions.crypto_archive ENABLE TRIGGER crypto_archive_append_only")
        recovered = self.restart()
        self.checks['r2_repaired_archive_restarts_and_serves'] = self.call('user-a', 'customer_a',
            credential=recovered, test='r2_repaired_positive')[0] == 200
        self.report['repair_closure'] = self.revoke(recovered)

    def execute(self, phases=None):
        self.report['requested_phases'] = list(phases or self.PHASES)
        result = super().execute(phases)
        self.checks['r2_data_files_unchanged'] = all(
            hashlib.sha256((self.state / name).read_bytes()).hexdigest() == digest
            for name, digest in result['data_sha256_before_workload'].items())
        result['r2_archive_complete'] = (result.get('component_result') == 'PASS'
            and result['requested_phases'] == list(self.PHASES) and all(self.checks.values()))
        artifacts = [self.state / name for name in ('manifest.json', 'integration-error.private',
            'integration-runtime.private', 'integration-report.private.json')]
        artifacts.extend(self.observer.rglob('*.json'))
        result['private_artifact_sha256'] = {str(p.relative_to(self.state)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in artifacts if p.is_file()}
        return result


if __name__ == '__main__':
    existing.Integration = History
    raise SystemExit(existing.main())
