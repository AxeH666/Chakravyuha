"""Actual local SQLite/filesystem failure tests; not native security acceptance."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.decision_log import DecisionLog, MAX_ENTRY_BYTES, MAX_DATABASE_BYTES
from chakravyuh.evidence import canonical
from chakravyuh.router import RouterFailure, write_private
from chakravyuh.treasury import TreasuryEvents


class DecisionJournalTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.key = Ed25519PrivateKey.generate()
        self.log = DecisionLog(self.root / 'events.json', self.key)

    def legacy(self, name='old.json', count=3, cls=DecisionLog):
        previous = '0' * 64
        entries = []
        for sequence in range(1, count + 1):
            value = {'sequence': sequence, 'previous': previous, 'decision': {'synthetic': sequence}}
            entry = {'value': value, 'signature': self.key.sign(cls.domain + canonical(value)).hex()}
            entries.append(entry)
            previous = hashlib.sha256(canonical(entry)).hexdigest()
        path = self.root / name
        write_private(path, entries)
        return path, entries

    def test_committed_chain_latest_restart_and_private_modes(self):
        first = self.log.append({'status': 403})
        second = self.log.append({'status': 200})
        reopened = DecisionLog(self.root / 'events.json', self.key)
        self.assertEqual(reopened.entries(), [first, second])
        self.assertEqual(reopened.latest(), second)
        self.assertEqual(second['value']['previous'], hashlib.sha256(canonical(first)).hexdigest())
        self.assertTrue(reopened.verify(self.key.public_key()))
        self.assertEqual(self.log.path.stat().st_mode & 0o777, 0o600)
        with reopened._connection() as db:
            self.assertEqual(db.execute('PRAGMA synchronous').fetchone()[0], 3)
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone()[0], 'delete')
            self.assertEqual(db.execute('PRAGMA page_size').fetchone()[0] * db.execute('PRAGMA max_page_count').fetchone()[0], MAX_DATABASE_BYTES)

    def test_oversized_record_and_byte_capacity_preserve_all_committed_rows(self):
        first = self.log.append({'small': True})
        with self.assertRaises(RouterFailure):
            self.log.append({'large': 'x' * MAX_ENTRY_BYTES})
        self.assertEqual(self.log.entries(), [first])
        with patch('chakravyuh.decision_log.MAX_LOG_BYTES', len(canonical(first))):
            with self.assertRaises(RouterFailure):
                self.log.append({'small': True})
            self.assertEqual(self.log.entries(), [first])

    def test_distinct_connections_serialize_without_lost_entries(self):
        logs = [DecisionLog(self.root / 'events.json', self.key) for _ in range(4)]
        def append(worker):
            return [logs[worker].append({'worker': worker, 'i': i}) for i in range(20)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(append, range(4)))
        entries = self.log.entries()
        self.assertEqual(len(entries), 80)
        self.assertEqual([e['value']['sequence'] for e in entries], list(range(1, 81)))
        self.assertEqual({canonical(e) for e in entries}, {canonical(e) for group in results for e in group})
        self.assertTrue(self.log.verify(self.key.public_key()))

    def test_writer_lock_refusal_does_not_reset_or_replay(self):
        self.log.append({'before': True})
        with sqlite3.connect(self.log.path, isolation_level=None) as held:
            held.execute('BEGIN IMMEDIATE')
            with self.assertRaises(RouterFailure):
                self.log.append({'blocked': True})
            held.execute('ROLLBACK')
        self.assertEqual(len(self.log.entries()), 1)
        self.assertEqual(self.log.append({'after': True})['value']['sequence'], 2)

    def test_failure_between_entry_and_tip_rolls_back_both(self):
        first = self.log.append({'before': True})
        with patch.object(self.log, '_write_tip', side_effect=sqlite3.OperationalError('test fault')):
            with self.assertRaises(RouterFailure):
                self.log.append({'not_committed': True})
        self.assertEqual(self.log.entries(), [first])
        self.assertEqual(self.log.append({'after': True})['value']['sequence'], 2)

    def test_wrong_key_domain_and_modified_history_are_rejected(self):
        self.log.append({'first': True}); self.log.append({'second': True})
        with self.assertRaises(RouterFailure):
            DecisionLog(self.root / 'events.json', Ed25519PrivateKey.generate())
        with self.assertRaises(RouterFailure):
            TreasuryEvents(self.root / 'events.json', self.key)
        with sqlite3.connect(self.log.path) as db:
            db.execute('DELETE FROM journal WHERE sequence=1')
        self.assertFalse(self.log.verify(self.key.public_key()))
        with self.assertRaises(RouterFailure):
            self.log.entries()

    def test_changed_tip_blocks_appends_and_snapshots(self):
        self.log.append({'first': True})
        with sqlite3.connect(self.log.path) as db:
            raw = json.loads(db.execute('SELECT envelope FROM tip').fetchone()[0])
            raw['value']['bytes'] = 0
            db.execute('UPDATE tip SET envelope=?', (canonical(raw),))
        with self.assertRaises(RouterFailure):
            self.log.append({'second': True})
        self.assertFalse(self.log.verify(self.key.public_key()))

    def test_explicit_legacy_import_keeps_original_and_continues_same_chain(self):
        path, entries = self.legacy()
        original = path.read_bytes()
        with self.assertRaises(RouterFailure):
            DecisionLog(path, self.key)
        upgraded = DecisionLog.import_legacy(path, self.key)
        self.assertEqual(upgraded.entries(), entries)
        self.assertEqual(upgraded.append({'new': True})['value']['sequence'], 4)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(DecisionLog(path, self.key).entries(), upgraded.entries())
        with self.assertRaises(RouterFailure):
            DecisionLog.import_legacy(path, self.key)
        self.assertEqual(len(upgraded.entries()), 4)

    def test_invalid_legacy_and_changed_preserved_source_are_not_silently_adopted(self):
        path, entries = self.legacy()
        with self.assertRaises(RouterFailure):
            TreasuryEvents.import_legacy(path, self.key)
        self.assertFalse(path.with_name(path.name + '.sqlite').exists())
        upgraded = DecisionLog.import_legacy(path, self.key)
        entries[0]['value']['decision'] = {'altered': True}
        write_private(path, entries)
        with self.assertRaises(RouterFailure):
            DecisionLog(path, self.key)
        self.assertEqual(len(upgraded.entries()), 3)

    def test_missing_or_symlinked_journal_is_not_recreated_by_append(self):
        self.log.append({'first': True})
        original = self.log.path
        saved = original.with_name('saved.sqlite')
        original.rename(saved)
        with self.assertRaises(RouterFailure):
            self.log.append({'second': True})
        self.assertFalse(original.exists())
        original.symlink_to(saved)
        with self.assertRaises(RouterFailure):
            self.log.append({'second': True})
        original.unlink(); saved.rename(original)
        self.assertEqual(len(self.log.entries()), 1)

    def test_existing_truncated_store_is_not_reinitialized(self):
        self.log.append({'first': True})
        self.log.path.write_bytes(b'')
        with self.assertRaises(RouterFailure):
            DecisionLog(self.root / 'events.json', self.key)
        self.assertEqual(self.log.path.stat().st_size, 0)

    def test_real_sqlite_page_exhaustion_is_bounded_and_rolls_back(self):
        first = self.log.append({'retained': True})
        # Owner fault injection bypasses the logical API quota to reach the
        # second, physical SQLite limit. No protected-service claim is made.
        with self.log._connection() as db:
            db.execute('CREATE TABLE capacity_probe(payload BLOB)')
            db.execute('BEGIN IMMEDIATE')
            with self.assertRaises(sqlite3.OperationalError) as raised:
                for _ in range(256):
                    db.execute('INSERT INTO capacity_probe VALUES (zeroblob(262144))')
            self.assertEqual(raised.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertLessEqual(self.log.path.stat().st_size, MAX_DATABASE_BYTES)
            if db.in_transaction: db.execute('ROLLBACK')
            db.execute('DROP TABLE capacity_probe')
        self.assertEqual(self.log.entries(), [first])

    def test_process_exit_after_commit_and_kill_before_commit(self):
        first = self.log.append({'first': True})
        data = json.dumps({'path': str(self.root / 'events.json'), 'key': self.key.private_bytes_raw().hex()})
        setup = '''import json,sys,os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.decision_log import DecisionLog
d=json.loads(sys.stdin.readline()); log=DecisionLog(d['path'],Ed25519PrivateKey.from_private_bytes(bytes.fromhex(d['key'])))
'''
        result = subprocess.run([sys.executable, '-c', setup + "log.append({'committed':True}); os._exit(0)"],
                                input=data + '\n', capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        committed = self.log.entries()
        self.assertEqual(len(committed), 2); self.assertEqual(committed[0], first)
        code = setup + '''with log._connection() as db:
 db.execute('BEGIN IMMEDIATE'); db.execute('INSERT INTO journal VALUES (3,?)',(b'partial',))
 print('transaction-open',flush=True); sys.stdin.readline()
'''
        child = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            child.stdin.write(data + '\n'); child.stdin.flush()
            import select
            self.assertTrue(select.select([child.stdout], [], [], 5)[0], 'child did not begin transaction')
            self.assertEqual(child.stdout.readline().strip(), 'transaction-open')
            child.kill(); child.wait(timeout=5)
        finally:
            if child.poll() is None: child.kill(); child.wait(timeout=5)
            child.stdin.close(); child.stdout.close(); child.stderr.close()
        self.assertEqual(self.log.entries(), committed)
        self.assertTrue(self.log.verify(self.key.public_key()))


if __name__ == '__main__':
    unittest.main()
