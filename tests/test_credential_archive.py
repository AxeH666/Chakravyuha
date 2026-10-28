"""R2 archive control-flow tests. Native DB/trigger proof is separate."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from chakravyuh.credential_archive import (Archive, ArchiveFull, ArchiveInvalid, DOMAIN,
    MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ROWS, SCHEMA, ZERO, item, verify_items)
from chakravyuh.credential_inventory import CredentialManager, Inventory
from chakravyuh.evidence import canonical
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.evidence import canonical
from chakravyuh.runtime import RuntimeFailure


def row(identifier, closed=True, name='customer_a'):
    return dict(id=identifier, family='f' * 32, epoch=1, resource=name, action='decrypt',
                parent='parent-accessor', accessor=None,
                phase='closed' if closed else 'active',
                created_at='2026-10-28T10:00:00+00:00',
                closed_at='2026-10-28T10:00:01+00:00' if closed else None)


class FakeResult:
    def __init__(self, rows=None, rowcount=1):
        self.rows, self.rowcount = rows or [], rowcount
    def fetchone(self):
        return self.rows[0] if self.rows else None
    def fetchall(self):
        return list(self.rows)


class FakeDB:
    def __init__(self, state):
        self.state = state
    def execute(self, query, params=()):
        q = ' '.join(query.split())
        if 'FROM sessions.crypto_archive_state' in q:
            return FakeResult([dict(self.state['state'])])
        if 'FROM sessions.crypto_archive ORDER BY sequence' in q:
            return FakeResult([dict(r) for r in self.state['archive']])
        if 'SELECT record,digest FROM sessions.crypto_archive WHERE id=%s' in q:
            for a in self.state['archive']:
                if a['id'] == params[0]:
                    return FakeResult([{'record': a['record'], 'digest': a['digest']}])
            return FakeResult([])
        if 'JOIN sessions.crypto_archive a ON a.id=h.id' in q:
            archived_ids = {a['record']['id'] for a in self.state['archive']}
            live = [r for r in self.state['hot']
                    if r['id'] in archived_ids and r['phase'] == 'closed']
            return FakeResult([{'id': r['id']} for r in live[:params[0]]])
        if 'FROM sessions.crypto_handles h' in q:
            limit = params[0]
            live = [r for r in self.state['hot']
                    if r['phase'] == 'closed' and r['closed_at'] and
                    r['id'] not in {a['record']['id'] for a in self.state['archive']}]
            return FakeResult([{'record': r, 'id': r['id']} for r in live[:limit]])
        if 'INSERT INTO sessions.crypto_archive' in q:
            sequence, identifier, record, digest, previous = params
            value = json.loads(record)
            assert identifier == value['id']
            self.state['archive'].append(dict(sequence=sequence, id=identifier, record=value,
                                             digest=digest, previous=previous))
            return FakeResult(rowcount=1)
        if 'UPDATE sessions.crypto_archive_state' in q:
            sequence, head, rows, size = params
            self.state['state'].update(sequence=sequence, head=head, rows=rows, bytes=size)
            return FakeResult(rowcount=1)
        if 'DELETE FROM sessions.crypto_handles' in q:
            ids = set(params[0])
            before = len(self.state['hot'])
            self.state['hot'] = [r for r in self.state['hot'] if r['id'] not in ids]
            return FakeResult(rowcount=before - len(self.state['hot']))
        raise AssertionError('unexpected query: ' + q[:80])
    def __enter__(self): return self
    def __exit__(self, *args): return False


class FakeRegistry:
    def __init__(self, state):
        self.state = state
    def connect(self):
        return FakeDB(self.state)


def new_archive(directory, hot, *, rows=MAX_ARCHIVE_ROWS, limit=MAX_ARCHIVE_BYTES):
    state = dict(state=dict(sequence=0, head=ZERO, rows=0, bytes=0), archive=[], hot=list(hot))
    return Archive(FakeRegistry(state), directory, rows=rows, limit=limit), state


class ChainTests(unittest.TestCase):
    def test_item_and_chain_are_deterministic(self):
        first = item(1, ZERO, row('a' * 32))
        second = item(2, first['head'], row('b' * 32))
        verified = verify_items([first, second])
        self.assertEqual(verified['rows'], 2)
        self.assertEqual(verified['sequence'], 2)
        self.assertEqual(verified['head'], second['head'])
        self.assertEqual(verified['bytes'], len(canonical(row('a' * 32))) + len(canonical(row('b' * 32))))

    def test_chain_rejects_duplicate_reorder_corrupt_and_missing(self):
        first = item(1, ZERO, row('a' * 32))
        second = item(2, first['head'], row('b' * 32))
        cases = {
            'duplicate': [first, first],
            'reordered': [second, first],
            'corrupt': [first, dict(second, digest='0' * 64)],
            'missing': [second],
            'foreign id': [dict(first, id='c' * 32)],
        }
        for name, rows in cases.items():
            with self.subTest(name=name), self.assertRaises(ArchiveInvalid):
                verify_items(rows)


class ArchiveTests(unittest.TestCase):
    def test_reclaim_only_closed_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32), row('b' * 32, closed=False)])
            self.assertEqual(len(archive.reclaim()), 1)
            self.assertEqual(len(state['archive']), 1)
            self.assertEqual([r['id'] for r in state['hot']], ['b' * 32])
            self.assertEqual(len(archive.reclaim()), 0)
            self.assertEqual(archive.verify()['rows'], 1)
            self.assertEqual(archive.lookup('a' * 32)['id'], 'a' * 32)
            self.assertIsNone(archive.lookup('c' * 32))

    def test_reclaim_returns_exact_archived_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32), row('b' * 32)])
            self.assertEqual(archive.reclaim(), ['a' * 32, 'b' * 32])

    def test_manager_drops_archived_cache_entries(self):
        manager = object.__new__(CredentialManager)
        manager.entries = {'a' * 32: {'key': 'k'}, 'b' * 32: {'key': 'k2'}}
        manager.current = {'k': 'a' * 32, 'k2': 'b' * 32}
        manager._drop_archived(['a' * 32, 'c' * 32])
        self.assertNotIn('a' * 32, manager.entries)
        self.assertNotIn('k', manager.current)
        self.assertIn('b' * 32, manager.entries)

    def test_retire_treats_an_exact_archived_closed_row_as_closed(self):
        record = row('a' * 32)
        digest = hashlib.sha256(canonical(record)).hexdigest()
        class Result:
            def __init__(self, value=None, n=0): self.value, self.rowcount = value, n
            def fetchone(self): return self.value
        class DB:
            def execute(self, query, params=()):
                if 'UPDATE sessions.crypto_handles' in query: return Result(None, 0)
                if 'SELECT * FROM sessions.crypto_handles' in query: return Result(None)
                if 'FROM sessions.crypto_archive' in query: return Result(dict(record=record, digest=digest))
                raise AssertionError(query[:60])
            def __enter__(self): return self
            def __exit__(self, *a): return False
        class Registry:
            def connect(self): return DB()
        inventory = object.__new__(Inventory)
        inventory.registry, inventory.issuers = Registry(), object()
        inventory.retire({'id': 'a' * 32})
        # A digest mismatch is not closure evidence.
        digest = '0' * 64
        with self.assertRaises(RuntimeFailure):
            inventory.retire({'id': 'a' * 32})

    def test_orphaned_archived_hot_row_is_retried_without_new_chain_row(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)])
            self.assertEqual(len(archive.reclaim()), 1)
            # Simulate a crash after the archive commit but before the delete:
            # the archive and the exact hot row coexist.
            state['hot'].append(row('a' * 32))
            self.assertEqual(len(archive.reclaim()), 1)
            self.assertEqual(len(state['archive']), 1)
            self.assertEqual(state['hot'], [])
            self.assertEqual(archive.verify()['rows'], 1)

    def test_capacity_refuses_without_deleting(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32), row('b' * 32)], rows=1)
            # The first batch would exceed the finite row cap: refuse everything.
            with self.assertRaises(ArchiveFull):
                archive.reclaim()
            self.assertEqual(len(state['archive']), 0)
            self.assertEqual(len(state['hot']), 2)

    def test_byte_capacity_refuses_without_deleting(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)], limit=1)
            with self.assertRaises(ArchiveFull):
                archive.reclaim()
            self.assertEqual(state['archive'], [])
            self.assertEqual(len(state['hot']), 1)

    def test_verify_advances_a_head_behind_the_database(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)])
            archive.reclaim()
            self.assertEqual(archive.verify()['rows'], 1)
            # Simulate an interrupted head write: the database is ahead.
            head = json.loads(archive.head_path.read_bytes())
            head['value'].update(sequence=0, head=ZERO, rows=0, bytes=0)
            body = dict(head['value'], schema=SCHEMA)
            head = {'value': body, 'signature': archive.key.sign(DOMAIN + canonical(body)).hex()}
            archive.head_path.write_bytes(canonical(head) + b'\n')
            self.assertEqual(archive.verify()['rows'], 1)
            self.assertEqual(json.loads(archive.head_path.read_bytes())['value']['rows'], 1)

    def test_head_ahead_of_database_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)])
            archive.reclaim()
            head = json.loads(archive.head_path.read_bytes())
            body = dict(head['value'], sequence=2, rows=2)
            archive.head_path.write_bytes(canonical({'value': body,
                'signature': archive.key.sign(DOMAIN + canonical(body)).hex()}) + b'\n')
            with self.assertRaises(ArchiveInvalid):
                archive.verify()

    def test_missing_key_for_nonempty_archive_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)])
            archive.reclaim()
            archive.key_path.unlink()
            with self.assertRaises(ArchiveInvalid):
                Archive(FakeRegistry(state), directory)

    def test_corrupt_head_signature_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)])
            archive.reclaim()
            envelope = json.loads(archive.head_path.read_bytes())
            envelope['value']['rows'] = 99
            archive.head_path.write_bytes(canonical(envelope) + b'\n')
            with self.assertRaises(ArchiveInvalid):
                archive.verify()

    def test_tampered_archived_record_is_rejected_by_lookup(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, state = new_archive(directory, [row('a' * 32)])
            archive.reclaim()
            state['archive'][0]['record'] = dict(state['archive'][0]['record'], family='e' * 32)
            with self.assertRaises(ArchiveInvalid):
                archive.lookup('a' * 32)


if __name__ == '__main__':
    unittest.main()
