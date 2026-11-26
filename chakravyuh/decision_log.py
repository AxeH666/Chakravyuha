"""Bounded, transactional owner-side decision evidence; no authorization cache.

Entry envelopes/domains retain the existing signed-chain format. SQLite appends
one entry and its signed tip atomically instead of rewriting the entire JSON
history. Old JSON is never overwritten or implicitly imported.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile

from cryptography.exceptions import InvalidSignature
from chakravyuh.evidence import canonical
from chakravyuh.router import RouterFailure

DOMAIN = b"CHAKRAVYUH-ROUTER-DECISIONS-v1\0"
STATE_DOMAIN = b"CHAKRAVYUH-DECISION-JOURNAL-STATE-v1\0"
MAX_ENTRY_BYTES = 8192
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_DATABASE_BYTES = 32 * 1024 * 1024
MAX_LEGACY_BYTES = 64 * 1024 * 1024
APPLICATION_ID = 0x43484A31
ZERO = '0' * 64


def _private(path, *, directory=False):
    info = path.lstat()
    if (info.st_uid != os.getuid() or info.st_mode & 0o077 or
            (not stat.S_ISDIR(info.st_mode) if directory else not stat.S_ISREG(info.st_mode))):
        raise RouterFailure('private owned journal path required')
    return path


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _decode(raw):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate journal key')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def _validate(entries, key, domain):
    previous, total = ZERO, 0
    for sequence, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or set(entry) != {'value', 'signature'}:
            raise RouterFailure('journal envelope invalid')
        value = entry['value']
        if (not isinstance(value, dict) or set(value) != {'sequence', 'previous', 'decision'} or
                type(value['sequence']) is not int or value['sequence'] != sequence or
                value['previous'] != previous or not isinstance(value['decision'], dict)):
            raise RouterFailure('journal chain invalid')
        raw = canonical(entry)
        total += len(raw)
        if len(raw) > MAX_ENTRY_BYTES or total > MAX_LOG_BYTES:
            raise RouterFailure('journal byte capacity reached')
        key.verify(bytes.fromhex(entry['signature']), domain + canonical(value))
        previous = hashlib.sha256(raw).hexdigest()
    return len(entries), total, previous


class DecisionLog:
    domain = DOMAIN
    journal_mode = "delete"
    check_same_thread = True

    def __init__(self, path, key):
        original = Path(path).absolute()
        self.path = original if original.suffix == '.sqlite' else original.with_name(original.name + '.sqlite')
        self.key = key
        self._binding = {'schema': 'decision-journal-v1', 'domain': self.domain.hex(),
                         'public_key': key.public_key().public_bytes_raw().hex()}
        try:
            _private(self.path.parent, directory=True)
            if self.path != original and original.exists() and not self.path.exists():
                raise RouterFailure('legacy JSON requires explicit verified import')
            created = False
            try:
                descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(descriptor)
                created = True
            with self._connection() as db:
                db.execute('BEGIN IMMEDIATE')
                identity = db.execute('PRAGMA application_id').fetchone()[0]
                tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                if identity == 0 and not tables:
                    if not created:
                        raise RouterFailure('existing journal initialization incomplete')
                    db.execute('CREATE TABLE journal(sequence INTEGER PRIMARY KEY,envelope BLOB NOT NULL)')
                    db.execute('CREATE TABLE tip(id INTEGER PRIMARY KEY CHECK(id=1),envelope BLOB NOT NULL)')
                    db.execute('PRAGMA application_id=' + str(APPLICATION_ID))
                    self._write_tip(db, 0, 0, ZERO, None)
                elif identity != APPLICATION_ID:
                    raise RouterFailure('journal format mismatch')
                tip = self._tip(db)
                db.execute('COMMIT')
            _sync_directory(self.path.parent)
            if tip['legacy_sha256'] is not None:
                if self.path == original or not original.exists():
                    # Explicit SQLite-path reopening does not require locating
                    # the preserved JSON; its digest remains signed in the tip.
                    pass
                elif hashlib.sha256(_private(original).read_bytes()).hexdigest() != tip['legacy_sha256']:
                    raise RouterFailure('legacy source changed after import')
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, InvalidSignature) as error:
            raise RouterFailure('journal initialization unavailable') from error

    def _check_storage(self):
        _private(self.path.parent, directory=True)
        main = _private(self.path).stat()
        used = main.st_size
        if self.journal_mode == 'wal':
            for suffix in ('-wal', '-shm'):
                sidecar = self.path.with_name(self.path.name + suffix)
                if sidecar.exists() or sidecar.is_symlink():
                    used += _private(sidecar).stat().st_size
        if used > MAX_DATABASE_BYTES:
            raise RouterFailure('journal physical capacity exceeded')
        return main.st_dev, main.st_ino

    @contextlib.contextmanager
    def _connection(self):
        self._check_storage()
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, isolation_level=None,
                             timeout=1.0, check_same_thread=self.check_same_thread)
        try:
            if self.journal_mode not in {'delete', 'wal'}:
                raise RouterFailure('journal mode unavailable')
            if db.execute('PRAGMA journal_mode=' + self.journal_mode).fetchone()[0] != self.journal_mode:
                raise RouterFailure('journal mode unavailable')
            db.execute('PRAGMA synchronous=EXTRA')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA temp_store=MEMORY')
            page_size = db.execute('PRAGMA page_size').fetchone()[0]
            pages = MAX_DATABASE_BYTES // page_size
            if db.execute('PRAGMA max_page_count=' + str(pages)).fetchone()[0] != pages:
                raise RouterFailure('journal physical bound unavailable')
            if db.execute('PRAGMA synchronous').fetchone()[0] != 3:
                raise RouterFailure('journal durability mode unavailable')
            yield db
        finally:
            db.close()

    def _write_tip(self, db, sequence, size, digest, legacy):
        value = dict(self._binding, sequence=sequence, bytes=size, tail=digest, legacy_sha256=legacy)
        entry = {'value': value, 'signature': self.key.sign(STATE_DOMAIN + canonical(value)).hex()}
        db.execute('INSERT OR REPLACE INTO tip VALUES (1,?)', (canonical(entry),))

    def _tip(self, db):
        row = db.execute('SELECT envelope FROM tip WHERE id=1').fetchone()
        if row is None:
            raise RouterFailure('journal tip absent')
        entry = _decode(row[0]); value = entry['value']
        self.key.public_key().verify(bytes.fromhex(entry['signature']), STATE_DOMAIN + canonical(value))
        if (set(entry) != {'value', 'signature'} or set(value) != set(self._binding) | {'sequence', 'bytes', 'tail', 'legacy_sha256'} or
                any(value.get(k) != v for k, v in self._binding.items()) or
                type(value['sequence']) is not int or value['sequence'] < 0 or
                type(value['bytes']) is not int or not 0 <= value['bytes'] <= MAX_LOG_BYTES):
            raise RouterFailure('journal tip binding invalid')
        row = db.execute('SELECT sequence,envelope FROM journal ORDER BY sequence DESC LIMIT 1').fetchone()
        if row is None:
            if (value['sequence'], value['bytes'], value['tail']) != (0, 0, ZERO):
                raise RouterFailure('journal tip disagrees with history')
        elif row[0] != value['sequence'] or hashlib.sha256(row[1]).hexdigest() != value['tail']:
            raise RouterFailure('journal tip disagrees with history')
        return value

    def append(self, decision):
        try:
            if not isinstance(decision, dict) or len(canonical(decision)) > MAX_ENTRY_BYTES:
                raise RouterFailure('bounded decision required')
            decision = _decode(canonical(decision))
            with self._connection() as db:
                db.execute('BEGIN IMMEDIATE')
                tip = self._tip(db)
                value = {'sequence': tip['sequence'] + 1, 'previous': tip['tail'], 'decision': decision}
                entry = {'value': value, 'signature': self.key.sign(self.domain + canonical(value)).hex()}
                raw = canonical(entry)
                size = tip['bytes'] + len(raw)
                if len(raw) > MAX_ENTRY_BYTES or size > MAX_LOG_BYTES:
                    raise RouterFailure('journal byte capacity reached')
                db.execute('INSERT INTO journal VALUES (?,?)', (value['sequence'], raw))
                self._write_tip(db, value['sequence'], size, hashlib.sha256(raw).hexdigest(), tip['legacy_sha256'])
                db.execute('COMMIT')
                return entry
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, InvalidSignature) as error:
            raise RouterFailure('journal append unavailable') from error

    def latest(self):
        """Read the signed tip entry without re-reading every historical row.

        Full chain/tamper qualification belongs to entries()/verify(). Broker
        consumers still independently validate this entry's signature and scope.
        """
        try:
            with self._connection() as db:
                db.execute('BEGIN')
                tip = self._tip(db)
                row = db.execute('SELECT envelope FROM journal WHERE sequence=?', (tip['sequence'],)).fetchone()
                if row is None:
                    raise RouterFailure('journal is empty')
                if len(row[0]) > MAX_ENTRY_BYTES:
                    raise RouterFailure('journal entry bound')
                entry = _decode(row[0])
                self.key.public_key().verify(bytes.fromhex(entry['signature']), self.domain + canonical(entry['value']))
                return entry
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, InvalidSignature) as error:
            raise RouterFailure('journal tip entry unavailable') from error

    def entries(self):
        """One verified snapshot, including all retained history; never a grant."""
        try:
            with self._connection() as db:
                db.execute('BEGIN')
                tip = self._tip(db)
                rows = db.execute('SELECT sequence,envelope FROM journal ORDER BY sequence').fetchall()
                entries = []
                total = 0
                for sequence, raw in rows:
                    total += len(raw)
                    if sequence != len(entries) + 1 or total > MAX_LOG_BYTES or len(raw) > MAX_ENTRY_BYTES:
                        raise RouterFailure('journal history bound or order invalid')
                    entry = _decode(raw)
                    if canonical(entry) != raw:
                        raise RouterFailure('journal canonical encoding invalid')
                    entries.append(entry)
                observed = _validate(entries, self.key.public_key(), self.domain)
                if observed != (tip['sequence'], tip['bytes'], tip['tail']):
                    raise RouterFailure('journal snapshot disagrees with signed tip')
                return entries
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, InvalidSignature) as error:
            raise RouterFailure('journal snapshot unavailable') from error

    def verify(self, verify_key):
        try:
            _validate(self.entries(), verify_key, self.domain)
            return verify_key.public_bytes_raw() == self.key.public_key().public_bytes_raw()
        except (RouterFailure, OSError, ValueError, TypeError, InvalidSignature):
            return False

    @classmethod
    def import_legacy(cls, path, key):
        """Explicit offline owner migration. Preserve the original JSON bytes.

        The fully verified database is published without replacing an existing
        destination. Interrupted temporary files do not activate a partial log.
        Stop any old writer before invoking; this is not live dual-write support.
        """
        path = Path(path).absolute(); target = path.with_name(path.name + '.sqlite')
        temporary = None
        try:
            _private(path.parent, directory=True); _private(path)
            if path.stat().st_size > MAX_LEGACY_BYTES:
                raise RouterFailure('legacy input bound')
            raw = path.read_bytes(); entries = _decode(raw)
            if not isinstance(entries, list):
                raise RouterFailure('legacy array required')
            sequence, size, digest = _validate(entries, key.public_key(), cls.domain)
            descriptor, name = tempfile.mkstemp(prefix='.journal-import-', suffix='.sqlite', dir=path.parent)
            os.close(descriptor); temporary = Path(name)
            temporary.unlink()  # cls must exclusively create a new journal.
            log = cls(temporary, key)
            with log._connection() as db:
                db.execute('BEGIN IMMEDIATE')
                db.executemany('INSERT INTO journal VALUES (?,?)', ((entry['value']['sequence'], canonical(entry)) for entry in entries))
                log._write_tip(db, sequence, size, digest, hashlib.sha256(raw).hexdigest())
                db.execute('COMMIT')
            if path.read_bytes() != raw:
                raise RouterFailure('legacy input changed during import')
            os.link(temporary, target, follow_symlinks=False)
            _sync_directory(path.parent)
            return cls(path, key)
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, InvalidSignature) as error:
            raise RouterFailure('legacy import unavailable') from error
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink(); _sync_directory(temporary.parent)
