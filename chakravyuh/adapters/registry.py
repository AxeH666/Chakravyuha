"""Owner-signed system registrations and revisioned native ownership.

Enrollment is a local owner operation. HTTP observers have no registry writer.
Historical revisions remain available after retirement or replacement.
"""

from contextlib import closing, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature

from chakravyuh.decision_log import _private, _sync_directory
from chakravyuh.evidence import canonical, digest

DOMAIN = b'CHAKRAVYUH-ADAPTER-REGISTRATION-v1\0'
SCHEMA = 'adapter-system-v1'
KINDS = {'workload', 'network', 'storage'}
DOCKER_ENGINE_PROFILES = (('28.4.0', '1.51'), ('29.9.3', '1.56'))


class RegistrationDenied(ValueError):
    pass


def identifier(value, length=32):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{' + str(length) + '}', value)


def name(value):
    return isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}', value)


def validate(value):
    fields = {'schema', 'technology', 'system_id', 'adapter_id', 'revision', 'engine',
              'scope', 'components', 'relationships'}
    if (not isinstance(value, dict) or set(value) != fields or len(canonical(value)) > 32768
            or value['schema'] != SCHEMA or value['technology'] != 'docker'
            or not identifier(value['system_id']) or not identifier(value['adapter_id'])
            or type(value['revision']) is not int or not 1 <= value['revision'] < 2**31):
        raise RegistrationDenied('registration schema')
    engine, scope = value['engine'], value['scope']
    if (not isinstance(engine, dict) or set(engine) != {'id', 'version', 'api'}
            or not name(engine['id']) or (engine['version'], engine['api']) not in DOCKER_ENGINE_PROFILES
            or not isinstance(scope, dict) or set(scope) != {'owner', 'deployment_id', 'project'}
            or not name(scope['owner']) or not name(scope['project'])
            or not identifier(scope['deployment_id'])):
        raise RegistrationDenied('unsupported engine or scope')
    components = value['components']
    if not isinstance(components, list) or not 1 <= len(components) <= 64:
        raise RegistrationDenied('component bounds')
    aliases, native = set(), set()
    for component in components:
        if (not isinstance(component, dict)
                or set(component) != {'id', 'kind', 'native_id', 'binding', 'binding_sha256'}
                or not name(component['id']) or component['kind'] not in KINDS
                or not name(component['native_id']) or not isinstance(component['binding'], dict)
                or not identifier(component['binding_sha256'], 64)
                or digest(component['binding']) != component['binding_sha256']):
            raise RegistrationDenied('component schema')
        identity = component['kind'], component['native_id']
        if component['id'] in aliases or identity in native:
            raise RegistrationDenied('duplicate component')
        aliases.add(component['id']); native.add(identity)
    relationships = value['relationships']
    if not isinstance(relationships, list) or len(relationships) > 256:
        raise RegistrationDenied('relationship bounds')
    for row in relationships:
        if (not isinstance(row, dict) or set(row) != {'subject', 'relation', 'object', 'provenance'}
                or row['subject'] not in aliases or row['object'] not in aliases
                or row['relation'] not in {'depends_on', 'attached_to'}
                or row['provenance'] != 'configured'):
            raise RegistrationDenied('relationship schema')
    return value


def signed(value, key):
    validate(value)
    return {'value': value, 'signature': key.sign(DOMAIN + canonical(value)).hex()}


def verified(envelope, public):
    try:
        if not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}:
            raise RegistrationDenied('registration envelope')
        public.verify(bytes.fromhex(envelope['signature']), DOMAIN + canonical(envelope['value']))
        return validate(envelope['value'])
    except (InvalidSignature, TypeError, KeyError, ValueError, RecursionError) as error:
        raise RegistrationDenied('registration unverified') from error


REGISTRY_SQL = '''
                CREATE TABLE IF NOT EXISTS revisions(system TEXT, revision INTEGER, envelope TEXT,
                    PRIMARY KEY(system,revision));
                CREATE TABLE IF NOT EXISTS active(system TEXT PRIMARY KEY, revision INTEGER);
                CREATE TABLE IF NOT EXISTS natives(engine TEXT, kind TEXT, native TEXT, system TEXT,
                    PRIMARY KEY(engine,kind,native));
                CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY CHECK(id=1), public TEXT);
            '''


def verify_database(db, owner_public):
    """Check an existing owner registry against the schema produced by this release."""
    query = 'SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name'
    template = sqlite3.connect(':memory:')
    try:
        template.executescript(REGISTRY_SQL)
        expected = template.execute(query).fetchall()
    finally:
        template.close()
    if (db.execute(query).fetchmany(len(expected) + 1) != expected
            or db.execute('SELECT id, public FROM owner').fetchmany(2) != [(1, owner_public.public_bytes_raw().hex())]):
        raise RegistrationDenied('existing destination differs from the owner registry')


def retired_predecessor(db, owner, system, expected_pin):
    """Return the exact last signed revision only after retirement released its native claims."""
    row = db.execute('SELECT revision,envelope FROM revisions WHERE system=? ORDER BY revision DESC LIMIT 1',
                     (system,)).fetchone()
    if not row or not identifier(expected_pin, 64):
        raise RegistrationDenied('reviewed retired predecessor required')
    envelope = json.loads(row[1])
    value = verified(envelope, owner)
    if (digest(envelope) != expected_pin or value['system_id'] != system or value['revision'] != row[0]
            or db.execute('SELECT 1 FROM active WHERE system=?', (system,)).fetchone()
            or db.execute('SELECT 1 FROM natives WHERE system=? LIMIT 1', (system,)).fetchone()):
        raise RegistrationDenied('registration differs from the retired predecessor')
    return value


class Registry:
    verify = staticmethod(verified)

    @staticmethod
    def native_keys(value):
        return [(value['engine']['id'], row['kind'], row['native_id']) for row in value['components']]

    def __init__(self, path, owner_public, *, strict_schema=False):
        self.strict_schema = strict_schema
        self.path, self.owner_public = Path(path).absolute(), owner_public
        _private(self.path.parent, directory=True)
        lock = self.path.parent/'lifecycle.lock'
        descriptor = os.open(lock, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        _private(lock)
        if strict_schema:
            self._open_strict_registry()
            return
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        with self.connect() as db:
            db.executescript(REGISTRY_SQL)
            public = owner_public.public_bytes_raw().hex()
            db.execute('INSERT OR IGNORE INTO owner VALUES(1,?)', (public,))
            if db.execute('SELECT public FROM owner WHERE id=1').fetchone()[0] != public:
                raise RegistrationDenied('owner key differs')

    def _open_strict_registry(self):
        with lifecycle(self.path):
            try:
                _private(self.path)
            except FileNotFoundError:
                # Publish a complete owner-bound database without replacing any concurrent destination.
                with TemporaryDirectory(dir=self.path.parent, prefix='.registry-') as staging:
                    staged = Path(staging)/'registry.sqlite'
                    staged.touch(mode=0o600, exist_ok=False)
                    with closing(sqlite3.connect(staged)) as db, db:
                        db.execute('PRAGMA synchronous=FULL')
                        db.executescript(REGISTRY_SQL)
                        db.execute('INSERT INTO owner VALUES(1,?)', (self.owner_public.public_bytes_raw().hex(),))
                    os.link(staged, self.path, follow_symlinks=False)
                    _sync_directory(self.path.parent)
            with self.connect() as db:
                verify_database(db, self.owner_public)

    @contextmanager
    def connect(self):
        _private(self.path)
        if self.path.stat().st_size > 32 * 1024 * 1024:
            raise RegistrationDenied('registry capacity')
        db = sqlite3.connect(self.path, timeout=2, isolation_level=None)
        try:
            if self.strict_schema:
                db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA synchronous=FULL')
            yield db
        finally:
            db.close()

    def enroll(self, envelope, *, retired_pin=None):
        return self._enroll(envelope, None, retired_pin=retired_pin)

    def _enroll(self, envelope, before_commit, *, retired_pin=None):
        value = self.verify(envelope, self.owner_public)
        system, revision = value['system_id'], value['revision']
        with lifecycle(self.path), self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                if self.strict_schema:
                    verify_database(db, self.owner_public)
                if retired_pin is not None:
                    retired_predecessor(db, self.owner_public, system, retired_pin)
                previous = db.execute('SELECT revision,envelope FROM revisions WHERE system=? '
                                      'ORDER BY revision DESC LIMIT 1', (system,)).fetchone()
                if revision != (previous[0] if previous else 0) + 1:
                    raise RegistrationDenied('revision must advance once')
                if previous:
                    self.verify(json.loads(previous[1]), self.owner_public)
                native_keys = self.native_keys(value)
                for native_key in native_keys:
                    holder = db.execute('SELECT system FROM natives WHERE engine=? AND kind=? AND native=?',
                                        native_key).fetchone()
                    if holder and holder[0] != system:
                        raise RegistrationDenied('native ownership conflict')
                db.execute('INSERT INTO revisions VALUES (?,?,?)', (system, revision, canonical(envelope).decode()))
                db.execute('DELETE FROM natives WHERE system=?', (system,))
                db.executemany('INSERT INTO natives VALUES (?,?,?,?)',
                    [(*native_key, system) for native_key in native_keys])
                db.execute('INSERT OR REPLACE INTO active VALUES (?,?)', (system, revision))
                if before_commit is not None:
                    before_commit()
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise
        return digest(envelope)

    def current(self, system):
        return read_current(self.path, self.owner_public, system, verify=self.verify)

    def retire(self, system, expected_revision):
        with lifecycle(self.path), self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                _active(db, self.owner_public, system, self.verify)
                release_claims(db, system, expected_revision)
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise


def release_claims(db, system, expected_revision):
    """Release this revision inside the caller's verified write transaction."""
    changed = db.execute('DELETE FROM active WHERE system=? AND revision=?', (system, expected_revision)).rowcount
    if changed != 1:
        raise RegistrationDenied('registration moved')
    db.execute('DELETE FROM natives WHERE system=?', (system,))


def _active(db, owner_public, system, verify):
    row = db.execute('SELECT revision,envelope FROM revisions JOIN active USING(system,revision) WHERE system=?',
                     (system,)).fetchone()
    if row is None:
        raise RegistrationDenied('system inactive')
    envelope = json.loads(row[1])
    value = verify(envelope, owner_public)
    if value['system_id'] != system or value['revision'] != row[0]:
        raise RegistrationDenied('registration index differs from signed record')
    return envelope


def read_current(path, owner_public, system, *, verify=verified, timeout=2):
    """Read-only helper view. Retirement/revision changes are checked each call."""
    path = Path(path).absolute()
    _private(path)
    if path.stat().st_size > 32 * 1024 * 1024:
        raise RegistrationDenied('registry capacity')
    if not identifier(system):
        raise RegistrationDenied('system identity')
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=timeout)
    try:
        return _active(db, owner_public, system, verify)
    finally:
        db.close()


@contextmanager
def lifecycle(path):
    """Cooperating deployer/helper lock; it cannot fence a hostile daemon owner."""
    lock = Path(path).parent/'lifecycle.lock'
    _private(lock)
    descriptor = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RegistrationDenied('owner lifecycle operation in progress') from error
        yield
    finally:
        os.close(descriptor)
