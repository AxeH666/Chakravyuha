"""Signed Android lab evidence through the existing ChakraView OperatorAPI."""

from contextlib import closing
from fcntl import LOCK_EX, flock
import os
from pathlib import Path
import sqlite3
import stat
from threading import RLock
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.adapters.workload import check, distinct_keys
from chakravyuh.dashboard import DashboardView
from chakravyuh.decision_log import DecisionLog, STATE_DOMAIN, _decode, _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.incident_report import ReportDenied, Source, build, verify
from chakravyuh.response_broker import identifier


REGISTRATION = b'CHAKRAVYUH-ANDROID-REPORT-REGISTRATION-v1\0'
REG_FIELDS = {'schema', 'system_id', 'incident_id', 'revision', 'binding_sha256', 'mode', 'sources',
              'report_public'}
EVENT_FIELDS = {'binding_sha256', 'incident_id', 'kind', 'outcome', 'correlation', 'recorded_ns', 'signed_ns',
                'source_sha256'}
SOURCE_ROLES = {
    'android_backend': {'admission': {'admitted', 'refused', 'retired'},
                        'upload': {'allowed', 'refused'},
                        'photo': {'queued', 'denied', 'revoked', 'captured'},
                        'guest_permission': {'granted', 'revoked'}},
    'android_observer': {'camera': {'activated', 'idle'}},
    'android_broker': {'package': {'pending', 'suspended', 'restored'}},
}
MODES = {'LIVE_DEVICE', 'OFF_DEVICE_FIXTURE'}
MAX_RECORDS = 128
FRESH_NS = 15_000_000_000


def log_domain(role):
    return ('CHAKRAVYUH-ANDROID-REPORT-v1:' + role).encode('ascii') + b'\0'


def registration(envelope, owner):
    value = check(envelope, owner, REGISTRATION, REG_FIELDS)
    if (value['schema'] != 'android-report-v1' or not identifier(value['system_id'])
            or not identifier(value['incident_id']) or not identifier(value['binding_sha256'], 64)
            or type(value['revision']) is not int or value['revision'] < 1
            or value['mode'] not in MODES or not isinstance(value['sources'], dict)
            or set(value['sources']) != set(SOURCE_ROLES)
            or not all(identifier(key, 64) for key in (*value['sources'].values(), value['report_public']))):
        raise ReportDenied('invalid Android report registration')
    public = [*value['sources'].values(), value['report_public']]
    distinct_keys([owner, *(Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)) for key in public)])
    return value


def event_matches(event, value, role):
    if not isinstance(event, dict) or set(event) != EVENT_FIELDS:
        return False
    kinds = SOURCE_ROLES[role]
    kind, outcome = event['kind'], event['outcome']
    return (event['incident_id'] == value['incident_id'] and event['binding_sha256'] == value['binding_sha256']
            and isinstance(kind, str) and kind in kinds and isinstance(outcome, str) and outcome in kinds[kind]
            and (identifier(event['correlation']) or identifier(event['correlation'], 64))
            and identifier(event['source_sha256'], 64)
            and type(event['recorded_ns']) is int and type(event['signed_ns']) is int
            and 0 < event['recorded_ns'] <= event['signed_ns'] < 2**63)


def check_chronology(entries):
    if len(entries) > MAX_RECORDS:
        raise ReportDenied('Android evidence capacity reached')
    times = [row['value']['decision']['signed_ns'] for row in entries]
    if times != sorted(times):
        raise ReportDenied('Android source signature times went backwards')


def report_sources(registration_value):
    sources = {}
    for role, public in registration_value['sources'].items():
        def validate(value, source_role=role):
            return (isinstance(value, dict) and set(value) == {'sequence', 'previous', 'decision'}
                    and event_matches(value['decision'], registration_value, source_role))
        sources[role] = Source(Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)), log_domain(role),
                               'request' if role == 'android_backend' else 'runtime', validate)
    return sources


def verify_android_download(document, owner, envelope, pins):
    value = registration(envelope, owner)
    if document['value']['incident_id'] != value['incident_id']:
        raise ReportDenied('wrong Android incident')
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(value['report_public']))
    sources = report_sources(value)
    if set(pins) != set(sources):
        raise ReportDenied('missing Android report role')
    result = verify(document, key, sources, pins)
    for source in document['value']['artifacts'].values():
        check_chronology(source['entries'])
    return dict(result, mode=value['mode'])


class AndroidLog(DecisionLog):
    def __init__(self, directory, role, key, value):
        if key.public_key().public_bytes_raw().hex() != value['sources'][role]:
            raise ReportDenied('Android evidence role key differs')
        self.domain = log_domain(role)
        self.role, self.registration = role, value
        super().__init__(Path(directory) / (role + '.sqlite'), key)

    def record(self, kind, outcome, correlation, source_sha256, *, observed_ns=None):
        _private(self.path.parent, directory=True)
        lock_path = self.path.with_suffix('.append.lock')
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            attributes = os.fstat(descriptor)
            if not stat.S_ISREG(attributes.st_mode) or attributes.st_uid != os.getuid() or attributes.st_mode & 0o077:
                raise ReportDenied('private Android source lock required')
            flock(descriptor, LOCK_EX)
            now = time.time_ns()
            event = {'binding_sha256': self.registration['binding_sha256'], 'incident_id': self.registration['incident_id'],
                     'kind': kind, 'outcome': outcome, 'correlation': correlation, 'source_sha256': source_sha256,
                     'signed_ns': now, 'recorded_ns': now if observed_ns is None else observed_ns}
            if not event_matches(event, self.registration, self.role):
                raise ReportDenied('invalid Android evidence')
            entries = self.entries()
            if len(entries) >= MAX_RECORDS:
                raise ReportDenied('Android evidence capacity reached')
            if entries and entries[-1]['value']['decision']['signed_ns'] > event['signed_ns']:
                raise ReportDenied('Android source time went backwards')
            return self.append(event)
        finally:
            os.close(descriptor)


class AndroidReport:
    def __init__(self, directory, registration_envelope, owner, key, *, now_ns=time.time_ns):
        self.directory = Path(directory).absolute()
        self.envelope, self.owner, self.key = registration_envelope, owner, key
        self.value = registration(registration_envelope, owner)
        if self.value['report_public'] != key.public_key().public_bytes_raw().hex():
            raise ReportDenied('Android report signing identity differs')
        self.id, self.now_ns = self.value['incident_id'], now_ns
        self.system_owner = owner.public_bytes_raw().hex()
        self.registration_revisions = {self.value['revision']: digest(registration_envelope)}
        self.system_label = 'Android test camera'
        self.scope_ids = {'android-source:' + key for key in self.value['sources'].values()}
        self.sources = report_sources(self.value)
        self.lock, self.latest_tails = RLock(), {}
        initial = self()['value']['artifacts']
        self.system_id = (self.value['system_id'] if any(
            entry['value']['decision']['kind'] == 'admission'
            and entry['value']['decision']['outcome'] == 'admitted'
            for entry in initial['android_backend']['entries']
        ) else None)

    def _snapshot(self):
        snapshots = {}
        with self.lock:
            for role, source in self.sources.items():
                db_path = _private(self.directory / (role + '.sqlite')).as_uri() + '?mode=ro'
                with closing(sqlite3.connect(db_path, uri=True)) as db:
                    db.execute('BEGIN')
                    tip = _decode(db.execute('SELECT envelope FROM tip WHERE id=1').fetchone()[0])
                    meta = check(tip, source.key, STATE_DOMAIN,
                                 {'schema', 'domain', 'public_key', 'sequence', 'bytes', 'tail', 'legacy_sha256'})
                    if (meta['schema'] != 'decision-journal-v1' or meta['domain'] != source.domain.hex()
                            or meta['public_key'] != self.value['sources'][role] or meta['legacy_sha256'] is not None
                            or type(meta['sequence']) is not int or not 0 <= meta['sequence'] <= MAX_RECORDS):
                        raise ReportDenied('Android signed source checkpoint differs')
                    rows = db.execute('SELECT envelope FROM journal ORDER BY sequence LIMIT ?', (MAX_RECORDS + 1,))
                    entries = [_decode(row[0]) for row in rows]
                if len(entries) != meta['sequence'] or sum(len(canonical(row)) for row in entries) != meta['bytes']:
                    raise ReportDenied('Android source truncated or over capacity')
                check_chronology(entries)
                old = self.latest_tails.get(role, {'count': 0})
                if old['count'] and (len(entries) < old['count'] or digest(entries[old['count'] - 1]) != old['head']):
                    raise ReportDenied('Android observed source history rolled back')
                snapshots[role] = {'entries': entries, 'tail': {'count': meta['sequence'], 'head': meta['tail']}}
            return snapshots

    def __call__(self):
        with self.lock:
            snapshots = self._snapshot()
            document = build(self.id, snapshots, self.sources, self.key)
            self.latest_tails = {role: item['tail'] for role, item in snapshots.items()}
            return document

    def verify_download(self, document, pinned_tails):
        return verify_android_download(document, self.owner, self.envelope, pinned_tails)

    def view(self):
        document = self()
        snapshot = lambda: document
        snapshot.id, snapshot.sources = self.id, self.sources
        view = DashboardView(snapshot)()
        view['timeline'].sort(key=lambda row: row['recorded_ns'])
        observed = max((row['recorded_ns'] for row in view['timeline']), default=None)
        fresh = observed is not None and 0 <= self.now_ns() - observed <= FRESH_NS
        fixture = self.value['mode'] == 'OFF_DEVICE_FIXTURE'
        view.update(mode=self.value['mode'], observed_at_ns=observed,
                    freshness={'status': 'unknown' if fixture or observed is None
                               else 'pending' if self.system_id is None else 'fresh' if fresh else 'stale',
                               'event_ns': observed, 'stale_after_ns': FRESH_NS})
        if self.system_id is None:
            return view
        scope = {'system_id': self.system_id, 'registration_sha256': digest(self.envelope),
                 'project': self.system_label, 'revision': self.value['revision'], 'relationships': []}
        history = [
            dict(entry['value']['decision'], source=role, evidence_id=digest(entry))
            for role, stream in document['value']['artifacts'].items()
            for entry in stream['entries']
        ]
        proofs = [] if fixture else self._outcomes(history)
        view['adapter'] = {
            'technology': 'android', 'registration': scope, 'components': [], 'verified_outcomes': proofs[-35:],
            'scope': 'One owned handset and its test work-profile camera',
            'observation': 'Whole-phone malware posture unassessed. Signed records cover the exact test operation.',
            'current_state': 'unknown', 'stale_after_seconds': FRESH_NS // 10**9,
        }
        return view

    @staticmethod
    def _outcomes(rows):
        backend = {}
        observed = {}
        package_results = {}
        effects = {}
        for row in rows:
            if row['source'] == 'android_backend' and row['kind'] == 'photo':
                backend.setdefault(row['correlation'], []).append(row)
            if row['source'] == 'android_broker' and row['kind'] == 'package':
                label = {'suspended': 'APP_SUSPENSION_VERIFIED', 'restored': 'APP_RECOVERY_VERIFIED'}.get(row['outcome'])
                if label:
                    package_results.setdefault(row['correlation'], {})[label] = row
            if row['source'] == 'android_observer' and row['kind'] == 'camera':
                observed.setdefault(row['correlation'], []).append(row)
        for request, results in package_results.items():
            if len(results) == 1:
                label, row = next(iter(results.items()))
                effects[request] = dict(row, outcome=label, request_id=request)
        for request, readings in observed.items():
            if len({row['outcome'] for row in readings}) != 1:
                continue
            observer = readings[-1]
            decisions = backend.get(request, ())
            states = {event['outcome'] for event in decisions} - {'queued'}
            if len(states) != 1:
                continue
            for event in decisions:
                if abs(event['recorded_ns'] - observer['recorded_ns']) > 30 * 10**9:
                    continue
                key = event['outcome'], observer['outcome']
                label = {('captured', 'activated'): 'AUTHORIZED_TEST_PHOTO_VERIFIED',
                         ('denied', 'idle'): 'UNAUTHORIZED_REMOTE_PHOTO_BLOCKED',
                         ('revoked', 'idle'): 'REVOKED_REMOTE_PHOTO_BLOCKED'}.get(key)
                if label:
                    effects[request] = dict(observer, outcome=label, request_id=request)
                    break
        return sorted(effects.values(), key=lambda row: row['recorded_ns'])
