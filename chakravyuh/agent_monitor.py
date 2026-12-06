"""Observe an enrolled task-authority workload and its signed journal off-path."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3

from chakravyuh.adapters import registry
from chakravyuh.agent_authority_runtime import DOMAIN as NATIVE_DOMAIN
from chakravyuh.agent_inventory import read_task_configuration
from chakravyuh.decision_log import (
    APPLICATION_ID, MAX_DATABASE_BYTES, MAX_ENTRY_BYTES, MAX_LOG_BYTES,
    STATE_DOMAIN, ZERO, DecisionLog, RouterFailure, _decode, _private,
)
from chakravyuh.evidence import authentic, digest
from chakravyuh.feed_collector import DockerFeedCollector, LAG_NS


MAX_ADVANCE = 64


class AgentSourceEvidence(DecisionLog):
    domain = b'CHAKRAVYUH-AGENT-FEED-SOURCES-v1\0'


def _checkpoint(path, public, deployment, known):
    """Check the signed current head and the previously admitted prefix."""
    _private(path.parent, directory=True)
    if _private(path).stat().st_size > MAX_DATABASE_BYTES:
        raise ValueError('agent journal capacity')
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=0.25)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if db.execute('PRAGMA application_id').fetchone() != (APPLICATION_ID,):
            raise ValueError('agent journal format')
        row = db.execute('SELECT CASE WHEN length(envelope)<=? THEN envelope END FROM tip WHERE id=1',
                         (MAX_ENTRY_BYTES,)).fetchone()
        if not row or not isinstance(row[0], bytes) or not row[0]:
            raise ValueError('agent journal checkpoint unavailable')
        envelope = _decode(row[0])
        tip = authentic(envelope, public, domain=STATE_DOMAIN)
        if (set(tip) != {'schema', 'domain', 'public_key', 'sequence', 'bytes', 'tail', 'legacy_sha256'}
                or tip['schema'] != 'decision-journal-v1' or tip['domain'] != NATIVE_DOMAIN.hex()
                or tip['public_key'] != public.public_bytes_raw().hex() or tip['legacy_sha256'] is not None
                or type(tip['sequence']) is not int or not 0 <= tip['sequence'] < 2**63
                or type(tip['bytes']) is not int or not 0 <= tip['bytes'] <= MAX_LOG_BYTES
                or not registry.identifier(tip['tail'], 64)):
            raise ValueError('agent journal checkpoint binding')
        admitted, reference = known
        advance = tip['sequence'] - admitted
        if not 0 <= advance <= MAX_ADVANCE:
            raise ValueError('agent journal continuity window')
        if admitted:
            prefix = db.execute('SELECT CASE WHEN length(envelope)<=? THEN envelope END FROM journal '
                                'WHERE sequence=?', (MAX_ENTRY_BYTES, admitted)).fetchone()
            if not prefix or not isinstance(prefix[0], bytes) or sha256(prefix[0]).hexdigest() != reference:
                raise ValueError('agent journal lost admitted history')
        rows = db.execute('SELECT sequence, CASE WHEN length(envelope)<=? THEN envelope END FROM journal '
                          'WHERE sequence>? ORDER BY sequence LIMIT ?',
                          (MAX_ENTRY_BYTES, admitted, advance + 1)).fetchall()
        if len(rows) != advance:
            raise ValueError('agent journal history length differs')
        size = 0
        for expected, (sequence, raw) in enumerate(rows, start=admitted + 1):
            if not isinstance(raw, bytes) or not raw or sequence != expected:
                raise ValueError('agent journal history gap')
            value = authentic(_decode(raw), public, domain=NATIVE_DOMAIN)
            if (set(value) != {'sequence', 'previous', 'decision'} or type(value['sequence']) is not int
                    or value['sequence'] != sequence or value['previous'] != reference
                    or not isinstance(value['decision'], dict)
                    or value['decision'].get('deployment') != deployment):
                raise ValueError('agent journal history binding')
            reference = sha256(raw).hexdigest()
            size += len(raw)
        if (reference != tip['tail'] or size > tip['bytes']
                or (admitted == 0 and size != tip['bytes'])):
            raise ValueError('agent journal tip differs')
        return envelope, (tip['sequence'], tip['tail'])


class AgentFeedCollector(DockerFeedCollector):
    """Attests liveness of the enrolled issuer and readability of its sources."""

    def __init__(self, *, task_configuration, task_pin, journal_path, journal_public, source_evidence_path,
                 journal_anchor=(0, ZERO), **options):
        super().__init__(**options)
        owner = options['owner_public']
        component = next(row for row in self._registration['value']['components']
                         if row['id'] == self._component)
        deployment = self._registration['value']['scope']['deployment_id']
        mounts = component['binding'].get('mounts', [])
        source_keys = frozenset(key.public_bytes_raw() for key in
            (owner, options['observation_public'], journal_public, self._feed.key))
        if (component['kind'] != 'workload' or component['binding'].get('service') != 'authorizer'
                or ['bind', '', '/run/agent-policy', False] not in mounts
                or ['bind', '', '/run/agent-journal', True] not in mounts
                or self._feed.system_id != deployment
                or not registry.identifier(task_pin, 64) or len(source_keys) != 4):
            raise ValueError('agent monitor requires distinct enrolled issuer sources')
        sequence, reference = journal_anchor
        if (type(sequence) is not int or not 0 <= sequence < 2**63 or not registry.identifier(reference, 64)
                or (sequence == 0) != (reference == ZERO)):
            raise ValueError('invalid independently verified agent journal anchor')
        self._source_keys = frozenset(value.hex() for value in source_keys)
        self._binding, self._owner, self._deployment = task_pin, owner, deployment
        self._task_configuration = Path(task_configuration).absolute()
        self._journal_path, self._journal_public = Path(journal_path).absolute(), journal_public
        evidence_path = Path(source_evidence_path).absolute()
        if evidence_path.suffix != '.sqlite' or evidence_path.resolve() == self._journal_path.resolve():
            raise ValueError('agent source evidence requires a separate local journal')
        self._known = sequence, reference
        self.source_evidence = AgentSourceEvidence(evidence_path, self._signer)

    def _evidence(self, envelope, value, started):
        if value['state'] != 'running':
            return None
        try:
            configuration = read_task_configuration(self._task_configuration, self._owner,
                                                    self._deployment, self._binding)
            if self._source_keys.intersection(configuration['agents'].values()):
                return None
            tip, known = _checkpoint(self._journal_path, self._journal_public, self._deployment, self._known)
            evidence = {'issuer_observation': digest(envelope), 'task_configuration': self._binding,
                        'native_checkpoint': tip}
            if not 0 <= self._clock() - started <= LAG_NS:
                return None
            self.source_evidence.append(evidence)
        except (OSError, ValueError, RouterFailure, sqlite3.Error):
            return None
        if not 0 <= self._clock() - started <= LAG_NS:
            return None
        self._known = known
        return digest(evidence)
