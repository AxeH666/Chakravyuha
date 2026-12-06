"""Read-only, locally configured collector for the enrolled Docker helper."""

from copy import deepcopy
from hashlib import sha256
from http.client import HTTPException
import ssl
import time

from chakravyuh.adapters import docker, registry
from chakravyuh.evidence import digest, signed
from chakravyuh.feed_health import DOMAIN, LAG_NS


class DockerFeedCollector:
    def __init__(self, *, registration, owner_public, observation_public, component,
                 feed, signer, host, port, context, clock=time.time_ns):
        registration = deepcopy(registration)
        value = registry.verified(registration, owner_public)
        owner = owner_public.public_bytes_raw()
        key = signer.public_key().public_bytes_raw()
        if (feed.identity[:2] != (sha256(owner).hexdigest(), value['system_id'])
                or not registry.identifier(feed.source_id)
                or not any(item['id'] == component for item in value['components'])
                or key != feed.key.public_bytes_raw()
                or len({owner, observation_public.public_bytes_raw(), key}) != 3):
            raise ValueError('collector trust or enrollment binding')
        if (context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname
                or context.minimum_version < ssl.TLSVersion.TLSv1_3):
            raise ValueError('collector requires verified TLS 1.3')
        self._registration = registration
        self._binding = digest(registration)
        self._observation_key, self._component = observation_public, component
        self._feed, self._signer = feed, signer
        self._host, self._port, self._context = host, port, context
        self._clock = clock
        self._source_sequence = 0

    def sample(self, epoch, sequence):
        started = self._clock()
        evidence = None
        state = 'unavailable'
        try:
            status, envelope = docker.request(self._host, self._port, self._context,
                                              'observe', self._component)
            if status == 403:
                state = 'permission_denied'
            if status == 200:
                ended = self._clock()
                value = docker.verify_observation(envelope, self._observation_key, self._registration,
                                                  now_ns=ended, max_age_seconds=5)
                source_sequence = envelope['value']['sequence']
                if (value['component_id'] == self._component and value['identity'] == 'matched'
                        and value['state'] != 'unknown' and value['recorded_ns'] >= started
                        and 0 <= ended - started <= LAG_NS and source_sequence > self._source_sequence):
                    evidence = self._evidence(envelope, value, started)
                    if evidence is not None:
                        self._source_sequence = source_sequence
                        state = 'ready'
        except (OSError, HTTPException, ValueError, RecursionError):
            pass
        owner, system, source = self._feed.identity
        return signed({
            'schema': 'feed-heartbeat-v1', 'owner_id': owner, 'system_id': system,
            'source_id': source, 'epoch': epoch, 'sequence': sequence, 'observed_ns': started,
            'state': state, 'binding_sha256': self._binding, 'evidence_sha256': evidence,
        }, self._signer, domain=DOMAIN)

    def _evidence(self, envelope, value, started):
        return digest(envelope)

    def run(self, journal, epoch, stop):
        """Run one writer per source and expose missed cadence slots as gaps."""
        started = time.monotonic()
        sequence = 1
        while not stop.is_set():
            sequence = max(sequence, int((time.monotonic() - started) // 5) + 1)
            outcome = journal.record(self.sample(epoch, sequence))
            if outcome != 'recorded':
                raise RuntimeError(f'feed collector stopped: {outcome}')
            sequence += 1
            stop.wait(max(0, started + 5 * (sequence - 1) - time.monotonic()))
