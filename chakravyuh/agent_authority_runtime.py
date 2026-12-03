"""Optional task checks inside the existing session-fenced API executor."""
import json
import os
from pathlib import Path
import stat
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as authority
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import DecisionLog
from chakravyuh.demo_proof import public
from chakravyuh.evidence import digest
from chakravyuh.sessions import Denied
from chakravyuh.runtime import RuntimeFailure

DOMAIN = b'CHAKRAVYUH-AGENT-TASK-DECISIONS-v1\0'


def read_private(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > limit):
            raise ValueError('bounded private task authority input required')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('task authority input grew beyond bound')
        return raw
    finally:
        os.close(descriptor)


class AgentJournal(DecisionLog):
    domain = DOMAIN


class TaskAuthority:
    """No session substitute: caller must hold Registry.guard through output."""

    def __init__(self, keys, deployment, journal, *, registry):
        self.keys, self.deployment = Path(keys), deployment
        self.registry = registry
        self.owner = public(read_private(self.keys/'agent-owner.pub', 32).hex())
        signer = Ed25519PrivateKey.from_private_bytes(read_private(self.keys/'agent-witness.key', 32))
        self.journal = AgentJournal(journal, signer)
        self.load()
        self.clock = DeadlineEpoch(); self.epoch = self.clock.challenge()

    def load(self):
        registry = authority.roots(json.loads(read_private(self.keys/'agent-grants.json', 16384)),
                                   self.owner, self.deployment)
        witness = self.journal.key.public_key().public_bytes_raw().hex()
        if witness == self.owner.public_bytes_raw().hex() or witness in registry['agents'].values():
            raise ValueError('task witness, issuer and agent keys must be separate')
        return registry

    def decide(self, headers, identity, workload, resource, action):
        self.registry.require_guard(identity)
        # Context and policy reload are per call. A broken clock or unreadable
        # issuer state propagates as unavailable, never an allowed decision.
        self.clock.check(self.epoch, time.time_ns()+30_000_000_000)
        try:
            registry = self.load()
        except Denied as error:
            raise RuntimeFailure('task issuer policy unavailable') from error
        revision = digest(registry)
        try:
            context = authority.verify(headers, registry, identity, workload, resource, action)
            return True, 'authorized', context, revision
        except authority.TaskDenied as error:
            return False, error.reason, error.context, revision
        except Denied:
            return False, 'invalid_task_proof', None, revision

    def record(self, *, correlation, identity, stage, workload, resource, action,
               policy_revision, role_allowed, task_allowed, reason, context, revision,
               decision_ns=None):
        self.registry.require_guard(identity)
        # No token, source conversation, instruction or claimed identity enters
        # this stream. Agent attribution exists only after signature checking.
        event = dict(schema='agent-task-decision-v1', event_id=uuid.uuid4().hex,
            recorded_ns=time.time_ns(), deployment=self.deployment, correlation=correlation,
            principal=identity['principal'], family=identity['family'], epoch=identity['epoch'],
            session=identity['session_id'], stage=stage, workload=workload, resource=resource, action=action,
            policy_revision=policy_revision, task_revision=revision,
            role_allowed=role_allowed, task_allowed=task_allowed,
            verdict='allowed' if role_allowed and task_allowed else 'denied',
            reason=reason if role_allowed else 'role_denied', context=context)
        if decision_ns is not None:
            if type(decision_ns) is not int or not 0 <= decision_ns <= 60_000_000_000:
                raise ValueError('bounded native decision duration required')
            event.update(schema='agent-task-decision-v2', decision_ns=decision_ns)
        return self.journal.append(event)

    def close(self):
        self.clock.close()
