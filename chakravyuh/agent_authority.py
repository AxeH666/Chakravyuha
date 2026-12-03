"""Owner-issued task authority, checked beside live session authorization.

This contract grants one read resource. A registered agent may delegate one hop
to an explicitly approved agent with a shorter lifetime and no further handoff.
Neither a model, a native service token nor a delegate can enlarge that grant.
"""
import base64
import json
import re
import time

from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.demo_proof import public
from chakravyuh.sessions import Denied

ROOT_DOMAIN = b'CHAKRAVYUH-AGENT-TASK-ROOTS-v1\0'
DELEGATION_DOMAIN = b'CHAKRAVYUH-AGENT-TASK-DELEGATION-v1\0'
AUDIENCE = 'chakra-protected-read-v1'
REF = re.compile('[a-f0-9]{32}')
KEY = re.compile('[a-f0-9]{64}')
NAME = re.compile('[a-z][a-z0-9-]{0,63}')
RESOURCES = {'customer_a', 'customer_b', 'billing_a', 'billing_b', 'config_a', 'config_b'}
ROOT_FIELDS = {'agent', 'key', 'principal', 'initiating_principal', 'execution', 'session',
               'family', 'epoch', 'task', 'resource', 'deployment', 'audience', 'issued_ns', 'expires_ns', 'delegates'}


def require(condition, message):
    if not condition:
        raise Denied(message)


def check(envelope, key, domain, fields):
    value = authentic(envelope, key, domain=domain)
    require(set(value) == fields, 'finite signed task contract required')
    return value


class TaskDenied(Denied):
    """Only signature-verified attribution may accompany a task refusal."""

    def __init__(self, reason, context):
        super().__init__('task authority refused')
        self.reason, self.context = reason, context


def binding(value, *, child=False):
    require(isinstance(value, dict) and set(value) == ROOT_FIELDS | ({'parent'} if child else set()),
            'finite task authority required')
    require(all(isinstance(value[k], str) and REF.fullmatch(value[k])
                for k in ('execution', 'session', 'family', 'task', 'deployment'))
            and all(isinstance(value[k], str) and KEY.fullmatch(value[k])
                    for k in ('key', 'initiating_principal'))
            and isinstance(value['agent'], str) and NAME.fullmatch(value['agent'])
            and isinstance(value['principal'], str) and value['principal'] in {'service-a', 'service-b'}
            and isinstance(value['resource'], str) and value['resource'] in RESOURCES and value['audience'] == AUDIENCE
            and type(value['epoch']) is int and 1 <= value['epoch'] < 2**63
            and type(value['issued_ns']) is int and type(value['expires_ns']) is int
            and 0 < value['issued_ns'] < value['expires_ns'] < 2**63
            and value['expires_ns'] - value['issued_ns'] <= 600_000_000_000,
            'invalid task identity or scope')
    delegates = value['delegates']
    require(isinstance(delegates, list) and len(delegates) <= 4
            and all(isinstance(agent, str) and NAME.fullmatch(agent) for agent in delegates)
            and len(set(delegates)) == len(delegates) and value['agent'] not in delegates,
            'bounded distinct delegation targets required')
    if child:
        require(isinstance(value['parent'], str) and REF.fullmatch(value['parent'])
                and not delegates, 'delegated task cannot delegate again')
    return value


def roots(envelope, owner, deployment):
    require(len(canonical(envelope)) <= 16384, 'bounded task roots required')
    value = check(envelope, owner, ROOT_DOMAIN, {'schema', 'deployment', 'audience', 'agents', 'roots'})
    require(value['schema'] == 'agent-task-roots-v1' and value['deployment'] == deployment
            and value['audience'] == AUDIENCE, 'task deployment/audience differs')
    agents, grants = value['agents'], value['roots']
    require(isinstance(agents, dict) and 2 <= len(agents) <= 8
            and all(isinstance(k, str) and NAME.fullmatch(k)
                    and isinstance(v, str) and KEY.fullmatch(v) for k, v in agents.items())
            and len(set(agents.values())) == len(agents), 'distinct registered agent keys required')
    require(owner.public_bytes_raw().hex() not in agents.values(), 'issuer and agent keys must be separate')
    require(isinstance(grants, dict) and 2 <= len(grants) <= 8, 'bounded task roots required')
    for task, grant in grants.items():
        binding(grant)
        require(task == grant['task'] and grant['agent'] in agents
                and agents[grant['agent']] == grant['key']
                and grant['initiating_principal'] == owner.public_bytes_raw().hex()
                and grant['deployment'] == deployment and grant['audience'] == value['audience']
                and set(grant['delegates']) <= set(agents), 'task registry binding differs')
    return value


def delegate(root, child, key):
    """Sign a synthetic or real handoff; signature never expands owner authority."""
    binding(root); binding(child, child=True)
    validate_child(root, child)
    require(key.public_key().public_bytes_raw().hex() == root['key'], 'parent signer differs')
    return signed(dict(schema='agent-task-delegation-v1', root=digest(root), child=child), key,
                  domain=DELEGATION_DOMAIN)


def validate_child(root, child):
    binding(child, child=True)
    require(child['parent'] == root['task'] and child['agent'] in root['delegates']
            and child['agent'] != root['agent'] and child['key'] != root['key']
            and child['task'] != root['task'] and child['execution'] != root['execution']
            and root['issued_ns'] <= child['issued_ns'] < child['expires_ns'] < root['expires_ns']
            and all(child[k] == root[k] for k in (
                'principal', 'initiating_principal', 'session', 'family', 'epoch',
                'resource', 'deployment', 'audience')),
            'delegation exceeds parent authority')


def header(root_task, request, delegation=None):
    value = dict(schema='agent-tool-proof-v1', root_task=root_task, delegation=delegation, request=request)
    raw = canonical(value)
    require(len(raw) <= 4096, 'bounded task proof required')
    return base64.b64encode(raw).decode('ascii')


def verify(headers, registry, identity, workload, resource, action, *, now=None):
    """Authorize an actual API call under a separately held current session guard.

    The caller supplies the native guard's identity, never a request-authored
    identity. The returned metadata is attribution, not a reusable authorization
    decision. Read-only requests may repeat while their exact grant/session is
    current; this does not mint a one-use capability or a recovery approval.
    """
    require(len(headers) == 1 and isinstance(headers[0], str) and len(headers[0]) <= 5464,
            'one bounded task proof required')
    try:
        raw = base64.b64decode(headers[0], validate=True)
        def unique(pairs):
            result = {}
            for k, v in pairs:
                if k in result:
                    raise Denied('duplicate task proof field')
                result[k] = v
            return result
        proof = json.loads(raw, object_pairs_hook=unique)
        require(canonical(proof) == raw and len(raw) <= 4096,
                'canonical bounded task proof required')
        require(set(proof) == {'schema', 'root_task', 'delegation', 'request'}
                and proof['schema'] == 'agent-tool-proof-v1', 'task proof schema differs')
        root = registry['roots'].get(proof['root_task'])
        require(root is not None, 'task root unavailable')
        effective = root
        if proof['delegation'] is not None:
            claim = check(proof['delegation'], public(root['key']), DELEGATION_DOMAIN,
                          {'schema', 'root', 'child'})
            require(claim['schema'] == 'agent-task-delegation-v1' and claim['root'] == digest(root),
                    'delegation parent differs')
            effective = claim['child']; validate_child(root, effective)
            require(registry['agents'].get(effective['agent']) == effective['key'],
                    'delegate identity is not enrolled')
        packet = authentic(proof['request'], public(effective['key']))
        require(set(packet) == {'schema', 'binding', 'execution', 'task', 'nonce', 'sequence', 'kind', 'payload'}
                and packet['schema'] == 'agent-pipe-v1' and packet['binding'] == digest(effective)
                and packet['execution'] == effective['execution'] and packet['task'] == effective['task']
                and isinstance(packet['nonce'], str) and REF.fullmatch(packet['nonce'])
                and type(packet['sequence']) is int and 2 <= packet['sequence'] <= 5
                and packet['kind'] == 'tool', 'authenticated task request differs')
        call = authentic(packet['payload'], public(effective['key']))
        require(set(call) == {'execution', 'task', 'nonce', 'note', 'resource', 'action'}
                and all(call[k] == packet[k] for k in ('execution', 'task', 'nonce'))
                and call['resource'] == resource and call['action'] == action
                and isinstance(call['note'], str) and len(call['note']) <= 256,
                'signed tool request differs from API operation')
        context = dict(agent=effective['agent'], task=effective['task'], execution=effective['execution'],
                    root_task=root['task'], binding=digest(effective), request=digest(proof['request']),
                    delegated=proof['delegation'] is not None)
        stamp = time.time_ns() if now is None else now
        if not root['issued_ns'] <= effective['issued_ns'] <= stamp < effective['expires_ns'] <= root['expires_ns']:
            raise TaskDenied('expired_task', context)
        if (workload != root['principal'] or not all(root[k] == identity[native] for k, native in (
                ('principal', 'principal'), ('session', 'session_id'), ('family', 'family'), ('epoch', 'epoch')))):
            raise TaskDenied('context_mismatch', context)
        if action != 'read' or resource != effective['resource']:
            raise TaskDenied('outside_task', context)
        return context
    except TaskDenied:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, AttributeError) as error:
        raise Denied('task proof refused') from error
