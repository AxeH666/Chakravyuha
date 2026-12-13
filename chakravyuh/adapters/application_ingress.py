"""Bounded credential/workload policy and signed ingress observations."""

from datetime import datetime
from hashlib import sha256
import hmac
import re
import time
import uuid

from chakravyuh import decision_log, incident_report
from chakravyuh.evidence import canonical

BINDING_DOMAIN = b'CHAKRAVYUH-APPLICATION-INGRESS-BINDING-v1\0'
DECISION_DOMAIN = b'CHAKRAVYUH-APPLICATION-INGRESS-DECISION-v1\0'
HEX = re.compile(r'[a-f0-9]{64}')
REF = re.compile(r'[a-f0-9]{32}')
UUID = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
BEARER = re.compile(r'Bearer ([a-zA-Z0-9._~-]{24,2048})')
XFCC_HASH = re.compile(r'(?:^|;)Hash=([a-f0-9]{64})(?:;|$)')


class BindingDenied(ValueError):
    pass


class IngressJournal(decision_log.DecisionLog):
    domain = DECISION_DOMAIN


def fingerprint(pepper, bearer):
    return hmac.digest(pepper, bearer.encode('ascii'), 'sha256').hex()


def expiry_ns(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise BindingDenied('expiry must carry a time zone')
    return int(stamp.timestamp() * 1_000_000_000)


def read_binding(envelope, owner, pepper):
    if len(pepper) != 32:
        raise BindingDenied('owner binding scope')
    return verified_binding(envelope, owner)


def verified_binding(envelope, owner):
    """Verify the signed enrollment without receiving the ingress bearer-fingerprint key."""
    if set(envelope) != {'value', 'signature'} or len(canonical(envelope)) > 8192:
        raise BindingDenied('owner binding envelope')
    binding = envelope['value']
    owner.verify(bytes.fromhex(envelope['signature']), BINDING_DOMAIN + canonical(binding))
    task_mode = binding.get('schema') == 'twenty-task-binding-v1'
    fields = set(binding) - ({'tasks'} if task_mode else set())
    if (fields != {'schema', 'deployment', 'workspace', 'company', 'incident',
                          'enabled', 'peer_certificates', 'credentials'}
            or binding['schema'] not in {'application-ingress-binding-v1', 'twenty-task-binding-v1'}
            or type(binding['enabled']) is not bool
            or not REF.fullmatch(binding['deployment']) or not REF.fullmatch(binding['incident'])
            or not UUID.fullmatch(binding['workspace']) or not UUID.fullmatch(binding['company'])):
        raise BindingDenied('owner binding scope')
    peers = binding['peer_certificates']
    if not 2 <= len(peers) <= 8 or not all(HEX.fullmatch(p) and REF.fullmatch(ref)
                                            for p, ref in peers.items()):
        raise BindingDenied('workload enrollment')
    if len(set(peers.values())) != len(peers):
        raise BindingDenied('workload aliases')
    keys = binding['credentials']
    if not 2 <= len(keys) <= 8:
        raise BindingDenied('credential enrollment')
    references = set()
    for tag, key in keys.items():
        if (not HEX.fullmatch(tag) or set(key) != {'native_id', 'workload', 'expires_at'}
                or not UUID.fullmatch(key['native_id']) or key['workload'] not in peers.values()
                or key['native_id'] in references):
            raise BindingDenied('credential binding')
        expiry_ns(key['expires_at'])
        references.add(key['native_id'])
    if task_mode:
        tasks = binding['tasks']
        if set(tasks) != references or len(tasks) != 2 or len(peers) != 2:
            raise BindingDenied('two distinct enrolled tasks required')
        for task in tasks.values():
            if (set(task) != {'id', 'company', 'expires_ns'}
                    or not REF.fullmatch(task['id']) or not UUID.fullmatch(task['company'])
                    or type(task['expires_ns']) is not int or not 0 < task['expires_ns'] < 2**63):
                raise BindingDenied('invalid signed task')
        if (len({key['workload'] for key in keys.values()}) != 2
                or binding['company'] not in {t['company'] for t in tasks.values()}
                or any(len({t[k] for t in tasks.values()}) != 2 for k in ('id', 'company'))):
            raise BindingDenied('aliased tasks or resources')
    return binding


def revision(binding):
    return sha256(canonical(binding)).hexdigest()


def policy_data(binding):
    return {**({'tasks': binding['tasks']} if 'tasks' in binding else {}),
            'policy_revision': revision(binding), 'company': binding['company'],
            'workloads': {key['native_id']: key['workload']
                          for key in binding['credentials'].values()}}


def validate_decision(value):
    if set(value) != {'sequence', 'previous', 'decision'}:
        return False
    event = value['decision']
    if set(event) != {
        'schema', 'event_id', 'recorded_ns', 'deployment', 'workspace',
        'incident', 'revision', 'resource', 'credential', 'presented_workload',
        'enrolled_workload', 'verdict', 'action',
    }:
        return False
    return (
        event['schema'] == 'application-ingress-decision-v1'
        and event['action'] == 'read'
        and type(event['recorded_ns']) is int and 0 < event['recorded_ns'] < 2**63
        and all(REF.fullmatch(event[field]) for field in (
            'event_id', 'deployment', 'incident', 'presented_workload', 'enrolled_workload'))
        and all(UUID.fullmatch(event[field]) for field in ('workspace', 'resource', 'credential'))
        and HEX.fullmatch(event['revision']) is not None
        and event['verdict'] in {'allowed', 'workload_mismatch'}
        and (event['verdict'] == 'allowed') == (
            event['presented_workload'] == event['enrolled_workload'])
    )


def source(public_key):
    return incident_report.Source(public_key, DECISION_DOMAIN, 'request', validate_decision)


def record_decision(binding, pepper, xfcc_headers, auth_headers, path, policy, journal):
    tasks = binding.get('tasks')
    resources = [t['company'] for t in tasks.values()] if tasks else [binding['company']]
    resource = next((r for r in resources if path == '/check/rest/companies/' + r), None)
    if not binding['enabled'] or resource is None:
        raise BindingDenied('route outside authorized profile')
    if len(xfcc_headers) != 1 or ',' in xfcc_headers[0] or len(auth_headers) != 1:
        raise BindingDenied('missing or ambiguous security context')
    peer = XFCC_HASH.search(xfcc_headers[0])
    bearer = BEARER.fullmatch(auth_headers[0])
    if not peer or not bearer:
        raise BindingDenied('invalid security context')
    workload = binding['peer_certificates'].get(peer[1])
    tag = fingerprint(pepper, bearer[1])
    credential = next((key for expected, key in binding['credentials'].items()
                       if hmac.compare_digest(expected, tag)), None)
    if not workload or credential is None or expiry_ns(credential['expires_at']) <= time.time_ns():
        raise BindingDenied('credential or workload outside active enrollment')

    same_workload = workload == credential['workload']
    task = tasks[credential['native_id']] if tasks else None
    allowed = policy.decide(credential['native_id'], workload, resource, 'read')
    task_allowed = not task or (resource == task['company'] and time.time_ns() < task['expires_ns'])
    if allowed != (same_workload and task_allowed):
        raise RuntimeError('policy disagrees with signed enrollment')
    event = {
        'schema': 'application-ingress-decision-v1', 'event_id': uuid.uuid4().hex,
        'recorded_ns': time.time_ns(), 'deployment': binding['deployment'],
        'workspace': binding['workspace'], 'incident': binding['incident'],
        'revision': revision(binding), 'resource': resource, 'action': 'read',
        'credential': credential['native_id'], 'presented_workload': workload,
        'enrolled_workload': credential['workload'],
        'verdict': 'allowed' if allowed else 'workload_mismatch',
    }
    if task:
        event.update(schema='twenty-task-decision-v1', task=task['id'])
        if same_workload and not task_allowed:
            event['verdict'] = 'outside_task'
    journal.append(event)
    return allowed, event['event_id']
