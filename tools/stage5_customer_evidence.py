"""Verify the one joined customer workflow from private native captures."""

from hashlib import sha256
from pathlib import Path

from chakravyuh import agent_authority as authority, agent_recovery as recovery, agent_response as response
from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.agent_authority_runtime import read_private
from chakravyuh.decision_log import _decode
from chakravyuh.demo_proof import public, require
from chakravyuh.evidence import authentic, canonical, digest
from chakravyuh.incident_report import verify_stream
from chakravyuh.operator_api import AUDIT_DOMAIN
from tools.agent_api_lab import wire
from tools.agent_report_capture import read
from tools import stage5_joined_evidence as joined


DOMAIN = b'CHAKRAVYUH-JOINED-CUSTOMER-WORKFLOW-v1\0'
ROLES = {'requester': 'requester', 'recovery': 'recovery', 'response-approver': 'approver',
         'recovery-approver': 'approver', 'foreign-approver': 'approver'}
REFUSALS = {'premature-approval': 403, 'wrong-request-role': 403, 'self-approval': 403,
            'foreign-owner': 403, 'unapproved': 403, 'expired-approval': 200, 'approver-dispatch': 403,
            'approval-already-used': 403}
STATES = {'request': 'requested', 'approved': 'approved', 'uncertain-dispatch': 'executing',
          'duplicate-operation': 'executing', 'verified': 'verified', 'new-operation-no-redispatch': 'verified'}


def tail(entries):
    return dict(count=len(entries), head=digest(entries[-1]) if entries else '0' * 64)


def bind_trigger(investigation, event, packet):
    """Bind the denial to the verified root execution that owns the joined delegation."""
    root = investigation['linked_reads']['root-a']
    context = event['context']
    require(not root['delegated'] and not context['delegated']
            and root['root_task'] == investigation['investigation']['root_task']
            and context['request'] == digest(packet)
            and all(context[field] == root[field] for field in ('root_task', 'task', 'agent', 'execution')),
            'fresh denial and joined investigation refer to different root authority')


def verify_workflow(captures, name, incident, request_id, controller, outcome, key, approver):
    rows = captures[f'customer/{name}-http.json']
    audit = captures[f'customer/{name}-audit.json']
    verify_stream(audit, key, AUDIT_DOMAIN, tail(audit))
    denied = REFUSALS | ({'approval-replay': 200} if name == 'recovery' else {})
    require(set(rows) == set(denied) | set(STATES), 'customer HTTP capture inventory differs')
    for label, status in denied.items():
        row = rows[label]
        require(row['status'] == status and (status != 200 or row['reply']['state'] == 'denied'),
                f'customer workflow control differs: {label}')
    for label, state in STATES.items():
        row = rows[label]
        require(row['status'] == 200 and row['reply']['state'] == state
                and row['reply']['request_id'] == request_id, f'customer workflow state differs: {label}')
    require(rows['approved']['actor'] == approver and rows['request']['actor'] == (
            'requester' if name == 'response' else 'recovery')
            and rows['duplicate-operation'] == rows['uncertain-dispatch'],
            'customer authorization order or idempotent replay differs')

    starts = {}
    for entry in audit[::2]:
        event = entry['value']
        require(event['state'] == 'requested' and event['incident'] == incident, 'operator audit request differs')
        starts[event['reference']] = event
    accepted = {row['operation_id']: row for row in rows.values() if row['status'] == 200}
    require(set(accepted) == set(starts) and len(audit) == 2 * len(accepted), 'operator audit coverage differs')
    for start, returned in zip(audit[::2], audit[1::2]):
        first, last = start['value'], returned['value']
        row = accepted[first['reference']]
        require(first['actor'] == last['actor'] == row['actor'] and last['incident'] == incident
                and first['operation'] == last['operation'] == row['operation']
                and last['state'] == 'returned' and last['reference'] == digest(row['reply']),
                'operator audit does not commit the observed HTTP result')

    broker, policy = controller
    checkpoint = authentic(captures[f'customer/{name}-checkpoint.json'], broker, domain=policy.CHECKPOINT_DOMAIN)
    entries = captures[f'customer/{name}-journal.json']
    verify_stream(entries, broker, policy.DOMAIN, {f: checkpoint[f] for f in ('count', 'head')})
    events = [entry['value'] for entry in entries]
    states = [event['state'] for event in events if event['request_id'] == request_id]
    dispatch_field = 'action' if name == 'response' else 'ticket_id'
    dispatched = [event for event in events if event['state'] == 'executing'
                  and event['request_id'] == request_id and dispatch_field in event['detail']]
    result = rows['verified']['reply']['result']
    require(checkpoint['policy'] == policy.POLICY_ID and len(dispatched) == states.count('verified') == 1
            and states.index('approved') < states.index('executing') < states.index('verified')
            and result['outcome'] == outcome and events[-1]['detail'] == result,
            'verified effect not bound to the approved broker journal')
    return result


def verify_wire(directory, envelope, observer, record, revision):
    observation = authentic(envelope, observer)
    raw = read_private(directory / (observation['case'] + '.http'), 32_768)
    measured = wire(raw, observation['resource'], record, revision)
    require(all(observation[k] == v for k, v in measured.items()), 'signed observation and captured HTTP differ')
    return observation


def verify_effects(directory, captures, value, phases, observer, key):
    all_wires = {item['observation']['value']['http_sha256']: item['observation']
                 for item in captures['agent/observations.json']}
    restricted = authentic(phases['response']['proof'], key, domain=response.PROOF_DOMAIN)
    restored = authentic(phases['recovery']['proof'], key, domain=recovery.PROOF_DOMAIN)
    require(restricted['request_id'] == value['restriction_id'] and restored['request_id'] == value['recovery_id']
            and restricted['scope_id'] == restored['scope_id'] and restricted['registry_state'] == 'revoked'
            and restored['old_state'] == 'revoked' and restricted['registry_epoch'] == restored['old_epoch']
            and restricted['active_operations'] == restored['old_active_operations'] == 0,
            'exact retired family was not observed inactive across both effects')
    for proof, probes in (
            (restricted, {'target': ('customer_a', 403), 'delegate': ('customer_a', 403),
                          'sibling': ('billing_b', 200)}),
            (restored, {'target': ('customer_a', 200), 'retired': ('customer_a', 403),
                        'delegate': ('customer_a', 403), 'sibling': ('billing_b', 200)})):
        for name, (resource, status) in probes.items():
            envelope = all_wires[proof[name + '_http_sha256']]
            actual = verify_wire(directory, envelope, observer, value['records'][resource], value['policy_revision'])
            require(actual['resource'] == resource and actual['status'] == proof[name + '_status'] == status
                    and (status == 200 or actual['protected_bytes'] == proof[name + '_protected_bytes'] == 0),
                    'native effect wire control differs')
    require(restored['new_family'] != restored['old_family']
            and phases['response']['family'] == phases['recovery']['retired_family'] == restored['old_family']
            and phases['recovery']['new_family'] == restored['new_family'],
            'replacement aliases the retired family')
    for index, (phase, proof) in enumerate((('restriction', restricted), ('recovery', restored)), 1):
        prefix = f'agent/{phase}-verifier-{index}'
        domain = response.PROOF_DOMAIN if phase == 'restriction' else recovery.PROOF_DOMAIN
        require(authentic(captures[prefix + '-proof.json'], key, domain=domain) == proof,
                'independent effect proof differs from broker proof')
        snapshot = captures[prefix + '-native-registry.json']
        families = {row['id']: row for row in snapshot['families']}
        retired = families[restored['old_family']]
        require(digest(snapshot) == proof['native_registry_sha256'] and retired['state'] == 'revoked'
                and retired['epoch'] == restored['old_epoch']
                and all(row['family'] != retired['id'] for row in snapshot['open_operations'])
                and families[proof['sibling_family']]['state'] == 'active',
                'read-only native registry snapshot differs from effect proof')
        if phase == 'recovery':
            require(families[restored['new_family']]['state'] == 'active'
                    and any(row['family'] == restored['new_family'] and row['revoked'] is False
                            for row in snapshot['credentials']), 'replacement family inactive in native registry')
    return restricted, restored


def verify(directory, trust_pin):
    """Rebuild the workflow using the independently retained capture digest."""
    directory = Path(directory)
    customer, agent = directory / 'customer', directory / 'agent'
    envelope = read(customer / 'evidence.json')
    require(digest(envelope) == trust_pin, 'customer evidence pin differs')
    trust = read(directory / 'joined-trust.json')
    owner = public(trust['owner'])
    value = authentic(envelope, owner, domain=DOMAIN)
    investigation = joined.verify(directory, value['joined_trust'])
    enrollment = authentic(read(directory / 'join-enrollment.json'), owner, domain=joined.ENROLLMENT_DOMAIN)
    config = read(agent / 'report-package' / 'config.json')
    witness, observer = [public(config['keys'][name]) for name in ('native', 'observer')]
    keys = {name: public(pin) for name, pin in value['keys'].items()}
    require(value['schema'] == 'stage5-customer-response-recovery-v1' and value['source'] == investigation['source']
            and value['root'] == investigation['investigation']['root_task']
            and value['response_incident'] == enrollment['incident']
            and value['recovery_incident'] == digest([enrollment['incident'], 'recovery'])[:32]
            and len(set(value['keys'].values()) | set(config['keys'].values())) == len(keys) + len(config['keys']),
            'customer cross-source binding or key separation differs')
    captures = {}
    for path, pin in value['captures'].items():
        relative = Path(path)
        require(len(relative.parts) == 2 and relative.parts[0] in {'customer', 'agent'}
                and relative.suffix == '.json', 'private workflow capture path differs')
        raw = read_private(directory / relative, 4_000_000)
        require(sha256(raw).hexdigest() == pin, 'private workflow capture altered')
        captures[path] = _decode(raw)
    roots = authority.roots(read(agent / 'task-roots.json'), owner, enrollment['agent_deployment'])
    native = value['agent_decisions']
    verify_stream(native, witness, response.TASK_SOURCE_DOMAIN, tail(native))
    prefix = native[:config['tails']['agent_native']['count']]
    require(tail(prefix) == config['tails']['agent_native'] and value['trigger'] in native[len(prefix):],
            'fresh denial did not extend the enrolled native history')
    stamp = value['trigger']['value']['decision']['recorded_ns']
    trigger = response.native_denial(value['trigger'], witness, roots, value['policy_revision'], stamp)
    stimulus = value['trigger_operation']
    bind_trigger(investigation, trigger, stimulus['packet'])
    target = roots['roots'][value['root']]
    packet = authentic(stimulus['packet'], public(target['key']))
    trigger_wire = verify_wire(agent, stimulus['observation'], observer,
                               value['records'][trigger['resource']], value['policy_revision'])
    require(trigger['context']['root_task'] == target['task']
            and packet['binding'] == digest(target) and packet['payload'] == stimulus['dispatch']
            and trigger_wire['status'] == 403 and trigger_wire['protected_bytes'] == 0
            and trigger_wire['correlation'] == trigger['correlation']
            and trigger_wire['start_ns'] <= stamp <= trigger_wire['end_ns'],
            'exact fresh trigger signature, wire or task binding differs')
    preparation = authentic(value['preparation'], keys['issuer'], domain=recovery.PREPARATION_DOMAIN)
    grant = authentic(value['owner_grant'], owner, domain=recovery.OWNER_DOMAIN)
    require(grant['restriction_id'] == value['restriction_id']
            and grant['preparation_id'] == digest(value['preparation'])
            and preparation['restriction_id'] == value['restriction_id'],
            'recovery grant and preparation do not bind the restriction')
    response_intent = dict(action='revoke_family', family=target['family'], instance=None,
                           evidence_id=digest(value['trigger']))
    recovery_intent = dict(action=recovery.ACTION, restriction_id=value['restriction_id'],
                           preparation_id=digest(value['preparation']), grant_id=digest(value['owner_grant']))
    require(all(sha256(policy.POLICY_ID.encode() + canonical(intent)).hexdigest() == value[name]
                for name, intent, policy in (('restriction_id', response_intent, response),
                                             ('recovery_id', recovery_intent, recovery))),
            'broker operation was scoped to different evidence')
    phases = {}
    for name, identifier, signer, policy in (
            ('response', 'restriction_id', 'restriction', response), ('recovery', 'recovery_id', 'recovery', recovery)):
        approval = authentic(captures[f'customer/{name}-approval.json'], keys[name + '_approver'],
                             domain=policy.APPROVAL_DOMAIN)
        require(approval['request_id'] == value[identifier] and approval['policy'] == policy.POLICY_ID,
                'separate approval points to a different broker operation')
        phases[name] = verify_workflow(captures, name, value[name + '_incident'], value[identifier],
                                       (keys[signer], policy), policy.POLICY['outcome'], keys['operator_api'],
                                       name + '-approver')
    restriction, restored = verify_effects(agent, captures, value, phases, observer, keys['effect'])
    replacement = authority.roots(preparation['replacement'], owner, enrollment['agent_deployment'])
    replacement_root = replacement['roots'][restored['new_task']]
    require(restored['registry_sha256'] == digest(preparation['replacement'])
            and replacement_root['family'] == restored['new_family']
            and replacement_root['resource'] == target['resource'] and target['task'] not in replacement['roots']
            and restored['receipt_id'] == digest(phases['recovery']['issuer_receipt'])
            and restriction['observed_ns'] <= grant['starts_ns'] <= restored['observed_ns'] <= grant['expires_ns'],
            'recovery effect is outside the fresh owner grant')
    authentic(phases['recovery']['issuer_receipt'], keys['issuer'], domain=recovery.RECEIPT_DOMAIN)

    twenty = value['twenty_decisions']
    verify_stream(twenty, public(enrollment['twenty_witness']), ingress.DECISION_DOMAIN, tail(twenty))
    require(len(twenty) == trust['twenty_tail']['count'] + 2 and tail(twenty[:-2]) == trust['twenty_tail']
            and len(value['sibling_operations']) == 2, 'two fresh sibling Company reads required')
    for phase, op, decision, effect in zip(('restricted', 'recovered'), value['sibling_operations'], twenty[-2:],
                                           (restriction, restored)):
        case = 'stage52-sibling-' + phase
        bridge = authentic(read(directory / f'twenty-{case}.json'), public(enrollment['bridge_observer']),
                           domain=joined.OBSERVATION_DOMAIN)
        observed = verify_wire(agent, op['observation'], observer, value['records']['billing_b'], value['policy_revision'])
        sibling = roots['roots'][effect['sibling_task']]
        signed_op = authentic(op['packet'], public(sibling['key']))
        native_output = [entry['value']['decision'] for entry in native if
                         entry['value']['decision']['correlation'] == observed['correlation']
                         and entry['value']['decision']['stage'] == 'output']
        require(len(native_output) == 1, 'sibling request requires one signed native output decision')
        event = native_output[0]
        registry = roots if phase == 'restricted' else replacement
        context = dict(agent=sibling['agent'], task=sibling['task'], root_task=sibling['task'],
                       execution=sibling['execution'], binding=digest(sibling), delegated=False,
                       request=digest(op['packet']))
        require(event['context'] == context and event['task_revision'] == digest(registry)
                and event['deployment'] == config['deployment'] and event['policy_revision'] == value['policy_revision']
                and event['verdict'] == 'allowed' and event['resource'] == 'billing_b' and event['action'] == 'read'
                and all(event[field] == sibling[field] for field in ('family', 'principal', 'epoch', 'session'))
                and observed['start_ns'] <= event['recorded_ns'] <= observed['end_ns'],
                'sibling native output belongs to different task authority')
        require(observed['case'] == case and observed['status'] == 200 and observed['resource'] == 'billing_b'
                and signed_op['binding'] == digest(sibling) and signed_op['payload'] == op['dispatch']
                and observed['end_ns'] <= bridge['start_ns'] and effect['observed_ns'] <= observed['start_ns']
                and bridge['operation'] == digest(op['packet']) and bridge['dispatch'] == digest(op['dispatch'])
                and bridge['agent_wire'] == digest(op['observation']) and bridge['enrollment'] == trust['enrollment']
                and replacement['roots'][sibling['task']] == sibling,
                'continuing sibling Company read not linked to exact post-effect authority')
        joined.verify_crm(enrollment, read(directory / f'twenty-{case}-wire.json'), bridge, decision['value']['decision'])
    return dict(evidence_sha256=trust_pin, state='VERIFIED_NATIVE_CAPTURE', current_authority='UNKNOWN',
                restriction=phases['response']['outcome'], recovery=phases['recovery']['outcome'],
                sibling_company_reads=2, retired_protected_bytes=0,
                dispatches=dict(response=1, recovery=1), product_acceptance='INCOMPLETE')
