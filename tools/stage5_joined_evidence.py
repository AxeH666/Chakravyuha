"""Read-only verification of a source-pinned agent operation on an enrolled Twenty Company."""

import json
from pathlib import Path

from chakravyuh import agent_proof, agent_report
from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.agent_authority_runtime import read_private
from chakravyuh.demo_proof import public, require
from chakravyuh.evidence import authentic, digest
from chakravyuh.incident_report import verify_stream
from chakravyuh.twenty_task_proof import inspect_response
from tools.agent_local_model import MODEL, MODEL_SHA256, ORIGIN
from tools.agent_report_capture import read
from tools.qualify_stage5_agent_projection import CASES

ENROLLMENT_DOMAIN = b'CHAKRAVYUH-JOINED-LAB-ENROLLMENT-v1\0'
OBSERVATION_DOMAIN = b'CHAKRAVYUH-JOINED-LAB-OBSERVATION-v1\0'
LINK_FIELDS = ('agent_deployment', 'twenty_deployment', 'root_task', 'company', 'action')


def correlate(agent, software, *, owner):
    """Classify two selected, verified observations. Return evidence only for a supported link."""
    if any(row is not None and row['owner'] != owner for row in (agent, software)):
        raise PermissionError('investigation owner differs')
    if agent is None or software is None:
        return {'state': 'UNKNOWN', 'reason': 'required source absent'}
    if agent['operation'] != software['operation']:
        return {'state': 'UNRELATED', 'reason': 'distinct authenticated operations'}
    if any(agent[field] != software[field] for field in LINK_FIELDS):
        return {'state': 'UNKNOWN', 'reason': 'conflicting source bindings'}
    return dict(state='LINKED', agent_decision=agent['decision'], agent_wire=agent['wire'],
                twenty_decision=software['decision'], twenty_wire=software['wire'],
                observer=software['observer'], company=software['company'])


def verify_framework(directory, runs):
    call_hashes, executions = [], set()
    for run in runs:
        path = directory / ('framework-' + run['case']) / 'pipe.jsonl'
        transcript = [json.loads(line) for line in read_private(path, 400_000).splitlines()]
        verified = agent_proof.verify(run['binding'], run['dispatch'], run['completion'], transcript,
                                      resource_profile='protected-api-v1')
        require(sum(row['packet'] == run['packet'] for row in transcript[:-1]) == 1,
                'native tool packet missing from signed worker transcript')
        executions.add(verified['framework_run_id'])
        call_hashes.extend(verified['model_requests'])
    calls = read(directory / 'model-calls.json')
    require(len(executions) == len(runs) and len(calls) == len(call_hashes) <= 12
            and all(row['slot'] == number and row['state'] == 'completed'
                    and row['request_sha256'] == pin and row['endpoint'] == ORIGIN
                    and row['model'] == MODEL and row['model_sha256'] == MODEL_SHA256
                    and row['remote_calls'] == 0
                    for number, (row, pin) in enumerate(zip(calls, call_hashes), 1)),
            'local model observations do not match the signed worker transcript')
    return len(calls)


def verify_crm(enrollment, raw, observed, decision):
    resource = enrollment['records'][observed['resource']]
    wire = inspect_response(raw, resource['company'], resource['record_sha256'])
    require(wire['status'] == 200 and observed['wire'] == wire, 'exact Twenty Company response required')
    require(decision == dict(schema='twenty-task-decision-v1', event_id=wire['correlation'],
                             recorded_ns=decision['recorded_ns'], deployment=enrollment['twenty_deployment'],
                             workspace=enrollment['workspace'], incident=enrollment['incident'],
                             revision=enrollment['twenty_revision'], resource=resource['company'], action='read',
                             credential=resource['credential'], presented_workload=resource['workload'],
                             enrolled_workload=resource['workload'], task=resource['root_task'], verdict='allowed')
            and observed['start_ns'] <= decision['recorded_ns'] <= observed['end_ns'] < resource['expires_ns'],
            'Twenty ingress receipt differs from enrolled Company read')


def verify(directory, trust_pin, *, comparison_seed=None):
    """Rebuild the correlation from the two original receipts without using either service."""
    directory = Path(directory)
    trust = read(directory / 'joined-trust.json', 16384)
    require(digest(trust) == trust_pin, 'operator-selected joined trust differs')
    owner = public(trust['owner'])
    enrollment = authentic(read(directory / 'join-enrollment.json'), owner, domain=ENROLLMENT_DOMAIN)
    agent = directory / 'agent'
    archive = agent / 'report-package'
    config = read(archive / 'config.json')
    require(enrollment['schema'] == 'software-agent-lab-v1' and digest(enrollment) == trust['enrollment']
            and digest(config) == trust['agent_config'] and config['keys']['owner'] == trust['owner']
            and config['deployment'] == enrollment['agent_deployment'] != enrollment['twenty_deployment']
            and len({trust['owner'], enrollment['twenty_witness'], enrollment['bridge_observer'],
                     config['keys']['native'], config['keys']['observer']}) == 5,
            'source enrollment, authority, or signer separation differs')
    report = read(archive / 'report.json')
    verifier = agent_report.verifier_from_config(config)
    verified = verifier.verify_download(report, config['tails'])['agent']
    rows = {row['case']: row for row in verified['requests']}
    runs = read(agent / 'framework-runs.json')
    expected = [case for case, *_ in CASES]
    require([run['case'] for run in runs] == expected and set(rows) == set(expected), 'case inventory differs')
    calls = verify_framework(agent, runs)
    entries = read(directory / 'twenty-decisions.json')
    verify_stream(entries, public(enrollment['twenty_witness']), ingress.DECISION_DOMAIN, trust['twenty_tail'])
    decisions = {entry['value']['decision']['event_id']: entry for entry in entries}
    require(len(decisions) == len(entries) == len(expected), 'duplicate or unexpected Twenty decision')
    native = {digest(entry): entry['value']['decision'] for entry in
              report['value']['common']['value']['artifacts']['agent_native']['entries']}
    pairs, agent_rows, software_rows, used = {}, {}, {}, set()
    for run, (case, _, resource, delegated) in zip(runs, CASES):
        row = rows[case]
        event = native[row['native_receipt_sha256']]
        binding = run['binding']
        envelope = read(directory / f'twenty-{case}.json')
        observed = authentic(envelope, public(enrollment['bridge_observer']), domain=OBSERVATION_DOMAIN)
        entry = decisions[observed['wire']['correlation']]
        require(observed['wire']['correlation'] not in used, 'Twenty request used by two agent operations')
        used.add(observed['wire']['correlation'])
        require(row['native_attribution'] == 'VERIFIED_NATIVE' and row['policy_decision'] == 'allowed'
                and row['status'] == 200 and row['delegated'] is delegated
                and row['resource'] == binding['resource'] == observed['resource'] == resource
                and row['agent'] == binding['agent'] and row['execution'] == binding['execution']
                and row['task'] == binding['task'] and row['root_task'] == run['root_task']
                and binding['initiating_principal'] == trust['owner']
                and row['root_task'] == enrollment['records'][resource]['root_task']
                and event['context']['request'] == digest(run['packet']) == observed['operation']
                and observed['dispatch'] == digest(run['dispatch'])
                and row['wire_receipt_sha256'] == digest(run['observation']) == observed['agent_wire']
                and observed['enrollment'] == trust['enrollment']
                and row['observed_ns'] <= observed['start_ns'] <= observed['end_ns'] < binding['expires_ns'],
                'agent tool and Twenty wire observation differ')
        verify_crm(enrollment, read(directory / f'twenty-{case}-wire.json'), observed, entry['value']['decision'])
        agent_rows[case] = dict(owner=trust['owner'], agent_deployment=event['deployment'],
                                twenty_deployment=enrollment['twenty_deployment'], root_task=row['root_task'],
                                company=enrollment['records'][resource]['company'], action=event['action'],
                                operation=event['context']['request'], decision=row['native_receipt_sha256'],
                                wire=row['wire_receipt_sha256'])
        twenty = entry['value']['decision']
        software_rows[case] = dict(owner=trust['owner'], agent_deployment=enrollment['agent_deployment'],
                                   twenty_deployment=twenty['deployment'], root_task=twenty['task'],
                                   company=twenty['resource'], action=twenty['action'],
                                   operation=observed['operation'], decision=digest(entry),
                                   wire=observed['wire']['http_sha256'], observer=digest(envelope))
        pairs[case] = dict(correlate(agent_rows[case], software_rows[case], owner=trust['owner']),
                           agent=row['agent'], execution=row['execution'], task=row['task'],
                           root_task=row['root_task'], delegated=delegated, operation=observed['operation'],
                           framework_run=digest(run['completion']), agent_audience=row['tool'])
    require(all(pair['state'] == 'LINKED' for pair in pairs.values()), 'native operation not fully supported')
    joined, software = agent_rows['delegated-b'], software_rows['delegated-b']
    require(joined['company'] == software_rows['root-a']['company'], 'unrelated control must use the same Company')
    controls = {
        'same_company_other_operation': correlate(joined, software_rows['root-a'], owner=trust['owner'])['state'],
        'missing_agent_source': correlate(None, software, owner=trust['owner'])['state'],
        'missing_twenty_source': correlate(joined, None, owner=trust['owner'])['state'],
        'conflicting_company_projection': correlate(
            joined, software | {'company': software_rows['root-b']['company']}, owner=trust['owner'])['state'],
    }
    try:
        correlate(joined, software, owner='0' * 64)
    except PermissionError:
        controls['cross_owner'] = 'REFUSED'
    require(controls == dict(same_company_other_operation='UNRELATED', missing_agent_source='UNKNOWN',
                             missing_twenty_source='UNKNOWN', conflicting_company_projection='UNKNOWN',
                             cross_owner='REFUSED'), 'investigation correlation controls differ')
    result = dict(source=enrollment['source'], evidence='VERIFIED_NATIVE_CAPTURE', current_authority='UNKNOWN',
                  investigation=pairs['delegated-b'], controls=controls, linked_reads=pairs,
                  model_calls=calls, remote_provider_calls=0, DRONA='OFFLINE')
    if comparison_seed is not None:
        seed = digest([comparison_seed, trust_pin])
        result['comparison'] = dict(cases=comparison_cases(seed, agent_rows, software_rows, trust['owner']),
                                    observed_at_ns=max(row['observed_ns'] for row in rows.values()))
    return result


def comparison_cases(seed, agents, software, owner):
    target, company = agents['delegated-b'], software['delegated-b']
    sibling = software['root-b']
    resources = {company['company']: 'Company A', sibling['company']: 'Company B'}
    roots = {company['root_task']: 'Root task A', sibling['root_task']: 'Root task B'}
    options = (
        ('linked', target, company),
        ('unrelated', target, software['root-a']),
        ('missing-agent', None, company),
        ('missing-twenty', target, None),
        ('conflicting', target, company | {'company': sibling['company']}),
    )

    def minimized(receipt):
        if receipt is None:
            return None
        return dict(operation=receipt['operation'], company=resources[receipt['company']],
                    root_task=roots[receipt['root_task']], native_receipt=receipt['decision'],
                    wire_receipt=receipt['wire'])

    cases = []
    for name, agent, crm in options:
        view = correlate(agent, crm, owner=owner)
        cases.append(dict(id=digest([seed, name])[:12], control=name, agent=minimized(agent),
                          twenty=minimized(crm), relation=view['state']))
    return sorted(cases, key=lambda case: case['id'])
