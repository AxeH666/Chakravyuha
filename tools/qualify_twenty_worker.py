"""Verify a native Twenty workflow job, its terminal state and business effect."""

import argparse
from contextlib import contextmanager
from datetime import datetime
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import os
from pathlib import Path
import re
import time
from uuid import uuid4

from chakravyuh.attempts import AttemptLedger
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT
from tools.qualify_twenty_business_permissions import assignment, check_member
from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab, data_record, identifier
from tools.twenty_principal_lab import inventory, run

CREATE_WORKFLOW = ('mutation Create($input:CreateCoreWorkflowInput!){'
                   'createCoreWorkflow(input:$input){id name statuses '
                   'lastPublishedCoreWorkflowVersionId}}')
VERSIONS = ('query Versions($input:CoreWorkflowsWithCurrentVersionsInput!){'
            'coreWorkflowsWithCurrentVersions(input:$input){workflow{id name statuses '
            'lastPublishedCoreWorkflowVersionId} versions{id label status} '
            'currentVersion{id label status trigger steps}}}')
CREATE_STEP = ('mutation Step($input:CreateCoreWorkflowVersionStepInput!){'
               'createCoreWorkflowVersionStep(input:$input){triggerDiff stepsDiff}}')
UPDATE_STEP = ('mutation UpdateStep($input:UpdateCoreWorkflowVersionStepInput!){'
               'updateCoreWorkflowVersionStep(input:$input){id name type settings valid nextStepIds}}')
UPDATE_TRIGGER = ('mutation UpdateTrigger($input:UpdateCoreWorkflowVersionTriggerInput!){'
                  'updateCoreWorkflowVersionTrigger(input:$input){__typename}}')
ACTIVATE = ('mutation Active($id:UUID!){activateCoreWorkflowVersion('
            'coreWorkflowVersionId:$id)}')
RUN = ('mutation Run($input:RunCoreWorkflowVersionInput!){'
       'runCoreWorkflowVersion(input:$input){workflowRunId}}')
RUN_STATE = ('query Run($id:UUID!){workflowRun(filter:{id:{eq:$id}}){id status '
             'enqueuedAt startedAt endedAt state stepLogs}}')
FIND_COMPANIES = ('query Find($name:String!){companies(filter:{name:{eq:$name}})'
                  '{edges{node{id name createdBy{source context}}}}}')
TERMINAL = {'COMPLETED', 'FAILED', 'STOPPED'}
DENIAL_CODES = {'FORBIDDEN', 'UNAUTHENTICATED', 'UNAUTHORIZED', 'BAD_USER_INPUT'}
DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')


def checked(condition, reason):
    if not condition:
        raise NativeRefusal(reason)


def graphql(lab, operation, query, variables, token, *, expect_denied=False, allow_scalar=False):
    status, body, _, elapsed = lab.request('POST', '/graphql',
        {'query': query, 'variables': variables}, token)
    errors = (body or {}).get('errors') or []
    codes = [entry.get('extensions', {}).get('code', '') for entry in errors]
    codes = [code if isinstance(code, str) and re.fullmatch('[A-Z_]{1,45}', code)
             else 'OTHER' for code in codes]
    record = data_record(body, operation)
    if expect_denied:
        good = ((status in (401, 403) and record is None) or
                (status == 200 and errors and record is None and
                 all(code in DENIAL_CODES for code in codes)))
        lab.step(operation=operation, http=status, errors=codes,
                 elapsed_ms=elapsed, check=good)
        checked(good, f'{operation} authorization denial unverified')
        return None
    good = (status == 200 and not errors and
            (isinstance(record, (dict, list)) or (allow_scalar and record is not None)))
    lab.step(operation=operation, http=status, errors=codes,
             elapsed_ms=elapsed, check=good)
    checked(good, f'{operation} native workflow operation differs')
    return record


def create_workflow(lab, owner, label):
    name = 'Workflow ' + label + ' ' + uuid4().hex[:8]
    row = graphql(lab, 'createCoreWorkflow', CREATE_WORKFLOW,
                  {'input': {'name': name}}, owner)
    checked(row.get('name') == name and row.get('id') and row.get('statuses') == ['DRAFT'],
            'created workflow identity differs')
    return {'id': identifier(row['id']), 'name': name}


def current_version(lab, owner, workflow):
    rows = graphql(lab, 'coreWorkflowsWithCurrentVersions', VERSIONS,
                   {'input': {'coreWorkflowIds': [workflow['id']]}}, owner)
    checked(isinstance(rows, list) and len(rows) == 1, 'workflow version listing differs')
    row = rows[0]
    checked(row['workflow']['id'] == workflow['id'], 'workflow identity differs')
    checked(row['currentVersion']['id'] and row['currentVersion']['label'],
            'workflow current version unavailable')
    return row


def add_record_step(lab, owner, workflow, name):
    created = graphql(lab, 'createCoreWorkflowVersionStep', CREATE_STEP,
                      {'input': {'coreWorkflowVersionId': workflow['version'],
                                 'stepType': 'CREATE_RECORD'}}, owner)
    checked(created.get('stepsDiff') is not None, 'workflow step creation differs')
    row = current_version(lab, owner, workflow)
    steps = row['currentVersion'].get('steps') or []
    checked(len(steps) == 1 and steps[0].get('type') == 'CREATE_RECORD',
            'workflow step identity differs')
    step = dict(steps[0])
    step['settings'] = {
        'outputSchema': {},
        'errorHandlingOptions': step['settings']['errorHandlingOptions'] | {
            'continueOnFailure': {'value': False}},
        'input': {'objectName': 'company', 'objectRecord': {'name': name}},
    }
    updated = graphql(lab, 'updateCoreWorkflowVersionStep', UPDATE_STEP,
                      {'input': {'coreWorkflowVersionId': workflow['version'], 'step': step}},
                      owner)
    checked(updated.get('id') == step['id'] and updated.get('type') == 'CREATE_RECORD'
            and updated.get('settings', {}).get('input', {}).get('objectRecord', {}).get('name')
            == name, 'workflow step settings differ')
    return identifier(step['id'])


def set_manual_trigger(lab, owner, workflow, step_id):
    trigger = {'name': 'Launch manually', 'type': 'MANUAL',
               'settings': {'outputSchema': {}}, 'nextStepIds': [step_id]}
    graphql(lab, 'updateCoreWorkflowVersionTrigger', UPDATE_TRIGGER,
            {'input': {'coreWorkflowVersionId': workflow['version'], 'trigger': trigger}},
            owner)
    row = current_version(lab, owner, workflow)
    current = row['currentVersion'].get('trigger') or {}
    checked(current.get('type') == 'MANUAL' and current.get('nextStepIds') == [step_id],
            'workflow trigger differs')


def activate(lab, owner, workflow):
    result = graphql(lab, 'activateCoreWorkflowVersion', ACTIVATE,
                     {'id': workflow['version']}, owner, allow_scalar=True)
    checked(result is True, 'workflow activation differs')
    row = current_version(lab, owner, workflow)
    checked(row['currentVersion'].get('status') == 'ACTIVE'
            and row['workflow'].get('lastPublishedCoreWorkflowVersionId') == workflow['version'],
            'workflow active state differs')


def start_run(lab, owner, workflow):
    row = graphql(lab, 'runCoreWorkflowVersion', RUN,
                  {'input': {'coreWorkflowVersionId': workflow['version'], 'payload': {}}},
                  owner)
    checked(row.get('workflowRunId'), 'workflow run was not accepted')
    return identifier(row['workflowRunId'])


def run_state(lab, owner, run_id):
    status, body, _, elapsed = lab.request('POST', '/graphql',
        {'query': RUN_STATE, 'variables': {'id': run_id}}, owner)
    errors = (body or {}).get('errors') or []
    row = data_record(body, 'workflowRun')
    checked(status == 200 and not errors and isinstance(row, dict)
            and row.get('id') == run_id, 'workflow run identity differs')
    lab.attempt.update(workflow_run_poll_elapsed_ms=elapsed)
    return row


def statuses(observed):
    unique = []
    for entry in observed:
        if not unique or unique[-1] != entry['status']:
            unique.append(entry['status'])
    return unique


def wait_status(lab, owner, run_id, expected, timeout):
    deadline = time.monotonic() + timeout
    observed = []
    while time.monotonic() < deadline:
        row = run_state(lab, owner, run_id)
        observed.append({key: row.get(key) for key in
                         ('status', 'enqueuedAt', 'startedAt', 'endedAt')})
        if row.get('status') == expected:
            lab.step(operation='workflow_run_' + expected.lower(), check=True,
                     polls=len(observed), statuses=statuses(observed))
            return row, observed
        if row.get('status') in TERMINAL:
            break
        time.sleep(0.25)
    lab.step(operation='workflow_run_' + expected.lower(), check=False,
             polls=len(observed), statuses=statuses(observed))
    raise NativeRefusal(f'workflow run did not reach {expected}')


def wait_terminal(lab, owner, run_id, timeout=90):
    deadline = time.monotonic() + timeout
    observed = []
    while time.monotonic() < deadline:
        row = run_state(lab, owner, run_id)
        observed.append({key: row.get(key) for key in
                         ('status', 'enqueuedAt', 'startedAt', 'endedAt')})
        if row.get('status') in TERMINAL:
            lab.step(operation='workflow_run_terminal', check=True,
                     polls=len(observed), statuses=statuses(observed))
            return row, observed
        time.sleep(0.25)
    lab.step(operation='workflow_run_terminal', check=False,
             polls=len(observed), statuses=statuses(observed))
    raise NativeRefusal('workflow run ended without a native terminal state')


def effect(run_row, workflow, step_id, name):
    state = run_row.get('state') or {}
    flow = state.get('flow') or {}
    trigger = flow.get('trigger') or {}
    steps = flow.get('steps') or []
    info = (state.get('stepInfos') or {}).get(step_id) or {}
    result = info.get('result') or {}
    created = result.get('createdBy') or {}
    good = (trigger.get('type') == 'MANUAL'
            and any(step.get('id') == step_id and step.get('type') == 'CREATE_RECORD'
                    and (step.get('settings') or {}).get('input', {}).get('objectName')
                    == 'company'
                    and (step.get('settings') or {}).get('input', {}).get('objectRecord', {})
                    .get('name') == name for step in steps)
            and info.get('status') == 'SUCCESS'
            and result.get('name') == name and result.get('id')
            and created.get('source') == 'MANUAL'
            and (created.get('context') or {}).get('workflowId') == workflow['id'])
    checked(good, 'workflow completed without the intended persisted effect')
    return {'id': identifier(result['id']), 'name': name}


def read_company(lab, owner, workflow, expected):
    connection = graphql(lab, 'companies', FIND_COMPANIES,
                         {'name': expected['name']}, owner)
    edges = connection.get('edges') if isinstance(connection, dict) else None
    checked(isinstance(edges, list), 'company readback shape differs')
    nodes = [edge.get('node') or {} for edge in edges]
    if not nodes:
        return 0
    node, = nodes
    created = node.get('createdBy') or {}
    checked(node.get('id') == expected['id'] and node.get('name') == expected['name']
            and created.get('source') == 'MANUAL'
            and (created.get('context') or {}).get('workflowId') == workflow['id'],
            'workflow business readback differs')
    lab.attempt.update(business_record_id=expected['id'])
    return 1


def timings(observed):
    def stamp(value):
        return datetime.fromisoformat(value.replace('Z', '+00:00')) if value else None
    rows = [entry for entry in observed if stamp(entry.get('enqueuedAt'))]
    if not rows:
        return {}
    enqueued = stamp(rows[0]['enqueuedAt'])
    started = next((stamp(entry['startedAt']) for entry in observed
                    if stamp(entry.get('startedAt'))), None)
    ended = next((stamp(entry['endedAt']) for entry in observed
                  if stamp(entry.get('endedAt'))), None)
    return {'queue_ms': round(((started or ended) - enqueued).total_seconds() * 1000, 3)
            if (started or ended) else None,
            'execution_ms': round((ended - started).total_seconds() * 1000, 3)
            if started and ended else None}


def worker_binding(lab):
    worker, = [row for row in lab.bindings if row['service'] == 'worker']
    return worker['id']


def worker_running(worker_id):
    return run(*DOCKER, 'inspect', '--format', '{{.State.Running}}', worker_id) == 'true'


def stop_worker(worker_id):
    run(*DOCKER, 'stop', worker_id)
    checked(not worker_running(worker_id), 'owned worker did not stop')


def start_worker(worker_id):
    run(*DOCKER, 'start', worker_id)
    checked(worker_running(worker_id), 'owned worker did not start')


def stable(bindings):
    return [{key: value for key, value in row.items() if key != 'started_at'}
            for row in bindings]


@contextmanager
def restricted_role(lab, owner, member, enrolled, role_id):
    original, = enrolled['roles']
    try:
        assignment(lab, owner, enrolled['member_id'], role_id)
        check_member(lab, member, enrolled, role_id)
        yield
    finally:
        assignment(lab, owner, enrolled['member_id'], original['id'])


def qualify(lab):
    accounts = private_json(lab.directory / 'accounts.json')
    enrollment = private_json(lab.directory / 'enrollment.json')
    checked(enrollment['deployment'] == lab.fixture, 'owned enrollment differs')
    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    checked(owner != member, 'distinct native principals required')
    enrolled = enrollment['principals']['business']
    original, = enrolled['roles']
    check_member(lab, member, enrolled, original['id'])

    success_name = 'worker-success-' + uuid4().hex[:10]
    success = create_workflow(lab, owner, 'success')
    success['version'] = identifier(current_version(lab, owner, success)['currentVersion']['id'])
    success_step = add_record_step(lab, owner, success, success_name)
    set_manual_trigger(lab, owner, success, success_step)
    activate(lab, owner, success)
    success_run = start_run(lab, owner, success)
    success_row, success_observed = wait_terminal(lab, owner, success_run)
    checked(success_row.get('status') == 'COMPLETED', 'workflow run did not complete')
    success_effect = effect(success_row, success, success_step, success_name)
    lab.step(operation='workflow_business_effect', check=True, exact_records=1)
    checked(read_company(lab, owner, success, success_effect) == 1,
            'workflow success record readback missing')
    lab.attempt.update(success_run={'statuses': statuses(success_observed),
                                    'enqueued': bool(success_row.get('enqueuedAt')),
                                    'terminal_status': success_row['status'],
                                    'job_started': bool(success_row.get('startedAt')),
                                    'ended': bool(success_row.get('endedAt')),
                                    **timings(success_observed)})

    recovery_name = 'worker-recovery-' + uuid4().hex[:10]
    recovery = create_workflow(lab, owner, 'recovery')
    recovery['version'] = identifier(current_version(lab, owner, recovery)['currentVersion']['id'])
    recovery_step = add_record_step(lab, owner, recovery, recovery_name)
    set_manual_trigger(lab, owner, recovery, recovery_step)
    activate(lab, owner, recovery)

    limited = lab.role(owner, 'Worker no-workflow ' + uuid4().hex[:8], user=True)
    with restricted_role(lab, owner, member, enrolled, limited):
        graphql(lab, 'createCoreWorkflow', CREATE_WORKFLOW,
                {'input': {'name': 'Denied worker ' + uuid4().hex[:8]}}, member,
                expect_denied=True)
        graphql(lab, 'coreWorkflowsWithCurrentVersions', VERSIONS,
                {'input': {'coreWorkflowIds': [success['id']]}}, member,
                expect_denied=True)
        graphql(lab, 'runCoreWorkflowVersion', RUN,
                {'input': {'coreWorkflowVersionId': success['version'], 'payload': {}}},
                member, expect_denied=True)
    check_member(lab, member, enrolled, original['id'])

    worker_id = worker_binding(lab)
    worker_before = [row for row in lab.bindings if row['service'] == 'worker'][0]
    try:
        stop_worker(worker_id)
        stopped = time.monotonic()
        recovery_run = start_run(lab, owner, recovery)
        down_row, down_observed = wait_status(lab, owner, recovery_run, 'ENQUEUED', 5)
        checked(not down_row.get('startedAt') and not down_row.get('endedAt'),
                'queued workflow unexpectedly started without its worker')
        checked(read_company(lab, owner, recovery, {'id': 'not-created', 'name': recovery_name}) == 0,
                'business effect appeared without the worker')
        lab.step(operation='worker_down_enqueued', check=True,
                 statuses=[entry['status'] for entry in down_observed])
    finally:
        if not worker_running(worker_id):
            start_worker(worker_id)
    started = time.monotonic()
    after_start = inventory(lab.fixture)
    worker_after = [row for row in after_start if row['service'] == 'worker'][0]
    checked(stable(after_start) == stable(lab.bindings)
            and worker_after['id'] == worker_before['id'],
            'owned deployment identity changed across worker recovery')
    recovery_row, recovery_observed = wait_terminal(lab, owner, recovery_run)
    checked(recovery_row.get('status') == 'COMPLETED', 'recovered workflow did not complete')
    recovery_effect = effect(recovery_row, recovery, recovery_step, recovery_name)
    lab.step(operation='workflow_business_effect_after_recovery', check=True,
             exact_records=1)
    checked(read_company(lab, owner, recovery, recovery_effect) == 1,
            'recovered workflow business effect missing')
    lab.attempt.update(recovery_run={
        'statuses': statuses(recovery_observed),
        'enqueued': bool(recovery_row.get('enqueuedAt')),
        'terminal_status': recovery_row['status'],
        'job_started': bool(recovery_row.get('startedAt')),
        'ended': bool(recovery_row.get('endedAt')),
        'worker_down_seconds': round(started - stopped, 3),
        'recovery_seconds': round(time.monotonic() - started, 3),
        'worker_id': worker_before['id'],
        'worker_started_at_before': worker_before['started_at'],
        'worker_started_at_after': worker_after['started_at'],
    })
    checked(stable(inventory(lab.fixture)) == stable(lab.bindings),
            'native deployment identity changed after recovery')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('twenty-worker', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_worker',
        directory=ROOT / '.local' / 'twenty-worker' / 'attempts')
    files = ('tools/qualify_twenty_worker.py', 'tools/qualify_twenty_principals.py',
             'tools/twenty_principal_lab.py', 'tools/application_profiles.py',
             'chakravyuh/attempts.py', 'chakravyuh/evidence.py',
             'chakravyuh/adapters/docker.py', 'docs/evidence/adapter-d1-twenty-baseline.json',
             'uv.lock')
    attempt.update(source_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest()
                                  for name in files})
    try:
        directory = args.directory.absolute()
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(lock, LOCK_EX | LOCK_NB)
            qualify(TwentyPrincipalLab(directory, attempt))
        finally:
            os.close(lock)
        attempt.finish('SCOPED_PASS')
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()