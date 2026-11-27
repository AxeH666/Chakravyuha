"""Qualify a fixed worker CPU budget without changing a signed deployment."""

from concurrent.futures import ThreadPoolExecutor
import time
from uuid import uuid4

from chakravyuh.adapters.workload import check as check_signature, sign
from chakravyuh.evidence import digest
from tools import qualify_twenty_worker as native
from tools.qualify_docker_observation import write
from tools.qualify_twenty_ingress import check
from tools.qualify_twenty_network_pressure import counts, cpu_state, exact_effect
from tools.qualify_twenty_principals import identifier
from tools.twenty_response_probe import PRESSURE_READBACK_DOMAIN

CPU_LIMIT = {'nano_cpus': 250_000_000, 'cpu_max': '25000 100000'}
WORKFLOW_QUERIES = (native.CREATE_WORKFLOW, native.VERSIONS, native.CREATE_STEP, native.UPDATE_STEP,
                    native.UPDATE_TRIGGER, native.ACTIVATE, native.RUN, native.RUN_STATE)
DOMAIN = b'CHAKRAVYUH-TWENTY-GUARDED-PRESSURE-v1\0'
READBACK_FIELDS = {'schema', 'workspace', 'origin_sha256', 'registration_sha256', 'credential',
                   'effects_sha256', 'checkpoint_sha256', 'count', 'recorded_ns'}


def qualify_pressure(lab, account, enrollment):
    worker, = (row['binding'] for row in enrollment['components'] if row['id'] == 'worker')
    worker_id = worker['id']
    check(lab.native_bindings() == lab.bindings and worker['cpu'] == CPU_LIMIT['nano_cpus']
          and cpu_state(worker_id) == CPU_LIMIT, 'qualified worker budget differs')
    token = lab.login(account)['token']
    workflow = native.create_workflow(lab, token, 'guarded-pressure')
    workflow['version'] = identifier(native.current_version(lab, token, workflow)['currentVersion']['id'])
    name = 'Guarded workflow ' + uuid4().hex[:12]
    step = native.add_record_step(lab, token, workflow, name)
    native.set_manual_trigger(lab, token, workflow, step)
    native.activate(lab, token, workflow)
    runs = []
    effects = []

    def submit():
        return native.start_run(lab, token, workflow)

    def sample(run_id):
        row = native.graphql(lab, 'workflowRun', native.RUN_STATE, {'id': run_id}, token)
        check(isinstance(row, dict) and row.get('id') == run_id, 'sampled workflow identity differs')
        return row['status']

    def observe(run_id):
        terminal, polls = native.wait_terminal(lab, token, run_id)
        observed = {'id': run_id, 'status': terminal['status'], 'polls': len(polls)}
        runs.append(observed)
        lab.attempt.update(guarded_pressure_runs=runs)
        check(observed['status'] == 'COMPLETED', 'guarded worker run did not complete')
        effect = native.effect(terminal, workflow, step, name)
        exact_effect(lab, token, effect, workflow)
        effects.append(effect)

    observe(submit())
    slots = [{'slot': index, 'submission': 'pending', 'sample': 'pending'} for index in range(1, 7)]
    lab.attempt.update(guarded_pressure_slots=slots)
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(submit) for _ in range(6)]
        sample_futures = []
        for slot, future in zip(slots, futures):
            try:
                slot['id'] = future.result()
            except Exception as error:
                slot.update(submission='failed', submission_error=type(error).__name__, sample='unavailable')
            else:
                slot['submission'] = 'accepted'
                sample_futures.append((slot, pool.submit(sample, slot['id'])))
            lab.attempt.update(guarded_pressure_slots=slots)
        for slot, future in sample_futures:
            try:
                slot['sample'] = future.result()
            except Exception as error:
                slot.update(sample='failed', sample_error=type(error).__name__)
            lab.attempt.update(guarded_pressure_slots=slots)
    successful = [slot for slot in slots if slot['submission'] == 'accepted' and slot['sample'] != 'failed']
    sampled = counts([slot['sample'] for slot in successful])
    lab.attempt.update(guarded_pressure_sample=sampled)
    check(len(successful) == 6 and len({slot['id'] for slot in successful}) == 6, 'guarded pressure cohort is incomplete')
    check(sampled.get('ENQUEUED', 0) + sampled.get('RUNNING', 0) > 0, 'no queued or running workload sampled')
    check(cpu_state(worker_id) == CPU_LIMIT, 'live worker cgroup budget differs')
    for slot in successful:
        observe(slot['id'])
    observe(submit())
    check(len({row['id'] for row in effects}) == len(effects) == 8 and cpu_state(worker_id) == CPU_LIMIT
          and lab.native_bindings() == lab.bindings, 'worker effect or bootstrap identity changed')
    pressure = {'worker': worker, 'effective_cpu': CPU_LIMIT, 'workflow': workflow['id'],
                'bootstrap_registration_sha256': lab.attempt.value['registration_sha256'],
                'runs': runs, 'effects': effects, 'mid_statuses': sampled, 'slots': slots}
    write(lab.directory / 'guarded-pressure-bootstrap.json', pressure)
    return pressure


def verified_readback(readback, public, trial, registration_sha256, effects, now):
    value = check_signature(readback, public, PRESSURE_READBACK_DOMAIN, READBACK_FIELDS)
    grant = trial['grant']['value']
    return (value == {'schema': 'twenty-pressure-readback-v1', 'workspace': grant['workspace'],
                      'origin_sha256': grant['origin_sha256'], 'registration_sha256': registration_sha256,
                      'credential': grant['sibling'], 'effects_sha256': digest(effects),
                      'checkpoint_sha256': digest(trial['checkpoint']), 'count': 8,
                      'recorded_ns': value['recorded_ns']}
          and type(value['recorded_ns']) is int
          and trial['checkpoint']['value']['recorded_ns'] <= value['recorded_ns'] <= now
          and now - value['recorded_ns'] <= 120_000_000_000)


def verify_persisted_effects(runtime, trial, pressure):
    worker, = (row['binding'] for row in runtime.registration['value']['components'] if row['id'] == 'worker')
    check(worker == pressure['worker'] and runtime.current_origin() == runtime.origin
          and cpu_state(worker['id']) == CPU_LIMIT, 'signed worker budget did not survive guarded activation')
    write(runtime.inputs / 'pressure-reference.json', {'effects': pressure['effects'],
                                                     'checkpoint_sha256': digest(trial['checkpoint'])})
    readback = runtime.native_call('readback', 'pressure-readback')
    public = runtime.response_keys['verifier'].public_key()
    check(verified_readback(readback, public, trial, digest(runtime.registration), pressure['effects'], time.time_ns())
          and runtime.current_origin() == runtime.origin and cpu_state(worker['id']) == CPU_LIMIT,
          'independent pressure readback or worker binding differs')
    envelope = sign({'schema': 'twenty-guarded-pressure-v1', 'bootstrap': pressure,
                     'response_trial_sha256': digest(trial), 'readback': readback}, runtime.owner, DOMAIN)
    write(runtime.state / 'worker-pressure.json', envelope)
    runtime.attempt.update(guarded_pressure_sha256=digest(envelope), guarded_pressure_verified_effects=8)
