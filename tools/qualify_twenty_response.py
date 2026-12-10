"""Run distinct native revocation and lost-reply trials on the owned Twenty origin."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import sqlite3
import time
import uuid

from chakravyuh.adapters import credential_response as response
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from chakravyuh.response_broker import BrokerDenied
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_ingress import check, snapshot
from tools.twenty_ingress_lab import call, verify_origin
from tools.twenty_principal_lab import attempt_for
from tools.twenty_response_lab import ResponseLab, WriterTransport


def wait_for(check_ready, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check_ready():
            return
        time.sleep(.25)
    raise RuntimeError('native role did not become ready')


def expected_refusal(operation):
    try:
        operation()
    except BrokerDenied:
        return True
    raise RuntimeError('credential request should have been refused')


def native_trial(lab, setup, target, *, lose_reply, changed_origin=False, elapsed=False, site_broker=None):
    from chakravyuh.authority_clock import DeadlineEpoch
    public = lab.setup_response(setup, target, changed_origin=changed_origin, elapsed=elapsed)
    endpoint = '/rest/companies/' + lab.binding['company']
    startup = []

    def ready():
        row = lab.probe('client-a', 'edge', endpoint, '--credential', 'target')
        startup.append(row)
        lab.attempt.update(startup_checks=startup)
        return row['status'] == 200 and row['exact_company']

    wait_for(ready, 20)
    attempt = lab.attempt
    transport = WriterTransport(lab, lose_reply=lose_reply)
    # Warm only the read-only writer status interface. Record each attempt.
    status_ready = []
    def writer_ready():
        result = transport.call('status', {'request_id': '0' * 64})
        status_ready.append(result['status'])
        attempt.update(writer_startup=status_ready)
        return result['status'] == 403 and result['payload'] == {'error': 'writer request refused'}

    wait_for(writer_ready, 12)
    outsider = transport.call('dispatch', {}, role='outsider')
    check(outsider == {'status': 403, 'payload': {'error': 'writer role denied'}},
          'non-broker role reached the credential dispatcher')
    clock = DeadlineEpoch() if elapsed else None
    if elapsed:
        lab.deadline_clock = clock
        lab.issue_elapsed_grant(clock, transport)
    event_reply = lab.probe('client-b', 'edge', endpoint, '--credential', 'target')
    attempt.update(mismatch=event_reply, outsider=outsider)
    check(event_reply['status'] == 403 and event_reply['body_bytes'] == 0
          and event_reply['correlation'], 'fresh attributable read denial required')
    entries = lab.ingress_entries()
    matches = [event for event in entries
               if event['value']['decision']['event_id'] == event_reply['correlation']]
    check(len(matches) == 1, 'unique attributed violation required')
    event = matches[0]
    write(lab.inputs / 'preflight-input.json', {'grant': lab.grant, 'event': event})
    before = lab.native_call('readback', 'preflight')
    preflight = before['preflight']
    attempt.update(preflight=before)
    keys = {name: public[name] for name in ('owner', 'witness', 'operator', 'receipt', 'verifier')}

    def open_broker():
        path = lab.state / 'broker.sqlite'
        options = dict(
            active_grant=lambda: private_json(lab.inputs / 'active-grant.json'),
            key=lab.response_keys['broker'], keys=keys, transport=transport, deadline_clock=clock,
        )
        if site_broker is not None:
            return site_broker(lab, path, **options)
        return response.CredentialBroker(path, **options)

    broker = open_broker()
    refusals = {}
    try:
        intent = {'action': 'revoke_registered_credential', 'grant_id': digest(lab.grant),
                  'event_id': broker.ingest(event), 'preflight_id': broker.ingest(preflight)}
        request_id = broker.propose(intent)['request_id']
        described = broker.describe(request_id)['intent']
        check(described['origin_sha256'] == digest(lab.origin)
              and described['credential'] == target['id']
              and described['workspace'] == lab.enrollment['workspace_id'],
              'operator preview did not match the enrolled credential')
        attempt.update(operator_preview=described)
        wrong = broker.propose(intent | {'grant_id': '0' * 64})
        check(wrong['state'] == 'denied', 'foreign target was accepted')
        refusals['wrong_target'] = True
        check(broker.execute(request_id)['state'] == 'awaiting_approval' and transport.count == 0,
              'missing approval unexpectedly dispatched')
        refusals['missing_approval'] = True
        approval_value = {'request_id': request_id, 'policy': response.POLICY_ID,
                          'expires_ns': time.time_ns() + 50_000_000_000}
        operator = lab.response_keys['operator']
        refusals['wrong_signer'] = expected_refusal(lambda: broker.approve(request_id, sign(
            approval_value, lab.owner, response.APPROVAL_DOMAIN)))
        refusals['wrong_request'] = expected_refusal(lambda: broker.approve(request_id, sign(
            approval_value | {'request_id': wrong['request_id']},
            operator, response.APPROVAL_DOMAIN)))
        refusals['expired_approval'] = expected_refusal(lambda: broker.approve(request_id, sign(
            approval_value | {'expires_ns': time.time_ns() - 1},
            operator, response.APPROVAL_DOMAIN)))
        approval = sign(approval_value, operator, response.APPROVAL_DOMAIN)
        check(broker.approve(request_id, approval)['state'] == 'approved', 'valid approval not applied')
        refusals['approval_replay'] = expected_refusal(lambda: broker.approve(request_id, approval))
        attempt.update(refusals=refusals)
        if changed_origin:
            outcome = broker.execute(request_id)
            check(transport.count == 1 and transport.last_response == 403
                  and outcome['result']['effect'] == 'unknown',
                  'writer accepted a changed origin')
            again = lab.native_call('readback', 'preflight')
            with sqlite3.connect(lab.state / 'writer-journal' / 'credential.sqlite') as db:
                check(db.execute('SELECT count(*) FROM claims').fetchone()[0] == 0,
                      'changed origin produced a writer claim')
            lab.retire()
            attempt.update(changed_origin_refused=True, still_active=again, dispatch=outcome)
            return outcome
        with ThreadPoolExecutor(max_workers=1) as tasks:
            work = tasks.submit(lab.native_call, 'business', 'business')
            wait_for(lambda: (lab.business_progress / 'start.json').exists(), 8)
            check(lab.current_origin() == lab.origin,
                  'owner origin binding changed before dispatch')
            dispatched_at = time.monotonic_ns()
            dispatched = broker.execute(request_id)
            ended_at = time.monotonic_ns()
            attempt.update(dispatch=dispatched, transport_attempts=transport.count,
                           dispatch_elapsed_ms=(ended_at - dispatched_at) / 1e6)
            if elapsed:
                attempt.update(broker_epoch_invalidated=clock.nonce is None)
            expected_state = 'executing' if lose_reply else 'executed'
            check(dispatched['state'] == expected_state and transport.count == 1,
                  'unexpected credential dispatch state')
            if lose_reply:
                lab.check_owner('workload', lab.containers['writer'])
                call('restart', '--timeout', '3', lab.containers['writer'], timeout=10)
                broker.db.close()
                if elapsed:
                    clock.close()
                    clock = lab.deadline_clock = DeadlineEpoch()
                broker = open_broker()
                writer_ready()
            receipt = transport.status(request_id)
            check(transport.call('dispatch', transport.last_ticket)['status'] == 403,
                  'writer replay was not refused')
            check(transport.status(request_id) == receipt and transport.count == 1,
                  'writer receipt changed after replay')
            check(broker.execute(request_id)['state'] == expected_state and transport.count == 1,
                  'broker replay attempted another dispatch')
            attempted = broker.reconcile(request_id)
            check(attempted['result']['effect'] == 'unknown', 'native status alone granted success')
            business_result = work.result()
        write(lab.inputs / 'proof-input.json', {'receipt': receipt,
                                               'business': business_result['receipt']})
        verified = lab.native_call('readback', 'verify')
        attempt.update(verifier_observations=verified['observations'], business=business_result)
        check(lab.current_origin() == lab.origin,
              'owner origin binding changed during response')
        result = broker.reconcile(request_id, verified['proof'])
        check(result['state'] == 'verified'
              and result['result']['effect'] == 'native_credential_revocation_verified',
              'independent native effect verification failed')
        duration_ms = (time.monotonic_ns() - dispatched_at) / 1e6
        lab.retire()
        payload = {
            'schema': 'twenty-native-credential-trial-v1',
            'grant': lab.grant, 'event': event, 'preflight': preflight, 'approval': approval,
            'ingress': snapshot(entries),
            'ticket': transport.last_ticket, 'intent': intent, 'business': business_result['receipt'],
            'receipt': receipt, 'proof': verified['proof'], 'result': result,
            'journal': broker.journal(), 'checkpoint': broker.journal_checkpoint(),
        }
        write(lab.state / 'credential-trial.json', payload)
        write(lab.state / 'owner-trust.json', {
            'keys': {name: key.public_bytes_raw().hex() for name, key in public.items()},
            'checkpoint_sha256': digest(payload['checkpoint']),
            'ingress_tail': payload['ingress']['tail'],
        })
        with sqlite3.connect(lab.state / 'writer-journal' / 'credential.sqlite') as db:
            native_claims = db.execute('SELECT count(*) FROM claims WHERE receipt IS NOT NULL').fetchone()[0]
        check(native_claims == 1, 'exactly one completed native writer claim required')
        attempt.update(result=result, verification_elapsed_ms=duration_ms,
                       native_writer_claims=native_claims,
                       trial_sha256=sha256((lab.state / 'credential-trial.json').read_bytes()).hexdigest())
        return result
    finally:
        broker.db.close()


def observed_trial(state, enrollment, origin, accounts, setup, case, *, elapsed=False):
    state.mkdir(mode=0o700)
    attempt = attempt_for(case, state / 'attempts')
    paths = ('chakravyuh/adapters/credential_response.py', 'runtime/twenty_credential_writer.py',
             'tools/twenty_response_lab.py', 'tools/twenty_response_probe.py',
             'tools/qualify_twenty_response.py', 'tools/twenty_ingress_lab.py',
             'chakravyuh/adapters/application_ingress.py', 'chakravyuh/response_broker.py',
             'runtime/twenty_ingress.py', 'chakravyuh/decision_log.py', 'policy/twenty/ingress.rego')
    attempt.update(private_origin=origin, response_source_sha256={
        path: sha256((ROOT / path).read_bytes()).hexdigest() for path in paths
    })
    lab = ResponseLab(state, enrollment, origin, attempt)
    result, error = None, None
    try:
        if case == 'provision':
            result = lab.provision(accounts, elapsed=elapsed)
        else:
            target = setup['keys']['excluded' if case == 'changed-origin' else case]
            result = native_trial(lab, setup, target, lose_reply=case == 'lost',
                                  changed_origin=case == 'changed-origin', elapsed=elapsed)
        return result
    except Exception as caught:
        error = caught
        raise
    finally:
        if getattr(lab, 'deadline_clock', None) is not None:
            lab.deadline_clock.close()
        errors, remaining = lab.close()
        cleaned = not errors and remaining is not None and not any(
            item for resources in remaining.values() for item in resources.values())
        attempt.finish('PASS' if result is not None and cleaned else 'FAIL',
                       error_type=type(error).__name__ if error else None,
                       cleanup_errors=errors, cleanup_remaining=remaining)
        print(f'{case} credential attempt {attempt.attempt_id}', flush=True)
        if not cleaned and error is None:
            raise RuntimeError('credential lab cleanup unverified')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    parser.add_argument('--elapsed', action='store_true', help='require fresh broker and writer clock challenges')
    arguments = parser.parse_args()
    fixture = arguments.fixture.absolute()
    enrollment = private_json(fixture / 'enrollment.json')
    accounts = private_json(fixture / 'accounts.json')
    expected = private_json(fixture / 'origin-private.json')
    origin = verify_origin(enrollment, expected['network'])
    check(origin == expected, 'private origin differs from the enrolled deployment')
    run = ROOT / '.local' / 'twenty-response' / uuid.uuid4().hex
    run.mkdir(parents=True, mode=0o700)
    print(f'Credential response owner state {run.name}', flush=True)
    setup = observed_trial(run / 'provision', enrollment, origin, accounts, None, 'provision', elapsed=arguments.elapsed)
    for case in ('changed-origin', 'normal', 'lost'):
        observed_trial(run / case, enrollment, origin, accounts, setup, case, elapsed=arguments.elapsed)
    check(verify_origin(enrollment, expected['network']) == expected, 'native origin changed')


if __name__ == '__main__':
    main()
