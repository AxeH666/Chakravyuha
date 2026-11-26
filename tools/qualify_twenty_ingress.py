"""Qualify one native Twenty read route and its signed ingress witness."""

import argparse
from hashlib import sha256
from pathlib import Path
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import incident_report
from chakravyuh.adapters import application_ingress as ingress, docker
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.twenty_ingress_lab import IngressLab, call, private_origin, verify_origin
from tools.twenty_principal_lab import attempt_for
from tools.verify_twenty_ingress import verify


def check(condition, description):
    if not condition:
        raise RuntimeError(description)


def snapshot(entries):
    return {'entries': entries, 'tail': {
        'count': len(entries), 'head': incident_report.digest(entries[-1]) if entries else '0' * 64,
    }}


def export(lab, receipt):
    entries = lab.ingress_entries()
    event_id = receipt['correlation']
    cited = [row['value']['decision'] for row in entries
             if row['value']['decision']['event_id'] == event_id]
    check(len(cited) == 1, 'unique correlated witness event required')
    event = cited[0]
    check(event['credential'] == lab.enrollment['keys']['target']['id']
          and event['presented_workload'] == lab.roles['client-b']
          and event['enrolled_workload'] == lab.roles['client-a']
          and event['verdict'] == 'workload_mismatch',
          'workload violation did not match the native probe')
    observation_key, report_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    access = incident_report.observation({
        'sequence': 1, 'previous': '0' * 64, 'recorded_ns': receipt['observed_ns'],
        'correlation': event_id, 'status': receipt['status'],
        'in_scope_bytes': 0, 'out_of_scope_bytes': 0, 'classification': 'no_record',
    }, observation_key)
    sources = {
        'ingress': ingress.source(lab.witness.public_key()),
        'response': incident_report.Source(observation_key.public_key(),
            incident_report.OBSERVATION_DOMAIN, 'request', incident_report.validate_observation),
    }
    snapshots = {'ingress': snapshot(entries), 'response': snapshot([access])}
    tails = {name: value['tail'] for name, value in snapshots.items()}
    report = incident_report.build(lab.binding['incident'], snapshots, sources, report_key)
    pub = report_key.public_key()
    trust = {'report': pub.public_bytes_raw().hex(), **{
        name: source.key.public_bytes_raw().hex() for name, source in sources.items()}}
    check(verify(report, trust, tails), 'public report verification failed')
    for name, value in {
        'incident.json': report, 'tails.json': tails,
        'trust.json': trust,
    }.items():
        write(lab.state / name, value)
    return {'incident_id': lab.binding['incident'], 'event_id': event_id,
            'revision': ingress.revision(lab.binding), 'signed_requests': len(entries),
            'report_sha256': sha256((lab.state / 'incident.json').read_bytes()).hexdigest()}


def verify_topology(lab):
    expected = {
        'policy': {lab.networks['policy']},
        'authorizer': {lab.networks['policy'], lab.networks['decisions']},
        'edge': {lab.networks['clients'], lab.networks['decisions'], lab.origin['network']},
        'client-a': {lab.networks['clients']},
        'client-b': {lab.networks['clients']},
        'verifier': {lab.origin['network']},
    }
    engine = docker.Engine()
    for role, cid in lab.containers.items():
        info = engine.inspect('workload', cid)
        native = info['HostConfig']
        actual = {n['NetworkID'] for n in info['NetworkSettings']['Networks'].values()}
        check(actual == expected[role] and not any(info['NetworkSettings']['Ports'].values())
              and native['ReadonlyRootfs'] and not native['Privileged']
              and native['CapDrop'] == ['ALL'] and info['State']['Running']
              and all(m['Destination'] != '/var/run/docker.sock' for m in info['Mounts']),
              'unexpected client or controller runtime authority')
    for net in lab.networks.values():
        check(engine.inspect('network', net)['Internal'], 'pilot segment is not internal')


def qualify(lab):
    lab.start()
    verify_topology(lab)
    results = {}
    path = '/rest/companies/' + lab.binding['company']
    startup = []
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        row = lab.probe('client-a', 'edge', path, '--credential', 'target')
        startup.append(row)
        lab.attempt.update(startup_checks=startup)
        if row['status'] == 200 and row['exact_company']:
            break
        time.sleep(.25)
    else:
        raise RuntimeError('protected route did not become ready')

    def probe(name, role, mode, url, *args):
        value = lab.probe(role, mode, url, *args)
        results[name] = value
        lab.attempt.update(checks=results)
        return value

    def allowed(name, role, mode, key):
        row = probe(name, role, mode, path, '--credential', key)
        check(row['status'] == 200 and row['exact_company'], name + ' exact row unavailable')

    def denied(name, role, url, *args, statuses=(403,)):
        row = probe(name, role, 'edge', url, *args)
        check(row['status'] in statuses and not row['has_business_data'], name + ' denial unverified')
        return row

    allowed('native_target_baseline', 'verifier', 'native', 'target')
    allowed('native_sibling_baseline', 'verifier', 'native', 'sibling')
    allowed('native_unrelated_bearer', 'verifier', 'native', 'unrelated')
    allowed('correct_workload', 'client-a', 'edge', 'target')
    allowed('sibling', 'client-b', 'edge', 'sibling')
    mismatch = denied('different_workload', 'client-b', path, '--credential', 'target')
    check(mismatch.get('correlation') and mismatch['body_bytes'] == 0,
          'mismatch requires a correlated empty body')
    forgery = denied('forged_identity', 'client-b', path, '--credential', 'target',
                      '--forged-certificate', lab.fingerprints['client-a'])
    check(forgery.get('correlation') not in (None, mismatch['correlation'], 'f' * 32),
          'forgery did not retain trusted attribution')
    denied('omitted_credential', 'client-b', path)
    denied('unenrolled_native_bearer', 'client-a', path, '--credential', 'unrelated')
    denied('ambiguous_credential', 'client-a', path, '--credential', 'target',
           '--ambiguous', statuses=(400, 403))
    denied('path_variants', 'client-a', path + '?extra=1', '--credential', 'target')
    denied('different_route', 'client-a', '/metadata', '--credential', 'target')
    denied('wrong_method', 'client-a', path, '--credential', 'target', '--method', 'PATCH')
    without = probe('missing_certificate', 'client-a', 'edge', path, '--credential',
                    'target', '--no-certificate')
    check(without['status'] is None and 'transport_error' in without,
          'missing certificate did not fail TLS')

    for target, port in ((lab.origin['server_ip'], 3000),
                         ('host.docker.internal', int(lab.enrollment['deployment']['origin'].split(':')[-1]))):
        direct = lab.probe('client-b', 'reachable', '--destination', target, '--port', str(port))
        results.setdefault('direct_origin', []).append(direct)
        lab.attempt.update(checks=results)
        check(not direct['reachable'], 'untrusted peer reached the native origin')
    allowed('sibling_after_denials', 'client-b', 'edge', 'sibling')
    allowed('native_key_still_valid', 'verifier', 'native', 'target')

    policy_id = lab.containers['policy']
    lab.check_owner('workload', policy_id)
    call('pause', policy_id)
    try:
        denied('policy_unavailable', 'client-a', path, '--credential', 'target', statuses=(503,))
        allowed('business_during_policy_unavailable', 'verifier', 'native', 'unrelated')
    finally:
        call('unpause', policy_id)
    allowed('sibling_after_policy_recovery', 'client-b', 'edge', 'sibling')

    lab.install_binding(lab.binding | {'enabled': False})
    denied('retired_binding', 'client-a', path, '--credential', 'target')
    # The signer still owns this capture and makes no production credential change.
    return export(lab, mismatch)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    parser.add_argument('--business-session', type=Path,
                        help='private renewed session for the enrolled Member control')
    args = parser.parse_args()
    directory = args.fixture.absolute()
    enrollment = private_json(directory / 'enrollment.json')
    if args.business_session:
        session = private_json(args.business_session)
        if set(session) != {'token', 'expiresAt'} or ingress.expiry_ns(session['expiresAt']) <= time.time_ns():
            raise ValueError('current owner-provisioned Member session required')
        enrollment['principals']['business']['session'] = session
    state = ROOT / '.local' / 'twenty-ingress' / uuid.uuid4().hex
    state.mkdir(parents=True, mode=0o700)
    attempt = attempt_for('qualify_twenty_ingress', state / 'attempts')
    paths = (
        'chakravyuh/adapters/application_ingress.py', 'runtime/twenty_ingress.py',
        'policy/twenty/api.rego', 'policy/twenty/ingress.rego',
        'tools/twenty_ingress_lab.py', 'tools/twenty_ingress_config.py',
        'tools/twenty_ingress_probe.py', 'tools/qualify_twenty_ingress.py',
        'tools/verify_twenty_ingress.py',
    )
    attempt.update(state=state.name, scope=enrollment['deployment'], ingress_source_sha256={
        path: sha256((ROOT / path).read_bytes()).hexdigest() for path in paths
    })
    lab, error, result = None, None, None
    try:
        record = directory / 'origin-private.json'
        if record.exists():
            retained = private_json(record)
            origin = verify_origin(enrollment, retained['network'])
            check(retained == origin, 'private origin changed')
        else:
            origin = private_origin(directory, enrollment, state)
            write(record, origin)
        attempt.update(private_origin=origin)
        lab = IngressLab(state, enrollment, origin, attempt)
        result = qualify(lab)
        attempt.update(export=result)
    except Exception as caught:
        error = caught
        raise
    finally:
        errors, remaining = lab.close() if lab else ([], {})
        cleanup_complete = remaining is not None and not errors and not any(
            value for row in remaining.values() for value in row.values())
        attempt.finish('PASS' if result and cleanup_complete else 'FAIL',
            error_type=type(error).__name__ if error else None,
            cleanup_errors=errors, cleanup_remaining=remaining)
        print(f'Ingress attempt {attempt.attempt_id} in {state.name}')
        if not cleanup_complete and error is None:
            raise RuntimeError('ingress cleanup unverified')


if __name__ == '__main__':
    main()
