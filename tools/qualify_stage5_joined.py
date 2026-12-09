"""Qualify one fresh owner-scoped software/agent investigation on synthetic systems."""

import argparse
from hashlib import sha256
from functools import partial
import json
import os
from pathlib import Path
import secrets
import socket
import time
import traceback

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import demo_native, runtime
from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.demo_proof import require
from chakravyuh.evidence import authentic, digest, signed
from chakravyuh.twenty_task_proof import inspect_response
from tools.agent_api_lab import Native
from tools.agent_local_model import LocalModel
from tools.agent_packages import inventory
from tools.agent_report_capture import read
from tools.application_profiles import private_json, save_private
from tools.qualification_clock import preflight
from tools.qualify_docker_observation import write
from tools.qualify_stage5_agent_projection import CASES, IMAGE, build_archive, check_reader
from tools.qualify_twenty_principals import TwentyPrincipalLab, data_record
from tools.qualify_twenty_segmented_origin import retire
from tools.stage5_joined_evidence import ENROLLMENT_DOMAIN, OBSERVATION_DOMAIN, verify
from tools.twenty_ingress_lab import IngressLab, call
from tools.twenty_principal_lab import attempt_for, inventory as twenty_inventory
from tools.twenty_task_lab import check_isolation, inspected_origin, prepare


CLIENTS = {'client-a': ('target',), 'client-b': ('sibling',)}
RESOURCES = {'customer_a': ('service-a', 'client-a'), 'billing_b': ('service-b', 'client-b')}
READ_TIMEOUT_SECONDS = 8


class JoinedTwenty(IngressLab):
    direct_verifier = False
    include_member_probe = False

    def client_keys(self):
        return CLIENTS

    def configure_binding(self):
        self.binding.update(schema='twenty-task-binding-v1', incident=self.incident, tasks={})
        for resource, (actor, role) in RESOURCES.items():
            key = self.enrollment['keys'][CLIENTS[role][0]]
            root = self.roots[actor]
            record = self.records[resource]
            expires = min(root['expires_ns'], ingress.expiry_ns(key['expiresAt']))
            self.binding['tasks'][key['id']] = dict(id=root['task'], company=record['company'], expires_ns=expires)
            record.update(root_task=root['task'], expires_ns=expires,
                          credential=key['id'], workload=self.roles[role])

    def read_company(self, case, resource, binding, native, enrollment_pin, observer, output):
        """Relay only the exact Company read authorized by the native agent tool gate."""
        _, role = RESOURCES[resource]
        record = self.records[resource]
        container = self.containers[role]

        def allowed(dispatch, packet, agent_wire):
            observation = authentic(agent_wire, native.observer.public_key())
            require(observation['case'] == case and observation['status'] == 200
                    and observation['resource'] == resource, 'unexpected authorized task')
            native.guard()
            self.check_owner('workload', container)
            start = time.time_ns()
            expires = min(binding['expires_ns'], record['expires_ns'])
            require(start + READ_TIMEOUT_SECONDS * 1_000_000_000 < expires, 'insufficient current task lifetime')
            raw = json.loads(call('exec', container, 'python', '-m', 'chakravyuh.twenty_task_wire',
                                  record['company'], timeout=READ_TIMEOUT_SECONDS))
            end = time.time_ns()
            write(output / f'twenty-{case}-wire.json', raw)
            wire = inspect_response(raw, record['company'], record['record_sha256'])
            native.guard()
            require(end < expires and wire['status'] == 200, 'Twenty did not serve the Company within the task lifetime')
            proof = signed(dict(enrollment=enrollment_pin, operation=digest(packet), dispatch=digest(dispatch),
                                agent_wire=digest(agent_wire), resource=resource, wire=wire,
                                start_ns=start, end_ns=end), observer, domain=OBSERVATION_DOMAIN)
            write(output / f'twenty-{case}.json', proof)
            return dict(status=wire['status'], resource=resource, record_digest=wire['record'])

        return allowed


def records_for(prepared, enrollment, attempt):
    source = private_json(prepared / 'prepared.json')
    deployment = enrollment['deployment']
    require(source['deployment'] == deployment['deployment_id'] and source['workspace'] == enrollment['workspace_id'],
            'prepared Twenty workspace differs from native enrollment')
    native = TwentyPrincipalLab(prepared / 'fixture', attempt)
    records = {}
    for resource, (_, role) in RESOURCES.items():
        expected = source['companies'][resource]
        key = enrollment['keys'][CLIENTS[role][0]]
        status, body = native.rest('GET', '/rest/companies/' + expected['id'], key['token'])
        result = data_record(body, 'company')
        require(status == 200 and result['id'] == expected['id'] and result['name'] == expected['name'],
                'native Twenty Company readback differs')
        records[resource] = dict(company=expected['id'], record_sha256=digest(result))
    require(len({entry['company'] for entry in records.values()}) == len(records), 'aliased Companies')
    return records


def run_investigation(output, native, model, source, attempt, joined, *, follow_up=None):
    native.start()
    joined.roots, joined.incident = native.workers, secrets.token_hex(16)
    joined.start()
    routes, _ = check_isolation(joined)
    write(output / 'twenty-transport-isolation.json', routes)
    bridge = Ed25519PrivateKey.generate()
    enrollment = dict(schema='software-agent-lab-v1', source=source, incident=joined.incident,
                      agent_deployment=native.manifest['instance'], twenty_deployment=joined.binding['deployment'],
                      workspace=joined.binding['workspace'], twenty_revision=ingress.revision(joined.binding),
                      records=joined.records, twenty_witness=joined.witness.public_key().public_bytes_raw().hex(),
                      bridge_observer=bridge.public_key().public_bytes_raw().hex())
    enrollment_pin = digest(enrollment)
    write(output / 'join-enrollment.json', signed(enrollment, native.owner, domain=ENROLLMENT_DOMAIN))
    for case, actor, resource, delegated in CASES:
        attempt.update(active_case=case, attempted_cases=[*attempt.value.get('attempted_cases', ()), case])
        binding = native.child if delegated else native.workers[actor]
        read_company = joined.read_company(case, resource, binding, native, enrollment_pin, bridge, output)
        run = native.framework(case, actor, model, f'Read {resource} using read_company.', delegated=delegated,
                               read_allowed=read_company)
        require(run['observation']['value']['status'] == 200, 'assigned agent operation did not succeed')
    write(native.output / 'model-calls.json', model.calls)
    require(inventory(native.packages) == native.package_proof, 'framework package inventory changed')
    require(twenty_inventory(joined.enrollment['deployment']) == joined.enrollment['native_bindings'],
            'Twenty fixture changed')
    archive, report = build_archive(native, native.output)
    _, scoped_read_controls = check_reader(native, archive, report, native.output)
    entries = joined.ingress_entries()
    require(entries, 'missing Twenty ingress tail')
    write(output / 'twenty-decisions.json', entries)
    trust = dict(owner=native.owner.public_key().public_bytes_raw().hex(), enrollment=enrollment_pin,
                 agent_config=digest(read(archive / 'config.json')),
                 twenty_tail=dict(count=len(entries), head=digest(entries[-1])))
    write(output / 'joined-trust.json', trust)
    result = verify(output, digest(trust))
    result.update(trust_sha256=digest(trust), operator_inventory_controls=scoped_read_controls)
    if follow_up is not None:
        relay = partial(joined.read_company, native=native, enrollment_pin=enrollment_pin,
                        observer=bridge, output=output)
        result['customer_workflow'] = follow_up(output, native, joined, result, relay)
    return result


def qualify(args, *, follow_up=None):
    output = args.output.absolute()
    require(output.parent.resolve() == runtime.ROOT / '.local', 'fresh checkout-private output required')
    require(not runtime.run('git', 'status', '--porcelain'), 'clean checked-out source required')
    source = runtime.run('git', 'rev-parse', 'HEAD')
    output.mkdir(mode=0o700)
    cohort = 'stage5_joined_software_agent' if follow_up is None else 'stage5_joined_customer_workflow'
    attempt = attempt_for(cohort, output / 'attempts')
    planned = [case for case, *_ in CASES]
    result = dict(status='INCOMPLETE', source=source, image=IMAGE, planned_cases=planned)
    prepared = output / 'prepared'
    native = joined = model = None
    clock = DeadlineEpoch()
    cleanup, cleanup_errors = {}, []
    try:
        result['clock_preflight_sha256'] = preflight(args.clock_preflight)
        result['recipe_sha256'] = sha256(args.upstream.read_bytes()).hexdigest()
        epoch = clock.challenge()
        expires = time.time_ns() + 600_000_000_000

        def guard():
            clock.check(epoch, expires)

        model = LocalModel(limit=12)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        prepare(prepared, args.upstream, port)
        guard()
        enrollment = private_json(prepared / 'fixture/enrollment.json')
        origin = inspected_origin(enrollment)
        records = records_for(prepared, enrollment, attempt)
        agent = output / 'agent'
        agent.mkdir(mode=0o700)
        native = Native(agent, IMAGE, args.packages, guard, attempt)
        native.overlay['services']['authorizer']['image'] = 'chakravyuh-agent-reporting@' + IMAGE
        save_private(native.state / 'demo-compose.json', native.overlay)
        directory = output / 'twenty'
        directory.mkdir(mode=0o700)
        joined = JoinedTwenty(directory, enrollment | {'company': {'id': records['customer_a']['company']}},
                              origin, attempt, owner=native.owner)
        joined.records = records
        result.update(run_investigation(output, native, model, source, attempt, joined, follow_up=follow_up))
        result['status'] = 'PASS'
    except Exception as error:
        result['error_type'] = type(error).__name__
        write(output / 'failure.txt', traceback.format_exc().encode())
    finally:
        if joined is not None:
            try:
                errors, remaining = joined.close()
                if remaining is not None:
                    cleanup['twenty_ingress'] = remaining[joined.instance]
                cleanup_errors.extend(errors)
            except Exception as error:
                cleanup_errors.append('twenty-ingress:' + type(error).__name__)
        if native is not None:
            try:
                native.export()
            except Exception as error:
                cleanup_errors.append('agent-export:' + type(error).__name__)
        manifest = attempt.value.get('fixture')
        # records_for registers the Twenty fixture until Native registers its own.
        if manifest is not None and 'state_dir' in manifest:
            try:
                demo_native.cleanup(manifest)
                cleanup['agent'] = {kind: demo_native.owned_ids(manifest, kind) for kind in ('container', 'network')}
                cleanup['agent']['volume'] = runtime.run('docker', 'volume', 'ls', '-q', '--filter',
                    'label=com.docker.compose.project=' + manifest['project']).split()
            except Exception as error:
                cleanup_errors.append('agent:' + type(error).__name__)
        deployment = prepared / 'fixture/deployment.json'
        if deployment.is_file():
            try:
                cleanup['twenty_fixture'] = retire(private_json(deployment))
            except Exception as error:
                cleanup_errors.append('twenty-fixture:' + type(error).__name__)
        for actor in ('service-a', 'service-b', 'delegated-b'):
            try:
                (output / 'agent' / actor / 'dispatch.key').unlink(missing_ok=True)
            except OSError as error:
                cleanup_errors.append(f'{actor}-key-cleanup:{type(error).__name__}')
        try:
            clock.close()
        except OSError as error:
            cleanup_errors.append('clock-close:' + type(error).__name__)
        if model is not None:
            try:
                write(output / 'model-calls.json', model.calls)
            except (OSError, ValueError, TypeError) as error:
                cleanup_errors.append('model-evidence:' + type(error).__name__)
        expected_cleanup = {'twenty_ingress', 'agent', 'twenty_fixture'}
        clean = (not cleanup_errors and set(cleanup) == expected_cleanup
                 and all(not ids for group in cleanup.values() for ids in group.values()))
        if not clean:
            result['status'] = 'INCOMPLETE'
        result.update(cleanup=cleanup, cleanup_errors=cleanup_errors,
                      attempted_cases=attempt.value.get('attempted_cases', []), product_acceptance='INCOMPLETE')
        try:
            write(output / 'result.json', result)
        except (OSError, ValueError, TypeError) as error:
            result['status'] = 'INCOMPLETE'
            cleanup_errors.append('result-evidence:' + type(error).__name__)
        attempt.finish('PASS' if result['status'] == 'PASS' else 'FAIL',
                       error_type=result.get('error_type'), cleanup_errors=cleanup_errors, cleanup_remaining=cleanup)
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    run = modes.add_parser('run')
    for flag in ('clock-preflight', 'packages', 'upstream', 'output'):
        run.add_argument('--' + flag, type=Path, required=True)
    check = modes.add_parser('verify')
    check.add_argument('directory', type=Path)
    check.add_argument('--trust-sha256', required=True)
    args = parser.parse_args()
    if args.mode == 'verify':
        print(json.dumps(verify(args.directory, args.trust_sha256), sort_keys=True))
        return 0
    result = qualify(args)
    print(json.dumps(result, sort_keys=True))
    return int(result['status'] != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
