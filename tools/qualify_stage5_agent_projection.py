"""Qualify ordinary framework reads in the owner-scoped historical ontology."""

import argparse
from contextlib import closing
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import sqlite3
import ssl
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_report, agent_show, demo_native, runtime
from chakravyuh.attempts import AttemptLedger
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import STATE_DOMAIN
from chakravyuh.evidence import authentic, digest
from tools.agent_api_lab import Native
from tools.agent_local_model import LocalModel
from tools.agent_report_capture import load, read
from tools.application_profiles import save_private
from tools.qualification_clock import preflight
from tools.qualify_docker_observation import write


IMAGE = 'sha256:d42f4912610156e8c1a165307d81b1085b6c500b8cf9a709df6ef6e6d20a5469'
CASES = (
    ('root-a', 'service-a', 'customer_a', False),
    ('root-b', 'service-b', 'billing_b', False),
    ('delegated-b', 'delegated-b', 'customer_a', True),
    ('root-b-after', 'service-b', 'billing_b', False),
)


def run_reads(native, model, result):
    for case, actor, resource, delegated in CASES:
        result['attempted'].append(case)
        observation = native.framework(case, actor, model, f'Read {resource} using read_company.',
                                       delegated=delegated)['observation']['value']
        if observation['status'] != 200 or observation['record'] != digest(native.records[resource]):
            raise ValueError('native expected record differs')
        result['exact_native_reads'] += 1


def build_archive(native, output):
    capture_key, report_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    keys = dict(owner=native.owner.public_key(), native=native.witness.public_key(),
                observer=native.observer.public_key(), capture=capture_key.public_key(), report=report_key.public_key())
    deployment = native.manifest['instance']
    archive = output / 'report-package'
    archive.mkdir(mode=0o700)
    specs = dict(incident_id=uuid.uuid4().hex, deployment=deployment, keys=keys,
                 registrations=[native.root_registry], delegations=[native.delegation], scopes=[],
                 record_digests={name: digest(record) for name, record in native.records.items()},
                 expected_cases=frozenset(case for case, *_ in CASES), policy_revision=native.revision)
    verifier = agent_report.AgentVerifier(**specs)
    capture = agent_report.Capture(archive / 'capture.sqlite', capture_key)
    for run in native.runs:
        capture.record('wire', run['observation'])
        capture.record('completion', run['completion'], binding=digest(run['binding']))
    captured = capture.entries()
    native.export()
    entries = json.loads((output / 'native-agent-decisions.json').read_bytes())
    path = native.journal / 'decisions.sqlite'
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        tip = authentic(json.loads(db.execute('SELECT envelope FROM tip WHERE id=1').fetchone()[0]),
                        keys['native'], domain=STATE_DOMAIN)
    if tip['public_key'] != keys['native'].public_bytes_raw().hex() or tip['domain'] != verifier.sources['agent_native'].domain.hex():
        raise ValueError('native stream source differs')
    tails = {'agent_native': dict(count=tip['sequence'], head=tip['tail']),
             'agent_capture': dict(count=len(captured), head=digest(captured[-1]))}
    snapshots = {name: dict(entries=rows, tail=tails[name]) for name, rows in
                 (('agent_native', entries), ('agent_capture', captured))}
    report = verifier.build(snapshots, report_key)
    verified = verifier.verify_download(report, tails)['agent']
    if (verified['counts']['permitted'] != len(CASES) or verified['counts']['unverified']
            or len(verified['lifecycle']) != len(CASES)
            or any(row['state'] != 'SIGNED_COMPLETION_WITH_NATIVE_EFFECT' for row in verified['lifecycle'])):
        raise ValueError('framework evidence does not reconcile')
    save_private(archive / 'snapshots.json', snapshots)
    save_private(archive / 'report.key', report_key.private_bytes_raw())
    save_private(archive / 'report.json', report)
    specs.update(keys={name: key.public_bytes_raw().hex() for name, key in keys.items()},
                 expected_cases=sorted(specs['expected_cases']), tails=tails,
                 snapshot_sha256=sha256((archive / 'snapshots.json').read_bytes()).hexdigest())
    save_private(archive / 'config.json', specs)
    persisted = read(archive / 'report.json')
    reopened, configuration = load(archive)
    reopened.verifier.verify_download(persisted, configuration['tails'])
    if reopened() != persisted:
        raise ValueError('persisted agent report projection changed on reload')
    return archive, persisted


def check_reader(native, archive, report, output):
    directory = output / 'viewer'
    api = agent_show.serve(archive, directory, inventory_only=True, seconds=120)
    context = ssl.create_default_context(cafile=str(directory / 'browser-pki' / 'ca.crt'))
    token = json.loads((directory / 'session.json').read_bytes())['token']
    owner = sha256(native.owner.public_key().public_bytes_raw()).hexdigest()
    identity = (owner, native.manifest['instance'])
    base = '/api/inventory/' + '/'.join(identity) + '/relationships'
    rows = {row['case']: row for row in report['value']['agent']['requests']}

    def request(path, *, authorized=True):
        headers = {'Authorization': 'Bearer ' + token} if authorized else {}
        connection = http.client.HTTPSConnection('localhost', api.port, timeout=3, context=context)
        try:
            connection.request('GET', path, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    proof = []
    try:
        wrong_owner = '/api/inventory/' + '0' * 64 + '/' + identity[1] + '/relationships'
        absent_task = base + '?start=' + '0' * 64
        controls = dict(foreign_owner=request(wrong_owner)[0], no_account=request(base, authorized=False)[0],
                        absent_task=request(absent_task)[0])
        if controls != dict(foreign_owner=403, no_account=401, absent_task=404):
            raise ValueError('operator scope controls differ')
        for case, actor, expected_resource, delegated in CASES:
            row = rows[case]
            subject = native.child if delegated else native.workers[actor]
            revision = digest(native.root_registry['value'])
            anchor = [revision, subject['agent'], subject['task'], subject['execution']]
            if delegated:
                anchor.append(digest(subject))
            task = digest([*identity, 'task', anchor])
            resource = digest([*identity, 'resource', expected_resource])
            tool = digest([*identity, 'tool', subject['audience']])
            status, graph = request(base + '?start=' + task)
            edges = {(item['subject'], item['predicate'], item['object'], item['evidence_sha256'])
                     for item in graph.get('relationships', [])}
            if (status != 200 or graph['observation'] != 'historical' or graph['current_authority'] != 'unknown'
                    or (task, 'invokes_tool', tool, row['native_receipt_sha256']) not in edges
                    or (task, 'observed_using', resource, row['wire_receipt_sha256']) not in edges):
                raise ValueError('operator ontology cannot verify native read')
            proof.append(dict(case=case, native_receipt=row['native_receipt_sha256'],
                              wire_receipt=row['wire_receipt_sha256'], projection_sha256=digest(graph)))
        root = native.workers['service-a']
        child = native.child
        task = digest([*identity, 'task', [revision, root['agent'], root['task'], root['execution']]])
        delegated_task = digest([*identity, 'task',
                                  [revision, child['agent'], child['task'], child['execution'], digest(child)]])
        status, graph = request(base + '?start=' + task)
        if status != 200 or not any(
                fact['subject'] == task and fact['predicate'] == 'delegated_to' and fact['object'] == delegated_task
                and fact['evidence_sha256'] == digest(native.delegation) for fact in graph['relationships']):
            raise ValueError('operator ontology cannot verify delegation')
        return proof, controls
    finally:
        api.close()


def qualify(args):
    pin = preflight(args.clock_preflight)
    output = args.output.absolute()
    if not output.resolve().is_relative_to(runtime.ROOT / '.local'):
        raise ValueError('private qualification output required')
    output.mkdir(mode=0o700)
    source = runtime.run('git', 'rev-parse', 'HEAD')
    dirty = bool(runtime.run('git', 'status', '--porcelain'))
    attempt = AttemptLedger('stage5_scoped_agent_evidence', source_revision=source, source_dirty=dirty,
                            command='qualify_stage5_agent_projection', directory=output / 'attempts')
    inputs = ('chakravyuh/ontology.py', 'chakravyuh/agent_report.py', 'chakravyuh/agent_show.py',
              'tools/agent_report_capture.py', 'tools/qualify_stage5_agent_projection.py')
    result = dict(status='INCOMPLETE', source=source, source_dirty=dirty,
                  input_sha256={name: sha256((runtime.ROOT / name).read_bytes()).hexdigest() for name in inputs},
                  clock_preflight_sha256=pin, image=IMAGE, planned=[case for case, *_ in CASES],
                  attempted=[], exact_native_reads=0, remote_inference_calls=0)
    clock, model = None, None
    native = None
    passed = False
    try:
        if dirty:
            raise ValueError('clean checked-out revision required')
        model = LocalModel(limit=8)
        clock = DeadlineEpoch()
        epoch = clock.challenge()
        until = time.time_ns() + 600_000_000_000
        native = Native(output, IMAGE, args.packages, lambda: clock.check(epoch, until), attempt)
        native.overlay['services']['authorizer']['image'] = 'chakravyuh-agent-reporting@' + IMAGE
        save_private(native.state / 'demo-compose.json', native.overlay)
        native.start()
        run_reads(native, model, result)
        archive, report = build_archive(native, output)
        result['ontology_reads'], result['operator_controls'] = check_reader(native, archive, report, output)
        result['report_sha256'] = digest(report)
        passed = True
    except Exception as error:
        result['error_type'] = type(error).__name__
        write(output / 'failure.txt', traceback.format_exc().encode())
    finally:
        if clock is not None:
            clock.close()
        if model is not None:
            write(output / 'model-calls.json', model.calls)
            result['model_calls'] = len(model.calls)
        remaining, cleanup_errors = None, []
        if native is not None:
            try:
                native.export()
            except (OSError, RuntimeError, ValueError) as error:
                cleanup_errors.append('evidence:' + type(error).__name__)
        manifest = attempt.value.get('fixture')
        if manifest is not None:
            try:
                demo_native.cleanup(manifest)
                remaining = {kind: demo_native.owned_ids(manifest, kind[:-1]) for kind in ('containers', 'networks')}
            except (OSError, RuntimeError, ValueError) as error:
                cleanup_errors.append(type(error).__name__)
        for actor in ('service-a', 'service-b', 'delegated-b'):
            (output / actor / 'dispatch.key').unlink(missing_ok=True)
        result['cleanup'] = dict(remaining=remaining, errors=cleanup_errors)
        passed = passed and remaining is not None and not any(remaining.values()) and not cleanup_errors
        result['status'] = 'PASS' if passed else 'INCOMPLETE'
        write(output / 'result.json', result)
        attempt.finish('PASS' if passed else 'FAIL', error_type=result.get('error_type'),
                       cleanup_errors=cleanup_errors, cleanup_remaining=remaining)
    return not passed


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clock-preflight', type=Path, required=True)
    parser.add_argument('--packages', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    raise SystemExit(qualify(parser.parse_args()))
