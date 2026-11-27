"""Qualify broker-authorized native Paperless document restriction and recovery."""

import argparse
from contextlib import ExitStack
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import time
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import incident_report
from chakravyuh.backup_store import private
from chakravyuh.adapters import paperless_policy as p
from chakravyuh.adapters.workload import check, distinct_keys, sign
from chakravyuh.attempts import AttemptLedger
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier
from runtime.paperless_document_role import MESSAGE_LIMIT
from tools.paperless_pilot import Paperless
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_paperless_policy import DOCKER, checked, request, scoped_user_flags, token_login
from tools.qualify_workload_stop import IMAGE


def docker(*args):
    return subprocess.check_output((*DOCKER, *args), text=True, timeout=15).strip()


class Client:
    def __init__(self, directory, name, web_id, attempt):
        self.name, self.owned = name, attempt
        self.cid_file = directory / (name + '.cid')
        args = [*DOCKER, 'run', '--rm', '-i', '--pull=never', '--cidfile', str(self.cid_file),
                '--name', f'chakravyuh-paperless-{attempt[:12]}-{name}',
                '--label', 'io.chakravyuh.paperless-proof=' + attempt,
                '--network', 'container:' + web_id, '--read-only', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges:true', '--user', f'{os.getuid()}:{os.getgid()}',
                '--pids-limit', '32', '--memory', '128m', '--entrypoint', 'python',
                '--env', 'PYTHONPATH=/opt/chakra']
        for part in ('chakravyuh', 'runtime', 'tools'):
            args += ['--mount', f'type=bind,src={ROOT / part},dst=/opt/chakra/{part},readonly']
        if name == 'writer':
            journal = directory / 'writer-journal'
            journal.mkdir(mode=0o700)
            args += ['--mount', f'type=bind,src={journal},dst=/journal']
        with (directory / (name + '.log')).open('ab') as log:
            self.process = subprocess.Popen([*args, IMAGE, '-B', '-m', 'runtime.paperless_document_role', name],
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
        self.buffer = bytearray()

    def receive(self):
        deadline = time.monotonic() + 25
        fd = self.process.stdout.fileno()
        while b'\n' not in self.buffer:
            seconds = deadline - time.monotonic()
            if seconds <= 0 or not select.select([fd], [], [], seconds)[0]:
                raise BrokerDenied('Paperless role response timed out')
            chunk = os.read(fd, 4096)
            if not chunk or len(self.buffer) + len(chunk) > MESSAGE_LIMIT:
                raise BrokerDenied('Paperless role unavailable or response too large')
            self.buffer.extend(chunk)
        line, _, self.buffer = self.buffer.partition(b'\n')
        response = json.loads(line)
        if 'refused' in response:
            raise BrokerDenied(response['refused'])
        return response

    def send(self, payload):
        raw = canonical(payload) + b'\n'
        if len(raw) > MESSAGE_LIMIT:
            raise BrokerDenied('Paperless role input too large')
        self.process.stdin.write(raw)
        self.process.stdin.flush()
        return self.receive()

    def call(self, operation, value=None):
        return self.send({'operation': operation, 'value': value})['result']

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            pass
        if self.cid_file.exists():
            identity = self.cid_file.read_text().strip()
            checked(identifier(identity, 64), 'exact Paperless proof container ID required')
            active = docker('ps', '-aq', '--no-trunc', '--filter', 'id=' + identity,
                            '--filter', 'label=io.chakravyuh.paperless-proof=' + self.owned)
            if active:
                checked(active == identity, 'Paperless proof container binding differs')
                docker('rm', '-f', identity)
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=5)
        self.process.stdout.close()


class WriterTransport:
    def __init__(self, client, assert_origin):
        self.client, self.assert_origin = client, assert_origin
        self.ticket = None

    def dispatch(self, ticket):
        self.assert_origin()
        self.ticket = ticket
        receipt = self.client.call('dispatch', ticket)
        self.assert_origin()
        if ticket['value']['intent']['action'] == p.RESTRICT:
            raise OSError('qualification dropped the completed restriction reply')
        return receipt

    def status(self, request_id):
        self.assert_origin()
        return self.client.call('status', request_id)


def add_user(app, owner, users, label, permissions, attempt):
    username, password = 'chakra-' + label + '-' + uuid4().hex[:12], secrets.token_urlsafe(24)
    status, value, _, _ = request(app, 'POST', '/api/users/', {
        'username': username, 'password': password, 'is_active': True, 'is_staff': False,
        'is_superuser': False, 'user_permissions': permissions,
    }, owner)
    checked(status in {200, 201} and isinstance(value, dict) and p.native_id(value.get('id'))
            and value.get('username') == username, 'Paperless role creation did not return the exact user')
    users[label] = (value['id'], username)
    checked(scoped_user_flags(value) and set(value['user_permissions']) == set(permissions),
            'Paperless role exceeds its expected native permissions')
    deadline = time.monotonic() + 125
    while True:
        status, login, _, _ = token_login(app, username, password)
        rows = list(attempt.value.get('login_statuses', []))
        attempt.update(login_statuses=rows + [{'role': label, 'http': status}])
        if status != 429:
            break
        detail = (login or {}).get('detail', '')
        retry = re.fullmatch(r'Request was throttled\. Expected available in (\d+) seconds?\.', detail)
        wait = int(retry[1]) + 1 if retry else 61
        if wait > deadline - time.monotonic():
            break
        time.sleep(wait)
    checked(status == 200 and isinstance(login, dict) and isinstance(login.get('token'), str),
            'Paperless role could not log in')
    return value['id'], login['token']


def document(app, owner, documents, label):
    try:
        row = app.workflows(1)[0]
    finally:
        for partial in app.last_workflows:
            if p.native_id(partial.get('document_id')):
                documents[label] = partial['document_id']
    result = {key: row[key] for key in ('document_id', 'document_title', 'original_sha256')}
    status, _, original, _ = request(app, 'GET', f"/api/documents/{result['document_id']}/download/?original=true", token=owner)
    checked(status == 200 and sha256(original).hexdigest() == result['original_sha256'],
            'Paperless synthetic original differs')
    return result | {'original_bytes': len(original)}


def live_acl(app, owner, target, writer_id):
    status, value, _, _ = request(app, 'GET', f"/api/documents/{target['document_id']}/?full_perms=true", token=owner)
    checked(status == 200 and isinstance(value, dict) and value.get('owner') == writer_id
            and value.get('id') == target['document_id'] and value.get('title') == target['document_title'],
            'Paperless ACL owner or document differs')
    return p.acl(value.get('permissions'))


def phase(broker, verifier, transport, clock, owner, operator, action, restriction, attempt, directory):
    signers_ready = (clock.challenge(), transport.client.call('challenge'))
    now = time.time_ns()
    grant = sign({'policy': p.POLICY_ID, 'action': action, 'binding_sha256': digest(broker.binding),
                  'authority_sha256': p.authority_identity(broker.keys),
                  'broker_epoch': signers_ready[0], 'writer_epoch': signers_ready[1], 'restriction': restriction,
                  'starts_ns': now, 'expires_ns': now + 90 * p.NANOSECOND}, owner, p.GRANT)
    preflight = verifier.call('preflight', grant)
    intent = {'action': action, 'binding_sha256': digest(broker.binding),
              'grant_id': broker.ingest(grant), 'preflight_id': broker.ingest(preflight)}
    if action == p.RESTRICT:
        wrong_target = broker.propose(intent | {'binding_sha256': '0' * 64})
        checked(wrong_target['state'] == 'denied', 'Paperless broker accepted a substituted target')
    proposal = broker.propose(intent)
    identity = proposal['request_id']
    checked(proposal['state'] == 'awaiting_approval' and broker.execute(identity)['state'] == 'awaiting_approval'
            and transport.status(identity) is None, 'Paperless broker dispatched before approval')
    approval_fields = {'request_id': identity, 'policy': p.POLICY_ID, 'expires_ns': time.time_ns() + 40 * p.NANOSECOND}
    if action == p.RESTRICT:
        expired = sign(approval_fields | {'expires_ns': time.time_ns() - 1}, operator, p.APPROVAL)
        try:
            broker.approve(identity, expired)
        except BrokerDenied:
            pass
        else:
            raise RuntimeError('Paperless broker accepted an expired approval')
    approved = broker.approve(identity, sign(approval_fields, operator, p.APPROVAL))
    checked(approved['state'] == 'approved', 'Paperless live operator authority missing')
    dispatched = broker.execute(identity)
    expected = 'executing' if action == p.RESTRICT else 'executed'
    checked(dispatched['state'] == expected and broker.execute(identity) == dispatched,
            'Paperless dispatch state or single-use claim differed')
    receipt = transport.status(identity)
    packet = {'ticket': transport.ticket, 'receipt': receipt}
    proof = verifier.call('verify', packet)
    result = broker.reconcile(identity, proof)
    row = packet | {'proof': proof, 'result': result}
    write(directory / (action + '.json'), row)
    attempt.update(**{action: {'state': result['state'], 'reads': proof['value']['reads']}})
    checked(result['state'] == 'verified' and result['result']['action'] == action,
            'Paperless effect was not independently verified')
    return row


def verify_archive(archive, owner_public):
    """Validate historical native proof against the separately retained owner key."""
    if set(archive) != {'binding', 'keys', 'phases', 'journal', 'checkpoint'}:
        raise BrokerDenied('Paperless archive shape differs')
    keys = {role: Ed25519PublicKey.from_public_bytes(bytes.fromhex(value)) for role, value in archive['keys'].items()}
    if set(keys) != {'owner', 'operator', 'broker', 'writer', 'verifier'} or keys['owner'].public_bytes_raw() != owner_public:
        raise BrokerDenied('Paperless archive owner differs')
    distinct_keys(list(keys.values()))
    binding = archive['binding']
    if set(archive['phases']) != {p.RESTRICT, p.RESTORE}:
        raise BrokerDenied('both Paperless actions required')
    checkpoint = check(archive['checkpoint'], keys['broker'], p.CHECKPOINT, {'count', 'head', 'policy', 'recorded_ns'})
    if checkpoint['policy'] != p.POLICY_ID:
        raise BrokerDenied('Paperless archive journal policy differs')
    journal = incident_report.verify_stream(archive['journal'], keys['broker'], p.DOMAIN,
                                           {key: checkpoint[key] for key in ('count', 'head')})
    restriction = None
    for action in (p.RESTRICT, p.RESTORE):
        row = archive['phases'][action]
        if set(row) != {'ticket', 'receipt', 'proof', 'result'}:
            raise BrokerDenied('Paperless archive phase differs')
        receipt = p.verify_receipt(row['receipt'], row['ticket'], keys, binding)
        ticket, grant = p.verify_ticket(row['ticket'], keys, binding, receipt['dispatch_ns'])
        request_id = receipt['request_id']
        events = [entry['value'] for entry in journal if entry['value']['request_id'] == request_id]
        states = ['requested', 'awaiting_approval', 'approved', 'executing']
        if action == p.RESTORE:
            states.append('executed')
        states.append('verified')
        if [event['state'] for event in events] != states:
            raise BrokerDenied('Paperless archive lacks the exact verified journal path')
        proof = p.verify_proof(row['proof'], row['receipt'], receipt, keys['verifier'], binding, events[-1]['recorded_ns'])
        detail = {'action': action, 'receipt_id': digest(row['receipt']), 'proof_id': digest(row['proof'])}
        if (grant['action'] != action or grant['restriction'] != restriction
                or events[-1]['detail'] != detail or row['result']['result'] != detail
                or row['result']['state'] != 'verified' or row['result']['request_id'] != request_id
                or events[3]['detail'] != {'ticket_id': digest(row['ticket'])}
                or events[2]['recorded_ns'] > receipt['dispatch_ns']
                or proof['observed_ns'] > checkpoint['recorded_ns']
                or ticket['request_id'] != request_id):
            raise BrokerDenied('Paperless archive phase authority differs')
        restriction = request_id
    return True


def retire(app, owner, created, group):
    results = {}
    for label, identity in created['documents'].items():
        checked(identity != app.profile['document_id'], 'Paperless seed cannot be retired')
        path = f'/api/documents/{identity}/'
        removed = request(app, 'DELETE', path, token=owner)[0]
        missing = request(app, 'GET', path, token=owner)[0]
        checked(removed == 204 and missing == 404, 'Paperless synthetic document did not enter trash')
        status, body, _, _ = request(app, 'POST', '/api/trash/', {'action': 'empty', 'documents': [identity]}, owner)
        checked(status == 200 and body == {'result': 'OK', 'doc_ids': [identity]}, 'exact Paperless trash cleanup differs')
        results[label] = [removed, missing, status]
    for label, (identity, username) in created['users'].items():
        path = f'/api/users/{identity}/'
        status, value, _, _ = request(app, 'GET', path, token=owner)
        checked(status == 200 and value.get('username') == username, 'Paperless cleanup user differs')
        removed = request(app, 'DELETE', path, token=owner)[0]
        results[label] = [removed, request(app, 'GET', path, token=owner)[0]]
    if group:
        identity, name = group
        path = f'/api/groups/{identity}/'
        status, value, _, _ = request(app, 'GET', path, token=owner)
        checked(status == 200 and value.get('name') == name, 'Paperless cleanup group differs')
        removed = request(app, 'DELETE', path, token=owner)[0]
        results['group'] = [removed, request(app, 'GET', path, token=owner)[0]]
    return results


def qualify(app, directory, attempt):
    before = app.refresh()
    web = next(row['id'] for row in before if row['service'] == 'webserver')
    checked(identifier(web, 64), 'exact owned Paperless webserver required')
    namespace = docker('exec', web, 'readlink', '/proc/self/ns/net')

    def assert_origin():
        checked(app.refresh() == before and docker('exec', web, 'readlink', '/proc/self/ns/net') == namespace,
                'Paperless origin changed during qualification')

    admin = app.profile['token']
    seed_path = app.read_path + 'download/?original=true'
    seed_status, _, raw, _ = request(app, 'GET', seed_path, token=admin)
    if seed_status == 401:
        app.renew()
        admin = app.profile['token']
        seed_status, _, raw, _ = request(app, 'GET', seed_path, token=admin)
    checked(seed_status == 200 and sha256(raw).hexdigest() == app.profile['original_sha256'], 'Paperless seed differs')
    created = {'documents': {}, 'users': {}}
    group = None
    try:
        target = document(app, admin, created['documents'], 'target')
        sibling = document(app, admin, created['documents'], 'sibling')
        subject_id, subject = add_user(app, admin, created['users'], 'subject', ['view_document'], attempt)
        control_id, control = add_user(app, admin, created['users'], 'control', ['view_document'], attempt)
        writer_id, writer = add_user(app, admin, created['users'], 'writer', ['view_document', 'change_document'], attempt)
        checked(len({subject, control, writer, admin}) == 4, 'distinct Paperless native roles required')
        group_name = 'chakra-acl-' + uuid4().hex[:12]
        status, value, _, _ = request(app, 'POST', '/api/groups/', {'name': group_name, 'permissions': []}, admin)
        checked(status in {200, 201} and value.get('name') == group_name and p.native_id(value.get('id')),
                'Paperless ACL control group creation failed')
        group = value['id'], group_name
        original = p.acl({'view': {'users': [subject_id, control_id], 'groups': [group[0]]},
                          'change': {'users': [], 'groups': [group[0]]}})
        target_path = f"/api/documents/{target['document_id']}/"
        sibling_path = f"/api/documents/{sibling['document_id']}/"
        checked(request(app, 'PATCH', target_path, {'owner': writer_id, 'set_permissions': original}, admin)[0] == 200
                and live_acl(app, admin, target, writer_id) == original, 'Paperless target setup ACL differs')
        checked(request(app, 'PATCH', sibling_path, {'set_permissions': {
            'view': {'users': [subject_id, control_id], 'groups': [group[0]]}}}, admin)[0] == 200,
                'Paperless sibling grants could not be established')
        writer_denials = {label: request(app, 'GET', path, token=writer)[0]
                          for label, path in {'admin': '/api/users/', 'seed': app.read_path, 'sibling': sibling_path}.items()}
        writer_denials['sibling_patch'] = request(app, 'PATCH', sibling_path, {'set_permissions': {}}, writer)[0]
        writer_denials['control_patch'] = request(app, 'PATCH', target_path, {'set_permissions': {}}, control)[0]
        checked(all(code in p.DENIALS for code in writer_denials.values()), 'Paperless writer authority escaped the target')
        attempt.update(writer_boundary=writer_denials, setup_resources=created, group=group)
        binding = {'scope': app.scope, 'service_bindings': before, 'network_namespace': namespace, 'target': target,
                   'sibling': sibling, 'subject': subject_id, 'control': control_id, 'writer': writer_id,
                   'original_acl': original}
        with ExitStack() as cleanup:
            keys = {name: Ed25519PrivateKey.generate() for name in ('owner', 'operator', 'broker')}
            public = {name: key.public_key().public_bytes_raw().hex() for name, key in keys.items()}
            write(directory / 'owner.pub', keys['owner'].public_key().public_bytes_raw())
            children = {}
            for name in ('writer', 'verifier'):
                children[name] = Client(directory, name, web, attempt.attempt_id)
                cleanup.callback(children[name].close)
                public[name] = children[name].receive()['public']
            for name, tokens in {'writer': {'writer': writer}, 'verifier': {'subject': subject, 'control': control}}.items():
                checked(children[name].send({'keys': public, 'binding': binding, 'tokens': tokens}) == {'ready': True},
                        'Paperless role startup failed')
            transport = WriterTransport(children['writer'], assert_origin)
            clock = DeadlineEpoch()
            cleanup.callback(clock.close)
            broker = p.DocumentBroker(directory / 'broker.sqlite', binding=binding, key=keys['broker'], clock=clock,
                                      keys={name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
                                            for name, key in public.items()}, transport=transport)
            cleanup.callback(broker.db.close)
            first = phase(broker, children['verifier'], transport, clock, keys['owner'], keys['operator'], p.RESTRICT,
                          None, attempt, directory)
            attempt.update(restriction=first['result'], restricted_reads=first['proof']['value']['reads'])
            second = phase(broker, children['verifier'], transport, clock, keys['owner'], keys['operator'], p.RESTORE,
                           first['result']['request_id'], attempt, directory)
            attempt.update(recovery=second['result'], restored_reads=second['proof']['value']['reads'])
            assert_origin()
            checked(live_acl(app, admin, target, writer_id) == original, 'Paperless original ACL was not restored exactly')
            archive = {'keys': public, 'binding': binding, 'phases': {p.RESTRICT: first, p.RESTORE: second},
                       'journal': broker.journal(), 'checkpoint': broker.journal_checkpoint()}
            checked(verify_archive(archive, (directory / 'owner.pub').read_bytes()), 'Paperless archive refused')
            write(directory / 'verified-trial.json', archive)
            attempt.update(archive_sha256=sha256((directory / 'verified-trial.json').read_bytes()).hexdigest())
    finally:
        cleanup = retire(app, admin, created, group)
        remaining = docker('ps', '-aq', '--no-trunc', '--filter', 'label=io.chakravyuh.paperless-proof=' + attempt.attempt_id)
        attempt.update(cleanup_checks=cleanup, remaining_roles=remaining.splitlines())
        checked(all(row == ([204, 404, 200] if label in created['documents'] else [204, 404])
                    for label, row in cleanup.items()) and not remaining, 'owned Paperless cleanup incomplete')
        assert_origin()
        seed_status, _, raw, _ = request(app, 'GET', seed_path, token=admin)
        checked(seed_status == 200 and sha256(raw).hexdigest() == app.profile['original_sha256']
                and app.read()[1], 'Paperless seed changed during qualification')
        attempt.update(cleanup_verified=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    args = parser.parse_args()
    state = ROOT / '.local/paperless-broker'
    state.mkdir(mode=0o700, exist_ok=True)
    private(state, directory=True)
    attempt = AttemptLedger('paperless-broker-policy', source_revision=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                            source_dirty=bool(subprocess.check_output(['git', 'status', '--porcelain'])),
                            command='qualify_paperless_broker', directory=state / 'attempts')
    directory = state / attempt.attempt_id
    directory.mkdir(mode=0o700)
    try:
        fd = os.open(args.fixture, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(fd, LOCK_EX | LOCK_NB)
            qualify(Paperless(args.fixture), directory, attempt)
        finally:
            os.close(fd)
        attempt.finish('PASS', cleanup_remaining={})
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__,
                       cleanup_remaining={} if attempt.value.get('cleanup_verified') else None)
        raise
    finally:
        print(f'Paperless broker attempt {attempt.attempt_id}', flush=True)


if __name__ == '__main__':
    main()
