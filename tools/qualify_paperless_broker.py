"""Qualify broker-authorized native Paperless document restriction and recovery."""

import argparse
from contextlib import ExitStack, closing
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import select
import sqlite3
import subprocess
import time
from urllib.parse import urlsplit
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
from tools.paperless_pilot import Paperless, synthetic_pdf
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_paperless_policy import DOCKER, checked, request, scoped_user_flags
from tools.qualify_workload_stop import IMAGE


def docker(*args):
    return subprocess.check_output((*DOCKER, *args), text=True, timeout=15).strip()


class OwnerOrigin:
    def __init__(self, app):
        self.app = app
        self.origin = app.profile['origin']
        self.containers = app.refresh()
        self.web_id = next(row['id'] for row in self.containers if row['service'] == 'webserver')
        checked(identifier(self.web_id, 64), 'exact owned Paperless webserver required')
        self.namespace = docker('exec', self.web_id, 'readlink', '/proc/self/ns/net')

    def check(self):
        checked(self.app.profile['origin'] == self.origin and self.app.refresh() == self.containers,
                'Paperless owner origin service binding changed')
        expected = {'8000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(urlsplit(self.origin).port)}]}
        live, configured = json.loads(docker('inspect', '--type', 'container', '--format',
                                             '[{{json .NetworkSettings.Ports}},{{json .HostConfig.PortBindings}}]', self.web_id))
        active = {key: values for key, values in live.items() if values}
        checked(active == expected and configured == expected
                and docker('exec', self.web_id, 'readlink', '/proc/self/ns/net') == self.namespace,
                'Paperless owner origin differs from the owned loopback publication')

    def request(self, method, route, payload=None, token=None):
        self.check()
        return request(self.app, method, route, payload, token)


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


def save_assets(attempt, assets):
    attempt.update(setup_resources=assets)


def add_user(origin, owner, assets, label, permissions, attempt):
    username, password = 'chakra-' + label + '-' + uuid4().hex[:12], secrets.token_urlsafe(24)
    assets['pending'][label] = {'username': username}
    save_assets(attempt, assets)
    status, value, _, _ = origin.request('POST', '/api/users/', {
        'username': username, 'password': password, 'is_active': True, 'is_staff': False,
        'is_superuser': False, 'user_permissions': permissions,
    }, owner)
    checked(status in {200, 201} and isinstance(value, dict) and p.native_id(value.get('id'))
            and value.get('username') == username, 'Paperless role creation did not return the exact user')
    assets['users'][label] = (value['id'], username)
    del assets['pending'][label]
    save_assets(attempt, assets)
    checked(scoped_user_flags(value) and set(value['user_permissions']) == set(permissions),
            'Paperless role exceeds its expected native permissions')
    deadline = time.monotonic() + 125
    while True:
        status, login, _, _ = origin.request('POST', '/api/token/', {'username': username, 'password': password})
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


def document(origin, owner, assets, label, attempt):
    marker = uuid4().hex
    title = 'Adapter policy qualification ' + marker
    pdf = synthetic_pdf(marker)
    expected = sha256(pdf).hexdigest()
    assets['pending'][label] = {'title': title, 'original_sha256': expected}
    save_assets(attempt, assets)
    origin.check()
    status, task, _ = origin.app.upload(title, pdf)
    checked(status == 200 and isinstance(task, str) and re.fullmatch(r'[a-f0-9-]{36}', task),
            'Paperless ingestion task could not be identified')
    assets['pending'][label]['task_id'] = task
    save_assets(attempt, assets)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        status, row, _, _ = origin.request('GET', '/api/tasks/?task_id=' + task, token=owner)
        checked(status == 200 and isinstance(row, dict), 'Paperless ingestion task query failed')
        matched = [item for item in row.get('results', []) if item.get('task_id') == task]
        progress = matched[0] if len(matched) == 1 else {}
        stage = progress.get('status')
        if stage == 'success':
            identities = progress.get('related_document_ids', [])
            checked(len(identities) == 1 and p.native_id(identities[0]), 'Paperless task did not identify its document')
            identity = identities[0]
            target = {'document_id': identity, 'document_title': title, 'original_sha256': expected, 'original_bytes': len(pdf)}
            assets['documents'][label] = target
            del assets['pending'][label]
            save_assets(attempt, assets)
            status, _, original, _ = origin.request('GET', f'/api/documents/{identity}/download/?original=true', token=owner)
            checked(status == 200 and sha256(original).hexdigest() == expected, 'Paperless synthetic original differs')
            return target
        checked(stage not in {'failure', 'revoked'}, 'Paperless native ingestion did not complete cleanly')
        time.sleep(0.5)
    raise RuntimeError('Paperless ingestion identity remains unresolved')


def live_acl(origin, owner, target, writer_id):
    status, value, _, _ = origin.request('GET', f"/api/documents/{target['document_id']}/?full_perms=true", token=owner)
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


def trash_entries(origin, owner, identities):
    found = set()
    for page in range(1, 21):
        status, body, _, _ = origin.request('GET', f'/api/trash/?page={page}', token=owner)
        checked(status == 200 and isinstance(body, dict) and isinstance(body.get('results'), list),
                'Paperless exact trash readback unavailable')
        found.update(row['id'] for row in body['results'] if row.get('id') in identities)
        if body.get('next') is None:
            return found
    raise RuntimeError('Paperless trash readback exceeded its bound')


def retire(origin, owner, created, group):
    results = {}
    for label, target in created['documents'].items():
        try:
            identity = target['document_id']
            checked(identity != origin.app.profile['document_id'], 'Paperless seed cannot be retired')
            path = f'/api/documents/{identity}/'
            status, _, original, _ = origin.request('GET', path + 'download/?original=true', token=owner)
            checked(status == 200 and sha256(original).hexdigest() == target['original_sha256'],
                    'Paperless cleanup original changed')
            removed = origin.request('DELETE', path, token=owner)[0]
            missing = origin.request('GET', path, token=owner)[0]
            checked(removed == 204 and missing == 404 and trash_entries(origin, owner, {identity}) == {identity},
                    'Paperless synthetic document did not enter trash')
            status, body, _, _ = origin.request('POST', '/api/trash/', {'action': 'empty', 'documents': [identity]}, owner)
            checked(status == 200 and body == {'result': 'OK', 'doc_ids': [identity]}
                    and not trash_entries(origin, owner, {identity}), 'exact Paperless trash cleanup differs')
            results[label] = [removed, missing, status]
        except (OSError, RuntimeError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            results[label] = 'UNVERIFIED'

    def remove_identity(path, field, expected):
        status, value, _, _ = origin.request('GET', path, token=owner)
        checked(status == 200 and value.get(field) == expected, 'Paperless cleanup identity differs')
        removed = origin.request('DELETE', path, token=owner)[0]
        return [removed, origin.request('GET', path, token=owner)[0]]

    for label, (identity, username) in created['users'].items():
        try:
            results[label] = remove_identity(f'/api/users/{identity}/', 'username', username)
        except (OSError, RuntimeError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            results[label] = 'UNVERIFIED'
    if group:
        identity, name = group
        try:
            results['group'] = remove_identity(f'/api/groups/{identity}/', 'name', name)
        except (OSError, RuntimeError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            results['group'] = 'UNVERIFIED'
    return results


def qualify(app, directory, attempt):
    origin = OwnerOrigin(app)
    admin = app.profile['token']
    seed_path = app.read_path + 'download/?original=true'
    seed_status, _, raw, _ = origin.request('GET', seed_path, token=admin)
    if seed_status == 401:
        origin.check()
        app.renew()
        admin = app.profile['token']
        seed_status, _, raw, _ = origin.request('GET', seed_path, token=admin)
    checked(seed_status == 200 and sha256(raw).hexdigest() == app.profile['original_sha256'], 'Paperless seed differs')
    created = {'documents': {}, 'users': {}, 'pending': {}}
    group = None
    try:
        target = document(origin, admin, created, 'target', attempt)
        sibling = document(origin, admin, created, 'sibling', attempt)
        subject_id, subject = add_user(origin, admin, created, 'subject', ['view_document'], attempt)
        control_id, control = add_user(origin, admin, created, 'control', ['view_document'], attempt)
        writer_id, writer = add_user(origin, admin, created, 'writer', ['view_document', 'change_document'], attempt)
        checked(len({subject, control, writer, admin}) == 4, 'distinct Paperless native roles required')
        group_name = 'chakra-acl-' + uuid4().hex[:12]
        created['pending']['group'] = {'name': group_name}
        save_assets(attempt, created)
        status, value, _, _ = origin.request('POST', '/api/groups/', {'name': group_name, 'permissions': []}, admin)
        checked(status in {200, 201} and value.get('name') == group_name and p.native_id(value.get('id')),
                'Paperless ACL control group creation failed')
        group = value['id'], group_name
        del created['pending']['group']
        attempt.update(setup_resources=created, group=group)
        original = p.acl({'view': {'users': [subject_id, control_id], 'groups': [group[0]]},
                          'change': {'users': [], 'groups': [group[0]]}})
        target_path = f"/api/documents/{target['document_id']}/"
        sibling_path = f"/api/documents/{sibling['document_id']}/"
        checked(origin.request('PATCH', target_path, {'owner': writer_id, 'set_permissions': original}, admin)[0] == 200
                and live_acl(origin, admin, target, writer_id) == original, 'Paperless target setup ACL differs')
        checked(origin.request('PATCH', sibling_path, {'set_permissions': {
            'view': {'users': [subject_id, control_id], 'groups': [group[0]]}}}, admin)[0] == 200,
                'Paperless sibling grants could not be established')
        writer_denials = {label: origin.request('GET', path, token=writer)[0]
                          for label, path in {'admin': '/api/users/', 'seed': app.read_path, 'sibling': sibling_path}.items()}
        writer_denials['sibling_patch'] = origin.request('PATCH', sibling_path, {'set_permissions': {}}, writer)[0]
        writer_denials['control_patch'] = origin.request('PATCH', target_path, {'set_permissions': {}}, control)[0]
        checked(all(code in p.DENIALS for code in writer_denials.values()), 'Paperless writer authority escaped the target')
        attempt.update(writer_boundary=writer_denials, setup_resources=created, group=group)
        binding = {'scope': app.scope, 'service_bindings': origin.containers, 'owner_origin': origin.origin,
                   'network_namespace': origin.namespace, 'target': target,
                   'sibling': sibling, 'subject': subject_id, 'control': control_id, 'writer': writer_id,
                   'original_acl': original}
        with ExitStack() as cleanup:
            keys = {name: Ed25519PrivateKey.generate() for name in ('owner', 'operator', 'broker')}
            public = {name: key.public_key().public_bytes_raw().hex() for name, key in keys.items()}
            write(directory / 'owner.pub', keys['owner'].public_key().public_bytes_raw())
            children = {}
            for name in ('writer', 'verifier'):
                origin.check()
                children[name] = Client(directory, name, origin.web_id, attempt.attempt_id)
                cleanup.callback(children[name].close)
                public[name] = children[name].receive()['public']
            for name, tokens in {'writer': {'writer': writer}, 'verifier': {'subject': subject, 'control': control}}.items():
                checked(children[name].send({'keys': public, 'binding': binding, 'tokens': tokens}) == {'ready': True},
                        'Paperless role startup failed')
            write(directory / 'authority.json', {'keys': public, 'binding': binding})
            transport = WriterTransport(children['writer'], origin.check)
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
            origin.check()
            checked(live_acl(origin, admin, target, writer_id) == original, 'Paperless original ACL was not restored exactly')
            archive = {'keys': public, 'binding': binding, 'phases': {p.RESTRICT: first, p.RESTORE: second},
                       'journal': broker.journal(), 'checkpoint': broker.journal_checkpoint()}
            checked(verify_archive(archive, (directory / 'owner.pub').read_bytes()), 'Paperless archive refused')
            write(directory / 'verified-trial.json', archive)
            attempt.update(archive_sha256=sha256((directory / 'verified-trial.json').read_bytes()).hexdigest())
        with closing(sqlite3.connect((directory / 'writer-journal' / 'claims.sqlite').as_uri() + '?mode=ro', uri=True)) as db:
            claims = {action: (identity, digest(json.loads(receipt)))
                      for action, identity, receipt in db.execute('SELECT action,request,receipt FROM claims')}
        expected = {action: (row['result']['request_id'], digest(row['receipt'])) for action, row in archive['phases'].items()}
        checked(claims == expected, 'Paperless native writer claims differ')
        attempt.update(native_writer_claims=len(claims))
    finally:
        cleanup = retire(origin, admin, created, group)
        remaining = docker('ps', '-aq', '--no-trunc', '--filter', 'label=io.chakravyuh.paperless-proof=' + attempt.attempt_id)
        attempt.update(cleanup_checks=cleanup, remaining_roles=remaining.splitlines(), outstanding_creations=created['pending'])
        checked(all(row == ([204, 404, 200] if label in created['documents'] else [204, 404])
                    for label, row in cleanup.items()) and not remaining and not created['pending'],
                'owned Paperless cleanup incomplete')
        origin.check()
        metadata_status, seed, _, _ = origin.request('GET', app.read_path, token=admin)
        seed_status, _, raw, _ = origin.request('GET', seed_path, token=admin)
        checked(seed_status == 200 and sha256(raw).hexdigest() == app.profile['original_sha256']
                and metadata_status == 200 and seed.get('id') == app.profile['document_id']
                and seed.get('title') == app.profile['document_title'], 'Paperless seed changed during qualification')
        attempt.update(cleanup_verified=True)


def verify_retained(state, identity):
    if not identifier(identity):
        raise BrokerDenied('exact Paperless attempt ID required')
    ledger = json.loads(private(state / 'attempts' / (identity + '.json')).read_bytes())
    if (ledger.get('attempt_id') != identity or ledger.get('component') != 'paperless-broker-policy'
            or ledger.get('command') != 'qualify_paperless_broker' or ledger.get('status') != 'PASS'
            or ledger.get('cleanup_status') != 'complete' or ledger.get('cleanup_verified') is not True
            or ledger.get('native_writer_claims') != 2 or ledger.get('remaining_roles') != []
            or ledger.get('outstanding_creations') != {}):
        raise BrokerDenied('Paperless attempt did not independently verify native execution and cleanup')
    directory = state / identity
    with private(directory / 'verified-trial.json').open('rb') as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024 or sha256(raw).hexdigest() != ledger.get('archive_sha256'):
        raise BrokerDenied('Paperless archive does not match the qualified attempt')
    owner = private(directory / 'owner.pub').read_bytes()
    return verify_archive(json.loads(raw), owner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', nargs='?', type=Path)
    parser.add_argument('--verify', metavar='ATTEMPT', help='verify a retained owner-local trial without app access')
    args = parser.parse_args()
    state = ROOT / '.local/paperless-broker'
    if bool(args.fixture) == bool(args.verify):
        parser.error('give exactly one owned fixture or attempt to verify')
    if args.verify:
        checked(verify_retained(state, args.verify), 'retained Paperless evidence refused')
        print('VERIFIED — historical Paperless restriction and recovery')
        return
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
