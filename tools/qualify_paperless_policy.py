"""Qualify Paperless document-scoped policy enforcement and native readback."""

import argparse
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import time
from uuid import uuid4

from chakravyuh.attempts import AttemptLedger
from tools.application_profiles import application_request
from tools.paperless_pilot import Paperless
from tools.qualify_docker_observation import ROOT
from tools.twenty_principal_lab import run

DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')


def checked(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def request(app, method, path, payload=None, token=None, timeout=10):
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json; version=10'}
    if token is not None:
        headers['Authorization'] = 'Token ' + token
    return application_request(app.profile['origin'], method, path, payload, headers, timeout=timeout)


def step(lab, operation, **observation):
    lab.checks.append(dict(operation=operation, **observation))
    lab.attempt.update(checks=lab.checks)


def seed_digest_value(raw, expected):
    return sha256(raw).hexdigest() == expected


def scoped_user_flags(body):
    return (body.get('is_superuser') is False and body.get('is_staff') is False
            and body.get('groups') in ([], None))


def set_permissions(app, token, document_id, user_id, users):
    payload = {'set_permissions': {
        'view': {'users': users, 'groups': []},
        'change': {'users': None, 'groups': None}}}
    return request(app, 'PATCH', '/api/documents/' + str(document_id) + '/', payload, token)


def create_user(app, token, username, password):
    payload = {'username': username, 'password': password, 'is_active': True,
               'is_staff': False, 'is_superuser': False,
               'user_permissions': ['view_document']}
    return request(app, 'POST', '/api/users/', payload, token)


def token_login(app, username, password):
    return request(app, 'POST', '/api/token/', {'username': username, 'password': password})


def exact_document(app, token, row):
    path = '/api/documents/' + str(row['document_id']) + '/'
    status, body, _, _ = request(app, 'GET', path, token=token)
    correct = (status == 200 and isinstance(body, dict)
               and body.get('id') == row['document_id']
               and body.get('title') == row['document_title'])
    status_d, _, raw, _ = request(app, 'GET', path + 'download/?original=true', token=token)
    digest = status_d == 200 and sha256(raw).hexdigest() == row['original_sha256']
    return correct and digest, status, status_d


def denied(lab, app, token, row, *, operation):
    path = '/api/documents/' + str(row['document_id']) + '/'
    status, body, raw, _ = request(app, 'GET', path, token=token)
    text = json.dumps(body) if isinstance(body, dict) else raw.decode(errors='replace')
    good = (status in (401, 403, 404)
            and row['document_title'] not in text
            and row['original_sha256'] not in text)
    step(lab, operation=operation, http=status, denied=good)
    checked(good, operation + ' native denial differs')
    status_d, _, download, _ = request(app, 'GET', path + 'download/?original=true', token=token)
    good_download = status_d in (401, 403, 404) and download[:5] != b'%PDF-'
    step(lab, operation=operation + '_download', http=status_d, denied=good_download)
    checked(good_download, operation + ' download denial differs')


class PolicyLab:
    def __init__(self, directory, attempt):
        self.directory = Path(directory)
        self.attempt = attempt
        self.app = Paperless(self.directory)
        self.checks = []
        attempt.update(component_fixture=self.app.profile['deployment_id'],
                       deployment=self.app.profile['project'])


def qualify(lab):
    app = lab.app
    identity = app.refresh()
    lab.attempt.update(native_bindings=identity)
    app.renew()
    owner = app.profile['token']
    seed = app.read()
    checked(seed[0] == 200 and seed[1], 'D6 seed document unavailable')
    seed_path = '/api/documents/' + str(seed_document(app)) + '/download/?original=true'
    status, _, seed_raw, _ = request(app, 'GET', seed_path, token=owner)
    seed_digest = status == 200 and seed_digest_value(seed_raw, app.profile['original_sha256'])
    checked(seed_digest, 'D6 seed original digest differs')
    step(lab, 'seed_document_read', http=seed[0], correct=seed[1], digest=seed_digest)

    created = {'user': None, 'target': None, 'sibling': None}
    lab.attempt.update(created_resources=created)
    try:
        target = app.workflows(1)[0]
        created['target'] = target['document_id']
        sibling = app.workflows(1)[0]
        created['sibling'] = sibling['document_id']
        lab.attempt.update(created_resources=created)
        checked(target['document_id'] != sibling['document_id'], 'distinct documents required')
        username = 'policy-' + uuid4().hex[:10]
        password = secrets.token_urlsafe(18)
        status, body, _, _ = create_user(app, owner, username, password)
        checked(status in (200, 201) and isinstance(body, dict) and body.get('id'),
                'synthetic user creation failed')
        user_id = body['id']
        created['user'] = user_id
        lab.attempt.update(created_resources=created)
        flags = scoped_user_flags(body)
        step(lab, 'synthetic_user_created', http=status, is_superuser=body.get('is_superuser'),
             is_staff=body.get('is_staff'), groups_ok=body.get('groups') in ([], None),
             permissions_ok=body.get('user_permissions') == ['view_document'])
        checked(flags, 'synthetic user is not a scoped non-superuser')
        status, body, _, _ = token_login(app, username, password)
        checked(status == 200 and isinstance(body, dict) and body.get('token'),
                'synthetic user token login failed')
        user_token = body['token']
        status, _, _, _ = request(app, 'GET', '/api/users/', token=user_token)
        step(lab, 'user_admin_route_denied', http=status, denied=status in (401, 403))
        checked(status in (401, 403), 'synthetic user reached user administration')
        seed_row = {'document_id': seed_document(app),
                    'document_title': app.profile['document_title'],
                    'original_sha256': app.profile['original_sha256']}
        denied(lab, app, user_token, seed_row, operation='scoped_user_seed_before_grant')

        for row, label in ((target, 'target'), (sibling, 'sibling')):
            status, body, _, _ = set_permissions(app, owner, row['document_id'], user_id, [user_id])
            step(lab, label + '_permission_set', http=status)
            checked(status == 200, label + ' permission set failed')
        for row, label in ((target, 'target'), (sibling, 'sibling')):
            correct, meta, digest = exact_document(app, user_token, row)
            step(lab, label + '_permitted_read', http=meta, download=digest, correct=correct)
            checked(correct, label + ' permitted read failed')

        status, _, _, _ = request(app, 'PATCH',
                                  '/api/documents/' + str(target['document_id']) + '/',
                                  {'title': 'unauthorized policy edit'}, user_token)
        step(lab, 'change_without_grant_denied', http=status, denied=status in (401, 403, 404))
        checked(status in (401, 403, 404), 'document change without grant succeeded')
        status, _, _, _ = set_permissions(app, user_token, target['document_id'], user_id, [user_id])
        step(lab, 'permission_change_without_grant_denied', http=status,
             denied=status in (401, 403, 404))
        checked(status in (401, 403, 404), 'permission change without grant succeeded')

        status, _, _, _ = set_permissions(app, owner, target['document_id'], user_id, [])
        step(lab, 'target_view_removed', http=status)
        checked(status == 200, 'target permission removal failed')
        denied(lab, app, user_token, target, operation='post_effect_target')
        correct, meta, digest = exact_document(app, owner, target)
        step(lab, 'owner_target_readback', http=meta, download=digest, correct=correct)
        checked(correct, 'owner target readback failed after effect')
        correct, meta, digest = exact_document(app, user_token, sibling)
        step(lab, 'sibling_unaffected', http=meta, download=digest, correct=correct)
        checked(correct, 'sibling document read changed after effect')
        status, _, _, _ = request(app, 'GET',
                                  '/api/documents/' + str(seed_document(app)) + '/')
        step(lab, 'anonymous_seed_read_denied', http=status, denied=status in (401, 403))
        checked(status in (401, 403), 'anonymous document read succeeded')
    finally:
        cleanup = cleanup_resources(app, owner, created)
        lab.attempt.update(cleanup=cleanup)
        checked(all(row['status'] in (200, 202, 204, 404, 'NOT CREATED')
                    for row in cleanup.values()),
                'Paperless policy cleanup incomplete')
        checked(app.read()[0] == 200 and app.read()[1], 'D6 seed changed after cleanup')
        checked(app.refresh() == identity, 'Paperless native binding changed')


def seed_document(app):
    return app.profile['document_id']


def cleanup_resources(app, owner, created):
    rows = {}
    for label in ('user', 'target', 'sibling'):
        identity = created.get(label)
        if identity is None:
            rows[label] = {'status': 'NOT CREATED'}
            continue
        route = '/api/users/' if label == 'user' else '/api/documents/'
        status, _, _, _ = request(app, 'DELETE', route + str(identity) + '/', token=owner)
        rows[label] = {'status': status}
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('paperless-policy', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_paperless_policy',
        directory=ROOT / '.local' / 'paperless-policy' / 'attempts')
    files = ('tools/qualify_paperless_policy.py', 'tests/test_paperless_policy.py',
             'tools/paperless_pilot.py',
             'tools/application_profiles.py', 'chakravyuh/attempts.py',
             'chakravyuh/evidence.py', 'uv.lock')
    attempt.update(source_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest()
                                  for name in files})
    try:
        directory = args.directory.absolute()
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(lock, LOCK_EX | LOCK_NB)
            qualify(PolicyLab(directory, attempt))
        finally:
            os.close(lock)
        attempt.finish('SCOPED_PASS', cleanup_remaining={})
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()