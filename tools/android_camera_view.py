"""Prepare, observe and open the one-phone report in ChakraView."""

import argparse
import base64
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import os
import secrets
import sqlite3
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters.android_admission import admission_identity, check_binding
from chakravyuh.adapters.android_package import CHECKPOINT, DOMAIN as PACKAGE_DOMAIN, POLICY_ID, RESTORE, SUSPEND
from chakravyuh.adapters.android_report import (
    AndroidLog, AndroidReport, REGISTRATION, SOURCE_ROLES, registration, verify_android_download,
)
from chakravyuh.adapters.workload import check, sign
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.incident_report import verify_stream
from chakravyuh.operator_api import Account, Incident, OperatorAPI
from chakravyuh.response_broker import identifier
from tools.android_camera_setup import write_private


BROKER_PIN = b'CHAKRAVYUH-ANDROID-REPORT-BROKER-PIN-v1\0'


def private_json(directory, filename):
    with _private(directory / filename).open('rb') as file:
        return _decode(file.read(16_385))


def key_at(directory, role):
    key_dir = _private(directory / role, directory=True)
    return Ed25519PrivateKey.from_private_bytes(_private(key_dir / 'signing.key').read_bytes())


def init(args):
    camera = _private(args.camera_fixture.absolute(), directory=True)
    binding = private_json(camera, 'binding.json')
    check_binding(binding)
    directory = args.directory.absolute()
    directory.mkdir(mode=0o700)
    keys = {}
    for role in ['owner', 'report', *SOURCE_ROLES]:
        sub = directory / role
        sub.mkdir(mode=0o700)
        keys[role] = Ed25519PrivateKey.generate()
        write_private(sub / 'signing.key', keys[role].private_bytes_raw())
    value = {'schema': 'android-report-v1', 'system_id': binding['system_id'],
             'incident_id': secrets.token_hex(16), 'revision': binding['revision'], 'binding_sha256': digest(binding),
             'mode': 'LIVE_DEVICE', 'report_public': keys['report'].public_key().public_bytes_raw().hex(),
             'sources': {role: keys[role].public_key().public_bytes_raw().hex() for role in SOURCE_ROLES}}
    write_private(directory / 'registration.json', canonical(sign(value, keys['owner'], REGISTRATION)))
    write_private(directory / 'owner.pub', keys['owner'].public_key().public_bytes_raw())
    write_private(directory / 'camera-fixture', str(camera).encode())
    camera_owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(_private(camera / 'owner.pub').read_text().strip()))
    expected = admission_identity(digest(binding), camera_owner, private_json(camera, 'control.json'))
    write_private(directory / 'camera-authority', expected.encode())
    for role in SOURCE_ROLES:
        AndroidLog(directory, role, keys[role], value)
    print(canonical({'incident_id': value['incident_id'], 'system_id': value['system_id']}).decode())


def trust(directory):
    directory = _private(directory.absolute(), directory=True)
    owner = Ed25519PublicKey.from_public_bytes(_private(directory / 'owner.pub').read_bytes())
    envelope = private_json(directory, 'registration.json')
    return envelope, owner, registration(envelope, owner)


def load_log(directory, role, binding_id=None, authority_id=None):
    directory = _private(directory.absolute(), directory=True)
    _, _, value = trust(directory)
    if binding_id is not None and value['binding_sha256'] != binding_id:
        raise ValueError('Android evidence registration differs from camera fixture')
    if binding_id is not None and _private(directory / 'camera-authority').read_text() != authority_id:
        raise ValueError('Android evidence authority differs from camera fixture')
    return AndroidLog(directory, role, key_at(directory, role), value)


def request_state(directory, request):
    camera = _private(Path(_private(directory / 'camera-fixture').read_text()), directory=True)
    path = _private(camera / 'admission.db').as_uri() + '?mode=ro'
    with closing(sqlite3.connect(path, uri=True)) as db:
        db.execute('BEGIN')
        pinned = _private(directory / 'camera-authority').read_text()
        if db.execute('SELECT identity FROM binding WHERE slot=1').fetchone() != (pinned,):
            raise ValueError('Android source database authority differs')
        row = db.execute(
            'SELECT r.state,r.operator,i.digest,i.body,t.requested,t.terminal FROM photo_request r '
            'JOIN photo_request_time t ON t.id=r.id LEFT JOIN photo_images p ON '
            'p.request=r.id LEFT JOIN images i ON i.id=p.image WHERE r.id=?', (request,),
        ).fetchone()
    if row is None:
        raise ValueError('unknown Android photo request')
    state, actor, recorded, image, requested, terminal = row
    actual = sha256(image).hexdigest() if image is not None else None
    if recorded != actual or (state == 'uploaded') != (image is not None):
        raise ValueError('invalid Android photo readback')
    if type(requested) is not int or type(terminal) is not int or not 0 < requested <= terminal:
        raise ValueError('original Android request window unavailable')
    return {'request': request, 'state': state, 'actor': actor, 'image_sha256': actual,
            'requested_ns': requested, 'terminal_ns': terminal}


def observation_window(raw, stored, now):
    return (type(raw['started_ns']) is int and type(raw['observed_ns']) is int
            and 0 <= now - raw['observed_ns'] <= 30 * 10**9
            and 0 <= raw['observed_ns'] - raw['started_ns'] <= 30 * 10**9
            and raw['started_ns'] <= stored['requested_ns'] <= stored['terminal_ns'] <= raw['observed_ns'])


def observe(args):
    directory = _private(args.directory.absolute(), directory=True)
    raw = _decode(_private(args.native_observation).read_bytes())
    if (not isinstance(raw, dict) or set(raw) != {'request', 'camera', 'started_ns', 'observed_ns', 'evidence_sha256'}
            or not identifier(raw['request']) or raw['camera'] not in {'activated', 'idle'}
            or not identifier(raw['evidence_sha256'], 64)
            or type(raw['observed_ns']) is not int or not 0 <= time.time_ns() - raw['observed_ns'] <= 30 * 10**9):
        raise ValueError('fresh, exact independent camera observation required')
    native = _private(args.native_artifact)
    if not 0 < native.stat().st_size <= 8 * 1024 * 1024 or sha256(native.read_bytes()).hexdigest() != raw['evidence_sha256']:
        raise ValueError('independent native artifact differs')
    stored = request_state(directory, raw['request'])
    if (not observation_window(raw, stored, time.time_ns())
            or (raw['camera'] == 'activated' and stored['state'] != 'uploaded')
            or (raw['camera'] == 'idle' and stored['state'] not in {'denied', 'revoked'})):
        raise ValueError('independent camera readback and backend state disagree')
    entry = load_log(directory, 'android_observer').record(
        'camera', raw['camera'], raw['request'], digest(raw), observed_ns=raw['observed_ns'],
    )
    print(digest(entry))


def record_photo(args):
    directory = _private(args.directory.absolute(), directory=True)
    if not identifier(args.request):
        raise ValueError('invalid Android photo request')
    stored = request_state(directory, args.request)
    status = {'uploaded': 'captured', 'denied': 'denied', 'revoked': 'revoked'}.get(stored['state'])
    if status is None:
        raise ValueError('Android photo request outcome is still pending')
    entry = load_log(directory, 'android_backend').record(
        'photo', status, args.request, digest(stored), observed_ns=stored['terminal_ns'],
    )
    print(digest(entry))


def pin_broker(args):
    directory = _private(args.directory.absolute(), directory=True)
    _, _, value = trust(directory)
    fixture = _private(args.broker_fixture.absolute(), directory=True)
    if digest(private_json(fixture, 'binding.json')) != value['binding_sha256']:
        raise ValueError('Android package broker binding differs')
    public = private_json(fixture, 'public.json')['broker']
    if not identifier(public, 64):
        raise ValueError('invalid Android package broker key')
    pin = {'binding_sha256': value['binding_sha256'], 'incident_id': value['incident_id'], 'broker_public': public}
    write_private(directory / 'broker-pin.json', canonical(sign(pin, key_at(directory, 'owner'), BROKER_PIN)))
    print(digest(pin))


def broker_event(args):
    directory = _private(args.directory.absolute(), directory=True)
    observer = load_log(directory, 'android_broker')
    fixture = _private(args.broker_fixture.absolute(), directory=True)
    if digest(private_json(fixture, 'binding.json')) != observer.registration['binding_sha256']:
        raise ValueError('Android package broker binding differs')
    _, owner, value = trust(directory)
    pinned = check(private_json(directory, 'broker-pin.json'), owner, BROKER_PIN,
                   {'binding_sha256', 'incident_id', 'broker_public'})
    if (pinned['binding_sha256'] != value['binding_sha256'] or pinned['incident_id'] != value['incident_id']
            or pinned['broker_public'] != private_json(fixture, 'public.json')['broker']):
        raise ValueError('Android package broker identity differs from owner pin')
    broker = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned['broker_public']))
    broker_path = _private(fixture / 'broker' / 'broker.db').as_uri() + '?mode=ro'
    with closing(sqlite3.connect(broker_path, uri=True)) as db:
        db.execute('BEGIN')
        entries = [_decode(row[0]) for row in db.execute('SELECT envelope FROM journal ORDER BY sequence')]
        row = db.execute("SELECT envelope FROM journal WHERE json_extract(envelope,'$.value.request_id')=? "
                         "ORDER BY sequence DESC LIMIT 1", (args.request,)).fetchone()
    if row is None or not entries:
        raise ValueError('Android broker did not record the request')
    selected = _decode(row[0])
    checkpoint = _decode(_private(args.checkpoint).read_bytes())
    sealed = check(checkpoint, broker, CHECKPOINT, {'policy', 'count', 'head', 'recorded_ns'})
    if sealed['policy'] != POLICY_ID:
        raise ValueError('wrong Android broker checkpoint policy')
    verify_stream(entries, broker, PACKAGE_DOMAIN, {'count': sealed['count'], 'head': sealed['head']})
    if selected['value']['policy'] != POLICY_ID:
        raise ValueError('wrong Android broker policy')
    event = selected['value']
    state = 'pending'
    if event['state'] == 'verified':
        state = {SUSPEND: 'suspended', RESTORE: 'restored'}[event['detail']['action']]
    envelope = observer.record('package', state, args.request, digest(selected),
                               observed_ns=event['recorded_ns'])
    print(digest(envelope))


def show(args):
    from playwright.sync_api import expect, sync_playwright

    directory = _private(args.directory.absolute(), directory=True)
    os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(Path('.local/playwright-browsers').resolve()))
    envelope, owner, _ = trust(directory)
    report = AndroidReport(directory, envelope, owner, key_at(directory, 'report'))
    incident = Incident(report.id, report, view=report.view)
    session = directory / ('view-' + secrets.token_hex(8))
    session.mkdir(mode=0o700)
    pki = browser_pki(session)
    certificate = x509.load_pem_x509_certificate((pki / 'server.crt').read_bytes())
    public = certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(sha256(public).digest()).decode()
    token = secrets.token_hex(32)
    account = Account('android-lab-viewer', sha256(token.encode()).hexdigest(), 'viewer',
                      frozenset({incident.id}), time.time_ns() + 3600 * 10**9)
    api = OperatorAPI(session, accounts=[account], incidents=[incident], dashboard=True,
                      audit_key=Ed25519PrivateKey.generate(), certificate=pki / 'server.crt', private_key=pki / 'server.key')
    api.start()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=False, args=['--ignore-certificate-errors-spki-list=' + pin])
            try:
                page = browser.new_page()
                page.route('**/*', lambda route: route.continue_()
                           if route.request.url.startswith(api.origin + '/') else route.abort())
                page.goto(api.origin)
                page.locator('#access-token').fill(token)
                page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer')
                print('Showing signed Android lab evidence. Close the window to finish.', flush=True)
                page.wait_for_event('close', timeout=0)
            finally:
                browser.close()
    finally:
        api.close()


def export(args):
    directory = _private(args.directory.absolute(), directory=True)
    envelope, owner, _ = trust(directory)
    report = AndroidReport(directory, envelope, owner, key_at(directory, 'report'))
    document = report()
    tails = {role: source['tail'] for role, source in document['value']['artifacts'].items()}
    report.verify_download(document, tails)
    write_private(args.pins, canonical({'registration_sha256': digest(envelope), 'tails': tails}))
    write_private(args.report, canonical(document))
    print(digest(document))


def verify_export(args):
    envelope, owner, _ = trust(args.directory)
    pins = _decode(_private(args.pins).read_bytes())
    artifact = _private(args.report)
    if pins['registration_sha256'] != digest(envelope) or artifact.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Android report trust or export bounds differ')
    result = verify_android_download(_decode(artifact.read_bytes()), owner, envelope, pins['tails'])
    print(canonical(result).decode('ascii'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True, type=Path)
    sub = parser.add_subparsers(required=True)
    prepare = sub.add_parser('init')
    prepare.add_argument('--camera-fixture', type=Path, required=True)
    prepare.set_defaults(run=init)
    observer = sub.add_parser('observe')
    observer.add_argument('--native-observation', type=Path, required=True)
    observer.add_argument('--native-artifact', type=Path, required=True)
    observer.set_defaults(run=observe)
    recorded = sub.add_parser('record-photo')
    recorded.add_argument('--request', required=True)
    recorded.set_defaults(run=record_photo)
    pin = sub.add_parser('pin-broker')
    pin.add_argument('--broker-fixture', type=Path, required=True)
    pin.set_defaults(run=pin_broker)
    package = sub.add_parser('broker-event')
    package.add_argument('--broker-fixture', type=Path, required=True)
    package.add_argument('--request', required=True)
    package.add_argument('--checkpoint', type=Path, required=True)
    package.set_defaults(run=broker_event)
    sub.add_parser('show').set_defaults(run=show)
    for action, run in (('export', export), ('verify-export', verify_export)):
        artifact = sub.add_parser(action)
        artifact.add_argument('--report', type=Path, required=True)
        artifact.add_argument('--pins', type=Path, required=True)
        artifact.set_defaults(run=run)
    args = parser.parse_args()
    args.run(args)


if __name__ == '__main__':
    main()
