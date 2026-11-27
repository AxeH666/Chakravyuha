"""Run one fixed native operation under the selected lab role."""

import json
from hashlib import sha256
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.adapters import credential_response as response
from chakravyuh.adapters.workload import _ProbeConnection, check, sign
from chakravyuh.authorization import request, tls_context
from chakravyuh.evidence import canonical, digest
from chakravyuh.transport_budget import Deadline
from runtime.docker_adapter_host import decode
from runtime.twenty_credential_writer import TwentyOrigin
from tools.qualify_twenty_principals import (
    JSON_HEADERS, NativeRefusal, TwentyPrincipalLab, exact_record,
)
from tools.qualify_docker_observation import write

KEYS = Path('/run/keys')
STATE = Path('/run/owned')
BUSINESS_DOMAIN = b'CHAKRAVYUH-TWENTY-BUSINESS-CONTROL-v1\0'
TREASURY_READBACK_DOMAIN = b'CHAKRAVYUH-TWENTY-TREASURY-READBACK-v1\0'
PRESSURE_READBACK_DOMAIN = b'CHAKRAVYUH-TWENTY-PRESSURE-READBACK-v1\0'
ROUTING_ADMISSION_DOMAIN = b'CHAKRAVYUH-TWENTY-ROUTING-ADMISSION-v1\0'
ROUTING_ADMISSION_FIELDS = {'workspace', 'origin_sha256', 'nonce', 'session_sha256', 'member_id', 'record', 'recorded_ns'}
BUSINESS_FIELDS = {'schema', 'grant_id', 'started_ns', 'finished_ns', 'workflows'}
WORKFLOW_FIELDS = {'created_ns', 'read_ns', 'updated_ns', 'readback_ns'}
NATIVE_DENIALS = {
    403: {'error': 'FORBIDDEN_EXCEPTION', 'messages': ['This API Key is revoked'], 'statusCode': 403},
}


def pinned_denial(status, body):
    return status in NATIVE_DENIALS and body == NATIVE_DENIALS[status]



def checked_business(envelope, public, receipt):
    value = check(envelope, public, BUSINESS_DOMAIN, BUSINESS_FIELDS)
    if (value['schema'] != 'twenty-business-control-v1'
            or value['grant_id'] != receipt['grant_id']
            or type(value['started_ns']) is not int or type(value['finished_ns']) is not int
            or not value['started_ns'] <= receipt['completed_ns']
            or not value['finished_ns'] >= receipt['dispatch_ns']
            or not isinstance(value['workflows'], list) or len(value['workflows']) != 2):
        raise NativeRefusal('concurrent business activity unverified')
    overlapped = False
    for row in value['workflows']:
        if (set(row) != WORKFLOW_FIELDS
                or not all(type(row[k]) is int for k in WORKFLOW_FIELDS)
                or not value['started_ns'] <= row['created_ns'] <= row['read_ns']
                <= row['updated_ns'] <= row['readback_ns'] <= value['finished_ns']):
            raise NativeRefusal('native business workflow times unverified')
        overlapped |= receipt['dispatch_ns'] <= row['updated_ns'] <= row['readback_ns']
    if not overlapped:
        raise NativeRefusal('no verified write and readback during response')
    return value


def read(path):
    return json.loads(path.read_bytes())


def signing_key(name):
    return Ed25519PrivateKey.from_private_bytes((KEYS / f'{name}.key').read_bytes())


def public_key(name):
    return Ed25519PublicKey.from_public_bytes((KEYS / f'{name}.pub').read_bytes())


class PrivateCRM(TwentyPrincipalLab):
    """Owner and probe helpers share the native API oracles from package 1."""

    def __init__(self, profile):
        self.origin = profile['origin']
        self.origin_host = profile['origin_host']
        self.address = profile['origin_binding']['server_ip']
        self.checks = []

    def step(self, **observation):
        self.checks.append(observation | {'recorded_ns': time.time_ns()})

    def request(self, method, path, payload=None, token=None):
        headers = JSON_HEADERS | {'Host': self.origin_host}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        start = time.monotonic_ns()
        deadline = Deadline(3)
        connection = _ProbeConnection(self.address, 3000, timeout=3, deadline=deadline)
        try:
            connection.request(method, path, canonical(payload) if payload is not None else None,
                               headers=headers)
            result = connection.getresponse()
            raw = result.read(16385)
            if len(raw) > 16384 or result.length not in (None, 0):
                raise NativeRefusal('bounded native response required')
            try:
                value = decode(raw)
            except (ValueError, UnicodeError):
                value = None
            return result.status, value, raw, (time.monotonic_ns() - start) / 1e6
        finally:
            deadline.close()
            connection.close()

    def company(self, profile, token):
        company = profile['company']
        status, body, raw, elapsed = self.request('GET', '/rest/companies/' + company['id'], token=token)
        return {
            'status': status, 'exact': status == 200 and exact_record(
                body, 'company', company['id'], company['name']),
            'record_bytes': 0 if pinned_denial(status, body) else len(raw),
            'elapsed_ms': elapsed,
        }


def provision_material(profile, crm, accounts, *, trials=('normal', 'lost')):
    keys = {}
    sessions = {}
    for role, account in accounts.items():
        sessions[role] = crm.login(account)
        workspace = crm.metadata('currentWorkspace', 'query {currentWorkspace{id}}',
                                 token=sessions[role]['token'])
        if workspace != {'id': profile['workspace_id']}:
            raise NativeRefusal('native login workspace differs')
    owner = sessions.pop('owner')['token']
    label = 'Response readback ' + profile['run_id'][:8]
    reader_role = crm.role(owner, label, api_key=True)
    flags = crm.metadata('upsertPermissionFlags',
        'mutation Flags($input:UpsertPermissionFlagsInput!){'
        'upsertPermissionFlags(upsertPermissionFlagsInput:$input){id flag roleId}}',
        {'input': {'roleId': reader_role, 'permissionFlagKeys': ['API_KEYS_AND_WEBHOOKS']}},
        owner)
    if [(row['flag'], row['roleId']) for row in flags] != [('API_KEYS_AND_WEBHOOKS', reader_role)]:
        raise NativeRefusal('readback key permission differs')
    keys['reader'] = crm.key(owner, reader_role, label)
    names = [*trials, 'excluded']
    if profile.get('fresh_sibling'):
        names.append('sibling')
    for name in names:
        keys[name] = crm.key(owner, profile['integration_role'], name + ' ' + label)
    # Prove the native readback role has no key mutation privilege against a
    # disposable key excluded from all broker grants.
    crm.metadata('revokeApiKey',
        'mutation Refuse($id:UUID!){revokeApiKey(input:{id:$id}){id}}',
        {'id': keys['excluded']['id']}, keys['reader']['token'], expect_denied=True)
    return {'keys': keys, 'sessions': sessions, 'checks': crm.checks}


def provision(profile, crm):
    setup = provision_material(profile, crm, read(KEYS / 'accounts.json'))
    write(STATE / 'setup-result.json', setup)
    return {'created': len(setup['keys']), 'native_role_refusal': True, 'operations': len(crm.checks)}


def preflight(profile, crm):
    capture = read(STATE / 'preflight-input.json')
    grant = response.read_grant(capture['grant'], public_key('owner'), time.time_ns())
    event = response.read_event(capture['event'], public_key('witness'))
    reader = TwentyOrigin(profile['origin_host'], profile['reader']['token'], crm.address)
    if (reader.workspace() != grant['workspace']
            or digest(profile['origin_binding']) != grant['origin_sha256']):
        raise NativeRefusal('preflight is scoped to a different origin')
    native = reader.lookup(grant['credential'])
    target = crm.company(profile, profile['target']['token'])
    sibling = crm.company(profile, profile['sibling']['token'])
    marked = native['revokedAt'] is None and native['expiresAt'] == profile['target']['expiresAt']
    if (not marked or not target['exact'] or not sibling['exact']
            or grant['credential'] != profile['target']['id']
            or grant['credential'] != event['credential'] or grant['sibling'] != profile['sibling']['id']):
        raise NativeRefusal('native key pre-action observations disagree')
    stamp = time.time_ns()
    value = {'schema': 'application-credential-preflight-v1', 'grant_id': digest(capture['grant']),
             'event_id': digest(capture['event']), 'recorded_ns': stamp,
             'credential': grant['credential'], 'expires_at': native['expiresAt'],
             'target_ok': True, 'sibling_ok': True, 'origin_sha256': grant['origin_sha256']}
    return {'preflight': sign(value, signing_key('verifier'), response.PREFLIGHT_DOMAIN),
            'target': target, 'sibling': sibling}


def workflow_samples(checks):
    if len(checks) != 8:
        raise NativeRefusal('two independent persisted business workflows required')
    return [{key: checks[index + offset]['recorded_ns'] for offset, key in enumerate(
        ('created_ns', 'read_ns', 'updated_ns', 'readback_ns')
    )} for index in (0, 4)]


def business(profile, crm):
    grant = response.read_grant(read(STATE / 'active-grant.json'),
                                public_key('owner'), time.time_ns())
    if grant['workspace'] != profile['workspace_id']:
        raise NativeRefusal('business control workspace differs')
    started = time.time_ns()
    token = profile['business']['token']
    if not crm.company(profile, token)['exact']:
        raise NativeRefusal('concurrent business control unavailable')
    write(Path('/run/progress/start.json'), {'started_ns': started})
    crm.company_workflow(token)
    for index in range(8):
        time.sleep(.5)
        if not crm.company(profile, token)['exact']:
            raise NativeRefusal('business read unavailable during response')
        if index == 3:
            crm.company_workflow(token)
    value = {'schema': 'twenty-business-control-v1',
             'grant_id': digest(read(STATE / 'active-grant.json')),
             'started_ns': started, 'finished_ns': time.time_ns(),
             'workflows': workflow_samples(crm.checks)}
    return {'receipt': sign(value, signing_key('business'), BUSINESS_DOMAIN),
            'native_checks': crm.checks}


def verify_effect(profile, crm):
    material = read(STATE / 'proof-input.json')
    receipt = check(material['receipt'], public_key('receipt'),
                    response.RECEIPT_DOMAIN, response.RECEIPT_FIELDS)
    if receipt['credential'] != profile['target']['id']:
        raise NativeRefusal('wrong native verification target')
    if (digest(profile['origin_binding']) != receipt['origin_sha256']
            or receipt['workspace'] != profile['workspace_id']
            or receipt['expires_at'] != profile['target']['expiresAt']):
        raise NativeRefusal('credential proof identity differs')
    checked_business(material['business'], public_key('business'), receipt)
    reader = TwentyOrigin(profile['origin_host'], profile['reader']['token'], crm.address)
    if reader.workspace() != receipt['workspace']:
        raise NativeRefusal('verification origin workspace differs')
    observations, samples = [], []
    for index in range(3):
        if index:
            time.sleep(1.05)
        native = reader.lookup(receipt['credential'])
        if native != {'id': receipt['credential'], 'revokedAt': receipt['revoked_at'],
                      'expiresAt': receipt['expires_at']}:
            raise NativeRefusal('native key readback differs from writer receipt')
        target = crm.company(profile, profile['target']['token'])
        sibling = crm.company(profile, profile['sibling']['token'])
        sample = {'recorded_ns': time.time_ns(), 'target_status': target['status'],
                  'target_record_bytes': target['record_bytes'], 'sibling_ok': sibling['exact']}
        samples.append(sample)
        observations.append({'target': target, 'sibling': sibling})
    value = {'schema': 'application-credential-proof-v1',
             **{k: receipt[k] for k in ('request_id', 'grant_id', 'credential', 'workspace',
                                       'revoked_at', 'expires_at', 'origin_sha256')},
             'samples': samples, 'receipt_id': digest(material['receipt']),
             'business_continued': True}
    proof = sign(value, signing_key('verifier'), response.PROOF_DOMAIN)
    response.verify_proof(proof, public_key('verifier'), material['receipt'], receipt)
    return {'proof': proof, 'observations': observations}


def call_writer(operation):
    status, payload, _ = request(tls_context(KEYS, 'client'), 'writer', 'POST',
        '/' + operation, headers={'Content-Type': 'application/json'},
        body=(STATE / 'writer-rpc.json').read_bytes(), timeout=6)
    return {'status': status, 'payload': payload}


def treasury_reference_name(ciphertext_sha256):
    if (len(ciphertext_sha256) != 64 or bytes.fromhex(ciphertext_sha256).hex() != ciphertext_sha256):
        raise ValueError('canonical Treasury reference required')
    return 'Treasury reference ' + ciphertext_sha256


def treasury_readback(profile, crm):
    reference = read(STATE / 'treasury-reference.json')
    company = {'id': reference['company'], 'name': treasury_reference_name(reference['ciphertext_sha256'])}
    origin = profile['origin_binding']
    workspace = TwentyOrigin(profile['origin_host'], profile['reader']['token'], crm.address).workspace()
    result = crm.company({'company': company}, profile['sibling']['token'])
    if workspace != profile['workspace_id'] or result['status'] != 200 or not result['exact']:
        raise NativeRefusal('native Treasury reference or workspace differs')
    return sign({
        'schema': 'twenty-treasury-readback-v1', 'workspace': workspace,
        'origin_sha256': digest(origin), 'registration_sha256': origin['registration_sha256'],
        'company': company['id'], 'ciphertext_sha256': reference['ciphertext_sha256'],
        'credential': profile['sibling']['id'], 'status': result['status'], 'recorded_ns': time.time_ns(),
    }, signing_key('verifier'), TREASURY_READBACK_DOMAIN)


def pressure_readback(profile, crm):
    sample = read(STATE / 'pressure-reference.json')
    effects = sample['effects']
    origin = profile['origin_binding']
    workspace = TwentyOrigin(profile['origin_host'], profile['reader']['token'], crm.address).workspace()
    if workspace != profile['workspace_id'] or len(effects) != 8 or len({row['id'] for row in effects}) != 8:
        raise NativeRefusal('native pressure workload reference differs')
    for row in effects:
        result = crm.company({'company': row}, profile['sibling']['token'])
        if not result['exact']:
            raise NativeRefusal('native pressure record did not survive the guarded response')
    return sign({
        'schema': 'twenty-pressure-readback-v1', 'workspace': workspace,
        'origin_sha256': digest(origin), 'registration_sha256': origin['registration_sha256'],
        'checkpoint_sha256': sample['checkpoint_sha256'],
        'credential': profile['sibling']['id'], 'effects_sha256': digest(effects),
        'count': len(effects), 'recorded_ns': time.time_ns(),
    }, signing_key('verifier'), PRESSURE_READBACK_DOMAIN)


def routing_admission(profile, crm):
    raw = sys.stdin.buffer.read(8193)
    if len(raw) > 8192:
        raise NativeRefusal('bounded Twenty routing credentials required')
    inputs = decode(raw)
    token, nonce = inputs['token'], inputs['nonce']
    if (set(inputs) != {'token', 'nonce'} or not isinstance(token, str)
            or not 32 <= len(token) <= 4096 or not token.isascii()
            or not isinstance(nonce, str) or len(nonce) != 32 or bytes.fromhex(nonce).hex() != nonce):
        raise NativeRefusal('invalid Twenty routing admission input')
    company = profile['company']
    workspace = TwentyOrigin(profile['origin_host'], token, crm.address).workspace()
    user = crm.metadata('currentUser', 'query {currentUser{workspaceMember{id}}}', token=token)
    if workspace != profile['workspace_id'] or not crm.company(profile, token)['exact']:
        raise NativeRefusal('Twenty routing admission failed')
    return sign({
        'workspace': workspace, 'origin_sha256': digest(profile['origin_binding']), 'nonce': nonce,
        'session_sha256': sha256(token.encode('ascii')).hexdigest(), 'record': company,
        'member_id': user['workspaceMember']['id'],
        'recorded_ns': time.time_ns(),
    }, signing_key('business'), ROUTING_ADMISSION_DOMAIN)


def main():
    role = sys.argv[1]
    if role in {'dispatch', 'status', 'epoch'}:
        print(json.dumps(call_writer(role)))
        return
    profile = read(KEYS / 'profile.json')
    crm = PrivateCRM(profile)
    operations = {'provision': provision, 'preflight': preflight,
                  'business': business, 'verify': verify_effect, 'treasury-readback': treasury_readback,
                  'pressure-readback': pressure_readback, 'routing-admission': routing_admission}
    print(json.dumps(operations[role](profile, crm)))


if __name__ == '__main__':
    main()
