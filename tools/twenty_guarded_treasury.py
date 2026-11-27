"""Qualify a synthetic Vault reference on the guarded Twenty response workspace."""

import base64
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import time
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import runtime as docker_runtime, vault_lab
from chakravyuh.adapters.workload import check, sign
from chakravyuh.evidence import digest
from chakravyuh.vault import Client
from chakravyuh.vault_audit import project_pair
from tools.application_profiles import private_json
from tools.qualify_docker_observation import write
from tools.qualify_twenty_ingress import check as checked
from tools.qualify_twenty_principals import data_record, exact_record, identifier
from tools.twenty_ingress_lab import DOCKER
from tools.twenty_response_probe import TREASURY_READBACK_DOMAIN, treasury_reference_name

DOMAIN = b'CHAKRAVYUH-TWENTY-TREASURY-v2\0'
READBACK_FIELDS = {'schema', 'workspace', 'origin_sha256', 'registration_sha256',
                   'company', 'ciphertext_sha256', 'credential', 'status', 'recorded_ns'}
FIELDS = {'schema', 'workspace', 'deployment', 'origin_sha256', 'registration_sha256', 'company',
          'ciphertext_sha256', 'ciphertext_hmac', 'trial_sha256', 'readback', 'vault_instance',
          'vault_audit_sha256', 'vault_observations'}
OBSERVATION_FIELDS = {'action', 'resource', 'status', 'actor', 'correlation_id', 'sequence',
                      'offset', 'length', 'pair_sha256'}

# Each operation has one correlated native audit pair. Keep the expected order and
# the unrelated service's positive controls on both sides of identity retirement.
VAULT_SEQUENCE = (
    ('service-a', 'encrypt', 'config_a', 'transit/encrypt/config_a', 'update', (200,)),
    ('service-a', 'decrypt', 'config_a', 'transit/decrypt/config_a', 'update', (200,)),
    ('service-b', 'decrypt', 'config_a', 'transit/decrypt/config_a', 'update', (403,)),
    ('service-b', 'encrypt', 'config_b', 'transit/encrypt/config_b', 'update', (200,)),
    ('service-b', 'decrypt', 'config_b', 'transit/decrypt/config_b', 'update', (200,)),
    ('vault-operator', 'delete_certificate_role', 'vault', 'auth/cert/certs/service-a', 'delete', (204,)),
    ('vault-operator', 'delete_identity_entity', 'vault', 'identity/entity/id/{entity}', 'delete', (204,)),
    ('service-a', 'decrypt', 'config_a', 'transit/decrypt/config_a', 'update', (403,)),
    ('service-a', 'login', 'vault', 'auth/cert/login', 'update', (400, 403)),
    ('service-b', 'decrypt', 'config_b', 'transit/decrypt/config_b', 'update', (200,)),
    ('vault-operator', 'audit_ciphertext_hash', 'vault', 'sys/audit-hash/file', 'update', (200,)),
)


def private_bytes(path, limit):
    info = path.stat()
    if path.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('private Treasury archive required')
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Treasury archive exceeds its bound')
    return raw


def audit_projection(raw, offset, size, status, sequence):
    records = [json.loads(line) for line in raw.splitlines()]
    checked(len(records) == 2 and raw.endswith(b'\n'), 'ambiguous native Treasury audit evidence')
    event = project_pair(*records, status, sequence)
    return ({k: event[k] for k in ('status', 'resource', 'correlation_id', 'sequence')}
            | {'offset': offset, 'length': size, 'pair_sha256': sha256(raw).hexdigest()}), records


def verify_vault_audit(value, state, ciphertext_path):
    manifest = private_json(state / 'manifest.json')
    instance = value['vault_instance']
    ciphertext = private_bytes(ciphertext_path, 4096)
    audit = private_bytes(state / 'vault-audit/audit.jsonl', 1024 * 1024)
    if (UUID(instance).hex != instance or manifest['instance'] != instance
            or sha256(ciphertext).hexdigest() != value['ciphertext_sha256']
            or sha256(audit).hexdigest() != value['vault_audit_sha256']
            or not re.fullmatch(r'hmac-sha256:[a-f0-9]{64}', value['ciphertext_hmac'])):
        return False
    serials = {actor: str(x509.load_pem_x509_certificate((state / 'pki' / (actor + '.crt')).read_bytes()).serial_number)
               for actor in ('service-a', 'service-b', 'vault-operator')}
    entity = identifier(private_json(state / 'vault-identities.json')['service-a'])
    rows = value['vault_observations']
    if (not isinstance(rows, list) or len(rows) != len(VAULT_SEQUENCE)
            or len(set(serials.values())) != len(serials)):
        return False
    seen = set()
    prior_end = 0
    control_hmac = None
    for index, (row, spec) in enumerate(zip(rows, VAULT_SEQUENCE), start=1):
        actor, action, resource, path, verb, statuses = spec
        if set(row) != OBSERVATION_FIELDS or row['status'] not in statuses:
            return False
        offset, size = row['offset'], row['length']
        if type(offset) is not int or type(size) is not int or size <= 0 or offset < prior_end:
            return False
        end = offset + size
        if end > len(audit) or (offset and audit[offset - 1] != 10):
            return False
        projection, (request, response) = audit_projection(audit[offset:end], offset, size, row['status'], index)
        request_data, response_data = request['request'], response['request']
        if (row != projection | {'actor': actor, 'action': action} or row['resource'] != resource
                or row['correlation_id'] in seen
                or any(r['path'] != path.format(entity=entity) or r['operation'] != verb
                       or r['client_certificate_serial_number'] != serials[actor] for r in (request_data, response_data))):
            return False
        if action == 'encrypt':
            sealed = response['response']['data']['ciphertext']
            if resource == 'config_b':
                control_hmac = sealed
            elif sealed != value['ciphertext_hmac']:
                return False
        if action == 'decrypt' or action == 'audit_ciphertext_hash':
            field = 'input' if action == 'audit_ciphertext_hash' else 'ciphertext'
            expected = control_hmac if resource == 'config_b' else value['ciphertext_hmac']
            if not isinstance(expected, str) or any(
                (r.get('data') or {}).get(field) != expected for r in (request_data, response_data)
            ):
                return False
        prior_end = end
        seen.add(row['correlation_id'])
    return True


def verify_treasury(envelope, trial, trust, state, ciphertext_path):
    """Verify the native audit and CRM extension after the signed response trial."""
    public = {name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust['keys'][name]))
              for name in ('owner', 'verifier')}
    value = check(envelope, public['owner'], DOMAIN, FIELDS)
    readback = check(value['readback'], public['verifier'], TREASURY_READBACK_DOMAIN, READBACK_FIELDS)
    grant = trial['grant']['value']
    treasury_reference_name(value['ciphertext_sha256'])
    identifier(value['company'])
    expected_readback = {k: value[k] for k in ('workspace', 'origin_sha256', 'registration_sha256',
                                             'company', 'ciphertext_sha256')}
    expected_readback.update(schema='twenty-treasury-readback-v1', credential=grant['sibling'],
                             status=200, recorded_ns=readback['recorded_ns'])
    if (value['schema'] != 'twenty-treasury-v2' or value['trial_sha256'] != digest(trial)
            or value['deployment'] != grant['deployment'] or value['workspace'] != grant['workspace']
            or value['origin_sha256'] != grant['origin_sha256'] or value['company'] == grant['resource']
            or readback != expected_readback or type(readback['recorded_ns']) is not int
            or not 0 <= readback['recorded_ns'] - trial['checkpoint']['value']['recorded_ns'] <= 120_000_000_000):
        return False
    return verify_vault_audit(value, state, ciphertext_path)


class TreasuryReference:
    def __init__(self, manifest, lab):
        self.manifest = manifest
        self.attempt = lab.attempt
        self.state = Path(manifest['state_dir'])
        self.audit = self.state / 'vault-audit/audit.jsonl'
        self.observations = []
        self.secret = secrets.token_bytes(32)
        self.authorized = Client(manifest, 'service-a')
        self.authorized.login('service-a')
        self.ciphertext = self.encrypt(self.authorized, 'service-a', 'config_a', self.secret)
        self.ciphertext_sha256 = sha256(self.ciphertext.encode()).hexdigest()
        self.ciphertext_path = lab.directory / 'treasury.ciphertext'
        write(self.ciphertext_path, self.ciphertext.encode())

    def call(self, client, actor, method, path, payload=None):
        offset = self.audit.stat().st_size
        status, body, _ = client.call(method, path, payload)
        with self.audit.open('rb') as stream:
            stream.seek(offset)
            raw = stream.read(65537)
        checked(len(raw) <= 65536, 'Treasury audit pair exceeds its bound')
        index = len(self.observations)
        row, _ = audit_projection(raw, offset, len(raw), status, index + 1)
        self.observations.append(row | {'actor': actor, 'action': VAULT_SEQUENCE[index][1]})
        self.attempt.update(treasury_vault_observations=self.observations)
        return status, body

    def encrypt(self, client, actor, key, plaintext):
        status, body = self.call(client, actor, 'POST', 'transit/encrypt/' + key,
                                 {'plaintext': base64.b64encode(plaintext).decode()})
        checked(status == 200 and body.get('data', {}).get('ciphertext'), 'Treasury encryption failed')
        return body['data']['ciphertext']

    def expect_decrypt(self, client, actor, key, ciphertext, expected):
        status, body = self.call(client, actor, 'POST', 'transit/decrypt/' + key, {'ciphertext': ciphertext})
        encoded = (body.get('data') or {}).get('plaintext')
        if expected is None:
            checked(status == 403 and encoded is None, 'forbidden Treasury decryption was not denied')
        else:
            checked(status == 200 and encoded and base64.b64decode(encoded, validate=True) == expected,
                    'scoped Treasury decryption failed')

    def create_record(self, lab, account):
        owner = lab.login(account)['token']
        name = treasury_reference_name(self.ciphertext_sha256)
        status, body = lab.rest('POST', '/rest/companies', owner, {'name': name})
        company = data_record(body, 'createCompany')
        checked(status in (200, 201) and isinstance(company, dict) and company.get('name') == name,
                'Treasury reference was not created')
        self.company = identifier(company['id'])
        status, body = lab.rest('GET', '/rest/companies/' + self.company, owner)
        checked(status == 200 and exact_record(body, 'company', self.company, name),
                'bootstrap Treasury reference readback differs')

    def retire_authority(self, operator):
        identities = private_json(self.state / 'vault-identities.json')
        for path in ('auth/cert/certs/service-a', 'identity/entity/id/' + identifier(identities['service-a'])):
            status, _ = self.call(operator, 'vault-operator', 'DELETE', path)
            checked(status == 204, 'exact Treasury identity retirement failed')
        self.expect_decrypt(self.authorized, 'service-a', 'config_a', self.ciphertext, None)
        client = Client(self.manifest, 'service-a')
        status, result = self.call(client, 'service-a', 'POST', 'auth/cert/login', {'name': 'service-a'})
        checked(status in (400, 403) and not result.get('auth'), 'retired Treasury identity reauthenticated')

    def qualify(self, runtime, trial, trust):
        checked(runtime.current_origin() == runtime.origin, 'Treasury origin changed after response')
        reference = {'company': self.company, 'ciphertext_sha256': self.ciphertext_sha256}
        write(runtime.inputs / 'treasury-reference.json', reference)
        readback = runtime.native_call('readback', 'treasury-readback')
        write(runtime.state / 'treasury-readback.json', readback)
        self.expect_decrypt(self.authorized, 'service-a', 'config_a', self.ciphertext, self.secret)
        other = Client(self.manifest, 'service-b')
        other.login('service-b')
        self.expect_decrypt(other, 'service-b', 'config_a', self.ciphertext, None)
        control = secrets.token_bytes(32)
        own_ciphertext = self.encrypt(other, 'service-b', 'config_b', control)
        self.expect_decrypt(other, 'service-b', 'config_b', own_ciphertext, control)
        operator = Client(self.manifest)
        operator_auth = operator.login('vault-operator')
        self.retire_authority(operator)
        self.expect_decrypt(other, 'service-b', 'config_b', own_ciphertext, control)
        status, body = self.call(operator, 'vault-operator', 'POST', 'sys/audit-hash/file', {'input': self.ciphertext})
        checked(status == 200 and body.get('data', {}).get('hash'), 'Treasury ciphertext audit binding unavailable')
        other.require('POST', 'auth/token/revoke-self')
        # Use the operator's existing exact accessor authority. Its ACL does not grant revoke-self.
        operator.require('POST', 'auth/token/revoke-accessor', {'accessor': operator_auth['accessor']})
        checked(operator.call('GET', 'auth/token/lookup-self')[0] == 403, 'Treasury operator token retirement unverified')
        checked(runtime.current_origin() == runtime.origin, 'Treasury origin changed during native qualification')
        envelope = sign(reference | {
            'schema': 'twenty-treasury-v2', 'deployment': runtime.fixture['deployment_id'],
            'workspace': runtime.enrollment['workspace_id'], 'origin_sha256': digest(runtime.origin),
            'registration_sha256': digest(runtime.registration), 'trial_sha256': digest(trial),
            'readback': readback, 'vault_instance': self.manifest['instance'],
            'ciphertext_hmac': body['data']['hash'],
            'vault_audit_sha256': sha256(private_bytes(self.audit, 1024 * 1024)).hexdigest(),
            'vault_observations': self.observations,
        }, runtime.owner, DOMAIN)
        checked(verify_treasury(envelope, trial, trust, self.state, self.ciphertext_path), 'Treasury evidence is inconsistent')
        write(runtime.state / 'treasury.json', envelope)
        self.attempt.update(treasury_sha256=digest(envelope))


@contextmanager
def treasury_fixture(lab, accounts):
    manifest = vault_lab.bootstrap('chakravyuh-twenty-treasury-' + uuid4().hex[:12])
    lab.attempt.update(treasury_vault_instance=manifest['instance'])
    try:
        vault_lab.start(manifest, vault_only=True)
        vault_lab.provision(manifest)
        reference = TreasuryReference(manifest, lab)
        reference.create_record(lab, accounts['owner'])
        yield reference
    finally:
        vault_lab.stop(manifest)
        label = 'label=io.chakravyuh.instance=' + manifest['instance']
        for args in (('ps', '-aq'), ('network', 'ls', '-q'), ('volume', 'ls', '-q')):
            checked(not docker_runtime.run(*DOCKER, *args, '--filter', label), 'Treasury cleanup is unverified')
        lab.attempt.update(treasury_vault_cleanup_verified=True)
