"""Qualify a synthetic Vault reference on the guarded Twenty response workspace."""

import base64
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import secrets
import time
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import vault_lab
from chakravyuh.adapters.workload import check, sign
from chakravyuh.evidence import digest
from chakravyuh.vault import Client
from chakravyuh.vault_audit import project_pair
from tools.application_profiles import private_json
from tools.qualify_docker_observation import write
from tools.qualify_twenty_principals import data_record, exact_record, identifier
from tools.qualify_twenty_vault_decoy import checked, command

READBACK_DOMAIN = b'CHAKRAVYUH-TWENTY-TREASURY-READBACK-v1\0'
DOMAIN = b'CHAKRAVYUH-TWENTY-TREASURY-v1\0'
READBACK_FIELDS = {'schema', 'workspace', 'origin_sha256', 'registration_sha256',
                   'company', 'ciphertext_sha256', 'credential', 'status', 'recorded_ns'}
FIELDS = {'schema', 'workspace', 'deployment', 'origin_sha256', 'registration_sha256', 'company',
          'ciphertext_sha256', 'trial_sha256', 'readback', 'vault_instance', 'vault_observations'}

# Each operation has one correlated native audit pair. Keep the expected order and
# the unrelated service's positive controls on both sides of identity retirement.
VAULT_SEQUENCE = (
    ('encrypt', 'config_a', (200,)),
    ('decrypt', 'config_a', (200,)),
    ('decrypt', 'config_a', (403,)),
    ('encrypt', 'config_b', (200,)),
    ('decrypt', 'config_b', (200,)),
    ('delete_certificate_role', 'vault', (204,)),
    ('delete_identity_entity', 'vault', (204,)),
    ('decrypt', 'config_a', (403,)),
    ('login', 'vault', (400, 403)),
    ('decrypt', 'config_b', (200,)),
)


def reference_name(ciphertext_sha256):
    if (len(ciphertext_sha256) != 64 or bytes.fromhex(ciphertext_sha256).hex() != ciphertext_sha256):
        raise ValueError('canonical Treasury reference required')
    return 'Treasury reference ' + ciphertext_sha256


def verify_treasury(envelope, trial, trust):
    """Verify the extension after the underlying independently signed response trial."""
    public = {name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust['keys'][name]))
              for name in ('owner', 'verifier')}
    value = check(envelope, public['owner'], DOMAIN, FIELDS)
    readback = check(value['readback'], public['verifier'], READBACK_DOMAIN, READBACK_FIELDS)
    grant = trial['grant']['value']
    reference_name(value['ciphertext_sha256'])
    identifier(value['company'])
    expected_readback = {k: value[k] for k in ('workspace', 'origin_sha256', 'registration_sha256',
                                             'company', 'ciphertext_sha256')}
    expected_readback.update(schema='twenty-treasury-readback-v1', credential=grant['sibling'],
                             status=200, recorded_ns=readback['recorded_ns'])
    if (value['schema'] != 'twenty-treasury-v1' or value['trial_sha256'] != digest(trial)
            or value['deployment'] != grant['deployment'] or value['workspace'] != grant['workspace']
            or value['origin_sha256'] != grant['origin_sha256'] or value['company'] == grant['resource']
            or readback != expected_readback or type(readback['recorded_ns']) is not int
            or not 0 <= readback['recorded_ns'] - trial['checkpoint']['value']['recorded_ns'] <= 120_000_000_000):
        return False
    rows = value['vault_observations']
    if not isinstance(rows, list) or len(rows) != len(VAULT_SEQUENCE):
        return False
    seen = set()
    for index, (row, expected) in enumerate(zip(rows, VAULT_SEQUENCE), start=1):
        action, resource, statuses = expected
        if (set(row) != {'action', 'resource', 'status', 'correlation_id', 'sequence'}
                or row['action'] != action or row['resource'] != resource or row['status'] not in statuses
                or type(row['sequence']) is not int or row['sequence'] != index
                or UUID(row['correlation_id']).hex != row['correlation_id'] or row['correlation_id'] in seen):
            return False
        seen.add(row['correlation_id'])
    return True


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
        self.ciphertext = self.encrypt(self.authorized, 'config_a', self.secret)
        self.ciphertext_sha256 = sha256(self.ciphertext.encode()).hexdigest()
        write(lab.directory / 'treasury.ciphertext', self.ciphertext.encode())

    def call(self, client, method, path, payload=None, *, action=None):
        offset = self.audit.stat().st_size
        status, body, _ = client.call(method, path, payload)
        with self.audit.open('rb') as stream:
            stream.seek(offset)
            records = [json.loads(record) for record in stream if record.strip()]
        checked(len(records) == 2, 'ambiguous native Treasury audit evidence')
        row = project_pair(*records, status, len(self.observations) + 1)
        checked(records[0]['request']['path'] == path, 'native Treasury audit path differs')
        if action is not None:
            row['action'] = action
        self.observations.append({k: row[k] for k in ('action', 'resource', 'status', 'correlation_id', 'sequence')})
        self.attempt.update(treasury_vault_observations=self.observations)
        return status, body

    def encrypt(self, client, key, plaintext):
        status, body = self.call(client, 'POST', 'transit/encrypt/' + key,
                                 {'plaintext': base64.b64encode(plaintext).decode()})
        checked(status == 200 and body.get('data', {}).get('ciphertext'), 'Treasury encryption failed')
        return body['data']['ciphertext']

    def expect_decrypt(self, client, key, ciphertext, expected):
        status, body = self.call(client, 'POST', 'transit/decrypt/' + key, {'ciphertext': ciphertext})
        encoded = body.get('data', {}).get('plaintext')
        if expected is None:
            checked(status == 403 and encoded is None, 'forbidden Treasury decryption was not denied')
        else:
            checked(status == 200 and encoded and base64.b64decode(encoded, validate=True) == expected,
                    'scoped Treasury decryption failed')

    def create_record(self, lab, account):
        owner = lab.login(account)['token']
        name = reference_name(self.ciphertext_sha256)
        status, body = lab.rest('POST', '/rest/companies', owner, {'name': name})
        company = data_record(body, 'createCompany')
        checked(status in (200, 201) and isinstance(company, dict) and company.get('name') == name,
                'Treasury reference was not created')
        self.company = identifier(company['id'])
        status, body = lab.rest('GET', '/rest/companies/' + self.company, owner)
        checked(status == 200 and exact_record(body, 'company', self.company, name),
                'bootstrap Treasury reference readback differs')

    def retire_authority(self):
        operator = Client(self.manifest)
        operator.login('vault-operator')
        identities = private_json(self.state / 'vault-identities.json')
        removals = (
            ('auth/cert/certs/service-a', 'delete_certificate_role'),
            ('identity/entity/id/' + identifier(identities['service-a']), 'delete_identity_entity'),
        )
        for path, action in removals:
            status, _ = self.call(operator, 'DELETE', path, action=action)
            checked(status == 204, 'exact Treasury identity retirement failed')
        self.expect_decrypt(self.authorized, 'config_a', self.ciphertext, None)
        client = Client(self.manifest, 'service-a')
        status, result = self.call(client, 'POST', 'auth/cert/login', {'name': 'service-a'})
        checked(status in (400, 403) and not result.get('auth'), 'retired Treasury identity reauthenticated')

    def qualify(self, runtime, trial, trust):
        checked(runtime.current_origin() == runtime.origin, 'Treasury origin changed after response')
        reference = {'company': self.company, 'ciphertext_sha256': self.ciphertext_sha256}
        write(runtime.inputs / 'treasury-reference.json', reference)
        readback = runtime.native_call('readback', 'treasury-readback')
        self.expect_decrypt(self.authorized, 'config_a', self.ciphertext, self.secret)
        other = Client(self.manifest, 'service-b')
        other.login('service-b')
        self.expect_decrypt(other, 'config_a', self.ciphertext, None)
        control = secrets.token_bytes(32)
        own_ciphertext = self.encrypt(other, 'config_b', control)
        self.expect_decrypt(other, 'config_b', own_ciphertext, control)
        self.retire_authority()
        self.expect_decrypt(other, 'config_b', own_ciphertext, control)
        other.require('POST', 'auth/token/revoke-self')
        checked(runtime.current_origin() == runtime.origin, 'Treasury origin changed during native qualification')
        envelope = sign(reference | {
            'schema': 'twenty-treasury-v1', 'deployment': runtime.fixture['deployment_id'],
            'workspace': runtime.enrollment['workspace_id'], 'origin_sha256': digest(runtime.origin),
            'registration_sha256': digest(runtime.registration), 'trial_sha256': digest(trial),
            'readback': readback, 'vault_instance': self.manifest['instance'],
            'vault_observations': self.observations,
        }, runtime.owner, DOMAIN)
        checked(verify_treasury(envelope, trial, trust), 'Treasury evidence is inconsistent')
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
            inventory = command('docker', '--host', 'unix:///var/run/docker.sock', *args, '--filter', label)
            checked(inventory.returncode == 0 and not inventory.stdout.strip(), 'Treasury cleanup is unverified')
        lab.attempt.update(treasury_vault_cleanup_verified=True)
