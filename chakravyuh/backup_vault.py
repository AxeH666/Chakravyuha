"""Native Raft recovery in a fresh mTLS trust domain before application exposure."""

import base64
import http.client
import json
import time
from pathlib import Path

from chakravyuh import backup_store, resource_vault, runtime, vault_lab
from chakravyuh.vault import Client, KEYS, policies


def certificate(manifest):
    pki = Path(manifest['state_dir']) / 'pki'
    name = 'vault-backup'
    runtime.run('openssl', 'req', '-new', '-newkey', 'ed25519', '-nodes', '-subj', '/CN=' + name,
        '-keyout', str(pki / (name + '.key')), '-out', str(pki / (name + '.csr')))
    (pki / (name + '.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=clientAuth\nsubjectAltName=DNS:vault-backup\n')
    runtime.run('openssl', 'x509', '-req', '-in', str(pki / (name + '.csr')), '-CA', str(pki / 'ca.crt'),
        '-CAkey', str(pki / 'ca.key'), '-CAcreateserial', '-days', '2', '-extfile', str(pki / (name + '.ext')),
        '-out', str(pki / (name + '.crt')))
    for suffix in ('key', 'csr', 'ext', 'crt'):
        (pki / (name + '.' + suffix)).chmod(0o600)


def cert_role(manifest, root, name):
    root.require('POST', 'auth/cert/certs/' + name, {
        'certificate': (Path(manifest['state_dir']) / 'pki/ca.crt').read_text(),
        'allowed_common_names': [name], 'allowed_dns_sans': [name], 'token_policies': [name],
        'token_no_default_policy': True, 'token_ttl': '300s', 'token_max_ttl': '300s',
        'token_explicit_max_ttl': '300s', 'token_type': 'service'})


def configure(manifest, root):
    # Snapshot access does not confer Transit decrypt or restore authority.
    policy = {'path': {'sys/storage/raft/snapshot': {'capabilities': ['read']},
        'auth/token/revoke-self': {'capabilities': ['update']}}}
    root.require('PUT', 'sys/policies/acl/vault-backup', {'policy': json.dumps(policy)})
    cert_role(manifest, root, 'vault-backup')


def binary(client, method, path, body=None):
    connection = http.client.HTTPSConnection(client.host, client.port, context=client.context, timeout=30)
    try:
        connection.request(method, '/v1/' + path, body=body, headers={
            'X-Vault-Token': client.token, 'Content-Type': 'application/octet-stream'})
        response = connection.getresponse()
        data = response.read(backup_store.MAX_FILE + 1)
        if response.status not in (200, 204) or len(data) > backup_store.MAX_FILE:
            raise runtime.RuntimeFailure('native Vault snapshot operation failed')
        return data
    finally:
        connection.close()


def snapshot(manifest):
    client = Client(manifest, 'vault-backup', timeout=30)
    client.login('vault-backup')
    try:
        return binary(client, 'GET', 'sys/storage/raft/snapshot')
    finally:
        client.require('POST', 'auth/token/revoke-self')


def wait_sealed(manifest):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            status, health, _ = Client(manifest).call('GET', 'sys/health')
            if status == 503 and health.get('initialized') and health.get('sealed'):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(.1)
    raise runtime.RuntimeFailure('restored Vault seal transition unverified')


def generate_root(manifest, shares):
    # Enabled only in the isolated recovery HCL. Fresh CA/mTLS plus the actual
    # Shamir threshold guard this ceremony; no share/token goes to runtime apps.
    client = Client(manifest, timeout=30)
    attempt = client.require('POST', 'sys/generate-root/attempt', {})
    if attempt.get('started') is not True or attempt.get('required') != 2:
        raise runtime.RuntimeFailure('unexpected recovery threshold')
    result = None
    for share in shares[:2]:
        result = client.require('POST', 'sys/generate-root/update', {'key': share, 'nonce': attempt['nonce']})
    if not result or result.get('complete') is not True:
        raise runtime.RuntimeFailure('recovery authority incomplete')
    encoded_text = result['encoded_token']
    # Native Vault 2.2.1 returns unpadded standard base64 (observed 38 bytes
    # for a 28-byte root token); validation remains strict after padding.
    if not isinstance(encoded_text, str) or not 1 <= len(encoded_text) <= 256:
        raise runtime.RuntimeFailure('invalid root generation encoding')
    encoded = base64.b64decode(encoded_text + '=' * (-len(encoded_text) % 4), validate=True)
    otp = attempt['otp'].encode('ascii')
    if len(encoded) != len(otp):
        raise runtime.RuntimeFailure('invalid root generation response')
    client.token = bytes(a ^ b for a, b in zip(encoded, otp)).decode('ascii')
    client.require('GET', 'auth/token/lookup-self')
    return client


def restore(manifest, snapshot_bytes, shares):
    try:
        return _restore(manifest, snapshot_bytes, shares)
    except Exception:
        # A failed recovery ceremony must not leave its temporary listener
        # running. If cleanup itself fails, that failure remains explicit.
        vault_lab.stop(manifest)
        raise


def _restore(manifest, snapshot_bytes, shares):
    """Fresh Vault only. Authentication is reset before any app is started."""
    state = Path(manifest['state_dir'])
    if (state / 'operator-custody.json').exists() or (state / 'resource-prepared.json').exists():
        raise runtime.RuntimeFailure('restore requires fresh recovery state')
    original_hcl = (state / 'vault.hcl').read_text()
    (state / 'vault.hcl').write_text(original_hcl.replace('max_request_size = 32768',
        'max_request_size = 33554432') + '\nenable_unauthenticated_access = ["generate-root"]\n')
    health = vault_lab.start(manifest, vault_only=True)
    if health['initialized']:
        raise runtime.RuntimeFailure('restore refuses initialized destination')
    client = Client(manifest, timeout=30)
    temporary = client.require('POST', 'sys/init', {'secret_shares': 3, 'secret_threshold': 2})
    for share in temporary['keys_base64'][:2]:
        client.require('POST', 'sys/unseal', {'key': share})
    client.token = temporary['root_token']
    deadline = time.monotonic() + 10
    while client.call('GET', 'sys/health')[0] != 200:
        if time.monotonic() >= deadline:
            raise runtime.RuntimeFailure('temporary Vault did not activate')
        time.sleep(.1)
    binary(client, 'POST', 'sys/storage/raft/snapshot-force', snapshot_bytes)
    wait_sealed(manifest)
    # Never copy a bootstrap root token from the backup into live custody.
    backup_store.write(state / 'operator-custody.json', {'keys_base64': shares, 'root_token': 'revoked-restoration-root'})
    vault_lab.unseal(manifest)
    root = generate_root(manifest, shares)
    current = root.require('GET', 'auth/token/lookup-self')['data']['accessor']
    try:
        mounts = root.require('GET', 'sys/auth')['data']
        if set(mounts) != {'cert/', 'token/'} or mounts['cert/']['type'] != 'cert' or mounts['token/']['type'] != 'token':
            raise runtime.RuntimeFailure('unsupported restored authentication mounts')
        # Disabling cert auth revokes its issued credentials/children and removes
        # all old CA mappings. Enumerate the token store as an independent fence
        # for any token that was not descended from this authentication mount.
        root.require('DELETE', 'sys/auth/cert')
        accessors = root.require('LIST', 'auth/token/accessors')['data']['keys']
        revoked = 0
        for accessor in accessors:
            if accessor != current:
                root.require('POST', 'auth/token/revoke-accessor', {'accessor': accessor})
                revoked += 1
        remaining = root.require('LIST', 'auth/token/accessors')['data']['keys']
        if set(remaining) != {current}:
            raise runtime.RuntimeFailure('restored credential store not fenced')
        root.require('POST', 'sys/auth/cert', {'type': 'cert'})
        root.require('PUT', 'sys/policies/acl/vault-operator', {'policy': json.dumps(policies()['vault-operator'])})
        cert_role(manifest, root, 'vault-operator')
        resource_vault.configure(manifest, root)
        configure(manifest, root)
        artifact_versions = {}
        if manifest.get('artifacts_enabled'):
            from chakravyuh import artifact_vault
            artifact_versions = artifact_vault.configure(manifest, root, restored=True)
        versions = {}
        for key in KEYS:
            data = root.require('GET', 'transit/keys/' + key)['data']
            if (data.get('type') != 'aes256-gcm96' or data.get('exportable') is not False
                    or data.get('allow_plaintext_backup') is not False or data.get('deletion_allowed') is not False):
                raise runtime.RuntimeFailure('restored key protection differs from supported configuration')
            versions[key] = data['latest_version']
        root.require('POST', 'auth/token/revoke-self')
        if root.call('GET', 'auth/token/lookup-self')[0] != 403:
            raise runtime.RuntimeFailure('recovery root remains valid')
        backup_store.write(state / 'vault-provisioned.json', {'root_revoked': True, 'keys': list(KEYS),
            'operator_custody': 'LOCAL_ONLY', 'independent_backup': 'NOT TESTED'})
    except Exception:
        # Leave the isolated deployment sealed on any uncertain reset. The
        # caller never marks it prepared or starts the application containers.
        try:
            root.require('POST', 'sys/seal')
        except Exception:
            pass
        raise
    # Remove the special recovery endpoint setting before ordinary deployment.
    cid = vault_lab.compose(manifest, 'ps', '-q', 'vault')
    runtime.ensure_owned(manifest, cid)
    runtime.run('docker', 'stop', '--time', '3', cid)
    if runtime.ensure_owned(manifest, cid)['State']['Running']:
        raise runtime.RuntimeFailure('recovery runtime stop unverified')
    (state / 'vault.hcl').write_text(original_hcl)
    vault_lab.start(manifest, vault_only=True)
    vault_lab.unseal(manifest)
    if Client(manifest).call('POST', 'sys/generate-root/attempt', {})[0] != 403:
        raise runtime.RuntimeFailure('recovery-only root ceremony still exposed')
    return {'pre_reset_token_count': len(accessors), 'additional_tokens_revoked': revoked,
            'remaining_before_fresh_auth': 1, 'root_revoked': True, 'key_versions': versions,
            'artifact_key_versions': artifact_versions}
