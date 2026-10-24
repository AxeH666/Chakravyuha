"""Native per-scope artifact encryption/decryption, separate from runtime identity."""

import json
from pathlib import Path

from chakravyuh import artifact_store as artifacts, backup_vault, runtime


def key_name(scope, kind):
    if scope not in artifacts.SCOPES or kind not in artifacts.KINDS:
        raise runtime.RuntimeFailure('invalid artifact key scope')
    return 'artifact-' + scope + '-' + kind


def certificates(manifest):
    pki = Path(manifest['state_dir']) / 'pki'
    for scope in artifacts.SCOPES:
        for purpose in ('builder', 'deployer'):
            name = 'artifact-' + purpose + '-' + scope
            runtime.run('openssl', 'req', '-new', '-newkey', 'ed25519', '-nodes', '-subj', '/CN=' + name,
                '-keyout', str(pki / (name + '.key')), '-out', str(pki / (name + '.csr')))
            (pki / (name + '.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                'extendedKeyUsage=clientAuth\nsubjectAltName=DNS:' + name + '\n')
            runtime.run('openssl', 'x509', '-req', '-in', str(pki / (name + '.csr')), '-CA', str(pki / 'ca.crt'),
                '-CAkey', str(pki / 'ca.key'), '-CAcreateserial', '-days', '2', '-extfile', str(pki / (name + '.ext')),
                '-out', str(pki / (name + '.crt')))
            for suffix in ('key', 'csr', 'ext', 'crt'):
                (pki / (name + '.' + suffix)).chmod(0o600)


def configure(manifest, root, *, restored=False):
    inventory_path = Path(manifest['state_dir']) / 'vault-policies.json'
    inventory = json.loads(inventory_path.read_text())
    operator = inventory['vault-operator']
    versions = {}
    for scope in artifacts.SCOPES:
        for kind in artifacts.KINDS:
            name = key_name(scope, kind)
            if not restored:
                root.require('POST', 'transit/keys/' + name, {'type': 'aes256-gcm96',
                    'exportable': False, 'allow_plaintext_backup': False})
            data = root.require('GET', 'transit/keys/' + name)['data']
            if (data.get('type') != 'aes256-gcm96' or data.get('exportable') is not False
                    or data.get('allow_plaintext_backup') is not False or data.get('deletion_allowed') is not False):
                raise runtime.RuntimeFailure('artifact native key properties invalid')
            versions[name] = data['latest_version']
            operator['path']['transit/keys/' + name] = {'capabilities': ['read']}
            operator['path']['transit/keys/' + name + '/rotate'] = {'capabilities': ['update']}
        for purpose, action in (('builder', 'encrypt'), ('deployer', 'decrypt')):
            name = 'artifact-' + purpose + '-' + scope
            paths = {'auth/token/revoke-self': {'capabilities': ['update']},
                     'auth/token/lookup-self': {'capabilities': ['read']}}
            for kind in artifacts.KINDS:
                paths['transit/' + action + '/' + key_name(scope, kind)] = {'capabilities': ['update'],
                    'allowed_parameters': {'plaintext' if action == 'encrypt' else 'ciphertext': []}}
            root.require('PUT', 'sys/policies/acl/' + name, {'policy': json.dumps({'path': paths})})
            backup_vault.cert_role(manifest, root, name)
            inventory[name] = {'path': paths}
    root.require('PUT', 'sys/policies/acl/vault-operator', {'policy': json.dumps(operator)})
    inventory_path.write_text(json.dumps(inventory, sort_keys=True))
    return versions
