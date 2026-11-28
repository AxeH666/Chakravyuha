"""Provision and exercise Android photo signing-key custody on an owned Vault fixture."""

import argparse
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from chakravyuh import runtime, vault_lab
from chakravyuh.adapters.android_admission import CameraAdmission
from chakravyuh.backup_vault import cert_role
from chakravyuh.vault import Client
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from tools.android_camera_lab import photo_from_vault
from tools.android_camera_setup import initialize, prepare_photo
from tools.qualify_twenty_vault_decoy import verify_vault_cleanup


KEY = 'android-photo-signing'
ACTORS = {'android-photo-service': 'decrypt', 'android-photo-provisioner': 'encrypt'}


def role_certs(manifest):
    pki = Path(manifest['state_dir']) / 'pki'
    for name in ACTORS:
        files = {ext: pki / f'{name}.{ext}' for ext in ('key', 'csr', 'ext', 'crt')}
        runtime.run('openssl', 'req', '-new', '-newkey', 'ed25519', '-nodes', '-subj', f'/CN={name}',
                    '-keyout', str(files['key']), '-out', str(files['csr']))
        files['ext'].write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                                f'extendedKeyUsage=clientAuth\nsubjectAltName=DNS:{name}\n')
        runtime.run('openssl', 'x509', '-req', '-in', str(files['csr']), '-CA', str(pki / 'ca.crt'),
                    '-CAkey', str(pki / 'ca.key'), '-CAcreateserial', '-days', '2',
                    '-extfile', str(files['ext']), '-out', str(files['crt']))
        for path in files.values():
            path.chmod(0o600)


def configure(manifest, root):
    root.require('POST', f'transit/keys/{KEY}', {'type': 'aes256-gcm96', 'exportable': False,
                                                'allow_plaintext_backup': False})
    for actor, operation in ACTORS.items():
        field = 'plaintext' if operation == 'encrypt' else 'ciphertext'
        policy = {'path': {f'transit/{operation}/{KEY}': {'capabilities': ['update'],
                                                         'allowed_parameters': {field: []}},
                           'auth/token/revoke-self': {'capabilities': ['update']}}}
        root.require('PUT', 'sys/policies/acl/' + actor, {'policy': json.dumps(policy)})
        cert_role(manifest, root, actor)


def start(manifest):
    role_certs(manifest)
    vault_lab.start(manifest, vault_only=True)
    vault_lab.provision(manifest, configure_extra=configure)


def verify(manifest, result):
    state = Path(manifest['state_dir'])
    fixture = state / 'android-test'
    with redirect_stdout(StringIO()):
        initialize(SimpleNamespace(fixture=fixture, address=IPv4Address('127.0.0.1'), profile='1' * 32,
                                   package='org.chakravyuh.camera', signer='3' * 64, minimum_app_version=1))
    with redirect_stdout(StringIO()) as output:
        prepare_photo(SimpleNamespace(fixture=fixture, vault_manifest=state / 'manifest.json'))
    expected = output.getvalue().strip().split()[-1]
    binding = json.loads((fixture / 'binding.json').read_text())
    owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex((fixture / 'owner.pub').read_text()))
    admission = CameraAdmission(fixture / 'admission.db', binding, owner, None)
    try:
        authority = photo_from_vault(admission, fixture, manifest)
        if sha256(authority.public_key).hexdigest() != expected:
            raise runtime.RuntimeFailure('scoped signer retrieval differs')
        result['authorized_scoped_retrieval'] = True
        sibling = Client(manifest, 'service-b')
        sibling.login('service-b')
        try:
            ciphertext = json.loads((fixture / 'photo.json').read_text())['ciphertext']
            status, _, _ = sibling.call('POST', f'transit/decrypt/{KEY}', {'ciphertext': ciphertext})
            result['sibling_status'] = status
            if status != 403:
                raise runtime.RuntimeFailure('sibling retrieved Android signing key')
            if sha256(photo_from_vault(admission, fixture, manifest).public_key).hexdigest() != expected:
                raise runtime.RuntimeFailure('authorized retrieval failed after sibling denial')
            result['authorized_retrieval_after_denial'] = True
        finally:
            sibling.require('POST', 'auth/token/revoke-self')
    finally:
        admission.clock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('qualify', 'prepare'))
    args = parser.parse_args()
    previous = os.umask(0o077)
    try:
        manifest = vault_lab.bootstrap('chakravyuh-android-vault-' + uuid4().hex[:10])
        result = {'physical_phone': 'NOT TESTED'}
        complete = False
        try:
            start(manifest)
            if args.mode == 'qualify':
                verify(manifest, result)
            complete = True
        finally:
            if args.mode == 'qualify' or not complete:
                try:
                    vault_lab.stop(manifest)
                    verify_vault_cleanup(manifest)
                    result['owned_cleanup'] = True
                finally:
                    (Path(manifest['state_dir']) / 'android-vault-result.json').write_text(
                        json.dumps({'completed': complete, **result}, sort_keys=True) + '\n',
                    )
        print(json.dumps(dict(result, manifest=str(Path(manifest['state_dir']) / 'manifest.json'))))
    finally:
        os.umask(previous)


if __name__ == '__main__':
    main()
