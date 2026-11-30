"""Owner-local enrollment ceremony for one witnessed OPPO test file."""

import argparse
import getpass
import json
import re
from pathlib import Path
import secrets
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters.android_admission import GoogleAttestation
from chakravyuh.adapters.android_file_registration import DOMAIN, FileRegistry, verify_registration
from chakravyuh.adapters.registry import read_current
from chakravyuh.adapters.workload import sign
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from tools.android_camera_setup import write_private
from tools.android_hardware_check import fetch, windows_fetch
from tools.android_wifi_check import private_address


def initialize(args):
    owner = Ed25519PrivateKey.generate()
    binding = {
        'schema': 'android-private-file-v1', 'system_id': secrets.token_hex(16), 'resource_id': secrets.token_hex(16),
        'revision': 1, 'profile': 'personal', 'package': 'org.chakravyuh.compat', 'minimum_version': 4,
        'operation': 'read', 'file_bytes': 4096, 'file_sha256': args.file_sha256,
        'installation_key_sha256': args.key_sha256, 'apk_signer_sha256': args.apk_signer, 'tls_sha256': args.tls_pin,
    }
    verify_registration(sign({**binding, 'invitation_nonce': '0' * 64}, owner, DOMAIN), owner.public_key())
    args.fixture.mkdir(mode=0o700)
    write_private(args.fixture / 'owner.key', owner.private_bytes_raw())
    write_private(args.fixture / 'owner.pub', owner.public_key().public_bytes_raw())
    write_private(args.fixture / 'binding.json', canonical(binding))
    print('Prepared owner-local binding. No installation enrolled.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('prepare')
    for name in ('file-sha256', 'key-sha256', 'apk-signer', 'tls-pin'):
        init.add_argument('--' + name, required=True)
    enroll = commands.add_parser('enroll')
    enroll.add_argument('--address', type=private_address, required=True)
    enroll.add_argument('--verifier', type=Path, required=True)
    enroll.add_argument('--windows-python', type=Path)
    enroll.add_argument('--operator-pipe', action='store_true', help='Read exact local UI approval and code from stdin')
    commands.add_parser('status')
    commands.add_parser('retire')
    args = parser.parse_args()
    if args.command == 'prepare':
        initialize(args)
        return

    root = _private(args.fixture, directory=True)
    public = Ed25519PublicKey.from_public_bytes(_private(root / 'owner.pub').read_bytes())
    binding = json.loads(_private(root / 'binding.json').read_bytes())
    path = root / 'registry.sqlite'
    system = binding['system_id']
    if args.command == 'status':
        if not path.exists():
            print('Prepared. No registration database has been created.')
            return
        print(json.dumps(read_current(path, public, system, verify=verify_registration), sort_keys=True))
        return
    registry = FileRegistry(path, public)
    if args.command == 'retire':
        current = registry.current(system)
        if input(f"Type RETIRE to remove registration {digest(current)}: ") != 'RETIRE':
            return
        registry.retire(system, current['value']['revision'])
        print('Registration retired.')
    else:
        print('Personal-profile OPPO installation:', binding['installation_key_sha256'])
        print('Private file SHA-256:', binding['file_sha256'])
        if args.operator_pipe:
            if sys.stdin.isatty():
                raise ValueError('Private operator pipe required')
            request = json.loads(sys.stdin.buffer.read(513))
            if (not isinstance(request, dict) or set(request) != {'approve_enrollment', 'code'}
                    or request['approve_enrollment'] != digest(binding)):
                raise ValueError('Exact local binding approval required')
            token = request['code']
        else:
            if input('Type ENROLL to register this installation and file with no client grants: ') != 'ENROLL':
                return
            token = getpass.getpass('Fresh code from Prepare private test file on the oppo: ').strip()
        if not isinstance(token, str) or not re.fullmatch('[a-f0-9]{32}', token):
            raise ValueError('Invalid pairing code')
        verifier = GoogleAttestation(args.verifier)
        owner = Ed25519PrivateKey.from_private_bytes(_private(root / 'owner.key').read_bytes())
        def exchange(nonce):
            request = (args.address, binding['tls_sha256'], token, nonce, 'prepare')
            if args.windows_python:
                return windows_fetch(args.windows_python, *request)
            return fetch(*request)
        receipt = registry.admit(binding, owner, exchange, verifier)
        if digest(registry.current(system)) != receipt:
            raise ValueError('Registration changed during readback')
        print('Registered installation and file. Current signed record SHA-256:', receipt)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        sys.exit(f'Registration operation failed ({type(exc).__name__}). Check current signed state.')
