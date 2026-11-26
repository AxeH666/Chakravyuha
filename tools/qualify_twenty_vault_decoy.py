"""Bind one synthetic Twenty asset to scoped Vault access and isolate a decoy."""

import argparse
import base64
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from uuid import uuid4

from chakravyuh import runtime, vault_lab
from chakravyuh.attempts import AttemptLedger
from chakravyuh.vault import Client
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_business_permissions import check_member
from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab, data_record
from tools.twenty_principal_lab import run

DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')
BASELINE = ROOT / 'docs/evidence/adapter-d1-twenty-baseline.json'


def checked(condition, reason):
    if not condition:
        raise NativeRefusal(reason)


def command(*args, timeout=30):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def exact_company(lab, token, company):
    status, body = lab.rest('GET', '/rest/companies/' + company['id'], token)
    row = data_record(body, 'company')
    checked(status == 200 and isinstance(row, dict) and row['id'] == company['id']
            and row['name'] == company['name'], 'Twenty asset readback differs')
    return row


def encrypt(client, key, secret):
    status, value, _ = client.call('POST', 'transit/encrypt/' + key,
                                   {'plaintext': base64.b64encode(secret).decode()})
    checked(status == 200 and value.get('data', {}).get('ciphertext'),
            'Vault encryption failed')
    return value['data']['ciphertext']


def decrypt(client, key, ciphertext):
    status, value, _ = client.call('POST', 'transit/decrypt/' + key,
                                   {'ciphertext': ciphertext})
    if status != 200:
        return status, None
    return status, base64.b64decode(value['data']['plaintext'])


def decoy_images():
    services = json.loads(BASELINE.read_text())['deployment']['compose_override']['services']
    return services['server']['image'], services['redis']['image']


def tcp_from(container, host, port):
    script = ("const net=require('net');const s=net.connect({host:process.argv[1],"
              "port:+process.argv[2]},()=>{s.end();process.exit(0)});"
              "s.setTimeout(3000,()=>{s.destroy();process.exit(2)});"
              "s.on('error',()=>process.exit(1));")
    result = command(*DOCKER, 'exec', container, 'node', '-e', script, host,
                     str(port), timeout=10)
    return result.returncode == 0


def create_decoy(attempt):
    instance = uuid4().hex
    network = 'chakravyuh-decoy-' + instance[:12]
    volume = 'chakravyuh-decoy-' + instance[:12] + '-data'
    name = 'chakravyuh-decoy-' + instance[:12]
    control = name + '-control'
    labels = ['--label', 'io.chakravyuh.owner=twenty-vault-decoy',
              '--label', 'io.chakravyuh.instance=' + instance]
    created = {'container': None, 'control': None, 'network': network,
               'volume': volume, 'instance': instance}
    try:
        result = command(*DOCKER, 'network', 'create', '--internal', *labels, network)
        checked(result.returncode == 0, 'decoy network creation failed')
        result = command(*DOCKER, 'volume', 'create', *labels, volume)
        checked(result.returncode == 0, 'decoy volume creation failed')
        image, _control_image = decoy_images()
        result = command(*DOCKER, 'run', '--rm', '--user', '0', '--network', 'none',
                         '-v', volume + ':/data', '--entrypoint', 'sh', image, '-c',
                         'printf %s "decoy-canary" > /data/canary && chmod 644 /data/canary',
                         timeout=60)
        checked(result.returncode == 0, 'decoy canary write failed')
        result = command(*DOCKER, 'run', '-d', '--name', control, '--network', network,
                         *labels, '--entrypoint', 'node', image, '-e',
                         "require('http').createServer((q,r)=>r.end('ok')).listen(8080)")
        checked(result.returncode == 0, 'decoy control start failed')
        created['control'] = result.stdout.strip()
        time.sleep(1)
        result = command(*DOCKER, 'run', '-d', '--name', name, '--network', network,
                         '--user', '65534:65534', '--read-only', '--cap-drop', 'ALL',
                         '--security-opt', 'no-new-privileges', '--pids-limit', '64',
                         '--memory', '128m', '--cpus', '0.25',
                         '-v', volume + ':/data:ro', *labels,
                         '--entrypoint', 'sleep', image, '300')
        checked(result.returncode == 0, 'decoy container start failed')
        created['container'] = result.stdout.strip()
        attempt.update(decoy=created)
        return created
    except Exception:
        retire_decoy(created)
        raise


def retire_decoy(decoy):
    for key in ('container', 'control'):
        if decoy.get(key):
            command(*DOCKER, 'rm', '-f', decoy[key])
    command(*DOCKER, 'volume', 'rm', decoy['volume'])
    command(*DOCKER, 'network', 'rm', decoy['network'])
    left = command(*DOCKER, 'ps', '-aq', '--filter',
                   'label=io.chakravyuh.instance=' + decoy['instance'])
    volume_left = command(*DOCKER, 'volume', 'inspect', decoy['volume'])
    network_left = command(*DOCKER, 'network', 'inspect', decoy['network'])
    checked(not left.stdout.split() and volume_left.returncode != 0
            and network_left.returncode != 0, 'decoy cleanup incomplete')


def verify_vault_cleanup(manifest):
    instance = manifest['instance']
    label = 'label=io.chakravyuh.instance=' + instance
    containers = command(*DOCKER, 'ps', '-aq', '--filter', label).stdout.split()
    networks = command(*DOCKER, 'network', 'ls', '-q', '--filter', label).stdout.split()
    checked(not containers and not networks, 'Vault fixture cleanup incomplete')


def qualify(lab):
    accounts = private_json(lab.directory / 'accounts.json')
    enrollment = private_json(lab.directory / 'enrollment.json')
    checked(enrollment['deployment'] == lab.fixture, 'owned enrollment differs')
    checked(lab.bindings == enrollment['native_bindings'], 'native bindings differ')
    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    original, = enrollment['principals']['business']['roles']
    check_member(lab, member, enrollment['principals']['business'], original['id'])
    asset = lab.company_workflow(owner)
    exact_company(lab, owner, asset)
    secret = b'twenty-vault-secret-' + secrets.token_hex(16).encode()
    attempt = lab.attempt
    ciphertext_path = attempt.path.with_suffix('.ciphertext')
    attempt.update(asset_reference=asset['id'])

    project = 'chakravyuh-twenty-vault-' + uuid4().hex[:10]
    manifest = vault_lab.bootstrap(project)
    try:
        vault_lab.start(manifest, vault_only=True)
        vault_lab.provision(manifest)
        issuer = Client(manifest, identity='service-a')
        issuer.login('service-a')
        ciphertext = encrypt(issuer, 'config_a', secret)
        write(ciphertext_path, ciphertext.encode())
        attempt.update(ciphertext_sha256=sha256(ciphertext_path.read_bytes()).hexdigest())
        status, plaintext = decrypt(issuer, 'config_a', ciphertext)
        checked(status == 200 and plaintext == secret, 'authorized Vault decrypt differs')
        wrong = Client(manifest, identity='service-b')
        wrong.login('service-b')
        denied_status, denied_plaintext = decrypt(wrong, 'config_a', ciphertext)
        checked(denied_status == 403 and denied_plaintext is None,
                'wrong Vault service decrypted the protected asset')
        control_ciphertext = encrypt(wrong, 'config_b', b'service-b-control')
        control_status, control_plaintext = decrypt(wrong, 'config_b', control_ciphertext)
        checked(control_status == 200 and control_plaintext == b'service-b-control',
                'wrong Vault service lacks its own allowed control')
        lab.step(operation='vault_authorized_decrypt', check=True, key='config_a')
        lab.step(operation='vault_wrong_service_decrypt', check=True,
                 http=denied_status, denied=True)
        lab.step(operation='vault_service_b_positive_control', check=True,
                 key='config_b')

        decoy = create_decoy(attempt)
        try:
            canary = command(*DOCKER, 'exec', decoy['container'], 'cat', '/data/canary')
            checked(canary.returncode == 0 and canary.stdout == 'decoy-canary',
                    'decoy canary missing')
            vault_port = manifest['vault_port']
            twenty_port = urlsplit_port(lab.origin)
            control_reachable = tcp_from(decoy['container'], decoy['control'], 8080)
            vault_reachable = tcp_from(decoy['container'], 'host.docker.internal', vault_port)
            twenty_reachable = tcp_from(decoy['container'], 'host.docker.internal', twenty_port)
            no_credentials = command(*DOCKER, 'exec', decoy['container'], 'ls',
                                     '/run/keys').returncode != 0
            info = json.loads(command(*DOCKER, 'inspect', decoy['container']).stdout)[0]
            network_info = json.loads(command(*DOCKER, 'network', 'inspect',
                                              decoy['network']).stdout)[0]
            env = '\n'.join(info['Config']['Env'])
            mounts = [row.get('Destination') for row in info['Mounts']]
            hardened = (info['Config']['User'] == '65534:65534'
                        and info['HostConfig']['ReadonlyRootfs'] is True
                        and 'ALL' in info['HostConfig']['CapDrop']
                        and any('no-new-privileges' in value
                                for value in info['HostConfig']['SecurityOpt'] or [])
                        and info['HostConfig']['PidsLimit'] == 64
                        and info['HostConfig']['Memory'] == 134217728)
            isolated = (network_info['Internal'] is True
                        and mounts == ['/data']
                        and 'VAULT' not in env)
            lab.step(operation='decoy_separation', check=isolated and hardened,
                     canary=True, control_reachable=control_reachable,
                     vault_reachable=vault_reachable,
                     twenty_reachable=twenty_reachable,
                     no_vault_credentials=no_credentials,
                     isolated=isolated, hardened=hardened)
            checked(control_reachable and not vault_reachable and not twenty_reachable
                    and no_credentials and isolated and hardened,
                    'decoy controls or isolation differ')
            business_authority_attempt = tcp_from(decoy['container'], 'host.docker.internal',
                                                  twenty_port)
            lab.step(operation='decoy_business_authority', check=True,
                     attempted=True, access_granted=business_authority_attempt,
                     result='NOT TESTED: network unreachable; no business credential presented')
        finally:
            retire_decoy(decoy)

        exact_company(lab, owner, asset)
        exact_company(lab, member, asset)
        status, plaintext = decrypt(issuer, 'config_a', ciphertext)
        checked(status == 200 and plaintext == secret, 'Vault decrypt after decoy differs')
        checked(lab.company_workflow(owner)['name'], 'legitimate workflow after decoy failed')
        lab.step(operation='post_decoy_continuity', check=True,
                 twenty_record=True, vault_decrypt=True, member_read=True)
        check_member(lab, member, enrollment['principals']['business'], original['id'])
        lab.attempt.update(vault={
            'project': manifest['project'], 'key': 'config_a',
            'authorized': True, 'wrong_service_http': denied_status,
            'ciphertext_sha256': sha256(ciphertext.encode()).hexdigest(),
            'decoy': {'vault_reachable': vault_reachable,
                      'twenty_reachable': twenty_reachable,
                      'no_vault_credentials': no_credentials},
        })
    finally:
        vault_lab.stop(manifest)
        verify_vault_cleanup(manifest)
        attempt.update(cleanup_verified=True)


def urlsplit_port(origin):
    from urllib.parse import urlsplit
    return urlsplit(origin).port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('twenty-vault-decoy', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_vault_decoy',
        directory=ROOT / '.local' / 'twenty-vault' / 'attempts')
    files = ('tools/qualify_twenty_vault_decoy.py', 'tests/test_twenty_vault_decoy.py',
             'tools/qualify_twenty_principals.py',
             'tools/twenty_principal_lab.py', 'tools/application_profiles.py',
             'chakravyuh/attempts.py', 'chakravyuh/evidence.py', 'chakravyuh/runtime.py',
             'chakravyuh/vault.py', 'chakravyuh/vault_lab.py', 'chakravyuh/evidence_lab.py',
             'chakravyuh/business.py', 'chakravyuh/adapters/docker.py',
             'tools/qualify_docker_observation.py', 'runtime/vault-compose.yaml',
             'docs/evidence/adapter-d1-twenty-baseline.json', 'uv.lock')
    attempt.update(source_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest()
                                  for name in files})
    try:
        directory = args.directory.absolute()
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(lock, LOCK_EX | LOCK_NB)
            qualify(TwentyPrincipalLab(directory, attempt))
        finally:
            os.close(lock)
        attempt.finish('SCOPED_PASS',
                       cleanup_remaining={'decoy': {}, 'vault': {}}
                       if attempt.value.get('cleanup_verified') else None)
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()