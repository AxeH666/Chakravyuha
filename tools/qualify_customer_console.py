"""Replay retained native software and agent reports through the loopback operator API."""

import argparse
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import secrets
from selectors import DefaultSelector, EVENT_READ
from tempfile import TemporaryDirectory
import socket
import ssl
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import customer_console, customer_site_package, runtime
from chakravyuh.backup_store import write
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical, signed
from chakravyuh.release_manifest import source_binding


def fingerprint(content):
    return sha256(content).hexdigest()


def check(condition, label):
    if not condition:
        raise ValueError(label)


def prepare(directory, agent, setup):
    owner, release, audit = (Ed25519PrivateKey.generate() for _ in range(3))
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    site = dict(site_id=secrets.token_hex(16), operator_port=port, trust_pins={
        'customer_owner':fingerprint(owner.public_key().public_bytes_raw()),
        **{role:secrets.token_hex(32) for role in ('independent_vault','evidence_custody','native_verifier')},
    })
    customer_site_package.build(runtime.ROOT, site, release, setup)
    pki = browser_pki(directory)
    for filename in ('server.crt', 'server.key'):
        write(directory / filename, (pki / filename).read_bytes())
    write(directory / 'owner.pub', owner.public_key().public_bytes_raw())
    write(directory / 'release.pub', release.public_key().public_bytes_raw())
    write(directory / 'audit.key', audit.private_bytes_raw())
    export = json.loads((runtime.ROOT / 'docs/evidence/adapter-d5-twenty-qualification.json').read_bytes())
    software = export['qualification']['export']
    agent_report = json.loads((agent / 'report.json').read_bytes())
    inputs = {'docker': software, 'agent': {'public_trust':json.loads((agent / 'config.json').read_bytes()),
                                           'report':agent_report}}
    archives = {}
    ids = {kind:secrets.token_hex(16) for kind in inputs}
    for kind, capture in inputs.items():
        body = canonical(capture)
        write(directory / (ids[kind] + '.json'), body)
        archives[ids[kind]] = dict(kind=kind, label={'docker':'Twenty CRM','agent':'Scoped AI agent'}[kind],
                                  sha256=fingerprint(body))
    grants = {'docker':[ids['docker']], 'agent':[ids['agent']], 'joint':list(ids.values()),
              'expired':list(ids.values()), 'empty':[]}
    tokens = {name:secrets.token_hex(32) for name in grants}
    now = time.time_ns()
    accounts = [dict(name=name, token_sha256=fingerprint(tokens[name].encode()), archives=scope,
                     expires_ns=now-1 if name=='expired' else now+300_000_000_000)
                for name,scope in grants.items()]
    catalogue = dict(schema='customer-console-v1', site_package_sha256=fingerprint(setup.read_bytes()),
                     tls_sha256=fingerprint((pki/'server.crt').read_bytes()),
                     audit_key_sha256=fingerprint(audit.public_key().public_bytes_raw()),
                     archives=archives, accounts=accounts)
    write(directory / 'console.json', signed(catalogue, owner, domain=customer_console.DOMAIN))
    return port, pki, tokens, inputs, ids, owner, catalogue


def read_console(port, pki, tokens, inputs):
    tls = ssl.create_default_context(cafile=str(pki/'ca.crt'))

    def request(route, name=None, method='GET', body=None, expected=200):
        headers = {'X-Chakra-Request':'1'}
        if name is not None:
            headers['Authorization'] = 'Bearer ' + tokens[name]
        if body is not None:
            headers['Content-Type'] = 'application/json'
        session = http.client.HTTPSConnection('localhost', port, context=tls, timeout=5)
        try:
            session.request(method, route, body=None if body is None else canonical(body), headers=headers)
            response = session.getresponse()
            check(response.status == expected, f'{method} {route} returned {response.status}, expected {expected}')
            return json.loads(response.read())
        finally:
            session.close()

    route = '/api/inventory'
    request(route, expected=401)
    request(route, 'expired', expected=401)
    if 'retired' in tokens:
        request(route, 'retired', expected=401)
    check(request(route, 'empty')['systems']==[], 'empty observer received records')
    systems = request(route, 'joint')['systems']
    check(sorted(row['kind'] for row in systems)==['agent','docker'], 'joint inventory')
    incident_ids = []
    request_counts = {}
    for row in systems:
        kind = row['kind']
        other = 'agent' if kind=='docker' else 'docker'
        check(row['protection']=='unknown' and row['enrollment']=='historical', 'historical scope')
        check(request(route, kind)['systems']==[row], 'single source inventory scope')
        source = inputs[kind]['report']
        incident = source['value']['incident_id']
        incident_ids.append(incident)
        read = f'/api/incidents/{incident}'
        check(request(read+'/report', 'joint')==source, 'original signed report differs')
        request(read+'/report', other, expected=403)
        check(request(read+'/view', kind)['mode']=='HISTORICAL_REPLAY', 'incident mode')
        request(read+'/execute', 'joint', 'POST', {'operation_id':'1'*32,'request_id':'2'*64}, expected=403)
        system = f"{route}/{row['owner_id']}/{row['system_id']}"
        request(system+'/relationships', other, expected=403)
        graph = request(system+'/relationships', 'joint')
        check(graph['observation']=='historical' and graph['current_authority']=='unknown', 'relationship scope')
        context = request(system+'/analysis-context', 'joint')
        check(context['status']=='offline' and not context['provider_response_received']
              and context['recommendations']==[], 'offline DRONA status')
        if kind == 'agent':
            request_counts = dict(source['value']['agent']['counts'])
            check(len(source['value']['agent']['requests'])==4, 'expected retained four-read agent cohort')
    check(request('/api/incidents', 'joint')['incidents']==sorted(incident_ids), 'joint case list')
    return dict(systems=['agent','docker'], original_reports_verified=2, native_agent_archive_records=4,
                agents_counts=request_counts, cross_scope_denials=True, viewer_mutation_denials=True,
                offline_drona=True, current_protection='unknown')


def rotate_account(admin, directory, setup, commit, owner, catalogue, tokens):
    with TemporaryDirectory(prefix='owner-catalogue-') as workspace:
        workspace = Path(workspace)
        signing_key, audit_public, policy = (workspace/name for name in ('owner.key','audit.pub','accounts.json'))
        write(signing_key, owner.private_bytes_raw())
        audit = Ed25519PrivateKey.from_private_bytes((directory/'audit.key').read_bytes())
        write(audit_public, audit.public_key().public_bytes_raw())
        new_token = secrets.token_hex(32)
        accounts = [dict(row, token_sha256=fingerprint(new_token.encode())) if row['name']=='agent' else row
                    for row in catalogue['accounts']]
        write(policy, dict(archives={key:dict(kind=item['kind'],label=item['label'])
                                    for key,item in catalogue['archives'].items()}, accounts=accounts))
        new_catalogue = directory/'console.next.json'
        command = [str(admin.absolute()), '--directory', str(directory), '--site-package', str(setup),
                   '--site-source', commit, '--release-key', str(directory/'release.pub'),
                   '--customer-owner-key', str(signing_key), '--audit-public-key', str(audit_public),
                   '--policy', str(policy), '--output', str(new_catalogue)]
        result = subprocess.run(command, cwd=workspace, capture_output=True, timeout=10, check=True)
        prepared = json.loads(result.stdout)
        check(prepared['state']=='SIGNED' and prepared['catalogue_sha256']==fingerprint(new_catalogue.read_bytes()),
              'customer catalogue preparation')
        duplicate = subprocess.run(command, cwd=workspace, capture_output=True, timeout=10)
        check(duplicate.returncode==1, 'admin overwrote an existing catalogue')
        new_catalogue.replace(directory/'console.json')
        return dict(tokens, retired=tokens['agent'], agent=new_token), prepared['catalogue_sha256']


def launch_and_read(command, cwd, port, pki, tokens, inputs):
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, text=True) as child:
        try:
            with DefaultSelector() as ready:
                ready.register(child.stdout, EVENT_READ)
                check(bool(ready.select(timeout=10)), 'customer console startup timed out')
            startup = json.loads(child.stdout.readline())
            check(startup=={'origin':f'https://localhost:{port}', 'mode':'HISTORICAL_REPLAY',
                            'current_protection':'unknown'}, 'customer console startup identity')
            result = read_console(port, pki, tokens, inputs)
        finally:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
                raise
    check(child.returncode==0, 'console did not shut down cleanly')
    with socket.socket() as observer:
        check(observer.connect_ex(('127.0.0.1', port)) != 0, 'console listener remained open')
    return result


def qualify(args):
    os.umask(0o077)
    directory = args.directory.absolute()
    directory.mkdir(mode=0o700)
    setup = directory / 'setup.zip'
    port, pki, tokens, inputs, ids, owner, catalogue = prepare(directory, args.agent_archive, setup)
    commit = source_binding(runtime.ROOT)['commit']
    launcher = ([str(args.launcher.absolute())] if args.launcher else
                [sys.executable, '-m', 'chakravyuh.customer_console'])
    command = [*launcher, '--directory', str(directory), '--site-package', str(setup),
               '--site-source', commit, '--release-key', str(directory/'release.pub'),
               '--owner-key', str(directory/'owner.pub')]
    cwd = directory if args.launcher else runtime.ROOT
    catalogue_path = directory/'console.json'
    earlier = catalogue_path.read_bytes()
    pin = fingerprint(earlier)

    def pinned(expected):
        return [*command, '--catalogue-sha256', expected]

    def refused(label, expected):
        attempt = subprocess.run(pinned(expected), cwd=cwd, capture_output=True, timeout=10)
        check(attempt.returncode==1 and b'signed site, catalogue and private inputs' in attempt.stderr, label)

    def validate_staging(expected, *, status=0):
        before = set(directory.iterdir())
        store = directory/'operator.sqlite'
        existing = fingerprint(store.read_bytes()) if store.exists() else None
        staging = subprocess.run([*pinned(expected), '--check-inputs'], cwd=cwd, capture_output=True, timeout=10)
        check(staging.returncode == status, 'staged input verification returned an unexpected status')
        with socket.socket() as observer:
            check(observer.connect_ex(('127.0.0.1', port)) != 0, 'staged verification opened a listener')
        check(set(directory.iterdir()) == before, 'staged verification changed the operator directory inventory')
        check((fingerprint(store.read_bytes()) if store.exists() else None) == existing,
              'staged verification changed the operator database')
        if status:
            check(not staging.stdout, 'refused staged verification returned an input receipt')
            return
        return json.loads(staging.stdout)

    check_inputs = getattr(args, 'check_inputs', False)
    if check_inputs:
        check(validate_staging(pin) == {
            'state': 'CHECKED', 'mode': 'HISTORICAL_REPLAY', 'site_sha256': fingerprint(setup.read_bytes()),
            'catalogue_sha256': pin, 'archives': 2, 'configured_accounts': 5, 'current_protection': 'unknown',
        }, 'staged verification returned different input pins')
        check(not (directory/'operator.sqlite').exists(), 'staged verification created an operator database')
        original_key = (directory/'server.key').read_bytes()
        with TemporaryDirectory(dir=directory) as auxiliary:
            wrong_pki = browser_pki(Path(auxiliary))
            try:
                (directory/'server.key').write_bytes((wrong_pki/'server.key').read_bytes())
                validate_staging(pin, status=1)
            finally:
                (directory/'server.key').write_bytes(original_key)
        validate_staging('0'*64, status=1)

    result = launch_and_read(pinned(pin), cwd, port, pki, tokens, inputs)
    if args.admin_launcher:
        rotated, pin = rotate_account(args.admin_launcher, directory, setup, commit, owner, catalogue, tokens)
        if check_inputs:
            check(validate_staging(pin)['catalogue_sha256'] == pin, 'rotated catalogue verification differs')
        check(launch_and_read(pinned(pin), cwd, port, pki, rotated, inputs)==result, 'rotation changed account scope')
        current = catalogue_path.read_bytes()
        catalogue_path.write_bytes(earlier)
        try:
            refused('earlier signed catalogue was accepted under the new pin', pin)
            if check_inputs:
                validate_staging(pin, status=1)
        finally:
            catalogue_path.write_bytes(current)
        result.update(offline_admin_rotation='PASS', retired_catalogue_refused=True)
        catalogue = json.loads(current)['value']

    archive = directory/(ids['agent']+'.json')
    original = archive.read_bytes()
    archive.write_bytes(original+b' ')
    refused('changed archive was not refused', pin)
    if check_inputs:
        validate_staging(pin, status=1)
    archive.write_bytes(original)
    audit_path = directory/'audit.key'
    original_audit, original_catalogue = audit_path.read_bytes(), catalogue_path.read_bytes()
    try:
        audit_path.write_bytes(owner.private_bytes_raw())
        catalogue['audit_key_sha256'] = fingerprint(owner.public_key().public_bytes_raw())
        altered = canonical(signed(catalogue, owner, domain=customer_console.DOMAIN))
        catalogue_path.write_bytes(altered)
        refused('site owner key was reused for console audit', fingerprint(altered))
    finally:
        audit_path.write_bytes(original_audit)
        catalogue_path.write_bytes(original_catalogue)
    if check_inputs:
        result['staged_inputs_checked_without_listener'] = True
    return dict(source=commit, status='PASS', mode='HISTORICAL_REPLAY', **result, tamper_refused=True, audit_role_reuse_refused=True,
                shutdown_verified=True, product_acceptance='INCOMPLETE')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--agent-archive', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--launcher', type=Path)
    parser.add_argument('--admin-launcher', type=Path)
    parser.add_argument('--check-inputs', action='store_true', help='also verify the staged console input checker')
    print(json.dumps(qualify(parser.parse_args()), sort_keys=True))


if __name__ == '__main__':
    main()
