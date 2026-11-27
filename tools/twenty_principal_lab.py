"""Provision an isolated, owner-operated Twenty reference fixture."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import uuid

from chakravyuh.adapters import docker
from chakravyuh.attempts import AttemptLedger
from tools.qualify_docker_observation import ROOT, write

OWNER = 'twenty-principal-lab'
BASELINE = ROOT / 'docs/evidence/adapter-d1-twenty-baseline.json'
SERVICES = ('server', 'worker', 'db', 'redis')


def run(*args, timeout=20):
    result = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError('owner command failed')
    return result.stdout.decode().strip()


def fixture_settings(port, file_token_lifetime_seconds=None):
    """Build the scoped server/worker settings for one disposable copy."""
    if not 1024 <= port <= 65535:
        raise ValueError('unprivileged loopback port required')
    if file_token_lifetime_seconds is not None and not 5 <= file_token_lifetime_seconds <= 120:
        raise ValueError('file-token expiry exercise requires 5 to 120 seconds')
    settings = {'SERVER_URL': f'http://127.0.0.1:{port}'}
    if file_token_lifetime_seconds is not None:
        settings['FILE_TOKEN_EXPIRES_IN'] = f'{file_token_lifetime_seconds}s'
    return settings


def prepare_fixture(directory, upstream, port, attempt, *, file_token_lifetime_seconds=None, publish_origin=True,
                    private_loopback_issuer=False):
    """Write a fresh owner recipe. No resources are started by preparation."""
    deployment = json.loads(BASELINE.read_bytes())['deployment']
    recipe = upstream.read_bytes()
    if sha256(recipe).hexdigest() != deployment['configuration_sha256']['upstream/compose.yml']:
        raise ValueError('upstream recipe differs from the D1 release')
    settings = fixture_settings(port, file_token_lifetime_seconds)

    origin = settings['SERVER_URL'] if publish_origin or private_loopback_issuer else 'http://server:3000'
    settings['SERVER_URL'] = origin
    instance = uuid.uuid4().hex
    project = f'twenty-principals-{instance[:12]}'
    labels = {'io.chakravyuh.owner': OWNER, 'io.chakravyuh.instance': instance}
    override = deployment['compose_override']
    for item in (*override['services'].values(), *override['networks'].values(),
                 *override['volumes'].values()):
        item['labels'] = labels
    for service in ('server', 'worker'):
        override['services'][service]['environment'].update(settings)
    directory.mkdir(mode=0o700)
    write(directory / 'compose.yml', recipe)
    write(directory / 'override.json', override)
    ports = f'\n      - "127.0.0.1:{port}:3000"' if publish_origin else ' []'
    write(directory / 'ports.yml', f'services:\n  server:\n    ports: !override{ports}\n'.encode())
    environment = {
        'PG_DATABASE_USER': 'postgres',
        'PG_DATABASE_NAME': 'default',
        'PG_DATABASE_HOST': 'db',
        'PG_DATABASE_PORT': '5432',
        'PG_DATABASE_PASSWORD': secrets.token_hex(32),
        'REDIS_URL': 'redis://redis:6379',
        'SERVER_URL': origin,
        'STORAGE_TYPE': 'local',
        'ENCRYPTION_KEY': secrets.token_urlsafe(32),
        'APP_SECRET': secrets.token_urlsafe(32),
        'DISABLE_DB_MIGRATIONS': 'false',
        'DISABLE_CRON_JOBS_REGISTRATION': 'false',
    }
    write(directory / 'deployment.env',
          ''.join(f'{name}={value}\n' for name, value in environment.items()).encode())
    fixture = {
        'owner': OWNER,
        'project': project,
        'deployment_id': instance,
        'origin': origin,
        'release': deployment['release'],
        'upstream_commit': deployment['upstream_commit'],
    }
    if file_token_lifetime_seconds is not None:
        fixture['file_token_lifetime_seconds'] = file_token_lifetime_seconds
    write(directory / 'deployment.json', fixture)
    attempt.update(fixture=fixture)
    return fixture


def create_fixture(directory, upstream, port, attempt, *, file_token_lifetime_seconds=None):
    fixture = prepare_fixture(directory, upstream, port, attempt,
                              file_token_lifetime_seconds=file_token_lifetime_seconds)
    recipe = (directory / 'compose.yml').read_bytes()
    project = fixture['project']
    command = compose(directory, fixture)
    env = compose_environment(recipe)
    config = json.loads(subprocess.check_output(
        [*command, 'config', '--format', 'json'], env=env, stderr=subprocess.DEVNULL,
        timeout=20))
    if set(config['services']) != set(SERVICES) or config['name'] != project:
        raise RuntimeError('unexpected owner project config')
    expected_publication = [
        {'mode': 'ingress', 'host_ip': '127.0.0.1', 'target': 3000,
         'published': str(port), 'protocol': 'tcp'},
    ]
    if config['services']['server']['ports'] != expected_publication or any(
        config['services'][service].get('ports') for service in SERVICES[1:]
    ):
        raise RuntimeError('unexpected origin publication')
    started = time.monotonic()
    write(directory / 'compose-startup.log', b'')
    with (directory / 'compose-startup.log').open('ab') as log:
        result = subprocess.run([*command, 'up', '-d', '--wait', '--wait-timeout', '300'],
                                env=env, stdout=log, stderr=subprocess.STDOUT, timeout=330,
                                check=False)
    attempt.update(startup={'elapsed_ms': (time.monotonic() - started) * 1000,
                            'exit_code': result.returncode})
    if result.returncode:
        raise RuntimeError('owned Twenty startup failed')
    attempt.update(native_bindings=inventory(fixture), configuration_sha256={
        name: sha256((directory / name).read_bytes()).hexdigest()
        for name in ('compose.yml', 'override.json', 'ports.yml')
    })


def compose_environment(recipe):
    substitutions = set(re.findall(rb'\$\{([A-Z_][A-Z0-9_]*)', recipe))
    return {name: value for name, value in os.environ.items()
            if name.encode() not in substitutions
            and not name.startswith('COMPOSE_')
            and name not in {'DOCKER_CONTEXT', 'DOCKER_HOST'}}


def compose(directory, fixture):
    return ['docker', '--host', 'unix:///var/run/docker.sock', 'compose',
            '--project-name', fixture['project'],
            '--env-file', str(directory / 'deployment.env'),
            '-f', str(directory / 'compose.yml'), '-f', str(directory / 'override.json'),
            '-f', str(directory / 'ports.yml')]


def inventory(fixture):
    if (fixture['owner'] != OWNER
            or not re.fullmatch('[0-9a-f]{32}', fixture['deployment_id'])
            or fixture['project'] != f"twenty-principals-{fixture['deployment_id'][:12]}"):
        raise ValueError('invalid owned fixture identity')
    engine = docker.Engine()
    images = json.loads(BASELINE.read_bytes())['deployment']['compose_override']['services']
    identities = []
    for service in SERVICES:
        ids = engine.instances(fixture, service)
        if len(ids) != 1:
            raise RuntimeError('owned service cardinality differs')
        info = engine.inspect('workload', ids[0])
        binding = docker.binding('workload', info, fixture)
        if (not info['State']['Running'] or binding['image_reference'] != images[service]['image']
                or binding['privileged'] or binding['restart']['Name'] != 'no'):
            raise RuntimeError('owned service differs from its pinned configuration')
        lifetime = fixture.get('file_token_lifetime_seconds')
        if lifetime is not None and service in ('server', 'worker'):
            current = [value for value in info['Config']['Env']
                       if value.startswith('FILE_TOKEN_EXPIRES_IN=')]
            if current != [f'FILE_TOKEN_EXPIRES_IN={lifetime}s']:
                raise RuntimeError('owned app file expiry differs from the test profile')
        identities.append({'id': info['Id'], 'image': info['Image'], 'service': service,
                           'started_at': info['State']['StartedAt']})
        if service == 'server':
            port = fixture['origin'].removeprefix('http://127.0.0.1:')
            if info['NetworkSettings']['Ports'] != {'3000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': port}]}:
                raise RuntimeError('native origin differs from its owner binding')
    return identities


def attempt_for(command, directory):
    attempt = AttemptLedger(
        'twenty-principal-controls', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command=command,
        directory=directory,
    )
    attempt.update(source_sha256={
        name: sha256((ROOT / name).read_bytes()).hexdigest()
        for name in ('tools/twenty_principal_lab.py', 'tools/qualify_twenty_principals.py',
                     'tools/application_profiles.py', 'chakravyuh/adapters/docker.py',
                     'docs/evidence/adapter-d1-twenty-baseline.json', 'uv.lock')
    })
    return attempt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--upstream', type=Path, required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--file-token-lifetime-seconds', type=int,
                        help='enable a short stock file-link lifetime on this disposable copy')
    args = parser.parse_args()
    attempt = attempt_for('create_fixture', ROOT / '.local' / 'twenty-principals' / 'attempts')
    try:
        create_fixture(args.directory.absolute(), args.upstream, args.port, attempt,
                       file_token_lifetime_seconds=args.file_token_lifetime_seconds)
        attempt.finish('PASS')
    except Exception as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()
