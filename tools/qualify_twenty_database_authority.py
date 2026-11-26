"""Qualify a Twenty runtime database identity separate from migration authority."""

import argparse
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import subprocess
from urllib.parse import urlsplit
from uuid import uuid4

from chakravyuh.attempts import AttemptLedger
from tools import qualify_twenty_worker as worker
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_business_permissions import check_member
from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab, data_record, identifier
from tools.twenty_principal_lab import compose, compose_environment, inventory, run

DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')
RUNTIME_ROLE = 'twenty_runtime'
DATABASE = 'default'
SERVER = 'server'
WORKER = 'worker'


def checked(condition, reason):
    if not condition:
        raise NativeRefusal(reason)


def sql(db_id, statement, *, user='postgres'):
    return subprocess.run([*DOCKER, 'exec', db_id, 'psql', '-U', user,
                           '-d', DATABASE, '-v', 'ON_ERROR_STOP=1', '-tAc', statement],
                          capture_output=True, text=True, timeout=30)


def runtime_role(db_id, password):
    create = f'''DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}') THEN
        CREATE ROLE {RUNTIME_ROLE} LOGIN PASSWORD '{password}' NOSUPERUSER
          NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
      ELSE
        ALTER ROLE {RUNTIME_ROLE} LOGIN PASSWORD '{password}' NOSUPERUSER
          NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
      END IF;
    END $$;'''
    result = sql(db_id, create)
    checked(result.returncode == 0, 'runtime role creation failed')
    grants = f'''DO $$
    DECLARE s text;
    BEGIN
      FOR s IN SELECT nspname FROM pg_namespace
               WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema'
      LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO {RUNTIME_ROLE}', s);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO {RUNTIME_ROLE}', s);
        EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO {RUNTIME_ROLE}', s);
        EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO {RUNTIME_ROLE}', s);
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {RUNTIME_ROLE}', s);
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT USAGE, SELECT ON SEQUENCES TO {RUNTIME_ROLE}', s);
      END LOOP;
    END $$;'''
    result = sql(db_id, grants)
    checked(result.returncode == 0, 'runtime grants failed')
    result = sql(db_id, f'GRANT CONNECT, TEMPORARY ON DATABASE "{DATABASE}" TO {RUNTIME_ROLE}')
    checked(result.returncode == 0, 'runtime database grant failed')


def role_attributes(db_id):
    result = sql(db_id, "SELECT rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, "
                        f"rolbypassrls FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}'")
    checked(result.returncode == 0 and result.stdout.strip(), 'runtime role attributes unavailable')
    values = result.stdout.strip().split('|')
    checked(len(values) == 5, 'runtime role attribute shape differs')
    names = ('login', 'superuser', 'create_role', 'create_database', 'bypass_rls')
    return dict(zip(names, (value == 't' for value in values)))


def runtime_url(password):
    return f'postgres://{RUNTIME_ROLE}:{password}@db:5432/{DATABASE}'


def runtime_compose(directory, fixture):
    return [*compose(directory, fixture), '-f', str(directory / 'runtime.yml')]


def runtime_settings(directory, password):
    (directory / 'runtime.yml').unlink(missing_ok=True)
    write(directory / 'runtime.yml', f'''services:
  server:
    environment:
      PG_DATABASE_URL: "{runtime_url(password)}"
      DISABLE_DB_MIGRATIONS: "true"
  worker:
    environment:
      PG_DATABASE_URL: "{runtime_url(password)}"
      DISABLE_DB_MIGRATIONS: "true"
'''.encode())


def restart_runtime(directory, fixture):
    env = compose_environment((directory / 'compose.yml').read_bytes())
    command = runtime_compose(directory, fixture)
    result = subprocess.run([*command, 'up', '-d', '--no-deps', '--force-recreate',
                             '--wait', '--wait-timeout', '300', SERVER, WORKER],
                            env=env, capture_output=True, timeout=360)
    checked(result.returncode == 0, 'runtime identity restart failed')


def environment(container_id):
    raw = run(*DOCKER, 'inspect', '--format', '{{json .Config.Env}}', container_id)
    return dict(item.split('=', 1) for item in json.loads(raw) if '=' in item)


def verify_runtime(directory, fixture, password):
    rows = inventory(fixture)
    server, = [row for row in rows if row['service'] == SERVER]
    worker_row, = [row for row in rows if row['service'] == WORKER]
    observations = {}
    for name, row in ((SERVER, server), (WORKER, worker_row)):
        settings = environment(row['id'])
        url = urlsplit(settings.get('PG_DATABASE_URL', ''))
        observations[name] = {
            'user_is_runtime': url.username == RUNTIME_ROLE,
            'migrations_disabled': settings.get('DISABLE_DB_MIGRATIONS') == 'true',
        }
    checked(all(item['user_is_runtime'] and item['migrations_disabled']
                for item in observations.values()), 'runtime database identity differs')
    return rows, observations


def psql_runtime(server_id, password, statement):
    return subprocess.run([*DOCKER, 'exec', '-e', 'PGPASSWORD=' + password, server_id,
                           'psql', '-h', 'db', '-U', RUNTIME_ROLE, '-d', DATABASE,
                           '-v', 'ON_ERROR_STOP=1', '-c', statement],
                          capture_output=True, text=True, timeout=20)


def deny_probe(server_id, password, statement):
    result = psql_runtime(server_id, password, statement)
    text = (result.stdout + result.stderr).lower()
    return {'exit_code': result.returncode,
            'permission_denied': result.returncode != 0 and 'permission denied' in text}


def deployment_password(directory):
    values = {}
    for line in (directory / 'deployment.env').read_text().splitlines():
        if '=' in line:
            name, value = line.split('=', 1)
            values[name] = value
    return values['PG_DATABASE_PASSWORD']


def migration(directory, fixture):
    password = deployment_password(directory)
    url = f'postgres://postgres:{password}@db:5432/{DATABASE}'
    env = compose_environment((directory / 'compose.yml').read_bytes())
    command = runtime_compose(directory, fixture)
    result = subprocess.run([*command, 'run', '--rm', '--no-deps',
                             '-e', 'PG_DATABASE_URL=' + url,
                             '-e', 'DISABLE_DB_MIGRATIONS=false',
                             '-e', 'DISABLE_CRON_JOBS_REGISTRATION=true',
                             SERVER, 'true'],
                            env=env, capture_output=True, timeout=300)
    output = result.stdout.decode(errors='replace') + result.stderr.decode(errors='replace')
    remaining = subprocess.run([*DOCKER, 'ps', '-aq', '--filter',
                                'label=com.docker.compose.project=' + fixture['project']],
                               capture_output=True, text=True, timeout=20, check=True)
    count = len(remaining.stdout.split())
    checked(result.returncode == 0 and 'Successfully migrated DB!' in output and count == 4,
            'owned migration identity path differs')
    return {'exit_code': result.returncode, 'migrated': True, 'containers_after': count}


def exact_company(lab, token, company):
    status, body = lab.rest('GET', '/rest/companies/' + company['id'], token)
    row = data_record(body, 'company')
    checked(status == 200 and isinstance(row, dict) and row.get('id') == company['id']
            and row.get('name') == company['name'], 'retained company differs')
    return row


def qualify(lab):
    accounts = private_json(lab.directory / 'accounts.json')
    enrollment = private_json(lab.directory / 'enrollment.json')
    checked(enrollment['deployment'] == lab.fixture, 'owned enrollment differs')
    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    enrolled = enrollment['principals']['business']
    original, = enrolled['roles']
    check_member(lab, member, enrolled, original['id'])
    pre = lab.company_workflow(owner)

    bindings = inventory(lab.fixture)
    db, = [row for row in bindings if row['service'] == 'db']
    server, = [row for row in bindings if row['service'] == SERVER]
    password = secrets.token_hex(24)
    runtime_role(db['id'], password)
    attributes = role_attributes(db['id'])
    checked(attributes['login'] and not any(attributes[name] for name in
            ('superuser', 'create_role', 'create_database', 'bypass_rls')),
            'runtime role retains administrative attributes')
    lab.step(operation='runtime_role_attributes', check=True,
             superuser=attributes['superuser'],
             create_role=attributes['create_role'],
             create_database=attributes['create_database'],
             bypass_rls=attributes['bypass_rls'])
    runtime_settings(lab.directory, password)
    restart_runtime(lab.directory, lab.fixture)
    bindings, runtime_observations = verify_runtime(lab.directory, lab.fixture, password)
    server, = [row for row in bindings if row['service'] == SERVER]
    lab.step(operation='runtime_database_identity', check=True,
             server_runtime=runtime_observations[SERVER]['user_is_runtime'],
             worker_runtime=runtime_observations[WORKER]['user_is_runtime'],
             migrations_disabled=all(item['migrations_disabled']
                                     for item in runtime_observations.values()))

    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    exact_company(lab, owner, pre)
    lab.step(operation='retained_pre_split_readback', check=True, exact_records=1)
    post = lab.company_workflow(owner)
    exact_company(lab, member, post)
    lab.step(operation='post_split_member_readback', check=True, exact_records=1)

    workflow = worker.create_workflow(lab, owner, 'database-runtime')
    workflow['version'] = identifier(worker.current_version(lab, owner, workflow)
                                     ['currentVersion']['id'])
    business_name = 'db-worker-' + uuid4().hex[:10]
    step = worker.add_record_step(lab, owner, workflow, business_name)
    worker.set_manual_trigger(lab, owner, workflow, step)
    worker.activate(lab, owner, workflow)
    run_id = worker.start_run(lab, owner, workflow)
    run_row, run_observations = worker.wait_terminal(lab, owner, run_id)
    checked(run_row.get('status') == 'COMPLETED', 'worker run did not complete')
    effect = worker.effect(run_row, workflow, step, business_name)
    checked(worker.read_company(lab, owner, workflow, effect) == 1,
            'worker business record missing')
    lab.step(operation='worker_business_effect_under_runtime', check=True,
             exact_records=1, terminal_status=run_row['status'])

    denied = {
        'create_table': deny_probe(server['id'], password,
            'CREATE TABLE public.runtime_denied_probe(id int)'),
        'create_database': deny_probe(server['id'], password,
            'CREATE DATABASE runtime_denied_db'),
        'create_role': deny_probe(server['id'], password,
            'CREATE ROLE runtime_denied_role'),
    }
    for name, row in denied.items():
        lab.step(operation='runtime_' + name + '_denied', check=row['permission_denied'],
                 exit_code=row['exit_code'], permission_denied=row['permission_denied'])
    checked(all(row['permission_denied'] for row in denied.values()),
            'runtime role retained DDL or administrative authority')
    migrated = migration(lab.directory, lab.fixture)
    lab.step(operation='migration_as_owner', check=True, **migrated)
    exact_company(lab, owner, pre)
    exact_company(lab, owner, post)
    checked(worker.read_company(lab, owner, workflow, effect) == 1,
            'worker record did not survive migration')
    lab.step(operation='retained_records_after_migration', check=True, exact_records=3)
    checked(inventory(lab.fixture) == bindings, 'deployment identity changed')
    lab.attempt.update(database_authority={
        'runtime_role': RUNTIME_ROLE,
        'role_attributes': attributes,
        'runtime_servers': runtime_observations,
        'server_worker_share_runtime_role': True,
        'pre_split_record': pre['id'],
        'post_split_record': post['id'],
        'worker_workflow': workflow['id'],
        'worker_run_statuses': worker.statuses(run_observations),
        'worker_terminal_status': run_row['status'],
        'worker_business_record': effect['id'],
        'denied': denied,
        'migration_identity': 'postgres',
        'migration': migrated,
    })
    check_member(lab, member, enrolled, original['id'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('twenty-database-authority', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_database_authority',
        directory=ROOT / '.local' / 'twenty-database-authority' / 'attempts')
    files = ('tools/qualify_twenty_database_authority.py', 'tools/qualify_twenty_worker.py',
             'tools/qualify_twenty_principals.py', 'tools/twenty_principal_lab.py',
             'tools/application_profiles.py', 'chakravyuh/attempts.py', 'chakravyuh/evidence.py',
             'chakravyuh/adapters/docker.py', 'docs/evidence/adapter-d1-twenty-baseline.json',
             'uv.lock')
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
        attempt.finish('SCOPED_PASS')
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()