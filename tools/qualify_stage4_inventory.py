"""Reconcile Q-01 inventory against two owned native fixture scopes."""

import argparse
from hashlib import sha256
import http.client
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters import registry
from chakravyuh.adapters.android_file_report import FileVerifier
from chakravyuh.agent_authority import AUDIENCE, ROOT_DOMAIN
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import authentic, digest, signed
from chakravyuh.feed_health import DOMAIN, Feed, FeedHealth
from chakravyuh.inventory import (
    SITE_DOMAIN, Inventory, RelationshipScope, historical_android_file, registered_agent, registered_docker,
)
from chakravyuh.operator_api import Account, OperatorAPI
from tools import qualify_docker_observation as fixture
from tools.qualify_docker_feed import qualify


def read(path):
    return json.loads(path.read_bytes())


def require(condition, label):
    if not condition:
        raise ValueError(label)


def node(identity, kind, reference):
    return digest([*identity, kind, reference])


def capture(directory, profile, owner, reservation):
    instance, system = reservation
    native_report = directory / (profile + '.json')
    require(qualify(1, native_report, agent=profile == 'agent', owner=owner, reservation=reservation),
            'native fixture and exact cleanup')
    root = directory / instance
    config = read(root / 'observer-config.json')
    owner_public = owner.public_key()
    owner_id = sha256(owner_public.public_bytes_raw()).hexdigest()
    identity = (owner_id, system)
    control = registry.Registry(root / 'config/registry.sqlite', owner_public)
    enrollment = registry.read_current(control.path, owner_public, system)
    envelope_sha = digest(enrollment)
    components = enrollment['value']['components']
    require(len(components) == 1 and components[0]['kind'] == 'workload', 'native workload count')
    workload = components[0]
    require(workload['binding']['service'] == config['component'], 'native workload service')
    expected = {node(identity, 'workload', workload['id']): 'workload'}
    facts = {'workload': expected.copy()}
    if profile == 'agent':
        path = root / 'agent-read-config/agent-grants.json'
        envelope = read(path)
        binding = config['task_pin']
        require(digest(envelope) == binding, 'owner task pin')
        tasks = authentic(envelope, owner_public, domain=ROOT_DOMAIN)
        selected, = [row for row in tasks['roots'].values() if row['agent'] == 'service-a']
        task = node(identity, 'task', (digest(selected), selected['agent'], selected['task'], selected['execution']))
        agent = node(identity, 'agent', selected['key'])
        tool = node(identity, 'tool', AUDIENCE)
        resource = node(identity, 'resource', selected['resource'])
        expected.update({task: 'task', agent: 'agent', tool: 'tool', resource: 'resource'})
        facts.update(agent_task=(task, 'part_of', agent), task_grant=(task, 'authorized_for', resource))
        source = registered_agent(path, owner_public=owner_public, deployment=system, pin=binding,
                                  label='Agent', authorizer_registry=control)
    else:
        binding = envelope_sha
        source = registered_docker(control, system, 'Software')

    feed_public = read(root / 'observer/feed-public.json')['public']
    feed = Feed(*identity, config['source_id'], Ed25519PublicKey.from_public_bytes(bytes.fromhex(feed_public)))
    with sqlite3.connect((root / 'observer/feeds.sqlite').as_uri() + '?mode=ro', uri=True) as db:
        raw, recorded, = db.execute(
            'SELECT envelope, digest FROM observation WHERE owner=? AND system=? AND source=?'
            ' AND epoch=1 AND sequence=1', feed.identity).fetchone()
    receipt = json.loads(raw)
    value = authentic(receipt, feed.key, domain=DOMAIN)
    require(digest(receipt) == recorded and value['state'] == 'ready' and value['binding_sha256'] == binding
            and tuple(value[key] for key in ('owner_id', 'system_id', 'source_id')) == feed.identity,
            'signed native observation-to-source join')
    return dict(source=source, feed=feed, expected=expected, facts=facts, binding=binding,
                source_refs={'registration_sha256': envelope_sha, 'heartbeat_sha256': recorded,
                             'producer_evidence_sha256': value['evidence_sha256'],
                             'native_result_sha256': sha256(native_report.read_bytes()).hexdigest()})


def get(api, context, token, route, timings):
    started = time.monotonic_ns()
    connection = http.client.HTTPSConnection('localhost', api.port, context=context, timeout=2)
    try:
        connection.request('GET', route, headers={'Authorization': 'Bearer ' + token})
        reply = connection.getresponse()
        status, value = reply.status, json.loads(reply.read())
    finally:
        connection.close()
    timings.append((time.monotonic_ns() - started) / 1e6)
    return status, value


def account(name, token, grants, scopes=()):
    return Account(name, sha256(token.encode()).hexdigest(), 'viewer', frozenset(), time.time_ns() + 120_000_000_000,
                   system_grants=grants, relationship_scopes=scopes)


def check_owner(api, context, scope, foreign, timings):
    sources = scope['sources']
    def read_own(route):
        return get(api, context, scope['token'], route, timings)

    status, inventory = read_own('/api/inventory')
    owner = sources[0]['source'].owner
    site_id = digest([owner, 'site', scope['site']['value']['site_id']])
    systems = {row['system_id']: row for row in inventory['systems']}
    require(status == 200 and len(inventory['systems']) == len(systems) == 2
            and inventory['sites'] == [dict(owner_id=owner, site_id=site_id, label='Qualification site',
                                            observation='configured')], 'signed site and two systems')
    incident_status, incidents = read_own('/api/incidents')
    require(incident_status == 200 and incidents['incidents'] == [], 'inventory independent of incident presence')
    objects = {'site': 1, 'system': 2}
    for source in sources:
        identity = source['source'].identity
        row = systems[identity[1]]
        require(row['owner_id'] == owner and row['enrollment'] == 'registered' and row['protection'] == 'unknown'
                and row['binding_sha256'] == source['binding'] and row['site_id'] == site_id,
                'system enrollment pin and site membership')
        base = '/api/inventory/' + '/'.join(identity)
        checked, view = get(api, context, scope['scoped_token'], base + '/relationships', timings)
        system_node = node(identity, 'system', identity[1])
        actual = {item['id']: item['kind'] for item in view['nodes']}
        require(checked == 200 and actual == source['expected'] | {system_node: 'system'}
                and view['observation'] == 'configured' and view['current_authority'] == 'unknown'
                and not view['truncated'], 'scoped qualified object enumeration')
        observed = {(edge['subject'], edge['predicate'], edge['object']) for edge in view['relationships']}
        for workload in source['facts']['workload']:
            require((workload, 'part_of', system_node) in observed, 'native registered workload relationship')
        if source['source'].kind == 'agent':
            require(all(source['facts'][fact] in observed for fact in ('agent_task', 'task_grant'))
                    and all(edge['provenance'] == 'configured' for edge in view['relationships'])
                    and not {'invokes_tool', 'observed_using'} & {edge[1] for edge in observed},
                    'agent configuration without false runtime attribution')
        for kind in source['expected'].values():
            objects[kind] = objects.get(kind, 0) + 1
        checked, feed_view = read_own(base + '/feeds')
        require(checked == 200 and feed_view['current_protection'] == 'unknown'
                and feed_view['feeds'] == [dict(source_id=source['feed'].source_id, state='unknown',
                                                reason='awaiting_observation')], 'enrolled feed without fresh runtime')
        objects['feed'] = objects.get('feed', 0) + 1

    foreign_path = '/api/inventory/' + '/'.join(foreign['sources'][0]['source'].identity)
    require(read_own(foreign_path + '/relationships')[0] == 403, 'other owner denied')
    require(objects == dict(site=1, system=2, workload=2, agent=1, task=1, tool=1, resource=1, feed=2),
            'frozen 11-entry inventory roster')
    paths = {
        'enrollment_binding': 'NATIVE_SIGNED_ENROLLMENTS',
        'software_workload': 'NATIVE_ENROLLMENT_AND_OBSERVATION',
        'agent_task': 'OWNER_SIGNED_CONFIGURATION_ONLY',
        'task_tool': 'GAP_NO_INVOCATION_IN_QUIET_PROFILE',
        'tool_resource': 'GAP_NO_WIRE_EFFECT_IN_QUIET_PROFILE',
        'observation_source': 'SIGNED_RECEIPTS_JOINED_TO_VERIFIED_NATIVE_SOURCE',
    }
    return dict(counts=objects, paths=paths, source_refs=[source['source_refs'] for source in sources])


def historical_android():
    directory = fixture.ROOT / 'docs/evidence/android-file-reporting'
    owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(read(directory / 'owner-public.json')['public_key']))
    document = read(directory / 'report.json')
    verifier = FileVerifier(read(directory / 'registration.json'), owner)
    source = historical_android_file(verifier, document, read(directory / 'pins.json'))
    inventory = Inventory([source])
    grants = frozenset({source.identity})
    view = inventory.relationship_view(grants, source.identity)
    row, = inventory.describe(grants)['systems']
    require(row['enrollment'] == view['observation'] == 'historical'
            and row['protection'] == view['current_authority'] == 'unknown', 'historical Android labeling')
    return dict(mode='historical', protection='unknown', verified_snapshot_sha256=digest(document))


def run(directory, result):
    software_alias, site_alias = uuid.uuid4().hex, uuid.uuid4().hex
    scopes, accounts = [], []
    for index in range(1, 3):
        owner = Ed25519PrivateKey.generate()
        root = directory / f'owner-{index}'
        root.mkdir(mode=0o700)
        agent_instance = uuid.uuid4().hex
        reservations = [(uuid.uuid4().hex, software_alias), (agent_instance, agent_instance)]
        site = signed(dict(schema='inventory-site-v1', site_id=site_alias, label='Qualification site',
                           systems=[reservation[1] for reservation in reservations]), owner, domain=SITE_DOMAIN)
        fixture.write(root / 'site.json', site)
        fixture.write(root / 'roster.json', {'site_sha256': digest(site), 'selected_agent_role': 'service-a',
            'system_reservations': reservations, 'expected_kinds': dict(site=1, system=2, workload=2,
            agent=1, task=1, tool=1, resource=1, feed=2)})
        scopes.append(dict(site=site, owner=owner, reservations=reservations, root=root))

    for index, scope in enumerate(scopes, start=1):
        sources = [capture(scope['root'], profile, scope['owner'], reservation)
                   for profile, reservation in zip(('software', 'agent'), scope['reservations'], strict=True)]
        grants = frozenset(value['source'].identity for value in sources)
        objects = tuple(RelationshipScope(value['source'].identity, frozenset(value['expected'])) for value in sources)
        token, scoped_token = secrets.token_hex(32), secrets.token_hex(32)
        accounts.extend((account(f'owner-{index}', token, grants), account(f'scoped-{index}', scoped_token, grants, objects)))
        scope.update(sources=sources, token=token, scoped_token=scoped_token)

    inventory = Inventory([value['source'] for scope in scopes for value in scope['sources']],
        site_registrations=[(scope['owner'].public_key(), scope['site'], digest(scope['site'])) for scope in scopes])
    feeds = FeedHealth(directory / 'operator-feed.sqlite',
                       [value['feed'] for scope in scopes for value in scope['sources']])
    pki = browser_pki(directory)
    context = ssl.create_default_context(cafile=str(pki / 'ca.crt'))
    api = OperatorAPI(directory, accounts=accounts, incidents=[], audit_key=Ed25519PrivateKey.generate(),
        certificate=pki / 'server.crt', private_key=pki / 'server.key', inventory=inventory, feed_health=feeds)
    api.start()
    timings = []
    try:
        for index, scope in enumerate(scopes):
            result['owners'].append(check_owner(api, context, scope, scopes[1 - index], timings))
    finally:
        api.close()
    result['observed_local_https_ms'] = timings
    result['historical_android'] = historical_android()
    result['qualified_objects'] = sum(sum(item['counts'].values()) for item in result['owners'])
    result['reviewed_paths'] = sum(len(item['paths']) for item in result['owners'])
    result['status'] = 'PASS_WITH_RECORDED_PATH_GAPS'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    path = parser.parse_args().report.absolute()
    if path.exists():
        raise FileExistsError('fresh report required')
    directory = path.parent / ('inventory-' + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    result = {'status': 'INCOMPLETE', 'owners': [], 'source_revision': fixture.run('git', 'rev-parse', 'HEAD'),
              'source_dirty': bool(fixture.run('git', 'status', '--porcelain', '--untracked-files=normal'))}
    try:
        run(directory, result)
    except Exception as error:
        result['failure'] = type(error).__name__
        fixture.write(directory / 'failure.txt', traceback.format_exc().encode())
    finally:
        fixture.write(path, result)
    return result['status'] != 'PASS_WITH_RECORDED_PATH_GAPS'


if __name__ == '__main__':
    raise SystemExit(main())
