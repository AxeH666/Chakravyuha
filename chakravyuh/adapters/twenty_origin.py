"""Verify the recorded topology and finite inbound policy for a guarded Twenty origin."""

from datetime import datetime
from ipaddress import IPv4Address
import re

from chakravyuh.evidence import digest

ENVOY = 'envoyproxy/envoy:v1.40.1@sha256:713bb146f1a7c97ebc70e13d259f77ff36f2c5d00f3145677816af5af9bd1530'
EVIDENCE = 'chakravyuh-evidence@sha256:265680bc684a1ad4d8607902f134dc734816652d15c077ee47ad9bfef32f7386'
ATTACHMENTS = {'server': ('origin', 'server-data'), 'worker': ('worker-data',),
               'db': ('server-data', 'worker-data'), 'redis': ('server-data', 'worker-data')}
RESPONSE_ROLES = ('edge', 'writer', 'business', 'readback')


def expected(interface, server, sources):
    table = {'family': 'inet', 'table': 'twenty_origin'}

    def match(left, right):
        return {'match': {'op': '==', 'left': left, 'right': right}}

    def rule(expressions):
        return {'rule': dict(table, chain='input', expr=expressions)}

    def payload(proto, field, value):
        return match({'payload': {'protocol': proto, 'field': field}}, value)

    iif = {'meta': {'key': 'iifname'}}
    port = payload('tcp', 'dport', 3000)
    return [
        {'table': {'family': 'inet', 'name': 'twenty_origin'}},
        {'chain': dict(table, name='input', type='filter', hook='input', prio=-150, policy='accept')},
        rule([match(iif, 'lo'), port, {'accept': None}]),
        *(rule([match(iif, interface), payload('ip', 'saddr', source), payload('ip', 'daddr', server),
                port, {'accept': None}]) for source in sources),
        rule([port, {'reject': {'type': 'tcp reset'}}]),
    ]


def verify_capture(guard, server, sources):
    """Match ordered native rules, discarding only the kernel's handles and metadata."""
    if (set(guard) != {'namespace', 'interface', 'snapshot'} or not re.fullmatch(r'net:\[[0-9]+\]', guard['namespace'])
            or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', guard['interface']) or guard['interface'] == 'lo'
            or set(guard['snapshot']) != {'nftables'}):
        raise ValueError('guard capture differs')
    items = guard['snapshot']['nftables']
    rules = []
    for index, row in enumerate(items):
        if index == 0 and set(row) == {'metainfo'} and isinstance(row['metainfo'], dict):
            continue
        if len(row) != 1:
            raise ValueError('unexpected native rule')
        kind, value = next(iter(row.items()))
        if 'handle' in value and (type(value['handle']) is not int or value['handle'] < 0):
            raise ValueError('invalid native rule handle')
        rules.append({kind: {k: v for k, v in value.items() if k != 'handle'}})
    if rules != expected(guard['interface'], server, sources):
        raise ValueError('guard rules differ from the registered response peers')


def verify_origin(origin, guard, review, registration_sha256, release_sha256):
    if (set(origin) != {'schema', 'application', 'network', 'server_ip', 'guard_sha256', 'registration_sha256', 'roles'}
            or origin['schema'] != 'twenty-guarded-response-origin-v1'
            or origin['registration_sha256'] != registration_sha256 or digest(guard) != origin['guard_sha256']):
        raise ValueError('guarded origin or registration differs')
    rows = review['registration']['components']
    nets = {c['id']: c['native_id'] for c in rows if c['kind'] == 'network'}
    services = {c['id']: {'id': c['native_id'], 'binding_sha256': c['binding_sha256']}
                for c in rows if c['kind'] == 'workload'}
    endpoints = review['native_endpoints']
    if (set(endpoints) != set(ATTACHMENTS) or any(set(endpoints[r]) != set(links) for r,links in ATTACHMENTS.items())
            or any(set(e) != {'address', 'endpoint'} or not re.fullmatch(r'[a-f0-9]{64}', e['endpoint'])
                   for links in endpoints.values() for e in links.values())):
        raise ValueError('successor endpoints differ from the application profile')
    addresses = {role: {net: str(IPv4Address(endpoint['address'])) for net, endpoint in links.items()}
                 for role, links in endpoints.items()}
    if (set(nets) != {'origin', 'server-data', 'worker-data'} or set(services) != {'server', 'worker', 'redis', 'db'}
            or set(addresses) != set(services) or origin['network'] != nets['origin']
            or origin['application'] != dict(networks=nets, services=services, addresses=addresses)
            or origin['server_ip'] != addresses['server']['origin']):
        raise ValueError('native application differs from the reviewed successor')
    selected = review['origin_peers']
    roles = origin['roles']
    if (set(roles) != set(RESPONSE_ROLES) or set(selected) != set(RESPONSE_ROLES)
            or len(set(selected.values())) != len(selected)
            or set(selected.values()) & {s['id'] for s in services.values()}):
        raise ValueError('distinct registered origin peers required')
    seen_endpoints = {e['endpoint'] for links in endpoints.values() for e in links.values()}
    seen_addresses = {origin['server_ip']}
    extra_networks = set(nets.values())
    for role in RESPONSE_ROLES:
        peer = roles[role]
        fields = {'id', 'address', 'endpoint', 'image', 'networks', 'started_at'}
        if role == 'writer':
            fields.add('release_sha256')
            if peer['release_sha256'] != release_sha256:
                raise ValueError('writer release differs')
        address = str(IPv4Address(peer['address']))
        attached = peer['networks']
        expected_count = {'edge': 3, 'writer': 2, 'business': 1, 'readback': 1}[role]
        extra = set(attached) - {origin['network']}
        if (set(peer) != fields or peer['id'] != selected[role] or not re.fullmatch(r'[a-f0-9]{64}', peer['id'])
                or not re.fullmatch(r'[a-f0-9]{64}', peer['endpoint']) or peer['endpoint'] in seen_endpoints
                or address != peer['address'] or address in seen_addresses
                or peer['image'] != (ENVOY if role == 'edge' else EVIDENCE).split('@')[1]
                or datetime.fromisoformat(peer['started_at']).tzinfo is None
                or not isinstance(attached, list) or attached != sorted(set(attached))
                or any(not re.fullmatch(r'[a-f0-9]{64}', n) for n in attached) or len(attached) != expected_count
                or origin['network'] not in attached or extra & extra_networks):
            raise ValueError('recorded native role differs from the measured origin')
        seen_endpoints.add(peer['endpoint'])
        seen_addresses.add(address)
        extra_networks.update(extra)
    verify_capture(guard, origin['server_ip'], [roles[role]['address'] for role in RESPONSE_ROLES])
