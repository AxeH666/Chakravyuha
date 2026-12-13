"""Owner-side initial Docker registration of an explicitly selected Twenty installation."""
import argparse
from ipaddress import IPv4Address
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
from zipfile import BadZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import customer_site_package
from chakravyuh.adapters import docker, registry
from chakravyuh.adapters.twenty_origin import ATTACHMENTS as NETWORKS, EVIDENCE as PROVISIONER_IMAGE
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import authentic, digest
from chakravyuh.router import RouterFailure
from tools import customer_distribution as distribution, customer_twenty_enrollment as enrollment


MOUNTS = {'server': ('server-local-data', '/app/packages/twenty-server/.local-storage'),
          'worker': ('server-local-data', '/app/packages/twenty-server/.local-storage'),
          'db': ('db-data', '/var/lib/postgresql/data'), 'redis': ('redis-data', '/data')}
NETWORK_NAMES = {'origin', 'server-data', 'worker-data'}
VOLUME_NAMES = {'db-data', 'redis-data', 'server-local-data'}
RESPONSE_ROLES = {'edge', 'writer', 'readback', 'business'}


def exact_map(value, names, validator):
    return (isinstance(value, dict) and value.keys() == names and all(validator(v) for v in value.values())
            and len(set(value.values())) == len(value))


def confined_provisioner(bound):
    return (bound['image_reference'] == PROVISIONER_IMAGE and bound['service'] == 'provisioner'
            and bound['user'] == '65534:65534' and bound['read_only'] is True
            and bound['cap_drop'] == ['ALL'] and bound['security_opt'] == ['no-new-privileges:true']
            and not bound['privileged'] and not bound['cap_add'] and not bound['mounts']
            and bound['restart']['Name'] == 'no')


def native_registration(engine, inventory, system, *, successor=False):
    fields = {'owner', 'project', 'adapter_id', 'system_id', 'workloads', 'networks', 'volumes', 'origin_peers'}
    if not isinstance(inventory, dict) or inventory.keys() != fields:
        raise ValueError('exact owner inventory required')
    work, nets, vols, peers = (inventory[k] for k in ('workloads', 'networks', 'volumes', 'origin_peers'))
    attachments = NETWORKS
    if isinstance(work, dict) and 'provisioner' in work:
        if peers or successor:
            raise ValueError('bootstrap provisioner cannot coexist with response peers')
        attachments = NETWORKS | {'provisioner': ('origin',)}
    if successor and (not isinstance(peers, dict) or peers.keys() != RESPONSE_ROLES):
        raise ValueError('guarded successor requires its four selected response peers')
    def full_id(value):
        return registry.identifier(value, 64)
    if (not registry.identifier(system) or inventory['system_id'] != system
            or not registry.identifier(inventory['adapter_id']) or not registry.name(inventory['owner'])
            or not registry.name(inventory['project']) or not exact_map(work, attachments.keys(), full_id)
            or not exact_map(nets, NETWORK_NAMES, full_id) or not exact_map(vols, VOLUME_NAMES, registry.name)
            or not isinstance(peers, dict) or (peers and not exact_map(peers, RESPONSE_ROLES, full_id))
            or set(peers.values()) & set(work.values())):
        raise ValueError('owner inventory differs from the supported profile')
    scope = dict(owner=inventory['owner'], project=inventory['project'], deployment_id=system)
    if engine.project_resources(scope, 'network') != set(nets.values()) or engine.project_resources(scope, 'storage') != set(vols.values()):
        raise ValueError('selected networks or volumes differ from the owned project')
    recipe = json.loads(enrollment.RECIPE.read_bytes())['deployment']['compose_override']['services']
    components, relationships = [], []
    def edge(role, relation, target):
        relationships.append(dict(subject=role, relation=relation, object=target, provenance='configured'))
    if successor and engine.instances(scope, 'provisioner'):
        raise ValueError('bootstrap provisioner is still present')
    for role in attachments:
        if engine.instances(scope, role) != [work[role]]:
            raise ValueError('workload differs from selected native instance')
        for name in attachments[role]:
            edge(role, 'attached_to', name)
        if role in MOUNTS:
            edge(role, 'attached_to', MOUNTS[role][0])
        else:
            edge(role, 'depends_on', 'server')
    for role in ('server', 'worker'):
        for dependency in ('db', 'redis'):
            edge(role, 'depends_on', dependency)
    edge('worker', 'depends_on', 'server')
    for kind, mapping in [('workload', work), ('network', nets), ('storage', vols)]:
        for alias in sorted(mapping):
            components.append(dict(id=alias, kind=kind, native_id=mapping[alias]))
    value = docker.prepare_registration(engine=engine, system_id=system, adapter_id=inventory['adapter_id'],
        revision=2 if successor else 1, scope=scope, components=components, relationships=relationships)
    enrollment.workload_inventory(value, system, recipe)
    for row in value['components']:
        kind, role, native_id, bound = row['kind'], row['id'], row['native_id'], row['binding']
        info = engine.inspect(kind, native_id)
        if docker.binding(kind, info, scope) != bound:
            raise ValueError('native binding changed during observation')
        if kind == 'workload':
            expected_mounts = []
            if role == 'provisioner':
                if not confined_provisioner(bound):
                    raise ValueError('bootstrap provisioner profile differs')
            else:
                volume, destination = MOUNTS[role]
                expected_mounts = [['volume', vols[volume], destination, True]]
            if (info['State']['Running'] is not True or any(info['NetworkSettings']['Ports'].values())
                    or bound['cap_add'] or bound['restart'].get('Name') != 'no'
                    or bound['privileged'] or bound['networks'] != sorted(nets[n] for n in attachments[role])
                    or bound['mounts'] != expected_mounts):
                raise ValueError('workload state, mounts, ports or network attachments differ')
        elif kind == 'network':
            members = {work[r] for r in attachments if role in attachments[r]}
            if role == 'origin':
                members.update(peers.values())
            if (info['Labels'].get('com.docker.compose.network') != role or set(info['Containers']) != members
                    or bound['driver'] != 'bridge' or bound['internal'] is not True or bound['ipv6']):
                raise ValueError('network identity or membership differs')
        elif (info['Labels'].get('com.docker.compose.volume') != role or bound['driver'] != 'local'
              or bound['scope'] != 'local' or info['Options'] not in (None, {})):
            raise ValueError('volume identity differs')
    return value


def native_addresses(engine, value):
    names = {r['native_id']: r['id'] for r in value['components'] if r['kind'] == 'network'}
    result = {}
    for row in value['components']:
        if row['kind'] != 'workload':
            continue
        info = engine.inspect('workload', row['native_id'])
        if docker.binding('workload', info, value['scope']) != row['binding'] or not info['State']['Running']:
            raise ValueError('native workload changed during address observation')
        endpoints = {}
        for net in info['NetworkSettings']['Networks'].values():
            if not registry.identifier(net['EndpointID'], 64):
                raise ValueError('native endpoint identity required')
            endpoints[names[net['NetworkID']]] = {'endpoint': net['EndpointID'], 'address': str(IPv4Address(net['IPAddress']))}
        result[row['id']] = endpoints
    return result


def verify_successor(previous, current):
    before = {row['id']: row['binding'] for row in previous}
    after = {row['id']: row['binding'] for row in current}
    if set(before) != set(after) | {'provisioner'} or 'provisioner' in after:
        raise RuntimeError('runtime component set differs')
    for role, binding in after.items():
        expected = before[role].copy()
        if role == 'server':
            if expected['id'] == binding['id']:
                raise RuntimeError('bootstrap server still active')
            expected.update(id=binding['id'], started_at=binding['started_at'])
        if expected != binding:
            raise RuntimeError('registered workload, network or storage binding changed')


def check_transition(previous, current, initial_addresses, current_addresses):
    if (previous['revision'] != 1 or current['revision'] != 2
            or any(previous[k] != current[k] for k in ('engine', 'adapter_id', 'system_id', 'scope'))):
        raise ValueError('successor owner scope, engine or adapter differs')
    old_rows = {row['id']: row for row in previous['components']}
    new_rows = {row['id']: row for row in current['components']}
    helper = old_rows.get('provisioner')
    if (not helper or helper['kind'] != 'workload' or not confined_provisioner(helper['binding'])
            or helper['binding']['networks'] != [old_rows['origin']['native_id']]
            or any(row['native_id'] != row['binding']['id'] for row in old_rows.values())
            or any(role not in old_rows or old_rows[role]['kind'] != row['kind'] for role, row in new_rows.items())):
        raise ValueError('signed bootstrap component identities differ')
    verify_successor(previous['components'], current['components'])
    unchanged = [edge for edge in previous['relationships'] if 'provisioner' not in (edge['subject'], edge['object'])]
    bootstrap_only = [edge for edge in previous['relationships'] if edge not in unchanged]
    expected = [dict(subject='provisioner', relation='attached_to', object='origin', provenance='configured'),
                dict(subject='provisioner', relation='depends_on', object='server', provenance='configured')]
    if (sorted(map(digest, bootstrap_only)) != sorted(map(digest, expected))
            or sorted(map(digest, unchanged)) != sorted(map(digest, current['relationships']))
            or any(initial_addresses[r] != current_addresses[r] for r in ('worker', 'db', 'redis'))):
        raise ValueError('inherited relationship or native endpoint differs')



def check_registry(path, owner):
    distribution.private_directory(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('private owner registry required')
    if info.st_size > 32 * 1024 * 1024:
        raise ValueError('registry capacity')
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        registry.verify_database(db, owner)


def inspect_current(args, engine, installed, site, owner_pin, owner):
    if (not args.selection or not args.native_review or not args.native_review_sha256
            or any(x is not None for x in (args.inventory, args.bootstrap_review, args.bootstrap_review_sha256,
                                          args.retired_selection))):
        raise ValueError('inspection requires the signed selection and the trusted publication review')
    path = args.registry.absolute()
    selected = _decode(customer_site_package.read_regular(args.selection, enrollment.MAX_SELECTION, private=True))
    review = _decode(customer_site_package.read_regular(args.native_review, 65536, private=True))
    if digest(review) != args.native_review_sha256:
        raise ValueError('native review differs from the retained digest')
    active = registry.read_current(path, owner, args.system)
    value = active['value']
    if value['revision'] not in (1, 2):
        raise ValueError('inspection supports the installed registration revisions 1 and 2')
    successor = value['revision'] == 2
    schema = 'customer-twenty-successor-review-v1' if successor else 'customer-twenty-initial-registration-review-v1'
    current = enrollment.selection_binding(installed, site, owner_pin, args.prefix.absolute(), path, args.system, digest(active))
    observation = enrollment.observe(selected, current, owner)
    expected = {
        'schema': schema, 'registration': value,
        'source': installed['source'], 'distribution_sha256': installed['artifact_sha256'],
        'site_sha256': site['package_sha256'], 'site_id': current['site_id'], 'owner_sha256': owner_pin,
        'prefix': current['install_prefix'], 'registry': current['registry_path'],
    }
    endpoints = successor or any(row['kind'] == 'workload' and row['id'] == 'provisioner' for row in value['components'])
    links = {'bootstrap_review_sha256', 'retired_registration_sha256', 'retired_selection_sha256'} if successor else set()
    fields = set(expected) | {'origin_peers'} | links
    if endpoints:
        fields.add('native_endpoints')
    if (set(review) != fields or any(review[k] != item for k, item in expected.items())
            or digest(review['registration']) != digest(value) or any(not registry.identifier(review[k], 64) for k in links)):
        raise ValueError('review differs from the selected installed registration')
    inventory = dict(owner=value['scope']['owner'], project=value['scope']['project'], adapter_id=value['adapter_id'],
                     system_id=args.system, origin_peers=review['origin_peers'])
    for collection, kind in (('workloads', 'workload'), ('networks', 'network'), ('volumes', 'storage')):
        inventory[collection] = {row['id']: row['native_id'] for row in value['components'] if row['kind'] == kind}
    if native_registration(engine, inventory, args.system, successor=successor) != value:
        raise ValueError('native registry bindings changed')
    if endpoints and native_addresses(engine, value) != review['native_endpoints']:
        raise ValueError('native endpoints changed')
    if registry.read_current(path, owner, args.system) != active:
        raise ValueError('registry selection changed during observation')
    return dict(observation, native_inventory='MATCHED', revision=value['revision'],
                registration_sha256=digest(active), native_endpoints_checked=endpoints)


def run(args, engine):
    retiring = args.operation in ('retire', 'retire-preview')
    publish = args.operation in ('register', 'retire')
    if publish != (args.reviewed_sha256 is not None):
        raise ValueError('publication or retirement requires its reviewed digest')
    material = customer_site_package.read_regular(args.owner_key, 32, private=publish)
    signer = Ed25519PrivateKey.from_private_bytes(material) if publish else None
    owner = signer.public_key() if publish else Ed25519PublicKey.from_public_bytes(material)
    prefix = args.prefix.absolute()
    directory = prefix/'.local'
    distribution.private_directory(directory)
    installed, site, owner_pin = enrollment.verified_site(package=args.package, site_package=directory/'site.zip',
        release_key=args.trusted_key, source=args.expected_source, prefix=prefix, owner=owner, site_sha256=args.site_sha256)
    path = args.registry.absolute()
    check_registry(path, owner)
    if args.operation == 'inspect-current':
        return inspect_current(args, engine, installed, site, owner_pin, owner)
    if any(getattr(args, name, None) is not None for name in ('native_review', 'native_review_sha256')):
        raise ValueError('native review is only for read-only inspection')
    if retiring:
        from tools.customer_twenty_retirement import retire_selected
        if not args.selection or any(x is not None for x in (
                args.inventory, args.retired_selection, args.bootstrap_review, args.bootstrap_review_sha256)):
            raise ValueError('retirement requires only the signed current selection')
        return retire_selected(args, installed, site, owner_pin, owner, signer)
    if not args.inventory or getattr(args, 'selection', None) is not None:
        raise ValueError('registration requires an owner inventory')
    inventory = _decode(customer_site_package.read_regular(args.inventory, 16384, private=True))
    handoff = (args.retired_selection, args.bootstrap_review, args.bootstrap_review_sha256)
    transitioning = any(item is not None for item in handoff)
    if transitioning and not all(handoff):
        raise ValueError('successor requires the retired selection, bootstrap review and its trusted digest')
    value = native_registration(engine, inventory, args.system, successor=transitioning)
    review = dict(schema='customer-twenty-initial-registration-review-v1', source=installed['source'],
                  distribution_sha256=installed['artifact_sha256'], site_sha256=site['package_sha256'],
                  site_id=site['manifest']['site']['site_id'], owner_sha256=owner_pin, prefix=str(prefix),
                  registry=str(path), origin_peers=inventory['origin_peers'], registration=value)
    retired_pin = None
    if transitioning or 'provisioner' in inventory['workloads']:
        review['native_endpoints'] = native_addresses(engine, value)
    if transitioning:
        initial = _decode(customer_site_package.read_regular(args.bootstrap_review, 65536, private=True))
        if digest(initial) != args.bootstrap_review_sha256:
            raise ValueError('bootstrap review differs from the retained digest')
        selection = _decode(customer_site_package.read_regular(args.retired_selection, enrollment.MAX_SELECTION, private=True))
        selected = authentic(selection, owner, domain=enrollment.DOMAIN)
        retired_pin = selected['registration_sha256']
        expected = enrollment.selection_binding(installed, site, owner_pin, prefix, path, args.system, retired_pin)
        if selected != expected:
            raise ValueError('bootstrap selection differs from the selected installation')
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN')
            registry.verify_database(db, owner)
            previous = registry.retired_predecessor(db, owner, args.system, retired_pin)
        if (initial['schema'] != 'customer-twenty-initial-registration-review-v1'
                or initial['registration'] != previous or initial['origin_peers'] != {}
                or any(initial[k] != review[k] for k in
                       ('source','distribution_sha256','site_sha256','site_id','owner_sha256','prefix','registry'))):
            raise ValueError('bootstrap review differs from the signed registration or installed site')
        check_transition(previous, value, initial['native_endpoints'], review['native_endpoints'])
        review.update(schema='customer-twenty-successor-review-v1', retired_registration_sha256=retired_pin,
                      bootstrap_review_sha256=args.bootstrap_review_sha256, retired_selection_sha256=digest(selection))
    pin = digest(review)
    result = dict(reviewed_sha256=pin, activation='WITHHELD', protection='UNKNOWN')
    if not publish:
        return dict(result, review=review)
    if pin != args.reviewed_sha256:
        raise ValueError('current installation or native inventory differs from reviewed digest')
    control = registry.Registry(path, owner, strict_schema=True)
    result['registration_sha256'] = control.enroll(registry.signed(value, signer), retired_pin=retired_pin)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    distribution.registration_arguments(parser)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = run(args, None if args.operation in ('retire-preview', 'retire') else docker.Engine())
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, RouterFailure, sqlite3.Error, BadZipFile, subprocess.SubprocessError):
        parser.exit(1, 'Owner registration refused. Check the release, signed site, native inventory and reviewed digest.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
