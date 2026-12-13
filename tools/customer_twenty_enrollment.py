"""Bind a verified install to one owner-selected, observe-only Twenty registration."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from zipfile import BadZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import customer_site_package
from chakravyuh.adapters import registry
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.router import RouterFailure
from tools import customer_distribution


DOMAIN = b'CHAKRAVYUH-TWENTY-SITE-ENROLLMENT-v1\0'
ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / 'docs/evidence/adapter-d1-twenty-baseline.json'
MAX_SELECTION = 8192


def verified_site(*, package, site_package, release_key, source, prefix, owner, site_sha256=None):
    release_bytes = customer_site_package.read_regular(release_key, 32)
    installed = customer_distribution.verify_installed(package, release_bytes, source, prefix)
    release = Ed25519PublicKey.from_public_bytes(release_bytes)
    site = customer_site_package.verify(site_package, release, source)
    if site_sha256 is not None and site['package_sha256'] != site_sha256:
        raise ValueError('site archive differs from the trusted handoff digest')
    manifest = site['manifest']
    owner_pin = sha256(owner.public_bytes_raw()).hexdigest()
    if manifest['source'] != installed['source'] or manifest['site']['trust_pins']['customer_owner'] != owner_pin:
        raise ValueError('installed source or customer owner differs from signed site')

    return installed, site, owner_pin


def _inspect_site(*, package, site_package, release_key, source, prefix, registry_path, system, owner, site_sha256=None, for_response=False):
    installed, site, owner_pin = verified_site(package=package, site_package=site_package, release_key=release_key,
        source=source, prefix=prefix, owner=owner, site_sha256=site_sha256)
    manifest = site['manifest']
    registry_path = registry_path.absolute()
    customer_distribution.private_directory(registry_path.parent)
    active = registry.read_current(registry_path, owner, system)
    value = active['value']
    if for_response and any(row['kind'] == 'workload' and
                            (row['id'] == 'provisioner' or row['binding'].get('service') == 'provisioner')
                            for row in value['components']):
        raise ValueError('bootstrap registration is observe-only')
    recipe = json.loads(RECIPE.read_bytes())['deployment']['compose_override']['services']
    inventory = workload_inventory(value, system, recipe)
    binding = selection_binding(installed, site, owner_pin, prefix, registry_path, system, digest(active))
    return binding, manifest['site']['trust_pins'], inventory, active


def selection_binding(installed, site, owner_pin, prefix, registry_path, system, registration_sha256):
    return {
        'schema': 'twenty-site-enrollment-v1',
        'mode': 'OBSERVE_ONLY',
        'site_id': site['manifest']['site']['site_id'],
        'site_package_sha256': site['package_sha256'],
        'distribution_sha256': installed['artifact_sha256'],
        'install_prefix': str(prefix.absolute()),
        'owner_sha256': owner_pin,
        'system_id': system,
        'registry_path': str(registry_path),
        'registration_sha256': registration_sha256,
    }


def workload_inventory(value, system, recipe):
    workloads = {row['id']: row['binding'] for row in value['components'] if row['kind'] == 'workload'}
    if value['scope']['deployment_id'] != system or any(
        workloads.get(role, {}).get('image_reference') != specification['image']
        or workloads[role].get('service') != role
        for role, specification in recipe.items()
    ):
        raise ValueError('current registration differs from the pinned Twenty workload profile')
    return {role: workloads[role]['image_reference'] for role in recipe}


def current_site_trust(**inputs):
    binding, pins, _, _ = _inspect_site(**inputs)
    return binding, pins


def current_site(**inputs):
    binding, pins = current_site_trust(**inputs)
    return binding, pins['native_verifier']


def current_binding(**inputs):
    return current_site(**inputs)[0]


def observe(selection, current, owner):
    if authentic(selection, owner, domain=DOMAIN) != current:
        raise ValueError('owner selection differs from the current installation or registration')
    return {
        'mode': 'OBSERVE_ONLY',
        'site_id': current['site_id'],
        'system_id': current['system_id'],
        'selection_sha256': digest(selection),
        'activation': 'WITHHELD',
        'protection': 'UNKNOWN',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('select', 'observe'):
        command = commands.add_parser(name)
        for path in ('package', 'site-package', 'release-key', 'prefix', 'registry', 'selection'):
            command.add_argument('--' + path, type=Path, required=True)
        command.add_argument('--expected-source', required=True)
        command.add_argument('--site-sha256', help='expected site digest from the trusted handoff')
        command.add_argument('--system', required=True)
        if name == 'observe':
            command.add_argument('--registration-output', type=Path, help='save the exact owner-signed registration privately')
        command.add_argument('--owner-key', type=Path, required=True,
                             help='private signing key for select, public verification key for observe')
    args = parser.parse_args()
    os.umask(0o077)
    selecting = args.command == 'select'
    try:
        output = getattr(args, 'registration_output', None)
        if output is not None and args.site_sha256 is None:
            raise ValueError('registration export requires an independently selected site digest')
        material = customer_site_package.read_regular(args.owner_key, 32, private=selecting)
        if selecting:
            signer = Ed25519PrivateKey.from_private_bytes(material)
            owner = signer.public_key()
        else:
            owner = Ed25519PublicKey.from_public_bytes(material)
        current, _, inventory, registration = _inspect_site(
            package=args.package, site_package=args.site_package, release_key=args.release_key,
            source=args.expected_source, prefix=args.prefix, registry_path=args.registry,
            system=args.system, owner=owner, site_sha256=args.site_sha256,
        )
        if selecting:
            selection = signed(current, signer, domain=DOMAIN)
            encoded = canonical(selection)
            if len(encoded) > MAX_SELECTION:
                raise ValueError('owner selection exceeds its size bound')
            customer_distribution.write(args.selection, encoded)
        else:
            selection = _decode(customer_site_package.read_regular(args.selection, MAX_SELECTION, private=True))
        result = observe(selection, current, owner)
        result['configured_workloads'] = inventory
        if output is not None:
            output = output.absolute()
            customer_distribution.private_directory(output.parent)
            with customer_distribution.installation_parent(output.parent) as handle:
                customer_distribution.publish_private(output.parent, handle, output.name, canonical(registration))
            result['registration_sha256'] = current['registration_sha256']
    except (OSError, ValueError, TypeError, KeyError, BadZipFile, RouterFailure, sqlite3.Error,
            subprocess.SubprocessError):
        parser.exit(1, 'Twenty enrollment refused. Check package, install, owner and registration bindings.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
