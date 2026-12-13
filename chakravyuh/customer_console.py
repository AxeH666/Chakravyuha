"""Serve owner-enrolled software and agent archives in one local console."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
from tempfile import TemporaryDirectory
from threading import Event
from zipfile import BadZipFile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import agent_report, backup_store as files, customer_site_package, runtime
from chakravyuh.adapters.registry import identifier
from chakravyuh.adapters.report import AdapterArchive
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import authentic, digest
from chakravyuh.inventory import Inventory, historical
from chakravyuh.operator_api import Account, Incident, OperatorAPI, operator_tls, validate_incidents


DOMAIN = b'CHAKRAVYUH-CUSTOMER-CONSOLE-v1\0'
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_ARCHIVE_BYTES = 32 * 1024 * 1024


def read_private(path, limit):
    return customer_site_package.read_regular(files.private(path), limit, private=True)


def resolve_catalogue(directory, site, owner, config):
    """Validate the bounded owner-selected inventory and account grants."""
    package_pin = site['package_sha256']
    manifest = site['manifest']
    owner_pin = sha256(owner.public_bytes_raw()).hexdigest()
    if owner_pin != manifest['site']['trust_pins']['customer_owner']:
        raise ValueError('console owner differs from site binding')
    if (set(config) != {'schema', 'site_package_sha256', 'tls_sha256', 'audit_key_sha256', 'archives', 'accounts'}
            or config['schema'] != 'customer-console-v1' or config['site_package_sha256'] != package_pin
            or not isinstance(config['archives'], dict) or len(config['archives']) > 64
            or not isinstance(config['accounts'], list) or not 1 <= len(config['accounts']) <= 64):
        raise ValueError('invalid customer console configuration')

    trust_pins = set(manifest['site']['trust_pins'].values())
    sources, systems, incidents, consumed = {}, [], [], 0
    for archive_id, entry in config['archives'].items():
        if (not identifier(archive_id) or not isinstance(entry, dict) or set(entry) != {'kind', 'label', 'sha256'}
                or not isinstance(entry['label'], str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}', entry['label'])
                or not identifier(entry['sha256'], 64) or entry['kind'] not in {'docker', 'agent'}):
            raise ValueError('invalid customer archive binding')
        raw = read_private(directory / (archive_id + '.json'),
                           min(MAX_ARCHIVE_BYTES, MAX_TOTAL_ARCHIVE_BYTES - consumed))
        consumed += len(raw)
        if sha256(raw).hexdigest() != entry['sha256']:
            raise ValueError('customer archive differs from owner pin')
        document = _decode(raw)
        if entry['kind'] == 'docker':
            if not isinstance(document, dict) or set(document) != {'public_trust', 'pinned_tails', 'report'}:
                raise ValueError('invalid software archive envelope')
            report = AdapterArchive(entry['label'], document, digest(document['public_trust']),
                                    digest(document['pinned_tails']))
            incident_id = report.id
            verification_keys = (*report.keys.values(), report.report_public,
                                 *(source.key for source in report.sources.values()))
        else:
            if not isinstance(document, dict) or set(document) != {'public_trust', 'report'}:
                raise ValueError('invalid agent archive envelope')
            trust = document['public_trust']
            verifier = agent_report.verifier_from_config(trust)
            report = agent_report.AgentArchive(verifier, document['report'], trust['tails'])
            report.system_label = entry['label']
            incident_id = verifier.id
            verification_keys = (*verifier.keys.values(), *(source.key for source in verifier.sources.values()))
        trust_pins.update(sha256(key.public_bytes_raw()).hexdigest() for key in verification_keys)
        system = historical(report, kind=entry['kind'])
        sources[archive_id] = (incident_id, system.identity)
        systems.append(system)
        incidents.append(Incident(incident_id, report, view=report.view))

    accounts = []
    names, fingerprints = set(), set()
    for account in config['accounts']:
        if (not isinstance(account, dict) or set(account) != {'name', 'token_sha256', 'expires_ns', 'archives'}
                or not isinstance(account['name'], str) or not re.fullmatch('[a-zA-Z0-9_.-]{1,64}', account['name'])
                or account['name'] in names or not identifier(account['token_sha256'], 64)
                or account['token_sha256'] in fingerprints
                or type(account['expires_ns']) is not int or account['expires_ns'] <= 0
                or not isinstance(account['archives'], list)
                or any(not identifier(key) or key not in sources for key in account['archives'])
                or len(account['archives']) != len(set(account['archives']))):
            raise ValueError('invalid console account scope')
        names.add(account['name'])
        fingerprints.add(account['token_sha256'])
        allowed = [sources[key] for key in account['archives']]
        accounts.append(Account(account['name'], account['token_sha256'], 'viewer',
            frozenset(incident for incident, _ in allowed), account['expires_ns'],
            system_grants=frozenset(identity for _, identity in allowed)))
    return config, Inventory(systems), incidents, accounts, trust_pins


def load_console(directory, site, owner, catalogue_pin):
    body = read_private(directory / 'console.json', 65536)
    if sha256(body).hexdigest() != catalogue_pin:
        raise ValueError('catalogue differs from the customer-selected digest')
    config = authentic(_decode(body), owner, domain=DOMAIN)
    return resolve_catalogue(directory, site, owner, config)


def serve(directory, site, owner, release, catalogue_pin, *, check_inputs=False, browser=False):
    directory = files.private(Path(directory).absolute(), directory=True)
    config, inventory, incidents, accounts, trust_pins = load_console(directory, site, owner, catalogue_pin)
    trust_pins.add(sha256(release.public_bytes_raw()).hexdigest())
    certificate = read_private(directory / 'server.crt', 16384)
    if sha256(certificate).hexdigest() != config['tls_sha256']:
        raise ValueError('console TLS certificate differs from owner pin')
    private_key = read_private(directory / 'server.key', 16384)
    audit_key = Ed25519PrivateKey.from_private_bytes(read_private(directory / 'audit.key', 32))
    audit_pin = sha256(audit_key.public_key().public_bytes_raw()).hexdigest()
    if audit_pin != config['audit_key_sha256'] or audit_pin in trust_pins:
        raise ValueError('console requires its own separately pinned audit key')
    # SSLContext reads filenames. Give it private snapshots of the checked bytes.
    with TemporaryDirectory(prefix='tls-', dir=directory) as tls:
        tls = Path(tls)
        files.write(tls / 'server.crt', certificate)
        files.write(tls / 'server.key', private_key)
        if check_inputs:
            operator_tls(tls / 'server.crt', tls / 'server.key')
            validate_incidents(incidents)
            return {'state': 'CHECKED', 'mode': 'HISTORICAL_REPLAY', 'site_sha256': site['package_sha256'],
                    'catalogue_sha256': catalogue_pin, 'archives': len(incidents), 'configured_accounts': len(accounts),
                    'current_protection': 'unknown'}
        api = OperatorAPI(directory, accounts=accounts, incidents=incidents, inventory=inventory,
                          audit_key=audit_key, certificate=tls / 'server.crt',
                          private_key=tls / 'server.key', port=site['manifest']['site']['operator_port'],
                          dashboard='historical' if browser else False)
    api.start()
    return api


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--site-package', type=Path, required=True)
    parser.add_argument('--release-key', type=Path, required=True)
    parser.add_argument('--site-source', required=True)
    parser.add_argument('--owner-key', type=Path, required=True)
    parser.add_argument('--catalogue-sha256', required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-inputs', action='store_true', help='check staged console inputs without starting the service')
    mode.add_argument('--browser', action='store_true', help='serve the installed read-only ChakraView alongside the API')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        release = Ed25519PublicKey.from_public_bytes(customer_site_package.read_regular(args.release_key, 32))
        owner = Ed25519PublicKey.from_public_bytes(customer_site_package.read_regular(args.owner_key, 32))
        site = customer_site_package.verify(args.site_package, release, args.site_source)
        api = serve(args.directory, site, owner, release, args.catalogue_sha256,
                    check_inputs=args.check_inputs, browser=args.browser)
    except (ValueError, OSError, TypeError, KeyError, BadZipFile, InvalidSignature, runtime.RuntimeFailure):
        parser.exit(1, 'Customer console could not start. Check the signed site, catalogue and private inputs.\n')
    if args.check_inputs:
        print(json.dumps(api, sort_keys=True))
        return
    stopped = Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stopped.set())
    print(json.dumps({'origin': api.origin, 'mode': 'HISTORICAL_REPLAY',
                      'current_protection': 'unknown'}), flush=True)
    try:
        stopped.wait()
    finally:
        api.close()


if __name__ == '__main__':
    main()
