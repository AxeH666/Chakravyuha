"""Prepare an offline owner-signed account and archive catalogue for a customer site."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from zipfile import BadZipFile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import backup_store as files, customer_console, customer_site_package, runtime
from chakravyuh.adapters.registry import identifier
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import canonical, signed
from chakravyuh.operator_api import validate_incidents


def fingerprint(data):
    return sha256(data).hexdigest()


def prepare(directory, site, owner, release, audit_public, policy):
    directory = files.private(directory, directory=True)
    if (not isinstance(policy, dict) or set(policy) != {'archives', 'accounts'}
            or not isinstance(policy['archives'], dict) or len(policy['archives']) > 64):
        raise ValueError('invalid customer catalogue inputs')
    archives, consumed = {}, 0
    for archive, item in policy['archives'].items():
        if not identifier(archive) or not isinstance(item, dict) or set(item) != {'kind', 'label'}:
            raise ValueError('invalid customer archive selection')
        raw = customer_console.read_private(directory/(archive+'.json'), min(
            customer_console.MAX_ARCHIVE_BYTES, customer_console.MAX_TOTAL_ARCHIVE_BYTES - consumed))
        archives[archive] = dict(item, sha256=fingerprint(raw))
        consumed += len(raw)
    audit_pin = fingerprint(audit_public.public_bytes_raw())
    config = dict(schema='customer-console-v1', site_package_sha256=site['package_sha256'], archives=archives,
                  accounts=policy['accounts'], audit_key_sha256=audit_pin,
                  tls_sha256=fingerprint(customer_console.read_private(directory/'server.crt', 16384)))
    _, _, incidents, _, trust_pins = customer_console.resolve_catalogue(directory, site, owner.public_key(), config)
    validate_incidents(incidents)
    trust_pins.add(fingerprint(release.public_bytes_raw()))
    if audit_pin in trust_pins:
        raise ValueError('console requires a distinct audit key')
    envelope = signed(config, owner, domain=customer_console.DOMAIN)
    if len(canonical(envelope)) > 65536:
        raise ValueError('signed catalogue exceeds operating limit')
    return envelope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--site-package', type=Path, required=True)
    parser.add_argument('--site-source', required=True)
    parser.add_argument('--release-key', type=Path, required=True)
    parser.add_argument('--customer-owner-key', type=Path, required=True)
    parser.add_argument('--audit-public-key', type=Path, required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    read = customer_site_package.read_regular
    try:
        release = Ed25519PublicKey.from_public_bytes(read(args.release_key, 32))
        owner = Ed25519PrivateKey.from_private_bytes(read(args.customer_owner_key, 32, private=True))
        audit = Ed25519PublicKey.from_public_bytes(read(args.audit_public_key, 32))
        site = customer_site_package.verify(args.site_package, release, args.site_source)
        policy = _decode(read(args.policy, 65536, private=True))
        envelope = prepare(args.directory.absolute(), site, owner, release, audit, policy)
        files.write(args.output, envelope)
    except (ValueError, TypeError, KeyError, OSError, BadZipFile, InvalidSignature, runtime.RuntimeFailure):
        parser.exit(1, 'Catalogue preparation refused. Check the signed site, authority, archives and account grants.\n')
    print(json.dumps({'state':'SIGNED', 'catalogue_sha256':fingerprint(canonical(envelope))}, sort_keys=True))


if __name__ == '__main__':
    main()
