"""Prepare private synthetic site inputs for the guarded Twenty qualification."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import customer_site_package
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.release_manifest import source_binding
from tools import customer_distribution as distribution
from tools import customer_twenty_enrollment as enrollment
from tools import customer_twenty_response as site_response
from tools.qualify_twenty_response import expected_refusal
from tools.verify_twenty_response import verify


def open_fixture_broker(lab, path, **broker_inputs):
    """Sign a local fixture selection and activation using separate test roles."""
    directory = lab.state / 'site'
    directory.mkdir(mode=0o700)
    release = Ed25519PrivateKey.generate()
    source = source_binding(enrollment.ROOT)['commit']
    pins = {role: site_response.key_pin(Ed25519PrivateKey.generate().public_key())
            for role in ('independent_vault', 'evidence_custody')}
    keys = broker_inputs['keys']
    pins.update(customer_owner=site_response.key_pin(keys['owner']),
                native_verifier=site_response.key_pin(keys['verifier']))
    installation = {
        'package': directory / 'console.zip', 'site_package': directory / 'site.zip',
        'release_key': directory / 'release.pub', 'source': source,
        'prefix': directory / 'installed', 'registry_path': lab.registry.path,
        'system': lab.registration['value']['system_id'],
    }
    with TemporaryDirectory(dir=directory) as temporary:
        release_key = Path(temporary) / 'release.key'
        distribution.write(release_key, release.private_bytes_raw())
        distribution.build(enrollment.ROOT, release_key, installation['package'])
    distribution.write(installation['release_key'], release.public_key().public_bytes_raw())
    site = {'site_id': uuid4().hex, 'operator_port': 8443, 'trust_pins': pins}
    customer_site_package.build(enrollment.ROOT, site, release, installation['site_package'])
    distribution.install(
        installation['package'], installation['release_key'], source, installation['prefix'],
        Path(os.environ['UV_CACHE_DIR']),
    )
    current, native_pin = enrollment.current_site(**installation, owner=keys['owner'])
    selection = signed(current, lab.owner, domain=enrollment.DOMAIN)
    value = site_response.activation_value(selection, current, native_pin, lab.grant, lab.origin, keys)
    activation = signed(value, lab.owner, domain=site_response.ACTIVATION_DOMAIN)
    selection_path = directory / 'selection.json'
    activation_path = directory / 'activation.json'
    distribution.write(selection_path, canonical(selection))
    options = dict(installation=installation, selection_path=selection_path, origin=lab.origin, **broker_inputs)
    missing = expected_refusal(lambda: site_response.open_site_broker(
        path, activation_path=activation_path, activation_sha256=digest(activation), **options,
    ))
    other = signed(value | {'workspace': str(uuid4())}, lab.owner, domain=site_response.ACTIVATION_DOMAIN)
    other_path = directory / 'other-workspace.json'
    distribution.write(other_path, canonical(other))
    wrong_workspace = expected_refusal(lambda: site_response.open_site_broker(
        path, activation_path=other_path, activation_sha256=digest(other), **options,
    ))
    if path.exists():
        raise RuntimeError('refused activation created a broker journal')
    distribution.write(activation_path, canonical(activation))
    broker = site_response.open_site_broker(
        path, activation_path=activation_path, activation_sha256=digest(activation), **options,
    )
    lab.attempt.update(site_response={
        'selection_sha256': digest(selection), 'activation_sha256': digest(activation),
        'release_key_sha256': site_response.key_pin(release.public_key()),
        'missing_activation_refused': missing, 'other_workspace_refused': wrong_workspace,
        'profile': 'SYNTHETIC_INSTALLED_SITE', 'product_acceptance': 'INCOMPLETE',
    })
    return broker


def verify_fixture_link(directory, case, source, snapshot):
    """Verify the site link after the independent native trial check and retirement."""
    if (case['profile'] != 'SYNTHETIC_INSTALLED_SITE' or case['product_acceptance'] != 'INCOMPLETE'
            or case['missing_activation_refused'] is not True or case['other_workspace_refused'] is not True):
        return False
    release_bytes = customer_site_package.read_regular(directory / 'release.pub', 32)
    release = Ed25519PublicKey.from_public_bytes(release_bytes)
    if site_response.key_pin(release) != case['release_key_sha256']:
        return False
    site = customer_site_package.verify(directory / 'site.zip', release, source)
    install = distribution.verify_installed(directory / 'console.zip', release_bytes, source, directory / 'installed')
    keys = {role: Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
            for role, key in snapshot['trust']['keys'].items()}
    selection = site_response.read_envelope(directory / 'selection.json')
    activation = site_response.read_envelope(directory / 'activation.json')
    current = authentic(selection, keys['owner'], domain=enrollment.DOMAIN)
    manifest = site['manifest']
    pins = manifest['site']['trust_pins']
    if (digest(selection) != case['selection_sha256'] or digest(activation) != case['activation_sha256']
            or install['source'] != manifest['source'] or current['mode'] != 'OBSERVE_ONLY'
            or current['site_id'] != manifest['site']['site_id']
            or current['site_package_sha256'] != site['package_sha256']
            or current['distribution_sha256'] != install['artifact_sha256']
            or current['install_prefix'] != str(directory / 'installed')
            or current['owner_sha256'] != pins['customer_owner']
            or pins['customer_owner'] != site_response.key_pin(keys['owner'])
            or current['registration_sha256'] != digest(snapshot['registration'])):
        return False
    trial = json.loads(snapshot['trial'])
    expected = site_response.activation_value(selection, current, pins['native_verifier'],
                                              trial['grant'], snapshot['origin'], keys)
    return (authentic(activation, keys['owner'], domain=site_response.ACTIVATION_DOMAIN) == expected
            and verify(trial, snapshot['trust'], activation_sha256=case['activation_sha256']))
