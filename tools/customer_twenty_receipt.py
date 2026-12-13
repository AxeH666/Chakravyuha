"""Replay one historical Twenty response from an independently selected evidence snapshot."""

import argparse
import json
from pathlib import Path
from zipfile import BadZipFile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import customer_site_package
from chakravyuh.adapters import credential_evidence, registry
from chakravyuh.adapters.workload import distinct_keys
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import authentic, canonical, digest
from chakravyuh.response_broker import BrokerDenied
from chakravyuh.router import RouterFailure
from tools import customer_distribution as distribution
from tools import customer_twenty_enrollment as enrollment
from tools import customer_twenty_response as site_response


def verify_retirement(raw, pin, owner, selection, selected, registration):
    from tools import customer_twenty_retirement as retirement

    if distribution.fingerprint(raw) != pin:
        raise ValueError('retirement differs from the independently retained digest')
    receipt = authentic(_decode(raw), owner, domain=retirement.DOMAIN)
    review = retirement.retirement_review(selection, selected, registration)
    if canonical(receipt) != canonical(retirement.retirement_value(review)):
        raise ValueError('retirement differs from the selected response registration')
    return {'scope': 'HISTORICAL_REGISTRY_RETIREMENT', 'receipt_sha256': pin,
            'revision': review['revision'], 'registered_native_claims': review['registered_claims'],
            'active_native_claims_at_retirement': receipt['active_native_claims']}


def replay(evidence, evidence_key, evidence_source, snapshot_sha256, site, system, workspace, *, retirement_sha256=None):
    directory = evidence.absolute()
    distribution.private_directory(directory)
    raw = distribution.read_regular(directory/'verification-snapshot.json', distribution.MAX_BUNDLE, private=True)
    if distribution.fingerprint(raw) != snapshot_sha256:
        raise ValueError('snapshot differs from the independently retained digest')
    return replay_snapshot(directory, raw, evidence_key, evidence_source, site, system, workspace, retirement_sha256)


def replay_snapshot(directory, raw, evidence_key, evidence_source, site, system, workspace, retirement_sha256):

    def document(name):
        return _decode(distribution.read_regular(directory/name, distribution.MAX_INPUT, private=True))

    snapshot = _decode(raw)
    trust = snapshot['trust']
    keys = {name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
            for name, value in trust['keys'].items()}
    release = distribution.read_regular(evidence_key, 32)
    release_key = Ed25519PublicKey.from_public_bytes(release)
    distinct_keys([release_key, *keys.values()])
    manifest, files, archive_sha = distribution.verify_payload(directory/'console.zip', release, evidence_source)
    if (distribution.WRITER_INPUTS[1] not in files
            or document('install-receipt.json') != distribution.install_receipt(manifest, archive_sha)):
        raise ValueError('installed writer receipt differs')
    original_site = customer_site_package.verify(directory/'site.zip', release_key, evidence_source)
    site_manifest = original_site['manifest']
    pins = site_manifest['site']['trust_pins']
    if (site_manifest['source'] != manifest['source'] or site_manifest['site']['site_id'] != site
            or pins['customer_owner'] != site_response.key_pin(keys['owner'])
            or any(site_response.key_pin(keys[role]) in pins.values() for role in ('witness', 'operator'))
            or snapshot['owner'] != trust['keys']['owner']):
        raise ValueError('site or owner differs')

    selection = document('selection.json')
    selected = authentic(selection, keys['owner'], domain=enrollment.DOMAIN)
    registered = registry.verified(snapshot['registration'], keys['owner'])
    registration_sha = digest(snapshot['registration'])
    fixture = snapshot['fixture']
    if (registered['system_id'] != system or registered['revision'] != 2
            or registered['scope'] != {k: fixture[k] for k in ('owner', 'project', 'deployment_id')}):
        raise ValueError('registration differs')
    recipe = _decode(files['docs/evidence/adapter-d1-twenty-baseline.json'])
    enrollment.workload_inventory(registered, system, recipe['deployment']['compose_override']['services'])
    expected = {'schema': 'twenty-site-enrollment-v1', 'mode': 'OBSERVE_ONLY', 'site_id': site,
                'site_package_sha256': original_site['package_sha256'], 'distribution_sha256': archive_sha,
                'owner_sha256': pins['customer_owner'], 'system_id': system, 'registration_sha256': registration_sha}
    # Paths identify the former install. Never resolve or open a path from a receipt.
    if (set(selected) != set(expected) | {'registry_path', 'install_prefix'}
            or any(selected[k] != v for k, v in expected.items())
            or not all(Path(selected[k]).is_absolute() for k in ('registry_path', 'install_prefix'))):
        raise ValueError('selection differs')

    origin = snapshot['origin']
    trial_raw = snapshot['trial'].encode('utf-8')
    trial = _decode(trial_raw)
    if (snapshot['pins'] != {'runtime_origin_sha256': digest(origin),
                             'runtime_registration_sha256': registration_sha,
                             'trial_sha256': distribution.fingerprint(trial_raw)}
            or origin['roles']['writer']['release_sha256'] != archive_sha
            or snapshot['workspace'] != workspace or trial['grant']['value']['workspace'] != workspace):
        raise ValueError('native writer, trial or workspace differs')
    activation = document('activation.json')
    activation_sha = digest(activation)
    if (authentic(activation, keys['owner'], domain=site_response.ACTIVATION_DOMAIN)
            != site_response.activation_value(selection, selected, pins['native_verifier'], trial['grant'], origin, keys)
            or trial['intent'].get('activation_sha256') != activation_sha
            or trial['approval'] != document('approval.json')
            or not credential_evidence.verify(trial, trust, activation_sha256=activation_sha)):
        raise ValueError('signed activation, approval or evidence differs')
    samples = trial['proof']['value']['samples']
    result = {'scope': 'HISTORICAL_VERIFIED_NATIVE_EFFECT', 'effect': trial['result']['result']['effect'],
            'source': evidence_source, 'snapshot_sha256': distribution.fingerprint(raw), 'site': site, 'system': system,
            'workspace': workspace, 'request_id': trial['result']['request_id'],
            'target_http_statuses': [row['target_status'] for row in samples],
            'target_protected_bytes': [row['target_record_bytes'] for row in samples],
            'successful_sibling_reads': sum(row['sibling_ok'] for row in samples),
            'completed_business_workflows': len(trial['business']['value']['workflows']),
            'current_protection': 'UNKNOWN'}
    if retirement_sha256 is not None:
        raw_receipt = distribution.read_regular(directory/'successor-retirement.json', distribution.MAX_INPUT, private=True)
        result['retirement'] = verify_retirement(raw_receipt, retirement_sha256, keys['owner'],
                                                 selection, selected, registered)
    return result


def assemble_snapshot(directory, trust_sha256, workspace):
    def document(name, *, maximum=distribution.MAX_INPUT):
        return _decode(distribution.read_regular(directory/name, maximum, private=True))

    trust_raw = distribution.read_regular(directory/'owner-trust.json', distribution.MAX_INPUT, private=True)
    if distribution.fingerprint(trust_raw) != trust_sha256:
        raise ValueError('owner trust differs from the independently retained digest')
    trust = _decode(trust_raw)
    exported = document('broker-export.json', maximum=distribution.MAX_BUNDLE)
    export_fields = {'ticket', 'receipt', 'result', 'journal', 'checkpoint'}
    if set(exported) != export_fields | {'current_protection'} or exported['current_protection'] != 'UNKNOWN':
        raise ValueError('bounded historical broker export required')
    ticket = exported['ticket']['value']
    trial = {field: exported[field] for field in export_fields}
    trial.update({field: ticket[field] for field in ('grant', 'event', 'preflight', 'approval', 'intent')})
    trial.update(schema='twenty-native-credential-trial-v1', proof=document('proof.json'),
                 business=document('business.json'), ingress=document('ingress.json', maximum=distribution.MAX_BUNDLE))
    trial_raw = canonical(trial)
    origin, registration = document('origin.json'), document('registration.json')
    owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust['keys']['owner']))
    scope = registry.verified(registration, owner)['scope']
    snapshot = canonical(dict(trial=trial_raw.decode('ascii'), trust=trust, origin=origin, registration=registration,
                              owner=trust['keys']['owner'], workspace=workspace, fixture=scope,
                              pins=dict(trial_sha256=distribution.fingerprint(trial_raw),
                                        runtime_origin_sha256=digest(origin), runtime_registration_sha256=digest(registration))))
    if len(snapshot) > distribution.MAX_BUNDLE:
        raise ValueError('verification snapshot exceeds size limit')
    return snapshot


def prepare_snapshot(evidence, evidence_key, evidence_source, trust_sha256, site, system, workspace, *, retirement_sha256=None):
    directory = evidence.absolute()
    distribution.private_directory(directory)
    with distribution.installation_parent(directory) as handle:
        anchored = Path('/proc/self/fd')/str(handle)
        snapshot = assemble_snapshot(anchored, trust_sha256, workspace)
        result = replay_snapshot(anchored, snapshot, evidence_key, evidence_source, site, system, workspace, retirement_sha256)
        distribution.publish_private(directory, handle, 'verification-snapshot.json', snapshot)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('evidence', 'evidence-key'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('evidence-source', 'site', 'system', 'workspace'):
        parser.add_argument('--' + name, required=True)
    pin = parser.add_mutually_exclusive_group(required=True)
    pin.add_argument('--snapshot-sha256')
    pin.add_argument('--trust-sha256')
    parser.add_argument('--retirement-sha256', help='independently retained digest of successor-retirement.json')
    args = parser.parse_args()
    try:
        options = vars(args)
        snapshot_pin = options.pop('snapshot_sha256')
        if snapshot_pin is None:
            result = prepare_snapshot(**options)
        else:
            options.pop('trust_sha256')
            result = replay(**options, snapshot_sha256=snapshot_pin)
    except (InvalidSignature, credential_evidence.NativeRefusal, BrokerDenied, RouterFailure, ValueError,
            TypeError, AttributeError, OSError, KeyError, IndexError, RecursionError, BadZipFile):
        parser.exit(1, 'Historical Twenty receipt refused.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
