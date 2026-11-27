"""Reconcile retained credential proofs with an owned, unpublished Twenty origin."""

import argparse
import json
from pathlib import Path

from chakravyuh.adapters import docker
from chakravyuh.evidence import digest
from chakravyuh.runtime import ROOT
from tools.application_profiles import private_json
from tools.twenty_ingress_lab import verify_origin
from tools.verify_twenty_response import verify


def reconcile(trials, trust_directory, enrollment, expected):
    # Authenticate the retained binding before using the Docker read interface.
    if sorted(row['case'] for row in trials) != ['lost', 'normal']:
        raise ValueError('both original trials are required')
    proofs = {}
    for row in trials:
        case = row['case']
        proof = row['signed_trial']
        trust = private_json(trust_directory / case / 'owner-trust.json')
        if not verify(proof, trust):
            raise ValueError('credential proof verification failed')
        grant = proof['grant']['value']
        if (grant['deployment'] != enrollment['deployment']['deployment_id']
                or grant['workspace'] != enrollment['workspace_id']
                or grant['origin_sha256'] != digest(expected)):
            raise ValueError('credential grant belongs to a different workspace or origin')
        proofs[case] = digest(proof)
    if len(set(proofs.values())) != len(proofs):
        raise ValueError('distinct historical trials required')
    return proofs


def inspect_origin(directory, trust_directory):
    enrollment = private_json(directory / 'enrollment.json')
    expected = private_json(directory / 'origin-private.json')
    index = ROOT / 'docs/evidence/twenty-credential-response-qualification.json'
    proofs = reconcile(json.loads(index.read_bytes())['native_trials'], trust_directory, enrollment, expected)
    expected_ids = {row['service']: row['id'] for row in expected['bindings']}
    origin = verify_origin(enrollment, expected['network'], expected_ids=expected_ids)
    if origin != expected:
        raise ValueError('native origin changed since owner enrollment')
    engine = docker.Engine()
    info = engine.inspect('network', origin['network'])
    network = docker.binding('network', info, enrollment['deployment'])
    if network['id'] != origin['network']:
        raise ValueError('registered network identity differs')
    ids = {item['id'] for item in origin['bindings']}
    if set(info['Containers']) != ids:
        raise ValueError('origin has unexpected or missing network peers')
    return {
        'origin_sha256': digest(origin),
        'verified_historical_trials': proofs,
        'running_services': sorted(item['service'] for item in origin['bindings']),
        'origin_networks_per_service': 1,
        'origin_published_ports': 0,
        'registered_network_peer_count': len(ids),
        'worker_and_server_share_network': True,
        'current_credential_effect': 'NOT TESTED',
        'combined_seven_layer_demonstration': 'NOT TESTED',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    parser.add_argument('owner_trust_directory', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_origin(args.fixture, args.owner_trust_directory), indent=2))


if __name__ == '__main__':
    main()
