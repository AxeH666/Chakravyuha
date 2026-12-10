"""Verify historical Twenty native credential effects using owner-pinned trust."""

import argparse
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import incident_report
from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.adapters import credential_response as response
from chakravyuh.adapters.workload import check, distinct_keys
from chakravyuh.evidence import digest
from tools.twenty_response_probe import NativeRefusal, checked_business


def verify(trial, trust, *, activation_sha256=None):
    if set(trust) != {'keys', 'checkpoint_sha256', 'ingress_tail'} or set(trust['keys']) != {
        'owner', 'witness', 'operator', 'broker', 'verifier', 'receipt', 'business',
    }:
        return False
    public = {name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(data))
              for name, data in trust['keys'].items()}
    distinct_keys(list(public.values()))
    if set(trial) != {
        'schema', 'grant', 'event', 'preflight', 'approval', 'ticket', 'intent', 'business',
        'receipt', 'proof', 'result', 'journal', 'checkpoint', 'ingress',
    } or trial['schema'] != 'twenty-native-credential-trial-v1':
        return False
    receipt = check(trial['receipt'], public['receipt'], response.RECEIPT_DOMAIN,
                    response.RECEIPT_FIELDS)
    ticket, grant, preflight = response.verify_ticket(
        trial['ticket'], public, trial['grant'], trial['grant']['value']['writer'],
        receipt['dispatch_ns'],
    )
    if any(ticket[name] != trial[name] for name in ('intent', 'grant', 'event',
                                                   'preflight', 'approval')):
        return False
    response.verify_receipt(trial['receipt'], public['receipt'], ticket['intent'], grant,
                            ticket['request_id'], preflight['expires_at'])
    proof = response.verify_proof(trial['proof'], public['verifier'], trial['receipt'], receipt)
    business = checked_business(trial['business'], public['business'], receipt)
    if business['finished_ns'] > proof['samples'][0]['recorded_ns']:
        return False
    if set(trial['ingress']) != {'entries', 'tail'} or trial['ingress']['tail'] != trust['ingress_tail']:
        return False
    observed = incident_report.verify_stream(
        trial['ingress']['entries'], public['witness'], ingress.DECISION_DOMAIN, trust['ingress_tail'])
    if observed.count(trial['event']) != 1 or any(
        not ingress.validate_decision(item['value']) or any(
            item['value']['decision'][field] != grant[field]
            for field in ('deployment', 'workspace', 'incident', 'revision', 'resource')
        ) for item in observed
    ):
        return False
    if trust['checkpoint_sha256'] != digest(trial['checkpoint']):
        return False
    checkpoint = check(trial['checkpoint'], public['broker'], response.CHECKPOINT_DOMAIN,
                       {'count', 'head', 'policy', 'recorded_ns'})
    if checkpoint['policy'] != response.POLICY_ID:
        return False
    entries = incident_report.verify_stream(trial['journal'], public['broker'], response.DOMAIN,
        {'count': checkpoint['count'], 'head': checkpoint['head']})
    requested = [entry['value'] for entry in entries
                 if entry['value']['request_id'] == ticket['request_id']]
    states = [entry['state'] for entry in requested]
    if states[:4] != ['requested', 'awaiting_approval', 'approved', 'executing']:
        return False
    if activation_sha256 is not None:
        claim = {'target': grant['credential'], 'grant_id': ticket['intent']['grant_id'],
                 'activation_sha256': activation_sha256}
        if (not response.matches(ingress.HEX, activation_sha256) or requested[3]['detail'] != claim
                or not requested[2]['recorded_ns'] <= requested[3]['recorded_ns'] <= receipt['dispatch_ns']):
            return False
    expected = {
        'effect': 'native_credential_revocation_verified', 'receipt_id': digest(trial['receipt']),
        'proof_id': digest(trial['proof']), 'scope': 'exact_key_and_verified_reads',
    }
    return (states[-1:] == ['verified'] and requested[-1]['detail'] == expected
            and requested[-1]['recorded_ns'] >= proof['samples'][-1]['recorded_ns']
            and all(entry['value']['policy'] == response.POLICY_ID for entry in entries)
            and trial['result'] == {
                'request_id': ticket['request_id'], 'state': 'verified', 'policy': response.POLICY_ID,
                'approval_authority': 'operator_signature',
                'observation': 'historical; use fresh reconciliation for current outcome',
                'result': expected,
            })


def load(path):
    with path.open('rb') as stream:
        raw = stream.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError('verification input size exceeded')
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trial', type=Path, required=True)
    parser.add_argument('--trust', type=Path, required=True)
    parser.add_argument('--treasury', type=Path, help='also verify the scoped Treasury evidence on this origin')
    parser.add_argument('--vault-state', type=Path, help='private Treasury Vault state with native audit and public certificates')
    parser.add_argument('--treasury-ciphertext', type=Path, help='private ciphertext file referenced by Twenty')
    args = parser.parse_args()
    if bool(args.treasury) != bool(args.vault_state) or bool(args.treasury) != bool(args.treasury_ciphertext):
        parser.error('--treasury, --vault-state and --treasury-ciphertext must be supplied together')
    try:
        trial, trust = load(args.trial), load(args.trust)
        verified = verify(trial, trust)
        if verified and args.treasury:
            from tools.twenty_guarded_treasury import verify_treasury
            verified = verify_treasury(load(args.treasury), trial, trust, args.vault_state, args.treasury_ciphertext)
    except (InvalidSignature, NativeRefusal, ValueError, TypeError, OSError, KeyError, IndexError):
        verified = False
    label = ' and scoped Treasury continuity' if args.treasury else ''
    print(f'VERIFIED — historical exact-key revocation{label}' if verified else 'REFUSED')
    return 0 if verified else 1


if __name__ == '__main__':
    raise SystemExit(main())
