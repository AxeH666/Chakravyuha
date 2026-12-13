"""Read-only verification of signed native credential, sibling and business receipts."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import incident_report
from chakravyuh.adapters import application_ingress as ingress, credential_response as response
from chakravyuh.adapters.workload import check, distinct_keys
from chakravyuh.evidence import digest

BUSINESS_DOMAIN = b'CHAKRAVYUH-TWENTY-BUSINESS-CONTROL-v1\0'
BUSINESS_FIELDS = {'schema', 'grant_id', 'started_ns', 'finished_ns', 'workflows'}
WORKFLOW_FIELDS = {'created_ns', 'read_ns', 'updated_ns', 'readback_ns'}


class NativeRefusal(RuntimeError):
    pass


def checked_business(envelope, public, receipt):
    value = check(envelope, public, BUSINESS_DOMAIN, BUSINESS_FIELDS)
    if (value['schema'] != 'twenty-business-control-v1'
            or value['grant_id'] != receipt['grant_id']
            or type(value['started_ns']) is not int or type(value['finished_ns']) is not int
            or not value['started_ns'] <= receipt['completed_ns']
            or not value['finished_ns'] >= receipt['dispatch_ns']
            or not isinstance(value['workflows'], list) or len(value['workflows']) != 2):
        raise NativeRefusal('concurrent business activity unverified')
    overlapped = False
    for row in value['workflows']:
        if (set(row) != WORKFLOW_FIELDS
                or not all(type(row[k]) is int for k in WORKFLOW_FIELDS)
                or not value['started_ns'] <= row['created_ns'] <= row['read_ns']
                <= row['updated_ns'] <= row['readback_ns'] <= value['finished_ns']):
            raise NativeRefusal('native business workflow times unverified')
        overlapped |= receipt['dispatch_ns'] <= row['updated_ns'] <= row['readback_ns']
    if not overlapped:
        raise NativeRefusal('no verified write and readback during response')
    return value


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
    bound_activation = ticket['intent'].get('activation_sha256')
    if bound_activation is not None:
        if activation_sha256 is not None and bound_activation != activation_sha256:
            return False
        activation_sha256 = bound_activation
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
