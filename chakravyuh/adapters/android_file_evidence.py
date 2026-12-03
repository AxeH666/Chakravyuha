"""Public-key-only joins of native file observations and external client bytes."""

import re
import time

from chakravyuh.adapters.android_file_policy import (
    REVOKE, RECOVER, RECEIPT, RECEIPT_FIELDS, STATE_FIELDS, verify_ticket,
)
from chakravyuh.adapters.workload import check
from chakravyuh.evidence import digest
from chakravyuh.response_broker import BrokerDenied, identifier

NATIVE = b'CHAKRAVYUH-ANDROID-FILE-NATIVE-OBSERVATION-v1\0'
NATIVE_FIELDS = {'scope_id', 'binding', 'policy_revision', 'tls_sha256', 'recorded_ns', 'phone', 'laptop', 'stale'}


def native_proof(*, ticket_envelope, writer_receipt, before, after, iphone, keys, scope,
                 binding_id, policy_revision, tls_sha256, revocation=None, observed_ns=None):
    """Join trusted observer exports and external bytes without granting authority."""
    written = check(writer_receipt, keys['writer'], RECEIPT, RECEIPT_FIELDS)
    ticket, grant = verify_ticket(ticket_envelope, keys, scope, written['completed_ns'])
    if (written['ticket_id'] != digest(ticket_envelope) or written['request_id'] != ticket['request_id']
            or written['scope_id'] != digest(scope) or written['before_revision'] != grant['expected_revision']
            or not isinstance(written['state'], dict) or set(written['state']) != STATE_FIELDS):
        raise BrokerDenied('file writer evidence differs')
    snapshots = [check(value, keys['verifier'], NATIVE, NATIVE_FIELDS) for value in (before, after)]
    first, last = snapshots
    allowed = (grant['action'] != REVOKE and last['phone']['issuer_epoch'] == grant['issuer_epoch']
               and last['recorded_ns'] < grant['access_until_ns'])
    expected_state = dict(scope_id=digest(scope), revision=grant['expected_revision']+1, allowed=grant['action'] != REVOKE,
                          phase='granted' if grant['action'] != REVOKE else 'revoked', last_request=ticket['request_id'],
                          issuer_epoch=grant['issuer_epoch'], access_until_ns=grant['access_until_ns'])
    if (written['state'] != expected_state or type(written['completed_ns']) is not int
            or not grant['starts_ns'] <= written['completed_ns'] < ticket['expires_ns']):
        raise BrokerDenied('file writer transition differs')
    for snapshot in snapshots:
        if (snapshot['scope_id'] != digest(scope) or snapshot['binding'] != binding_id
                or snapshot['policy_revision'] != policy_revision or snapshot['tls_sha256'] != tls_sha256
                or not identifier(snapshot['phone'].get('issuer_epoch'))
                or snapshot['phone'].get('authority_connected') is not True
                or snapshot['phone']['binding'] != binding_id or snapshot['phone']['policy_revision'] != policy_revision
                or snapshot['laptop'] != dict(status=200, response_bytes=4096, sha256=scope['file_sha256'])):
            raise BrokerDenied('native file target or independent laptop control differs')
    if (first['phone']['session'] != last['phone']['session']
            or first['phone']['grant_revision'] != grant['expected_revision']
            or last['phone']['grant_revision'] != written['state']['revision']
            or not first['recorded_ns'] <= written['completed_ns'] <= last['recorded_ns']):
        raise BrokerDenied('file change chronology or session differs')
    if (not isinstance(iphone, list) or len(iphone) != 3
            or [row.get('slot') for row in iphone] != [1, 2, 3]
            or len({row.get('path') for row in iphone}) != 3):
        raise BrokerDenied('three independent client observations required')
    for row in iphone:
        if (row.get('client') != 'iphone' or row.get('binding') != binding_id
                or row.get('policy_revision') != policy_revision or row.get('passed') is not True
                or row.get('expected') != ('allowed' if allowed else 'denied')
                or row.get('status') != (200 if allowed else 403)
                or row.get('response_bytes') != (4096 if allowed else 0)
                or row.get('sha256') != (scope['file_sha256'] if allowed else None)
                or not re.fullmatch('/probe/[a-f0-9]{32}', row.get('path', ''))):
            raise BrokerDenied('external file bytes or expected client outcome differs')
    counter = 'iphone_reads' if allowed else 'iphone_denials'
    native_path = 'last_iphone_read_path' if allowed else 'last_denied_path'
    if (last['phone'][counter] - first['phone'][counter] != 3
            or last['phone'][native_path] != iphone[-1]['path']
            or (not allowed and last['phone']['last_denied_client'] != 'iphone')):
        raise BrokerDenied('phone decision and external request do not match')
    retired = '0' * 64
    if grant['action'] == REVOKE:
        retired = ticket['preflight']['value']['last_request']
    elif grant['action'] == RECOVER:
        if revocation is None:
            raise BrokerDenied('recovery needs the verified revocation source')
        previous, previous_grant = verify_ticket(revocation, keys, scope, revocation['value']['grant']['value']['starts_ns'])
        if previous['request_id'] != grant['recovery_of'] or previous_grant['action'] != REVOKE:
            raise BrokerDenied('recovery revocation differs')
        retired = previous['preflight']['value']['last_request']
    stale = last['stale']
    if (not identifier(retired, 64) or not isinstance(stale, dict)
            or stale != dict(grant=retired, status=403, response_bytes=0, sha256=None,
                             origin='trusted-Windows-verifier-using-named-client-certificate')):
        raise BrokerDenied('retired file grant reuse not independently denied')
    return dict(request_id=ticket['request_id'], receipt_id=digest(writer_receipt), scope_id=digest(scope),
                revision=written['state']['revision'], issuer_epoch=last['phone']['issuer_epoch'], observed_ns=time.time_ns() if observed_ns is None else observed_ns,
                target_status=200 if allowed else 403, target_bytes=4096 if allowed else 0,
                target_sha256=scope['file_sha256'] if allowed else None,
                sibling_status=200, sibling_bytes=4096, sibling_sha256=scope['file_sha256'],
                retired_authority_denied=True,
                native_receipt_sha256=digest(dict(before=before, after=after, iphone=iphone)))

