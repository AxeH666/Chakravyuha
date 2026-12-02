"""Read-only native observations and receipt joins for one Android file change."""

import argparse
import json
from pathlib import Path
import re
import secrets
import subprocess
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import ed25519

from chakravyuh.adapters.android_file_policy import (
    GRANT, REVOKE, RECOVER, PROOF, RECEIPT, RECEIPT_FIELDS, STATE_FIELDS, verify_ticket,
)
from chakravyuh.adapters.workload import check, sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier
from tools.android_camera_setup import write_private
from tools.android_file_grant_lab import context, load
from tools.android_live_file import FilePeer, read_line
from tools.android_wifi_check import private_address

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


class NativeObserver:
    def __init__(self, fixture, address, windows_python):
        root, self.keys, self.scope, self.binding, self.admitted = context(fixture)
        self.root = root
        self.key = ed25519.Ed25519PrivateKey.from_private_bytes(_private(root/'verifier/signing.key').read_bytes())
        if self.key.public_key().public_bytes_raw() != self.keys['verifier'].public_bytes_raw():
            raise BrokerDenied('native observer signing identity differs')
        enrollment = Path(_private(root/'enrollment-path').read_text())
        args = SimpleNamespace(fixture=enrollment, named_client=True, address=private_address(address),
                               windows_python=Path(windows_python), material=_private(root/'material', directory=True))
        self.phone = FilePeer(args, self.binding)
        self.material = _private(root/'material', directory=True)
        self.config = dict(line.split('=', 1) for line in _private(self.material/'demo.properties').read_text().splitlines())
        self.phone.expected_policy = self.config['policy_revision']
        for name in ('cert', 'key'):
            path = self.material/'reader'/('cert.pem' if name == 'cert' else 'key.pem')
            self.phone.peer[name] = self.windows_path(path)

    @staticmethod
    def windows_path(path):
        return subprocess.check_output(['wslpath', '-w', str(Path(path).resolve())], text=True).strip()

    def read(self, *, client='reader', grant=None):
        peer = dict(self.phone.peer, action='policy-read', path='/probe/'+secrets.token_hex(16))
        for name in ('cert', 'key'):
            peer[name] = self.windows_path(self.material/client/('cert.pem' if name == 'cert' else 'key.pem'))
        if grant is not None:
            if not identifier(grant, 64):
                raise BrokerDenied('finite grant reference required')
            peer['grant'] = grant
        process = subprocess.Popen(self.phone.transport, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, bufsize=0)
        try:
            process.stdin.write(canonical(peer)+b'\n')
            process.stdin.flush()
            result = read_line(process, 6)
            if set(result) != {'status', 'response_bytes', 'sha256'}:
                raise BrokerDenied('bounded native read observation required')
            return result
        finally:
            process.kill()
            process.wait()
            process.stdin.close()
            process.stdout.close()

    def capture(self, *, retired_grant=None):
        clock = DeadlineEpoch()
        try:
            epoch = clock.challenge()
            until = time.time_ns()+5_000_000_000
            if not self.admitted(self.scope, time.time_ns()):
                raise BrokerDenied('current enrolled file required')
            phone = self.phone.status()
            control = self.read()
            if control != dict(status=200, response_bytes=4096, sha256=self.scope['file_sha256']):
                raise BrokerDenied('independent laptop control unavailable')
            stale = None
            if retired_grant is not None:
                stale = dict(self.read(client='iphone', grant=retired_grant), grant=retired_grant,
                             origin='trusted-Windows-verifier-using-named-client-certificate')
            clock.check(epoch, until)
            value = dict(scope_id=digest(self.scope), binding=digest(self.binding),
                         policy_revision=self.config['policy_revision'], tls_sha256=self.binding['tls_sha256'],
                         recorded_ns=time.time_ns(), phone=phone, laptop=control, stale=stale)
            return sign(value, self.key, NATIVE)
        finally:
            clock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    capture = sub.add_parser('capture')
    capture.add_argument('--address', type=private_address, required=True)
    capture.add_argument('--windows-python', type=Path, required=True)
    capture.add_argument('--retired-grant')
    capture.add_argument('--output', type=Path, required=True)
    proof = sub.add_parser('proof')
    for name in ('ticket', 'writer-receipt', 'before', 'after', 'iphone', 'output'):
        proof.add_argument('--'+name, type=Path, required=True)
    proof.add_argument('--revocation-ticket', type=Path)
    args = parser.parse_args()
    if args.command == 'capture':
        observer = NativeObserver(args.fixture, args.address, args.windows_python)
        result = observer.capture(retired_grant=args.retired_grant)
    else:
        root, keys, scope, binding, _admitted = context(args.fixture)
        config = dict(line.split('=', 1) for line in _private(root/'material/demo.properties').read_text().splitlines())
        raw = _private(args.iphone).read_bytes()
        if len(raw) > 16384:
            raise BrokerDenied('bounded iPhone receipt required')
        result = native_proof(ticket_envelope=load(args.ticket), writer_receipt=load(args.writer_receipt),
                              before=load(args.before), after=load(args.after),
                              iphone=[json.loads(line) for line in raw.splitlines()], keys=keys, scope=scope,
                              binding_id=digest(binding), policy_revision=config['policy_revision'],
                              tls_sha256=binding['tls_sha256'],
                              revocation=load(args.revocation_ticket) if args.revocation_ticket else None)
        private = ed25519.Ed25519PrivateKey.from_private_bytes(_private(root/'verifier/signing.key').read_bytes())
        if private.public_key().public_bytes_raw() != keys['verifier'].public_bytes_raw():
            raise BrokerDenied('native verifier signing identity differs')
        result = sign(result, private, PROOF)
    write_private(args.output, canonical(result))
    print(canonical({'output': str(args.output), 'sha256': digest(result)}).decode())


if __name__ == '__main__':
    main()
