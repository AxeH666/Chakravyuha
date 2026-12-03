"""Read-only native observations and receipt joins for one Android file change."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import ed25519

from chakravyuh.adapters.android_file_policy import PROOF
from chakravyuh.adapters.workload import sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier
from tools.android_camera_setup import write_private
from tools.android_file_grant_lab import context, load
from tools.android_live_file import FilePeer, read_line
from tools.android_wifi_check import private_address
from chakravyuh.adapters.android_file_evidence import NATIVE, NATIVE_FIELDS, native_proof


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

    def read(self, *, client='reader', grant=None, timeout=6):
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
            result = read_line(process, timeout)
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
            deadline=time.monotonic()+5
            if not self.admitted(self.scope, time.time_ns()):
                raise BrokerDenied('current enrolled file required')
            phone = self.phone.status(timeout=max(.001,deadline-time.monotonic()))
            control = self.read(timeout=max(.001,deadline-time.monotonic()))
            if control != dict(status=200, response_bytes=4096, sha256=self.scope['file_sha256']):
                raise BrokerDenied('independent laptop control unavailable')
            stale = None
            if retired_grant is not None:
                stale = dict(self.read(client='iphone', grant=retired_grant,timeout=max(.001,deadline-time.monotonic())), grant=retired_grant,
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
