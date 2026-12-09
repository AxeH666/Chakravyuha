"""Serve one read-only arm of the matched Stage 5 operator rehearsal."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import secrets
import signal
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.agent_authority_runtime import read_private
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import digest
from chakravyuh.operator_api import Account, Incident, OperatorAPI
from tools.application_profiles import save_private
from tools.stage5_joined_evidence import verify


ARMS = ('separate', 'joined')
CASES = ('linked', 'unrelated', 'missing-agent', 'missing-twenty', 'conflicting')


def packet(cases, arm):
    """Present the same minimized source facts in both arms."""
    if arm not in ARMS:
        raise ValueError('unknown comparison arm')
    projected = [{name: row[name] for name in ('id', 'agent', 'twenty')} for row in cases]
    if arm == 'joined':
        for row, original in zip(projected, cases, strict=True):
            row['relation'] = original['relation']
    return projected


def unavailable():
    raise PermissionError('this viewer is scoped to minimized comparison evidence')


def serve(capture, trust_pin, seed_file, directory, arm, case, *, seconds=900):
    if type(seconds) is not int or not 1 <= seconds <= 1800 or arm not in ARMS or case not in CASES:
        raise ValueError('bounded comparison viewer required')
    directory = Path(directory).absolute()
    private_root = (runtime.ROOT / '.local').resolve()
    if directory.parent.resolve() != private_root:
        raise ValueError('new checkout-private comparison directory required')
    seed = read_private(seed_file, 32)
    if len(seed) != 32:
        raise ValueError('32-byte private comparison seed required')
    verified = verify(capture, trust_pin, comparison_seed=seed.hex())
    cases = [row for row in verified['comparison']['cases'] if row['control'] == case]
    if len(cases) != 1:
        raise ValueError('exactly one verified comparison case required')
    evidence = packet(cases, arm)
    incident = secrets.token_hex(16)
    view = dict(kind='joined-operator-trial-v1', mode='HISTORICAL_REPLAY', incident_id=incident,
                observed_at_ns=verified['comparison']['observed_at_ns'], worlds=[], layers=[],
                arm=arm, cases=evidence, current_authority='UNKNOWN', product_acceptance='INCOMPLETE')
    directory.mkdir(mode=0o700)
    pki = browser_pki(directory)
    token = secrets.token_hex(32)
    account = Account('comparison-viewer', sha256(token.encode()).hexdigest(), 'viewer',
                      frozenset({incident}), time.time_ns() + seconds * 1_000_000_000)
    api = OperatorAPI(directory, accounts=[account], incidents=[Incident(incident, unavailable, view=lambda: view)],
                      audit_key=Ed25519PrivateKey.generate(), certificate=pki / 'server.crt',
                      private_key=pki / 'server.key', dashboard=True)
    try:
        # The answer key and session material have no API route.
        save_private(directory / 'facilitator.json', dict(source=verified['source'], trust_sha256=trust_pin,
            matched_input_sha256=digest(packet(cases, 'separate')),
            expected=[dict(id=row['id'], control=row['control'], relation=row['relation']) for row in cases]))
        save_private(directory / 'session.json', dict(origin=api.origin, token=token, incident=incident,
                     expires_ns=account.expires_ns, arm=arm))
        api.start()
    except BaseException:
        api.close()
        raise
    return api


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', required=True, type=Path)
    parser.add_argument('--trust-sha256', required=True)
    parser.add_argument('--seed-file', required=True, type=Path)
    parser.add_argument('--session', required=True, type=Path)
    parser.add_argument('--arm', choices=ARMS, required=True)
    parser.add_argument('--case', choices=CASES, required=True)
    parser.add_argument('--seconds', type=int, default=900)
    args = parser.parse_args()
    api = serve(args.capture, args.trust_sha256, args.seed_file, args.session, args.arm, args.case, seconds=args.seconds)
    print(api.origin, flush=True)
    print('Private access token: ' + str(args.session / 'session.json'), flush=True)
    stopped = threading.Event()

    def stop(*_):
        stopped.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        stopped.wait(args.seconds)
    finally:
        api.close()


if __name__ == '__main__':
    main()
