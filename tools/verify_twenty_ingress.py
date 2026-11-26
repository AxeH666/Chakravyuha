"""Verify a historical Twenty ingress proof using pinned public inputs only."""

import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import incident_report
from chakravyuh.adapters.application_ingress import source


def public(value):
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def verify(report, trust, tails):
    if set(trust) != {'report', 'ingress', 'response'} or set(tails) != {'ingress', 'response'}:
        return False
    if set(report['value']['artifacts']) != set(tails):
        return False
    expected = {
        'ingress': source(public(trust['ingress'])),
        'response': incident_report.Source(public(trust['response']),
            incident_report.OBSERVATION_DOMAIN, 'request', incident_report.validate_observation),
    }
    if not incident_report.verify(report, public(trust['report']), expected, tails):
        return False
    value = report['value']
    observations = value['artifacts']['response']['entries']
    if len(observations) != 1:
        return False
    observed = observations[0]['value']
    if observed['status'] != 403 or observed['classification'] != 'no_record':
        return False
    matches = [
        row['value']['decision']
        for row in value['artifacts']['ingress']['entries']
        if row['value']['decision']['event_id'] == observed['correlation']
    ]
    return (len(matches) == 1 and matches[0]['incident'] == value['incident_id']
            and matches[0]['verdict'] == 'workload_mismatch'
            and matches[0]['recorded_ns'] <= observed['recorded_ns'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--trust', type=Path, required=True)
    parser.add_argument('--tails', type=Path, required=True)
    paths = parser.parse_args()
    try:
        verified = verify(*(json.loads(p.read_bytes())
                            for p in (paths.report, paths.trust, paths.tails)))
    except (KeyError, TypeError, OSError, ValueError):
        verified = False
    print('VERIFIED — historical Twenty ingress violation' if verified else 'REFUSED')
    return 0 if verified else 1


if __name__ == '__main__':
    raise SystemExit(main())
