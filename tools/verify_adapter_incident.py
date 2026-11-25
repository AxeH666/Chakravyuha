"""Verify an adapter download using separately pinned PUBLIC trust and tails."""

import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.adapters.report import AdapterVerifier
from chakravyuh.incident_report import Source
from chakravyuh.operator_api import AUDIT_DOMAIN


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trust',type=Path,required=True)
    parser.add_argument('--tails',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    if args.trust.stat().st_size>256*1024 or args.tails.stat().st_size>8192 or args.report.stat().st_size>8*1024*1024:
        parser.error('bounded trust/tails/report required')
    trust=json.loads(args.trust.read_bytes())
    public=lambda value:Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
    reader=AdapterVerifier(incident_id=trust['incident_id'],keys={k:public(v) for k,v in trust['keys'].items()},
        registrations=trust['registrations'],capture_public=public(trust['capture_public']),report_public=public(trust['report_public']))
    if 'operator_public' in trust:
        fields={'sequence','previous','recorded_ns','actor','incident','operation','state','reference'}
        reader.sources['operator']=Source(public(trust['operator_public']),AUDIT_DOMAIN,'runtime',
            lambda v:set(v)==fields and v['incident']==trust['incident_id'])
    result=reader.verify_download(json.loads(args.report.read_bytes()),json.loads(args.tails.read_bytes()))
    print(json.dumps(result))


if __name__=='__main__':
    try:main()
    except (ValueError,KeyError,TypeError,OSError):
        print('{"integrity":"UNVERIFIED","reason":"report, trust or pinned tails invalid or unavailable"}')
        raise SystemExit(1)
