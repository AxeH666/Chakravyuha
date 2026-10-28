"""Semantic negative checks on a copied signed lifecycle capture, never originals.

Re-signing exercises accounting beyond signature validity. These are verifier
fault tests, not native attacks or independent custody evidence.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from r0_lifecycle_verify import verify
from r0_capture_index import comparison


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();os.umask(0o077)
    source=args.capture.resolve()
    plan,manifest=comparison.verified_capture(source)
    if not verify(source)['complete']:raise ValueError('complete positive capture required')
    original_digest=hashlib.sha256((source/'manifest.json').read_bytes()).hexdigest()
    cases=['missing_lifecycle','duplicate_lifecycle','short_lifetime_gap',
           'failed_native_control','missing_terminal','wrong_lifetime_contract',
           'unknown_replaces_measured','false_execution_count']
    results=[]
    with tempfile.TemporaryDirectory(prefix='r0-verifier-faults-',dir=source.parent) as temp:
        for case in cases:
            directory=Path(temp)/case;directory.mkdir(mode=0o700)
            p,m=copy.deepcopy(plan),copy.deepcopy(manifest)
            indices=[i for i,r in enumerate(m['rows']) if r['label'].startswith('lifecycle_')]
            if case=='missing_lifecycle':m['rows'].pop(indices[0])
            elif case=='duplicate_lifecycle':m['rows'][indices[0]]=copy.deepcopy(m['rows'][indices[1]])
            elif case=='short_lifetime_gap':m['lifecycle_cycles'][1]['start_ns']=m['lifecycle_cycles'][0]['end_ns']+29_000_000_000
            elif case=='failed_native_control':m['lifecycle_closure'][0]['native']['vault_lookup_controls']=False
            elif case=='missing_terminal':m['lifecycle_terminal_closure'].pop()
            elif case=='wrong_lifetime_contract':p['arguments']['lifecycle_cycles']=4
            elif case=='unknown_replaces_measured':
                next(r for r in m['rows'] if r['label']=='measured')['label']='unplanned'
            elif case=='false_execution_count':m['executed_measured']=47
            # Raw artifacts are read-only hardlinks. Never write a linked file;
            # only fresh plan/key/manifest files receive synthetic mutations.
            for name in m['artifact_sha256']:
                if name not in ('plan.json','signing.pub'):
                    os.link(source/name,directory/name)
            key=Ed25519PrivateKey.generate()
            (directory/'signing.pub').write_bytes(key.public_key().public_bytes_raw())
            document=dict(value=p,signature=key.sign(b'CHAKRA-DEEP-LATENCY-PLAN-v1\0'+comparison.canonical(p)).hex())
            (directory/'plan.json').write_bytes(comparison.canonical(document))
            m['plan_sha256']=hashlib.sha256((directory/'plan.json').read_bytes()).hexdigest()
            for name in ('plan.json','signing.pub'):
                m['artifact_sha256'][name]=hashlib.sha256((directory/name).read_bytes()).hexdigest()
            document=dict(value=m,signature=key.sign(b'CHAKRA-DEEP-LATENCY-RUN-v1\0'+comparison.canonical(m)).hex())
            (directory/'manifest.json').write_bytes(comparison.canonical(document))
            try:
                result=verify(directory)
                rejected=not result['complete'];outcome='REJECTED: verifier complete=False' if rejected else 'FALSE PASS'
            except ValueError as error:
                rejected=True;outcome=str(error)
            results.append(dict(case=case,rejected=rejected,outcome=outcome))
    if hashlib.sha256((source/'manifest.json').read_bytes()).hexdigest()!=original_digest or not verify(source)['complete']:
        raise ValueError('original capture changed')
    result=dict(schema='r0-lifecycle-verifier-negative-v1',source_capture=source.name,
        original_manifest_sha256=original_digest,original_still_verified=True,
        verifier_sha256=hashlib.sha256(Path(__file__).with_name('r0_lifecycle_verify.py').read_bytes()).hexdigest(),
        test_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),cases=results,
        all_rejected=all(r['rejected'] for r in results),
        scope='Synthetic re-signed accounting faults on copied evidence; not native security or independent custody')
    with args.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(dict(all_rejected=result['all_rejected'],cases=len(results),original_still_verified=True)))
    return 0 if result['all_rejected'] else 1


if __name__=='__main__':raise SystemExit(main())
