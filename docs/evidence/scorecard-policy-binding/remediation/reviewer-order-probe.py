import copy, gzip, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN
from chakravyuh.scorecard import native_supervisor, sha, SUPERVISOR_POLICY_V3

raw = gzip.decompress(Path('docs/evidence/response-policy-v3-qualification/supervisor/child.json.gz').read_bytes())

def resign(report):
    key = Ed25519PrivateKey.generate()
    report['journal_public_key'] = key.public_key().public_bytes_raw().hex()
    previous = '0' * 64
    for sequence, entry in enumerate(report['journal'], 1):
        entry['value'].update(sequence=sequence, previous=previous)
        entry['signature'] = key.sign(BROKER_DOMAIN + canonical(entry['value'])).hex()
        previous = sha(canonical(entry))

report = json.loads(raw)
req = report['remote'][0]['request_id']
events = [(i, e['value']) for i, e in enumerate(report['journal']) if e['value']['request_id'] == req]
print('STATES:', [(i, v['sequence'], v['state'], sorted(v['detail'].keys())) for i, v in events])
print('VERIFIED_COUNT:', sum(1 for i, v in events if v['state'] == 'verified'))

# Synthetic fault isolation: move the dispatch after the first verification and
# append a repeated verification of the same outcome at the tail.
first_verified = next(i for i, v in events if v['state'] == 'verified')
executing = next(i for i, v in events if v['state'] == 'executing')
entry = report['journal'].pop(executing)
insert_at = first_verified + 1 if executing > first_verified else first_verified
report['journal'].insert(insert_at, copy.deepcopy(report['journal'][insert_at - 1]) if False else entry)
twin = copy.deepcopy(report['journal'][[i for i, e in enumerate(report['journal']) if e['value']['request_id'] == req and e['value']['state'] == 'verified'][0]])
report['journal'].append(twin)
resign(report)

order = [(e['value']['sequence'], e['value']['state']) for e in report['journal'] if e['value']['request_id'] == req]
print('MUTATED_ORDER:', order)
result = native_supervisor(report, expected_policy=SUPERVISOR_POLICY_V3)
print('CURRENT_CODE_REMOTE_SUCCESSES:', result['remote']['successes'], 'failures:', result['remote']['failures'])
verified_seq = [s for s, st in order if st == 'verified']
exec_seq = [s for s, st in order if st == 'executing']
print('STRICT_MIN_VERIFIED_WOULD_ALLOW:', any(min(verified_seq) > s for s in exec_seq))
