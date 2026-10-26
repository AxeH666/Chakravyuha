"""Read-only author verification of retained full resource and clone receipts."""
import collections
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.business import ACTIONS
from chakravyuh.evidence import canonical, verify

os.umask(0o077)
base = runtime.ROOT / '.local/stabilization-20261026'
run = base / 'full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79'
recovery = base / 'resource-receipt-recovery-f0358ba5264d45c7a815e0a917514326'
state = runtime.ROOT / '.local/chakravyuh-resource-e23ae9c2'
checks = {}
report = {'schema': 'retained-full-resource-verification-v1', 'recorded_ns': time.time_ns(),
          'author_executed': True, 'native_replay': False, 'independent_custody': False,
          'scope': 'Saved signed full-component artifacts plus explicitly post-run clone receipts; not full acceptance',
          'checks': checks, 'verifier_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

def check(name, value):
    checks[name] = bool(value)
    if not value:
        raise AssertionError(name)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def signed(directory, name, pub, domain):
    envelope = json.loads((directory / name).read_text())
    Ed25519PublicKey.from_public_bytes((directory / pub).read_bytes()).verify(
        bytes.fromhex(envelope['signature']), domain + canonical(envelope['value']))
    check(directory.name + '/' + name + '/signature', True)
    return envelope['value']

def artifacts(directory, manifest):
    for name, expected in manifest['artifact_sha256'].items():
        check(directory.name + '/hash/' + name, digest(directory / name) == expected)

def p95(values):
    return sorted(values)[math.ceil(len(values) * .95) - 1]

try:
    m = signed(run, 'manifest.json', 'signing.pub', b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0')
    plan = signed(run, 'plan.json', 'plan.pub', b'CHAKRAVYUH-STABILIZATION-FULL-RESOURCE-PLAN-v1\0')
    artifacts(run, m)
    check('plan linkage', digest(run / 'plan.json') == m['plan_sha256'])
    for name, expected in m['source_inputs'].items():
        check('source/' + name, digest(runtime.ROOT / name) == expected)
    check('original clean source and cleanup recorded', m['source_unchanged'] and m['cleanup_verified'] and m['instrumentation_unchanged'])
    r = signed(recovery, 'manifest.json', 'signing.pub', b'CHAKRAVYUH-POST-RUN-RECEIPTS-v1\0')
    rp = signed(recovery, 'plan.json', 'signing.pub', b'CHAKRAVYUH-POST-RUN-RECEIPTS-PLAN-v1\0')
    artifacts(recovery, r)
    check('recovery original linkage', r['source_manifest_sha256'] == digest(run / 'manifest.json') == rp['source_manifest_sha256'])
    check('recovery plan linkage', r['plan_sha256'] == digest(recovery / 'plan.json'))
    check('recovery harness unchanged', r['harness_sha256'] == digest(base / 'recover-full-resource-receipts.py') == rp['harness_sha256'])
    check('recovery cleanup and preservation recorded', r['cleanup_verified'] and r['source_unchanged'] and r['original_database_files_unchanged'])
    check('recovery isolated clone', r['runtime']['network_mode'] == 'none' and not r['runtime']['published_ports']
          and r['runtime']['image_id'] == rp['expected_image_id']
          and all(item['source'].startswith(str(runtime.ROOT / '.local' / r['project']) + '/') for item in r['runtime']['mounts']))
    inventory = json.loads((recovery / 'original-file-inventory.json').read_text())
    original = state / 'protected-pgdata'
    actual = {str(p.relative_to(original)): {'size': p.stat().st_size, 'sha256': digest(p)}
              for p in sorted(original.rglob('*')) if p.is_file() and not p.is_symlink()}
    check('original database inventory still unchanged', actual == inventory and not any(p.is_symlink() for p in original.rglob('*')))
    for instance in (r['instance'], plan['source_inputs'] and '7f7fc44fd54e415ca654863f26a3373f'):
        check('current no owned containers/' + instance,
              not runtime.run('docker', 'container', 'ls', '-aq', '--filter', 'label=io.chakravyuh.instance=' + instance))
        check('current no owned networks/' + instance,
              not runtime.run('docker', 'network', 'ls', '-q', '--filter', 'label=io.chakravyuh.instance=' + instance))
    c = json.loads((run / 'child.json').read_text())
    obs = c['observations']; byid = {o['observation_id']: o for o in obs}
    check('unique observation ids', len(byid) == len(obs) == 12469)
    bundle = json.loads((run / 'control-export-1.json').read_text())
    check('signed collector chain', verify(bundle, Ed25519PublicKey.from_public_bytes((run / 'control-export-1.pub').read_bytes()), bundle['checkpoint'])['integrity'] == 'VERIFIED')
    events = {e['value']['correlation_id']: e['value'] for e in bundle['entries']}
    correlated = [o for o in obs if o['correlation_id']]
    check('all observed correlations match signed collector status', all(o['correlation_id'] in events and events[o['correlation_id']]['status'] == o['status'] for o in correlated))
    receipts = json.loads((recovery / 'post-run-native-business-receipts.json').read_text())
    byop = {row[0]: row[1:] for row in receipts}
    positives = [o for o in obs if o['variant'] == 'protected' and o['status'] == 200]
    check('unique native operations', len(byop) == len(receipts) == c['native_receipts'] == 6288)
    check('all positive protected receipts match actual application action vocabulary', all(
        byop.get(o['operation_id'], [])[:3] == [o['resource'], ACTIONS[o['method']], 200] for o in positives))
    wrong = [o['observation_id'] for o in positives if byop.get(o['operation_id'], [])[:3] != [o['resource'], {'GET': 'read', 'PUT': 'write', 'DELETE': 'delete'}[o['method']], 200]]
    check('retained recovery failure exactly explained by verifier vocabulary', r['result'] == 'FAIL' and wrong == r['unmatched_observations'] and len(wrong) == 3082)
    check('native payload digests have expected shape', all(row[4] is None or (len(row[4]) == 64 and all(ch in '0123456789abcdef' for ch in row[4])) for row in receipts))
    report['receipts'] = {'rows': len(receipts), 'matched_positive_observations': len(positives), 'corrected_action_comparisons': len(wrong),
        'original_recovery_result': r['result'], 'in_run_supplemental_exports_missing': 2,
        'payload_digest': 'Ciphertext digest retained; plaintext response hash is not comparable. Shape checked, no independent ciphertext reconstruction claimed.',
        'scope': 'Post-run read-only clone, same-host author observation; no in-run snapshot substituted'}
    measured = set(); mixed = {'protected': [], 'baseline': []}; summaries = {}
    for route, variants in c['benchmark']['workloads'].items():
        latency = {}
        for variant, rows in variants.items():
            check(route + '/' + variant + '/denominator', len(rows) == 1000 and [row['sample_index'] for row in rows] == list(range(1000)))
            for row in rows:
                o = byid[row['observation_id']]
                check('sample/' + row['observation_id'], row['observation_id'] not in measured and o['variant'] == variant
                      and all(o[k] == row[k] for k in ('latency_ms', 'status', 'response_complete', 'error_type'))
                      and row['status'] == 200 and row['record_correct'] is True and row['response_complete'] is True)
                measured.add(row['observation_id'])
            values = [row['latency_ms'] for row in rows]; mixed[variant].extend(values); latency[variant] = p95(values)
        overhead = (latency['protected'] / latency['baseline'] - 1) * 100
        summaries[route] = {'p95_ms': latency, 'overhead_percent': overhead, 'target_result': 'PASS' if overhead <= 20 else 'FAIL'}
    check('12000 measured distinct requests', len(measured) == 12000)
    check('all per-route metrics recompute exactly', summaries == c['benchmark']['summaries'])
    mixed_p95 = {k: p95(v) for k, v in mixed.items()}; overhead = (mixed_p95['protected'] / mixed_p95['baseline'] - 1) * 100
    mix = {'p95_ms': mixed_p95, 'overhead_percent': overhead, 'target_result': 'PASS' if overhead <= 20 else 'FAIL'}
    check('mix metric recomputes exactly', mix == c['benchmark']['equal_weight_mix'])
    report['measurement'] = {'count': len(measured), 'per_route': summaries, 'mix': mix, 'producer_exactness_not_raw_plaintext_reconstruction': True}
    trials = c['resource_revocation_trials']
    check('100 complete native revocation trials', len(trials) == 100 and [t['trial'] for t in trials] == list(range(100)) and all(
        all(t[k] is True for k in ('actual_effect_wait_observed','actual_revoke_wait_observed','effect_exact','benign_exact','native_capability_used_and_closed','journal_and_vault_closed'))
        and t['effect_status'] == t['benign_status'] == 200 and t['post_revoke_status'] == 403 and not t['post_revoke_record_present']
        and t['registry_state'] == 'revoked' and t['active_operations'] == 0 for t in trials))
    tamper = c['ciphertext_tamper_trials']
    check('100 complete tamper trials', len(tamper) == 100 and [t['trial'] for t in tamper] == list(range(100)) and all(t['status'] == 400 and not t['plaintext_present'] for t in tamper))
    report['revocation'] = {'trials': len(trials), 'p95_ms': p95([t['revoke_wall_ms'] for t in trials]), 'max_ms': max(t['revoke_wall_ms'] for t in trials), 'full_G02': 'NOT TESTED'}
    protected = [o for o in obs if o['variant'] == 'protected']
    check('all protected response markers complete this run including setup', all(o['response_complete'] and o['marker_scan_complete'] and o['out_of_scope_record_bytes'] == 0 for o in protected))
    audit = c['native_vault_audit']; raw = (state / 'vault-audit/audit.jsonl').read_bytes()
    check('retained raw vault audit hash', hashlib.sha256(raw).hexdigest() == audit['raw_sha256'])
    pairfile = state / 'resource-vault-pairs.json'; pairs = json.loads(pairfile.read_text())
    check('retained native pairs hash', digest(pairfile) == audit['full_pair_file_sha256'])
    requests, responses = {}, {}; tainted = 0; duplicates = []
    for line in raw.splitlines():
        value = json.loads(line); req = value.get('request') or {}; identity = req.get('id')
        data = (value.get('response') or {}).get('data') or {}
        if value.get('type') == 'response' and req.get('path') == 'auth/token/lookup-accessor' and type(data.get('num_uses')) is int and data['num_uses'] < 0:
            tainted += 1
        if identity and value.get('type') in ('request', 'response'):
            dest = requests if value['type'] == 'request' else responses
            if identity in dest: duplicates.append(identity)
            dest[identity] = (value, hashlib.sha256(line).hexdigest())
    check('no duplicate native audit ids per type', not duplicates)
    check('native pair count', len(pairs) == len(set(requests) & set(responses)) == audit['pair_count'])
    check('pair request ids unique', len({p['request_id'] for p in pairs}) == len(pairs))
    for pair in pairs:
        q, qhash = requests[pair['request_id']]; s, shash = responses[pair['request_id']]
        check('pair/' + pair['request_id'], qhash == pair['request_sha256'] and shash == pair['response_sha256']
              and q['request']['path'] == s['request']['path'] == pair['path']
              and q['request']['operation'] == s['request']['operation'] == pair['operation']
              and pair['http_status'] is None
              and bool(s.get('error') or (s.get('response') or {}).get('data', {}).get('error')) == pair['native_error_present'])
    check('native path counts', dict(collections.Counter(p['path'] for p in pairs)) == audit['path_counts'])
    check('native tainted lookup counts', tainted == audit['actual_tainted_token_lookups_observed'])
    check('unpaired ledger matches', sorted(set(requests) - set(responses)) == audit['unpaired_requests'] and sorted(set(responses) - set(requests)) == audit['unpaired_responses'])
    report['audit'] = {'pair_count': len(pairs), 'path_counts': audit['path_counts'], 'tainted_lookups': tainted,
        'unpaired_requests': [{'id': i, 'path': requests[i][0]['request']['path']} for i in audit['unpaired_requests']],
        'unpaired_responses': [{'id': i, 'path': responses[i][0]['request']['path']} for i in audit['unpaired_responses']],
        'continuous_signed_ingestion': 'NOT TESTED', 'raw_audit_custody': 'same-host private retained file', 'http_status': 'not supplied by native audit'}
    report['source_revision'] = m['source_revision']
    report['result'] = 'VERIFIED retained component evidence; latency target FAIL; full acceptance incomplete'
except Exception as error:
    report['result'] = 'VERIFICATION FAILED'
    report['error_type'] = type(error).__name__
    raise
finally:
    # Compact repeated sample checks, but retain exact total and input hashes.
    report['check_count'] = len(checks)
    report['failed_checks'] = [k for k, v in checks.items() if not v]
    report['input_sha256'] = {str(p.relative_to(runtime.ROOT)): digest(p) for p in (run / 'manifest.json', recovery / 'manifest.json')}
    report['checks'] = {k:v for k,v in checks.items() if not k.startswith(('sample/', 'pair/')) or not v}
    files.write(base / ('full-resource-retained-verification-' + str(report['recorded_ns']) + '.json'), report)
    print(json.dumps({k:report.get(k) for k in ('result', 'check_count', 'failed_checks', 'recorded_ns')}))
