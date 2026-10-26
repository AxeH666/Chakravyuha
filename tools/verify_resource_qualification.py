#!/usr/bin/env python3
"""Verify published resource evidence; success is not product acceptance.

No network, containers, credentials or private fixture access. Original source
is read from Git at the recorded revision. Private audit/database contents are
intentionally outside this verifier's scope.
"""
import collections
import gzip
import hashlib
import io
import json
import math
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh.evidence import canonical, verify

DIRECTORY = ROOT / 'docs/evidence/full-resource-qualification'
SOURCE = '70abdbd0da04df3151273915ed63a7542c2ba8ca'
FULL = 'full-resource-qualification-eab6e26b7ab949deb601f8c607eaad79'
FAILED = 'full-resource-qualification-a643f570ec1346b4b1264ff4c3b44f3e'
RECOVERY = 'resource-receipt-recovery-f0358ba5264d45c7a815e0a917514326'
PROFILES = ('request-stage-diagnostic-37a050b89016470abe19b1d7bd3bdbbb',
            'request-stage-diagnostic-28b71dc9c4d541d1bb1c59a6282d6a05')


def require(condition, name):
    if not condition:
        raise ValueError(name)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    index = json.loads((DIRECTORY / 'index.json').read_text())
    require(index['source_revision'] == SOURCE, 'index source')
    payloads = {}
    for relative, metadata in index['files'].items():
        path = Path(relative)
        require(not path.is_absolute() and '..' not in path.parts, 'index path')
        candidate = DIRECTORY / path
        require(not candidate.is_symlink() and candidate.resolve().is_relative_to(DIRECTORY.resolve()), 'artifact path')
        raw = candidate.read_bytes()
        require(sha(raw) == metadata['sha256'], 'artifact hash/' + relative)
        if path.suffix == '.gz':
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                raw = stream.read(64 * 1024 * 1024 + 1)
            require(len(raw) <= 64 * 1024 * 1024, 'artifact size bound')
            relative = relative[:-3]
        require(relative not in payloads, 'duplicate expanded artifact')
        require(len(raw) == metadata['uncompressed_bytes'] and sha(raw) == metadata['uncompressed_sha256'], 'expanded artifact hash')
        payloads[relative] = raw
    actual = {str(p.relative_to(DIRECTORY)) for p in DIRECTORY.rglob('*') if p.is_file()}
    require(actual == set(index['files']) | {'index.json'}, 'complete public index')

    def document(name):
        return json.loads(payloads[name])

    def signed(directory, name, public, domain):
        envelope = document(directory + '/' + name)
        Ed25519PublicKey.from_public_bytes(payloads[directory + '/' + public]).verify(
            bytes.fromhex(envelope['signature']), domain + canonical(envelope['value']))
        return envelope['value']

    manifests = {}
    private_omissions = {}
    for directory in (FAILED, FULL, RECOVERY, *PROFILES):
        if directory in (FAILED, FULL):
            domain, plan_domain, plan_public = b'CHAKRAVYUH-STABILIZATION-REGRESSION-v1\0', b'CHAKRAVYUH-STABILIZATION-FULL-RESOURCE-PLAN-v1\0', 'plan.pub'
        elif directory == RECOVERY:
            domain, plan_domain, plan_public = b'CHAKRAVYUH-POST-RUN-RECEIPTS-v1\0', b'CHAKRAVYUH-POST-RUN-RECEIPTS-PLAN-v1\0', 'signing.pub'
        else:
            domain, plan_domain, plan_public = b'CHAKRAVYUH-STAGE-DIAGNOSTIC-v1\0', b'CHAKRAVYUH-RESOURCE-PROFILE-PLAN-v1\0', 'plan.pub'
        m = signed(directory, 'manifest.json', 'signing.pub', domain)
        plan = signed(directory, 'plan.json', plan_public, plan_domain)
        require(m['source_revision'] == plan['source_revision'] == SOURCE, 'signed source')
        require(m['plan_sha256'] == sha(payloads[directory + '/plan.json']), 'plan binding')
        require(m['cleanup_verified'] and m['source_unchanged'], 'recorded cleanup/source')
        missing = []
        for name, expected in m['artifact_sha256'].items():
            key = directory + '/' + name
            if key not in payloads:
                missing.append(name)
            else:
                require(sha(payloads[key]) == expected, 'manifest artifact binding/' + key)
        private_omissions[directory] = missing
        manifests[directory] = m
    m = manifests[FULL]
    for path, expected in m['source_inputs'].items():
        raw = subprocess.check_output(['git', 'show', SOURCE + ':' + path], cwd=ROOT)
        require(sha(raw) == expected, 'original Git source/' + path)
    require(document(FULL + '/plan.json')['value']['source_inputs'] == m['source_inputs'], 'planned source inputs')
    for directory in (FAILED, *PROFILES):
        require(manifests[directory]['source_inputs'] == m['source_inputs'], 'separate run source equality')

    failed = document(FAILED + '/child.json')
    require(not failed['observations'] and manifests[FAILED]['native_result'] != 'PASS', 'retained original startup failure')
    c = document(FULL + '/child.json')
    require(c['source_inputs'] == m['source_inputs'], 'child source inputs')
    require(c['component_result'] == 'PASS' and len(c['checks']) == 83 and all(v is True for v in c['checks'].values()), 'component checks')
    observations = c['observations']; byid = {o['observation_id']: o for o in observations}
    require(len(byid) == len(observations) == 12469, 'unique original observations')
    correlations = [o for o in observations if o['correlation_id']]
    bundle = document(FULL + '/control-export-1.json')
    verified = verify(bundle, Ed25519PublicKey.from_public_bytes(payloads[FULL + '/control-export-1.pub']), bundle['checkpoint'])
    require(verified['integrity'] == 'VERIFIED', 'signed collector chain')
    events = {e['value']['correlation_id']: e['value'] for e in bundle['entries']}
    require(len(correlations) == 6408 and all(o['correlation_id'] in events and events[o['correlation_id']]['status'] == o['status'] for o in correlations), 'collector correlation coverage')

    receipt_rows = document(RECOVERY + '/post-run-native-business-receipts.json')
    receipts = {r[0]: r[1:] for r in receipt_rows}
    positives = [o for o in observations if o['variant'] == 'protected' and o['status'] == 200]
    actions = {'GET': 'read', 'PUT': 'update', 'DELETE': 'delete'}
    # Bind the independently spelled vocabulary to the original source, without
    # evaluating any code from the evidence package.
    business_source = subprocess.check_output(['git', 'show', SOURCE + ':chakravyuh/business.py'], cwd=ROOT).decode()
    require('ACTIONS = {"GET": "read", "PUT": "update", "DELETE": "delete"}' in business_source, 'original action vocabulary')
    require(len(receipts) == len(receipt_rows) == c['native_receipts'] == 6288 and len(positives) == 6284, 'receipt denominators')
    require(all(receipts.get(o['operation_id'], [])[:3] == [o['resource'], actions[o['method']], 200] for o in positives), 'post-run native operation/action/status')
    recovery = manifests[RECOVERY]
    require(recovery['source_manifest_sha256'] == sha(payloads[FULL + '/manifest.json']), 'post-run source linkage')
    old_actions = dict(actions, PUT='write')
    wrong = [o['observation_id'] for o in positives if receipts.get(o['operation_id'], [])[:3] != [o['resource'], old_actions[o['method']], 200]]
    require(recovery['result'] == 'FAIL' and wrong == recovery['unmatched_observations'] and len(wrong) == 3082, 'retained recovery verifier failure')
    require(recovery['original_database_files_unchanged'] and recovery['runtime']['network_mode'] == 'none' and not recovery['runtime']['published_ports'], 'recorded clone isolation')
    require(all(document(FULL + '/receipt-capture-failure-' + str(n) + '.json')['error_type'] == 'TypeError' for n in (1, 2)), 'two retained in-run snapshot failures')

    seen = set(); mixed = {'protected': [], 'baseline': []}; summaries = {}
    def p95(values):
        return sorted(values)[math.ceil(.95 * len(values)) - 1]
    require(len(c['benchmark']['workloads']) == 6, 'six routes')
    for route, variants in c['benchmark']['workloads'].items():
        require(set(variants) == set(mixed), 'matched variants')
        latency = {}
        for variant, rows in variants.items():
            require(len(rows) == 1000 and [r['sample_index'] for r in rows] == list(range(1000)), 'original route denominator')
            for row in rows:
                o = byid[row['observation_id']]
                require(row['observation_id'] not in seen and o['variant'] == variant, 'unique sample/variant')
                require(all(o[k] == row[k] for k in ('status', 'latency_ms', 'response_complete', 'error_type')), 'sample observation link')
                require(row['status'] == 200 and row['record_correct'] is True and row['response_complete'] is True, 'producer success/exactness')
                seen.add(row['observation_id'])
            values = [r['latency_ms'] for r in rows]; latency[variant] = p95(values); mixed[variant].extend(values)
        overhead = (latency['protected'] / latency['baseline'] - 1) * 100
        summaries[route] = {'p95_ms': latency, 'overhead_percent': overhead, 'target_result': 'PASS' if overhead <= 20 else 'FAIL'}
    latency = {k:p95(v) for k,v in mixed.items()}; overhead = (latency['protected'] / latency['baseline'] - 1) * 100
    mix = {'p95_ms': latency, 'overhead_percent': overhead, 'target_result': 'PASS' if overhead <= 20 else 'FAIL'}
    require(len(seen) == 12000 and summaries == c['benchmark']['summaries'] and mix == c['benchmark']['equal_weight_mix'], 'all measured metrics recomputed')
    protected = [o for o in observations if o['variant'] == 'protected']
    require(all(o['response_complete'] and o['marker_scan_complete'] and o['out_of_scope_record_bytes'] == 0 for o in protected), 'recorded exposure includes setup')
    trials = c['resource_revocation_trials']; tamper = c['ciphertext_tamper_trials']
    require(len(trials) == 100 and [t['trial'] for t in trials] == list(range(100)), 'revocation denominator')
    require(all(all(t[k] is True for k in ('actual_effect_wait_observed','actual_revoke_wait_observed','effect_exact','benign_exact','native_capability_used_and_closed','journal_and_vault_closed'))
                and t['effect_status'] == t['benign_status'] == 200 and t['post_revoke_status'] == 403
                and not t['post_revoke_record_present'] and t['registry_state'] == 'revoked' and t['active_operations'] == 0 for t in trials), 'recorded native revocation fields')
    require(len(tamper) == 100 and [t['trial'] for t in tamper] == list(range(100)) and all(t['status'] == 400 and not t['plaintext_present'] for t in tamper), 'tamper denominator/outcomes')

    pairs = document('resource-vault-pairs.json'); audit = c['native_vault_audit']
    require(sha(payloads['resource-vault-pairs.json']) == audit['full_pair_file_sha256'], 'pair file binding')
    require(len(pairs) == len({p['request_id'] for p in pairs}) == audit['pair_count'] == 41184, 'audit unique pairs')
    require(dict(collections.Counter(p['path'] for p in pairs)) == audit['path_counts'], 'audit path counts')
    require(manifests[PROFILES[0]].get('diagnostic_result') != 'COLLECTED' and not manifests[PROFILES[0]]['profiled_rows'], 'retained profile startup failure')
    profile = manifests[PROFILES[1]]
    require(profile['only_command_changed'] and len(profile['profiled_rows']) == 18 and all(r.get('status') == 200 and r['exact'] for r in profile['profiled_rows']), 'separate instrumented profile outcomes')
    require(len(profile['profiles']) == 38 and len(profile['readiness_rows']) == 1, 'profile accounting')
    execution_profiles = [p for p in profile['profiles'] if any(
        '/resource_access.py:' in r['function'] and r['function'].endswith(':prepare')
        for r in p['retained_functions'])]
    require(len(execution_profiles) == 19, 'profile execution subset including readiness')
    profile_totals = {}
    for label, fragment, ending in (
            ('vault_call', '/chakravyuh/vault.py:', ':call'),
            ('database_wait', '/psycopg/connection.py:', ':wait'),
            ('resource_prepare', '/resource_access.py:', ':prepare'),
            ('native_tls_handshake', "<method 'do_handshake' of '_ssl._SSLSocket' objects>", '')):
        rows = [r for p in execution_profiles for r in p['retained_functions']
                if fragment in r['function'] and r['function'].endswith(ending)]
        profile_totals[label] = {'cumulative_ms': round(sum(r['cumulative_seconds'] * 1000 for r in rows), 3),
                                 'calls': sum(r['calls'] for r in rows)}
    require({k:v['cumulative_ms'] for k,v in profile_totals.items()} == {
        'vault_call': 1008.246, 'database_wait': 539.763, 'resource_prepare': 978.392,
        'native_tls_handshake': 112.895}, 'reported profile cumulative totals')
    require(profile_totals['native_tls_handshake']['calls'] == 61, 'reported native handshake count')
    # These producer-side scans deliberately covered different byte sequences.
    # The initial payload scan predates the final staging snapshot; only the
    # final diff scan has the exact historical committed-diff binding below.
    scan = document('scan-invocations.json')
    payload_scan = document('known-value-payload-scan.json')
    diff_scan = document('known-value-first-head-diff-scan.json')
    recorded_diff = subprocess.check_output(['git', 'diff', '--binary',
        SOURCE + '..' + scan['final_diff_scan']['head']], cwd=ROOT)
    require(sha(recorded_diff) == diff_scan['candidate_diff_sha256'] == scan['final_diff_scan']['candidate_diff_sha256'], 'first reviewed head diff scan binding')
    require(payload_scan['candidate_diff_sha256'] == scan['initial_payload_scan']['candidate_diff_sha256'], 'distinct initial payload scan record')
    require(payload_scan['candidate_diff_sha256'] != diff_scan['candidate_diff_sha256'], 'scan scopes remain distinct')
    require(all(s['known_value_count'] == 2163 and s['known_secret_hits'] == 0 for s in (payload_scan, diff_scan)), 'producer scan counts')
    require(sha(payloads['known-value-scanner-snapshot.py']) == scan['scanner_sha256'], 'producer scanner snapshot')
    return {'verification': 'PASS: published evidence consistent; not acceptance', 'source': SOURCE,
            'measured_requests': len(seen), 'mix': mix, 'revocation_trials': len(trials),
            'revocation_p95_ms': p95([t['revoke_wall_ms'] for t in trials]), 'tamper_trials': len(tamper),
            'post_run_receipts': len(receipts), 'signed_collector_correlations': len(correlations),
            'published_native_audit_pairs': len(pairs), 'private_manifest_artifacts_not_reproduced': private_omissions,
            'profile_derivation': {'execution_profiles': len(execution_profiles), 'totals': profile_totals,
                'scope': 'Top120 retained function entries per profile; cumulative times overlap, include readiness and instrumentation overhead; not additive or acceptance latency.'},
            'limits': ['Private raw audit and original database bytes not independently checked by this public verifier.',
                       'Plaintext exactness and native effect fields are retained producer observations, not recreated execution.',
                       'Post-run receipts do not replace failed in-run snapshots; all custody remains same-host.',
                       'Collector checkpoint is supplied by the same bundle; verification proves consistency with the Git-bound artifact, not independent authorship or whole-tail rollback resistance.',
                       'Known-value scans are producer observations; initial payload scan is not bound to a committed head. First reviewed head diff scan has an explicit separate binding.',
                       'Full G02/G16, full acceptance and formal benchmark remain incomplete.']}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2))
