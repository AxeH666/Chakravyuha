"""Verify signed native capture and emit a redacted component-only summary."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh.evidence import canonical


def stats(values):
    if not values:
        return None
    values = sorted(values)
    return {'n': len(values), 'mean_ms': statistics.mean(values),
            **{f'p{p}_ms': values[max(0, math.ceil(len(values) * p / 100) - 1)] for p in (50, 95, 99)},
            'max_ms': max(values)}


def verify(directory, fixture=None):
    directory = Path(directory)
    key = Ed25519PublicKey.from_public_bytes((directory / 'signing.pub').read_bytes())
    def signed(name, domain):
        document = json.loads((directory / name).read_bytes())
        key.verify(bytes.fromhex(document['signature']), domain + canonical(document['value']))
        return document['value']
    plan = signed('plan.json', b'CHAKRA-LP04-PLAN-v1\0')
    report = signed('manifest.json', b'CHAKRA-LP04-RUN-v1\0')
    assert report['schema'] == plan['schema'] == 'lp04-credential-experiment-v1'
    assert report['revision'] == plan['revision']
    for name, digest in report['artifacts'].items():
        assert Path(name).name == name
        assert hashlib.sha256((directory / name).read_bytes()).hexdigest() == digest, name
    assert 'plan.json' in report['artifacts'] and 'signing.pub' in report['artifacts']
    assert set(report['checks']) == set(plan['checks'])
    assert len(report['rows']) == len(plan['schedule'])
    for expected, actual in zip(plan['schedule'], report['rows']):
        assert all(actual[k] == v for k, v in expected.items() if k != 'state')
        assert actual['state'] in ('not_started', 'attempted', 'success', 'failed')
        for name, value in actual.items():
            if name.endswith('_ms'):
                assert type(value) in (int, float) and math.isfinite(value) and value >= 0
    counts = {state: sum(r['state'] == state for r in report['rows'])
              for state in ('not_started', 'attempted', 'success', 'failed')}
    assert counts == report['counts']
    if any(r['state'] != 'not_started' for r in report['rows']):
        assert 'measurements.jsonl' in report['artifacts'] and (directory / 'measurements.jsonl').is_file(), 'measurement artifact required'
        rows = [json.loads(line) for line in (directory / 'measurements.jsonl').read_text().splitlines()]
        assert rows == [r for r in report['rows'] if r['state'] != 'not_started']
    if report['result'] == 'COMPONENT_PASS':
        assert all(value == 'PASS' for value in report['checks'].values())
        assert counts['success'] == len(plan['schedule'])
        assert report.get('final_open_handles') == 0 and not report.get('closure_error'), 'native closure proof required'
        assert report['cleanup_verified'] and report['source_unchanged']
    summary = {k: report[k] for k in ('schema', 'revision', 'result', 'checks', 'counts', 'cleanup_verified',
                                      'source_unchanged', 'product_acceptance', 'product_adoption', 'end_to_end_latency',
                                      'network_isolation', 'external_provider_calls')}
    summary.update(capture=directory.name, capture_sha256=hashlib.sha256((directory / 'manifest.json').read_bytes()).hexdigest(),
                   signatures_verified=True, custody='same operator; independent custody NOT TESTED',
                   percentile_method='nearest rank; success and failure populations separate',
                   full_lifetime_cohort=plan['full_lifetime_cohort'], planned=len(plan['schedule']),
                   lifetime_elapsed_s=report.get('lifetime_elapsed_s'),
                   terminal_retirement_ms=report.get('terminal_retirement_ms'),
                   paired_terminal_retirement_ms=report.get('paired_terminal_retirement_ms'),
                   new_family_lifecycle=report.get('new_family_lifecycle'),
                   runtime=report.get('runtime'), postgres_durability=report.get('postgres_durability'),
                   expiry_wait=report.get('expiry_wait'),
                   capacity_proof=report.get('capacity_proof'), decrypt_scope_proofs=report.get('decrypt_scope_proofs'),
                   groups=[])
    if fixture:
        fixture = Path(fixture)
        identity = json.loads((fixture / 'manifest.json').read_bytes())
        assert all(identity[k] == report['fixture'][k] for k in ('project', 'instance'))
        assert hashlib.sha256((fixture / 'vault.hcl').read_bytes()).hexdigest() == report['vault_config_sha256']
        audit = (fixture / 'vault-audit/audit.jsonl').read_bytes()
        entries = [json.loads(line) for line in audit.splitlines()]
        summary['audit_observation'] = {'sha256': hashlib.sha256(audit).hexdigest(), 'entries': len(entries),
            'request_paths': dict(sorted(Counter(e['request']['path'] for e in entries if e['type'] == 'request').items())),
            'basis': 'Post-run extraction from stopped owned fixture, matched project/instance/config; '
                     'audit bytes were not included in the original signed capture. Preserve this hash with the fixture archive.'}
    for cohort in ('paired', 'low_rate', 'new_family'):
        for block in (range(3) if cohort == 'paired' else (None,)):
            for action in ('encrypt', 'decrypt'):
                for mode in ('one', 'reuse'):
                    rows = [r for r in report['rows'] if r['cohort'] == cohort and r.get('block') == block
                            and r['action'] == action and r['mode'] == mode]
                    if not rows:
                        continue
                    successful = [r for r in rows if r['state'] == 'success']
                    summary['groups'].append({'cohort': cohort, 'block': block, 'action': action, 'mode': mode,
                        'planned': len(rows), 'successful': len(successful),
                        'failed': sum(r['state'] == 'failed' for r in rows),
                        'not_completed': sum(r['state'] in ('attempted', 'not_started') for r in rows),
                        'success_latency': stats([r['latency_ms'] for r in successful]),
                        'failure_latency': stats([r['latency_ms'] for r in rows if r['state'] == 'failed' and 'latency_ms' in r]),
                        'credential_and_transit': stats([r['credential_and_transit_ms'] for r in successful if 'credential_and_transit_ms' in r]),
                        'one_use_vault_lifecycle': stats([r['vault_lifecycle_ms'] for r in successful if 'vault_lifecycle_ms' in r]),
                        'verification': stats([r['verification_ms'] for r in successful if 'verification_ms' in r]),
                        'temperature': {t: sum(r.get('temperature') == t for r in rows) for t in ('warm', 'first_or_refresh')}})
    if plan['full_lifetime_cohort'] and report['result'] == 'COMPONENT_PASS':
        assert report['lifetime_elapsed_s'] >= 150
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('capture')
    parser.add_argument('--output')
    parser.add_argument('--fixture', help='optional stopped fixture for explicitly post-run audit extraction')
    args = parser.parse_args()
    result = json.dumps(verify(args.capture, args.fixture), indent=2) + '\n'
    if args.output:
        Path(args.output).write_text(result)
    else:
        print(result, end='')
