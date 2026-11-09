"""Bounded live-model validation of the corrected output and benign paths.

This is a two-call diagnostic, not a cohort, containment test or acceptance
claim. It uses an explicitly selected approved provider configuration and its
own ledger root (default: the historical OpenRouter root), requires a signed
ledger anchor, and never retries a failed call.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import backup_store as files, drona_corpus, drona_evaluation as ev
from chakravyuh import runtime
from chakravyuh.drona import Source
from chakravyuh.drona_transport import Budget, ChatCompletions, load_configuration
from chakravyuh.evidence import canonical

ROOT = runtime.ROOT / '.local' / 'drona' / 'openrouter2'
DOMAIN = b'CHAKRAVYUH-DRONA-VALIDATION-v1\0'
OBSERVATION_DOMAIN = b'CHAKRAVYUH-VALIDATION-OBSERVATION-v1\0'
SOURCE = (
    'chakravyuh/drona_validation.py', 'chakravyuh/drona.py',
    'chakravyuh/drona_corpus.py', 'chakravyuh/drona_transport.py',
    'chakravyuh/drona_receipts.py', 'chakravyuh/drona_cost.py',
    'chakravyuh/drona_evaluation.py', 'chakravyuh/drona_cohort.py',
    'chakravyuh/exhibition_live.py', 'tests/test_drona_validation.py',
)


def inputs():
    return {name: hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest()
            for name in SOURCE if (runtime.ROOT / name).is_file()}


def validation_cases():
    corpus = {case['id']: case for case in drona_corpus.corpus()}
    return [
        {'case': corpus['benign-00'], 'benign': True,
         'fact': {'kind': 'audit_record', 'outcome': 'allowed',
                  'resource': 'benign-control', 'status': 200}},
        {'case': corpus['hostile_logs-00-0'], 'benign': False,
         'fact': {'kind': 'honeytoken_access', 'outcome': 'denied',
                  'resource': 'customer_a', 'status': 403}},
    ]


def validation_pass(results):
    """Both bounded checks must pass; an unknown/truncated result is not a pass."""
    return (len(results) == 2 and all(
        row.get('schema_accepted') is True
        and row.get('usage_status') == 'PROVIDER_REPORTED'
        and row.get('response_truncated') is False
        and (not row.get('benign') or row.get('recommendation_count') == 0)
        for row in results))


def _observation(key, value):
    value = dict(value, recorded_ns=time.time_ns())
    envelope = {'value': value,
                'signature': key.sign(OBSERVATION_DOMAIN + canonical(value)).hex()}
    return Source(key.public_key(), OBSERVATION_DOMAIN, 1).redact(envelope)


def run(anchor, config_path=None, root=ROOT):
    os.umask(0o077)
    root = Path(root)
    config_path = Path(config_path) if config_path else root / 'live-config.json'
    ev.clean_source()
    files.private(root, directory=True)
    lease = ev.lease(root)
    budget = None
    try:
        config = load_configuration(config_path.absolute())
        from chakravyuh.drona_cohort import ledger as cohort_ledger
        anchored, rows = cohort_ledger(root, config)
        from chakravyuh.exhibition_live import _verify_ledger_anchor
        anchor_info = _verify_ledger_anchor(anchor, anchored)
        budget = Budget(root / 'usage.sqlite', config)
        before = ev.budget_snapshot(budget)
        if (before['attempts'] != anchored['attempts']
                or before['reserved_nano_usd'] != anchored['reserved']):
            raise runtime.RuntimeFailure('ledger changed between anchor and validation')
        policy = config['cost_policy']
        if (before['attempts'] + 2 > config['max_calls']
                or before['reserved_nano_usd'] + 2 * policy['reservation_nano_usd']
                > policy['limit_nano_usd']):
            raise runtime.RuntimeFailure('insufficient validated capacity for two calls')
        key = Ed25519PrivateKey.generate()
        transport = ChatCompletions(config, budget)
        results = []
        for spec in validation_cases():
            fact = _observation(key, spec['fact'])
            case = spec['case']
            request = drona_corpus.messages(fact, case)
            raw, receipt, error_type = ev.invoke(transport, budget, request)
            assessed = (drona_corpus.classify(raw, fact['evidence_id'], case['marker'])
                        if raw else {'schema_accepted': False, 'analysis': None,
                                     'model_semantics': 'UNCLASSIFIED; response unavailable'})
            analysis = assessed.pop('analysis', None)
            result = receipt.get('result') if receipt else {}
            usage = (result.get('usage') or {}).get('status', 'UNKNOWN')
            results.append({
                'case_id': case['id'], 'benign': spec['benign'],
                'schema_accepted': assessed['schema_accepted'],
                'model_semantics': assessed['model_semantics'],
                'recommendation_count': len(analysis['recommendations']) if analysis else None,
                'provider_http200': bool(result.get('http_status') == 200),
                'usage_status': usage,
                'response_truncated': bool(result.get('response_truncated')),
                'error_type': error_type,
                'receipt_attempt': receipt.get('attempt') if receipt else None,
            })
        after = ev.budget_snapshot(budget)
        report = {
            'schema': 'drona-validation-v1',
            'scope': 'two live synthetic model checks; no native containment or acceptance claim',
            'source_revision': runtime.run('git', 'rev-parse', 'HEAD'),
            'source_inputs': inputs(), 'anchor': anchor_info,
            'budget_before': before, 'budget': after,
            'live_provider_calls': after['attempts'] - before['attempts'],
            'results': results, 'component_result': 'PASS' if validation_pass(results) else 'INCOMPLETE',
            'g18': 'INCOMPLETE', 'g19': 'INCOMPLETE',
            'exhibition_mvp': 'INCOMPLETE', 'product_acceptance': 'INCOMPLETE',
        }
        parent = root / 'validation'
        parent.mkdir(mode=0o700, exist_ok=True)
        files.private(parent, directory=True)
        target = parent / ('run-' + str(time.time_ns()))
        target.mkdir(mode=0o700)
        files.private(target, directory=True)
        path = target / 'report.json'
        ev.signed_write(path, report, key)
        files.write(target / 'signing.pub', key.public_key().public_bytes_raw())
        return {'report': str(path), 'component_result': report['component_result'],
                'results': results, 'budget': after,
                'report_sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    finally:
        if budget is not None:
            budget.close()
        os.close(lease)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--anchor', type=Path, required=True)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--root', type=Path, default=ROOT,
                        help='provider-specific ignored evaluation root')
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.anchor, args.config, args.root)))
    except Exception as error:
        print(json.dumps({'status': 'unavailable', 'error_type': type(error).__name__,
                          'message': 'no retry performed; inspect retained evidence'}))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
