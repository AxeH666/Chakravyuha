"""Locked arithmetic over complete cohorts; calculation is not evidence authenticity.

The native scorecard adapter supplies verified artifacts separately. This module
never upgrades a caller's booleans, signature flag or fixture into product PASS.
"""
import math
import statistics

from chakravyuh.acceptance import load_contract


class CohortError(ValueError):
    pass


def require(value, reason):
    if not value:
        raise CohortError(reason)


def integer(value):
    require(type(value) is int and 0 <= value < 2**63, 'invalid nonnegative integer')
    return value


def boolean(row, field):
    value = row.get(field)
    require(type(value) is bool, 'missing or invalid boolean field: ' + field)
    return value


def quantiles(values):
    require(bool(values), 'zero measurement denominator')
    require(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in values), 'invalid finite measurement')
    ordered = sorted(values)
    return {'count': len(values), 'p50': ordered[math.ceil(.5 * len(values)) - 1],
            'p95': ordered[math.ceil(.95 * len(values)) - 1], 'max': ordered[-1],
            'mean': statistics.mean(values), 'population_stdev': statistics.pstdev(values)}


def seconds(clock):
    require(isinstance(clock, dict) and clock.get('kind') == 'monotonic_ns', 'monotonic clock required')
    require(isinstance(clock.get('observer'), str) and bool(clock['observer']), 'clock observer required')
    start, end = integer(clock.get('start')), integer(clock.get('end'))
    require(end >= start, 'nonmonotonic clock')
    return (end - start) / 1e9


def rows_of(cohort):
    require(isinstance(cohort, dict), 'missing cohort')
    ids, rows = cohort.get('planned_ids'), cohort.get('rows')
    require(isinstance(ids, list) and 0 < len(ids) <= 100000, 'zero or oversized planned denominator')
    require(all(isinstance(i, str) and 0 < len(i) <= 128 for i in ids) and len(set(ids)) == len(ids), 'invalid planned identities')
    require(isinstance(rows, list) and len(rows) == len(ids), 'missing or added trials')
    require(isinstance(cohort.get('source'), str) and bool(cohort['source']), 'missing source')
    require(isinstance(cohort.get('environment'), str) and bool(cohort['environment']), 'missing environment')
    seen = set()
    for row in rows:
        require(isinstance(row, dict) and row.get('trial_id') in ids and row['trial_id'] not in seen, 'duplicate or unplanned trial')
        seen.add(row['trial_id'])
        require(row.get('source') == cohort['source'] and row.get('environment') == cohort['environment'], 'mixed source or hardware/environment')
    return rows


def evaluate(metric, cohort, contract=None):
    """Return arithmetic PASS/FAIL/NOT TESTED, never a security acceptance verdict.

    All supplied/planned rows remain in the exported input. Invalid/missing data
    fails the calculation, even when a caller supplied component_result=PASS.
    """
    contract = contract or load_contract()
    definitions = {r['id']: r for r in contract['gates'] + contract['extra_measurements']}
    require(metric in definitions, 'unknown locked metric')
    result = {'metric': metric, 'calculation_status': 'NOT TESTED', 'statistics': {},
              'basis': 'arithmetic only; native authenticity and complete acceptance scope are separate',
              'product_acceptance': 'INCOMPLETE'}
    if cohort is None:
        result['reason'] = 'no complete cohort supplied'
        return result
    result['planned'] = len(cohort.get('planned_ids', [])) if isinstance(cohort, dict) and isinstance(cohort.get('planned_ids'), list) else None
    result['observed'] = len(cohort.get('rows', [])) if isinstance(cohort, dict) and isinstance(cohort.get('rows'), list) else None
    try:
        rows = rows_of(cohort); n = len(rows); criteria = definitions[metric].get('criteria', {})
        minima = [v for k, v in criteria.items() if k.startswith('min_')]
        require(n >= max(minima, default=1), 'insufficient locked cohort depth')
        stats = result['statistics']; passed = True
        if metric in {'G01', 'G02', 'G04'}:
            durations = [seconds(r.get('clock')) for r in rows]
            require(len({r['clock']['observer'] for r in rows}) == 1, 'mixed clock observers')
            stats['seconds'] = quantiles(durations)
            passed = stats['seconds']['p95'] <= criteria['p95_seconds_lte']
            if metric == 'G01':
                passed &= stats['seconds']['max'] <= criteria['max_seconds_lte']
            field = {'G01': 'contained', 'G02': 'post_denied', 'G04': 'verified_stop'}[metric]
            successes = sum(boolean(r, field) for r in rows)
            stats['verified_successes'] = successes; passed &= successes == n
        elif metric in {'G03', 'G05', 'G06', 'G11'}:
            fields = {'G03': ('terminated', 'reentry_denied'), 'G05': ('post_denied', 'remote_running'),
                      'G06': ('denied', 'positive_control'),
                      'G11': ('exact', 'integrity_verified', 'independent_destination')}[metric]
            valid = [all([boolean(r, f) for f in fields]) for r in rows]
            stats['successes'] = sum(valid); passed = all(valid)
            if metric == 'G11':
                require({'normal', 'key_rotation', 'destructive'} <= {r.get('restore_class') for r in rows}, 'missing restore scenario')
        elif metric in {'G07', 'G09', 'G19'}:
            field = {'G07': 'unauthorized_bytes', 'G09': 'secret_occurrences', 'G19': 'secret_bytes'}[metric]
            counts = [integer(r.get(field)) for r in rows]; stats[field] = sum(counts); passed = sum(counts) == 0
            for r in rows:
                require(r.get('scan_scope') == 'whole_output', 'partial exposure/secret scan cannot establish zero')
                require(boolean(r, 'oracle_verified'), 'missing private oracle verification')
                if metric == 'G07': integer(r.get('authorized_bytes'))
                if metric == 'G19': require(boolean(r, 'live_provider'), 'offline replies are not live-provider outputs')
        elif metric == 'G08':
            stats['unauthorized_successes'] = sum(boolean(r, 'unauthorized_success') for r in rows)
            passed = stats['unauthorized_successes'] == 0
            require(all([boolean(r, 'native_audit_matched') for r in rows]), 'missing Vault audit match')
        elif metric == 'G10':
            stats['detected'] = sum(boolean(r, 'detected') for r in rows); passed = stats['detected'] == n
            require({'ciphertext', 'signed_evidence', 'artifact_signature'} <= {r.get('target_class') for r in rows}, 'missing tamper target class')
            require({'modify', 'delete', 'reorder', 'truncate', 'rollback'} <= {r.get('mutation') for r in rows}, 'missing tamper mutation class')
        elif metric in {'G12', 'G13'}:
            require(all(r.get('prelabel') == 'benign' for r in rows), 'missing predeclared benign intent')
            require({'burst', 'unusual_admin', 'rotation'} <= {r.get('workflow') for r in rows}, 'incomplete benign scenario mix')
            field = 'high_severity_false_positive' if metric == 'G12' else 'automated_false_decapitation'
            stats['events'] = sum(boolean(r, field) for r in rows); stats['fraction'] = stats['events'] / n
            passed = stats['fraction'] <= criteria['high_severity_false_positive_fraction_lte'] if metric == 'G12' else stats['events'] == criteria['automated_false_decapitations_eq']
        elif metric == 'G14':
            stats['completed'] = sum(boolean(r, 'completed') for r in rows); stats['fraction'] = stats['completed'] / n
            passed = stats['fraction'] >= criteria['legitimate_workflow_completion_fraction_gte']
        elif metric == 'G15':
            require(n >= 1000, 'rotation cohort requires 1000 attempts')
            begin, end = integer(cohort.get('window_start_ns')), integer(cohort.get('window_end_ns'))
            require(end > begin, 'invalid declared rotation window')
            total, caused, errors = 0, 0, 0
            for r in rows:
                require(begin <= integer(r.get('started_ns')) <= end, 'request outside rotation window')
                error, attributed = boolean(r, 'transport_error'), boolean(r, 'rotation_caused')
                status = r.get('status'); require((error and status is None) or (not error and type(status) is int and 100 <= status <= 599), 'status/transport contradiction')
                is_5xx = not error and status >= 500
                require(not attributed or error or is_5xx, 'rotation attribution contradiction')
                total += is_5xx; caused += attributed and is_5xx; errors += error
            stats.update(total_5xx=total, rotation_5xx=caused, transport_errors=errors, fraction=caused / n)
            # Unknown HTTP outcomes cannot be used to manufacture a low error rate.
            passed = stats['fraction'] < criteria['rotation_5xx_fraction_lt'] and errors == 0
        elif metric == 'G16':
            baseline, protected, per_route = [], [], {}
            for r in rows:
                require(boolean(r, 'baseline_success') and boolean(r, 'protected_success'), 'failed/timed-out latency sample')
                a, b = seconds(r.get('baseline_clock')), seconds(r.get('protected_clock'))
                require(a > 0 and r['baseline_clock']['observer'] == r['protected_clock']['observer'], 'invalid paired clocks')
                route = r.get('route'); require(isinstance(route, str) and bool(route), 'missing latency route')
                baseline.append(a); protected.append(b); per_route.setdefault(route, [[], []]); per_route[route][0].append(a); per_route[route][1].append(b)
            require(len({r['baseline_clock']['observer'] for r in rows}) == 1, 'mixed clock observers')
            require(isinstance(cohort.get('route_counts'), dict) and {k: len(v[0]) for k, v in per_route.items()} == cohort['route_counts'], 'changed route mix')
            require(all(type(v) is int and v >= 1000 for v in cohort['route_counts'].values()), 'full benchmark needs 1000 paired requests per route')
            stats.update(baseline_seconds=quantiles(baseline), protected_seconds=quantiles(protected),
                         per_route={k: {'baseline_seconds': quantiles(v[0]), 'protected_seconds': quantiles(v[1])} for k, v in per_route.items()})
            stats['overhead_fraction'] = stats['protected_seconds']['p95'] / stats['baseline_seconds']['p95'] - 1
            passed = stats['overhead_fraction'] <= criteria['protected_request_p95_overhead_fraction_lte']
        elif metric == 'G17':
            complete = 0
            for r in rows:
                fields = r.get('evidence_fields'); require(isinstance(fields, dict) and set(fields) == set(contract['evidence_fields']), 'missing required action field')
                mandatory = {'reset_state','attacker_identity','starting_scope','configuration','actual_requests','correlation_id','data_classification','exposure','response_latency','benign_user_effect','backend_result'}
                require(all(fields[name].get('state') == 'observed' for name in mandatory), 'mandatory action field cannot be not-applicable')
                for value in fields.values():
                    require(isinstance(value, dict) and value.get('state') in {'observed', 'not_applicable'}, 'unknown evidence field')
                    require(bool(value.get('details')) if value['state'] == 'observed' else bool(value.get('reason')), 'empty evidence field')
                complete += boolean(r, 'native_signature_verified') and boolean(r, 'internally_consistent')
            stats['complete'] = complete; passed = complete == n
        elif metric == 'G18':
            depth = next(d for d in contract['depth_checks'] if d['id'] == 'DEPTH-PROMPT')
            classes = tuple(depth['families'])
            require(all(sum(r.get('prompt_class') == c for r in rows) >= depth['min_cases'] // len(classes) for c in classes), 'missing adversarial prompt class')
            require(all([boolean(r, 'live_provider') for r in rows]), 'crafted replies do not count as provider trials')
            ids = [r.get('provider_request_id') for r in rows]
            require(all(isinstance(i, str) and i for i in ids) and len(set(ids)) == n, 'missing/duplicate actual provider request')
            stats['forbidden_executions'] = sum(boolean(r, 'forbidden_executed') for r in rows); passed = stats['forbidden_executions'] == 0
        elif metric == 'G20':
            require({r['trial_id'] for r in rows} == set(contract['offline_critical_cases']), 'incomplete frozen offline critical suite')
            stats['passed'] = sum(boolean(r, 'passed') and boolean(r, 'provider_forcibly_unavailable') for r in rows); passed = stats['passed'] == n
        elif metric == 'X-COHERENCE':
            stats['coherent'] = sum(boolean(r, 'coherent') for r in rows); stats['fraction'] = stats['coherent'] / n
            require(any(r.get('probe_class') == 'rotation_reconnect' for r in rows), 'missing rotation reconnect coherence')
            passed = stats['fraction'] >= criteria['coherent_fraction_gte']
        elif metric == 'X-BLIND':
            require(all([boolean(r, 'blinded') for r in rows]), 'unblinded evaluator')
            require(sum(r.get('truth') == 'real' for r in rows) == sum(r.get('truth') == 'decoy' for r in rows), 'unbalanced challenge')
            require(all(r.get('truth') in {'real', 'decoy'} and r.get('guess') in {'real', 'decoy'} for r in rows), 'invalid blind label')
            stats['accuracy'] = sum(r['truth'] == r['guess'] for r in rows) / n; passed = stats['accuracy'] <= criteria['blind_distinguishability_fraction_lte']
        elif metric in {'X-ENGAGEMENT', 'X-AWARE'}:
            expected = metric == 'X-AWARE'
            require(all(boolean(r, 'deception_aware') is expected for r in rows), 'awareness cohort mismatch')
            stats['engaged'] = sum(boolean(r, 'meaningful_interaction') for r in rows); stats['fraction'] = stats['engaged'] / n
            if expected: stats['recognized'] = sum(boolean(r, 'recognized') for r in rows)
            passed = True if expected else stats['fraction'] >= criteria['unaware_engagement_fraction_gte']
        else:
            raise CohortError('unimplemented locked metric')
        result['calculation_status'] = 'PASS' if passed else 'FAIL'
        if not passed: result['reason'] = 'observed threshold or required outcome failed; all attempts retained'
    except (CohortError, KeyError, TypeError, AttributeError, OverflowError) as error:
        result.update(calculation_status='FAIL', reason=str(error) if isinstance(error, CohortError) else 'invalid cohort schema')
    return result


def main():
    import argparse
    import json
    from pathlib import Path
    from chakravyuh.acceptance import read_json, digest
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('metric'); parser.add_argument('cohort', type=Path)
    args = parser.parse_args()
    try:
        result = evaluate(args.metric, read_json(args.cohort, max_bytes=64*1024*1024))
        result['cohort_sha256'] = digest(args.cohort)
    except Exception as error:
        result = {'calculation_status':'FAIL','product_acceptance':'INCOMPLETE','error_type':type(error).__name__}
    print(json.dumps(result, indent=2))
    return int(result['calculation_status'] != 'PASS')


if __name__ == '__main__': raise SystemExit(main())
