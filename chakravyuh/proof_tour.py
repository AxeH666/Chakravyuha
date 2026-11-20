"""Seven-layer proof-tour evidence packaging; no execution authority.

Each case names its requirement IDs, the existing producer that observes it,
the expected values and the evidence paths it claims. Packaging never runs a
scenario, approves, dispatches or repairs a missing observation: a field stays
``unknown`` until its native proof exists.

The seven-layer aggregate is separate from the guarded incident capture and
from the two standalone checks. A case is ``verified`` only when its source
report passes its own verdict gate, every expected field is present and equal,
and no source row is duplicated. A present but different value is ``failed``.
"""

SCHEMA = 1

WORKLOADS = {
    'exhibition': 'seven-layer-exhibition',
    'vault': 'independent-vault',
    'drona': 'exhibition-drona',
}

# A layer case is only as good as the report that produced it. These gates stop
# a FAIL report with intact layer rows from being packaged as seven successes.
SOURCE_GATES = {
    'exhibition': {
        'component_result': 'PASS',
        'checks.seven_layers_present': True,
        'checks.every_layer_effect_and_denial': True,
        'checks.legitimate_user_continuity': True,
        'checks.owned_fixtures_cleaned': True,
        'checks.source_clean': True,
        'checks.source_inputs_unchanged': True,
    },
    'vault': {'component_result': 'PASS'},
    'drona': {'component_result': 'PASS'},
}

ANY_PRESENT = object()
NONZERO_INT = object()


def _get(value, path):
    current = value
    for part in path.split('.'):
        if not isinstance(current, dict) or part not in current:
            return ANY_PRESENT
        current = current[part]
    return current


def _matches(observed, expected):
    if expected is NONZERO_INT:
        return type(observed) is int and observed != 0
    if expected is ANY_PRESENT:
        return (observed is not None and observed is not False
                and observed != '' and observed != [] and observed != {})
    if isinstance(expected, (tuple, set, frozenset)):
        return observed in expected
    if isinstance(expected, bool):
        return observed is expected
    if type(expected) is int:
        return type(observed) is int and observed == expected
    return observed == expected


def _gate_reasons(source_name, source):
    if not isinstance(source, dict):
        return ['source report missing']
    reasons = []
    for path, expected in SOURCE_GATES[source_name].items():
        value = _get(source, path)
        if value is ANY_PRESENT or not _matches(value, expected):
            reasons.append(path)
    return reasons


CASES = (
    {
        'case_id': 'L1-TREASURY-001',
        'layer': 1,
        'name': 'Poisoned Treasury',
        'requirements': ('L1-01', 'L1-02', 'L1-03'),
        'not_claimed': ('L1-04',),
        'producer': 'chakravyuh.exhibition.layer1_treasury',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.real_status': 200,
            'evidence.decoy_status': 403,
            'evidence.event_kind': 'honeytoken_reuse',
        },
        'scope': ('synthetic decoy token denied while the real token read is the '
                  'reachable protected control; attribution is runner-observed; '
                  'L1-04 session-alias/data-class facts are not in this record'),
    },
    {
        'case_id': 'L2-ESCAPE-001',
        'layer': 2,
        'name': 'Escape Barrier',
        'requirements': ('L2-01',),
        'not_claimed': ('L2-02', 'L2-03', 'L2-04'),
        'requirement_note': ('the case has one allowed observation after the '
                             'forbidden probe, not a measured before/after pair, '
                             'so L2-02 is not claimed'),
        'producer': 'chakravyuh.exhibition.layer2_escape',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.allowed_dns': 'resolved',
            'evidence.legitimate_status': 200,
            'evidence.forbidden': 'denied',
            'evidence.container_id': ANY_PRESENT,
        },
        'scope': ('guarded business-a workload; allowed reachability, prohibited '
                  'reachability and native reject counters; substitute-identity '
                  'refusal is a registry test, and no workload-stop claim is made'),
    },
    {
        'case_id': 'L3-PRESSURE-001',
        'layer': 3,
        'name': 'Pressure Shield',
        'requirements': ('L3-01', 'L3-03'),
        'not_claimed': ('L3-02', 'L3-04'),
        'requirement_note': ('the case observes the configured limit, OOM counters '
                             'and before/after status; L3-03 per-request '
                             'preservation, L3-04 display facts and L3-02 '
                             'continuity are outside it'),
        'producer': 'chakravyuh.exhibition.layer3_pressure',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'layer_scope': 'container-memory-limit-slice',
            'full_layer': False,
            'evidence.memory_limit': 134217728,
            'evidence.oom_kill_observed': True,
            'evidence.after_status': 200,
        },
        'scope': ('container memory-limit cancellation slice only; full_layer is '
                  'false; legitimate continuity during pressure is package 2, '
                  'not this case'),
    },
    {
        'case_id': 'L4-TRAP-001',
        'layer': 4,
        'name': 'Trap Chamber',
        'requirements': ('L4-01',),
        'not_claimed': ('L4-02', 'L4-03', 'L4-04'),
        'requirement_note': ('the case observes an isolated network namespace with '
                             'no external connectivity and the exact owned removal; '
                             'L4-01 benign authorized operation is the start/stop '
                             'lifecycle, not an application transaction, and stale '
                             'identity or neighbor non-disturbance are not in the '
                             'layer case'),
        'producer': 'chakravyuh.exhibition.layer4_trap',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.network': 'denied',
            'evidence.network_mode': 'none',
            'evidence.removed_action': 'removed',
            'evidence.uid': NONZERO_INT,
        },
        'scope': ('owned controlled-agent in an isolated network namespace with no '
                  'external connectivity (network_mode none), so egress is observed '
                  'as absence; the probe cannot distinguish policy denial from '
                  'unreachability, and protected paths are absent, not denied'),
    },
    {
        'case_id': 'L5-MIRRORS-001',
        'layer': 5,
        'name': 'Hall of Mirrors',
        'requirements': ('L5-01',),
        'not_claimed': ('L5-02', 'L5-03', 'L5-04'),
        'requirement_note': ('the case observes one eligible decoy response and the '
                             'real-path denial; cross-request coherence is not '
                             'claimed, and the ineligible route and expiry are '
                             'router tests'),
        'producer': 'chakravyuh.exhibition.layer5_mirrors',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.decoy_status': 200,
            'evidence.synthetic': True,
            'evidence.real_path_status': (403, 404),
            'evidence.authenticated': True,
        },
        'scope': ('routed synthetic world; coherent decoy content and a denied real '
                  'path prove record scoping for this fixture; the ineligible-route '
                  'case is a router test, not this layer case'),
    },
    {
        'case_id': 'L6-GATES-001',
        'layer': 6,
        'name': 'Rotating Gates',
        'requirements': ('L6-03',),
        'not_claimed': ('L6-01', 'L6-02', 'L6-04'),
        'requirement_note': ('the requirements document reuses L6-01/L6-02 for the '
                             'success and denial clauses; the case observes the '
                             'in-scope success and renewal but not the expired, '
                             'wrong-scope or old-session denials, so those IDs are '
                             'not claimed'),
        'producer': 'chakravyuh.exhibition.layer6_gates',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.allowed_status': 200,
            'evidence.denied_status': 403,
            'evidence.renewed_status': 200,
            'evidence.registry_state': 'revoked',
            'evidence.closed_operations': 0,
        },
        'scope': ('revoked-family denial and fresh-family renewal; expired, '
                  'wrong-scope and old-session denials are not asserted by a '
                  'dedicated test and are not claimed here; sibling continuity is '
                  'package 2'),
    },
    {
        'case_id': 'L7-WATCHMAN-001',
        'layer': 7,
        'name': 'Silent Watchman',
        'requirements': ('L7-01',),
        'not_claimed': ('L7-02', 'L7-03', 'L7-04'),
        'requirement_note': ('the case observes the allowed and denied audit rows; '
                             'the producer/domain/sequence/pin verification clause is '
                             'covered by the recorder tests, not this case'),
        'producer': 'chakravyuh.exhibition.layer7_watchman',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.allowed_status': 200,
            'evidence.denied_status': 403,
            'evidence.correlation': ANY_PRESENT,
        },
        'scope': ('allowed and denied sides both produce native audit rows; '
                  'wrong-pin, replay and absent-data cases live in the recorder '
                  'tests; explicit time inconsistency is not asserted'),
    },
    {
        'case_id': 'VAULT-001',
        'layer': None,
        'name': 'Independent Vault',
        'requirements': ('VAULT-01',),
        'not_claimed': (),
        'producer': 'chakravyuh.vault_probe.integration',
        'source': 'vault',
        'expected': {
            'component_result': 'PASS',
            'checks.exact_30_entry_decrypt_matrix': True,
            'checks.client_certificate_alone_does_not_grant_decrypt': True,
            'checks.100_revoked_tokens_cannot_decrypt': True,
            'checks.zero_observed_out_of_scope_plaintext_bytes': True,
            'checks.sources_unchanged_during_run': True,
        },
        'scope': ('authorized/denied pair on the same native Vault service; bearer '
                  'material is redacted; a reachable stolen internal leaf can repeat '
                  'the exact native action within the at-most-30-second window until '
                  'expiry or verified revocation'),
    },
    {
        'case_id': 'REMOTE-001',
        'layer': None,
        'name': 'Remote access neutralization',
        'requirements': ('REMOTE-01',),
        'not_claimed': (),
        'producer': 'chakravyuh.exhibition_drona.run',
        'source': 'drona',
        'expected': {
            'component_result': 'PASS',
            'cases.intrusion_neutralized.state': 'verified',
            'cases.intrusion_neutralized.outcome': 'INTRUSION_NEUTRALIZED',
            'cases.intrusion_neutralized.before_status': 200,
            'cases.intrusion_neutralized.after_status': 403,
            'cases.intrusion_neutralized.same_pid': True,
            'cases.intrusion_neutralized.process_running': True,
            'cases.intrusion_neutralized.after_record_returned': False,
            'cases.agent_instance_terminated.outcome': 'AGENT_INSTANCE_TERMINATED',
        },
        'scope': ('remote agent lost protected access while its process stayed '
                  'alive; a separate local termination case exists and is not '
                  'recast as a remote process kill'),
    },
)


def _source_row(case, sources):
    source = sources.get(case['source'])
    if not isinstance(source, dict):
        return None, False
    if case['source'] == 'exhibition':
        rows = [row for row in (source.get('layers') or [])
                if isinstance(row, dict) and row.get('layer') == case['layer']]
        if len(rows) > 1:
            return None, True
        return (rows[0] if rows else None), False
    return source, False


def source_summary(sources, hashes):
    """A reproducible redacted summary of the three producer reports."""
    sources = sources if isinstance(sources, dict) else {}
    hashes = hashes if isinstance(hashes, dict) else {}
    summary = {}
    for name in ('exhibition', 'vault', 'drona'):
        report = sources.get(name)
        if not isinstance(report, dict):
            summary[name] = {'component_result': None,
                             'raw_report_sha256': hashes.get(name)}
            continue
        checks = report.get('checks')
        remaining = report.get('cleanup_remaining')
        checks_total = len(checks) if isinstance(checks, dict) else None
        checks_failed = (sorted(name for name, value in checks.items()
                                if value is not True)
                         if isinstance(checks, dict) else None)
        cleanup_empty = None
        if isinstance(remaining, dict) and all(
                isinstance(row, dict) for row in remaining.values()):
            cleanup_empty = not any(value for row in remaining.values()
                                    for value in row.values())
        summary[name] = {
            'component_result': report.get('component_result'),
            'source_revision': report.get('source_revision'),
            'source_dirty': report.get('source_dirty'),
            'checks_total': checks_total,
            'checks_failed': checks_failed,
            'layers': len(report.get('layers') or []),
            'duration_ms': report.get('duration_ms'),
            'cleanup_remaining_empty': cleanup_empty,
            'raw_report_sha256': hashes.get(name),
        }
    return summary


def pack(sources, *, source_revision, captured_ns, run_id=None):
    """Build a per-case proof record; never fills a missing field with a guess."""
    sources = sources if isinstance(sources, dict) else {}
    cases = []
    for case in CASES:
        row, duplicate = _source_row(case, sources)
        gate = _gate_reasons(case['source'], sources.get(case['source']))
        observed, missing, mismatched = {}, [], []
        for path, expected in case['expected'].items():
            value = _get(row, path) if row is not None else ANY_PRESENT
            if value is ANY_PRESENT:
                missing.append(path)
                observed[path] = None
                continue
            observed[path] = value
            if not _matches(value, expected):
                mismatched.append(path)
        if duplicate:
            mismatched.append('duplicate source rows')
        if duplicate:
            status = 'failed'
        elif row is None:
            status = 'unknown'
        elif gate or mismatched:
            status = 'failed'
        elif missing:
            status = 'partial'
        else:
            status = 'verified'
        source = sources.get(case['source'])
        producer_run_id = source.get('run_id') if isinstance(source, dict) else None
        producer_revision = (source.get('source_revision')
                             if isinstance(source, dict) else None)
        cases.append({
            'case_id': case['case_id'],
            'layer': case['layer'],
            'name': case['name'],
            'requirements': list(case['requirements']),
            'not_claimed': list(case['not_claimed']),
            'requirement_note': case.get('requirement_note', ''),
            'producer': case['producer'],
            'source': case['source'],
            'workload': WORKLOADS[case['source']],
            'status': status,
            'scope': case['scope'],
            'expected': {path: ('present' if expected is ANY_PRESENT
                                else 'nonzero integer' if expected is NONZERO_INT
                                else list(expected) if isinstance(expected, (tuple, set))
                                else expected)
                         for path, expected in case['expected'].items()},
            'observed': observed,
            'missing': missing,
            'mismatched': mismatched,
            'source_gate_failed': gate,
            'provenance': {
                'producer': case['producer'],
                'source_revision': source_revision,
                'packaging_run_id': run_id,
                'producer_run_id': producer_run_id,
                'producer_source_revision': producer_revision,
                'captured_ns': captured_ns,
            },
        })
    counts = {name: sum(1 for case in cases if case['status'] == name)
              for name in ('verified', 'partial', 'failed', 'unknown')}
    return {
        'component': 'seven-layer-proof-tour',
        'schema': SCHEMA,
        'source_revision': source_revision,
        'captured_ns': captured_ns,
        'run_id': run_id,
        'cases': cases,
        'aggregate': dict(counts, total=len(cases),
                          all_verified=counts['verified'] == len(cases)),
        'limits': [
            'Each case maps to its existing producer; the packager never executes.',
            'A field is unknown until its native proof exists.',
            'A case cannot be verified when its source report fails its own gate.',
            'The seven-layer aggregate is separate from the guarded incident capture.',
            'The Pressure Shield case is the container memory-limit slice only.',
            'The Trap Chamber egress observation is absence, not a policy denial.',
            'The Vault and remote cases are separate evidence chains.',
            'Raw producer reports are retained privately and identified by SHA-256.',
            'The layer cases use the owned synthetic exhibition fixture.',
            'G14 and G16 remain failed and are separate from this tour.',
        ],
    }
