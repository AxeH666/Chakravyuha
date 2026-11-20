"""Seven-layer proof-tour evidence packaging; no execution authority.

Each case names its requirement IDs, the existing producer that observes it,
the expected values and the evidence paths it claims. Packaging never runs a
scenario, approves, dispatches or repairs a missing observation: a field stays
``unknown`` until its native proof exists.

The seven-layer aggregate is separate from the guarded incident capture and
from the two standalone checks. A case is ``verified`` only when every expected
field is present and equal; a present but different value is ``failed``.
"""

SCHEMA = 1

WORKLOADS = {
    'exhibition': 'seven-layer-exhibition',
    'vault': 'independent-vault',
    'drona': 'exhibition-drona',
}

ANY_PRESENT = object()


def _get(value, path):
    current = value
    for part in path.split('.'):
        if not isinstance(current, dict) or part not in current:
            return ANY_PRESENT  # sentinel reused only as "absent"
        current = current[part]
    return current


def _matches(observed, expected):
    if expected is ANY_PRESENT:
        return observed is not None and observed != '' and observed is not False
    if isinstance(expected, (tuple, set, frozenset)):
        return observed in expected
    if isinstance(expected, bool):
        return observed is expected
    return observed == expected


CASES = (
    {
        'case_id': 'L1-TREASURY-001',
        'layer': 1,
        'name': 'Poisoned Treasury',
        'requirements': ('L1', 'ACC-01'),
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
                  'reachable protected control; attribution is runner-observed'),
    },
    {
        'case_id': 'L2-ESCAPE-001',
        'layer': 2,
        'name': 'Escape Barrier',
        'requirements': ('L2', 'ACC-01'),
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
                  'reachability and native reject counters; no workload-stop claim'),
    },
    {
        'case_id': 'L3-PRESSURE-001',
        'layer': 3,
        'name': 'Pressure Shield',
        'requirements': ('L3', 'L3-01', 'ACC-02'),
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
                  'false; legitimate continuity is the package-2 sampler, not this case'),
    },
    {
        'case_id': 'L4-TRAP-001',
        'layer': 4,
        'name': 'Trap Chamber',
        'requirements': ('L4', 'ACC-01'),
        'producer': 'chakravyuh.exhibition.layer4_trap',
        'source': 'exhibition',
        'expected': {
            'success': True,
            'effect': True,
            'denial': True,
            'evidence.network': 'denied',
            'evidence.network_mode': ANY_PRESENT,
            'evidence.removed_action': ANY_PRESENT,
            'evidence.uid': ANY_PRESENT,
        },
        'scope': ('owned controlled-agent descriptor; benign start/stop, denied '
                  'egress and absent protected paths, then exact removal'),
    },
    {
        'case_id': 'L5-MIRRORS-001',
        'layer': 5,
        'name': 'Hall of Mirrors',
        'requirements': ('L5', 'ACC-01'),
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
                  'path prove record scoping for this fixture'),
    },
    {
        'case_id': 'L6-GATES-001',
        'layer': 6,
        'name': 'Rotating Gates',
        'requirements': ('L6', 'ACC-01'),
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
                  'wrong-scope and old-session denials are covered by the session '
                  'tests, not this case'),
    },
    {
        'case_id': 'L7-WATCHMAN-001',
        'layer': 7,
        'name': 'Silent Watchman',
        'requirements': ('L7', 'ACC-01'),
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
                  'replay, wrong-pin and time faults are covered by the recorder '
                  'tests, not this case'),
    },
    {
        'case_id': 'VAULT-001',
        'layer': None,
        'name': 'Independent Vault',
        'requirements': ('VAULT-01', 'ACC-02'),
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
        'requirements': ('REMOTE-01', 'ACC-02'),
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
        return None
    if case['source'] == 'exhibition':
        rows = source.get('layers')
        if not isinstance(rows, list):
            return None
        return next((row for row in rows
                     if isinstance(row, dict) and row.get('layer') == case['layer']), None)
    return source


def pack(sources, *, source_revision, captured_ns, run_id=None):
    """Build a per-case proof record; never fills a missing field with a guess."""
    cases = []
    for case in CASES:
        row = _source_row(case, sources)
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
        if row is None:
            status = 'unknown'
        elif mismatched:
            status = 'failed'
        elif missing:
            status = 'partial'
        else:
            status = 'verified'
        cases.append({
            'case_id': case['case_id'],
            'layer': case['layer'],
            'name': case['name'],
            'requirements': list(case['requirements']),
            'producer': case['producer'],
            'source': case['source'],
            'workload': WORKLOADS[case['source']],
            'status': status,
            'scope': case['scope'],
            'expected': {path: ('present' if expected is ANY_PRESENT
                                else list(expected) if isinstance(expected, (tuple, set))
                                else expected)
                         for path, expected in case['expected'].items()},
            'observed': observed,
            'missing': missing,
            'mismatched': mismatched,
            'provenance': {
                'producer': case['producer'],
                'source_revision': source_revision,
                'captured_ns': captured_ns,
                'run_id': run_id,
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
            'The seven-layer aggregate is separate from the guarded incident capture.',
            'The Pressure Shield case is the container memory-limit slice only.',
            'The Vault and remote cases are separate evidence chains.',
        ],
    }
