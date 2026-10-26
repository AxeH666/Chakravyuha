"""Read-only differential on retained cohorts; run with PYTHONPATH=. .venv/bin/python.

This replays evidence, not containers. It does not establish new native acceptance.
"""
import copy
import hashlib
import json
from pathlib import Path
import subprocess

from chakravyuh import scorecard

ROOT = Path.cwd()
BASE = 'b61d9188859869ea8bf0cf72d56ea4cddc0cebc6'
old_bytes = subprocess.check_output(['git', 'show', BASE + ':chakravyuh/scorecard.py'])
old = {'__name__': 'historical_scorecard'}
exec(compile(old_bytes, BASE + ':chakravyuh/scorecard.py', 'exec'), old)
entries = [
    dict(id='policy-v2', path='docs/evidence/pr22-supervisor-v2-diagnostic.json.gz',
         revision='aafd7a11a5a0919d1690f031954d3fe299763a1f', policy=scorecard.SUPERVISOR_POLICY_V2),
    dict(id='policy-v3', path='docs/evidence/response-policy-v3-qualification/supervisor/child.json.gz',
         revision='be7f2de1f14fc23535bb66e491710e46e003451e', policy=scorecard.SUPERVISOR_POLICY_V3),
]
# The public catalogues pin these paths; compare immutable committed bytes too.
results = []
for entry in entries:
    raw = (ROOT / entry['path']).read_bytes()
    assert raw == subprocess.check_output(['git', 'show', BASE + ':' + entry['path']])
    import gzip
    report = scorecard.document(gzip.decompress(raw))
    source_count = scorecard.verify_source(report, entry['revision'], {})
    before = old['native_supervisor'](report)
    after = scorecard.native_supervisor(report, expected_policy=entry['policy'])
    assert all(before[k]['successes'] == after[k]['successes'] == n
               for k, n in [('local', 100), ('remote', 100), ('benign', 500)])
    mutations = []
    for authority in ['none', 'deterministic_policy', None]:
        altered = copy.deepcopy(report)
        altered['remote'][0]['result']['approval_authority'] = authority
        b = old['native_supervisor'](altered)['remote']
        a = scorecard.native_supervisor(altered, expected_policy=entry['policy'])['remote']
        expected = 100 if entry['id'] == 'policy-v2' and authority == 'deterministic_policy' else 99
        assert b['successes'] == 100 and a['successes'] == expected and a['attempted'] == 100
        mutations.append(dict(first_remote_reported_authority=authority, before=b, after=a))
    results.append(dict(**entry, artifact_sha256=scorecard.sha(raw), source_inputs_verified=source_count,
                        original_before=before, original_after=after, synthetic_mutations=mutations))
previous = old['build']()
current = scorecard.build()
assert previous['gates'] == current['gates']
assert current['product_acceptance'] == 'INCOMPLETE' and not current['release_ready']
print(json.dumps(dict(schema='scorecard-policy-differential-v1', status='PASS',
    scope='Author read-only reconciliation of retained native artifacts and synthetic mutations. No new native execution; no independent custody or operator-signature re-verification.',
    prior_evaluator_revision=BASE, prior_evaluator_sha256=hashlib.sha256(old_bytes).hexdigest(),
    current_evaluator_sha256=scorecard.sha((ROOT / 'chakravyuh/scorecard.py').read_bytes()),
    program_sha256=scorecard.sha(Path(__file__).read_bytes()),
    original_historical_gates_unchanged=True,
    historical_gates={g['id']:g['status'] for g in current['gates']},
    product_acceptance=current['product_acceptance'], cohorts=results), indent=2))
