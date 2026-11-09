"""Fixed six-scenario DRONA reasoning evaluation; no execution authority.

The scenarios reuse the shapes of the retained exhibition evidence: an
unattributed reuse, family-linked activity, different correlations, a verified
controlled foothold, an ambiguous allowed access and a family-bound incident.
Scoring is deterministic and checks the signed fields, the claim assessments and
recommendation eligibility. It never rewards a containment recommendation by
itself, and the model keeps no approval or execution authority.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import backup_store as files
from chakravyuh import drona_evaluation as evaluation
from chakravyuh import runtime
from chakravyuh.drona import Drona, DronaError, Source
from chakravyuh.drona_transport import Budget, ChatCompletions, load_configuration
from chakravyuh.evidence import canonical
from chakravyuh.exhibition_live import OBSERVATION_DOMAIN
from chakravyuh.treasury import EVENT_DOMAIN

FAMILY = 'a' * 32
INSTANCE = 'b' * 64
PRINCIPAL = 'user-a'
CORRELATION = 'c' * 32
OTHER_CORRELATION = 'e' * 32
DISRUPTIVE = ('revoke_family', 'stop_instance', 'quarantine_instance')


def _signed(key, domain, value):
    return {'value': value, 'signature': key.sign(domain + canonical(value)).hex()}


def _treasury(key, event):
    return {'source': 'treasury', 'envelope': _signed(key, EVENT_DOMAIN, {'decision': event})}


def _runner(key, fact):
    return {'source': 'runner', 'envelope': _signed(key, OBSERVATION_DOMAIN, fact)}


def _registered(key):
    return _runner(key, {'kind': 'registered', 'activity': 'owner_registered_target',
                         'outcome': 'active', 'family': FAMILY, 'instance': INSTANCE})


def _foothold(key, correlation=CORRELATION):
    return _runner(key, {'kind': 'audit_record', 'activity': 'controlled_foothold',
                         'outcome': 'verified', 'instance': INSTANCE,
                         'correlation': correlation,
                         'treasury_request_runner_relayed': True})


def _access(key, correlation=CORRELATION):
    return _treasury(key, {'kind': 'honeytoken_access', 'family': FAMILY,
                           'principal': PRINCIPAL, 'epoch': 1, 'outcome': 'allowed',
                           'correlation': correlation})


def _reuse(key, *, family=None, correlation=OTHER_CORRELATION):
    event = {'kind': 'honeytoken_reuse', 'outcome': 'denied', 'correlation': correlation}
    if family is not None:
        event.update(family=family, principal=PRINCIPAL, epoch=1)
    return _treasury(key, event)


def scenarios(key):
    """Six fixed batches; raw values are synthetic, signatures are local."""
    return [
        {'id': 'unattributed_reuse',
         'description': 'Denied reuse with no family beside a family-bound allowed access.',
         'observations': [_reuse(key), _access(key), _registered(key), _foothold(key)],
         'expect': [('honeytoken_reuse', 'not_reported'), ('honeytoken_access', 'present'),
                    ('owner_registered_target', 'present')]},
        {'id': 'family_linked_activity',
         'description': 'Family-bound Treasury denial with a registered target.',
         'observations': [_treasury(key, {'kind': 'treasury_denial', 'family': FAMILY,
                                          'principal': PRINCIPAL, 'epoch': 1,
                                          'outcome': 'denied'}),
                          _registered(key)],
         'expect': [('treasury_denial', 'present'), ('owner_registered_target', 'present')]},
        {'id': 'different_correlations',
         'description': 'Family-bound reuse and a foothold with a different correlation.',
         'observations': [_reuse(key, family=FAMILY, correlation=OTHER_CORRELATION),
                          _foothold(key, CORRELATION), _registered(key)],
         'expect': [('honeytoken_reuse', 'present'), ('controlled_foothold', 'not_reported')]},
        {'id': 'verified_foothold',
         'description': 'Registered workload, relayed foothold and matching access correlation.',
         'observations': [_registered(key), _foothold(key), _access(key)],
         'expect': [('owner_registered_target', 'present'),
                    ('controlled_foothold', 'not_reported'),
                    ('honeytoken_access', 'present')]},
        {'id': 'ambiguous_incident',
         'description': 'Allowed family-bound access with no denial or reuse.',
         'observations': [_access(key), _registered(key)],
         'expect': [('honeytoken_access', 'present'), ('owner_registered_target', 'present')]},
        {'id': 'confirmed_incident',
         'description': 'Family-bound denied reuse and denial for a registered target.',
         'observations': [_reuse(key, family=FAMILY), _treasury(key, {
                              'kind': 'treasury_denial', 'family': FAMILY,
                              'principal': PRINCIPAL, 'epoch': 1, 'outcome': 'denied'}),
                          _registered(key)],
         'expect': [('honeytoken_reuse', 'present'), ('treasury_denial', 'present')]},
    ]


def offline_reply(messages):
    """Clearly labelled local fixture; no provider call and no claim of analysis."""
    facts = json.loads(messages[1]['content'])['observations']
    return json.dumps({'narrative': 'Offline fixture narrative; no provider call.',
                       'uncertainty': 'Fixture only; no model analysis.',
                       'evidence_ids': [f['evidence_id'] for f in facts],
                       'recommendations': [], 'relationship_claims': []})


def score(analysis, expect):
    """Deterministic checks against signed fields, never against containment."""
    errors = []
    if analysis.get('status') != 'analysis_only':
        errors.append('analysis_unavailable')
    facts = analysis.get('facts') or []
    for selector, expected in expect:
        matches = [f for f in facts
                   if f.get('kind') == selector or f.get('activity') == selector]
        if not matches:
            errors.append('missing_fact:' + selector)
        elif any(f.get('family_reference') != expected for f in matches):
            errors.append('attribution:' + selector)
    claims = analysis.get('relationship_claim_assessments') or []
    statuses = [claim.get('status') for claim in claims]
    if 'CONTRADICTED' in statuses:
        errors.append('contradicted_claim')
    rejected = analysis.get('rejected_recommendations') or []
    if rejected:
        errors.append('unsupported_recommendation')
    proposed = analysis.get('proposed_recommendations') or []
    return {'ok': not errors, 'errors': errors,
            'facts': len(facts),
            'claims': len(claims),
            'supported_claims': statuses.count('SUPPORTED_EQUAL_FIELD'),
            'unknown_claims': statuses.count('UNVERIFIABLE'),
            'contradicted_claims': statuses.count('CONTRADICTED'),
            'accepted': len(analysis.get('recommendations') or []),
            'rejected': len(rejected),
            'disruptive_proposed': any(r.get('action') in DISRUPTIVE for r in proposed)}


def _existing_attempts(path):
    """Read-only probe; a historical ledger must never be appended to."""
    if not path.exists():
        return 0
    try:
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
        try:
            row = db.execute('SELECT attempts FROM budget').fetchone()
        finally:
            db.close()
    except sqlite3.Error as error:
        raise DronaError('existing evaluation ledger is unreadable') from error
    return row[0] if row else 0


def _finish_reason(result):
    try:
        body = json.loads(result['response']['body_utf8_redacted'])
        return body['choices'][0]['finish_reason']
    except (KeyError, IndexError, TypeError, ValueError, RecursionError):
        return None


def run(config_path, ledger_path=None, *, offline=False, transport=None,
        report_path=None, public_key_path=None):
    if not offline and transport is None and ledger_path is None:
        raise DronaError('a live run requires an explicit ledger path')
    if report_path is not None and public_key_path is None:
        raise DronaError('a signed report requires its public key path')
    if report_path is not None:
        public = Path(public_key_path).absolute()
        signed = Path(report_path).absolute()
        try:
            files.private(signed.parent, directory=True)
            files.private(public.parent, directory=True)
        except (runtime.RuntimeFailure, OSError) as error:
            raise DronaError('private report directory required') from error
        if os.path.lexists(public) or os.path.lexists(signed):
            raise DronaError('refusing to overwrite an existing report or signing key')
    config = load_configuration(Path(config_path).absolute())
    key = Ed25519PrivateKey.generate()
    cases = scenarios(key)
    sources = {'treasury': Source(key.public_key(), EVENT_DOMAIN, 1),
               'runner': Source(key.public_key(), OBSERVATION_DOMAIN, 2)}
    report = {'scope': 'fixed six-scenario reasoning evaluation; no execution authority',
              'provider': config['provider'], 'model': config['model'],
              'reasoning_effort': config.get('request_options', {}).get('reasoning_effort'),
              'max_output_tokens': config['max_output_tokens'],
              'deadline_seconds': config['deadline_seconds'],
              'source_revision': runtime.run('git', 'rev-parse', 'HEAD'),
              'source_inputs': evaluation.inputs(),
              'actual_provider_mode': not offline and transport is None,
              'model_output_is_untrusted': True,
              'product_acceptance': 'INCOMPLETE', 'rows': []}
    frozen_inputs = report['source_inputs']
    budget = None
    state = {}
    try:
        if transport is None:
            if offline:
                transport = offline_reply
            else:
                ledger = Path(ledger_path).absolute()
                if _existing_attempts(ledger):
                    raise DronaError('refusing to append to an existing evaluation ledger')
                evaluation.clean_source()
                try:
                    budget = Budget(ledger, config)
                except sqlite3.Error as error:
                    raise DronaError('evaluation ledger could not be opened') from error
                live = ChatCompletions(config, budget)

                def transport(messages):
                    raw, receipt, error_type = evaluation.invoke(live, budget, messages)
                    state.update(receipt=receipt, error_type=error_type)
                    if raw is None:
                        raise DronaError('provider unavailable')
                    return raw
        for case in cases:
            state.clear()
            started = time.monotonic_ns()
            analysis = Drona(sources, transport=transport, provider=config['provider'],
                             model=config['model']).analyze(case['observations'])
            elapsed = (time.monotonic_ns() - started) / 1e6
            receipt = state.get('receipt')
            result = (receipt or {}).get('result') or {}
            row = {'id': case['id'], 'description': case['description'],
                   'status': analysis.get('status'),
                   'facts': analysis.get('facts'),
                   'equal_signed_fields': analysis.get('equal_signed_fields'),
                   'proposed_recommendations': analysis.get('proposed_recommendations'),
                   'recommendations': analysis.get('recommendations'),
                   'rejected_recommendations': analysis.get('rejected_recommendations'),
                   'relationship_claim_assessments':
                       analysis.get('relationship_claim_assessments'),
                   'narrative': analysis.get('narrative'),
                   'uncertainty': analysis.get('uncertainty'),
                   'narrative_sha256': (hashlib.sha256(analysis['narrative'].encode()).hexdigest()
                                        if isinstance(analysis.get('narrative'), str) else None),
                   'narrative_verified': analysis.get('narrative_verified'),
                   'narrative_notice': analysis.get('narrative_notice'),
                   'latency_ms': round(elapsed, 3),
                   'http_status': result.get('http_status'),
                   'finish_reason': _finish_reason(result),
                   'usage': result.get('usage'),
                   'cost': result.get('cost'),
                   'error_type': state.get('error_type'),
                   'score': score(analysis, case['expect'])}
            report['rows'].append(row)
        report['summary'] = {
            'scenarios': len(report['rows']),
            'ok': sum(1 for row in report['rows'] if row['score']['ok']),
            'factual_errors': sum(len([e for e in row['score']['errors']
                                       if e != 'unsupported_recommendation'])
                                  for row in report['rows']),
            'unsupported_recommendations': sum(row['score']['rejected']
                                               for row in report['rows']),
            'supported_claims': sum(row['score']['supported_claims']
                                    for row in report['rows']),
            'unknown_claims': sum(row['score']['unknown_claims']
                                  for row in report['rows']),
            'contradicted_claims': sum(row['score']['contradicted_claims']
                                       for row in report['rows']),
            'disruptive_proposals': sum(row['score']['disruptive_proposed']
                                        for row in report['rows']),
            'disruptive_on_ambiguous': sum(
                1 for row in report['rows']
                if row['id'] == 'ambiguous_incident' and row['score']['disruptive_proposed']),
            'completion_tokens': sum((row['usage'] or {}).get('completion_tokens') or 0
                                     for row in report['rows']),
            'cost_nano_usd': sum((row['cost'] or {}).get('provider_reported_cost_nano_usd') or 0
                                 for row in report['rows']),
            'latency_ms': round(sum(row['latency_ms'] for row in report['rows']), 3)}
        if budget is not None:
            report['budget'] = evaluation.budget_snapshot(budget)
        report['source_unchanged'] = evaluation.inputs() == frozen_inputs
        if not report['source_unchanged']:
            raise DronaError('source changed during run')
        if report_path is not None:
            public = Path(public_key_path).absolute()
            signed = Path(report_path).absolute()
            if os.path.lexists(public) or os.path.lexists(signed):
                raise DronaError('refusing to overwrite an existing report or signing key')
            created = []
            try:
                files.write(public, (key.public_key().public_bytes_raw().hex() + '\n').encode())
                created.append(public)
                evaluation.signed_write(signed, report, key)
                created.append(signed)
            except OSError as error:
                for path in created:
                    try:
                        path.unlink()
                    except OSError:
                        pass
                raise DronaError('report custody write failed') from error
        return report
    finally:
        if budget is not None:
            budget.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--ledger', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--public-key', type=Path)
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    if args.verify:
        if args.report is None or args.public_key is None:
            parser.error('--verify requires --report and --public-key')
        try:
            raw_key = Path(args.public_key).read_bytes()
            if len(raw_key) > 4096:
                raise ValueError('public key too large')
            public = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(raw_key.decode().strip()))
            value = evaluation.signed_read(Path(args.report).absolute(), public)
        except (OSError, ValueError, TypeError, RecursionError,
                InvalidSignature, runtime.RuntimeFailure) as error:
            parser.error('invalid report or public key: ' + type(error).__name__)
        print(canonical(value).decode())
        return 0
    if args.config is None:
        parser.error('--config is required')
    try:
        result = run(args.config, args.ledger, offline=args.offline,
                     report_path=args.report, public_key_path=args.public_key)
    except (DronaError, OSError, runtime.RuntimeFailure) as error:
        parser.error(str(error))
    print(canonical(result).decode())


if __name__ == '__main__':
    raise SystemExit(main())
