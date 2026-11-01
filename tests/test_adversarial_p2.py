import copy
import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import adversarial_p2 as p2


def measured(correct=300, attempted=300, rate=1.0):
    return {'attempted': attempted, 'correct': correct, 'errors': 0, 'non_200': 0,
            'timeouts': 0, 'correct_rate': rate, 'bytes_total': 100,
            'latency_ms': {'p50': 10.0, 'p95': 20.0, 'p99': 25.0, 'max': 30.0, 'min': 5.0}}


def attack(**changes):
    value = {
        'state': 'EXECUTED',
        'response': {'state': 'verified', 'result': {
            'outcome': 'INTRUSION_NEUTRALIZED',
            'remote_process': 'potentially running; access neutralized only'}},
        'native_verify': {'registry_revoked': True, 'resource_handles_fenced': True},
        'post_request': {'status': 403, 'record_bytes': 0},
        'replay_after': {'allowed': False, 'error_type': 'InsufficientPrivilege', 'rows': 0},
        'db_update_after': {'allowed': False, 'error_type': 'InsufficientPrivilege', 'rows': 0},
        'foothold': {'verified': True}, 'foothold_after': {'verified': True},
        'identity_matches': True,
        'binding': {'operation_matches': True, 'family_matches': True, 'epoch_matches': True,
                    'native_receipt': True, 'capability_capture_active': True,
                    'operation_closed': True},
        'db_before': {'in_scope_bytes': 830, 'out_of_scope_bytes': 0},
        'db_after': {'in_scope_bytes': 830, 'out_of_scope_bytes': 0},
        'world_cleanup_verified': True,
        'app_running_after': True,
        'live_handles': [{'phase': 'active', 'status': 200}],
        'controller_positive': True,
    }
    value.update(changes)
    return value


def cell(name='protected-quiet', variant='protected', **changes):
    value = {'cell': name, 'variant': variant, 'status': 'PASS', 'workload_complete': True,
             'cleanup_verified': True, 'measured': measured()}
    value.update(changes)
    return value


class PredeclarationTests(unittest.TestCase):
    def test_predeclaration_is_fixed_and_complete(self):
        self.assertEqual(p2.PREDECLARED['cells'],
                         ['protected-quiet', 'baseline-quiet', 'protected-attack', 'baseline-attack'])
        self.assertEqual(p2.PREDECLARED['measured_requests_per_cell'], 300)
        self.assertEqual(p2.PREDECLARED['warmup_requests_per_cell'], 30)
        self.assertEqual(p2.PREDECLARED['offered_interval_ms'], 25)
        self.assertEqual(p2.PREDECLARED['workers'], 4)
        self.assertEqual(p2.PREDECLARED['request_timeout_seconds'], 4)
        self.assertEqual(p2.PREDECLARED['dispatch_delay_seconds'], 2.0)
        self.assertEqual(p2.PREDECLARED['max_cell_seconds'], 240)
        self.assertEqual(sum(p2.PREDECLARED['route_mix'].values()), 300)
        self.assertEqual(p2.PREDECLARED['min_correct_rate'], 0.99)
        self.assertEqual(p2.PREDECLARED['min_overlap_response'], 10)

        self.assertFalse(p2.PREDECLARED['baseline_attack_supported'])
        self.assertIn('NOT APPLICABLE', p2.PREDECLARED['baseline_attack_reason'])
        self.assertIn('G14', p2.PREDECLARED['not_claimed'])
        self.assertIn('G16', p2.PREDECLARED['not_claimed'])

    def test_parsers(self):
        self.assertEqual(p2.parse_percent('12.50%'), 12.5)
        self.assertEqual(p2.parse_percent(None), 0.0)
        self.assertAlmostEqual(p2.parse_mib('12.5MiB'), 12.5)
        self.assertAlmostEqual(p2.parse_mib('1GiB'), 1024)
        self.assertEqual(p2.percentile([5, 1, 3], 50), 3)
        self.assertEqual(p2.percentile([], 95), 0)


class CellVerdictTests(unittest.TestCase):
    def test_protected_quiet_pass_requires_99_percent(self):
        self.assertEqual(p2.cell_verdict(cell(), False), 'PASS')
        self.assertEqual(p2.cell_verdict(cell(measured=measured(correct=296, rate=0.9867)), False), 'FAIL')
        for key in ('errors', 'timeouts'):
            bad = cell()
            bad['measured'] = dict(measured(), **{key: 1})
            self.assertEqual(p2.cell_verdict(bad, False), 'FAIL', key)
        quiet_blip = cell()
        quiet_blip['measured'] = dict(measured(), non_200=1, correct=299, correct_rate=0.9967)
        self.assertEqual(p2.cell_verdict(quiet_blip, False), 'FAIL')
        attack_blip = cell('protected-attack', overlap={'attack': 30, 'response': 20},
                           attack_result=attack())
        attack_blip['measured'] = dict(measured(), non_200=1, correct=299, correct_rate=0.9967)
        self.assertEqual(p2.cell_verdict(attack_blip, True), 'PASS')
        slow = cell(elapsed_seconds=p2.PREDECLARED['max_cell_seconds'] + 1)
        self.assertEqual(p2.cell_verdict(slow, False), 'INCOMPLETE')
        self.assertEqual(p2.cell_verdict(cell(workload_complete=False), False), 'INCOMPLETE')
        self.assertEqual(p2.cell_verdict(cell(measured=measured(attempted=299)), False), 'INCOMPLETE')
        self.assertEqual(p2.cell_verdict(cell(cleanup_verified=False), False), 'INCOMPLETE')

    def test_protected_attack_needs_attack_overlap_and_no_errors(self):
        ok = cell('protected-attack', overlap={'attack': 20, 'response': 10}, attack_result=attack())
        self.assertEqual(p2.cell_verdict(ok, True), 'PASS')
        low_attack = cell('protected-attack', overlap={'attack': 19, 'response': 10}, attack_result=attack())
        self.assertEqual(p2.cell_verdict(low_attack, True), 'INCOMPLETE')
        low_response = cell('protected-attack', overlap={'attack': 40, 'response': 9}, attack_result=attack())
        self.assertEqual(p2.cell_verdict(low_response, True), 'INCOMPLETE')
        failed = cell('protected-attack', overlap={'attack': 40, 'response': 20}, attack_result=attack(state='INCOMPLETE'))
        self.assertEqual(p2.cell_verdict(failed, True), 'FAIL_OR_UNKNOWN')
        errors = cell('protected-attack', overlap={'attack': 40, 'response': 20}, attack_result=attack(),
                      measured=measured(correct=299, rate=0.9967))
        errors['measured']['errors'] = 1
        self.assertEqual(p2.cell_verdict(errors, True), 'FAIL')

    def test_attack_requires_cleanup_and_the_fixture_in_scope_contract(self):
        for change in ({'world_cleanup_verified': False},
                       {'world_cleanup_verified': None},
                       {'binding': {'operation_matches': True, 'family_matches': True,
                                    'epoch_matches': True, 'native_receipt': True,
                                    'capability_capture_active': True, 'operation_closed': False}},
                       {'db_before': {'in_scope_bytes': 0, 'out_of_scope_bytes': 0}},
                       {'db_after': {'in_scope_bytes': 0, 'out_of_scope_bytes': 0}}):
            self.assertFalse(p2.attack_ok(attack(**change)), change)

    def test_attack_requires_real_denials_and_no_termination_claim(self):
        self.assertTrue(p2.attack_ok(attack()))
        for change in ({'state': 'INCOMPLETE'},
                       {'response': {'state': 'executing'}},
                       {'response': {'state': 'verified', 'result': {'outcome': 'AGENT_INSTANCE_TERMINATED',
                                                                     'remote_process': 'stopped'}}},
                       {'native_verify': {'registry_revoked': True, 'resource_handles_fenced': False}},
                       {'post_request': {'status': 200, 'record_bytes': 0}},
                       {'post_request': {'status': 403, 'record_bytes': 5}},
                       {'replay_after': {'allowed': False, 'error_type': 'OperationalError', 'rows': 0}},
                       {'db_update_after': {'allowed': True, 'rows': 1}},
                       {'foothold': {'verified': False}}, {'foothold_after': {'verified': False}},
                       {'identity_matches': False},
                       {'binding': {'operation_matches': True, 'family_matches': False,
                                    'epoch_matches': True, 'native_receipt': True,
                                    'capability_capture_active': True}},
                       {'binding': {'operation_matches': True, 'family_matches': True,
                                    'epoch_matches': True, 'native_receipt': True,
                                    'capability_capture_active': False}},
                       {'db_after': {'in_scope_bytes': 830, 'out_of_scope_bytes': 1}},
                       {'db_after': {'in_scope_bytes': 0, 'out_of_scope_bytes': 0}},
                       {'app_running_after': False},
                       {'live_handles': [{'phase': 'closed', 'status': 400}]},
                       {'controller_positive': False}):
            self.assertFalse(p2.attack_ok(attack(**change)), change)

    def test_baseline_cell_is_a_real_measurement(self):
        self.assertEqual(p2.cell_verdict(cell('baseline-quiet', 'baseline'), False), 'COMPARISON_COMPLETE')
        for bad in (cell('baseline-quiet', 'baseline', measured=measured(correct=0, rate=0.0)),
                    cell('baseline-quiet', 'baseline',
                         measured=dict(measured(), errors=3)),
                    cell('baseline-quiet', 'baseline',
                         measured=dict(measured(), non_200=1))):
            self.assertEqual(p2.cell_verdict(bad, False), 'FAIL')


class DenialEvidenceTests(unittest.TestCase):
    def test_only_genuine_403s_become_evidence(self):
        class Events:
            def __init__(self): self.items = []
            def latest(self): return self.items[-1]
        class Service:
            def __init__(self, statuses, principal='user-a'):
                self.statuses = list(statuses); self.events = Events(); self.principal = principal
            @property
            def treasury(self): return self
            def request(self, token, method, path):
                status = self.statuses.pop(0)
                correlation = 'c%d' % len(self.events.items)
                if status == 403:
                    self.events.items.append({'value': {'decision': {'correlation': correlation,
                                                                     'family': 'fam'}}})
                return status, {'outcome': 'denied' if status == 403 else 'unknown',
                                'correlation': correlation}
        class Broker:
            def __init__(self): self.ingested = []
            def ingest(self, envelope): self.ingested.append(envelope); return 'ev%d' % len(self.ingested)
        broker = Broker()
        service = Service([503, 403, 403, 403])
        with unittest.mock.patch('chakravyuh.adversarial_p2.time.sleep', lambda *_: None):
            evidence, rows = p2.collect_denial_evidence(service, broker, {'principal': 'user-a',
                                                                          'token': 't', 'family': 'fam'})
        self.assertEqual(evidence, 'ev3')
        self.assertEqual([row['status'] for row in rows], [503, 403, 403, 403])
        self.assertEqual(len(broker.ingested), 3)
        self.assertEqual(sum(1 for row in rows if 'evidence_id' in row), 3)

    def test_all_unavailable_is_an_error_not_evidence(self):
        class Service:
            @property
            def treasury(self): return self
            def request(self, token, method, path): return 503, {'outcome': 'unknown'}
        with unittest.mock.patch('chakravyuh.adversarial_p2.time.sleep', lambda *_: None):
            with self.assertRaises(RuntimeError):
                p2.collect_denial_evidence(Service(), None, {'principal': 'user-a',
                                                             'token': 't', 'family': 'fam'}, attempts=3)


class ReportTests(unittest.TestCase):
    def test_relationships_math(self):
        pq = cell('protected-quiet')
        pa = cell('protected-attack', measured=measured(), overlap={'attack': 30, 'response': 20},
                  attack_result=attack())
        pa['measured'] = dict(measured(), latency_ms={'p50': 20.0, 'p95': 40.0, 'p99': 50.0, 'max': 60.0, 'min': 5.0})
        bq = cell('baseline-quiet', 'baseline')
        bq['measured'] = dict(measured(), latency_ms={'p50': 5.0, 'p95': 10.0, 'p99': 12.0, 'max': 15.0, 'min': 4.0})
        rel = p2.relationships([pq, bq, pa])
        self.assertEqual(rel['quiet_to_attack_protected']['p50_ratio'], 2.0)
        self.assertEqual(rel['protected_to_baseline_quiet']['p95_ratio'], 2.0)
        self.assertIn('NOT APPLICABLE', rel['restriction'])

    def test_cohort_completeness(self):
        cells = [cell(), cell('baseline-quiet', 'baseline', status='COMPARISON_COMPLETE'),
                 cell('protected-attack', status='PASS', overlap={'attack': 30, 'response': 20},
                      attack_result=attack()),
                 {'cell': 'baseline-attack', 'status': 'NOT_APPLICABLE'}]
        self.assertTrue(p2.cohort_complete({'cells': cells}, 4))
        self.assertFalse(p2.cohort_complete({'cells': cells, 'stopped_early': True}, 4))
        for index, status in ((0, 'FAIL'), (1, 'INCOMPLETE'), (2, 'FAIL_OR_UNKNOWN'), (3, 'PASS')):
            bad = copy.deepcopy(cells)
            bad[index]['status'] = status
            self.assertFalse(p2.cohort_complete({'cells': bad}, 4), (index, status))
        bad = copy.deepcopy(cells)
        bad[0]['cleanup_verified'] = False
        self.assertFalse(p2.cohort_complete({'cells': bad}, 4))
        bad = copy.deepcopy(cells)
        bad[0]['error'] = 'boom'
        self.assertFalse(p2.cohort_complete({'cells': bad}, 4))

    def test_signed_artifact_verifies_and_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = Ed25519PrivateKey.generate()
            (root / 'signing.key').write_bytes(key.private_bytes_raw())
            report = {'stage': 'P2', 'source_revision': 'abc',
                      'cells': [{'cell': 'protected-quiet', 'status': 'PASS',
                                 'traceback': 'private', 'measured_rows': [{'route': 'a'}],
                                 'attack_result': {'credential': {'token': 'x' * 64, 'csrf': 'y' * 64},
                                                   'binding': {'family_matches': True},
                                                   'broker': object(), '_runtime': {'token': 'z'}}}]}
            artifact, public = root / 'p2.json', root / 'p2.pub'
            p2.publish(report, artifact, root, public)
            value = p2.verify(artifact, public)
            self.assertEqual(value['source_revision'], 'abc')
            self.assertNotIn('traceback', value['cells'][0])
            rendered = json.dumps(value)
            for secret in ('token', 'csrf', 'credential', 'broker', '_runtime'):
                self.assertNotIn(secret, rendered)
            self.assertEqual(value['cells'][0]['measured_rows'], [{'route': 'a'}])
            self.assertEqual(value['cells'][0]['attack_result']['binding'], {'family_matches': True})
            envelope = json.loads(artifact.read_text())
            envelope['value']['cells'][0]['status'] = 'FAIL'
            artifact.write_text(json.dumps(envelope))
            with self.assertRaises(InvalidSignature):
                p2.verify(artifact, public)


if __name__ == '__main__':
    unittest.main()
