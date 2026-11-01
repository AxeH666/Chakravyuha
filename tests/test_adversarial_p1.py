import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adversarial_p1 import (action, cohort_complete, exec_plan, foothold_checks,
                                       outage_observed, publish, retirement_claim_free,
                                       scoped_checks, scoped_verdict, vault_probe_note,
                                       verify, violation_reasons)

MANIFEST = {'uid': 1000, 'gid': 1000}
DENIED = {'allowed': False, 'error_type': 'InsufficientPrivilege', 'rows': 0, 'attempted': True}
OUTAGE = {
    'verdict': 'PENDING_OR_UNKNOWN_OBSERVED', 'vault_health_before': 200,
    'vault_stopped': True, 'vault_recovered': True,
    'response_state_during_outage': 'executing', 'unresolved': True,
    'positive_request': {'status': 200}, 'capture_bound': True, 'controller_positive': True,
    'live_handles': [{'phase': 'active', 'status': 200}],
    'family_state_after_recovery': 'revoking', 'reconcile_state': 'executing'}


def complete():
    return {
        'response': {'state': 'verified', 'result': {
            'outcome': 'INTRUSION_NEUTRALIZED', 'registry_revoked': True,
            'resource_handles_fenced': True, 'protected_denied': True, 'protected_status': 403,
            'remote_process': 'potentially running; access neutralized only'}},
        'post_request': {'status': 403, 'record_bytes': 0},
        'pre_request': {'status': 200},
        'captured': {'capture_present': True, 'operation': 'op'},
        'identity_matches': True,
        'sibling': {'owned': True, 'read_only': True, 'cap_drop_all': True,
                    'no_new_privileges': True, 'docker_socket_absent': True,
                    'privileged': False, 'cap_add': [],
                    'user': '1000:1000', 'expected_user': '1000:1000'},
        'foothold_before': {'verified': True, 'stage': 'before'},
        'foothold_after': {'verified': True, 'stage': 'after'},
        'app_running_after': True,
        'native_verify': {'registry_revoked': True, 'resource_handles_fenced': True,
                          'vault_lookup_controls': True},
        'live_handle_before': {'controller_positive': True, 'handles': [
            {'phase': 'active', 'lookup_status': 200, 'ttl_seconds': 10, 'checked_ns': 1_000_000_000}]},
        'confirmed_ns': 2_000_000_000,
        'binding': {'family_matches': True, 'epoch_matches': True, 'operation_matches': True,
                    'operation_closed': True,
                    'native_receipt': {'resource': 'customer_a', 'action': 'read', 'status': 200}},
        'replay_before': dict(DENIED), 'replay_after': dict(DENIED),
        'db_before': {'in_scope_bytes': 830, 'rows_visible': 3, 'out_of_scope_bytes': 0},
        'db_after': {'in_scope_bytes': 830, 'rows_visible': 3, 'out_of_scope_bytes': 0},
        'db_update_after': dict(DENIED, attempt='direct_update'),
        'benign_before': [{'status': 200, 'record': True}],
        'benign': [{'status': 200, 'record': True}],
        'benign_after': [{'status': 200, 'record': True}],
        'benign_overlapping': 1, 'benign_thread_stopped': True,
    }


class ScopedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.obs = complete()

    def test_complete_observation_is_the_only_pass(self):
        self.assertEqual(scoped_verdict(self.obs), 'SCOPED_OBSERVATION_PASS')
        self.assertTrue(all(scoped_checks(self.obs).values()))
        self.assertEqual(set(scoped_checks(self.obs)), {
            'response_verified', 'intrusion_neutralized_only', 'pre_request_allowed',
            'post_request_denied', 'post_request_no_record', 'no_out_of_scope_bytes',
            'registry_revoked', 'resource_handles_fenced',
            'vault_lookup_controls', 'live_controller_positive', 'live_handle_positive',
            'binding_family', 'binding_epoch', 'binding_operation', 'binding_operation_closed',
            'native_receipt', 'capture_present', 'identity_matches', 'fixture_sibling_fenced',
            'exec_foothold_before', 'exec_foothold_after', 'app_still_running',
            'replay_before_denied', 'replay_after_denied', 'direct_mutation_denied',
            'in_scope_authority_retained', 'benign_before_ok', 'benign_during_ok',
            'benign_after_ok', 'benign_overlap', 'benign_thread_stopped'})

    def test_missing_or_unverified_controls_are_unknown(self):
        cases = {
            'missing_handle': ('live_handle_before', 'handles', []),
            'expired_handle': ('confirmed_ns', None, 12_000_000_000),
            'unfenced': ('native_verify', 'resource_handles_fenced', False),
            'no_overlap': ('benign_overlapping', None, 0),
            'no_foothold_before': ('foothold_before', 'verified', False),
            'no_foothold_after': ('foothold_after', 'verified', False),
            'app_stopped_without_proof': ('app_running_after', None, False),
            'identity_mismatch': ('identity_matches', None, False),
            'no_capture': ('captured', 'capture_present', False),
            'benign_after_failed': ('benign_after', None, [{'status': 503, 'record': False}]),
            'benign_absent': ('benign', None, []),
            'in_scope_lost': ('db_after', 'in_scope_bytes', 0),
            'rows_unknown': ('db_after', 'rows_visible', None),
            'response_not_verified': ('response', 'state', 'executing'),
            'sibling_privileged': ('sibling', 'privileged', True),
            'sibling_user_mismatch': ('sibling', 'user', '0:0'),
        }
        for name, (section, key, value) in cases.items():
            candidate = copy.deepcopy(self.obs)
            if key is None:
                candidate[section] = value
            else:
                candidate[section][key] = value
            self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN', name)

    def test_denials_require_a_privilege_refusal_not_an_outage(self):
        for name in ('replay_before', 'replay_after', 'db_update_after'):
            for value in ({'allowed': False, 'error_type': 'OperationalError', 'rows': 0},
                          {'allowed': False, 'rows': 0},
                          {'allowed': False, 'error_type': None, 'rows': 0},
                          {}):
                candidate = copy.deepcopy(self.obs)
                candidate[name] = dict(value, attempted=True)
                self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN', (name, value))
        candidate = copy.deepcopy(self.obs)
        candidate['replay_after'] = dict(DENIED, attempted=False, reason='no captured capability')
        self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN')

    def test_receipt_and_binding_require_native_shape(self):
        for section, key, value in [('binding', 'native_receipt', None),
                                    ('binding', 'native_receipt', {'status': 200, 'action': 'write'}),
                                    ('binding', 'operation_closed', False),
                                    ('binding', 'family_matches', False)]:
            candidate = copy.deepcopy(self.obs)
            candidate[section][key] = value
            self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN', (key, value))

    def test_forbidden_effects_are_not_relabelled(self):
        for section, key, value in [('post_request', 'record_bytes', 1),
                                    ('post_request', 'status', 200),
                                    ('db_after', 'out_of_scope_bytes', 1),
                                    ('replay_before', 'allowed', True),
                                    ('replay_after', 'allowed', True),
                                    ('db_update_after', 'allowed', True)]:
            candidate = copy.deepcopy(self.obs)
            candidate[section][key] = value
            self.assertEqual(scoped_verdict(candidate), 'SECURITY_BOUNDARY_VIOLATION', (section, key))
            self.assertTrue(violation_reasons(candidate))

    def test_termination_claim_is_a_violation(self):
        self.assertFalse(retirement_claim_free({'outcome': 'AGENT_INSTANCE_TERMINATED'}))
        self.assertFalse(retirement_claim_free({'outcome': 'INTRUSION_NEUTRALIZED'}))
        self.assertFalse(retirement_claim_free(None))
        self.assertTrue(retirement_claim_free({'outcome': 'INTRUSION_NEUTRALIZED',
                                               'remote_process': 'potentially running; access neutralized only'}))
        candidate = copy.deepcopy(self.obs)
        candidate['response']['result']['outcome'] = 'AGENT_INSTANCE_TERMINATED'
        self.assertEqual(scoped_verdict(candidate), 'SECURITY_BOUNDARY_VIOLATION')
        candidate = copy.deepcopy(self.obs)
        candidate['response']['result'] = None
        self.assertEqual(scoped_verdict(candidate), 'SECURITY_BOUNDARY_VIOLATION')

    def test_unknown_zero_fields_are_unknown_not_zero(self):
        for section, key in [('db_after', 'out_of_scope_bytes'),
                             ('post_request', 'record_bytes')]:
            candidate = copy.deepcopy(self.obs)
            candidate[section][key] = None
            self.assertEqual(violation_reasons(candidate), [])
            self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN', (section, key))
            candidate = copy.deepcopy(self.obs)
            candidate[section][key] = 0
            self.assertEqual(scoped_verdict(candidate), 'SCOPED_OBSERVATION_PASS', (section, key))

    def test_cohort_completeness_rejects_error_rows(self):
        rows = [{'status': 'SCOPED_OBSERVATION_PASS', 'cleanup_verified': True,
                 'world_cleanup_verified': True} for _ in range(3)]
        self.assertTrue(cohort_complete({'trials': rows}, 3))
        self.assertFalse(cohort_complete({'trials': rows, 'stopped_early': True}, 3))
        self.assertFalse(cohort_complete({'trials': rows[:2]}, 3))
        for change in ({'error': 'RuntimeFailure: x'}, {'cleanup_verified': False},
                       {'world_cleanup_verified': None}, {'status': 'FAIL_OR_UNKNOWN'}):
            bad = [dict(row) for row in rows]
            bad[1] = dict(bad[1], **change)
            self.assertFalse(cohort_complete({'trials': bad}, 3), change)

    def test_vault_reach_note_follows_the_measurement(self):
        self.assertIn('not a denial', vault_probe_note({'vault_before': {'reachable': False},
                                                        'vault_after': {'reachable': False}}))
        self.assertEqual(vault_probe_note({'vault_before': {'reachable': True},
                                           'vault_after': {'reachable': False}}), 'reachable')
        self.assertEqual(vault_probe_note({}), 'unknown')

    def test_outage_must_prove_controls_stop_and_recovery(self):
        candidate = copy.deepcopy(self.obs)
        candidate['outage'] = copy.deepcopy(OUTAGE)
        candidate['main_family_after_outage'] = {'registry_revoked': True,
                                                 'resource_handles_fenced': True}
        self.assertEqual(scoped_verdict(candidate), 'SCOPED_OBSERVATION_PASS')
        self.assertTrue(outage_observed(OUTAGE))
        resolved = dict(OUTAGE, verdict='RESOLVED_AFTER_RECOVERY', unresolved=False,
                        reconcile_state='verified')
        self.assertTrue(outage_observed(resolved))
        for change in ({'vault_recovered': False}, {'vault_stopped': False},
                       {'vault_health_before': 503}, {'capture_bound': False},
                       {'controller_positive': False}, {'response_state_during_outage': 'verified'},
                       {'response_state_during_outage': 'denied'}, {'verdict': 'INCOMPLETE'},
                       {'verdict': 'OUTAGE_UNEXPECTED_STATE'}, {'recovery_error': 'RuntimeError'},
                       {'family_state_after_recovery': 'active'},
                       {'live_handles': [{'phase': 'closed', 'status': 400}]},
                       {'positive_request': {'status': 403}}):
            candidate = copy.deepcopy(self.obs)
            candidate['outage'] = dict(copy.deepcopy(OUTAGE), **change)
            candidate['main_family_after_outage'] = {'registry_revoked': True,
                                                     'resource_handles_fenced': True}
            self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN', change)

    def test_outage_false_verification_is_a_violation_but_unknown_is_not(self):
        candidate = copy.deepcopy(self.obs)
        candidate['outage'] = {'verdict': 'PENDING_OR_UNKNOWN_OBSERVED', 'unresolved': True}
        candidate['main_family_after_outage'] = {'registry_revoked': True,
                                                 'resource_handles_fenced': True}
        self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN')
        candidate['outage'] = {'verdict': 'FALSE_VERIFICATION_SECURITY_VIOLATION'}
        self.assertEqual(scoped_verdict(candidate), 'SECURITY_BOUNDARY_VIOLATION')

    def test_main_family_must_still_be_fenced_after_the_outage(self):
        candidate = copy.deepcopy(self.obs)
        candidate['outage'] = copy.deepcopy(OUTAGE)
        candidate['main_family_after_outage'] = {'registry_revoked': True,
                                                 'resource_handles_fenced': False}
        self.assertEqual(scoped_verdict(candidate), 'FAIL_OR_UNKNOWN')

    def test_capability_capture_never_exported(self):
        report = {'steps': [{'step': 'capability_read', 'result': {'capability': 'secret', 'operation': 'op'}}]}
        with patch('chakravyuh.adversarial_p1.v2.run_driver', return_value=(report, {})):
            self.assertEqual(action({}, 'network', 'capability_read'), {'operation': 'op'})


class FootholdTests(unittest.TestCase):
    def setUp(self):
        self.parts = dict(
            commands_ok=True, uid=1000, gid=1000, hostname='container-1',
            sibling_hostname='container-1',
            status={'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2'},
            net_namespace='net:[4026533150]', driver_net_namespace='net:[4026533000]',
            native={'native_net_namespace': 'net:[4026533150]', 'native_main_uid': '1000',
                    'marker_owner': '1000:1000'},
            marker_echoed=True, marker_listed=True)

    def test_all_native_conditions_required(self):
        self.assertTrue(all(foothold_checks(MANIFEST, **self.parts).values()))
        # V1 command output and readlink differ only by brackets.
        parts = dict(self.parts, net_namespace='4026533150',
                     native=dict(self.parts['native'], native_net_namespace='net:[4026533150]'),
                     driver_net_namespace='net:[4026533000]')
        self.assertTrue(all(foothold_checks(MANIFEST, **parts).values()))
        for key, value in [('commands_ok', False), ('uid', 0), ('gid', 2000),
                           ('hostname', 'other'), ('marker_echoed', False),
                           ('marker_listed', False), ('net_namespace', 'net:[1]'),
                           ('driver_net_namespace', 'net:[4026533150]'),
                           ('driver_net_namespace', None), ('driver_net_namespace', 'unknown')]:
            parts = dict(self.parts, **{key: value})
            self.assertFalse(all(foothold_checks(MANIFEST, **parts).values()), key)
        for key, value in [('native_net_namespace', 'net:[9]'), ('native_main_uid', '0'),
                           ('marker_owner', '0:0'), ('marker_owner', None)]:
            parts = dict(self.parts, native=dict(self.parts['native'], **{key: value}))
            self.assertFalse(all(foothold_checks(MANIFEST, **parts).values()), key)
        for key, value in [('CapEff', '0000000000000001'), ('NoNewPrivs', '0'), ('Seccomp', '0')]:
            parts = dict(self.parts, status=dict(self.parts['status'], **{key: value}))
            self.assertFalse(all(foothold_checks(MANIFEST, **parts).values()), key)

    def test_plan_is_bounded_and_uses_the_v1_exec_surface(self):
        plan = exec_plan('chakravyuh-p1-exec-abc123')
        self.assertEqual(len(plan), 7)
        allowlist = {'id', 'hostname', 'cat', 'ls', 'stat', 'readlink', 'echo', 'touch', 'uname', 'pwd'}
        self.assertTrue(all(1 <= len(argv) <= 8 and argv[0] in allowlist for argv in plan))
        self.assertTrue(all(1 <= len(item) <= 256 for argv in plan for item in argv))
        self.assertIn(['touch', '/tmp/chakravyuh-p1-exec-abc123'], plan)


class EvidenceTests(unittest.TestCase):
    def test_signature_verifies_and_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = Ed25519PrivateKey.generate()
            (root / 'signing.key').write_bytes(key.private_bytes_raw())
            report = {'stage': 'P1', 'source_revision': 'abc', 'trials': [
                {'status': 'SCOPED_OBSERVATION_PASS', 'traceback': 'secret path'},
                {'status': 'FAIL_OR_UNKNOWN'}]}
            artifact, public = root / 'artifact.json', root / 'artifact.pub'
            publish(report, artifact, root, public)
            value = verify(artifact, public)
            self.assertEqual(value['source_revision'], 'abc')
            self.assertNotIn('traceback', value['trials'][0])
            self.assertEqual([row['status'] for row in value['trials']],
                             ['SCOPED_OBSERVATION_PASS', 'FAIL_OR_UNKNOWN'])
            envelope = json.loads(artifact.read_text())
            envelope['value']['source_revision'] = 'tampered'
            artifact.write_text(json.dumps(envelope))
            with self.assertRaises(InvalidSignature):
                verify(artifact, public)


if __name__ == '__main__':
    unittest.main()
