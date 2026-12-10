import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import registry
from chakravyuh.evidence import digest
from tools.twenty_guarded_response import registered_revision, verify_successor
from tools import twenty_guarded_response
from tools.twenty_origin_guard import RESPONSE_ROLES, expected


class GuardedResponseTests(unittest.TestCase):
    def test_site_response_flag_reaches_guarded_workspace(self):
        attempt = Mock(value={'registration_sha256': 'a' * 64})
        owner = Ed25519PrivateKey.generate()
        with (patch.object(twenty_guarded_response, 'registered_revision'),
              patch.object(twenty_guarded_response, 'GuardedPrincipals'),
              patch.object(twenty_guarded_response, 'private_json'),
              patch.object(twenty_guarded_response, 'exercise_response') as runner):
            twenty_guarded_response.exercise(Path('.'), {}, {}, attempt, Mock(), owner, {}, site_response=True)
        self.assertIs(runner.call_args.kwargs['site_response'], True)

    def test_predecessor_and_archived_successor_require_the_exact_signed_envelopes(self):
        key = Ed25519PrivateKey.generate()
        fixture = {'owner': 'owner', 'project': 'project', 'deployment_id': '1' * 32}
        value = {'schema': registry.SCHEMA, 'technology': 'docker', 'system_id': fixture['deployment_id'],
                 'adapter_id': '2' * 32, 'revision': 1, 'scope': fixture, 'relationships': [],
                 'components': [{'id': 'db', 'kind': 'workload', 'native_id': 'db-1',
                                 'binding': {}, 'binding_sha256': digest({})}],
                 'engine': {'id': 'local', 'version': '28.4.0', 'api': '1.51'}}
        original = registry.signed(value, key)
        public = key.public_key()
        self.assertEqual(registered_revision(original, public, fixture, 1, digest(original)), value)
        altered = value | {'adapter_id': '3' * 32}
        with self.assertRaises(registry.RegistrationDenied):
            registered_revision(original | {'value': altered}, public, fixture, 1, digest(original))
        with self.assertRaises(RuntimeError):
            registered_revision(registry.signed(altered, key), public, fixture, 1, digest(original))
        successor = registry.signed(value | {'revision': 2}, key)
        with self.assertRaises(RuntimeError):
            registered_revision(original, public, fixture, 2, digest(successor))

    def test_inherited_volume_identity_is_bound_even_if_name_matches(self):
        previous = [{'id': 'server', 'binding': {'id': 'a', 'started_at': 'first'}},
                    {'id': 'provisioner', 'binding': {'id': 'p'}},
                    {'id': 'db-data', 'binding': {'id': 'data', 'created_at': 'first'}}]
        current = [{'id': 'server', 'binding': {'id': 'b', 'started_at': 'second'}}, previous[-1]]
        verify_successor(previous, current)
        with self.assertRaisesRegex(RuntimeError, 'binding changed'):
            verify_successor(previous, [current[0], {'id': 'db-data', 'binding': {
                'id': 'data', 'created_at': 'second'}}])

    def test_rules_admit_only_the_four_enrolled_origin_addresses(self):
        peers = ['10.0.0.' + str(i) for i in range(2, 6)]
        rules = expected('eth0', '10.0.0.1', peers)
        self.assertEqual(set(RESPONSE_ROLES), {'edge', 'writer', 'readback', 'business'})
        accepts = [r['rule']['expr'] for r in rules[3:-1]]
        self.assertEqual([r[1]['match']['right'] for r in accepts], peers)
        self.assertTrue(all(r[2]['match']['right'] == '10.0.0.1' and
                            r[3]['match']['right'] == 3000 for r in accepts))
        self.assertEqual(rules[-1]['rule']['expr'][-1], {'reject': {'type': 'tcp reset'}})
