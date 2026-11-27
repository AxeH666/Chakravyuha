import unittest
from unittest.mock import Mock

from chakravyuh.evidence import digest
from tools.twenty_guarded_world import bound_origin


class GuardedWorldTests(unittest.TestCase):
    def test_world_refuses_role_restart_or_a_substituted_treasury_envelope(self):
        role = {'id': 'stable-container', 'started_at': 'original-start'}
        origin = {'roles': {'readback': role}, 'registration_sha256': 'a' * 64}
        treasury = {'value': {
            'origin_sha256': digest(origin), 'registration_sha256': origin['registration_sha256'],
            'vault_instance': 'fixture-vault', 'workspace': 'fixture-workspace',
        }, 'signature': 'qualification-signature'}
        response = Mock(origin=origin, enrollment={'workspace_id': 'fixture-workspace'})
        response.attempt.value = {'treasury_sha256': digest(treasury)}
        response.current_origin.return_value = origin
        self.assertEqual(bound_origin(response, treasury, 'fixture-vault'), origin)

        unrelated_treasury = treasury | {'signature': 'different-signature'}
        with self.assertRaisesRegex(RuntimeError, 'origin differ'):
            bound_origin(response, unrelated_treasury, 'fixture-vault')
        with self.assertRaisesRegex(RuntimeError, 'origin differ'):
            bound_origin(response, treasury, 'unrelated-vault')
        response.current_origin.return_value = origin | {
            'roles': {'readback': role | {'started_at': 'new-start'}},
        }
        with self.assertRaisesRegex(RuntimeError, 'origin differ'):
            bound_origin(response, treasury, 'fixture-vault')
