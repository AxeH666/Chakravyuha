import unittest

from tools.twenty_guarded_response import verify_successor
from tools.twenty_origin_guard import RESPONSE_ROLES, expected


class GuardedResponseTests(unittest.TestCase):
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
