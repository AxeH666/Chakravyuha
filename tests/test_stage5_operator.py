"""The matched operator views share evidence and withhold the baseline answer key."""

import unittest

from tools.qualify_stage5_operator import packet
from tools.stage5_joined_evidence import comparison_cases


class OperatorComparisonTests(unittest.TestCase):
    def setUp(self):
        root = dict(owner='scope-a', agent_deployment='agent-site', twenty_deployment='crm-site',
                    root_task='native-root-a', company='native-company-a', action='read',
                    operation='commitment-a', decision='receipt-a', wire='wire-a')
        delegated = dict(root, operation='commitment-child', decision='receipt-child')
        sibling = dict(root, operation='commitment-sibling', root_task='native-root-b', company='native-company-b')
        self.agents = {'delegated-b': delegated, 'root-a': root, 'root-b': sibling}
        self.software = {key: dict(row, decision='crm-' + row['decision'], observer='relay-' + key)
                         for key, row in self.agents.items()}

    def test_native_positive_and_projection_controls(self):
        cases = comparison_cases('pin', self.agents, self.software, 'scope-a')
        results = {row['control']: row['relation'] for row in cases}
        self.assertEqual(results, {'linked': 'LINKED', 'unrelated': 'UNRELATED', 'missing-agent': 'UNKNOWN',
                                   'missing-twenty': 'UNKNOWN', 'conflicting': 'UNKNOWN'})
        self.assertEqual(len({row['id'] for row in cases}), 5)
        with self.assertRaises(PermissionError):
            comparison_cases('pin', self.agents, self.software, 'scope-b')

    def test_arms_share_only_minimized_source_facts(self):
        cases = comparison_cases('pin', self.agents, self.software, 'scope-a')
        separate, joined = (packet(cases, arm) for arm in ('separate', 'joined'))
        self.assertEqual(separate, [{k: v for k, v in row.items() if k != 'relation'} for row in joined])
        self.assertTrue(all(set(row) == {'id', 'agent', 'twenty'} for row in separate))
        self.assertNotIn('native-company', str(separate))
        self.assertNotIn('native-root', str(joined))
        self.assertNotIn('scope-a', str(joined))
        self.assertTrue(all('control' not in row for row in joined))
        with self.assertRaises(ValueError):
            packet(cases, 'unknown')
