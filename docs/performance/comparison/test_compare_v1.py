"""Measurement accounting tests; doubles are not native security evidence."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compare_v1 as comparison


class AccountingTests(unittest.TestCase):
    def test_fast_denials_are_not_successes(self):
        rows = [dict(status=429, exact=False, response_complete=True, latency_ms=1),
                dict(status=200, exact=True, response_complete=True, latency_ms=100)]
        result = comparison.summarize(rows, 4)
        self.assertEqual(result['completion_fraction'], .25)
        self.assertEqual(result['unexecuted'], 2)
        self.assertEqual(result['successful_latency_ms']['p95'], 100)
        self.assertEqual(result['failed_latency_ms']['p95'], 1)

    def test_incomplete_or_wrong_body_is_failure(self):
        rows = [dict(status=200, exact=False, response_complete=True, latency_ms=3),
                dict(status=200, exact=True, response_complete=False, latency_ms=4)]
        result = comparison.summarize(rows, 2)
        self.assertEqual(result['failed'], 2)
        self.assertIsNone(result['successful_latency_ms']['p95'])

    def test_no_samples_is_unknown_not_zero_latency(self):
        self.assertIsNone(comparison.summarize([], 100)['all_latency_ms']['p95'])
        self.assertEqual(comparison.summarize([], 100)['unexecuted'], 100)

    def test_invalid_measurement_rejected(self):
        row = dict(status=200, exact=True, response_complete=True, latency_ms=float('nan'))
        with self.assertRaises(ValueError):
            comparison.summarize([row], 1)

    def test_nearest_rank(self):
        self.assertEqual(comparison.percentiles(range(1, 101)),
                         dict(p50=50, p95=95, p99=99, max=100))

    def test_alternating_source_order_and_denominators(self):
        def git(root, *args):
            if args == ('status', '--porcelain'):
                return ''
            if args == ('rev-parse', 'HEAD'):
                return 'a' * 40 if root.name == 'before' else 'b' * 40
            return '/repo/.git'
        with patch.object(comparison, 'git', side_effect=git):
            value = comparison.plan(Path('/before'), Path('/after'), 'resource', 100, [1], 42)
        self.assertEqual([s['side'] for s in value['steps']],
                         ['before', 'after', 'after', 'before', 'before', 'after'])
        self.assertEqual(value['planned_measured'], 7200)
        self.assertTrue(all('--revision' in step['argv'] for step in value['steps']))


if __name__ == '__main__':
    unittest.main()
