import unittest
from unittest.mock import patch

from tools import observe_authority_clock as observer


class AuthorityClockTests(unittest.TestCase):
    def test_records_only_observed_backwards_steps(self):
        with patch.object(observer.time, 'sleep'), \
             patch.object(observer.time, 'clock_gettime_ns', side_effect=[0, 500_000_000, 1_000_000_000]), \
             patch.object(observer.time, 'time_ns', side_effect=[1_000_000_000, 900_000_000, 1_400_000_000]):
            report = observer.sample(1)
        self.assertEqual(report['samples'], 2)
        self.assertEqual(report['duration_ns'], 1_000_000_000)
        self.assertEqual(report['negative_realtime_steps'], [
            {'realtime_delta_ns': -100_000_000, 'boottime_delta_ns': 500_000_000}])
        self.assertEqual(report['max_absolute_wall_boot_delta_ns'], 600_000_000)
