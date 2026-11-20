"""Bounded rehearsal sampling: accounting, timeout and reconciliation."""
import threading
import time
import unittest

from chakravyuh.sampling import (Sampler, nearest_rank, pressure_stats,
                                 stats)


class StatsTests(unittest.TestCase):
    def test_nearest_rank_uses_no_interpolation(self):
        self.assertEqual(nearest_rank([5, 1, 4, 2, 3], 0.5), 3)
        self.assertEqual(nearest_rank([5, 1, 4, 2, 3], 0.95), 5)
        self.assertIsNone(nearest_rank([], 0.95))

    def test_accounting_overlap_and_distribution(self):
        records = [
            dict(slot=0, scheduled_ns=0, started_ns=0, finished_ns=100,
                 elapsed_ns=100, status=200, ok=True, missed=None),
            dict(slot=1, scheduled_ns=1_000, started_ns=1_000, finished_ns=1_100,
                 elapsed_ns=100, status=200, ok=True, missed=None),
            dict(slot=2, scheduled_ns=2_000, started_ns=None, finished_ns=None,
                 elapsed_ns=None, status=None, ok=False, missed="overrun"),
            dict(slot=3, scheduled_ns=3_000, started_ns=3_000, finished_ns=3_100,
                 elapsed_ns=100, status=500, ok=False, missed=None),
            dict(slot=4, scheduled_ns=4_000, started_ns=4_000, finished_ns=4_100,
                 elapsed_ns=100, status=200, ok=True, missed=None),
        ]
        summary = stats(records, action=(1_050, 3_050), window=(0, 4_500))
        self.assertTrue(summary["accounting_ok"])
        self.assertEqual(summary["slots"], 5)
        self.assertEqual(summary["attempted"], 4)
        self.assertEqual(summary["missed"], 1)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["succeeded"], 3)
        self.assertEqual(summary["failure_statuses"], [500])
        self.assertEqual(summary["missed_reasons"], ["overrun"])
        self.assertEqual(summary["p95_ns"], 100)
        self.assertEqual(summary["max_ns"], 100)
        self.assertEqual(summary["overlap_slots"], [1, 3])
        self.assertEqual(summary["overlap_requests"], 2)
        self.assertEqual(summary["overlap_ns"], 50 + 50)
        self.assertEqual(summary["lead_ns"], 1_050)
        self.assertEqual(summary["tail_ns"], 1_450)
        self.assertEqual(summary["window_ns"], 4_500)
        self.assertEqual(len(summary["failures"]), 1)
        self.assertEqual(summary["failures"][0]["status"], 500)
        self.assertEqual(summary["missed_slots"][0]["reason"], "overrun")

    def test_empty_and_all_missed_records_do_not_crash(self):
        summary = stats([])
        self.assertEqual(summary["slots"], 0)
        self.assertTrue(summary["accounting_ok"])
        self.assertIsNone(summary["p95_ns"])
        summary = stats([dict(slot=0, scheduled_ns=0, started_ns=None,
                              finished_ns=None, elapsed_ns=None, status=None,
                              ok=False, missed="overrun")])
        self.assertEqual(summary["missed"], 1)
        self.assertIsNone(summary["p95_ns"])
        self.assertIsNone(summary["max_ns"])

    def test_expected_slots_and_contiguity_detect_dropped_records(self):
        records = [dict(slot=i, scheduled_ns=i * 1_000_000,
                        started_ns=i * 1_000_000,
                        finished_ns=i * 1_000_000 + 10, elapsed_ns=10,
                        status=200, ok=True, missed=None) for i in range(5)]
        summary = stats(records, window=(0, 4_000_000), interval_ns=1_000_000)
        self.assertEqual(summary["expected_slots"], 5)
        self.assertTrue(summary["accounting_complete"])
        dropped = stats(records[:3], window=(0, 4_000_000),
                        interval_ns=1_000_000)
        self.assertFalse(dropped["accounting_complete"])
        gap = stats([records[0], records[2], records[3], records[4]],
                    window=(0, 4_000_000), interval_ns=1_000_000)
        self.assertFalse(gap["accounting_complete"])

    def test_window_without_stop_does_not_crash(self):
        summary = stats([dict(slot=0, scheduled_ns=0, started_ns=0,
                              finished_ns=1, elapsed_ns=1, status=200,
                              ok=True, missed=None)],
                        window=(0, None), interval_ns=1_000_000)
        self.assertIsNone(summary["window_ns"])
        self.assertIsNone(summary["expected_slots"])
        self.assertTrue(summary["accounting_complete"])

    def test_nearest_rank_rejects_an_invalid_percentile(self):
        for value in (0, -0.1, 1.1):
            with self.assertRaises(ValueError):
                nearest_rank([1], value)

    def test_execution_overlap_is_narrower_than_action_overlap(self):
        records = [
            dict(slot=0, scheduled_ns=0, started_ns=0, finished_ns=100,
                 elapsed_ns=100, status=200, ok=True, missed=None),
            dict(slot=1, scheduled_ns=1_000, started_ns=1_000,
                 finished_ns=1_100, elapsed_ns=100, status=200, ok=True,
                 missed=None),
            dict(slot=2, scheduled_ns=2_000, started_ns=2_000,
                 finished_ns=2_100, elapsed_ns=100, status=200, ok=True,
                 missed=None),
        ]
        summary = stats(records, action=(500, 2_500), execution=(1_500, 2_500))
        self.assertEqual(summary["overlap_slots"], [1, 2])
        self.assertEqual(summary["execution_overlap_slots"], [2])
        self.assertEqual(summary["execution_overlap_requests"], 1)

    def test_pressure_stats_keep_the_limit_actor_separate(self):
        operations = [
            dict(scenario="wrong-peer", status=403, elapsed_ms=2.0),
            dict(scenario="lock-cancellation", status=503, elapsed_ms=1.2),
            dict(scenario="one-use", status=200, elapsed_ms=3.0),
        ]
        summary = pressure_stats(operations)
        self.assertEqual(summary["attempts"], 3)
        self.assertEqual(summary["unexpected_effects"], [])
        self.assertEqual(summary["expected_limit_effects"], 1)
        self.assertEqual(summary["p95_ms"], 3.0)
        self.assertTrue(summary["accounting_ok"])
        broken = operations + [dict(scenario="lock-cancellation", status=200,
                                    elapsed_ms=9.0)]
        self.assertEqual(pressure_stats(broken)["unexpected_effects"],
                         ["lock-cancellation"])
        unexpected_timeout = [dict(scenario="wrong-peer", status=503,
                                   elapsed_ms=1.0)]
        self.assertEqual(
            pressure_stats(unexpected_timeout)["expected_limit_effects"], 0)


class SamplerTests(unittest.TestCase):
    def test_every_slot_is_recorded_and_overruns_are_missed(self):
        calls = []

        def slow():
            calls.append(1)
            time.sleep(0.012)
            return 200, True

        sampler = Sampler("workflow", slow, interval_ns=5_000_000)
        sampler.start()
        time.sleep(0.08)
        sampler.stop()
        summary = stats(sampler.records,
                        window=(sampler.started_ns, sampler.stopped_ns))
        self.assertTrue(summary["accounting_ok"])
        self.assertGreaterEqual(summary["slots"], 2)
        self.assertGreater(summary["missed"], 0)
        self.assertEqual(len(calls), summary["attempted"])
        self.assertTrue(all(row["missed"] == "overrun"
                            for row in sampler.records if row["missed"]))

    def test_exception_is_a_failure_not_a_dropped_slot(self):
        def broken():
            raise TimeoutError("synthetic")

        sampler = Sampler("workflow", broken, interval_ns=5_000_000)
        sampler.start()
        time.sleep(0.03)
        sampler.stop()
        attempted = [row for row in sampler.records if row["missed"] is None]
        self.assertTrue(attempted)
        self.assertTrue(all(row["ok"] is False and row["error"] == "TimeoutError"
                            for row in attempted))
        summary = stats(sampler.records)
        self.assertEqual(summary["failed"], len(attempted))
        self.assertTrue(summary["accounting_ok"])

    def test_at_most_one_request_in_flight_per_workflow(self):
        lock = threading.Lock()
        active = [0]
        peak = [0]

        def call():
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            time.sleep(0.005)
            with lock:
                active[0] -= 1
            return 200, True

        sampler = Sampler("workflow", call, interval_ns=2_000_000)
        sampler.start()
        time.sleep(0.05)
        sampler.stop()
        self.assertEqual(peak[0], 1)

    def test_wait_until_never_shortens_the_deadline(self):
        sampler = Sampler("workflow", lambda: (200, True))
        target = time.monotonic_ns() + 20_000_000
        self.assertGreaterEqual(sampler.wait_until(target), target)

    def test_start_twice_and_missing_workflow_are_refused(self):
        with self.assertRaises(ValueError):
            Sampler("", lambda: (200, True))
        with self.assertRaises(ValueError):
            Sampler("workflow", lambda: (200, True), interval_ns=0)
        sampler = Sampler("workflow", lambda: (200, True))
        sampler.start()
        try:
            with self.assertRaises(ValueError):
                sampler.start()
        finally:
            sampler.stop()


if __name__ == "__main__":
    unittest.main()
