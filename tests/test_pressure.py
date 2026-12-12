import threading
import unittest

from chakravyuh.pressure import Budgets, Limited
from chakravyuh.sessions import IDENTITIES


class PressureTests(unittest.TestCase):
    def test_principal_cannot_reset_by_renewing_or_changing_family(self):
        now = [0.0]
        budgets = Budgets(rate=1, burst=2, clock=lambda: now[0])
        # Each call represents a freshly authenticated credential/family of A.
        for _ in range(2):
            with budgets.lease('user-a'): pass
        with self.assertRaises(Limited):
            with budgets.lease('user-a'): self.fail('budget bypass')
        with budgets.lease('user-b'): pass
        now[0] = 1.0
        with budgets.lease('user-a'): pass
        self.assertEqual(set(budgets.buckets), IDENTITIES)

    def test_occupied_principal_does_not_take_sibling_capacity(self):
        budgets = Budgets(concurrent=1)
        with budgets.lease('service-a'):
            with self.assertRaises(Limited) as exhausted:
                with budgets.lease('service-a'): self.fail('concurrency bypass')
            self.assertEqual(exhausted.exception.limit, 'principal_concurrency')
            with budgets.lease('service-b'): pass
        with budgets.lease('service-a'): pass

    def test_rate_and_concurrency_classification_preserves_both_checks(self):
        budgets = Budgets(rate=1, burst=1, concurrent=1, clock=lambda: 0)
        with budgets.lease('user-a'):
            with self.assertRaises(Limited) as exhausted:
                with budgets.lease('user-a'): self.fail('budget bypass')
            self.assertEqual(exhausted.exception.limit, 'principal_rate_and_concurrency')
            with self.assertRaises(Limited) as exhausted:
                with budgets.lease('user-a', consume=False): self.fail('concurrency bypass')
            self.assertEqual(exhausted.exception.limit, 'principal_concurrency')
        with self.assertRaises(Limited) as exhausted:
            with budgets.lease('user-a'): self.fail('rate bypass')
        self.assertEqual(exhausted.exception.limit, 'principal_rate')
        with budgets.lease('user-a', consume=False): pass

    def test_exception_releases_capacity_and_unknown_does_not_grow_state(self):
        budgets = Budgets(concurrent=1)
        with self.assertRaises(RuntimeError):
            with budgets.lease('user-a'): raise RuntimeError('simulated handler failure')
        with budgets.lease('user-a'): pass
        for i in range(100):
            with self.assertRaises(Limited):
                with budgets.lease(str(i)): self.fail('unknown principal')
        self.assertEqual(len(budgets.buckets), len(IDENTITIES))

    def test_allowed_fast_admin_has_measured_explicit_budget(self):
        budgets = Budgets(clock=lambda: 0)
        for _ in range(200):
            with budgets.lease('synthetic-admin'): pass
        with self.assertRaises(Limited):
            with budgets.lease('synthetic-admin'): self.fail('unbounded admin')

    def test_racing_requests_respect_single_principal_bound(self):
        budgets = Budgets(concurrent=1)
        entered, release = threading.Event(), threading.Event()
        def work():
            with budgets.lease('user-a'):
                entered.set(); release.wait(2)
        thread = threading.Thread(target=work); thread.start()
        try:
            self.assertTrue(entered.wait(1))
            with self.assertRaises(Limited):
                with budgets.lease('user-a'): self.fail('racing budget bypass')
        finally:
            release.set(); thread.join(2)
