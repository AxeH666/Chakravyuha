"""Deterministic finite-principal budgets. Exhaustion never authorizes a kill."""

import threading
import time
from contextlib import contextmanager

from chakravyuh.sessions import IDENTITIES


class Limited(Exception):
    def __init__(self, reason, principal=None):
        super().__init__(reason)
        self.principal = principal


class Budgets:
    def __init__(self, *, rate=100, burst=100, concurrent=2, clock=time.monotonic):
        self.rate, self.burst, self.concurrent, self.clock = rate, burst, concurrent, clock
        self.lock = threading.Lock()
        self.buckets = {name: [float(200 if name == 'synthetic-admin' else burst), clock(), 0] for name in IDENTITIES}

    @contextmanager
    def lease(self, principal, *, consume=True):
        # principal comes only from the live native registry; no caller header
        # or renewable token becomes a key, so state cannot grow unboundedly.
        if principal not in self.buckets: raise Limited('unknown principal')
        with self.lock:
            row = self.buckets[principal]
            now = self.clock()
            rate, burst = (200, 200) if principal == 'synthetic-admin' else (self.rate, self.burst)
            row[0] = min(float(burst), row[0]+max(0, now-row[1])*rate)
            row[1] = now
            if (consume and row[0] < 1) or row[2] >= self.concurrent: raise Limited('principal budget exhausted', principal)
            if consume: row[0] -= 1
            row[2] += 1
        try:
            yield
        finally:
            with self.lock: row[2] -= 1
