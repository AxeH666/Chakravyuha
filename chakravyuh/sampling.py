"""Bounded legitimate-workflow sampling and reconciliation; measurement only.

One named ordinary workflow is sampled at a fixed slot rate with at most one
request in flight. Every scheduled slot produces exactly one record, including
slots that could not start because the previous request overran. Records use a
single monotonic clock for ordering and deadlines and a wall timestamp for
presentation.

This module never approves, dispatches, enforces or retries. It only measures,
so a failed sample is retained rather than replaced.
"""

import math
import threading
import time
from contextlib import contextmanager

INTERVAL_NS = 1_000_000_000
MAX_SLOTS = 10_000


def nearest_rank(values, percentile):
    """Nearest-rank percentile; no interpolation and no dropped samples."""
    if not 0 < percentile <= 1:
        raise ValueError("percentile must be in (0, 1]")
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile * len(ordered)))
    return ordered[rank - 1]


class Sampler:
    def __init__(self, workflow, call, *, interval_ns=INTERVAL_NS,
                 clock=time.monotonic_ns, wall=time.time_ns, max_slots=MAX_SLOTS, deadline_ns=None):
        if not isinstance(workflow, str) or not workflow:
            raise ValueError("named workflow required")
        if type(interval_ns) is not int or interval_ns <= 0:
            raise ValueError("positive integer interval required")
        self.deadline_ns = deadline_ns
        self.workflow = workflow
        self.call = call
        self.interval_ns = interval_ns
        self.clock = clock
        self.wall = wall
        self.max_slots = max_slots
        self.records = []
        self.started_ns = None
        self.stopped_ns = None
        self._lock = threading.RLock()
        self._call_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        with self._lock:
            if self._thread is not None:
                raise ValueError("sampler already started")
            if self.stopped_ns is not None:
                raise ValueError("sampler already stopped")
            self.started_ns = self.clock()
            self._thread = threading.Thread(
                target=self._run, name="sampler-" + self.workflow, daemon=True)
            self._thread.start()
        return self

    def stop(self):
        with self._lock:
            thread = self._thread
            if thread is None:
                return self
            self._stop.set()
        thread.join(timeout=30)
        with self._lock:
            if thread.is_alive():
                raise RuntimeError("sampler did not stop")
            self.stopped_ns = self.clock()
            self._thread = None
        return self

    @contextmanager
    def pause(self):
        """Hold the workflow gate so no scheduled call is in flight."""
        with self._call_lock:
            yield

    def wait_until(self, target_ns):
        """Block the caller until the monotonic deadline; never shortens it."""
        while True:
            now = self.clock()
            if now >= target_ns:
                return now
            time.sleep(min((target_ns - now) / 1e9, 0.25))

    def _append(self, **record):
        with self._lock:
            self.records.append(record)

    def _run(self):
        slot = 0
        next_slot = self.started_ns
        while slot < self.max_slots and not self._stop.is_set():
            now = self.clock()
            if now < next_slot:
                if self._stop.wait((next_slot - now) / 1e9):
                    break
                continue
            # Every slot whose whole window already elapsed is recorded as
            # missed, so the denominator is never silently reduced.
            while now - next_slot >= self.interval_ns:
                self._append(slot=slot, scheduled_ns=next_slot, started_ns=None,
                             finished_ns=None, elapsed_ns=None, status=None,
                             ok=False, missed="overrun", wall_ns=self.wall())
                slot += 1
                next_slot += self.interval_ns
            if self._stop.is_set() or slot >= self.max_slots:
                break
            started = self.clock()
            status, ok, error = None, False, None
            try:
                with self._call_lock:
                    result = self.call()
                if isinstance(result, tuple) and len(result) == 2:
                    status, ok = result
                elif isinstance(result, tuple) and len(result) == 3:
                    status, ok, error = result
                else:
                    status, ok = result, result is True
            except Exception as exc:
                error = type(exc).__name__
            finished = self.clock()
            if self.deadline_ns is not None and finished - started > self.deadline_ns:
                if ok is True:
                    error = 'late_success'
                ok = False
            self._append(slot=slot, scheduled_ns=next_slot, started_ns=started,
                         finished_ns=finished, elapsed_ns=finished - started,
                         status=status, ok=ok is True, missed=None, error=error,
                         wall_ns=self.wall())
            slot += 1
            next_slot += self.interval_ns


def _overlap(attempted, start, end):
    slots, total = [], 0
    for row in attempted:
        first, last = row.get("started_ns"), row.get("finished_ns")
        if first is None or last is None:
            continue
        left, right = max(first, start), min(last, end)
        if right > left:
            slots.append(row["slot"])
            total += right - left
    return slots, total


def stats(records, *, action=None, execution=None, window=None,
          interval_ns=None):
    """Summarize slot accounting, latency, action and execution overlap."""
    attempted = [row for row in records if row.get("missed") is None]
    missed = [row for row in records if row.get("missed") is not None]
    failed = [row for row in attempted if row.get("ok") is not True]
    latencies = [row["elapsed_ns"] for row in attempted
                 if type(row.get("elapsed_ns")) is int]
    scheduled = [row["scheduled_ns"] for row in records
                 if type(row.get("scheduled_ns")) is int]
    summary = {
        "slots": len(records),
        "attempted": len(attempted),
        "missed": len(missed),
        "failed": len(failed),
        "succeeded": len(attempted) - len(failed),
        "failure_statuses": sorted({row.get("status") for row in failed
                                    if row.get("status") is not None},
                                   key=str),
        "failures": [dict(slot=row.get("slot"),
                          scheduled_ns=row.get("scheduled_ns"),
                          status=row.get("status"), error=row.get("error"),
                          elapsed_ns=row.get("elapsed_ns")) for row in failed],
        "missed_reasons": sorted({row.get("missed") for row in missed},
                                 key=str),
        "missed_slots": [dict(slot=row.get("slot"),
                              scheduled_ns=row.get("scheduled_ns"),
                              reason=row.get("missed")) for row in missed],
        "latency_ns": latencies,
        "p95_ns": nearest_rank(latencies, 0.95),
        "max_ns": max(latencies) if latencies else None,
        "accounting_ok": len(attempted) + len(missed) == len(records),
        "first_scheduled_ns": min(scheduled) if scheduled else None,
        "last_scheduled_ns": max(scheduled) if scheduled else None,
    }
    if action:
        slots, total = _overlap(attempted, action[0], action[1])
        summary.update(overlap_slots=slots, overlap_requests=len(slots),
                       overlap_ns=total)
    if execution:
        slots, total = _overlap(attempted, execution[0], execution[1])
        summary.update(execution_overlap_slots=slots,
                       execution_overlap_requests=len(slots),
                       execution_overlap_ns=total)
    if window:
        started, stopped = window
        summary["window_ns"] = (stopped - started
                                if started is not None and stopped is not None
                                else None)
        if (interval_ns and started is not None and stopped is not None
                and stopped >= started):
            summary["expected_slots"] = (stopped - started) // interval_ns + 1
            # The stop can fall between two slots, so one boundary slot may
            # legitimately be absent; an interior gap is always a dropped record.
            recorded = sorted(row["slot"] for row in records
                              if type(row.get("slot")) is int)
            summary["accounting_complete"] = (
                recorded == list(range(len(recorded)))
                and len(recorded) >= summary["expected_slots"] - 1)
    if "accounting_complete" not in summary:
        summary["expected_slots"] = None
        summary["accounting_complete"] = summary["accounting_ok"]
    if action:
        first = window[0] if window else summary["first_scheduled_ns"]
        last = window[1] if window else summary["last_scheduled_ns"]
        summary["lead_ns"] = action[0] - first if first is not None else None
        summary["tail_ns"] = last - action[1] if last is not None else None
    return summary


def pressure_stats(operations, *, expected=None):
    """Reconcile a bounded limit trial's expected effects with its actual rows.

    The pressure actor is kept separate from the legitimate workflow: its
    expected denials and timeouts are counted here, never mixed into the
    ordinary-workflow latency distribution.
    """
    expected = expected or {"wrong-peer": 403, "lock-cancellation": 503,
                            "one-use": 200}
    unexpected = []
    for row in operations:
        scenario = row.get("scenario")
        if scenario in expected and row.get("status") != expected[scenario]:
            unexpected.append(scenario)
        elif scenario not in expected:
            unexpected.append(scenario)
    latencies = [row["elapsed_ms"] for row in operations
                 if type(row.get("elapsed_ms")) in (int, float)]
    return {
        "attempts": len(operations),
        "scenarios": sorted({row.get("scenario") for row in operations
                             if row.get("scenario") is not None}, key=str),
        "unexpected_effects": unexpected,
        "expected_limit_effects": sum(
            1 for row in operations if row.get("scenario") == "lock-cancellation"
            and row.get("status") == 503),
        "latency_ms": latencies,
        "p95_ms": nearest_rank(latencies, 0.95),
        "max_ms": max(latencies) if latencies else None,
        "accounting_ok": len(operations) == len(
            [row for row in operations if row.get("scenario") is not None]),
    }
