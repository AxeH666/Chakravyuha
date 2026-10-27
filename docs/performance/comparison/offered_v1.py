"""Finite offered-load scheduling and exact-owned Engine counters.

Research support only; never changes product admission or retries requests.
"""
import concurrent.futures
import http.client
import json
import math
import re
import socket
import time


def workloads(profile):
    """Two principals; equal reads/updates; grants unchanged.

    Each four arrivals alternate principals. Contended read/update share each
    principal's record; independent reads use a distinct record from updates.
    Service A has only one permitted update resource, so its writes necessarily
    share config_a even in the independent-resource cohort.
    """
    if profile not in ('contended', 'independent'):
        raise ValueError('unknown profile')
    a_read = '/config/service-a' if profile == 'contended' else '/customers/a'
    b_read = '/billing/a' if profile == 'contended' else '/billing/b'
    return [dict(name='a_read', subject='service-a', method='GET', path=a_read),
            dict(name='b_read', subject='service-b', method='GET', path=b_read),
            dict(name='a_update', subject='service-a', method='PUT', path='/config/service-a'),
            dict(name='b_update', subject='service-b', method='PUT', path='/billing/a')]


def schedule(rate, seconds, invoke, emit, *, outstanding=8):
    """Every intended arrival gets one row, including drops and callback errors.

    No blocking semaphore or growing submission queue. Late scheduler arrivals
    are explicit drops; the clock never slides to hide saturation. Executed
    latency includes scheduler and executor delay from intended arrival.
    """
    if rate not in (10, 25, 50) or not 0 < seconds <= 60 or outstanding != 8:
        raise ValueError('outside finite measurement contract')
    count = int(rate * seconds)
    if count != rate * seconds:
        raise ValueError('fractional planned count')
    start = time.monotonic_ns()
    pending = {}

    def run(index, intended):
        actual = time.monotonic_ns()
        try:
            row = invoke(index)
        except Exception as exc:
            row = dict(status=None, exact=False, response_complete=False,
                       error_type=type(exc).__name__)
        end = time.monotonic_ns()
        row.update(index=index, intended_ns=intended, worker_start_ns=actual,
                   schedule_delay_ms=(actual-intended)/1e6,
                   arrival_latency_ms=(end-intended)/1e6,
                   outcome='executed', completed_ns=end)
        return row

    def collect():
        for future in list(pending):
            if future.done():
                row = future.result()
                row['outstanding_at_dispatch'] = pending.pop(future)
                emit(row)

    with concurrent.futures.ThreadPoolExecutor(max_workers=outstanding) as pool:
        for index in range(count):
            intended = start + index * 1_000_000_000 // rate
            remaining = (intended-time.monotonic_ns())/1e9
            if remaining > 0:
                time.sleep(remaining)
            collect()
            now = time.monotonic_ns()
            reason = ('scheduler_late' if now-intended >= 1_000_000_000//rate
                      else 'backlog_limit' if len(pending) >= outstanding else None)
            if reason:
                emit(dict(index=index, intended_ns=intended, outcome='dropped',
                          drop_reason=reason, decision_ns=now,
                          schedule_delay_ms=(now-intended)/1e6,
                          status=None, exact=False, response_complete=False))
            else:
                future = pool.submit(run, index, intended)
                pending[future] = len(pending)+1
        # Keep the full offered interval, including its final interarrival gap.
        remaining = (start+int(seconds*1e9)-time.monotonic_ns())/1e9
        if remaining > 0:
            time.sleep(remaining)
        for future, active in list(pending.items()):
            row = future.result(); row['outstanding_at_dispatch'] = active; emit(row)
    return dict(planned=count, start_ns=start,
                offered_end_ns=start+int(seconds*1e9), drained_ns=time.monotonic_ns())


class EngineConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=10)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def engine_counters(endpoint, container_id):
    """Caller must first verify exact container ownership with ensure_owned."""
    if not endpoint.startswith('unix:///') or not re.fullmatch('[a-f0-9]{64}', container_id):
        raise ValueError('local Engine and exact container ID required')
    connection = EngineConnection(endpoint.removeprefix('unix://'))
    try:
        connection.request('GET', '/containers/'+container_id+'/stats?stream=false&one-shot=true')
        response = connection.getresponse(); raw = response.read(4*1024*1024+1)
        if response.status != 200 or len(raw) > 4*1024*1024 or response.length not in (0, None):
            raise ValueError('incomplete Engine counters')
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError('invalid Engine counters')
        # Docker Engine one-shot stats on the pinned host omit id/name. Exact
        # identity is proved by the caller's ensure_owned check, and this
        # request URL contains the exact container ID. A present, mismatched
        # id is still rejected.
        if data.get('id') not in (None, container_id):
            raise ValueError('Engine identity changed')
        cpu = data['cpu_stats']; memory = data['memory_stats']
        return dict(id=container_id, read=data['read'],
                    cpu_total_ns=cpu['cpu_usage']['total_usage'],
                    throttling=cpu.get('throttling_data'),
                    memory_usage_bytes=memory['usage'], memory_limit_bytes=memory['limit'])
    finally:
        connection.close()


def quantiles(values):
    ordered = sorted(values)
    return {name: ordered[min(len(ordered)-1, math.ceil(q*len(ordered))-1)] if ordered else None
            for name,q in [('p50',.5),('p95',.95),('p99',.99),('max',1)]}
