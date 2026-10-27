"""Accounting tests, not native security acceptance."""
import collections
import json
import threading
import time
import unittest
from unittest.mock import patch
import offered_v1 as offered


class OfferedTests(unittest.TestCase):
    def test_overload_retains_every_arrival_and_bounds_active_work(self):
        rows=[];lock=threading.Lock();active=peak=0
        def invoke(index):
            nonlocal active,peak
            with lock:active+=1;peak=max(active,peak)
            time.sleep(.3)
            with lock:active-=1
            return dict(status=200,exact=True,response_complete=True)
        result=offered.schedule(50,.4,invoke,rows.append)
        self.assertEqual(result['planned'],20)
        self.assertEqual(sorted(r['index'] for r in rows),list(range(20)))
        self.assertLessEqual(peak,8)
        self.assertTrue(any(r['outcome']=='dropped' for r in rows))
        for row in rows:
            self.assertGreaterEqual(row['schedule_delay_ms'],0)
            if row['outcome']=='executed':self.assertGreaterEqual(row['arrival_latency_ms'],300)
        self.assertGreaterEqual(result['drained_ns'],result['offered_end_ns'])

    def test_exception_retained_without_replay(self):
        calls=[];rows=[]
        def fail(index):calls.append(index);raise ConnectionResetError()
        offered.schedule(10,.2,fail,rows.append)
        self.assertEqual(calls,[0,1])
        self.assertEqual([r['error_type'] for r in rows],['ConnectionResetError']*2)
        self.assertTrue(all(r['outcome']=='executed' for r in rows))

    def test_profiles_alternate_with_equal_read_update_grants(self):
        for profile in ('contended','independent'):
            rows=offered.workloads(profile)
            self.assertEqual([r['subject'] for r in rows],['service-a','service-b']*2)
            self.assertEqual(collections.Counter(r['method'] for r in rows),{'GET':2,'PUT':2})
            self.assertEqual(rows[2]['path'],'/config/service-a')
            self.assertEqual(rows[3]['path'],'/billing/a')
            self.assertEqual(rows[0]['path']==rows[2]['path'],profile=='contended')
            self.assertEqual(rows[1]['path']==rows[3]['path'],profile=='contended')

    def test_engine_counters_reject_unbound_identity(self):
        with self.assertRaises(ValueError):offered.engine_counters('tcp://remote','a'*64)
        with self.assertRaises(ValueError):offered.engine_counters('unix:///var/run/docker.sock','a'*12)
        with patch.object(offered,'EngineConnection') as cls:
            response=cls.return_value.getresponse.return_value
            response.status=200;response.length=0
            response.read.return_value=b'{"id":"wrong"}'
            with self.assertRaisesRegex(ValueError,'identity'):offered.engine_counters('unix:///var/run/docker.sock','a'*64)
            cls.return_value.close.assert_called_once()

    def test_engine_counters_accepts_stats_without_identity_field(self):
        # The pinned Engine omits id/name from one-shot stats; exact identity is
        # already proved by ensure_owned and the URL-bound container ID.
        payload = {'read': '2026-10-27T00:00:00Z', 'cpu_stats': {'cpu_usage': {'total_usage': 7},
                   'throttling_data': {}}, 'memory_stats': {'usage': 3, 'limit': 9}}
        with patch.object(offered, 'EngineConnection') as cls:
            response = cls.return_value.getresponse.return_value
            response.status = 200; response.length = 0
            response.read.return_value = json.dumps(payload).encode()
            value = offered.engine_counters('unix:///var/run/docker.sock', 'a' * 64)
        self.assertEqual(value['cpu_total_ns'], 7)
        self.assertEqual(value['memory_limit_bytes'], 9)

    def test_contract_and_quantiles(self):
        with self.assertRaises(ValueError):offered.schedule(100,60,None,None)
        with self.assertRaises(ValueError):offered.schedule(10,60,None,None,outstanding=9)
        self.assertEqual(offered.quantiles([])['p95'],None)
        self.assertEqual(offered.quantiles(range(1,101))['p95'],95)


if __name__=='__main__':unittest.main()
