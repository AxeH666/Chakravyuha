"""Real local mTLS message correlation; not native security acceptance."""
import importlib.util
import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from tests.test_internal_http import InternalHTTPTests

spec = importlib.util.spec_from_file_location('trace_v5', Path(__file__).with_name('trace_wrapper_v5.py'))
trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)


class MessageTraceTests(InternalHTTPTests):
    def setUp(self):
        self.original = {name:getattr(BaseHTTPRequestHandler,name) for name in
                         ('handle_one_request','parse_request','send_response_only')}
        self.records, self.changed = [], threading.Condition()
        def emit(record):
            with self.changed:
                self.records.append(record)
                self.changed.notify_all()
        trace.emit, trace.SERVICE = emit, 'test-service'
        trace.install_http()
        super().setUp()

    def tearDown(self):
        try:
            super().tearDown()
        finally:
            for name,value in self.original.items():
                setattr(BaseHTTPRequestHandler,name,value)

    def messages(self, count):
        deadline = time.monotonic()+2
        with self.changed:
            while len([r for r in self.records if 'status' in r]) < count:
                remaining = deadline-time.monotonic()
                if remaining <= 0: self.fail('message traces missing')
                self.changed.wait(remaining)
        return [r for r in self.records if 'status' in r]

    def assert_partition(self, record):
        spans = record['spans']
        self.assertEqual(spans[0]['name'],'http.handler')
        self.assertEqual([s['id'] for s in spans],list(range(len(spans))))
        total = 0
        for item in spans:
            children = [s for s in spans if s['parent']==item['id']]
            for child in children:
                self.assertLessEqual(item['start_ns'],child['start_ns'])
                self.assertLessEqual(child['end_ns'],item['end_ns'])
            total += item['end_ns']-item['start_ns']-sum(c['end_ns']-c['start_ns'] for c in children)
        self.assertEqual(total,spans[0]['end_ns']-spans[0]['start_ns'])

    def test_distinct_messages_same_socket_no_stale_id_or_secret(self):
        identifiers = ['a'*32,'b'*32,None]
        secret = 'PRIVATE-TEST-BEARER'
        for identifier in identifiers:
            headers = {'Authorization':secret}
            if identifier: headers['X-Chakra-Diag-Id']=identifier
            self.assertEqual(self.call('/private-path?'+secret,headers=headers)[0],200)
        records = self.messages(3)
        self.assertEqual([r['trace_id'] for r in records],identifiers)
        self.assertEqual(len({r['connection_id'] for r in records}),1)
        self.assertEqual([r['message_index'] for r in records],[1,2,3])
        self.assertEqual(len({r['handler_id'] for r in records}),3)
        self.assertNotIn(secret,json.dumps(records))
        self.assertNotIn('/private-path',json.dumps(records))
        for record in records: self.assert_partition(record)

    def test_concurrent_message_contexts_and_failure_status(self):
        def call(index):
            return self.call('/deny' if index else '/',headers={'X-Chakra-Diag-Id':str(index)*32})[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(call,range(2))),[200,403])
        records = self.messages(2)
        self.assertEqual({r['trace_id']:r['status'] for r in records},{'0'*32:200,'1'*32:403})
        for record in records: self.assert_partition(record)

    def test_duplicate_correlation_is_unlinked(self):
        with self.raw() as sock:
            sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nX-Chakra-Diag-Id: '+b'a'*32+
                         b'\r\nX-Chakra-Diag-Id: '+b'b'*32+b'\r\nConnection: close\r\n\r\n')
            while sock.recv(4096): pass
        records=self.messages(1)
        self.assertIsNone(records[0]['trace_id'])


if __name__ == '__main__': unittest.main()
