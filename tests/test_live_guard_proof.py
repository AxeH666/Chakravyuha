"""Internal proof tests; native SQL/lock behavior requires integration probes."""
import contextlib
import threading
import unittest
from unittest.mock import patch
from chakravyuh.sessions import Registry, Denied


class LiveGuardTests(unittest.TestCase):
    def registry(self):
        registry=Registry({},'fixture')
        @contextlib.contextmanager
        def connection():yield object()
        registry.connect=connection
        return registry

    def test_only_original_unchanged_identity_inside_guard_is_valid(self):
        registry=self.registry()
        identity=dict(principal='user-a',family='f'*32,epoch=1)
        with patch.object(registry,'_locked',return_value=identity), patch.object(registry,'audit',return_value='c'):
            with self.assertRaises(Denied):registry.require_guard(identity)
            with registry.guard('opaque') as current:
                self.assertEqual(registry.require_guard(current)['epoch'],1)
                returned=registry.require_guard(current);returned['epoch']=9
                self.assertEqual(registry.require_guard(current)['epoch'],1)
                with self.assertRaises(Denied):registry.require_guard(dict(current))
                current['epoch']=2
                with self.assertRaises(Denied):registry.require_guard(current)
                current['epoch']=1
                with self.assertRaises(Denied):self.registry().require_guard(current)
                result=[]
                def other():
                    try:registry.require_guard(current)
                    except Denied:result.append('denied')
                worker=threading.Thread(target=other);worker.start();worker.join()
                self.assertEqual(result,['denied'])
            with self.assertRaises(Denied):registry.require_guard(identity)

    def test_exception_releases_proof(self):
        registry=self.registry();identity=dict(principal='user-a',family='f'*32,epoch=1)
        with patch.object(registry,'_locked',return_value=identity), patch.object(registry,'audit',return_value='c'):
            with self.assertRaises(RuntimeError):
                with registry.guard('opaque'):
                    raise RuntimeError('interrupted')
        with self.assertRaises(Denied):registry.require_guard(identity)


class ReconciliationGuardTests(unittest.TestCase):
    def test_lock_order_and_guard_lifetime(self):
        registry=Registry({},'fixture')
        events=[]
        rows=[{'principal':'user-a','family':'f'*32}, {'id':'user-a'},
              {'id':'f'*32,'principal':'user-a'}, {'family':'f'*32}]
        class Result:
            def __init__(self, row):self.row=row
            def fetchone(self):return self.row
        class Connection:
            def execute(self, query, params):
                events.append((query,params))
                return Result(rows.pop(0))
        @contextlib.contextmanager
        def connection():
            events.append('begin')
            try:yield Connection()
            finally:events.append('end')
        registry.connect=connection
        with registry.reconciliation_guard('a'*32):
            self.assertEqual(events[0], 'begin')
            self.assertIn('FOR SHARE', events[2][0])
            self.assertIn('FOR UPDATE', events[3][0])
            self.assertEqual(events[1][1], ('a'*32,'fixture'))
            self.assertNotIn('end', events)
        self.assertEqual(events[-1], 'end')

    def test_unknown_or_changed_operation_cannot_enter(self):
        from chakravyuh.runtime import RuntimeFailure
        for rows in ([None], [{'principal':'user-a','family':'f'*32}, {'id':'user-a'},
                              {'id':'f'*32,'principal':'user-a'}, {'family':'e'*32}]):
            registry=Registry({},'fixture')
            class Result:
                def fetchone(self):return rows.pop(0)
            class Connection:
                def execute(self, *_):return Result()
            @contextlib.contextmanager
            def connection():yield Connection()
            registry.connect=connection
            with self.assertRaises(RuntimeFailure):
                with registry.reconciliation_guard('a'*32):
                    self.fail('unexpected guarded reconciliation')


if __name__=='__main__':unittest.main()
