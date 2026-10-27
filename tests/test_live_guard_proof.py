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


if __name__=='__main__':unittest.main()
