"""Refresh race regression; native Vault proof is a separate acceptance gate."""
import contextlib
import threading
import time
import unittest
from unittest.mock import Mock
from chakravyuh.credential_inventory import CredentialManager


class RefreshTests(unittest.TestCase):
    def test_waiter_reuses_token_committed_by_other_waiter(self):
        manager=object.__new__(CredentialManager)
        identity=dict(family='f'*32,epoch=1)
        key=(identity['family'],1,'customer_a','decrypt')
        manager.registry=Mock(instance='fixture')
        manager.registry.require_guard.return_value=identity
        row=dict(family=identity['family'],epoch=1,instance='fixture',closed_at=None,
                 resources=dict(target='customer_a',action='read'),cached_phase='active')
        db=Mock();db.execute.return_value.fetchone.return_value=row
        @contextlib.contextmanager
        def connection():yield db
        manager.registry.connect=connection
        manager.lock=threading.Lock();manager.changed=threading.Condition(manager.lock)
        manager.admission=threading.BoundedSemaphore(8)
        manager.ready=True;manager.lease=1;manager.operations={}
        old=dict(key=key,eligible_until=0,users=1,token='old')
        replacement=dict(key=key,eligible_until=time.monotonic()+20,users=1,token='new')
        manager.entries={'old':old};manager.current={key:'old'}
        manager.issuers=Mock()
        def another_waiter(_):
            old['users']=0
            manager.entries['new']=replacement;manager.current[key]='new'
        manager.changed.wait=another_waiter
        self.assertEqual(manager.acquire(identity,'op','customer_a','decrypt'),('new','new'))
        self.assertEqual(replacement['users'],2)
        self.assertEqual(manager.operations['op']['handle'],'new')
        manager.issuers.for_resource.assert_not_called()
        self.assertEqual(db.execute.call_count,1)


if __name__=='__main__':unittest.main()
