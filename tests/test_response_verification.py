"""Verifier fault isolation; native scoped-handle proof is tested separately."""
import contextlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from chakravyuh.response_lab import RevocationVerifier


class Controller:
    def __init__(self, scope, available=True):
        self.accessor='controller-'+scope
        self.available=available
        self.calls=[]

    def call(self, method, path, body):
        self.calls.append(body['accessor'])
        if body['accessor']==self.accessor:
            return (200,{'data':{'accessor':self.accessor}},0) if self.available else (403,{},0)
        return 400,{},0


class VerificationTests(unittest.TestCase):
    def verifier(self, principal='synthetic-admin', targets=('customer_a','billing_b')):
        rows=[{'closed_at':1,'resources':{'target':target,'phase':'closed','vault_accessor':'retired-'+target}} for target in targets]
        state={'state':'revoked','principal':principal}
        class Registry:
            @contextlib.contextmanager
            def connect(self):yield self
            def execute(self, *_):return self
            def fetchone(self):return state
            def fetchall(self):return rows
        class Database:
            def __enter__(self):return self
            def __exit__(self,*_):pass
            def execute(self,*_):return self
            def fetchone(self):return (0,)
        controllers={scope:Controller(scope) for scope in ('a','b')}
        verifier=RevocationVerifier.__new__(RevocationVerifier)
        verifier.registry=Registry();verifier.manifest={}
        verifier.credentials={'family':{'principal':principal,'token':'synthetic-unit-token'}}
        verifier.issuers=SimpleNamespace(scopes={scope:SimpleNamespace(controller=lambda c=c:c) for scope,c in controllers.items()})
        self.enterContext(patch('chakravyuh.response_lab.business_lab.db_config',return_value={}))
        self.enterContext(patch('chakravyuh.response_lab.psycopg.connect',return_value=Database()))
        self.enterContext(patch('chakravyuh.response_lab.business_lab.call',return_value=(403,{},0)))
        return verifier,controllers,rows

    def test_admin_observed_handles_use_both_actual_resource_issuers(self):
        verifier,controllers,_=self.verifier()
        result=verifier('family')
        self.assertTrue(result['resource_handles_fenced'])
        self.assertEqual(result['vault_scopes_checked'],['a','b'])
        self.assertEqual(result['vault_accessors_checked'],2)
        self.assertEqual(controllers['a'].calls,['controller-a','retired-customer_a','controller-a'])
        self.assertEqual(controllers['b'].calls,['controller-b','retired-billing_b','controller-b'])

    def test_customer_b_uses_customer_issuer_not_principal_suffix(self):
        verifier,controllers,_=self.verifier('user-b',('customer_b',))
        self.assertTrue(verifier('family')['resource_handles_fenced'])
        self.assertEqual(controllers['b'].calls,[])
        self.assertIn('retired-customer_b',controllers['a'].calls)

    def test_unavailable_scope_positive_control_prevents_verified_fencing(self):
        verifier,controllers,_=self.verifier()
        controllers['b'].available=False
        result=verifier('family')
        self.assertFalse(result['resource_handles_fenced'])
        self.assertFalse(result['vault_lookup_controls'])
        self.assertEqual(controllers['b'].calls.count('controller-b'),2)

    def test_missing_resource_or_accessor_is_unknown_not_closed(self):
        for missing in ('target','vault_accessor'):
            with self.subTest(missing=missing):
                verifier,_,rows=self.verifier()
                rows[0]['resources'].pop(missing)
                self.assertFalse(verifier('family')['resource_handles_fenced'])


if __name__=='__main__':unittest.main()
