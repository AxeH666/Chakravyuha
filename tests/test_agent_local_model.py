"""Offline budget/profile checks; no inference, model endpoint or native effect."""
import unittest
from unittest.mock import patch

from tools.agent_local_model import LocalModel, MODEL, MODEL_SHA256
from tools.agent_response_lab import response_model


class LocalModelBudgetTests(unittest.TestCase):
    def metadata(self,path,payload=None):
        self.assertEqual('/api/tags',path)
        self.assertIsNone(payload)
        return dict(models=[dict(name=MODEL,digest=MODEL_SHA256)])

    def test_actual_response_factory_accepts_its_explicit_sixteen_call_profile(self):
        with patch.object(LocalModel,'request',side_effect=self.metadata) as request:
            model=response_model()
        self.assertEqual((16,'scoped-response-v1',[]),(model.limit,model.profile,model.calls))
        self.assertEqual(1,request.call_count)

    def test_default_twelve_call_bound_and_unknown_or_larger_profiles_stay_refused(self):
        for arguments in (dict(limit=13),dict(limit=16),dict(limit=17,profile='scoped-response-v1'),
                          dict(limit=True,profile='scoped-response-v1'),dict(limit=16,profile='unknown')):
            with self.subTest(arguments=arguments),patch.object(LocalModel,'request') as request:
                with self.assertRaises(ValueError):LocalModel(**arguments)
                request.assert_not_called()
        with patch.object(LocalModel,'request',side_effect=self.metadata):
            model=LocalModel()
        self.assertEqual((12,'default'),(model.limit,model.profile))

    def test_sixteen_call_ceiling_is_enforced_before_any_seventeenth_request(self):
        def fixture(path,payload=None):
            if path=='/api/tags':return dict(models=[dict(name=MODEL,digest=MODEL_SHA256)])
            self.assertEqual('/api/chat',path)
            return dict(model=MODEL,done=True,message=dict(content='OFFLINE CLIENT TEST'))
        payload=dict(messages=[dict(role='user',content='Offline client budget test')],
                     tools=[dict(function=dict(name='read_company'))])
        with patch.object(LocalModel,'request',side_effect=fixture) as request:
            model=response_model()
            for _ in range(16):model(payload)
            calls=request.call_count
            with self.assertRaisesRegex(ValueError,'budget exhausted'):model(payload)
            self.assertEqual(calls,request.call_count)
        self.assertEqual(16,len(model.calls))
        self.assertTrue(all(row['state']=='completed' and row['remote_calls']==0 for row in model.calls))


if __name__=='__main__':unittest.main()
