"""Reject incomplete/stale attribution; synthetic tests are not native proof."""
import json
from pathlib import Path
import tempfile
import unittest

from critical_path_v3 import validate_messages, category


class MessageValidationTests(unittest.TestCase):
    def fixture(self,directory):
        clock={'same_boot':True,'host_boot_id':'boot','authorizer_boot_id':'boot'}
        (directory/'clock-context.json').write_text(json.dumps(clock))
        rows=[dict(trace_id='a'*32,label='measured',variant='protected',status=200)]
        records=[]
        for service,stage in [('authorizer','edge'),('authorizer','execution'),('business-a','execution')]:
            spans=[dict(id=0,parent=None,name='http.handler',start_ns=0,end_ns=10)]
            if service=='authorizer':
                spans.append(dict(id=1,parent=0,name='runtime.authorization_server.handle_call',start_ns=1,end_ns=9))
            records.append(dict(schema='chakra-latency-spans-v2',boot_id='boot',service=service,
                                pid=1,connection_id=stage,message_index=1,trace_id='a'*32,stage=stage,spans=spans))
        path=directory/'spans-fixture.jsonl'
        def write():path.write_text(''.join(json.dumps(r)+'\n' for r in records))
        write()
        return {'arguments':{'mode':'traced'}},{'cleanup_verified':True,'source_unchanged':True,
                    'rows':rows,'artifact_sha256':{path.name:'verified-by-caller'}},records,write

    def test_complete_messages_and_missing_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);plan,manifest,records,write=self.fixture(directory)
            self.assertTrue(validate_messages(directory,plan,manifest)['complete'])
            records.pop(0);write()
            result=validate_messages(directory,plan,manifest)
            self.assertFalse(result['complete'])
            self.assertIn(['authorizer','edge'],result['coverage'][0]['missing'])

    def test_legacy_connection_scope_and_duplicate_message_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);plan,manifest,records,write=self.fixture(directory)
            records[0]['schema']='chakra-latency-spans-v1';write()
            with self.assertRaisesRegex(ValueError,'schema'):validate_messages(directory,plan,manifest)
            records[0]['schema']='chakra-latency-spans-v2';records.append(records[0]);write()
            with self.assertRaisesRegex(ValueError,'duplicate server'):validate_messages(directory,plan,manifest)

    def test_wrong_clock_unsigned_file_and_bad_parent_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);plan,manifest,records,write=self.fixture(directory)
            records[0]['boot_id']='another-host';write()
            with self.assertRaisesRegex(ValueError,'clock'):validate_messages(directory,plan,manifest)
            records[0]['boot_id']='boot';records[0]['spans'][1]['end_ns']=11;write()
            with self.assertRaisesRegex(ValueError,'outside parent'):validate_messages(directory,plan,manifest)
            records[0]['spans'][1]['end_ns']=9;write();manifest['artifact_sha256']={}
            with self.assertRaisesRegex(ValueError,'unsigned'):validate_messages(directory,plan,manifest)

    def test_pooled_policy_cost_is_not_unattributed_server_work(self):
        spans=[dict(id=0,parent=None,name='http.handler'),dict(id=1,parent=0,name='Policy.decide'),
               dict(id=2,parent=1,name='network.response_headers')]
        self.assertEqual(category(spans[2],spans,'authorizer','execution'),'OPA.call')


if __name__=='__main__':unittest.main()
