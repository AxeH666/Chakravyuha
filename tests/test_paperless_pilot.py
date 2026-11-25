"""Focused owner-profile boundaries; native processing is qualified separately."""

import json
from pathlib import Path
import tempfile
import unittest

from tools.paperless_pilot import Paperless


class PaperlessInputTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup)
        self.root=Path(self.directory.name);(self.root/'private').mkdir(mode=0o700)
        self.profile={'origin':'http://127.0.0.1:23020','project':'owned-paperless','deployment_id':'a'*32,'token':'synthetic-test-token','document_id':1,'document_title':'synthetic'}
        self.deployment={'image_ids':{s:'sha256:'+'b'*64 for s in ('webserver','db','broker')}}

    def load(self):
        for name,value in (('baseline-profile.json',self.profile),('deployment.json',self.deployment)):
            path=self.root/'private'/name;path.write_text(json.dumps(value));path.chmod(0o600)
        return Paperless(self.root)

    def test_three_service_profile_and_normal_document_read_path(self):
        app=self.load();self.assertEqual(app.read_path,'/api/documents/1/');self.assertEqual(app.target,'webserver')

    def test_incomplete_service_set_refused(self):
        self.deployment['image_ids'].pop('broker')
        with self.assertRaisesRegex(ValueError,'service set'):self.load()

    def test_url_cannot_redirect_credentials_or_select_external_host(self):
        for origin in ('http://example.invalid:23020','http://u:p@127.0.0.1:23020','http://127.0.0.1:23020?x=1','http://127.0.0.1:23020#fragment'):
            self.profile['origin']=origin
            with self.assertRaises(ValueError):self.load()

    def test_missing_seed_cannot_claim_a_read(self):
        self.profile['document_id']=None;app=self.load()
        with self.assertRaisesRegex(ValueError,'seed'):app.read()


class FailedWorkflowRetentionTests(unittest.TestCase):
    def test_partial_prefix_survives_failure_before_baseline(self):
        import contextlib
        import io
        from unittest.mock import patch
        from tools import qualify_paperless_adapter as driver
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'.local').mkdir(mode=0o700);(root/'.local/adapter-d6').mkdir(mode=0o700)
            (root/'docs/evidence').mkdir(parents=True)
            hashes={'synthetic-source':'a'*64}
            (root/'docs/evidence/adapter-d5-twenty-qualification.json').write_text(json.dumps({'core_hashes':hashes,'tool_hashes':hashes}))
            output=root/'result.json'
            class FailedApplication:
                def __init__(self,*args):self.last_workflows=[]
                def workflows(self,count):
                    self.last_workflows.append({'index':0,'status':'INCOMPLETE','steps':[{'operation':'upload','status':200}]})
                    raise RuntimeError('synthetic failure before task completion')
            argv=['qualify_paperless_adapter','qualify','--deployment',str(root/'owner'),'--output',str(output)]
            with patch.object(driver,'ROOT',root),patch.object(driver.lab,'FAILURES',root),patch('chakravyuh.runtime.ROOT',root),patch.object(driver,'Paperless',FailedApplication),patch.object(driver,'fingerprints',return_value=hashes),patch.object(driver.lab,'run',return_value='a'*40),patch('sys.argv',argv),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(driver.main(),1)
            result=json.loads(output.read_text())
            self.assertEqual(result['status'],'FAIL')
            self.assertEqual(result['partial_workflows'][0]['steps'][0]['status'],200)
            self.assertEqual(result['partial_workflows'][0]['status'],'INCOMPLETE')
