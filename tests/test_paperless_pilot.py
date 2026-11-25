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
