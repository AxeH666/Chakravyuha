"""Owner input/call-boundary tests; these are not native security acceptance."""

import copy
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from tools.application_profiles import application_request
from tools.qualify_docker_adapter import load_profile


class PilotInputTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup)
        self.path=Path(self.directory.name)/'profile.json'
        self.value={'origin':'http://127.0.0.1:23000','token':'synthetic-test-token',
            'company_id':'b4951d5b-c892-48a7-839b-641f3a6d4096','company_name':'synthetic company',
            'project':'owned-project','deployment_id':'a'*32,
            'containers':[{'service':name,'id':str(i)*64,'image':'sha256:'+'b'*64,'started_at':'2026-11-25T00:00:00Z'}
                          for i,name in enumerate(('server','worker','db','redis'),1)]}

    def load(self,value):
        self.path.write_text(json.dumps(value));self.path.chmod(0o600)
        return load_profile(self.path)

    def test_declared_four_distinct_services_load(self):
        self.assertEqual(len(self.load(self.value)['containers']),4)

    def test_duplicate_native_id_cannot_pad_coverage_or_counters(self):
        value=copy.deepcopy(self.value);value['containers'][1]['id']=value['containers'][0]['id']
        with self.assertRaisesRegex(ValueError,'distinct'):self.load(value)

    def test_missing_or_duplicate_service_refused_before_native_reads(self):
        value=copy.deepcopy(self.value);value['containers'][1]['service']='server'
        with self.assertRaisesRegex(ValueError,'distinct'):self.load(value)

    def test_application_calls_refuse_external_or_credential_url(self):
        for origin in ('https://127.0.0.1:23000','http://example.invalid:80','http://u:p@127.0.0.1:23000','http://127.0.0.1:23000/path'):
            with self.assertRaises(ValueError):application_request(origin,'GET','/')

    def test_redirect_is_not_followed_with_application_credentials(self):
        paths=[]
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                self.send_response(302);self.send_header('Location','/must-not-follow');self.send_header('Content-Length','0');self.end_headers()
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever);thread.start()
        try:
            status,_,_,_=application_request('http://127.0.0.1:'+str(server.server_port),'GET','/start',headers={'Authorization':'Bearer synthetic-test-token'})
            self.assertEqual(status,302);self.assertEqual(paths,['/start'])
        finally:server.shutdown();thread.join();server.server_close()
