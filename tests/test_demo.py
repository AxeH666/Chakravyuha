import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import demo, demo_pack as pack, runtime
from chakravyuh.evidence import canonical


class DemoPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local');self.addCleanup(self.tmp.cleanup)
        self.directory=Path(self.tmp.name);self.key=Ed25519PrivateKey.generate();self.public=self.key.public_key().public_bytes_raw();self.run_id='a'*32
        self.native={'component_result':'FAIL','checks':{'owned_fixtures_cleaned':True},'source_revision':'b'*40}
        self.score={'product_acceptance':'INCOMPLETE','release_ready':False,'gates':[{'id':'G14','status':'FAIL'}]}
        self.pqc={'component_result':'FAIL','checks':{'owned_cleanup':True}}
        self.collection={'browser':{'exit_code':1},'pqc':{'exit_code':1}}

    def publish(self):return pack.publish(self.directory,self.run_id,self.native,self.pqc,self.score,key=self.key,runbook=b'Local reproduction only',collection=self.collection)
    def verify(self):return pack.verify(self.directory,self.public,self.run_id)
    def resign(self,change):
        path=self.directory/'manifest.json';value=json.loads(path.read_text())['value'];change(value)
        path.write_bytes(canonical({'value':value,'signature':self.key.sign(pack.DOMAIN+canonical(value)).hex()}))

    def test_failed_native_result_is_retained_without_promoting_acceptance(self):
        self.publish();r=self.verify();self.assertEqual(r['walkthrough_result'],'FAIL_OR_UNKNOWN');self.assertFalse(r['release_ready'])
        self.assertEqual(r['product_acceptance'],'INCOMPLETE')

    def test_missing_native_assertions_cannot_become_success(self):
        self.native['component_result']='PASS';self.assertEqual(pack.walkthrough(self.native)['result'],'FAIL_OR_UNKNOWN')
        self.native['checks']={k:True for k in pack.REQUIRED_CHECKS}
        with self.assertRaisesRegex(ValueError,'signed receipts'):self.publish()

    def test_wrong_key_wrong_run_and_tamper_rejected(self):
        self.publish()
        for public,run_id in ((Ed25519PrivateKey.generate().public_key().public_bytes_raw(),self.run_id),(self.public,'c'*32)):
            with self.assertRaises(Exception):pack.verify(self.directory,public,run_id)
        (self.directory/'RUNBOOK.md').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'hash'):self.verify()

    def test_signed_traversal_and_extra_private_file_rejected(self):
        self.publish();self.resign(lambda v:v['files'].update({'../private.key':'a'*64}))
        with self.assertRaisesRegex(ValueError,'allowlist'):self.verify()
        self.resign(lambda v:v['files'].pop('../private.key'))
        (self.directory/'private.key').write_bytes(b'not a real key')
        with self.assertRaisesRegex(ValueError,'unexpected'):self.verify()

    def test_symlink_artifact_rejected_even_with_matching_content(self):
        self.publish();p=self.directory/'RUNBOOK.md';p.unlink();p.symlink_to('/etc/hostname')
        with self.assertRaisesRegex(ValueError,'regular'):self.verify()

    def test_signed_acceptance_overclaim_rejected(self):
        self.publish();self.resign(lambda v:v.update(product_acceptance='PASS',release_ready=True))
        with self.assertRaisesRegex(ValueError,'overclaim'):self.verify()

    def test_unsafe_image_and_private_export_not_accepted(self):
        with self.assertRaises(ValueError):pack.publish(self.directory,self.run_id,self.native,self.pqc,self.score,key=self.key,runbook=b'x',collection=self.collection,images={'browser-trace.zip':b'private'})
        for value in ('../key','https://elsewhere','x'*32,'a'*31):
            with self.assertRaises(ValueError):pack.identity(value)

    def test_reset_cannot_target_external_endpoint(self):
        state=self.directory
        (state/'demo.json').write_text(json.dumps({'endpoint':'https://external.invalid:443','incident':'a'*32}));(state/'demo.json').chmod(0o600)
        (state/'credentials.json').write_text('{"operator":"synthetic-test-only"}');(state/'credentials.json').chmod(0o600)
        with patch.object(demo.http.client,'HTTPSConnection') as connection:
            with self.assertRaisesRegex(ValueError,'local HTTPS'):demo.reset_live(state)
            connection.assert_not_called()

    def test_demo_lease_retains_unknown_and_blocks_reentry(self):
        with patch.object(demo,'root',return_value=self.directory):
            with demo.lease('test') as state:pass
            self.assertTrue((self.directory/'active.json').exists())
            with self.assertRaises(ValueError):
                with demo.lease('test'):pass

    def test_verified_cleanup_releases_only_matching_lease(self):
        with patch.object(demo,'root',return_value=self.directory):
            with demo.lease('test') as state:state['cleaned']=True
            self.assertFalse((self.directory/'active.json').exists())

    def test_reset_uses_required_request_marker_and_preserves_unknown(self):
        state=self.directory;ca=state/'ca.crt';ca.write_bytes(b'test certificate placeholder');ca.chmod(0o600)
        metadata={'endpoint':'https://localhost:12345','incident':'a'*32,'ca':str(ca)}
        for name,value in [('demo.json',metadata),('credentials.json',{'operator':'synthetic-test-only'})]:
            p=state/name;p.write_bytes(canonical(value));p.chmod(0o600)
        connection=Mock();connection.getresponse.side_effect=[Mock(status=200,read=Mock(return_value=canonical({'controls':{'reset_expected_instance':'b'*32}}))),Mock(status=200,read=Mock(return_value=canonical({'state':'unknown'})))]
        with patch.object(demo.ssl,'create_default_context',return_value=Mock()),patch.object(demo.http.client,'HTTPSConnection',return_value=connection):
            result=demo.reset_live(state)
        self.assertEqual(result,{'state':'unknown'})
        post=connection.request.call_args_list[1]
        self.assertEqual(post.args[:2],('POST','/api/incidents/'+'a'*32+'/reset'))
        self.assertEqual(post.kwargs['headers']['X-Chakra-Request'],'1')
        self.assertEqual(json.loads(post.kwargs['body'])['expected_instance'],'b'*32)
