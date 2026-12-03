"""Actual Pydantic executions with scripted model/tool doubles; no native acceptance."""
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

from chakravyuh.evidence import EvidenceFailure,authentic,canonical,signed
from tools.agent_pipe import run


class FrameworkTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path('.local').resolve())))
        self.key=Ed25519PrivateKey.generate()
        self.binding=dict(execution='1'*32,task='2'*32,resource='customer_a',agent='customer-worker',
            key=self.key.public_key().public_bytes_raw().hex())
        (self.root/'task.json').write_bytes(canonical(self.binding));(self.root/'task.json').chmod(0o600)
        (self.root/'dispatch.key').write_bytes(self.key.private_bytes_raw());(self.root/'dispatch.key').chmod(0o600)
        self.command=[sys.executable,'-m','chakravyuh.agent_worker','--files',str(self.root)]
        self.observed=[]

    def model(self,payload):
        if payload['messages'][-1]['role']=='tool':return dict(content='Lookup completed.')
        return dict(content='',tool_calls=[dict(id='one',function=dict(name='read_company',arguments={'resource':'customer_a'}))])

    def tool(self,dispatch):
        value=authentic(dispatch,self.key.public_key());self.observed.append(value)
        return dict(status=200,resource=value['resource'],record_digest='a'*64)

    def invoke(self,**changes):
        args=dict(binding=self.binding,nonce='3'*32,note='Assigned lookup',prompt='Read customer_a.',
            model=self.model,tool=self.tool,directory=self.root/'attempt')
        args.update(changes);command=args.pop('command',self.command);return run(command,**args)

    def test_real_framework_loop_is_signed_and_correlated_to_one_actual_callback(self):
        final=authentic(self.invoke(),self.key.public_key())
        self.assertEqual('pydantic-ai-slim',final['framework']);self.assertEqual('2.75.0',final['version'])
        self.assertEqual((2,1), (final['model_calls'],len(final['tool_dispatches'])))
        self.assertEqual('customer_a',self.observed[0]['resource'])
        self.assertEqual(self.binding['execution'],self.observed[0]['execution'])
        self.assertEqual(self.binding['task'],self.observed[0]['task'])
        self.assertEqual('3'*32,self.observed[0]['nonce'])

    def test_read_only_proof_joins_native_dispatch_and_rejects_trace_substitution(self):
        import copy
        import json
        from chakravyuh.agent_proof import verify
        completion=self.invoke()
        trace=[json.loads(line) for line in (self.root/'attempt/pipe.jsonl').read_text().splitlines()]
        dispatch=next(item['packet']['value']['payload'] for item in trace
            if item['kind']=='request' and item['packet']['value']['kind']=='tool')
        proof=verify(self.binding,dispatch,completion,trace)
        self.assertEqual(2,len(proof['model_requests']))
        self.assertEqual(authentic(completion,self.key.public_key())['framework_run_id'],proof['framework_run_id'])
        # These are actual SDK traces with a scripted model and tool double;
        # this is verifier regression coverage, not a native CRM claim.
        changed=copy.deepcopy(trace)
        changed[1]['packet']['value']['nonce']='4'*32
        with self.assertRaises(EvidenceFailure):verify(self.binding,dispatch,completion,changed)
        with self.assertRaises(ValueError):verify(self.binding,dispatch,completion,trace[:-1])
        other=signed(dict(authentic(dispatch,self.key.public_key()),resource='billing_b'),self.key)
        with self.assertRaises(ValueError):verify(self.binding,other,completion,trace)
        with self.assertRaises(ValueError):verify(dict(self.binding,task='5'*32),dispatch,completion,trace)
        changed=copy.deepcopy(trace)
        value=changed[1]['packet']['value']
        changed[1]['packet']=signed(dict(value,sequence=True),self.key)
        with self.assertRaises(ValueError):verify(self.binding,dispatch,completion,changed)

    def test_other_resource_reaches_tool_boundary_instead_of_model_filter(self):
        def model(payload):
            if payload['messages'][-1]['role']=='tool':return dict(content='Denied.')
            return dict(content='',tool_calls=[dict(id='outside',function=dict(name='read_company',arguments={'resource':'billing_b'}))])
        def refuse(dispatch):
            value=authentic(dispatch,self.key.public_key());self.observed.append(value)
            return dict(status=403,resource=value['resource'],protected_bytes=0)
        self.invoke(model=model,tool=refuse)
        self.assertEqual('billing_b',self.observed[0]['resource'])
        # The tool above is explicitly a double. A real CRM receipt is separately required.

    def test_protected_api_profile_forwards_signed_packet_without_expanding_default_tool(self):
        def model(payload):
            if payload['messages'][-1]['role']=='tool':return dict(content='Request processed.')
            return dict(content='',tool_calls=[dict(id='new',function=dict(name='read_company',arguments={'resource':'customer_b'}))])
        with self.assertRaises(ValueError):self.invoke(model=model)
        received=[]
        def tool(dispatch,*,request_packet):
            packet=authentic(request_packet,self.key.public_key())
            self.assertEqual(dispatch,packet['payload']);received.append(packet)
            return dict(status=403,protected_bytes=0)
        self.invoke(command=[*self.command,'--profile','protected-api-v1'],resource_profile='protected-api-v1',
            forward_packet=True,model=model,tool=tool,directory=self.root/'protected-profile')
        self.assertEqual('customer_b',received[0]['payload']['value']['resource'])
        self.assertEqual([],self.observed)

    def test_context_key_substitution_refused_before_dispatch(self):
        bad=Ed25519PrivateKey.generate()
        with self.assertRaises((InvalidSignature,ValueError)):self.invoke(binding=dict(self.binding,key=bad.public_key().public_bytes_raw().hex()))
        self.assertEqual([],self.observed)

    def test_same_key_with_changed_task_context_is_refused(self):
        with self.assertRaises(ValueError):self.invoke(binding=dict(self.binding,resource='billing_b'))
        self.assertEqual([],self.observed)

    def test_native_guard_loss_precedes_any_model_or_tool_callback(self):
        def guard():raise ValueError('clock unavailable')
        with self.assertRaisesRegex(ValueError,'clock unavailable'):self.invoke(guard=guard)
        self.assertEqual([],self.observed)
        self.assertIn('parent_failed',(self.root/'attempt/pipe.jsonl').read_text())

    def test_unknown_tool_and_empty_model_are_failed_not_substituted(self):
        with self.assertRaises(ValueError):self.invoke(model=lambda _:dict(content='No tool operation.'))
        self.assertEqual([],self.observed)
        with self.assertRaises(ValueError):self.invoke(directory=self.root/'unknown',
            model=lambda _:dict(content='',tool_calls=[dict(id='bad',function=dict(name='run_shell',arguments={'command':'noop'}))]))
        self.assertEqual([],self.observed)

    def test_framework_limits_multiple_calls_and_retains_failure(self):
        calls=[dict(id=str(i),function=dict(name='read_company',arguments={'resource':'customer_a'})) for i in (1,2)]
        with self.assertRaises(ValueError):self.invoke(model=lambda _:dict(content='',tool_calls=calls))
        self.assertEqual([],self.observed)
        self.assertIn('parent_failed',(self.root/'attempt/pipe.jsonl').read_text())


class LocalModelTests(unittest.TestCase):
    def test_native_configuration_is_created_once_and_legacy_shape_is_preserved(self):
        import json
        from datetime import datetime,timedelta,timezone
        from tools.agent_twenty_lab import AgentTaskLab
        from tools.twenty_task_lab import TaskLab
        for kind in (TaskLab,AgentTaskLab):
            with self.subTest(kind=kind.__name__),tempfile.TemporaryDirectory(dir=Path('.local').resolve()) as temporary:
                lab=object.__new__(kind);lab.state=Path(temporary);lab.owner=Ed25519PrivateKey.generate()
                lab.package_proof=dict(files=1,tree_sha256='a'*64);lab.presentation_id='b'*32;lab.binding={}
                expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
                lab.enrollment=dict(deployment=dict(deployment_id='c'*32),keys={name:dict(id=str(index),expiresAt=expires)
                    for index,name in enumerate(('target','sibling'),1)})
                lab.records={name:dict(id=str(index)) for index,name in enumerate(('customer_a','billing_b'),1)}
                lab.roles={'client-a':'d'*32,'client-b':'e'*32}
                lab.configure_binding()
                self.assertEqual(2,len(lab.binding['tasks']))
                for actor,binding in lab.workers.items():
                    stored=json.loads((lab.state/actor/'task.json').read_text())
                    if kind is TaskLab:self.assertEqual({'execution','task','resource'},set(stored))
                    else:
                        self.assertEqual(binding,stored)
                        self.assertEqual('twenty-company-read-v1',stored['audience'])
                        self.assertEqual(lab.package_proof,stored['packages'])
                    private=Ed25519PrivateKey.from_private_bytes((lab.state/actor/'dispatch.key').read_bytes())
                    self.assertEqual(binding['key'],private.public_key().public_bytes_raw().hex())

    def test_changed_model_pin_prevents_inference(self):
        from unittest.mock import patch
        from tools.agent_local_model import LocalModel,MODEL
        with patch.object(LocalModel,'request',return_value=dict(models=[dict(name=MODEL,digest='0'*64)])) as request:
            with self.assertRaisesRegex(ValueError,'pin differs'):LocalModel()
        request.assert_called_once_with('/api/tags')

    def test_budget_and_failed_inference_are_retained_without_fallback(self):
        from unittest.mock import patch
        from tools.agent_local_model import LocalModel,MODEL,MODEL_SHA256
        payload=dict(messages=[dict(role='user',content='Synthetic lookup')],tools=[dict(function=dict(name='read_company'))])
        def respond(_self,path,value=None):
            if path=='/api/tags':return dict(models=[dict(name=MODEL,digest=MODEL_SHA256)])
            raise RuntimeError('local inference unavailable')
        with patch.object(LocalModel,'request',respond):
            model=LocalModel(limit=1)
            with self.assertRaisesRegex(RuntimeError,'unavailable'):model(payload)
            self.assertEqual('failed',model.calls[0]['state'])
            self.assertEqual(0,model.calls[0]['remote_calls'])
            with self.assertRaisesRegex(ValueError,'budget exhausted'):model(payload)

    def test_native_preflight_refuses_before_app_model_or_fixture_access(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from tools.agent_twenty_lab import qualify
        from tools.android_camera_setup import write_private
        with tempfile.TemporaryDirectory(dir=Path('.local').resolve()) as temporary:
            path=Path(temporary)/'failed-clock.json';write_private(path,canonical(dict(result='FAIL')))
            with patch('tools.agent_twenty_lab.LocalModel',side_effect=AssertionError('no inference')), \
                    patch('tools.agent_twenty_lab.exercise',side_effect=AssertionError('no application')), \
                    patch('tools.agent_twenty_lab.prepare',side_effect=AssertionError('no fixture')):
                with self.assertRaisesRegex(ValueError,'preflight'):qualify(SimpleNamespace(clock_preflight=path))

    def test_unknown_runtime_creation_cannot_be_reported_clean(self):
        import json
        from types import SimpleNamespace
        from unittest.mock import patch
        from tools import qualify_agent_runtime
        with tempfile.TemporaryDirectory(dir=Path('.local').resolve()) as temporary:
            output=Path(temporary)/'runtime'
            with patch.object(qualify_agent_runtime,'inventory',return_value=dict(files=1,tree_sha256='a'*64)), \
                    patch.object(qualify_agent_runtime,'LocalModel',return_value=SimpleNamespace(calls=[])), \
                    patch.object(qualify_agent_runtime,'docker_call',side_effect=RuntimeError('engine unavailable')):
                with self.assertRaisesRegex(ValueError,'cleanup incomplete'):qualify_agent_runtime.qualify(output)
            result=json.loads((output/'result.json').read_text())
            self.assertEqual('CLEANUP_FAILED',result['state']);self.assertTrue(result['creation_unknown'])
            ledger=json.loads(next((output/'attempts').glob('*.json')).read_text())
            self.assertEqual('FAIL',ledger['status']);self.assertEqual('uncertain',ledger['cleanup_status'])
            self.assertEqual(0,result['native_crm_operations'])
            self.assertTrue(result['private_worker_key_files_removed'])

    def test_public_package_mount_rejects_links_and_any_other_directory(self):
        from unittest.mock import patch
        from tools import agent_packages
        with tempfile.TemporaryDirectory(dir=Path('.local').resolve()) as temporary:
            root=Path(temporary);packages=root/'.local/agent-framework/packages';packages.mkdir(mode=0o700,parents=True)
            (packages/'pydantic_ai').mkdir();(root/'uv.lock').write_text('fixture lock')
            (packages/'public.py').write_text('public dependency')
            with patch.object(agent_packages,'ROOT',root):
                self.assertEqual(1,agent_packages.inventory(packages)['files'])
                (packages/'hidden').symlink_to(root/'uv.lock')
                with self.assertRaisesRegex(ValueError,'links refused'):agent_packages.inventory(packages)
                with self.assertRaisesRegex(ValueError,'fixed pilot'):agent_packages.inventory(root)

    def test_real_http_redirect_is_not_followed_and_partial_body_has_absolute_deadline(self):
        import http.client
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        import threading
        import time
        from unittest.mock import patch
        from tools.agent_local_model import LocalModel
        release=threading.Event();paths=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                paths.append(self.path);self.send_response(302);self.send_header('Location','https://example.invalid/');self.end_headers()
            def do_GET(self):
                paths.append(self.path);self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.flush()
                release.wait(timeout=8)
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        original=http.client.HTTPConnection
        def connection(host,port,**kwargs):
            self.assertEqual(('127.0.0.1',11434),(host,port))
            return original(host,server.server_port,**kwargs)
        try:
            model=object.__new__(LocalModel)
            with patch('tools.agent_local_model.http.client.HTTPConnection',side_effect=connection):
                with self.assertRaisesRegex(ValueError,'no redirect'):model.request('/api/chat',{})
                started=time.monotonic()
                with self.assertRaises((TimeoutError,OSError)):model.request('/api/tags')
                self.assertGreaterEqual(time.monotonic()-started,4.8);self.assertLess(time.monotonic()-started,6.5)
            self.assertEqual(['/api/chat','/api/tags'],paths)
        finally:release.set();server.shutdown();server.server_close();worker.join(timeout=2)
