"""Real role signatures and broker/writer state; all phone observations synthetic."""
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import datetime,timezone
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import json
import time
import unittest
from unittest.mock import patch

from chakravyuh.adapters import android_file_policy as p
from chakravyuh.adapters.android_file_cohort import (
    COUNT,DEADLINE_NS,INTERVAL_NS,MANIFEST,SEAL,manifest,verify_cohort,verify_sealed_bundle,verify_two_cycles,
)
from chakravyuh.adapters.android_file_evidence import NATIVE
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical,digest
from tests import test_android_file_report as fixture
from tools import android_file_cohort as cli
from tools.android_camera_setup import write_private
from tools.android_file_view import import_cohort


class CohortTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.FileReportTests('runTest');self.addCleanup(self.f.doCleanups);self.f.setUp()
        self.f.phase(p.GRANT);rid=self.f.phase(p.REVOKE)
        self.ticket=self.f.tickets[rid];self.receipt=self.f.store.receipt(rid)
        self.baseline=self.f.native(self.receipt['value']['state']['revision'])
        now=self.f.clock.now()
        value=dict(schema='android-file-cohort-v1',cohort_id='f'*32,
            report_registration=digest(self.f.envelope),scope_id=digest(self.f.scope),cycle=1,count=50,
            source_revision='e'*40,apk_sha256='d'*64,revocation_request=rid,
            ticket_sha256=digest(self.ticket),receipt_sha256=digest(self.receipt),
            expected_revision=self.receipt['value']['state']['revision'],starts_ns=now,expires_ns=now+900_000_000_000,
            observation_deadline_ns=DEADLINE_NS,interval_ns=INTERVAL_NS)
        self.plan=sign(value,self.f.private['owner'],MANIFEST)
        self.rows=[];self.points=[]
        for index in range(1,51):
            row=dict(slot=index,client='iphone',path='/probe/'+f'{index+1000:032x}',binding=digest(self.f.binding),
                policy_revision=self.f.reg['bootstrap'],utc=datetime.fromtimestamp((now+index*INTERVAL_NS)/1e9,timezone.utc).isoformat(),
                passed=True,expected='denied',status=403,response_bytes=0,sha256=None,elapsed_ns=10_000_000)
            point=deepcopy(self.baseline['value']);point['recorded_ns']+=index*INTERVAL_NS
            for counter in ('iphone_denials','denials','laptop_reads','reads'):point['phone'][counter]+=index
            point['phone']['last_denied_path']=row['path'];point['phone']['last_denied_client']='iphone'
            self.rows.append(row);self.points.append(sign(point,self.f.private['verifier'],NATIVE))

    def proof(self,**changes):
        args=dict(envelope=self.plan,ticket=self.ticket,receipt=self.receipt,baseline=self.baseline,
            snapshots=self.points,client_rows=self.rows,verifier=self.f.verifier)
        args.update(changes);return verify_cohort(**args)

    def bundle(self):
        return dict(manifest=self.plan,ticket=self.ticket,receipt=self.receipt,baseline=self.baseline,
            snapshots=self.points,client_rows=self.rows,seal=sign(self.proof(),self.f.private['verifier'],SEAL))

    def test_complete_source_count_stays_fixture_and_incomplete(self):
        proof=verify_sealed_bundle(self.bundle(),self.f.verifier)
        self.assertEqual((50,50,50),tuple(proof[k] for k in ('denials','exact_sibling_reads','individually_matched')))
        self.assertEqual('OFF_DEVICE_FIXTURE',proof['source_mode'])
        self.assertEqual('INCOMPLETE',proof['physical_protocol']);self.assertIsNone(proof['revocation_latency_ns'])
        self.assertEqual(self.proof(),proof)

    def test_missing_duplicate_reordered_and_protected_bytes_rejected(self):
        for changes in (dict(snapshots=self.points[:-1]),dict(client_rows=self.rows[:-1]),
                dict(client_rows=[self.rows[0],*self.rows[:-1]]),dict(client_rows=list(reversed(self.rows)))):
            with self.subTest(changes=list(changes)),self.assertRaises(ValueError):self.proof(**changes)
        for key,value in [('status',200),('response_bytes',1),('sha256','a'*64),('elapsed_ns',DEADLINE_NS+1),
                ('elapsed_ns',True),('passed',False),('path','/probe/'+'1'*32),('binding','e'*64)]:
            rows=deepcopy(self.rows);rows[17][key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):self.proof(client_rows=rows)

    def test_native_wrong_target_sibling_failures_counter_jump_or_epoch_change_rejected(self):
        for key,value in [('session','1'*32),('issuer_epoch','1'*32),('grant_revision',99),('authority_connected',False),
                ('last_denied_client','anonymous'),('last_denied_path','/probe/'+'1'*32),('anonymous_denials',1),
                ('iphone_reads',99),('iphone_denials',99),('denials',99),('reads',99),('laptop_reads',99),
                ('laptop_denials',1),('other_denials',1)]:
            points=deepcopy(self.points);point=points[19]['value'];point['phone'][key]=value
            points[19]=sign(point,self.f.private['verifier'],NATIVE)
            with self.subTest(key=key),self.assertRaises(ValueError):self.proof(snapshots=points)
        points=deepcopy(self.points);points[1]['value']['laptop']['status']=403
        points[1]=sign(points[1]['value'],self.f.private['verifier'],NATIVE)
        with self.assertRaises(ValueError):self.proof(snapshots=points)

    def test_frozen_manifest_substitution_signature_and_source_seal_rejected(self):
        for key,value in [('count',49),('cycle',True),('interval_ns',0),('observation_deadline_ns',6_000_000_000),
                ('expected_revision',99),('receipt_sha256','1'*64),('source_revision','main')]:
            plan=deepcopy(self.plan['value']);plan[key]=value;plan=sign(plan,self.f.private['owner'],MANIFEST)
            with self.subTest(key=key),self.assertRaises(ValueError):self.proof(envelope=plan)
        altered=deepcopy(self.bundle());altered['snapshots'][8]['value']['phone']['session']='1'*32
        with self.assertRaises(ValueError):verify_sealed_bundle(altered,self.f.verifier)
        altered=self.bundle();altered['seal']['value']['denials']=49
        altered['seal']=sign(altered['seal']['value'],self.f.private['verifier'],SEAL)
        with self.assertRaises(ValueError):verify_sealed_bundle(altered,self.f.verifier)
        # An asserted total or reused same-file cycle is insufficient.
        with self.assertRaises(ValueError):verify_two_cycles(self.proof(),self.proof(),self.f.verifier,self.f.verifier)
        second=deepcopy(self.plan['value']);second.update(cycle=2,cohort_id='1'*32)
        second=sign(second,self.f.private['owner'],MANIFEST)
        bundle=self.bundle();bundle['manifest']=second
        value=self.proof(envelope=second);bundle['seal']=sign(value,self.f.private['verifier'],SEAL)
        with self.assertRaises(ValueError):verify_two_cycles(self.bundle(),bundle,self.f.verifier,self.f.verifier)

    def test_two_complete_fresh_files_are_reverified_with_fixture_labels(self):
        original=fixture.FileReportTests.configure
        def fresh_file(instance,mode=None):
            instance.binding['file_sha256']='a'*64
            instance.file_registration=sign(dict(instance.binding,invitation_nonce='a'*64),instance.private['owner'],fixture.FILE_REGISTRATION)
            instance.scope=p.scope_for(instance.file_registration,instance.keys['owner'],'6'*64)
            instance.reg.update(file_registration=instance.file_registration,scope=instance.scope)
            return original(instance,mode)
        second=CohortTests('runTest');self.addCleanup(second.doCleanups)
        with patch.object(fixture.FileReportTests,'configure',fresh_file):second.setUp()
        plan=deepcopy(second.plan['value']);plan.update(cycle=2,cohort_id='1'*32)
        second.plan=sign(plan,second.f.private['owner'],MANIFEST)
        value=verify_two_cycles(self.bundle(),second.bundle(),self.f.verifier,second.f.verifier)
        self.assertEqual(100,value['individually_matched'])
        self.assertEqual(['OFF_DEVICE_FIXTURE']*2,value['source_modes'])
        self.assertEqual('INCOMPLETE',value['physical_protocol'])

    def test_public_report_recomputes_all_sources_and_refuses_missing_or_altered_join(self):
        write_private(self.f.root/'owner.pub',self.f.keys['owner'].public_bytes_raw())
        write_private(self.f.root/'registration.json',canonical(self.f.envelope))
        (self.f.root/'capture').mkdir(mode=0o700)
        write_private(self.f.root/'capture/signing.key',self.f.private['capture'].private_bytes_raw())
        write_private(self.f.root/'cohort.json',canonical(self.bundle()))
        with redirect_stdout(StringIO()):import_cohort(SimpleNamespace(directory=self.f.root,file=self.f.root/'cohort.json'))
        report=self.f.report();view=report.view()
        self.assertEqual(50,view['adapter']['file']['matched_cohorts'][0]['individually_matched'])
        self.assertEqual([],view['adapter']['verified_outcomes'])
        document=report();pins={k:v['tail'] for k,v in document['value']['artifacts'].items()}
        self.assertEqual('VERIFIED',self.f.verifier.verify_download(document,pins)['integrity'])
        entries=self.f.capture.entries()
        missing=self.f.resign([e for e in entries if e['value']['decision']['payload']!=self.points[30]])
        with self.assertRaises(ValueError):self.f.report(lambda:missing)()
        # Resign the outer capture after changing an unsigned client byte count;
        # a new capture signature must not bypass the original source join.
        changed=deepcopy(entries)
        next(e for e in changed if e['value']['decision']['kind']=='iphone' and e['value']['decision']['payload']['path']==self.rows[20]['path'])['value']['decision']['payload']['response_bytes']=1
        with self.assertRaises(ValueError):self.f.report(lambda:self.f.resign(changed))()

    def test_failed_clock_preflight_refuses_before_phone_construction(self):
        path=self.f.root/'clock.json'
        write_private(path,canonical(dict(result='FAIL',requested_seconds=300,elapsed_seconds=18.4,samples=185,
            failure='discontinuity',phone_calls=False)))
        with patch.object(cli,'NativeObserver',side_effect=AssertionError('no phone call')):
            with self.assertRaisesRegex(ValueError,'preflight'):
                cli.collect(SimpleNamespace(clock_preflight=path))

    def test_successful_passive_preflight_must_be_recent_and_complete(self):
        path=self.f.root/'clock.json'
        value=dict(result='PASS',requested_seconds=300,elapsed_seconds=300.1,samples=3000,failure=None,phone_calls=False)
        write_private(path,canonical(value));stamp=path.stat().st_mtime_ns
        self.assertEqual(64,len(cli.preflight(path,lambda:stamp+1)))
        with self.assertRaises(ValueError):cli.preflight(path,lambda:stamp+601_000_000_000)
        for k,v in [('samples',185),('elapsed_seconds',18.4),('phone_calls',True)]:
            changed=dict(value);changed[k]=v;path.write_bytes(canonical(changed))
            with self.subTest(key=k),self.assertRaises(ValueError):cli.preflight(path,lambda:stamp+1_000_000_000)

    def test_collector_retains_skipped_request_failure_and_closes_clock(self):
        class Clock:
            closed=False
            def challenge(self):return 'epoch'
            def check(self,*_):pass
            def close(self):self.closed=True
        phone=SimpleNamespace(status=lambda **_:dict(self.baseline['value']['phone'],iphone_denials=self.f.iphone_denials+2))
        observer=SimpleNamespace(phone=phone,capture=lambda:self.baseline);clock=Clock()
        directory=self.f.root/'attempt'
        with redirect_stdout(StringIO()):
            collector=cli.Collector(directory=directory,observer=observer,verifier=self.f.verifier,
                plan=self.plan,ticket=self.ticket,receipt=self.receipt,clock=clock,now_ns=self.f.clock.now)
            with self.assertRaisesRegex(ValueError,'missed or overlapping'):collector.collect()
        records=[json.loads(line) for line in (directory/'attempts.jsonl').read_text().splitlines()]
        self.assertEqual('failed',records[-1]['event']);self.assertEqual(0,records[-1]['slots'])
        self.assertTrue(clock.closed);self.assertTrue((directory/'baseline.json').exists())
        self.assertFalse(list(directory.glob('native-*')))

    def test_collector_clock_loss_precedes_phone_and_retains_failed_attempt(self):
        class Clock:
            closed=False
            def challenge(self):return 'epoch'
            def check(self,*_):raise ValueError('clock discontinuity')
            def close(self):self.closed=True
        clock=Clock();observer=SimpleNamespace(capture=lambda:self.fail('phone must not be called'))
        directory=self.f.root/'clock-loss'
        with redirect_stdout(StringIO()):
            collector=cli.Collector(directory=directory,observer=observer,verifier=self.f.verifier,
                plan=self.plan,ticket=self.ticket,receipt=self.receipt,clock=clock,now_ns=self.f.clock.now)
            with self.assertRaisesRegex(ValueError,'clock discontinuity'):collector.collect()
        self.assertTrue(clock.closed);self.assertIn('clock discontinuity',(directory/'attempts.jsonl').read_text())

    def test_real_tls_client_deadline_closes_only_owned_connection(self):
        import hashlib
        import socket
        import ssl
        import threading
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from chakravyuh.dashboard_lab import browser_pki
        from tools import iphone_file_entry
        directory=self.f.root/'tls';directory.mkdir(mode=0o700)
        pki=browser_pki(directory)
        pin=hashlib.sha256(x509.load_pem_x509_certificate((pki/'server.crt').read_bytes()).public_bytes(Encoding.DER)).hexdigest()
        server=socket.socket();server.bind(('127.0.0.1',0));server.listen(1);self.addCleanup(server.close)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(pki/'server.crt',pki/'server.key')
        disconnected=threading.Event();errors=[]
        def serve():
            try:
                with server.accept()[0] as raw,ctx.wrap_socket(raw,server_side=True) as peer:
                    peer.settimeout(7);header=b''
                    while b'\r\n\r\n' not in header:header+=peer.recv(4096)
                    peer.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
                    # Declared empty body without actual EOF cannot count as a denial.
                    self.assertEqual(b'',peer.recv(1));disconnected.set()
            except BaseException as error:errors.append(error)
        worker=threading.Thread(target=serve,daemon=True);worker.start();log=StringIO()
        target=dict(address='127.0.0.1',pin=pin,binding=digest(self.f.binding),policy_revision=self.f.reg['bootstrap'])
        started=time.monotonic()
        with patch.object(iphone_file_entry,'private_address',return_value='127.0.0.1'),redirect_stdout(StringIO()):
            self.assertFalse(iphone_file_entry.run(target,pki/'server.crt',pki/'server.key',log,port=server.getsockname()[1],count=1))
        elapsed=time.monotonic()-started;worker.join(timeout=2)
        self.assertGreaterEqual(elapsed,4.8);self.assertLess(elapsed,6.5)
        self.assertTrue(disconnected.is_set());self.assertEqual([],errors)
        # Shutdown may unblock TLS read as EOF or raise a socket error. Both must
        # remain failed when the independent deadline fired.
        row=json.loads(log.getvalue());self.assertFalse(row['passed'])
        self.assertTrue('error' in row or row.get('status')==403)
        self.assertGreater(row['elapsed_ns'],4_800_000_000)
