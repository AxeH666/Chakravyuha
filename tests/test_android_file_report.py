"""Signed report contracts with synthetic observations; no physical acceptance."""
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import android_file_policy as p
from chakravyuh.adapters.android_file_evidence import NATIVE,native_proof
from chakravyuh.adapters.android_file_registration import DOMAIN as FILE_REGISTRATION
from chakravyuh.adapters.android_file_report import (
    CAPTURE,REGISTRATION,FileCapture,FileReport,FileVerifier,read_capture,
)
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical,digest
from chakravyuh.incident_report import ReportDenied
from tests.test_android_admission import SyntheticClock


class FileReportTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path('.local').resolve())))
        self.private={role:Ed25519PrivateKey.generate() for role in ('owner','operator','broker','writer','verifier','capture','report')}
        self.keys={k:v.public_key() for k,v in self.private.items() if k not in ('capture','report')}
        self.clock=SyntheticClock();self.clock.wall=time.time_ns();self.clock.epoch='a'*32
        self.binding=dict(schema='android-private-file-v1',system_id='2'*32,resource_id='3'*32,
            revision=1,profile='personal',package='org.chakravyuh.compat',minimum_version=4,
            operation='read',file_bytes=4096,file_sha256='5'*64,tls_sha256='7'*64,
            installation_key_sha256='4'*64,apk_signer_sha256='8'*64)
        self.file_registration=sign(dict(self.binding,invitation_nonce='9'*64),self.private['owner'],FILE_REGISTRATION)
        self.scope=p.scope_for(self.file_registration,self.keys['owner'],'6'*64)
        self.reg=dict(schema='android-file-report-v1',incident_id='b'*32,file_registration=self.file_registration,
            scope=self.scope,bootstrap='c'*64,mode='OFF_DEVICE_FIXTURE',
            keys={k:v.public_bytes_raw().hex() for k,v in self.keys.items()},
            capture_public=self.private['capture'].public_key().public_bytes_raw().hex(),
            report_public=self.private['report'].public_key().public_bytes_raw().hex())
        self.configure()
        self.store=p.FilePolicyStore(self.root/'policy.sqlite',scope=self.scope,keys=self.keys,
            writer_key=self.private['writer'],clock=self.clock,admitted=lambda *_:True,enrollment_guard=nullcontext,now_ns=self.clock.now)
        self.broker=p.FileBroker(self.root/'broker.sqlite',scope=self.scope,keys=self.keys,key=self.private['broker'],
            clock=self.clock,admitted=lambda *_:True,now_ns=self.clock.now)
        self.addCleanup(self.broker.db.close)
        self.capture=FileCapture(self.root/'capture.sqlite',self.private['capture'],self.verifier)
        self.iphone_reads=self.iphone_denials=0;self.last_read=self.last_denied='';self.tickets={}

    def configure(self,mode=None):
        if mode:self.reg['mode']=mode
        self.envelope=sign(self.reg,self.private['owner'],REGISTRATION)
        self.verifier=FileVerifier(self.envelope,self.keys['owner'])

    def report(self,loader=None):
        return FileReport(self.envelope,self.keys['owner'],report_key=self.private['report'],
            capture_loader=loader or (lambda:read_capture(self.capture.path,self.verifier.capture_public)),
            broker_loader=self.broker.journal,now_ns=self.clock.now)

    def native(self,revision,stale=None):
        phone=dict(session='d'*32,binding=digest(self.binding),policy_revision=self.reg['bootstrap'],
            iphone_denials=self.iphone_denials,last_denied_client='iphone' if self.last_denied else '',
            last_denied_path=self.last_denied,reads=self.iphone_reads,denials=self.iphone_denials,anonymous_denials=0,
            grant_revision=revision,issuer_epoch=self.clock.epoch,authority_connected=True,
            iphone_reads=self.iphone_reads,laptop_reads=0,last_iphone_read_path=self.last_read,laptop_denials=0,other_denials=0)
        return sign(dict(scope_id=digest(self.scope),binding=digest(self.binding),policy_revision=self.reg['bootstrap'],
            tls_sha256=self.binding['tls_sha256'],recorded_ns=self.clock.now(),phone=phone,
            laptop=dict(status=200,response_bytes=4096,sha256=self.scope['file_sha256']),stale=stale),self.private['verifier'],NATIVE)

    def phase(self,action):
        # Real signatures, broker reservation, writer CAS and pure native join.
        # The phone/client observations below are deliberately synthetic doubles.
        state=self.store.observe(self.store.path);now=self.clock.now();before=self.native(state['revision'])
        pre=sign(dict(state,writer_epoch=self.clock.epoch,live_issuer_epoch=self.clock.epoch,sibling_ok=True,
            observed_ns=now),self.private['verifier'],p.PREFLIGHT)
        grant=sign(dict(scope_id=digest(self.scope),action=action,expected_revision=state['revision'],
            broker_epoch=self.clock.epoch,writer_epoch=self.clock.epoch,issuer_epoch=self.clock.epoch,
            starts_ns=now,expires_ns=now+30_000_000_000,access_until_ns=0 if action==p.REVOKE else now+300_000_000_000,
            recovery_of=state['last_request'] if action==p.RECOVER else None),self.private['owner'],p.OWNER)
        intent=dict(action=action,scope_id=digest(self.scope),grant_id=self.broker.ingest(grant),preflight_id=self.broker.ingest(pre))
        rid=self.broker.propose(intent)['request_id']
        self.broker.approve(rid,sign(dict(request_id=rid,policy=p.POLICY_ID,expires_ns=now+30_000_000_000),self.private['operator'],p.APPROVAL))
        self.broker.execute(rid);ticket=self.broker.ticket(rid);receipt=self.store.apply(ticket)
        self.clock.wall+=1_000_000;allowed=action!=p.REVOKE
        rows=[dict(slot=i+1,client='iphone',path='/probe/'+f'{len(self.tickets)*3+i+1:032x}',binding=digest(self.binding),
            policy_revision=self.reg['bootstrap'],utc=datetime.now(timezone.utc).isoformat(),passed=True,
            expected='allowed' if allowed else 'denied',status=200 if allowed else 403,
            response_bytes=4096 if allowed else 0,sha256=self.scope['file_sha256'] if allowed else None) for i in range(3)]
        if allowed:self.iphone_reads+=3;self.last_read=rows[-1]['path']
        else:self.iphone_denials+=3;self.last_denied=rows[-1]['path']
        retired='0'*64
        revocation=None
        if action==p.REVOKE:retired=state['last_request']
        if action==p.RECOVER:
            revocation=self.tickets[state['last_request']];retired=revocation['value']['preflight']['value']['last_request']
        stale=dict(grant=retired,status=403,response_bytes=0,sha256=None,origin='trusted-Windows-verifier-using-named-client-certificate')
        after=self.native(receipt['value']['state']['revision'],stale)
        value=native_proof(ticket_envelope=ticket,writer_receipt=receipt,before=before,after=after,iphone=rows,
            keys=self.keys,scope=self.scope,binding_id=digest(self.binding),policy_revision=self.reg['bootstrap'],
            tls_sha256=self.binding['tls_sha256'],revocation=revocation,observed_ns=self.clock.now())
        proof=sign(value,self.private['verifier'],p.PROOF)
        self.broker.reconcile(rid,receipt,proof)
        for kind,payload in [('ticket',ticket),('receipt',receipt),('native',before),('native',after),
                *(('iphone',row) for row in rows),('proof',proof),('joined_proof',dict(proof=digest(proof),before=digest(before),
                after=digest(after),iphone_paths=[r['path'] for r in rows])),('broker_checkpoint',self.broker.journal_checkpoint())]:
            self.capture.record(kind,payload)
        self.tickets[rid]=ticket
        return rid

    def resign(self,entries):
        result=[];previous='0'*64
        for item in entries:
            value=dict(sequence=len(result)+1,previous=previous,decision=deepcopy(item['value']['decision']))
            envelope=sign(value,self.private['capture'],CAPTURE);result.append(envelope);previous=digest(envelope)
        return result

    def test_native_baseline_is_not_a_verified_permission_change(self):
        self.configure('HISTORICAL_REPLAY');self.clock.wall-=100_000_000_000
        self.capture.record('native',self.native(0))
        report=self.report();view=report.view()
        self.assertEqual('replay',view['freshness']['status'])
        self.assertEqual([],view['adapter']['verified_outcomes'])
        self.assertEqual(1,view['adapter']['file']['native_observations'])
        self.assertEqual('missing checkpoint',view['adapter']['file']['broker_source'])
        self.assertEqual('unknown',view['adapter']['current_state'])
        self.assertTrue(all(layer['state']=='unknown' for layer in view['layers']))
        self.assertEqual(self.clock.now(),view['timeline'][0]['recorded_ns'])
        self.assertEqual('file control observation',view['timeline'][0]['kind'])
        self.assertEqual(200,view['timeline'][0]['status'])

    def test_complete_separate_signed_phases_and_fixture_label(self):
        for action in (p.GRANT,p.REVOKE,p.RECOVER):self.phase(action)
        self.assertEqual([],self.report().view()['adapter']['verified_outcomes'])
        self.configure('HISTORICAL_REPLAY');report=self.report();view=report.view()
        self.assertEqual(['FILE_GRANT_EFFECT_VERIFIED','FILE_REVOCATION_VERIFIED','FILE_RECOVERY_VERIFIED'],
            [row['outcome'] for row in view['adapter']['verified_outcomes']])
        document=report();pins={k:v['tail'] for k,v in document['value']['artifacts'].items()}
        self.assertEqual('VERIFIED',self.verifier.verify_download(document,pins)['integrity'])
        self.assertEqual('INCOMPLETE',view['product_acceptance'])

    def test_missing_receipt_and_substituted_external_bytes_fail_integrity(self):
        self.phase(p.GRANT);entries=self.capture.entries()
        missing=self.resign([e for e in entries if e['value']['decision']['kind']!='receipt'])
        with self.assertRaises(ReportDenied):self.report(lambda:missing)()
        altered=deepcopy(entries)
        next(e for e in altered if e['value']['decision']['kind']=='iphone')['value']['decision']['payload']['response_bytes']=4095
        with self.assertRaises(ReportDenied):self.report(lambda:self.resign(altered))()

    def test_source_signature_tails_and_rollback_are_not_trusted_from_export(self):
        self.capture.record('native',self.native(0));report=self.report();original=report()
        pins={k:v['tail'] for k,v in original['value']['artifacts'].items()}
        altered=deepcopy(original);altered['value']['artifacts']['android_file_capture']['entries'].clear()
        altered=sign(altered['value'],self.private['report'],__import__('chakravyuh.incident_report',fromlist=['DOMAIN']).DOMAIN)
        with self.assertRaises(ReportDenied):self.verifier.verify_download(altered,pins)
        entries=self.capture.entries();self.capture.record('qualification',dict(state='clock_continuity_lost',source_sha256='f'*64));report()
        report.capture_loader=lambda:entries
        with self.assertRaises(ReportDenied):report()

    def test_clock_blocked_live_source_is_unknown_not_fresh(self):
        self.configure('LIVE_DEVICE');self.capture.record('native',self.native(0))
        report=self.report();self.assertEqual('fresh',report.view()['freshness']['status'])
        self.clock.wall+=16_000_000_000
        self.assertEqual('stale',report.view()['freshness']['status'])
        self.capture.record('qualification',dict(state='clock_continuity_lost',source_sha256='f'*64))
        self.assertEqual('unknown',report.view()['freshness']['status'])
        self.assertEqual('BLOCKED',report.view()['adapter']['file']['qualification'])

    def test_wrong_enrollment_and_secret_shaped_writer_fields_refused_before_capture(self):
        altered=deepcopy(self.reg);altered['scope']['resource_id']='f'*32
        with self.assertRaises(ReportDenied):FileVerifier(sign(altered,self.private['owner'],REGISTRATION),self.keys['owner'])
        bad=dict(request_id='1'*64,ticket_id='2'*64,scope_id=digest(self.scope),before_revision=0,completed_ns=self.clock.now(),
            state=dict(scope_id=digest(self.scope),revision=1,allowed=True,phase='granted',last_request='SECRET',issuer_epoch=self.clock.epoch,access_until_ns=self.clock.now()))
        with self.assertRaises(ReportDenied):self.capture.record('receipt',sign(bad,self.private['writer'],p.RECEIPT))
        self.assertEqual([],self.capture.entries())

    def test_missing_broker_checkpoint_and_truncated_journal_are_unverified(self):
        self.phase(p.GRANT)
        entries=self.resign([e for e in self.capture.entries() if e['value']['decision']['kind']!='broker_checkpoint'])
        with self.assertRaises(ReportDenied):self.report(lambda:entries)()
        report=self.report();report.broker_loader=lambda:self.broker.journal()[:-1]
        with self.assertRaises(ReportDenied):report()

    def test_overlapping_capture_writers_share_capacity(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from unittest.mock import patch
        writers=[FileCapture(self.capture.path,self.private['capture'],self.verifier) for _ in range(2)]
        barrier=Barrier(2)
        def append(index):
            barrier.wait(timeout=3)
            try:
                writers[index].record('native',self.native(0));return 'appended'
            except ReportDenied:return 'capacity'
        with patch('chakravyuh.adapters.android_file_report.MAX_RECORDS',1),ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(['appended','capacity'],list(pool.map(append,range(2))))

    def test_export_verification_loads_no_private_key(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from types import SimpleNamespace
        from unittest.mock import patch
        from tools.android_camera_setup import write_private
        from tools import android_file_view
        self.capture.record('native',self.native(0));report=self.report();document=report()
        pins=dict(registration_sha256=digest(self.envelope),tails={k:v['tail'] for k,v in document['value']['artifacts'].items()})
        for name,data in (('owner.pub',self.keys['owner'].public_bytes_raw()),('registration.json',canonical(self.envelope)),
                ('report.json',canonical(document)),('pins.json',canonical(pins))):write_private(self.root/name,data)
        output=StringIO()
        with patch('tools.android_file_view.key_at',side_effect=AssertionError('no private keys in verifier')):
            with redirect_stdout(output):android_file_view.verify_export(SimpleNamespace(directory=self.root,
                report=self.root/'report.json',pins=self.root/'pins.json'))
        self.assertIn('VERIFIED',output.getvalue())

    def test_authenticated_view_and_export_are_account_scoped(self):
        from hashlib import sha256
        from chakravyuh.dashboard_lab import browser_pki
        from chakravyuh.operator_api import Account,APIError,Incident,OperatorAPI
        self.capture.record('native',self.native(0));report=self.report()
        session=self.root/'viewer';session.mkdir(mode=0o700);pki=browser_pki(session)
        account=Account('file-viewer',sha256(b'a'*64).hexdigest(),'viewer',frozenset({report.id}),self.clock.now()+600_000_000_000)
        other=Account('other',sha256(b'b'*64).hexdigest(),'viewer',frozenset(),self.clock.now()+600_000_000_000)
        api=OperatorAPI(session,accounts=[account,other],incidents=[Incident(report.id,report,view=report.view)],
            audit_key=Ed25519PrivateKey.generate(),certificate=pki/'server.crt',private_key=pki/'server.key',dashboard=True)
        self.addCleanup(api.close)
        self.assertEqual({report.system_id:[report.id]},api.dispatch(account,'GET','/api/systems',None)[1]['systems'])
        self.assertEqual({},api.dispatch(other,'GET','/api/systems',None)[1]['systems'])
        for path in ('view','report'):
            self.assertEqual(200,api.dispatch(account,'GET',f'/api/incidents/{report.id}/{path}',None)[0])
            with self.assertRaises(APIError):api.dispatch(other,'GET',f'/api/incidents/{report.id}/{path}',None)
        with self.assertRaises(APIError):api.dispatch(account,'POST',f'/api/incidents/{report.id}/execute',{})
