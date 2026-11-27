"""Adapter export, authority, incomplete evidence and viewer contract tests."""

import copy
import json
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import report as r, workload as w
from chakravyuh.evidence import canonical,digest
from chakravyuh.incident_report import ReportDenied,verify
from unittest.mock import patch
from tests import test_workload_broker as fixtures


class AdapterReportTests(unittest.TestCase):
    enroll=fixtures.WorkloadTests.enroll
    observer=fixtures.WorkloadTests.observer
    open_controller=fixtures.WorkloadTests.open_controller
    open_broker=fixtures.WorkloadTests.open_broker
    approve=fixtures.WorkloadTests.approve

    def setUp(self):
        fixtures.WorkloadTests.setUp(self)
        self.capture=r.Capture(self.root/'capture.sqlite',Ed25519PrivateKey.generate())
        self.report_key=Ed25519PrivateKey.generate()
        keys={'owner':self.owner.public_key(),'observation':self.producer.public_key(),
              'operator':self.operator.public_key(),'broker':self.broker_key.public_key(),
              'verifier':self.verifier_key.public_key(),'receipt':self.receipt_key.public_key()}
        self.report=r.AdapterReport(incident_id='f'*32,keys=keys,registrations=[self.envelope],
            observation_loader=self.log.entries,broker_loader=self.broker.journal,
            broker_checkpoint=self.broker.journal_checkpoint,capture=self.capture,report_key=self.report_key)
        for kind,value in (('registration',self.envelope),('window',self.window),('intent',self.payload),
                           ('preflight',self.broker._envelope(self.payload['preflight_id']))):
            self.capture.record(kind,value)
        self.actions=r.WorkloadActions(self.broker,self.verifier,self.capture)

    def authorized(self):
        request=self.broker.propose(self.payload)
        approval=w.sign({'request_id':request['request_id'],'policy':w.POLICY_ID,
            'expires_ns':time.time_ns()+55_000_000_000},self.operator,w.APPROVAL_DOMAIN)
        self.actions.approve(request['request_id'],approval)
        self.actions.execute(request['request_id'])
        return request

    def test_empty_runtime_export_keeps_unseen_coverage_unknown(self):
        report=self.report()
        result=verify(report,self.report_key.public_key(),self.report.sources,self.report.last_tails)
        self.assertEqual(result['coverage']['runtime'],'OBSERVED')
        self.assertTrue(all(v=='UNKNOWN' for k,v in result['coverage'].items() if k!='runtime'))
        self.assertEqual(result['exposure']['status'],'UNKNOWN')

    def test_complete_signed_proof_reconstructs_and_exports_verified_stop(self):
        request=self.authorized()
        self.assertEqual(self.actions.reconcile(request['request_id'])['state'],'verified')
        report=self.report()
        result=verify(report,self.report_key.public_key(),self.report.sources,self.report.last_tails)
        self.assertEqual(result['integrity'],'VERIFIED')
        proofs=self.report.reconstructed(report['value']['artifacts']['adapter_capture']['entries'])
        self.assertIn(self.broker.get(request['request_id'])['result']['verification_sha256'],proofs)
        self.assertNotIn('private-marker',json.dumps(report))
        self.assertNotIn('AGENT_INSTANCE_TERMINATED',json.dumps(report))

    def test_report_cannot_promote_broker_claim_without_full_proof_sources(self):
        request=self.authorized()
        self.actions.reconcile(request['request_id'])
        partial=r.Capture(self.root/'partial.sqlite',Ed25519PrivateKey.generate())
        self.report.capture=partial
        self.report.sources['adapter_capture']=r.Source(partial.key.public_key(),r.DOMAIN,'runtime',self.report._captured)
        with self.assertRaises(ReportDenied):self.report()

    def test_offline_reader_has_only_public_keys_and_verifies_all_proof(self):
        request=self.authorized();self.actions.reconcile(request['request_id'])
        report=self.report()
        reader=r.AdapterVerifier(incident_id=self.report.id,keys=self.report.keys,
            registrations=[self.envelope],capture_public=self.capture.key.public_key(),report_public=self.report_key.public_key())
        self.assertEqual(reader.verify_download(report,self.report.last_tails)['integrity'],'VERIFIED')
        self.assertFalse(hasattr(reader,'capture'))
        self.assertFalse(hasattr(reader,'broker_loader'))
        self.assertFalse(hasattr(reader,'report_key'))

    def test_wrong_key_and_truncated_export_refused_with_pinned_tails(self):
        report=self.report();tails=copy.deepcopy(self.report.last_tails)
        report['value']['artifacts']['adapter_capture']['entries'].pop()
        report['signature']=self.report_key.sign(__import__('chakravyuh.incident_report',fromlist=['DOMAIN']).DOMAIN+canonical(report['value'])).hex()
        with self.assertRaises(ReportDenied):verify(report,self.report_key.public_key(),self.report.sources,tails)

    def test_partial_unsealed_capture_stays_partial(self):
        stamp=time.time_ns()
        self.capture.append({'kind':'verification_sample','recorded_ns':stamp,'proof_sha256':'a'*64,
            'index':0,'sample':{'recorded_ns':stamp,'target':'unreachable','control':'correct',
                'native':self.observer().observe('server'),'siblings':[]}})
        entries=self.capture.entries()
        self.assertEqual(self.report.reconstructed(entries),{})
        self.assertEqual(self.report()['value']['exposure']['status'],'UNKNOWN')

    def test_view_stale_state_is_unknown_and_unseen_layers_stay_unknown(self):
        view=r.AdapterView(self.report,now_ns=lambda:time.time_ns()+121_000_000_000)()
        self.assertEqual(view['adapter']['current_state'],'unknown')
        self.assertTrue(all(c['state']=='unknown' for c in view['adapter']['components']))
        self.assertTrue(all(layer['state']=='unknown' for layer in view['layers'] if layer['number']!=7))
        self.assertEqual(view['vault']['status'],'UNKNOWN')
        self.assertFalse(self.engine.stops)

    def test_view_projects_owner_pinned_relationships_and_identity(self):
        registration = r.AdapterView(self.report)()['adapter']['registration']
        self.assertEqual(registration, {
            'system_id': self.report.system_id,
            'project': self.envelope['value']['scope']['project'],
            'revision': self.envelope['value']['revision'],
            'registration_sha256': digest(self.envelope),
            'relationships': self.envelope['value']['relationships'],
        })
        self.assertEqual(self.report.system_id, self.envelope['value']['system_id'])

    def test_inventory_refuses_conflicting_signed_registrations(self):
        from chakravyuh.operator_api import Incident, validate_incidents

        def reader(owner, envelopes):
            keys = {role: Ed25519PrivateKey.generate().public_key() for role in self.report.keys}
            keys['owner'] = owner.public_key()
            return r.AdapterVerifier(incident_id='a' * 32, keys=keys, registrations=envelopes,
                capture_public=self.capture.key.public_key(), report_public=self.report_key.public_key())

        other_owner = Ed25519PrivateKey.generate()
        config = copy.deepcopy(self.envelope['value'])
        config['scope']['project'] += '-other'
        first = Incident(self.report.id, self.report)
        for owner, reason in ((other_owner, 'system identity'), (self.owner, 'registration revision')):
            other = reader(owner, [r.registry.signed(config, owner)])
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                validate_incidents([first, Incident(other.id, other)])
        with self.assertRaisesRegex(ReportDenied, 'registration revision'):
            reader(self.owner, [self.envelope, r.registry.signed(config, self.owner)])

    def test_missing_verifier_downgrades_without_dispatch_retry(self):
        request=self.authorized()
        self.assertEqual(self.actions.reconcile(request['request_id'])['state'],'verified')
        count=len(self.engine.stops)
        self.verifier.verify=lambda *args:(_ for _ in ()).throw(OSError())
        self.assertEqual(self.actions.reconcile(request['request_id'])['state'],'executed')
        self.assertEqual(len(self.engine.stops),count)

    def test_unknown_schema_or_private_fields_block_export(self):
        self.capture.record('preflight',{'value':{'raw_header':'private-marker'},'signature':'0'*128})
        with self.assertRaises(ValueError):self.report()

    def test_offline_reader_requires_distinct_security_authorities(self):
        keys=dict(self.report.keys,operator=self.report.keys['broker'])
        with self.assertRaises(ValueError):
            r.AdapterVerifier(incident_id=self.report.id,keys=keys,registrations=[self.envelope],
                capture_public=self.capture.key.public_key(),report_public=self.report_key.public_key())

    def test_capture_failure_before_dispatch_preserves_zero_effect(self):
        request=self.broker.propose(self.payload)
        approval=w.sign({'request_id':request['request_id'],'policy':w.POLICY_ID,
            'expires_ns':time.time_ns()+55_000_000_000},self.operator,w.APPROVAL_DOMAIN)
        self.actions.approve(request['request_id'],approval)
        with patch.object(self.capture,'record',side_effect=OSError('capture unavailable')):
            with self.assertRaises(OSError):self.actions.execute(request['request_id'])
        self.assertEqual(self.broker.get(request['request_id'])['state'],'approved')
        self.assertFalse(self.engine.stops)

    def test_failed_approval_capture_is_recaptured_before_later_dispatch(self):
        request=self.broker.propose(self.payload)
        approval=w.sign({'request_id':request['request_id'],'policy':w.POLICY_ID,
            'expires_ns':time.time_ns()+55_000_000_000},self.operator,w.APPROVAL_DOMAIN)
        with patch.object(self.capture,'record',side_effect=OSError('capture unavailable')):
            with self.assertRaises(OSError):self.actions.approve(request['request_id'],approval)
        self.actions.execute(request['request_id'])
        self.assertEqual(self.actions.reconcile(request['request_id'])['state'],'verified')
        self.assertEqual(self.report()['value']['coverage']['runtime'],'OBSERVED')

    def test_capture_and_report_signers_cannot_forge_independent_verifier_proof(self):
        request=self.authorized();self.actions.reconcile(request['request_id'])
        snapshot=self.report();original=self.capture.entries()
        proof_id=self.broker.get(request['request_id'])['result']['verification_sha256']
        proof=copy.deepcopy(self.report.reconstructed(original)[proof_id])
        proof['signature']='0'*128
        forged_id=digest(proof)
        forged=r.Capture(self.root/'forged.sqlite',self.capture.key)
        for envelope in original:
            event=copy.deepcopy(envelope['value']['decision'])
            if event.get('proof_sha256')==proof_id:
                event['proof_sha256']=forged_id
                if event['kind']=='verification_seal':event['signature']=proof['signature']
            forged.append(event)
        artifacts=snapshot['value']['artifacts']
        snapshots={name:{'entries':row['entries'],'tail':row['tail']} for name,row in artifacts.items()}
        snapshots['adapter_capture']={'entries':forged.entries(),'tail':r.tail(forged.entries())}
        # Even matching new capture pins and a valid report signature cannot
        # replace the independently pinned verifier's original signature.
        download=r.build(self.report.id,snapshots,self.report.sources,self.report_key)
        with self.assertRaises(ValueError):
            self.report.verify_download(download,{name:row['tail'] for name,row in snapshots.items()})

    def frame(self,state,start,end,registration=None):
        registration=registration or self.envelope
        self.engine.info['State'].update(Status=state,Running=state=='running',Pid=123 if state=='running' else 0)
        event=self.observer().observe('server')['value']['decision']
        event.update(recorded_ns=start,received_ns=end)
        return self.log.append(event)

    def test_delayed_older_append_does_not_replace_newer_nonoverlap_observation(self):
        stamp=time.time_ns()+2_000_000_000
        self.frame('exited',stamp-200_000_000,stamp-100_000_000)
        self.frame('running',stamp-1_000_000_000,stamp-500_000_000)
        view=r.AdapterView(self.report,now_ns=lambda:stamp)()
        component=view['adapter']['components'][0]
        self.assertEqual((component['state'],component['freshness']),('exited','fresh'))

    def test_contradictory_overlapping_intervals_remain_unknown(self):
        stamp=time.time_ns()+2_000_000_000
        self.frame('exited',stamp-200_000_000,stamp-100_000_000)
        self.frame('running',stamp-1_000_000_000,stamp-50_000_000)
        view=r.AdapterView(self.report,now_ns=lambda:stamp)()
        component=view['adapter']['components'][0]
        self.assertEqual((component['state'],component['identity'],component['freshness']),('unknown','unknown','unknown'))
        self.assertIn('overlapping',component['uncertainty'])

    def test_delayed_older_revision_cannot_replace_new_binding(self):
        old=self.observer().observe('server')['value']['decision']
        self.engine.info['State']['StartedAt']='2026-11-25T02:00:00Z'
        self.envelope=self.enroll(2)
        self.report.registrations[digest(self.envelope)]=self.envelope
        current=self.observer().observe('server')['value']['decision']
        self.log.append(current)
        old.update(recorded_ns=time.time_ns(),received_ns=time.time_ns())
        self.log.append(old)
        view=r.AdapterView(self.report)()
        self.assertEqual(view['adapter']['components'][0]['revision'],2)
        self.assertEqual(view['adapter']['components'][0]['state'],'running')

    def test_latest_binding_without_native_sample_remains_unknown(self):
        self.engine.info['State']['StartedAt']='2026-11-25T03:00:00Z'
        latest=self.enroll(2)
        self.report.registrations[digest(latest)]=latest
        view=r.AdapterView(self.report)()
        component=view['adapter']['components'][0]
        self.assertEqual((component['revision'],component['state'],component['freshness']),(2,'unknown','unknown'))
        self.assertIsNone(component['evidence_id'])


if __name__=='__main__':unittest.main()
