import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from chakravyuh import frozen_fixture, pressure_probe, runtime
from chakravyuh.attempt_proof import read_cases
from chakravyuh.sampling import Sampler, stats


class FrozenTests(unittest.TestCase):
    def test_prohibited_image_operations_never_reach_docker(self):
        for args in [('build', '.'), ('pull', 'x'), ('image', 'load'), ('compose', '-p', 'x', 'pull'),
                     ('compose', '-p', 'x', 'build'), ('compose', '-p', 'x', 'run', 'worker')]:
            with self.subTest(args=args), self.assertRaises(runtime.RuntimeFailure):
                frozen_fixture.execute(('docker', *args), lambda *cmd: self.fail(str(cmd)))

    def test_wrong_inventory_digest(self):
        with tempfile.NamedTemporaryFile() as file, patch.dict(os.environ, {
                frozen_fixture.INPUTS:file.name, frozen_fixture.PIN:'0'*64}):
            with self.assertRaisesRegex(runtime.RuntimeFailure, 'digest'):
                frozen_fixture.image_pins()

    def test_payload_cannot_supply_the_image_pin(self):
        args = ('docker','create','--label','x=y','other','python','expected@sha256:'+'a'*64)
        self.assertEqual(args[frozen_fixture.direct_image(args)], 'other')

    def test_pressure_status_and_seed_must_both_match(self):
        probe = pressure_probe.Probe()
        probe.oracle = {'customer_a': {'id': 'a', 'name': 'seed'}}
        for status, value, expected in [(200,probe.oracle['customer_a'],True),
                                        (403,probe.oracle['customer_a'],False),
                                        (200,{'id':'a'},False),(200,{'id':'b'},False)]:
            with patch.object(probe, 'call', return_value=(status,{'record':value},0)), \
                    patch.object(Sampler,'start',lambda sampler:sampler):
                sampler=probe.continuity_sampler('user-a','customer_a','ordinary')
                self.assertEqual(sampler.call(), (status,expected))
                self.assertEqual(sampler.deadline_ns,2_000_000_000)

    def test_late_success_is_retained_in_denominator(self):
        for elapsed, ok in [(2_000_000_000,True),(2_000_000_001,False)]:
            sampler=Sampler('ordinary',lambda:(200,True),max_slots=1,
                            clock=iter([0,0,elapsed]).__next__,deadline_ns=2_000_000_000)
            sampler.started_ns=0
            sampler._run()
            row,=sampler.records
            self.assertEqual((row['status'],row['elapsed_ns'],row['ok']),(200,elapsed,ok))
            self.assertEqual(row['error'],None if ok else 'late_success')
            self.assertEqual(stats(sampler.records)['attempted'],1)


class CardTests(unittest.TestCase):
    def test_source_bound_fresh_fields_and_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            source, incident='a'*40,'b'*32
            report={'source_revision':source,'instance':'native-1','project':'owned','incident':incident,
                    'checks':{'allowed':True,'denied':False}}
            raw=json.dumps(report).encode()
            sha=hashlib.sha256(raw).hexdigest()
            path=root/(sha+'.json')
            path.write_bytes(raw)
            case='L4-TRAP-001'
            setup=dict(case_id=case, source_dirty=False,tree='f'*40,project='owned',instance='native-1',
                       incident=incident,source_revision=source)
            setup_data=json.dumps(setup).encode()
            setup_pin=hashlib.sha256(setup_data).hexdigest()
            (root/(setup_pin+'.json')).write_bytes(setup_data)
            receipt=dict(source_revision=source, tree=setup['tree'],source_dirty=False,sha256=sha,setup_sha256=setup_pin)
            end=json.dumps(receipt).encode(); end_pin=hashlib.sha256(end).hexdigest()
            (root/(end_pin+'.json')).write_bytes(end)
            selection={'source_revision':source,'incident':incident,'cases':[
                {'case_id':case,'attempt_id':'native-1','setup_sha256':setup_pin,'finish_sha256':end_pin,'sha256':sha,
                 'checks':['allowed','denied','unobserved']}]}
            index=root/'index.json'
            index.write_text(json.dumps(selection))
            pin=hashlib.sha256(index.read_bytes()).hexdigest()
            result=read_cases(index,pin,source,incident)[case][0]
            self.assertEqual(result['checks'],{'allowed':True,'denied':False,'unobserved':None})
            for s,i,p in [('c'*40,incident,pin),(source,'c'*32,pin),(source,incident,'0'*64)]:
                with self.assertRaises(ValueError):read_cases(index,p,s,i)
            from chakravyuh.attempt_proof import report_matches
            self.assertFalse(report_matches(dict(report,checks={'stable_source': False}),setup))
            self.assertFalse(report_matches(dict(report,source_dirty=None),setup))
            (root/(end_pin+'.json')).unlink()
            with self.assertRaises(FileNotFoundError):read_cases(index,pin,source,incident)
            (root/(end_pin+'.json')).write_bytes(end)
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError,'source pin'):read_cases(index,pin,source,incident)

class CleanupTests(unittest.TestCase):
    def test_remove_requires_owned_instance_and_uses_full_id(self):
        nid = 'a' * 64
        for instance in ('our-instance', 'other-instance'):
            row = dict(Id=nid, Labels={'io.chakravyuh.owner':runtime.OWNER,
                                       'io.chakravyuh.instance':instance})
            with patch.object(runtime,'run',return_value=json.dumps([row])), patch.object(runtime,'_run') as remove:
                if instance == 'our-instance':
                    runtime.remove_owned_network({'instance':'our-instance'}, nid[:12])
                    self.assertEqual(remove.call_args.args, ('docker','network','rm',nid))
                else:
                    with self.assertRaises(runtime.RuntimeFailure):
                        runtime.remove_owned_network({'instance':'our-instance'}, nid[:12])
                    remove.assert_not_called()
