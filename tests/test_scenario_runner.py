"""Hermetic dispatch/identity tests; native security proof lives in probe bundles."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
from chakravyuh import scenario_runner as runner
from chakravyuh.operator_api import OperatorAPI,Account,Incident,APIError,validate_incidents
from chakravyuh.world_lab import request


class RunnerBoundaryTests(unittest.TestCase):
    def test_catalogue_is_complete_and_shared_probes_not_duplicate_trials(self):
        ids,probes=runner.plan('all')
        self.assertEqual(set(ids),runner.SCENARIO_IDS)
        self.assertEqual(len(probes),len(set(probes)))
        self.assertTrue(all(p in runner.PROBES for p in probes))

    def test_arbitrary_commands_paths_and_arguments_are_refused(self):
        with tempfile.TemporaryDirectory(dir=runner.runtime.ROOT/'.local') as root:
            owner=runner.Runner(Path(root))
            for selection in ('../pressure','A; touch x','--help','A --trials 1','https://example.invalid'):
                with self.assertRaises(ValueError):owner.start(selection,'a'*32)
            self.assertEqual(owner.jobs,{})
            with self.assertRaises(ValueError):owner.export('../runner.key')

    def test_restarted_running_job_remains_unknown_and_blocks_replay(self):
        with tempfile.TemporaryDirectory(dir=runner.runtime.ROOT/'.local') as root:
            path=Path(root)/('a'*32);path.mkdir(mode=0o700)
            status=path/'status.json';status.write_text(json.dumps(dict(run_id='a'*32,state='running',selection='A')));status.chmod(0o600)
            owner=runner.Runner(Path(root))
            self.assertEqual(owner.status()['runs'][0]['state'],'unknown')
            with self.assertRaises(ValueError):owner.start('B','b'*32)
            self.assertEqual(owner.start('A','a'*32)['state'],'unknown')

    def test_incident_and_role_gates_precede_dispatch(self):
        api=OperatorAPI.__new__(OperatorAPI);callback=Mock();identifier='a'*32
        api.incidents={identifier:Incident(identifier,lambda:None,runner=callback)}
        viewer=Account('v','0'*64,'viewer',frozenset({identifier}),1)
        outsider=Account('o','1'*64,'operator',frozenset(),1)
        for account,path,body in ((viewer,f'/api/incidents/{identifier}/run',{'operation_id':'c'*32,'scenario':'A'}),
                                  (outsider,f'/api/incidents/{identifier}/run',{}),
                                  (outsider,f'/api/incidents/{identifier}/scenario-reports/'+ 'c'*32,None)):
            with self.assertRaises(APIError):api.dispatch(account,'GET' if body is None else 'POST',path,body)
        callback.start.assert_not_called();callback.export.assert_not_called()

    def test_caller_cannot_supply_target_or_shell(self):
        api=OperatorAPI.__new__(OperatorAPI);callback=Mock();identifier='a'*32
        api.incidents={identifier:Incident(identifier,lambda:None,runner=callback)}
        account=Account('o','1'*64,'operator',frozenset({identifier}),1)
        for body in ({'operation_id':'c'*32,'scenario':'A','target':'external'}, {'operation_id':'c'*32,'scenario':'A','shell':'x'}):
            with self.assertRaises(APIError):api.dispatch(account,'POST',f'/api/incidents/{identifier}/run',body)
        callback.start.assert_not_called()

    def test_shared_runner_cannot_leak_across_incidents(self):
        owner=SimpleNamespace(directory=Path('/owner/scenarios'))
        with self.assertRaisesRegex(ValueError,'overlap'):
            validate_incidents([Incident('a'*32,lambda:None,runner=owner),Incident('b'*32,lambda:None,runner=owner)])

    def test_unverified_cleanup_cannot_be_promoted_by_child_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'.local').mkdir(mode=0o700)
            with patch.object(runner.runtime,'ROOT',root),patch.object(runner.runtime,'run',return_value='a'*40),patch.object(runner,'inputs',return_value={}):
                owner=runner.Runner(root/'.local/scenarios')
                def child(*args,**kwargs):
                    kwargs['stdout'].write(b'{"component_result":"PASS","checks":{"owned_fixtures_cleaned":true}}')
                    kwargs['stdout'].flush()
                    return SimpleNamespace(wait=lambda **_:0)
                with patch.object(runner.subprocess,'Popen',side_effect=child) as process:
                    owner.start('A','a'*32);owner.close()
                self.assertEqual(process.call_count,1)
                self.assertEqual(owner.jobs['a'*32]['state'],'unknown')
                self.assertEqual(owner.jobs['a'*32]['probe_outcome'],'FAIL_OR_UNKNOWN')
                self.assertIsNone(owner.jobs['a'*32]['external_provider_calls'])
                self.assertTrue((root/'.local/native-suite-active.json').exists())
                another=runner.Runner(root/'.local/another')
                for _ in range(2):
                    with self.assertRaisesRegex(ValueError,'prior native suite'):
                        another.start('H','b'*32)

    def test_signed_manifest_cannot_be_substituted_between_run_ids(self):
        from chakravyuh.evidence import canonical
        with tempfile.TemporaryDirectory(dir=runner.runtime.ROOT/'.local') as root:
            owner=runner.Runner(Path(root));owner.jobs['a'*32]={'run_id':'a'*32,'selection':'H','state':'completed'}
            directory=Path(root)/('a'*32);directory.mkdir(mode=0o700)
            value={'run_id':'b'*32,'selection':'H'}
            path=directory/'manifest.json';path.write_bytes(canonical({'value':value,'signature':owner.key.sign(runner.DOMAIN+canonical(value)).hex()}));path.chmod(0o600)
            with self.assertRaisesRegex(ValueError,'identity mismatch'):owner.export('a'*32)

    def test_status_snapshot_is_not_mutated_by_later_job_updates(self):
        with tempfile.TemporaryDirectory(dir=runner.runtime.ROOT/'.local') as root:
            owner=runner.Runner(Path(root));owner.jobs['a'*32]={'state':'completed','completed_probes':[]}
            snapshot=owner.status();owner.jobs['a'*32]['completed_probes'].append({'probe':'new'})
            self.assertEqual(snapshot['runs'][0]['completed_probes'],[])

    def test_world_actor_cannot_claim_session_without_binding(self):
        for actor,family in (('routed_session',None),('owner_health','a'*32),('owner_health','invalid'),('attacker_header',None)):
            with self.assertRaises(ValueError):request({}, {}, 'GET','/',actor=actor,family=family)


if __name__=='__main__':unittest.main()
