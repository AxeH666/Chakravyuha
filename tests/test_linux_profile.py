import unittest
from unittest.mock import patch
from chakravyuh import linux_profile as profile, scenario_runner


class LinuxProfileTests(unittest.TestCase):
    def facts(self):
        return dict(host_system='Linux',host_kernel='6.8-test',docker_kernel='6.8-test',docker_os='Ubuntu',
                    endpoint_kind='unix',source_revision='a'*40,cgroup_version='2',security_options=['name=seccomp,profile=builtin'],
                    source_dirty=False,tooling_pinned=True,suite_active=False)

    def test_ready_is_not_qualification_or_acceptance(self):
        r=profile.assess(self.facts());self.assertTrue(r['eligible'])
        self.assertEqual(r['platform_qualification'],'NOT TESTED');self.assertEqual(r['product_acceptance'],'INCOMPLETE')
        self.assertIn('independent_custody',r['external_requirements'])

    def test_wsl_desktop_remote_and_missing_facts_cannot_qualify(self):
        for change in ({'host_kernel':'6.6-microsoft-standard-WSL2'}, {'docker_os':'Docker Desktop'},
                       {'endpoint_kind':'nonlocal'}, {'docker_kernel':'other'}, {'host_system':'Windows'},
                       {'source_dirty':True}, {'cgroup_version':'1'}, {'security_options':[]},
                       {'tooling_pinned':False}, {'suite_active':True}, {'docker_os':''}):
            with self.subTest(change=change):self.assertFalse(profile.assess(self.facts()|change)['eligible'])
        self.assertFalse(profile.assess({})['eligible'])

    def test_profile_keeps_complete_counts_and_finite_modules(self):
        p=profile.plan();self.assertEqual(len(p['probes']),len(set(profile.PROBES)))
        commands={x['name']:x['command'] for x in p['probes']}
        self.assertEqual(commands['supervisor'],['.venv/bin/python','-m','chakravyuh.supervisor_probe'])
        self.assertIn('100',commands['resource']);self.assertIn('pqc',commands);self.assertIn('drona',commands)
        with self.assertRaises(ValueError):scenario_runner.plan(profile.PROFILE)

    def test_blocked_profile_never_dispatches(self):
        runner=scenario_runner.Runner.__new__(scenario_runner.Runner)
        with patch.object(profile,'preflight',return_value=profile.assess({})),patch.object(runner,'_start') as dispatch:
            with self.assertRaises(ValueError):runner.start_platform('a'*32)
            dispatch.assert_not_called()

    def test_ready_profile_embeds_environment_without_custom_commands(self):
        runner=scenario_runner.Runner.__new__(scenario_runner.Runner);facts=profile.assess(self.facts())
        with patch.object(profile,'preflight',return_value=facts),patch.object(runner,'_start') as dispatch:
            runner.start_platform('a'*32)
        self.assertEqual(dispatch.call_args.args,(profile.PROFILE,[],list(profile.PROBES),'a'*32,facts))
