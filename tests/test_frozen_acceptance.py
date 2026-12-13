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

    def test_owned_network_changes_use_only_verified_object_ids(self):
        project = 'chakravyuh-owned'
        instance = 'b' * 32
        labels = {'io.chakravyuh.owner': runtime.OWNER, 'io.chakravyuh.instance': instance,
                  'com.docker.compose.project': project}
        network = {'Id': 'a' * 64, 'Name': project + '_internal', 'Labels': labels, 'Containers': {}}
        container = {'Id': 'c' * 64, 'Name': '/worker', 'Config': {'Labels': labels.copy()}}
        changes = []

        def call(*args):
            if args[2] == 'inspect':
                return json.dumps([network if args[1] == 'network' else container])
            changes.append(args)

        connect = ('docker', 'network', 'connect', network['Name'], 'worker')
        remove = ('docker', 'network', 'rm', network['Id'][:12])
        with patch.object(runtime, 'load_manifest', return_value={'instance': instance}) as manifest:
            frozen_fixture.execute(connect, call)
            frozen_fixture.execute(remove, call)
            manifest.assert_called_with(project)
            self.assertEqual(changes, [('docker', 'network', 'connect', network['Id'], container['Id']),
                                       ('docker', 'network', 'rm', network['Id'])])
            changes.clear()
            for command, row, field, value in (
                    (connect, network, 'Id', 'short'), (connect, container, 'Id', None),
                    (connect, container, 'Name', '/other'), (connect, network, 'Name', 'bridge'),
                    (connect, container['Config']['Labels'], 'io.chakravyuh.instance', 'f' * 32),
                    (connect, labels, 'io.chakravyuh.owner', 'other'),
                    (remove, labels, 'io.chakravyuh.instance', 'f' * 32),
                    (remove, network, 'Id', 'e' * 64), (remove, network, 'Containers', None),
                    (remove, network, 'Containers', {'in-use': {}})):
                with self.subTest(field=field, value=value), patch.dict(row, {field: value}):
                    with self.assertRaises(runtime.RuntimeFailure):
                        frozen_fixture.execute(command, call)
            self.assertEqual(changes, [])

    def test_wrong_inventory_digest(self):
        with tempfile.NamedTemporaryFile() as file, patch.dict(os.environ, {
                frozen_fixture.INPUTS:file.name, frozen_fixture.PIN:'0'*64}):
            with self.assertRaisesRegex(runtime.RuntimeFailure, 'digest'):
                frozen_fixture.image_pins()

    def test_payload_cannot_supply_the_image_pin(self):
        args = ('docker','create','--label','x=y','other','python','expected@sha256:'+'a'*64)
        self.assertEqual(args[frozen_fixture.direct_options(args)[1]], 'other')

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
            self.assertEqual(result['producer_result'], 'UNKNOWN')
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
            row = dict(Id=nid, Containers={}, Labels={'io.chakravyuh.owner':runtime.OWNER,
                                       'io.chakravyuh.instance':instance, 'com.docker.compose.project':'owned'})
            with patch.object(runtime,'run',return_value=json.dumps([row])), patch.object(runtime,'_run') as remove:
                if instance == 'our-instance':
                    runtime.remove_owned_network({'instance':'our-instance','project':'owned'}, nid[:12])
                    self.assertEqual(remove.call_args.args, ('docker','network','rm',nid))
                else:
                    with self.assertRaises(runtime.RuntimeFailure):
                        runtime.remove_owned_network({'instance':'our-instance','project':'owned'}, nid[:12])
                    remove.assert_not_called()


class SuccessorRegressionTests(unittest.TestCase):
    def test_no_pull_switch_is_only_an_option_before_the_image(self):
        pin = 'sha256:' + 'a' * 64
        ref = 'image@' + pin
        args = ('docker', 'run', '--pull=never', '--rm', '--env', '--rm',
                '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
                '--label', 'io.chakravyuh.instance=' + 'a' * 32, ref, '--pull=never')
        calls = []
        def stop_after_create(*argv):
            calls.append(argv)
            return 'invalid-id'
        with patch.object(frozen_fixture, 'image_pins', return_value={ref: pin}):
            with self.assertRaisesRegex(runtime.RuntimeFailure, 'invalid created identity'):
                frozen_fixture.execute(args, stop_after_create)
            self.assertEqual(calls[0], ('docker', 'create', '--pull=never', *args[4:]))
            for policy in ('--pull=always', '--pull=missing', '--pull'):
                with self.subTest(policy=policy), self.assertRaisesRegex(runtime.RuntimeFailure, 'unsupported'):
                    frozen_fixture.execute((*args[:2], policy, *args[3:]), stop_after_create)
            with self.assertRaisesRegex(runtime.RuntimeFailure, 'lifecycle'):
                frozen_fixture.execute((*args[:3], *args[4:]), stop_after_create)
            self.assertEqual(len(calls), 1)

    def test_attached_unknown_or_other_project_network_is_retained(self):
        nid = 'b' * 64
        for attachments, project in [({'endpoint': {}}, 'p'), (None, 'p'), ({}, 'other')]:
            row = dict(Id=nid, Labels={'io.chakravyuh.owner': runtime.OWNER,
                       'io.chakravyuh.instance': 'i', 'com.docker.compose.project': project})
            if attachments is not None:
                row['Containers'] = attachments
            with patch.object(runtime, 'run', return_value=json.dumps([row])), patch.object(runtime, '_run') as remove:
                with self.assertRaises(runtime.RuntimeFailure):
                    runtime.remove_owned_network({'instance': 'i', 'project': 'p'}, nid[:12])
                remove.assert_not_called()

    def test_undecodable_body_keeps_http_status_and_discards_private_bytes(self):
        probe = pressure_probe.Probe()
        probe.manifest = {'ports': {'edge': 12345}}
        probe.contexts = {'client': None}
        probe.credentials = {'user-a': {'token': 'synthetic'}}
        with patch('http.client.HTTPSConnection') as connect, patch.object(Sampler, 'start', lambda sampler: sampler):
            response = connect.return_value.getresponse.return_value
            response.status = 503
            response.read.return_value = b'secret-response-canary'
            sampler = probe.continuity_sampler('user-a', 'customer_a', 'ordinary')
            self.assertEqual(sampler.call(), (503, False, 'JSONDecodeError'))
        self.assertEqual(probe.report['response_failures'][0]['status'], 503)
        self.assertNotIn('secret-response-canary', json.dumps(probe.report))

    def test_command_diagnostic_records_only_bounded_recognized_output(self):
        import subprocess
        with tempfile.TemporaryDirectory() as checkout, patch.object(runtime, 'ROOT', Path(checkout)):
            private_root = Path(checkout) / '.local'
            private_root.mkdir(mode=0o700)
            directory = private_root / 'fixture'
            directory.mkdir(mode=0o700)
            command = ('docker', 'compose', '-p', 'private-project', 'start')
            result = subprocess.CompletedProcess(command, 1, 'ports are not available', 'private-canary ' + 'x' * 70000)
            with runtime.capture_runtime_failure(directory, redact_output=True), patch('subprocess.run', return_value=result):
                with self.assertRaises(runtime.RuntimeFailure) as failure:
                    runtime.run(*command)
            diagnostic = failure.exception.diagnostic
            self.assertEqual(diagnostic['compose_action'], 'start')
            self.assertIn('ports are not available', diagnostic['stdout']['recognized_output'])
            self.assertTrue(diagnostic['stderr']['truncated'])
            self.assertNotIn('private-', json.dumps(diagnostic))
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_vault_port_exclusions_and_distinctness(self):
        from chakravyuh import vault_lab
        with patch('socket.socket') as sock:
            address = sock.return_value.__enter__.return_value.getsockname
            address.side_effect = [('127.0.0.1', p) for p in (53975, 40000, 40001)]
            self.assertEqual(vault_lab.loopback_port({40000}, [(53890, 53989)]), 40001)
            address.side_effect = None
            address.return_value = ('127.0.0.1', 53975)
            with self.assertRaisesRegex(runtime.RuntimeFailure, 'unavailable'):
                vault_lab.loopback_port(set(), [(53890, 53989)])

    def test_scheduled_preflight_is_required_before_fixture_effects(self):
        from chakravyuh import freeze_preflight
        import time
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True), \
                patch.object(runtime, 'ROOT', Path(directory)), patch.object(freeze_preflight, 'source_identity', return_value=['s','t']):
            root = Path(directory)
            packet, inventory, receipt = (root / n for n in ('packet.json', 'inputs.json', 'receipt.json'))
            inventory.write_text(json.dumps(dict(source='s', tree='t', declared_files={}, host={}, image_ids={'cached':'id'},
                                                 require_case_preflight=True)))
            checksum = freeze_preflight.digest(inventory)
            packet.write_text(json.dumps({'sha256': {'inputs.json': checksum}}))
            packet_pin = freeze_preflight.digest(packet)
            os.environ.update(CHAKRA_FROZEN_CASE='L4-TRAP-001', CHAKRA_FROZEN_INCIDENT='b'*32,
                              CHAKRA_FROZEN_INPUTS=str(inventory), CHAKRA_FROZEN_INPUTS_SHA256=checksum)
            with self.assertRaisesRegex(runtime.RuntimeFailure, 'preflight receipt'):
                runtime.bootstrap('chakravyuh-missing-receipt')
            self.assertFalse((root/'.local').exists())
            with patch.object(freeze_preflight, 'host', return_value={}), patch.object(runtime,'run',return_value='id'):
                pin = freeze_preflight.open_packet(packet, packet_pin, receipt)
                with self.assertRaises(FileExistsError):
                    freeze_preflight.open_packet(packet, packet_pin, receipt)
            os.environ.update(CHAKRA_FROZEN_PREFLIGHT=str(receipt), CHAKRA_FROZEN_PREFLIGHT_SHA256=pin,
                              CHAKRA_FROZEN_PACKET_SHA256=packet_pin)
            self.assertEqual(freeze_preflight.before_bootstrap(), pin)
            original = json.loads(receipt.read_bytes())
            for change in ({'boot_id':'old'}, {'source':'different'}, {'completed_ns':time.monotonic_ns()+10**12},
                           {'packet_sha256':'0'*64}, {'inputs_sha256':'9'*64}):
                receipt.write_text(json.dumps({**original, **change}))
                os.environ['CHAKRA_FROZEN_PREFLIGHT_SHA256'] = freeze_preflight.digest(receipt)
                with self.assertRaises(runtime.RuntimeFailure):
                    freeze_preflight.before_bootstrap()
